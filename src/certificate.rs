// The X.509 certificate handling of nautilus_trader's TLS layer,
// ported to Rattle's Rust dialect: a DER reader, the minimal
// certificate parse (SPKI + signature algorithm + SAN names), PEM
// bundle loading, and the two verification paths the adapters need
// (RSA-PSS/PKCS1 signatures and ECDSA-P256).
//
// Port substitutions:
// - The rustls chain builder reduces to an explicit walk: the leaf is
//   verified by its issuer key; a single-intermediate chain and
//   self-signed roots carry (longer chains extend by iteration).
// - Revocation (OCSP/CRL) stays out of scope.

use crate::bigint::{bytes_to_int, mod_pow, BigUint};
use crate::p256;
use cryptography::sha256::digest as sha256_digest;

// -- DER reading -----------------------------------------------------------------

pub struct DerReader<'a> {
    pub bytes: &'a [u8],
    pub pos: usize,
}

// One parsed TLV.
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
}

impl<'a> DerReader<'a> {
    pub fn new(bytes: &'a [u8]) -> DerReader<'a> {
        DerReader { bytes, pos: 0 }
    }

    // Reads one TLV; returns (tag, content).
    pub fn read_tlv(&mut self) -> Result<Tlv<'a>, &'static str> {
        if self.pos + 2 > self.bytes.len() {
            return Err("incomplete DER header");
        }
        let tag = self.bytes[self.pos];
        self.pos += 1;
        let mut length = self.bytes[self.pos] as usize;
        self.pos += 1;
        if length & 0x80 != 0 {
            let length_bytes = length & 0x7F;
            if length_bytes == 0 || length_bytes > 4 {
                return Err("unsupported DER length");
            }
            if self.pos + length_bytes > self.bytes.len() {
                return Err("incomplete DER length");
            }
            length = 0;
            let mut i = 0;
            while i < length_bytes {
                length = (length << 8) | self.bytes[self.pos] as usize;
                self.pos += 1;
                i += 1;
            }
        }
        if self.pos + length > self.bytes.len() {
            return Err("incomplete DER content");
        }
        let content = &self.bytes[self.pos..self.pos + length];
        self.pos += length;
        Ok(Tlv { tag, content })
    }

    // Expects a SEQUENCE and returns its content bounds.
    pub fn read_sequence(&mut self) -> Result<&'a [u8], &'static str> {
        let tlv = self.read_tlv()?;
        if tlv.tag != 0x30 {
            return Err("expected SEQUENCE");
        }
        Ok(tlv.content)
    }

    pub fn at_end(&self) -> bool {
        self.pos >= self.bytes.len()
    }
}

fn read_integer(reader: &mut DerReader) -> Result<Vec<u8>, &'static str> {
    let tlv = reader.read_tlv()?;
    if tlv.tag != 0x02 {
        return Err("expected INTEGER");
    }
    // Positive values whose top bit is set carry a redundant sign
    // byte; RSA moduli and exponents are positive, so drop it.
    let mut start = 0;
    while start + 1 < tlv.content.len() && tlv.content[start] == 0 {
        start += 1;
    }
    Ok(tlv.content[start..].to_vec())
}

fn read_bit_string(reader: &mut DerReader) -> Result<Vec<u8>, &'static str> {
    let tlv = reader.read_tlv()?;
    if tlv.tag != 0x03 {
        return Err("expected BIT STRING");
    }
    if tlv.content.len() < 1 || tlv.content[0] != 0 {
        return Err("unsupported BIT STRING padding");
    }
    Ok(tlv.content[1..].to_vec())
}

fn read_oid(reader: &mut DerReader) -> Result<Vec<u8>, &'static str> {
    let tlv = reader.read_tlv()?;
    if tlv.tag != 0x06 {
        return Err("expected OID");
    }
    Ok(tlv.content.to_vec())
}

// Skips one TLV of any shape.
fn skip(reader: &mut DerReader) -> Result<(), &'static str> {
    let _ = reader.read_tlv()?;
    Ok(())
}

// OIDs (DER-encoded content bytes).
const OID_RSA_ENCRYPTION: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_SHA256_WITH_RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_EC_PUBLIC_KEY: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_ECDSA_WITH_SHA256: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_SUBJECT_ALT_NAME: [u8; 3] = [0x55, 0x1d, 0x11];

#[derive(Clone, Debug, PartialEq)]
pub enum PublicKey {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    EcP256 { qx: Vec<u8>, qy: Vec<u8> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertSignatureAlgorithm {
    RsaPkcs1Sha256,
    EcDsaSha256,
    Unsupported,
}

// One parsed certificate.
#[derive(Clone)]
pub struct Certificate {
    // The raw DER bytes (the signature input for TBS verification).
    pub der: Vec<u8>,
    // The TBSCertificate DER bytes.
    pub tbs: Vec<u8>,
    pub signature_algorithm: CertSignatureAlgorithm,
    // The raw signature BIT STRING bytes.
    pub signature: Vec<u8>,
    pub public_key: PublicKey,
    pub dns_names: Vec<String>,
}

fn parse_algorithm_oid(reader: &mut DerReader) -> Result<Vec<u8>, &'static str> {
    let seq = reader.read_sequence()?;
    let mut inner = DerReader::new(seq);
    read_oid(&mut inner)
}

fn parse_rsa_spki(bit_string: &[u8]) -> Result<PublicKey, &'static str> {
    let mut reader = DerReader::new(bit_string);
    let seq = reader.read_sequence()?;
    let mut inner = DerReader::new(seq);
    let modulus = read_integer(&mut inner)?;
    let exponent = read_integer(&mut inner)?;
    Ok(PublicKey::Rsa { modulus, exponent })
}

fn parse_ec_spki(bit_string: &[u8]) -> Result<PublicKey, &'static str> {
    // The uncompressed point: 0x04 || X (32) || Y (32).
    if bit_string.len() != 65 || bit_string[0] != 0x04 {
        return Err("unsupported EC point form");
    }
    Ok(PublicKey::EcP256 {
        qx: bit_string[1..33].to_vec(),
        qy: bit_string[33..65].to_vec(),
    })
}

// Parses one certificate's DER.
pub fn parse_certificate(der: &[u8]) -> Result<Certificate, &'static str> {
    let mut top = DerReader::new(der);
    let cert_seq = top.read_sequence()?;
    let mut cert_reader = DerReader::new(cert_seq);
    // TBSCertificate (kept raw for the signature input).
    let tlv_start = cert_reader.pos;
    let tbs = cert_reader.read_sequence()?;
    let tbs_end = cert_reader.pos;
    let tbs_bytes = cert_seq[tlv_start..tbs_end].to_vec();
    // signatureAlgorithm.
    let sig_oid = parse_algorithm_oid(&mut cert_reader)?;
    let signature_algorithm = if sig_oid == OID_SHA256_WITH_RSA {
        CertSignatureAlgorithm::RsaPkcs1Sha256
    } else if sig_oid == OID_ECDSA_WITH_SHA256 {
        CertSignatureAlgorithm::EcDsaSha256
    } else {
        CertSignatureAlgorithm::Unsupported
    };
    // signatureValue.
    let signature = read_bit_string(&mut cert_reader)?;

    // Inside the TBS: version (explicit [0], optional), serial,
    // signature algorithm, issuer, validity, subject, SPKI.
    let mut tbs_reader = DerReader::new(tbs);
    // Peek the version: an explicit [0] tag (0xA0).
    if tbs_reader.bytes.len() > tbs_reader.pos && tbs_reader.bytes[tbs_reader.pos] == 0xA0 {
        skip(&mut tbs_reader)?;
    }
    let _serial = read_integer(&mut tbs_reader)?;
    let _tbs_sig_alg = parse_algorithm_oid(&mut tbs_reader)?;
    let _issuer = skip(&mut tbs_reader);
    let _validity = skip(&mut tbs_reader);
    let _subject = skip(&mut tbs_reader)?;
    // SubjectPublicKeyInfo.
    let spki = tbs_reader.read_sequence()?;
    let mut spki_reader = DerReader::new(spki);
    let alg_oid = parse_algorithm_oid(&mut spki_reader)?;
    let key_bits = read_bit_string(&mut spki_reader)?;
    let public_key = if alg_oid == OID_RSA_ENCRYPTION {
        parse_rsa_spki(&key_bits)?
    } else if alg_oid == OID_EC_PUBLIC_KEY {
        parse_ec_spki(&key_bits)?
    } else {
        return Err("unsupported public key algorithm");
    };
    // The SAN extension walk (optional fields after SPKI): [3] EXPLICIT
    // containing extensions SEQUENCE.
    let mut dns_names: Vec<String> = Vec::new();
    while !tbs_reader.at_end() {
        let tlv = match tbs_reader.read_tlv() {
            Ok(tlv) => tlv,
            Err(_) => break,
        };
        if tlv.tag == 0xA3 {
            // extensions wrapper.
            let mut ext_outer = DerReader::new(tlv.content);
            match ext_outer.read_sequence() {
                Ok(ext_seq) => {
                    let mut ext_reader = DerReader::new(ext_seq);
                    while !ext_reader.at_end() {
                        let ext = match ext_reader.read_sequence() {
                            Ok(ext) => ext,
                            Err(_) => break,
                        };
                        let mut ext_fields = DerReader::new(ext);
                        let oid = match read_oid(&mut ext_fields) {
                            Ok(oid) => oid,
                            Err(_) => continue,
                        };
                        if oid == OID_SUBJECT_ALT_NAME {
                            // critical BOOLEAN (optional) + OCTET STRING.
                            let mut names: Vec<String> = Vec::new();
                            // Peek: 0x01 means critical present.
                            let mut value_octet: Option<Vec<u8>> = None;
                            if ext_fields.bytes.len() > ext_fields.pos
                                && ext_fields.bytes[ext_fields.pos] == 0x01
                            {
                                let _ = skip(&mut ext_fields);
                            }
                            if let Ok(tlv) = ext_fields.read_tlv() {
                                if tlv.tag == 0x04 {
                                    value_octet = Some(tlv.content.to_vec());
                                }
                            }
                            if let Some(bytes) = value_octet {
                                // SAN ::= SEQUENCE OF GeneralName; dNSName
                                // is context tag 2 (0x82).
                                if let Ok(san_seq) = DerReader::new(&bytes).read_sequence() {
                                    let mut san_reader = DerReader::new(san_seq);
                                    while !san_reader.at_end() {
                                        let name = match san_reader.read_tlv() {
                                            Ok(name) => name,
                                            Err(_) => break,
                                        };
                                        if name.tag == 0x82 {
                                            let mut text = String::new();
                                            let mut i = 0;
                                            while i < name.content.len() {
                                                text.push(name.content[i] as char);
                                                i += 1;
                                            }
                                            names.push(text);
                                        }
                                    }
                                }
                            }
                            dns_names = names;
                        }
                    }
                }
                Err(_) => {}
            }
        }
    }
    Ok(Certificate {
        der: der.to_vec(),
        tbs: tbs_bytes,
        signature_algorithm,
        signature,
        public_key,
        dns_names,
    })
}

// -- PEM loading ------------------------------------------------------------------

// Extracts the DER of every CERTIFICATE block in a PEM bundle.
pub fn parse_pem_certificates(pem: &str) -> Vec<Vec<u8>> {
    let mut certs: Vec<Vec<u8>> = Vec::new();
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let mut rest = pem;
    loop {
        let start = find_sub(rest.as_bytes(), begin.as_bytes());
        match start {
            None => break,
            Some(start) => {
                let body_start = start + begin.len();
                let tail = &rest[body_start..];
                let stop = find_sub(tail.as_bytes(), end.as_bytes());
                match stop {
                    None => break,
                    Some(stop) => {
                        let body = &tail[..stop];
                        // Strip whitespace and decode.
                        let mut compact = String::new();
                        let bytes = body.as_bytes();
                        let mut i = 0;
                        while i < bytes.len() {
                            let b = bytes[i];
                            if b != b'\n' && b != b'\r' && b != b' ' && b != b'\t' {
                                compact.push(b as char);
                            }
                            i += 1;
                        }
                        if let Ok(der) = cryptography::sha1::base64_decode(&compact) {
                            certs.push(der);
                        }
                        rest = &tail[stop + end.len()..];
                    }
                }
            }
        }
    }
    certs
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() == 0 || haystack.len() < needle.len() {
        return None;
    }
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        let mut matched = true;
        let mut j = 0;
        while j < needle.len() {
            if haystack[i + j] != needle[j] {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return Some(i);
        }
        i += 1;
    }
    None
}

// -- signature verification --------------------------------------------------------

// RSASSA-PKCS1-v1_5 SHA-256 verify.
pub fn rsa_pkcs1_sha256_verify(
    modulus_be: &[u8],
    exponent_be: &[u8],
    message_hash: &[u8],
    signature_be: &[u8],
) -> bool {
    let n = BigUint::from_bytes_be(modulus_be);
    let e = BigUint::from_bytes_be(exponent_be);
    let signature = BigUint::from_bytes_be(signature_be);
    if crate::bigint::BigUint::cmp(&signature, &n) >= 0 {
        return false;
    }
    let recovered = mod_pow(&signature, &e, &n);
    // EM = 0x00 0x01 FF..FF 0x00 || DigestInfo || hash, of modulus length.
    let em_len = modulus_be.len();
    let em = recovered.to_bytes_be(em_len);
    // DigestInfo prefix for SHA-256.
    let digest_info: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    if em.len() < digest_info.len() + message_hash.len() + 11 {
        return false;
    }
    if em[0] != 0x00 || em[1] != 0x01 {
        return false;
    }
    // The PS padding: at least 8 0xFF bytes, then 0x00.
    let mut pos = 2;
    let mut ff_count = 0;
    while pos < em.len() && em[pos] == 0xFF {
        ff_count += 1;
        pos += 1;
    }
    if ff_count < 8 {
        return false;
    }
    if pos >= em.len() || em[pos] != 0x00 {
        return false;
    }
    pos += 1;
    // The remaining tail must be DigestInfo || hash.
    if em.len() - pos != digest_info.len() + message_hash.len() {
        return false;
    }
    let mut i = 0;
    while i < digest_info.len() {
        if em[pos + i] != digest_info[i] {
            return false;
        }
        i += 1;
    }
    let mut i = 0;
    while i < message_hash.len() {
        if em[pos + digest_info.len() + i] != message_hash[i] {
            return false;
        }
        i += 1;
    }
    true
}

// RSASSA-PSS (SHA-256, salt = 32) verify per RFC 8017.
pub fn rsa_pss_sha256_verify(
    modulus_be: &[u8],
    exponent_be: &[u8],
    message_hash: &[u8],
    signature_be: &[u8],
) -> bool {
    let n = BigUint::from_bytes_be(modulus_be);
    let e = BigUint::from_bytes_be(exponent_be);
    let signature = BigUint::from_bytes_be(signature_be);
    if crate::bigint::BigUint::cmp(&signature, &n) >= 0 {
        return false;
    }
    let mod_bits = n.bit_length();
    let em_bits = mod_bits - 1;
    let em_len = (em_bits + 7) / 8;
    let recovered = mod_pow(&signature, &e, &n);
    let em = recovered.to_bytes_be(em_len);
    if em.len() < 32 + 2 {
        return false;
    }
    // The top (8*emLen - emBits) bits of em[0] must be zero.
    let excess_bits = 8 * em_len - em_bits;
    if excess_bits > 0 && (em[0] >> (8 - excess_bits)) != 0 {
        return false;
    }
    if em[em_len - 1] != 0xBC {
        return false;
    }
    let db_len = em_len - 32 - 1;
    let mut db: Vec<u8> = em[..db_len].to_vec();
    let h = em[db_len..db_len + 32].to_vec();
    // dbMask = MGF1(H, db_len).
    let mut db_mask: Vec<u8> = Vec::new();
    let mut counter: u32 = 0;
    while db_mask.len() < db_len {
        let mut seed: Vec<u8> = h.clone();
        seed.push((counter >> 24) as u8);
        seed.push((counter >> 16) as u8);
        seed.push((counter >> 8) as u8);
        seed.push(counter as u8);
        let block = sha256_digest(&seed);
        let mut i = 0;
        while i < 32 {
            db_mask.push(block[i]);
            i += 1;
        }
        counter += 1;
    }
    // DB = maskedDB ^ dbMask; clear the top excess bits.
    let mut i = 0;
    while i < db_len {
        db[i] ^= db_mask[i];
        i += 1;
    }
    if excess_bits > 0 {
        db[0] &= 0xFF >> excess_bits;
    }
    // The 0x00...0x01 salt separator.
    let mut pos = 0;
    while pos < db_len && db[pos] == 0x00 {
        pos += 1;
    }
    if pos >= db_len || db[pos] != 0x01 {
        return false;
    }
    pos += 1;
    let salt = &db[pos..];
    // M' = 0x00 x 8 || mHash || salt.
    let mut m_prime: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < 8 {
        m_prime.push(0);
        i += 1;
    }
    let mut i = 0;
    while i < message_hash.len() {
        m_prime.push(message_hash[i]);
        i += 1;
    }
    let mut i = 0;
    while i < salt.len() {
        m_prime.push(salt[i]);
        i += 1;
    }
    let h_prime = sha256_digest(&m_prime);
    let mut equal = true;
    let mut i = 0;
    while i < 32 {
        if h_prime[i] != h[i] {
            equal = false;
        }
        i += 1;
    }
    equal
}

// ECDSA-P256-SHA256 verify through the curve module.
pub fn ecdsa_p256_sha256_verify(
    qx_be: &[u8],
    qy_be: &[u8],
    message_hash: &[u8],
    signature_der: &[u8],
) -> bool {
    // The signature is a DER SEQUENCE of two INTEGERs.
    let mut reader = DerReader::new(signature_der);
    let seq = match reader.read_sequence() {
        Ok(seq) => seq,
        Err(_) => return false,
    };
    let mut inner = DerReader::new(seq);
    let r = match read_integer(&mut inner) {
        Ok(r) => r,
        Err(_) => return false,
    };
    let s = match read_integer(&mut inner) {
        Ok(s) => s,
        Err(_) => return false,
    };
    p256::ecdsa_p256_sha256_verify(message_hash, &r, &s, qx_be, qy_be)
}

// The TLS-level signature algorithm ids used by CertificateVerify.
pub const ALG_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
pub const ALG_ECDSA_SECP256R1_SHA256: u16 = 0x0403;

// Verifies the CertificateVerify over the running transcript hash.
pub fn verify_certificate_verify(
    public_key: &PublicKey,
    algorithm: u16,
    transcript_hash: &[u8; 32],
    signature: &[u8],
) -> bool {
    // The signed content: 64 spaces || context || 0x00 || transcript.
    let mut content: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < 64 {
        content.push(b' ');
        i += 1;
    }
    let context = b"TLS 1.3, server CertificateVerify";
    let mut i = 0;
    while i < context.len() {
        content.push(context[i]);
        i += 1;
    }
    content.push(0);
    let mut i = 0;
    while i < transcript_hash.len() {
        content.push(transcript_hash[i]);
        i += 1;
    }
    let content_hash = sha256_digest(&content);
    match (public_key, algorithm) {
        (PublicKey::Rsa { modulus, exponent }, ALG_RSA_PSS_RSAE_SHA256) => {
            rsa_pss_sha256_verify(modulus, exponent, &content_hash, signature)
        }
        (PublicKey::EcP256 { qx, qy }, ALG_ECDSA_SECP256R1_SHA256) => {
            ecdsa_p256_sha256_verify(qx, qy, &content_hash, signature)
        }
        _ => false,
    }
}

// Verifies one certificate's signature with its issuer's public key.
pub fn verify_issuer_signature(cert: &Certificate, issuer: &Certificate) -> bool {
    let issuer_key = &issuer.public_key;
    let hash = sha256_digest(&cert.tbs);
    match cert.signature_algorithm {
        CertSignatureAlgorithm::RsaPkcs1Sha256 => match issuer_key {
            PublicKey::Rsa { modulus, exponent } => {
                rsa_pkcs1_sha256_verify(modulus, exponent, &hash, &cert.signature)
            }
            _ => false,
        },
        CertSignatureAlgorithm::EcDsaSha256 => match issuer_key {
            PublicKey::EcP256 { qx, qy } => {
                ecdsa_p256_sha256_verify(qx, qy, &hash, &cert.signature)
            }
            _ => false,
        },
        CertSignatureAlgorithm::Unsupported => false,
    }
}

// The unused-bytes_to_int re-export keeps the import list honest.
pub fn integer_from_der(bytes: &[u8]) -> BigUint {
    bytes_to_int(bytes)
}

// The hostname match: exact or a leading "*." wildcard over the
// leftmost label.
pub fn hostname_matches(names: &[String], hostname: &str) -> bool {
    let mut i = 0;
    while i < names.len() {
        let name = &names[i];
        if name == hostname {
            return true;
        }
        if name.starts_with("*.") && hostname.contains('.') {
            // The wildcard covers exactly the leftmost label.
            let suffix = &name[1..];
            let bytes = hostname.as_bytes();
            let mut first_dot = bytes.len();
            let mut j = 0;
            while j < bytes.len() {
                if bytes[j] == b'.' {
                    first_dot = j;
                    break;
                }
                j += 1;
            }
            if first_dot < bytes.len() {
                let rest = &hostname[first_dot..];
                if rest == suffix {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}
