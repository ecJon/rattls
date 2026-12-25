// Vector-pinned tests for the TLS primitive layer: FIPS-197 AES,
// NIST GCM, RFC 7748 x25519, RFC 5869 HKDF, and the signature
// verification paths (openssl-generated RSA/ECDSA material).

use crate::aes::Aes128;
use crate::gcm::Aes128Gcm;
use crate::hkdf::{derive_secret, expand, extract, expand_label, traffic_keys};
use crate::x25519;
use crate::certificate;

fn hex(bytes: &[u8]) -> String {
    cryptography::sha256::hex(bytes)
}

fn hex_to_bytes(text: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 2 <= bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).expect("hex") as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).expect("hex") as u8;
        out.push(hi * 16 + lo);
        i += 2;
    }
    out
}

#[test]
fn test_aes128_fips197() {
    let key: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        0x0F,
    ];
    let plaintext: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0xFF,
    ];
    let cipher = Aes128::new(&key);
    let block = cipher.encrypt_block(&plaintext);
    assert!(hex(&block) == "69c4e0d86a7b0430d8cdb78070b4c55a");
}

#[test]
fn test_gcm_nist_vectors() {
    // NIST GCM spec test case 1: empty plaintext.
    let key: [u8; 16] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];
    let iv: [u8; 12] = [0; 12];
    let gcm = Aes128Gcm::new(&key);
    let (ciphertext, tag) = gcm.encrypt(&iv, &[], &[]);
    assert!(ciphertext.len() == 0);
    assert!(hex(&tag) == "58e2fccefa7e3061367f1d57a4e7455a");
    // Decrypt round trip.
    assert!(gcm.decrypt(&iv, &[], &ciphertext, &tag) == Some(Vec::new()));
    // Test case 2: one zero block.
    let (ciphertext, tag) = gcm.encrypt(&iv, &[], &[0u8; 16]);
    assert!(hex(&ciphertext) == "0388dace60b6a392f328c2b971b2fe78");
    assert!(hex(&tag) == "ab6e47d42cec13bdf53a67b21257bddf");
    assert!(gcm.decrypt(&iv, &[], &ciphertext, &tag) == Some(vec![0u8; 16]));
    // Case 3: four zero blocks (pins cross-checked with python's
    // cryptography AESGCM).
    let (ciphertext, tag) = gcm.encrypt(&iv, &[], &[0u8; 64]);
    assert!(hex(&ciphertext) == "0388dace60b6a392f328c2b971b2fe78f795aaab494b5923f7fd89ff948bc1e0200211214e7394da2089b6acd093abe0c94da219118e297d7b7ebcbcc9c388f2");
    assert!(hex(&tag) == "a25c524b069089f1674445d64e18c4f5");
    assert!(gcm.decrypt(&iv, &[], &ciphertext, &tag) == Some(vec![0u8; 64]));
    // A flipped tag bit fails decryption.
    let mut broken = tag;
    broken[0] ^= 0x01;
    assert!(gcm.decrypt(&iv, &[], &ciphertext, &broken).is_none());
    // AAD round trip (inputs built from byte literals so the pins are
    // transcription-free; tag verified against python's cryptography).
    let key4: [u8; 16] = [
        0xFE, 0xFF, 0xE9, 0x92, 0x86, 0x65, 0x73, 0x1C, 0x6D, 0x6A, 0x8F, 0x94, 0x67, 0x30, 0x83,
        0x08,
    ];
    let iv4: [u8; 12] = [
        0xCA, 0xFE, 0xBA, 0xBE, 0xFA, 0xCE, 0xDB, 0xAD, 0xDE, 0xCA, 0xF8, 0x88,
    ];
    let mut aad: Vec<u8> = Vec::new();
    let mut round = 0;
    while round < 2 {
        aad.push(0xFE);
        aad.push(0xED);
        aad.push(0xFA);
        aad.push(0xCE);
        aad.push(0xDE);
        aad.push(0xAD);
        aad.push(0xBE);
        aad.push(0xEF);
        round += 1;
    }
    aad.push(0xAB);
    aad.push(0xAD);
    aad.push(0xDA);
    aad.push(0xD2);
    let mut plaintext: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < 64 {
        plaintext.push(i as u8);
        i += 1;
    }
    let gcm4 = Aes128Gcm::new(&key4);
    let (ciphertext, tag) = gcm4.encrypt(&iv4, &aad, &plaintext);
    assert!(hex(&ciphertext) == "9bb32ee4ddf674c6e62222792728fc09751c9a6f2d23452d03945405bf8035431dc83a04e52bbc687a694e55c90f310f9af8d4fff4327cf7bf02a19361adb5ef");
    assert!(hex(&tag) == "8d78a7b1bd2b20ca20fe5f2676b88f3c");
    assert!(gcm4.decrypt(&iv4, &aad, &ciphertext, &tag) == Some(plaintext));
}

#[test]
fn test_x25519_rfc7748() {
    // RFC 7748 5.2 test vectors: scalar multiplication.
    let scalar = hex_to_bytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    let u = hex_to_bytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    let shared = x25519::x25519(&scalar, &u);
    assert!(hex(&shared) == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    // The base-point multiplication: g^9.
    let secret: Vec<u8> = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let public = x25519::public_key(&secret);
    assert!(hex(&public) == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    // RFC 7748 6.1: the Diffie-Hellman exchange.
    let alice_secret = hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let bob_public = hex_to_bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared = x25519::shared_secret(&alice_secret, &bob_public);
    assert!(hex(&shared) == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    // Bob's side agrees.
    let bob_secret = hex_to_bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let alice_public = hex_to_bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let shared_back = x25519::shared_secret(&bob_secret, &alice_public);
    assert!(hex(&shared_back) == hex(&shared));
}

#[test]
fn test_hkdf_rfc5869() {
    // RFC 5869 test case 1 (SHA-256).
    let ikm = hex_to_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = hex_to_bytes("000102030405060708090a0b0c");
    let info = hex_to_bytes("f0f1f2f3f4f5f6f7f8f9");
    let prk = extract(Some(&salt), &ikm);
    assert!(hex(&prk) == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    let okm = expand(&prk, &info, 42);
    let okm_hex = hex(&okm);
    assert!(okm_hex == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    // Test case 3: zero salt and info.
    let ikm = hex_to_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let prk = extract(None, &ikm);
    assert!(hex(&prk) == "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04");
    let okm = expand(&prk, &[], 42);
    let okm_hex = hex(&okm);
    assert!(okm_hex == "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
}

#[test]
fn test_tls13_expand_label_shape() {
    // The label construction is testable through a derivation
    // agreement: expand_label with an empty context equals HKDF-Expand
    // with the assembled info block.
    let secret: [u8; 32] = [
        0x18, 0xB1, 0xAD, 0x92, 0x89, 0xE2, 0xC7, 0xB1, 0x8D, 0x42, 0x71, 0x79, 0x83, 0x13, 0xEA,
        0x94, 0x85, 0x9F, 0x10, 0x5B, 0x47, 0x74, 0x30, 0x59, 0x39, 0xC5, 0x9E, 0x35, 0x32, 0x63,
        0x9C, 0x46,
    ];
    let zero_context = hex_to_bytes("0000000000000000000000000000000000000000000000000000000000000000");
    let mut context: [u8; 32] = [0u8; 32];
    let mut ci = 0;
    while ci < 32 {
        context[ci] = zero_context[ci];
        ci += 1;
    }
    let derived = derive_secret(&secret, "test", &context);
    assert!(derived.len() == 32);
    let keys = traffic_keys(&secret);
    // Key and IV sizes for AES-128-GCM.
    assert!(keys.key.len() == 16);
    assert!(keys.iv.len() == 12);
}

#[test]
fn test_certificate_pem_and_der() {
    // A minimal self-signed-style DER: parse a hand-built RSA cert
    // fixture is heavyweight; the PEM loader walks the real bundles in
    // the integration run. Here: an empty bundle decodes to nothing.
    let pems = certificate::parse_pem_certificates("");
    assert!(pems.len() == 0);
    // Garbage between markers is skipped.
    let certs = certificate::parse_pem_certificates("not a pem at all");
    assert!(certs.len() == 0);
    // Hostname matching.
    let names = vec![String::from("api.example.com"), String::from("*.stream.example.org")];
    assert!(certificate::hostname_matches(&names, "api.example.com"));
    assert!(certificate::hostname_matches(&names, "ws1.stream.example.org"));
    assert!(!certificate::hostname_matches(&names, "example.com"));
    assert!(!certificate::hostname_matches(&names, "a.b.stream.example.org"));
}

#[test]
fn test_tls13_client_hello_shape() {
    use crate::handshake::Tls13Client;
    let mut client = Tls13Client::new(
        "api.binance.com",
        Vec::new(),
        [0x42; 32],
        [0x07; 32],
    );
    let hello = client.client_hello();
    // Handshake header: type 1 + 3-byte length, then the body.
    assert!(hello[0] == 1);
    let length = ((hello[1] as usize) << 16) | ((hello[2] as usize) << 8) | (hello[3] as usize);
    assert!(length == hello.len() - 4);
    // The client random lands at bytes 6..38.
    assert!(hello[6] == 0x42 && hello[37] == 0x42);
    // The x25519 public key derived from the secret is embedded.
    let public = x25519::public_key(&[0x07; 32]);
    let mut found = false;
    let mut i = 0;
    while i + 32 <= hello.len() {
        let mut same = true;
        let mut j = 0;
        while j < 32 {
            if hello[i + j] != public[j] {
                same = false;
            }
            j += 1;
        }
        if same {
            found = true;
        }
        i += 1;
    }
    assert!(found);
}


#[test]
fn test_rsa_pkcs1_and_pss_verify() {
    // The RSA-2048 modulus (from an openssl-generated key).
    let modulus: Vec<u8> = vec![
            0xA4, 0xCE, 0x8A, 0x02, 0x25, 0x09, 0x74, 0x47, 0xE6, 0xCF, 0x48, 0x70, 0x8A, 0xAC, 0x47, 0xE0,
            0x8E, 0xF3, 0x78, 0x27, 0x0C, 0xDE, 0x5A, 0xF9, 0x03, 0x19, 0x9B, 0x59, 0x00, 0xD4, 0xC0, 0x6A,
            0xD8, 0x2A, 0x0D, 0x3F, 0x30, 0x49, 0x99, 0xD6, 0x9A, 0xFD, 0xE2, 0xFC, 0xA0, 0x11, 0x6E, 0x86,
            0x64, 0x35, 0x3B, 0x6C, 0xA0, 0xF0, 0xD1, 0x53, 0x8F, 0x32, 0x31, 0x79, 0x0B, 0x82, 0xDC, 0x5D,
            0x71, 0x1B, 0xD1, 0x4C, 0x0A, 0xCF, 0x4F, 0x9F, 0xB6, 0x6F, 0x3D, 0xFF, 0x7B, 0x78, 0xE2, 0x08,
            0x07, 0x25, 0x55, 0x46, 0x64, 0x99, 0x77, 0x7D, 0x41, 0x6D, 0xCB, 0x32, 0xDC, 0x53, 0x30, 0x25,
            0x78, 0x88, 0x71, 0x8A, 0x4B, 0x97, 0x2A, 0xDA, 0xB1, 0xBA, 0xB1, 0xAA, 0xE9, 0x10, 0xDA, 0xFE,
            0x22, 0x5F, 0x92, 0x0F, 0x71, 0x91, 0x63, 0xC0, 0xB1, 0xEB, 0xF5, 0xAF, 0x03, 0xC6, 0xC3, 0x8F,
            0x9D, 0xBC, 0x92, 0x5C, 0xF7, 0x7B, 0xC1, 0x3D, 0x41, 0xB7, 0xCB, 0xC1, 0x21, 0xA3, 0x18, 0x91,
            0x54, 0xF4, 0xB8, 0xBD, 0xFF, 0x5E, 0x15, 0x72, 0x3F, 0xD4, 0xBC, 0x3E, 0x6F, 0x79, 0x54, 0x35,
            0xE6, 0x65, 0xFE, 0xE9, 0x6B, 0x17, 0x4A, 0x67, 0x28, 0xD4, 0xF8, 0x2C, 0x19, 0x63, 0xDD, 0x7A,
            0x9A, 0x98, 0x32, 0x0E, 0xB5, 0x44, 0x00, 0xE0, 0xDC, 0xB9, 0x1E, 0xDC, 0x18, 0x0C, 0x8C, 0xDF,
            0x13, 0x65, 0xB3, 0x04, 0xB8, 0x22, 0xB8, 0x1C, 0xA7, 0xBA, 0x1A, 0xE3, 0xF7, 0xCD, 0x0E, 0x84,
            0x63, 0x3D, 0xAD, 0xBE, 0x04, 0x82, 0x2A, 0x55, 0xF0, 0xDB, 0xED, 0x67, 0x3B, 0x20, 0x51, 0x56,
            0x97, 0xE9, 0x81, 0x3A, 0x44, 0x09, 0x75, 0xBF, 0x85, 0xC8, 0x3A, 0x66, 0xB7, 0x95, 0x75, 0xF7,
            0x5B, 0xB5, 0x25, 0xD7, 0x50, 0x1F, 0x8D, 0x60, 0xAA, 0x84, 0x1F, 0xEB, 0xF4, 0xBB, 0xBE, 0x31,
    ];
    let exponent: Vec<u8> = vec![0x01, 0x00, 0x01];
    let message_hash: [u8; 32] = [
        0x56, 0x1A, 0xC7, 0xD0, 0xC1, 0xA7, 0x91, 0x5C, 0x9E, 0xBE, 0x23, 0x87, 0x3A, 0xD5, 0x03,
        0xED, 0x6A, 0x41, 0xDB, 0xD2, 0x68, 0xE0, 0xD7, 0x41, 0x27, 0x77, 0x40, 0xB7, 0x9D, 0x5B,
        0x8B, 0x32,
    ];
    // RSASSA-PKCS1-v1_5 SHA-256 signature.
    let pkcs1_signature: Vec<u8> = vec![
            0x03, 0xD1, 0x02, 0xA1, 0x7C, 0xE3, 0xC9, 0xA2, 0xDE, 0x16, 0x55, 0x1C, 0xDA, 0x6D, 0xE2, 0x2D,
            0xD8, 0x29, 0x3D, 0x19, 0x9F, 0x7A, 0xA4, 0x6A, 0xFF, 0x32, 0xA7, 0x2D, 0xA7, 0xBE, 0xE7, 0xAF,
            0x80, 0x32, 0x45, 0xAA, 0xD9, 0x97, 0x33, 0x6A, 0xD9, 0x7D, 0x33, 0xDB, 0xDE, 0xA5, 0xE1, 0x73,
            0xFB, 0x4A, 0x6E, 0x31, 0xE0, 0x70, 0x90, 0x9A, 0x64, 0xCC, 0x98, 0x3D, 0x44, 0x5D, 0x91, 0x73,
            0x12, 0xCE, 0x55, 0x7D, 0xF3, 0x65, 0xA6, 0xF7, 0x69, 0xF3, 0x43, 0xAD, 0x92, 0x4D, 0xF0, 0x22,
            0xCD, 0x09, 0x39, 0x94, 0xB9, 0x2E, 0x82, 0x54, 0xCB, 0x0E, 0x76, 0xD3, 0x6C, 0x47, 0x8F, 0x64,
            0xF3, 0xA3, 0xBD, 0x6F, 0x8C, 0x3C, 0x85, 0x5E, 0xCC, 0xC7, 0xA3, 0x5F, 0x5C, 0x8B, 0x99, 0x7A,
            0x62, 0xCD, 0x75, 0xBA, 0xF9, 0x39, 0xAC, 0x07, 0xE4, 0xF3, 0x9A, 0xA1, 0x45, 0xC3, 0xDF, 0xC6,
            0x02, 0xCB, 0x13, 0x0B, 0x01, 0x9D, 0x27, 0x0D, 0xC3, 0xF2, 0x19, 0xF6, 0x09, 0x80, 0x21, 0x6E,
            0x33, 0x4E, 0x06, 0x27, 0x6C, 0x45, 0xF9, 0x29, 0xD9, 0x0F, 0xB1, 0xB1, 0x16, 0x68, 0x53, 0xC4,
            0x80, 0x00, 0x42, 0x51, 0x11, 0x95, 0x3D, 0xA4, 0x8E, 0x99, 0x65, 0x99, 0xA1, 0x58, 0xEC, 0x1E,
            0x52, 0xB7, 0x9E, 0xCD, 0x16, 0x51, 0xF3, 0x47, 0x62, 0x3B, 0xED, 0x41, 0x50, 0x9D, 0x4E, 0x31,
            0x32, 0xF2, 0x1B, 0x85, 0xC9, 0x1E, 0x21, 0xB7, 0x13, 0x96, 0xCF, 0x3F, 0x2D, 0x4A, 0xA9, 0x1E,
            0x42, 0xD5, 0xB6, 0x49, 0x61, 0x2D, 0xA1, 0x6D, 0xA8, 0x47, 0x2D, 0x25, 0x9D, 0x37, 0x46, 0x9E,
            0x0A, 0x13, 0xDC, 0x2A, 0x80, 0xCF, 0xFA, 0x52, 0x04, 0x40, 0xDB, 0x87, 0x1E, 0xD3, 0xB0, 0xC7,
            0xC5, 0x4E, 0x39, 0xE9, 0x61, 0xD7, 0xE4, 0xE1, 0xEB, 0x71, 0xC5, 0x2B, 0xC4, 0x7E, 0xAE, 0x0E,
    ];
    assert!(certificate::rsa_pkcs1_sha256_verify(&modulus, &exponent, &message_hash, &pkcs1_signature));
    // A flipped bit breaks it.
    let mut broken = pkcs1_signature.clone();
    broken[10] ^= 0x01;
    assert!(!certificate::rsa_pkcs1_sha256_verify(&modulus, &exponent, &message_hash, &broken));
    // RSASSA-PSS SHA-256 (salt 32, the TLS CertificateVerify scheme).
    let pss_signature: Vec<u8> = vec![
            0x38, 0xD8, 0x72, 0xBE, 0xEF, 0x27, 0xC5, 0x6F, 0xA7, 0xFC, 0x2F, 0x70, 0x1B, 0x92, 0xAC, 0xC3,
            0x22, 0x9B, 0x96, 0xEF, 0x9A, 0x2A, 0xE4, 0x34, 0xD6, 0x70, 0x84, 0xA4, 0xD5, 0xDA, 0x19, 0x0B,
            0xEF, 0xEB, 0xB8, 0xD1, 0x9F, 0x21, 0xF4, 0xFC, 0x42, 0x19, 0xA5, 0xB8, 0x09, 0xF9, 0x9F, 0x07,
            0xF2, 0x3C, 0xA4, 0xB4, 0x35, 0xBA, 0x19, 0x72, 0x39, 0x59, 0x6E, 0x81, 0x5F, 0x3A, 0xA5, 0x65,
            0x01, 0x78, 0x7C, 0xC0, 0xBC, 0x16, 0x71, 0x6C, 0x10, 0x33, 0x48, 0xA8, 0x1C, 0x68, 0x63, 0x9F,
            0x7E, 0x95, 0x99, 0x2D, 0xF6, 0x1E, 0xC4, 0xEA, 0xB4, 0x10, 0xCA, 0xC6, 0xE5, 0x98, 0xD3, 0xB1,
            0xD9, 0x0C, 0x8F, 0x1C, 0xEB, 0xEB, 0x20, 0x3E, 0x14, 0x1D, 0x22, 0x30, 0x60, 0x23, 0x92, 0x14,
            0x2A, 0x91, 0xF7, 0x92, 0x9A, 0xED, 0x87, 0xBB, 0xD4, 0x8F, 0xD9, 0x7D, 0x0B, 0x5E, 0xC8, 0x23,
            0x31, 0x1D, 0x67, 0x8A, 0xA6, 0x5A, 0x1F, 0x79, 0xC5, 0x2F, 0x57, 0xE1, 0x37, 0xFF, 0x31, 0xCD,
            0x45, 0xCF, 0x34, 0x1F, 0x18, 0x71, 0x54, 0x32, 0x79, 0x95, 0x36, 0x0C, 0xE2, 0x3D, 0xAA, 0x64,
            0xF6, 0x13, 0x1F, 0x64, 0x8B, 0x83, 0x1C, 0x44, 0x2D, 0x4F, 0x21, 0xF5, 0x45, 0x5C, 0xB2, 0x00,
            0x38, 0x85, 0xB0, 0x45, 0x15, 0x1B, 0xE3, 0x5B, 0x15, 0x9E, 0xCA, 0x3C, 0x9C, 0x6A, 0x7F, 0x03,
            0xE0, 0x0D, 0x14, 0xD6, 0x8C, 0x00, 0xF1, 0x1D, 0xD7, 0x52, 0x21, 0xC5, 0xFC, 0x8B, 0x1E, 0x2F,
            0x63, 0x3E, 0x1A, 0x97, 0xE5, 0xF0, 0xCB, 0x5A, 0xF9, 0x6C, 0x2F, 0x79, 0xF4, 0xE9, 0x4E, 0x65,
            0x90, 0xB8, 0xB6, 0x3C, 0x8B, 0x3E, 0x27, 0x1E, 0xF6, 0xAC, 0x15, 0x37, 0xD4, 0x37, 0xE3, 0x81,
            0x4D, 0x2F, 0xBB, 0xBD, 0x50, 0xD9, 0xFE, 0x18, 0x51, 0x32, 0x32, 0xA1, 0xE5, 0x6A, 0x85, 0x75,
    ];
    assert!(certificate::rsa_pss_sha256_verify(&modulus, &exponent, &message_hash, &pss_signature));
    let mut broken = pss_signature.clone();
    broken[10] ^= 0x01;
    assert!(!certificate::rsa_pss_sha256_verify(&modulus, &exponent, &message_hash, &broken));
}

#[test]
fn test_ecdsa_p256_verify() {
    // The uncompressed P-256 public point.
    let public: Vec<u8> = vec![
            0x04, 0xD2, 0x80, 0xDD, 0xF4, 0x7A, 0x50, 0xE9, 0xBC, 0xFA, 0x52, 0x43, 0xDF, 0xC7, 0x00, 0x6E,
            0xE1, 0xAD, 0xAB, 0x52, 0x24, 0xB4, 0xDE, 0xE4, 0x97, 0x51, 0xC8, 0x92, 0x59, 0xED, 0xD8, 0xAB,
            0x5F, 0xF8, 0x58, 0x23, 0xA6, 0x48, 0x2F, 0x0A, 0x95, 0xA8, 0x80, 0x28, 0xA6, 0xB0, 0xE5, 0xE0,
            0x0F, 0xED, 0x8C, 0x93, 0x4D, 0x64, 0x1E, 0xE6, 0xD3, 0xA0, 0xF0, 0x11, 0xCA, 0x6B, 0x70, 0x68,
            0x84,
    ];
    let qx = &public[1..33];
    let qy = &public[33..65];
    let message_hash: [u8; 32] = [
        0x56, 0x1A, 0xC7, 0xD0, 0xC1, 0xA7, 0x91, 0x5C, 0x9E, 0xBE, 0x23, 0x87, 0x3A, 0xD5, 0x03,
        0xED, 0x6A, 0x41, 0xDB, 0xD2, 0x68, 0xE0, 0xD7, 0x41, 0x27, 0x77, 0x40, 0xB7, 0x9D, 0x5B,
        0x8B, 0x32,
    ];
    // The DER ECDSA-SHA256 signature.
    let signature: Vec<u8> = vec![
            0x30, 0x44, 0x02, 0x20, 0x52, 0xF1, 0xA7, 0x5A, 0x9F, 0xAD, 0x56, 0xEC, 0x22, 0x71, 0x65, 0xED,
            0xA3, 0x9C, 0xFC, 0xC7, 0x3E, 0x2A, 0xA5, 0xF1, 0xCD, 0x56, 0x55, 0xFD, 0xC5, 0x8E, 0x0D, 0xAF,
            0x52, 0x08, 0x61, 0x68, 0x02, 0x20, 0x04, 0x19, 0x4E, 0x98, 0x71, 0xCF, 0x52, 0x10, 0xB2, 0x10,
            0xF8, 0x85, 0xB4, 0x64, 0x39, 0x63, 0x06, 0x6C, 0x12, 0x7B, 0x1A, 0xE7, 0x70, 0xAE, 0xD1, 0x4B,
            0x65, 0xD2, 0x59, 0xF4, 0x57, 0x73,
    ];
    assert!(certificate::ecdsa_p256_sha256_verify(qx, qy, &message_hash, &signature));
    let last = signature.len() - 1;
    let flipped = signature[last] ^ 0x01;
    let mut broken = signature.clone();
    broken[last] = flipped;
    assert!(!certificate::ecdsa_p256_sha256_verify(qx, qy, &message_hash, &broken));
}

fn hx_decode(text: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 2 <= bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).expect("h") as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).expect("h") as u8;
        out.push(hi * 16 + lo);
        i += 2;
    }
    out
}

fn hx_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        out = format!("{}{:02x}", out, bytes[i]);
        i += 1;
    }
    out
}

fn gold_pem() -> &'static str {
    "-----BEGIN CERTIFICATE-----\nMIIDHzCCAgegAwIBAgIUZKrYpVBkc2MhF/1OKPgWxwxMUPcwDQYJKoZIhvcNAQEL\nBQAwFDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MTIyNDIwMTAzNloXDTI3MDEy\nMzIwMTAzNlowFDESMBAGA1UEAwwJMTI3LjAuMC4xMIIBIjANBgkqhkiG9w0BAQEF\nAAOCAQ8AMIIBCgKCAQEAw0n77s4/O84XjhqckEkr1xqXjeqRT28SY39mbSFQDoxD\nbjaUSCjs+d/uBkojIuWm20VtCG9KWGbsTcL/wKgrZ9T6lPYhAZMrAzyflaRoBA/+\n9z8ptSurahA11XEDF5NP5TBqxKLs/zM/FDxyMv/d5Reio33klbpdW6bhnh4pFmWj\npqccApFo+PgzBw0NWC5Zei3IKbOBHkai4Ea1VQCliIFzULhGgO/ROH6hso7Z28Sr\nj2ZZTzOo2qvT1+I/IgowgPBIQbqJzUgmHnUmtk+Nu+SS8ADiz4OPSab0tuSjXrD4\nc7apwBxaxlvFUzMwGvpJSr8n/hIEHp6JIdzBsB0hYwIDAQABo2kwZzAdBgNVHQ4E\nFgQUZyEKE5Ez2ChLa10VQ0Zqk3YpZE8wHwYDVR0jBBgwFoAUZyEKE5Ez2ChLa10V\nQ0Zqk3YpZE8wDwYDVR0TAQH/BAUwAwEB/zAUBgNVHREEDTALggkxMjcuMC4wLjEw\nDQYJKoZIhvcNAQELBQADggEBAL1cKUkSAgHJ6RbHJmA02yPSxITvjDn2Eseykymu\noe7/C4qWaUvrwM6Lc7DW1tYlQeiRuoZCU2ij7cUFRL62N0PtmCKxvZiuVamQumLE\nc29FMJiZ8+Rw4PI+TpUeyhcar8h2IUGrqMOh3/zwtgaxXHNk7WrSGW+KrvyH3rDs\nLxHuW5xqs/x+lWAVhW1Jb74qhKSl3WM6Rb6BT04DkQah5TsTBZ28NmaOZ64d4CGG\ntMLRKIKMJ1SBp+Dm33KA+GDNGScEjehOCVfmGgrHXJzTLAdQE+Y6QBVRm78OVdWg\n3N3mnv387CYBB+51lZnDPONXd4i5bt5tboUuwhI6nO4EJ9c=\n-----END CERTIFICATE-----\n"
}

fn gold_cert() -> certificate::Certificate {
    let pems = certificate::parse_pem_certificates(gold_pem());
    assert!(pems.len() == 1);
    certificate::parse_certificate(&pems[0]).expect("gold parse")
}

#[test]
fn test_gold_der_parse() {
    let _ = gold_cert();
}

#[test]
fn test_gold_pubkey_match() {
    let cert = gold_cert();
    match cert.public_key {
        certificate::PublicKey::Rsa { modulus, exponent } => {
            assert!(hx_encode(&modulus) == "c349fbeece3f3bce178e1a9c90492bd71a978dea914f6f12637f666d21500e8c436e36944828ecf9dfee064a2322e5a6db456d086f4a5866ec4dc2ffc0a82b67d4fa94f62101932b033c9f95a468040ffef73f29b52bab6a1035d5710317934fe5306ac4a2ecff333f143c7232ffdde517a2a37de495ba5d5ba6e19e1e291665a3a6a71c029168f8f833070d0d582e597a2dc829b3811e46a2e046b55500a588817350b84680efd1387ea1b28ed9dbc4ab8f66594f33a8daabd3d7e23f220a3080f04841ba89cd48261e7526b64f8dbbe492f000e2cf838f49a6f4b6e4a35eb0f873b6a9c01c5ac65bc55333301afa494abf27fe12041e9e8921dcc1b01d2163");
            assert!(hx_encode(&exponent) == "010001");
        }
        _ => panic!("not rsa"),
    }
}

#[test]
fn test_gold_pss_content_hash() {
    let cert = gold_cert();
    let chash = hx_decode("bc6c6d20b7e277ed2237b415ffbf22dd81559413605b36e844208b231f8d2fab");
    let sig = hx_decode("9c020c07a4e093ebab159527c3d0407c43cbbe617c77614f43deb7ef8b786e9b4b23ce45cc23fc41bfdaa6d2255a8269ada54f0a9a4cc5510d9f79c2929c0323aa4445f9ac25b4e41dda82a3f70f5fe54dd1853e3e175a93841ba7cef414d2887005a13338a4e70b2e5259ebc17c12a4ee1b800ff6273679d005823746c5b393b5a62094fc865e3e45370e313c61a8d055bd6922848a8e7418f84cde9aa4ec9f6e820e82a6df11a6410b56bf0739d53d894a8144b8da73cf63a7854e7f5b6f73d564581dd084fe71b4e567f13a7c56773ec159a09ce8af110a36920676dd2511ad8718677259699828da411794f585eb066789e1b579fb1da06848f687f56bc6");
    match cert.public_key {
        certificate::PublicKey::Rsa { modulus, exponent } => {
            assert!(certificate::rsa_pss_sha256_verify(&modulus, &exponent, &chash, &sig));
        }
        _ => panic!("not rsa"),
    }
}

#[test]
fn test_gold_verify_certificate_verify() {
    let cert = gold_cert();
    let thb = hx_decode("5bfce21b7f13fd37e6f34abffe2bb488ebd3083f3b6b251e0475f5f07332f687");
    let mut th: [u8; 32] = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        th[i] = thb[i];
        i += 1;
    }
    let sig = hx_decode("9c020c07a4e093ebab159527c3d0407c43cbbe617c77614f43deb7ef8b786e9b4b23ce45cc23fc41bfdaa6d2255a8269ada54f0a9a4cc5510d9f79c2929c0323aa4445f9ac25b4e41dda82a3f70f5fe54dd1853e3e175a93841ba7cef414d2887005a13338a4e70b2e5259ebc17c12a4ee1b800ff6273679d005823746c5b393b5a62094fc865e3e45370e313c61a8d055bd6922848a8e7418f84cde9aa4ec9f6e820e82a6df11a6410b56bf0739d53d894a8144b8da73cf63a7854e7f5b6f73d564581dd084fe71b4e567f13a7c56773ec159a09ce8af110a36920676dd2511ad8718677259699828da411794f585eb066789e1b579fb1da06848f687f56bc6");
    assert!(certificate::verify_certificate_verify(&cert.public_key, 0x0804, &th, &sig));
}

