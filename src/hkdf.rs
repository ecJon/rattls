// RFC 5869 HKDF-SHA256 on top of the ported HMAC, plus the RFC 8446
// §7.1 tls13 HKDF-Expand-Label and the key/IV derivation.

use cryptography::hmac::{hmac_sha256, HmacSha256};

// HKDF-Extract(salt, ikm): HMAC(salt, ikm) with an all-zero salt when
// absent.
pub fn extract(salt: Option<&[u8]>, ikm: &[u8]) -> [u8; 32] {
    match salt {
        Some(salt) => hmac_sha256(salt, ikm),
        None => hmac_sha256(&[0u8; 32], ikm),
    }
}

// HKDF-Expand-Label (RFC 8446 7.1): struct { uint16 length,
// opaque label<7..255> = "tls13 " + label, opaque context<0..255> }.
pub fn expand_label(secret: &[u8; 32], label: &str, context: &[u8], length: usize) -> Vec<u8> {
    let mut info: Vec<u8> = Vec::new();
    // uint16 length.
    info.push((length >> 8) as u8);
    info.push(length as u8);
    // opaque label<7..255>: uint8 length + "tls13 " prefix.
    let full_label = format!("tls13 {}", label);
    info.push(full_label.len() as u8);
    let bytes = full_label.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        info.push(bytes[i]);
        i += 1;
    }
    // opaque context<0..255>: uint8 length.
    info.push(context.len() as u8);
    let mut i = 0;
    while i < context.len() {
        info.push(context[i]);
        i += 1;
    }
    expand(secret, &info, length)
}

// HKDF-Expand: T(1..n) chained through HMAC with the info prefix.
pub fn expand(secret: &[u8; 32], info: &[u8], length: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut previous = [0u8; 32];
    let mut first = true;
    let mut remaining = length;
    while remaining > 0 {
        let mut hmac = HmacSha256::new(secret);
        if !first {
            hmac.update(&previous);
        }
        first = false;
        hmac.update(info);
        let counter = (out.len() / 32 + 1) as u8;
        hmac.update(&[counter]);
        previous = hmac.finalize();
        let take = if remaining < 32 { remaining } else { 32 };
        let mut i = 0;
        while i < take {
            out.push(previous[i]);
            i += 1;
        }
        remaining -= take;
    }
    out
}

// The TLS 1.3 secret chain: Derive-Secret(secret, label, hash).
pub fn derive_secret(secret: &[u8; 32], label: &str, transcript_hash: &[u8; 32]) -> [u8; 32] {
    let mut derived = [0u8; 32];
    let expanded = expand_label(secret, label, transcript_hash, 32);
    let mut i = 0;
    while i < 32 {
        derived[i] = expanded[i];
        i += 1;
    }
    derived
}

// The finished-key: HKDF-Expand-Label(secret, "finished", "", 32).
pub fn finished_key(secret: &[u8; 32]) -> [u8; 32] {
    let mut key = [0u8; 32];
    let expanded = expand_label(secret, "finished", &[], 32);
    let mut i = 0;
    while i < 32 {
        key[i] = expanded[i];
        i += 1;
    }
    key
}

// The finished verify_data: HMAC(finished_key, transcript_hash).
pub fn finished_verify_data(finished_key: &[u8; 32], transcript_hash: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(finished_key, transcript_hash)
}

// The key/iv pair for one direction (RFC 8446 7.3).
#[derive(Clone)]
pub struct TrafficKeys {
    // The source secret (finished-key derivation needs it).
    pub secret: [u8; 32],
    pub key: [u8; 16],
    pub iv: [u8; 12],
}

pub fn traffic_keys(secret: &[u8; 32]) -> TrafficKeys {
    let key_expanded = expand_label(secret, "key", &[], 16);
    let iv_expanded = expand_label(secret, "iv", &[], 12);
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut i = 0;
    while i < 16 {
        key[i] = key_expanded[i];
        i += 1;
    }
    let mut i = 0;
    while i < 12 {
        iv[i] = iv_expanded[i];
        i += 1;
    }
    TrafficKeys {
        secret: *secret,
        key,
        iv,
    }
}
