// NIST SP 800-38D AES-128-GCM, ported to Rattle's Rust dialect:
// GHASH over GF(2^128) with the reflected-bit convention, J0 from the
// GHASH of the IV, CTR-mode encryption with the forward cipher, and
// the 128-bit tag.

use crate::aes::Aes128;

// One GF(2^128) element as two 64-bit halves (high first, bit-reflected
// per the GCM convention where the leftmost bit is the coefficient of
// x^0).
#[derive(Clone, Copy)]
struct Gf128 {
    hi: u64,
    lo: u64,
}

fn gf_xor(a: Gf128, b: Gf128) -> Gf128 {
    Gf128 {
        hi: a.hi ^ b.hi,
        lo: a.lo ^ b.lo,
    }
}

// The GCM right-shift multiply: Z = 0; for each bit of X from the top,
// Z ^= V if bit set; V = (V >> 1) ^ R where R = 0xe1000...0 when the
// dropped bit was 1 (SP 800-38D 6.3, Algorithm 1).
fn gf_mul(x: Gf128, y: Gf128) -> Gf128 {
    let mut z = Gf128 { hi: 0, lo: 0 };
    let mut v = y;
    let mut bit_index = 0;
    while bit_index < 128 {
        // Bit (127 - bit_index) of X.
        let word = if bit_index < 64 { x.hi } else { x.lo };
        let shift = 63 - (bit_index % 64);
        if (word >> shift) & 1 != 0 {
            z = gf_xor(z, v);
        }
        let lsb = v.lo & 1;
        // V >>= 1.
        v.lo = (v.lo >> 1) | (v.hi << 63);
        v.hi >>= 1;
        if lsb == 1 {
            // V ^= R (R = 0xe1 followed by zeros: the top byte of hi).
            v.hi ^= 0xe1 << 56;
        }
        bit_index += 1;
    }
    z
}

fn block_to_gf(block: &[u8; 16]) -> Gf128 {
    let mut hi: u64 = 0;
    let mut lo: u64 = 0;
    let mut i = 0;
    while i < 8 {
        hi = (hi << 8) | block[i] as u64;
        i += 1;
    }
    let mut i = 8;
    while i < 16 {
        lo = (lo << 8) | block[i] as u64;
        i += 1;
    }
    Gf128 { hi, lo }
}

fn gf_to_block(g: Gf128) -> [u8; 16] {
    let mut block = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        block[i] = (g.hi >> (56 - 8 * i)) as u8;
        i += 1;
    }
    let mut i = 0;
    while i < 8 {
        block[8 + i] = (g.lo >> (56 - 8 * i)) as u8;
        i += 1;
    }
    block
}

fn xor_block(block: &mut [u8; 16], other: &[u8; 16]) {
    let mut i = 0;
    while i < 16 {
        block[i] ^= other[i];
        i += 1;
    }
}

fn inc32(counter: &mut [u8; 16]) {
    let mut ctr = ((counter[12] as u32) << 24)
        | ((counter[13] as u32) << 16)
        | ((counter[14] as u32) << 8)
        | (counter[15] as u32);
    ctr = ctr.wrapping_add(1);
    counter[12] = (ctr >> 24) as u8;
    counter[13] = (ctr >> 16) as u8;
    counter[14] = (ctr >> 8) as u8;
    counter[15] = ctr as u8;
}

pub struct Aes128Gcm {
    cipher: Aes128,
    // H = E(K, 0^128).
    h: Gf128,
}

impl Aes128Gcm {
    pub fn new(key: &[u8; 16]) -> Aes128Gcm {
        let cipher = Aes128::new(key);
        let h_block = cipher.encrypt_block(&[0u8; 16]);
        Aes128Gcm {
            cipher,
            h: block_to_gf(&h_block),
        }
    }

    // J0 for a 96-bit IV (the TLS case): IV || 0^31 || 1.
    fn j0(&self, iv: &[u8; 12]) -> [u8; 16] {
        let mut j = [0u8; 16];
        let mut i = 0;
        while i < 12 {
            j[i] = iv[i];
            i += 1;
        }
        j[15] = 1;
        j
    }

    // GHASH over the padded AAD || ciphertext with the length block.
    // Y starts at zero (J0 only enters through the tag mask).
    fn ghash(&self, j0: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
        let _ = j0;
        let mut y = Gf128 { hi: 0, lo: 0 };
        // AAD in 16-byte blocks, zero-padded.
        let mut i = 0;
        while i < aad.len() {
            let mut block = [0u8; 16];
            let take = if aad.len() - i < 16 { aad.len() - i } else { 16 };
            let mut j = 0;
            while j < take {
                block[j] = aad[i + j];
                j += 1;
            }
            y = gf_mul(gf_xor(y, block_to_gf(&block)), self.h);
            i += 16;
        }
        let mut i = 0;
        while i < ciphertext.len() {
            let mut block = [0u8; 16];
            let take = if ciphertext.len() - i < 16 { ciphertext.len() - i } else { 16 };
            let mut j = 0;
            while j < take {
                block[j] = ciphertext[i + j];
                j += 1;
            }
            y = gf_mul(gf_xor(y, block_to_gf(&block)), self.h);
            i += 16;
        }
        // The length block: 64-bit AAD bit-length || 64-C bit-length.
        let mut length_block = [0u8; 16];
        let aad_bits = (aad.len() as u64) * 8;
        let ct_bits = (ciphertext.len() as u64) * 8;
        let mut i = 0;
        while i < 8 {
            length_block[i] = (aad_bits >> (56 - 8 * i)) as u8;
            length_block[8 + i] = (ct_bits >> (56 - 8 * i)) as u8;
            i += 1;
        }
        y = gf_mul(gf_xor(y, block_to_gf(&length_block)), self.h);
        gf_to_block(y)
    }

    // Encrypts plaintext under the 96-bit IV with AAD; returns
    // (ciphertext, tag).
    pub fn encrypt(&self, iv: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> (Vec<u8>, [u8; 16]) {
        let j0 = self.j0(iv);
        // The tag mask E(K, J0).
        let mask = self.cipher.encrypt_block(&j0);
        // CTR keystream starting at inc32(J0).
        let mut counter = j0;
        inc32(&mut counter);
        let mut ciphertext: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < plaintext.len() {
            let keystream = self.cipher.encrypt_block(&counter);
            let take = if plaintext.len() - i < 16 { plaintext.len() - i } else { 16 };
            let mut j = 0;
            while j < take {
                ciphertext.push(plaintext[i + j] ^ keystream[j]);
                j += 1;
            }
            inc32(&mut counter);
            i += 16;
        }
        let ghash = self.ghash(&j0, aad, &ciphertext);
        let mut tag = ghash;
        xor_block(&mut tag, &mask);
        (ciphertext, tag)
    }

    // Decrypts and verifies; returns None when the tag mismatches.
    pub fn decrypt(&self, iv: &[u8; 12], aad: &[u8], ciphertext: &[u8], tag: &[u8; 16]) -> Option<Vec<u8>> {
        let j0 = self.j0(iv);
        let mask = self.cipher.encrypt_block(&j0);
        let ghash = self.ghash(&j0, aad, ciphertext);
        let mut expected = ghash;
        xor_block(&mut expected, &mask);
        // Constant-time-ish compare.
        let mut diff = 0u8;
        let mut i = 0;
        while i < 16 {
            diff |= expected[i] ^ tag[i];
            i += 1;
        }
        if diff != 0 {
            return None;
        }
        let mut counter = j0;
        inc32(&mut counter);
        let mut plaintext: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < ciphertext.len() {
            let keystream = self.cipher.encrypt_block(&counter);
            let take = if ciphertext.len() - i < 16 { ciphertext.len() - i } else { 16 };
            let mut j = 0;
            while j < take {
                plaintext.push(ciphertext[i + j] ^ keystream[j]);
                j += 1;
            }
            inc32(&mut counter);
            i += 16;
        }
        Some(plaintext)
    }
}
