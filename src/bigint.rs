// The big-integer core for RSA signature verification, ported to
// Rattle's Rust dialect: little-endian u32 limbs, schoolbook multiply,
// bit-shift divide, and square-and-multiply modular exponentiation.
//
// Correctness over speed: a certificate verification performs a
// handful of modexps (e = 65537), so the simple algorithms carry.

// A non-negative big integer, little-endian u32 limbs, no trailing
// zero limbs.
#[derive(Clone, Debug, PartialEq)]
pub struct BigUint {
    limbs: Vec<u32>,
}

pub fn normalize(mut limbs: Vec<u32>) -> BigUint {
    while limbs.len() > 1 && limbs[limbs.len() - 1] == 0 {
        limbs.pop();
    }
    if limbs.len() == 0 {
        limbs.push(0);
    }
    BigUint { limbs }
}

impl BigUint {
    pub fn zero() -> BigUint {
        BigUint { limbs: vec![0] }
    }

    pub fn one() -> BigUint {
        BigUint { limbs: vec![1] }
    }

    // From big-endian bytes (DER/RSA wire order).
    pub fn from_bytes_be(bytes: &[u8]) -> BigUint {
        // 4 raw bytes per limb, little-endian limbs from the tail.
        let mut limbs: Vec<u32> = Vec::new();
        let mut end = bytes.len();
        while end > 0 {
            let start = if end >= 4 { end - 4 } else { 0 };
            let mut value: u32 = 0;
            let mut i = start;
            while i < end {
                value = (value << 8) | bytes[i] as u32;
                i += 1;
            }
            limbs.push(value);
            end = start;
        }
        normalize(limbs)
    }

    // To big-endian bytes of an exact length (left-padded with zeros).
    pub fn to_bytes_be(&self, length: usize) -> Vec<u8> {
        // Limbs are little-endian internally; walk them high to low,
        // emitting each as 4 big-endian bytes.
        let mut out: Vec<u8> = Vec::new();
        let mut i = self.limbs.len();
        while i > 0 {
            i -= 1;
            let word = self.limbs[i];
            out.push((word >> 24) as u8);
            out.push(((word >> 16) & 0xFF) as u8);
            out.push(((word >> 8) & 0xFF) as u8);
            out.push((word & 0xFF) as u8);
        }
        while out.len() > 1 && out[0] == 0 {
            out.remove(0);
        }
        while out.len() < length {
            out.insert(0, 0);
        }
        out
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.len() == 1 && self.limbs[0] == 0
    }

    pub fn bit_length(&self) -> usize {
        let top = self.limbs[self.limbs.len() - 1];
        let mut bits = (self.limbs.len() - 1) * 32;
        let mut value = top;
        while value > 0 {
            bits += 1;
            value >>= 1;
        }
        bits
    }

    // (self >> bit) & 1.
    pub fn bit(&self, index: usize) -> u8 {
        let limb = index / 32;
        if limb >= self.limbs.len() {
            return 0;
        }
        ((self.limbs[limb] >> (index % 32)) & 1) as u8
    }

    pub fn shr1(&self) -> BigUint {
        let mut out = self.limbs.clone();
        let mut carry = 0u32;
        let mut i = out.len();
        while i > 0 {
            i -= 1;
            let word = out[i];
            out[i] = (word >> 1) | (carry << 31);
            carry = word & 1;
        }
        normalize(out)
    }

    pub fn sub(a: &BigUint, b: &BigUint) -> Option<BigUint> {
        // None when b > a.
        if b.bit_length() > a.bit_length() {
            return None;
        }
        let mut out: Vec<u32> = Vec::new();
        let mut borrow = 0i64;
        let mut i = 0;
        while i < a.limbs.len().max(b.limbs.len()) {
            let av = match a.limbs.get(i) {
                Some(v) => *v as i64,
                None => 0,
            };
            let bv = match b.limbs.get(i) {
                Some(v) => *v as i64,
                None => 0,
            };
            let mut value = av - bv - borrow;
            if value < 0 {
                value += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(value as u32);
            i += 1;
        }
        if borrow != 0 {
            return None;
        }
        Some(normalize(out))
    }

    pub fn mul(a: &BigUint, b: &BigUint) -> BigUint {
        let mut out = vec![0u32; a.limbs.len() + b.limbs.len()];
        let mut i = 0;
        while i < a.limbs.len() {
            let mut carry = 0u64;
            let mut j = 0;
            while j < b.limbs.len() {
                let product = (a.limbs[i] as u64) * (b.limbs[j] as u64) + out[i + j] as u64 + carry;
                out[i + j] = (product & 0xFFFF_FFFF) as u32;
                carry = product >> 32;
                j += 1;
            }
            let mut k = i + b.limbs.len();
            while carry > 0 {
                let product = out[k] as u64 + carry;
                out[k] = (product & 0xFFFF_FFFF) as u32;
                carry = product >> 32;
                k += 1;
            }
            i += 1;
        }
        normalize(out)
    }

    pub fn add(a: &BigUint, b: &BigUint) -> BigUint {
        let mut out: Vec<u32> = Vec::new();
        let mut carry = 0u64;
        let mut i = 0;
        while i < a.limbs.len().max(b.limbs.len()) {
            let av = match a.limbs.get(i) {
                Some(v) => *v as u64,
                None => 0,
            };
            let bv = match b.limbs.get(i) {
                Some(v) => *v as u64,
                None => 0,
            };
            let sum = av + bv + carry;
            out.push((sum & 0xFFFF_FFFF) as u32);
            carry = sum >> 32;
            i += 1;
        }
        if carry > 0 {
            out.push(carry as u32);
        }
        normalize(out)
    }

    pub fn cmp(a: &BigUint, b: &BigUint) -> i32 {
        if a.limbs.len() != b.limbs.len() {
            return if a.limbs.len() < b.limbs.len() { -1 } else { 1 };
        }
        let mut i = a.limbs.len();
        while i > 0 {
            i -= 1;
            if a.limbs[i] != b.limbs[i] {
                return if a.limbs[i] < b.limbs[i] { -1 } else { 1 };
            }
        }
        0
    }

    // (quotient, remainder) via shift-subtract schoolbook division:
    // walk the dividend bits top-down, maintaining the remainder
    // register.
    pub fn divmod(a: &BigUint, b: &BigUint) -> (BigUint, BigUint) {
        if b.is_zero() {
            return (BigUint::zero(), BigUint::zero());
        }
        if BigUint::cmp(a, b) < 0 {
            return (BigUint::zero(), a.clone());
        }
        let mut quotient = vec![0u32; (a.bit_length() + 31) / 32];
        let mut remainder = BigUint::zero();
        let mut bit = a.bit_length();
        while bit > 0 {
            bit -= 1;
            remainder = shl1_or(&remainder, a.bit(bit));
            if BigUint::cmp(&remainder, b) >= 0 {
                remainder = match BigUint::sub(&remainder, b) {
                    Some(rest) => rest,
                    None => remainder,
                };
                let limb = bit / 32;
                while limb >= quotient.len() {
                    quotient.push(0);
                }
                quotient[limb] |= 1 << (bit % 32);
            }
        }
        (normalize(quotient), remainder)
    }
}

// remainder << 1 | bit.
fn shl1_or(value: &BigUint, bit: u8) -> BigUint {
    let mut out = value.limbs.clone();
    let mut carry = bit as u32;
    let mut i = 0;
    while i < out.len() {
        let word = out[i];
        out[i] = (word << 1) | carry;
        carry = word >> 31;
        i += 1;
    }
    if carry > 0 {
        out.push(carry);
    }
    normalize(out)
}

// Modular reduction.
pub fn mod_reduce(a: &BigUint, n: &BigUint) -> BigUint {
    let (_, remainder) = BigUint::divmod(a, n);
    remainder
}

// (a * b) mod n.
pub fn mod_mul(a: &BigUint, b: &BigUint, n: &BigUint) -> BigUint {
    mod_reduce(&BigUint::mul(a, b), n)
}

// Modular exponentiation, MSB-first square-and-multiply.
pub fn mod_pow(base: &BigUint, exponent: &BigUint, n: &BigUint) -> BigUint {
    if n.is_zero() {
        return BigUint::zero();
    }
    let base = mod_reduce(base, n);
    let mut result = BigUint::one();
    let mut bit = exponent.bit_length();
    while bit > 0 {
        bit -= 1;
        result = mod_mul(&result, &result, n);
        if exponent.bit(bit) == 1 {
            result = mod_mul(&result, &base, n);
        }
    }
    result
}

// Modular inverse via Fermat (n must be prime — RSA e/p relations and
// the P-256 group order both satisfy this in our uses).
pub fn mod_inverse(a: &BigUint, n: &BigUint) -> Option<BigUint> {
    // inverse = a^(n-2) mod n.
    let two = BigUint { limbs: vec![2] };
    let exponent = match BigUint::sub(n, &two) {
        Some(exp) => exp,
        None => return None,
    };
    let inverse = mod_pow(a, &exponent, n);
    if inverse.is_zero() {
        None
    } else {
        Some(inverse)
    }
}

// Reads bytes as an unsigned integer (big-endian, DER INTEGER payload).
pub fn bytes_to_int(bytes: &[u8]) -> BigUint {
    // Strip a leading zero (the DER positive marker).
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    BigUint::from_bytes_be(&bytes[start..])
}
