// NIST P-256 ECDSA verification (FIPS 186-5 / SEC1), ported to
// Rattle's Rust dialect: affine point arithmetic over the prime field
// with big-integer modular operations, and the RFC 6979-style verify
// equation.

use crate::bigint::{mod_inverse, mod_mul, mod_pow, BigUint};

// The curve domain parameters (SEC2).
fn p() -> BigUint {
    BigUint::from_bytes_be(&[
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF,
    ])
}

fn a() -> BigUint {
    // p - 3.
    let mut bytes = p().to_bytes_be(32);
    bytes[31] -= 3;
    BigUint::from_bytes_be(&bytes)
}

fn b() -> BigUint {
    BigUint::from_bytes_be(&[
        0x5A, 0xC6, 0x35, 0xD8, 0xAA, 0x3A, 0x93, 0xE7, 0xB3, 0xEB, 0xBD, 0x55, 0x76, 0x98, 0x86,
        0xBC, 0x65, 0x1D, 0x06, 0xB0, 0xCC, 0x53, 0xB0, 0xF6, 0x3B, 0xCE, 0x3C, 0x3E, 0x27, 0xD2,
        0x60, 0x4B,
    ])
}

fn n() -> BigUint {
    BigUint::from_bytes_be(&[
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ])
}

fn gx() -> BigUint {
    BigUint::from_bytes_be(&[
        0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40,
        0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98,
        0xC2, 0x96,
    ])
}

fn gy() -> BigUint {
    BigUint::from_bytes_be(&[
        0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E,
        0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF,
        0x51, 0xF5,
    ])
}

// An affine point; None is the point at infinity.
#[derive(Clone)]
pub struct Point {
    pub x: Option<BigUint>,
    pub y: Option<BigUint>,
}

fn infinity() -> Point {
    Point {
        x: None,
        y: None,
    }
}

fn is_infinity(point: &Point) -> bool {
    point.x.is_none()
}

fn fe_add(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    crate::bigint::mod_reduce(&crate::bigint::BigUint::add(a, b), m)
}

fn fe_sub(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    // (a - b) mod m. Operands may be lazy sums (e.g. 2x is not yet
    // reduced), so reduce both sides before the conditional borrow.
    let a_red = crate::bigint::mod_reduce(a, m);
    let b_red = crate::bigint::mod_reduce(b, m);
    match crate::bigint::BigUint::sub(&a_red, &b_red) {
        Some(diff) => diff,
        None => {
            let added = crate::bigint::BigUint::add(&a_red, m);
            match crate::bigint::BigUint::sub(&added, &b_red) {
                Some(diff) => diff,
                None => BigUint::zero(),
            }
        }
    }
}

fn fe_mul(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    mod_mul(a, b, m)
}

fn fe_inv(a: &BigUint, m: &BigUint) -> BigUint {
    mod_inverse(a, m).expect("field element invertible (prime modulus)")
}

// Point doubling in affine coordinates (P != infinity).
fn double(point: &Point, m: &BigUint) -> Point {
    let x = match &point.x {
        Some(x) => x.clone(),
        None => return infinity(),
    };
    let y = match &point.y {
        Some(y) => y.clone(),
        None => return infinity(),
    };
    // lambda = (3x^2 + a) / (2y).
    let x2 = fe_mul(&x, &x, m);
    let three_x2 = crate::bigint::BigUint::add(&x2, &crate::bigint::BigUint::add(&x2, &x2));
    let numerator = fe_sub(&fe_add(&three_x2, &a(), m), &BigUint::zero(), m);
    let two_y = crate::bigint::BigUint::add(&y, &y);
    let denominator = fe_sub(&two_y, &BigUint::zero(), m);
    let lambda = fe_mul(&numerator, &fe_inv(&denominator, m), m);
    // x' = lambda^2 - 2x.
    let lambda2 = fe_mul(&lambda, &lambda, m);
    let two_x = crate::bigint::BigUint::add(&x, &x);
    let new_x = fe_sub(&lambda2, &two_x, m);
    // y' = lambda(x - x') - y.
    let x_diff = fe_sub(&x, &new_x, m);
    let new_y = fe_sub(&fe_mul(&lambda, &x_diff, m), &y, m);
    Point {
        x: Some(new_x),
        y: Some(new_y),
    }
}

// Point addition (P + Q, P != Q).
fn add_points(p: &Point, q: &Point, m: &BigUint) -> Point {
    if is_infinity(p) {
        return q.clone();
    }
    if is_infinity(q) {
        return p.clone();
    }
    let px = match &p.x {
        Some(x) => x.clone(),
        None => return q.clone(),
    };
    let py = match &p.y {
        Some(y) => y.clone(),
        None => return q.clone(),
    };
    let qx = match &q.x {
        Some(x) => x.clone(),
        None => return p.clone(),
    };
    let qy = match &q.y {
        Some(y) => y.clone(),
        None => return p.clone(),
    };
    if px == qx && py != qy {
        // P + (-P) = infinity.
        return infinity();
    }
    if px == qx && py == qy {
        return double(p, m);
    }
    // lambda = (qy - py) / (qx - px).
    let numerator = fe_sub(&qy, &py, m);
    let denominator = fe_sub(&qx, &px, m);
    let lambda = fe_mul(&numerator, &fe_inv(&denominator, m), m);
    // x' = lambda^2 - px - qx.
    let lambda2 = fe_mul(&lambda, &lambda, m);
    let sum_x = crate::bigint::BigUint::add(&px, &qx);
    let new_x = fe_sub(&lambda2, &sum_x, m);
    // y' = lambda(px - x') - py.
    let x_diff = fe_sub(&px, &new_x, m);
    let new_y = fe_sub(&fe_mul(&lambda, &x_diff, m), &py, m);
    Point {
        x: Some(new_x),
        y: Some(new_y),
    }
}

// Scalar multiplication: k * P, MSB-first double-and-add.
fn scalar_mul(k: &BigUint, point: &Point, m: &BigUint) -> Point {
    let mut result = infinity();
    let mut bit = k.bit_length();
    while bit > 0 {
        bit -= 1;
        result = double(&result, m);
        if k.bit(bit) == 1 {
            result = add_points(&result, point, m);
        }
    }
    result
}

// ECDSA-P256-SHA256 verification (SEC1 4.1.4): the hash arrives
// raw (32 bytes); r and s are the big-endian DER integers.
pub fn ecdsa_p256_sha256_verify(message_hash: &[u8], r_bytes: &[u8], s_bytes: &[u8], qx_bytes: &[u8], qy_bytes: &[u8]) -> bool {
    let order = n();
    let field = p();
    let curve_a = a();
    let curve_b = b();
    let r = crate::bigint::bytes_to_int(r_bytes);
    let s = crate::bigint::bytes_to_int(s_bytes);
    let qx = crate::bigint::bytes_to_int(qx_bytes);
    let qy = crate::bigint::bytes_to_int(qy_bytes);
    // Range checks: 1 <= r,s < n; Q not at infinity (its coordinates
    // must satisfy the curve equation).
    if r.is_zero() || s.is_zero() {
        return false;
    }
    if crate::bigint::BigUint::cmp(&r, &order) >= 0 || crate::bigint::BigUint::cmp(&s, &order) >= 0 {
        return false;
    }
    // The curve membership check: y^2 = x^3 + ax + b mod p.
    let y2 = fe_mul(&qy, &qy, &field);
    let x3 = fe_mul(&fe_mul(&qx, &qx, &field), &qx, &field);
    let ax = fe_mul(&curve_a, &qx, &field);
    let rhs = fe_add(&fe_add(&x3, &ax, &field), &curve_b, &field);
    if y2 != rhs {
        return false;
    }
    // e = leftmost min(bitlen(n), hashbits) bits — SHA-256 is exactly
    // 256 bits = bitlen(n), so e = the integer hash.
    let e = crate::bigint::bytes_to_int(message_hash);
    // w = s^-1 mod n.
    let w = match mod_inverse(&s, &order) {
        Some(w) => w,
        None => return false,
    };
    let u1 = mod_mul(&e, &w, &order);
    let u2 = mod_mul(&r, &w, &order);
    // R = u1*G + u2*Q.
    let generator = Point {
        x: Some(gx()),
        y: Some(gy()),
    };
    let public = Point {
        x: Some(qx),
        y: Some(qy),
    };
    let first = scalar_mul(&u1, &generator, &field);
    let second = scalar_mul(&u2, &public, &field);
    let total = add_points(&first, &second, &field);
    match &total.x {
        Some(rx) => {
            // v = rx mod n; valid iff v == r.
            let (_, v) = crate::bigint::BigUint::divmod(rx, &order);
            v == r
        }
        None => false,
    }
}
