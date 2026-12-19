#![forbid(unsafe_code)]

//! Pure-Rust FIPS 186-5 NIST `P-256` (`secp256r1`) elliptic-curve field, Jacobian group,
//! and `ECDSA-SHA256` (`ES256`) public-key signature verification (`0` external crypto crates).

use crate::webauthn::{WarrantVerifyError, decode_ecdsa_sig};
use core::cmp::Ordering;
use hexcore_ports::verification::sha256_bytes;

pub(crate) type U256 = [u64; 4];

const P256_P: U256 = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0,
    0xffff_ffff_0000_0001,
];
const P256_N: U256 = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];
const P256_B: U256 = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];
const P256_GX: U256 = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];
const P256_GY: U256 = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
];

/// Validates an uncompressed 65-byte SEC1 `P-256` public key (`0x04 || X || Y`) on `secp256r1`.
pub fn validate_p256_pubkey_sec1(sec1: &[u8]) -> Result<[u8; 65], WarrantVerifyError> {
    if sec1.len() != 65 || sec1[0] != 0x04 {
        return Err(WarrantVerifyError::InvalidPublicKey);
    }
    let (x, y) = (u256_from_be(&sec1[1..33]), u256_from_be(&sec1[33..65]));
    if u256_is_zero(&y) || !lt(&x, &P256_P) || !lt(&y, &P256_P) {
        return Err(WarrantVerifyError::InvalidPublicKey);
    }
    let y2 = mul_mod(&y, &y, &P256_P);
    let x3 = mul_mod(&mul_mod(&x, &x, &P256_P), &x, &P256_P);
    let three_x = add_mod(&add_mod(&x, &x, &P256_P), &x, &P256_P);
    if y2 != add_mod(&sub_mod(&x3, &three_x, &P256_P), &P256_B, &P256_P) {
        return Err(WarrantVerifyError::InvalidPublicKey);
    }
    let mut out = [0u8; 65];
    out.copy_from_slice(sec1);
    Ok(out)
}

/// Verifies an `ECDSA-P256-SHA256` (`ES256`) signature (ASN.1 DER or fixed 64-byte `r || s`).
pub fn verify_p256_sha256(
    pubkey_sec1: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), WarrantVerifyError> {
    let valid_pk = validate_p256_pubkey_sec1(pubkey_sec1)?;
    let (qx, qy) = (
        u256_from_be(&valid_pk[1..33]),
        u256_from_be(&valid_pk[33..65]),
    );
    let (r, s) = decode_ecdsa_sig(signature)?;
    if u256_is_zero(&r) || u256_is_zero(&s) || !lt(&r, &P256_N) || !lt(&s, &P256_N) {
        return Err(WarrantVerifyError::MalformedSignature);
    }
    let z_raw = u256_from_be(&sha256_bytes(message));
    let z = if lt(&z_raw, &P256_N) {
        z_raw
    } else {
        sub_raw(&z_raw, &P256_N).0
    };
    let s_inv = inv_mod(&s, &P256_N);
    let (u1, u2) = (mul_mod(&z, &s_inv, &P256_N), mul_mod(&r, &s_inv, &P256_N));
    let g = JacPoint {
        x: P256_GX,
        y: P256_GY,
        z: [1, 0, 0, 0],
        inf: false,
    };
    let q = JacPoint {
        x: qx,
        y: qy,
        z: [1, 0, 0, 0],
        inf: false,
    };
    let Some((rx, _)) = jac_add(&scalar_mul(&g, &u1), &scalar_mul(&q, &u2)).to_affine() else {
        return Err(WarrantVerifyError::SignatureMismatch);
    };
    let rx_mod_n = if lt(&rx, &P256_N) {
        rx
    } else {
        sub_raw(&rx, &P256_N).0
    };
    if rx_mod_n == r {
        Ok(())
    } else {
        Err(WarrantVerifyError::SignatureMismatch)
    }
}

pub(crate) fn u256_from_be(be: &[u8]) -> U256 {
    let mut out = [0u64; 4];
    for (i, &c) in be[..32].as_chunks::<8>().0.iter().rev().enumerate() {
        out[i] = u64::from_be_bytes(c);
    }
    out
}

const fn u256_is_zero(a: &U256) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

fn lt(a: &U256, b: &U256) -> bool {
    let mut i = 4;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i].cmp(&b[i]) == Ordering::Less;
        }
    }
    false
}

fn add_raw(a: &U256, b: &U256) -> (U256, u64) {
    let (mut out, mut carry) = ([0u64; 4], 0u128);
    for i in 0..4 {
        let sum = u128::from(a[i]) + u128::from(b[i]) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry as u64)
}

fn sub_raw(a: &U256, b: &U256) -> (U256, u64) {
    let (mut out, mut borrow) = ([0u64; 4], 0u128);
    for i in 0..4 {
        let (lhs, rhs) = (u128::from(a[i]), u128::from(b[i]) + borrow);
        if lhs >= rhs {
            out[i] = (lhs - rhs) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + lhs - rhs) as u64;
            borrow = 1;
        }
    }
    (out, borrow as u64)
}

fn add_mod(a: &U256, b: &U256, m: &U256) -> U256 {
    let (sum, carry) = add_raw(a, b);
    if carry != 0 || !lt(&sum, m) {
        sub_raw(&sum, m).0
    } else {
        sum
    }
}

fn sub_mod(a: &U256, b: &U256, m: &U256) -> U256 {
    let (diff, borrow) = sub_raw(a, b);
    if borrow != 0 {
        add_raw(&diff, m).0
    } else {
        diff
    }
}

pub(crate) fn mul_mod(a: &U256, b: &U256, m: &U256) -> U256 {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let acc = u128::from(prod[i + j]) + u128::from(a[i]) * u128::from(b[j]) + carry;
            prod[i + j] = acc as u64;
            carry = acc >> 64;
        }
        prod[i + 4] = carry as u64;
    }
    let mut rem = [prod[4], prod[5], prod[6], prod[7]];
    if !lt(&rem, m) {
        rem = sub_raw(&rem, m).0;
    }
    let mut bit = 256usize;
    while bit > 0 {
        bit -= 1;
        let top = rem[3] >> 63;
        rem = [
            (rem[0] << 1) | ((prod[bit / 64] >> (bit % 64)) & 1),
            (rem[1] << 1) | (rem[0] >> 63),
            (rem[2] << 1) | (rem[1] >> 63),
            (rem[3] << 1) | (rem[2] >> 63),
        ];
        if top != 0 || !lt(&rem, m) {
            rem = sub_raw(&rem, m).0;
        }
    }
    rem
}

pub(crate) fn inv_mod(a: &U256, m: &U256) -> U256 {
    let exp = sub_raw(m, &[2, 0, 0, 0]).0;
    let (mut res, mut base) = ([1, 0, 0, 0], *a);
    for i in 0..256 {
        if ((exp[i / 64] >> (i % 64)) & 1) == 1 {
            res = mul_mod(&res, &base, m);
        }
        base = mul_mod(&base, &base, m);
    }
    res
}

#[derive(Clone, Copy, Debug)]
struct JacPoint {
    x: U256,
    y: U256,
    z: U256,
    inf: bool,
}

impl JacPoint {
    const INF: Self = Self {
        x: [0; 4],
        y: [0; 4],
        z: [0; 4],
        inf: true,
    };

    fn to_affine(self) -> Option<(U256, U256)> {
        if self.inf || u256_is_zero(&self.z) {
            return None;
        }
        let z_inv = inv_mod(&self.z, &P256_P);
        let z2 = mul_mod(&z_inv, &z_inv, &P256_P);
        Some((
            mul_mod(&self.x, &z2, &P256_P),
            mul_mod(&self.y, &mul_mod(&z2, &z_inv, &P256_P), &P256_P),
        ))
    }
}

fn jac_double(p: &JacPoint) -> JacPoint {
    if p.inf || u256_is_zero(&p.y) {
        return JacPoint::INF;
    }
    let z2 = mul_mod(&p.z, &p.z, &P256_P);
    let m0 = mul_mod(
        &sub_mod(&p.x, &z2, &P256_P),
        &add_mod(&p.x, &z2, &P256_P),
        &P256_P,
    );
    let m = add_mod(&add_mod(&m0, &m0, &P256_P), &m0, &P256_P);
    let y2 = mul_mod(&p.y, &p.y, &P256_P);
    let xy2 = mul_mod(&p.x, &y2, &P256_P);
    let two_xy2 = add_mod(&xy2, &xy2, &P256_P);
    let s = add_mod(&two_xy2, &two_xy2, &P256_P);
    let x3 = sub_mod(
        &mul_mod(&m, &m, &P256_P),
        &add_mod(&s, &s, &P256_P),
        &P256_P,
    );
    let y4 = mul_mod(&y2, &y2, &P256_P);
    let two_y4 = add_mod(&y4, &y4, &P256_P);
    let four_y4 = add_mod(&two_y4, &two_y4, &P256_P);
    let y3 = sub_mod(
        &mul_mod(&m, &sub_mod(&s, &x3, &P256_P), &P256_P),
        &add_mod(&four_y4, &four_y4, &P256_P),
        &P256_P,
    );
    let yz = mul_mod(&p.y, &p.z, &P256_P);
    JacPoint {
        x: x3,
        y: y3,
        z: add_mod(&yz, &yz, &P256_P),
        inf: false,
    }
}

fn jac_add(p: &JacPoint, q: &JacPoint) -> JacPoint {
    if p.inf {
        return *q;
    }
    if q.inf {
        return *p;
    }
    let (z1z1, z2z2) = (mul_mod(&p.z, &p.z, &P256_P), mul_mod(&q.z, &q.z, &P256_P));
    let (u1, u2) = (mul_mod(&p.x, &z2z2, &P256_P), mul_mod(&q.x, &z1z1, &P256_P));
    let s1 = mul_mod(&p.y, &mul_mod(&q.z, &z2z2, &P256_P), &P256_P);
    let s2 = mul_mod(&q.y, &mul_mod(&p.z, &z1z1, &P256_P), &P256_P);
    if u1 == u2 {
        return if s1 == s2 {
            jac_double(p)
        } else {
            JacPoint::INF
        };
    }
    let (h, r) = (sub_mod(&u2, &u1, &P256_P), sub_mod(&s2, &s1, &P256_P));
    let hh = mul_mod(&h, &h, &P256_P);
    let (hhh, v) = (mul_mod(&h, &hh, &P256_P), mul_mod(&u1, &hh, &P256_P));
    let x3 = sub_mod(
        &sub_mod(&mul_mod(&r, &r, &P256_P), &hhh, &P256_P),
        &add_mod(&v, &v, &P256_P),
        &P256_P,
    );
    let y3 = sub_mod(
        &mul_mod(&r, &sub_mod(&v, &x3, &P256_P), &P256_P),
        &mul_mod(&s1, &hhh, &P256_P),
        &P256_P,
    );
    JacPoint {
        x: x3,
        y: y3,
        z: mul_mod(&mul_mod(&p.z, &q.z, &P256_P), &h, &P256_P),
        inf: false,
    }
}

fn scalar_mul(p: &JacPoint, k: &U256) -> JacPoint {
    let mut acc = JacPoint::INF;
    let mut i = 256usize;
    while i > 0 {
        i -= 1;
        acc = jac_double(&acc);
        if ((k[i / 64] >> (i % 64)) & 1) == 1 {
            acc = jac_add(&acc, p);
        }
    }
    acc
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hexcore_ports::surface::wire::decode_hex_32;

    pub(crate) fn test_sign_p256_sha256(
        priv_be: &[u8; 32],
        k_be: &[u8; 32],
        msg: &[u8],
    ) -> [u8; 64] {
        let d = u256_from_be(priv_be);
        let k = u256_from_be(k_be);
        let g = JacPoint {
            x: P256_GX,
            y: P256_GY,
            z: [1, 0, 0, 0],
            inf: false,
        };
        let (rx_aff, _) = scalar_mul(&g, &k).to_affine().expect("k*G");
        let r = if lt(&rx_aff, &P256_N) {
            rx_aff
        } else {
            sub_raw(&rx_aff, &P256_N).0
        };
        let z_raw = u256_from_be(&sha256_bytes(msg));
        let z = if lt(&z_raw, &P256_N) {
            z_raw
        } else {
            sub_raw(&z_raw, &P256_N).0
        };
        let k_inv = inv_mod(&k, &P256_N);
        let rd = mul_mod(&r, &d, &P256_N);
        let s = mul_mod(&k_inv, &add_mod(&z, &rd, &P256_N), &P256_N);
        let mut out = [0u8; 64];
        for i in 0..4 {
            out[(3 - i) * 8..(4 - i) * 8].copy_from_slice(&r[i].to_be_bytes());
            out[32 + (3 - i) * 8..32 + (4 - i) * 8].copy_from_slice(&s[i].to_be_bytes());
        }
        out
    }

    #[test]
    fn verifies_rfc6979_p256_sha256_vector_and_rejects_tampered_or_off_curve_keys() {
        let ux = decode_hex_32("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6")
            .unwrap();
        let uy = decode_hex_32("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
            .unwrap();
        let r = decode_hex_32("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
            .unwrap();
        let s = decode_hex_32("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
            .unwrap();
        let mut pk = [0u8; 65];
        pk[0] = 0x04;
        pk[1..33].copy_from_slice(&ux);
        pk[33..65].copy_from_slice(&uy);
        let mut raw_sig = [0u8; 64];
        raw_sig[..32].copy_from_slice(&r);
        raw_sig[32..64].copy_from_slice(&s);
        assert!(verify_p256_sha256(&pk, b"sample", &raw_sig).is_ok());
        assert_eq!(
            verify_p256_sha256(&pk, b"tampered", &raw_sig),
            Err(WarrantVerifyError::SignatureMismatch)
        );
        let mut der = Vec::with_capacity(72);
        der.extend_from_slice(&[0x30, 70, 0x02, 33, 0x00]);
        der.extend_from_slice(&r);
        der.extend_from_slice(&[0x02, 33, 0x00]);
        der.extend_from_slice(&s);
        assert!(verify_p256_sha256(&pk, b"sample", &der).is_ok());
        let mut bad_pk = pk;
        bad_pk[64] ^= 0x01;
        assert_eq!(
            verify_p256_sha256(&bad_pk, b"sample", &der),
            Err(WarrantVerifyError::InvalidPublicKey)
        );
    }
}
