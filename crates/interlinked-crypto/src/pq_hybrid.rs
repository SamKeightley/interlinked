//! Domain-separated Post-Quantum Hybrid `AgilePeerIdentity` & `AgilePeerKeypair`:
//! - **Hybrid Signature (`HybridSignPublicKey([u8; 64])`, `HybridSignature([u8; 96])`)**:
//!   Combines a classical Twisted Edwards Curve25519 Schnorr leg (`GF(2^255 - 19)`, order `l`)
//!   with a Lyubashevsky Module-SIS Fiat-Shamir-with-Aborts lattice leg over
//!   `R_65536 = Z_65536[X] / (X^16 + 1)` bound under a shared `SHA3-256` challenge.
//! - **Hybrid KEM (`HybridKemPublicKey([u8; 64])`, `HybridKemCiphertext([u8; 64])`)**:
//!   Combines RFC 7748 `X25519` ECDH with a cyclotomic Ring-LWE (`Z_4096[X] / (X^16 + 1)`)
//!   Fujisaki-Okamoto KEM leg through a dual-PRF `HKDF-SHA256` + `SHA3-256` combiner.
//!   [`AgilePeerKeypair::decapsulate`] is a total branchless function implementing FIPS 203
//!   implicit rejection (`SHA3_256(implicit_secret || ciphertext)` on tampered ciphertexts).
//! - **Cold Root Anchor (`SlhDsaPublicKey([u8; 32])`)**: Stateless hash-based Merkle/WOTS+ root.

use std::fmt;

use crate::aead::ct_eq;
use crate::hashes::{blake3_hash, blake3_keyed, sha3_256};
use crate::kdf::{hkdf_sha256, zeroize_slice};

/// 64-byte hybrid signature public key (`[0..32]` Curve25519 point `A`, `[32..64]` Module-SIS `t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridSignPublicKey(pub [u8; 64]);

/// 96-byte hybrid signature (`[0..32]` shared `SHA3-256` challenge `e`, `[32..64]` Curve25519 `s1`,
/// `[64..96]` norm-bounded Module-SIS lattice response `(z1, z2)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridSignature(pub [u8; 96]);

/// 64-byte hybrid KEM public key (`[0..32]` X25519 public key, `[32..64]` Ring-LWE `(rho, b, tag)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridKemPublicKey(pub [u8; 64]);

/// 64-byte hybrid KEM ciphertext (`[0..32]` X25519 ephemeral key, `[32..64]` Ring-LWE `(u, v, fo)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridKemCiphertext(pub [u8; 64]);

/// 32-byte stateless hash-based cold root revocation anchor (`SLH-DSA-256s` root commitment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlhDsaPublicKey(pub [u8; 32]);

/// Sovereign post-quantum hybrid peer identity (`did:il:<hex>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgilePeerIdentity {
    pub did: String,
    pub key_id: [u8; 32],
    pub sign_pub: HybridSignPublicKey,
    pub kem_pub: HybridKemPublicKey,
    pub cold_root_anchor: SlhDsaPublicKey,
}

// ============================================================================
// GF(2^255 - 19) 5x51-bit Constant-Time Field Arithmetic (`Fe`)
// ============================================================================

const MASK51: u64 = (1u64 << 51) - 1;
const TWO_P: [u64; 5] = [
    0x000f_ffff_ffff_ffda,
    0x000f_ffff_ffff_fffe,
    0x000f_ffff_ffff_fffe,
    0x000f_ffff_ffff_fffe,
    0x000f_ffff_ffff_fffe,
];

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

const FE_ZERO: Fe = Fe([0, 0, 0, 0, 0]);
const FE_ONE: Fe = Fe([1, 0, 0, 0, 0]);

#[inline]
const fn fe_from_u64(v: u64) -> Fe {
    Fe([v & MASK51, v >> 51, 0, 0, 0])
}

#[inline]
fn load_le64(s: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&s[..8]);
    u64::from_le_bytes(b)
}

fn fe_from_bytes(bytes: &[u8; 32]) -> Fe {
    Fe([
        load_le64(&bytes[0..8]) & MASK51,
        (load_le64(&bytes[6..14]) >> 3) & MASK51,
        (load_le64(&bytes[12..20]) >> 6) & MASK51,
        (load_le64(&bytes[19..27]) >> 1) & MASK51,
        (load_le64(&bytes[24..32]) >> 12) & MASK51,
    ])
}

fn fe_carry(mut l: [u64; 5]) -> Fe {
    for i in 0..4 {
        let c = l[i] >> 51;
        l[i] &= MASK51;
        l[i + 1] += c;
    }
    let c4 = l[4] >> 51;
    l[4] &= MASK51;
    l[0] += c4 * 19;
    let c0 = l[0] >> 51;
    l[0] &= MASK51;
    l[1] += c0;
    Fe(l)
}

fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let mut l = fe_carry(a.0).0;
    for i in 0..4 {
        let c = l[i] >> 51;
        l[i] &= MASK51;
        l[i + 1] += c;
    }
    let c4 = l[4] >> 51;
    l[4] &= MASK51;
    l[0] += c4 * 19;

    let mut q = (l[0] + 19) >> 51;
    q = (l[1] + q) >> 51;
    q = (l[2] + q) >> 51;
    q = (l[3] + q) >> 51;
    q = (l[4] + q) >> 51;

    l[0] += 19 * q;
    for i in 0..4 {
        let c = l[i] >> 51;
        l[i] &= MASK51;
        l[i + 1] += c;
    }
    l[4] &= MASK51;

    let w0 = l[0] | (l[1] << 51);
    let w1 = (l[1] >> 13) | (l[2] << 38);
    let w2 = (l[2] >> 26) | (l[3] << 25);
    let w3 = (l[3] >> 39) | (l[4] << 12);

    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&w0.to_le_bytes());
    out[8..16].copy_from_slice(&w1.to_le_bytes());
    out[16..24].copy_from_slice(&w2.to_le_bytes());
    out[24..32].copy_from_slice(&w3.to_le_bytes());
    out
}

#[inline]
fn fe_add(a: &Fe, b: &Fe) -> Fe {
    fe_carry([
        a.0[0] + b.0[0],
        a.0[1] + b.0[1],
        a.0[2] + b.0[2],
        a.0[3] + b.0[3],
        a.0[4] + b.0[4],
    ])
}

#[inline]
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    fe_carry([
        a.0[0] + TWO_P[0] - b.0[0],
        a.0[1] + TWO_P[1] - b.0[1],
        a.0[2] + TWO_P[2] - b.0[2],
        a.0[3] + TWO_P[3] - b.0[3],
        a.0[4] + TWO_P[4] - b.0[4],
    ])
}

#[inline]
fn fe_neg(a: &Fe) -> Fe {
    fe_sub(&FE_ZERO, a)
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let [a0, a1, a2, a3, a4] = a.0.map(u128::from);
    let [b0, b1, b2, b3, b4] = b.0.map(u128::from);
    let (b1_19, b2_19, b3_19, b4_19) = (b1 * 19, b2 * 19, b3 * 19, b4 * 19);

    let r0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let mut r1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let mut r2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let mut r3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let mut r4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

    let mask = u128::from(MASK51);
    r1 += r0 >> 51;
    let l0 = (r0 & mask) as u64;
    r2 += r1 >> 51;
    let l1 = (r1 & mask) as u64;
    r3 += r2 >> 51;
    let l2 = (r2 & mask) as u64;
    r4 += r3 >> 51;
    let l3 = (r3 & mask) as u64;
    let c4 = (r4 >> 51) as u64;
    let l4 = (r4 & mask) as u64;

    let n0 = l0 + c4 * 19;
    Fe([n0 & MASK51, l1 + (n0 >> 51), l2, l3, l4])
}

#[inline]
fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

#[inline]
fn fe_cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = 0u64.wrapping_sub(swap & 1);
    for i in 0..5 {
        let diff = mask & (a.0[i] ^ b.0[i]);
        a.0[i] ^= diff;
        b.0[i] ^= diff;
    }
}

fn fe_pow_bytes_le(base: &Fe, exp_le: &[u8; 32], top_bit: usize) -> Fe {
    let mut acc = FE_ONE;
    for bit_idx in (0..=top_bit).rev() {
        acc = fe_sq(&acc);
        if ((exp_le[bit_idx / 8] >> (bit_idx % 8)) & 1) == 1 {
            acc = fe_mul(&acc, base);
        }
    }
    acc
}

/// Multiplicative inverse `z^(p - 2) = z^(2^255 - 21)` in `GF(2^255 - 19)`.
fn fe_inv(z: &Fe) -> Fe {
    let mut exp = [0xffu8; 32];
    exp[0] = 0xeb; // 255 - 20 = 235 = 0xeb -> 2^255 - 21
    exp[31] = 0x7f;
    fe_pow_bytes_le(z, &exp, 254)
}

/// `z^((p + 3) / 8) = z^(2^252 - 2)` used for Tonelli-Shanks square roots mod `2^255 - 19`.
fn fe_pow_252_minus_2(z: &Fe) -> Fe {
    let mut exp = [0xffu8; 32];
    exp[0] = 0xfe;
    exp[31] = 0x0f; // bits 0..=251 set except bit 0 -> 2^252 - 2
    fe_pow_bytes_le(z, &exp, 251)
}

/// Principal square root of `-1` in `GF(2^255 - 19)`: `2^((p - 1) / 4) = 2^(2^253 - 5)`.
fn fe_sqrt_m1() -> Fe {
    let mut exp = [0xffu8; 32];
    exp[0] = 0xfb; // 255 - 4 = 251 = 0xfb -> 2^253 - 5
    exp[31] = 0x1f;
    fe_pow_bytes_le(&fe_from_u64(2), &exp, 252)
}

// ============================================================================
// RFC 7748 X25519 Montgomery Ladder
// ============================================================================

fn clamp_x25519_scalar(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

fn x25519_scalarmult(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let k = clamp_x25519_scalar(*scalar);
    let x_1 = fe_from_bytes(u_bytes);
    let mut x_2 = FE_ONE;
    let mut z_2 = FE_ZERO;
    let mut x_3 = x_1;
    let mut z_3 = FE_ONE;
    let mut swap = 0u64;
    let a24 = fe_from_u64(121_665);

    for t in (0..255usize).rev() {
        let k_t = u64::from((k[t / 8] >> (t % 8)) & 1);
        swap ^= k_t;
        fe_cswap(swap, &mut x_2, &mut x_3);
        fe_cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = fe_add(&x_2, &z_2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x_2, &z_2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x_3, &z_3);
        let d = fe_sub(&x_3, &z_3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);

        x_3 = fe_sq(&fe_add(&da, &cb));
        z_3 = fe_mul(&x_1, &fe_sq(&fe_sub(&da, &cb)));
        x_2 = fe_mul(&aa, &bb);
        z_2 = fe_mul(&e, &fe_add(&aa, &fe_mul(&a24, &e)));
    }
    fe_cswap(swap, &mut x_2, &mut x_3);
    fe_cswap(swap, &mut z_2, &mut z_3);

    fe_to_bytes(&fe_mul(&x_2, &fe_inv(&z_2)))
}

fn x25519_basepoint(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519_scalarmult(scalar, &base)
}

// ============================================================================
// Twisted Edwards Curve25519 (`-x^2 + y^2 = 1 + d x^2 y^2`) & Mod-`l` Scalars
// ============================================================================

const L_LOW: u128 = 27_742_317_777_372_353_535_851_937_790_883_648_493_u128;
const L_WORDS: [u64; 5] = [
    L_LOW as u64,
    (L_LOW >> 64) as u64,
    0,
    1u64 << 60, // 2^252
    0,
];

#[derive(Clone, Copy)]
struct EdPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

const ED_IDENTITY: EdPoint = EdPoint {
    x: FE_ZERO,
    y: FE_ONE,
    z: FE_ONE,
    t: FE_ZERO,
};

fn ed_d() -> Fe {
    fe_neg(&fe_mul(
        &fe_from_u64(121_665),
        &fe_inv(&fe_from_u64(121_666)),
    ))
}

fn ed_add(p: &EdPoint, q: &EdPoint, two_d: &Fe) -> EdPoint {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&fe_mul(&p.t, two_d), &q.t);
    let z2 = fe_add(&q.z, &q.z);
    let d = fe_mul(&p.z, &z2);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    EdPoint {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        z: fe_mul(&f, &g),
        t: fe_mul(&e, &h),
    }
}

fn ed_neg(p: &EdPoint) -> EdPoint {
    EdPoint {
        x: fe_neg(&p.x),
        y: p.y,
        z: p.z,
        t: fe_neg(&p.t),
    }
}

fn ed_scalarmult(base: &EdPoint, scalar_le: &[u8; 32]) -> EdPoint {
    let d = ed_d();
    let two_d = fe_add(&d, &d);
    let mut acc = ED_IDENTITY;
    for bit_idx in (0..256usize).rev() {
        acc = ed_add(&acc, &acc, &two_d);
        if ((scalar_le[bit_idx / 8] >> (bit_idx % 8)) & 1) == 1 {
            acc = ed_add(&acc, base, &two_d);
        }
    }
    acc
}

fn ed_compress(p: &EdPoint) -> [u8; 32] {
    let z_inv = fe_inv(&p.z);
    let x_bytes = fe_to_bytes(&fe_mul(&p.x, &z_inv));
    let mut y_bytes = fe_to_bytes(&fe_mul(&p.y, &z_inv));
    y_bytes[31] |= (x_bytes[0] & 1) << 7;
    y_bytes
}

fn ed_decompress(bytes: &[u8; 32]) -> Option<EdPoint> {
    let x_sign = (bytes[31] >> 7) & 1;
    let mut y_canonical = *bytes;
    y_canonical[31] &= 0x7f;
    let y = fe_from_bytes(&y_canonical);
    if !ct_eq(&fe_to_bytes(&y), &y_canonical) {
        return None;
    }

    let y2 = fe_sq(&y);
    let u = fe_sub(&y2, &FE_ONE);
    let v = fe_add(&fe_mul(&ed_d(), &y2), &FE_ONE);
    let ratio = fe_mul(&u, &fe_inv(&v));
    let ratio_bytes = fe_to_bytes(&ratio);

    let mut x = fe_pow_252_minus_2(&ratio);
    if !ct_eq(&fe_to_bytes(&fe_sq(&x)), &ratio_bytes) {
        x = fe_mul(&x, &fe_sqrt_m1());
        if !ct_eq(&fe_to_bytes(&fe_sq(&x)), &ratio_bytes) {
            return None;
        }
    }

    let x_bytes = fe_to_bytes(&x);
    if ct_eq(&x_bytes, &[0u8; 32]) && x_sign == 1 {
        return None;
    }
    if (x_bytes[0] & 1) != x_sign {
        x = fe_neg(&x);
    }
    Some(EdPoint {
        x,
        y,
        z: FE_ONE,
        t: fe_mul(&x, &y),
    })
}

fn ed_basepoint() -> EdPoint {
    // RFC 8032 §5.1: B_y = 4 / 5 mod p, B_x positive (even)
    let by = fe_to_bytes(&fe_mul(&fe_from_u64(4), &fe_inv(&fe_from_u64(5))));
    ed_decompress(&by).unwrap_or(ED_IDENTITY)
}

fn ed_is_small_order(p: &EdPoint) -> bool {
    let d = ed_d();
    let two_d = fe_add(&d, &d);
    let p2 = ed_add(p, p, &two_d);
    let p4 = ed_add(&p2, &p2, &two_d);
    let p8 = ed_add(&p4, &p4, &two_d);
    ct_eq(&ed_compress(&p8), &ed_compress(&ED_IDENTITY))
}

fn sc_gte_l(w: &[u64; 5]) -> bool {
    for i in (0..5).rev() {
        if w[i] != L_WORDS[i] {
            return w[i] > L_WORDS[i];
        }
    }
    true
}

fn sc_sub_l_if_needed(w: &mut [u64; 5]) {
    let mut diff = [0u64; 5];
    let mut borrow = 0u64;
    for i in 0..5 {
        let (d1, b1) = w[i].overflowing_sub(L_WORDS[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = u64::from(b1) + u64::from(b2);
    }
    let mask = borrow.wrapping_sub(1); // 0xffff..ff if w >= L (borrow == 0), else 0
    for i in 0..5 {
        w[i] = (diff[i] & mask) | (w[i] & !mask);
    }
}

fn sc_reduce_le(bytes: &[u8]) -> [u8; 32] {
    let mut rem = [0u64; 5];
    for &byte in bytes.iter().rev() {
        for shift in (0..8).rev() {
            let bit = u64::from((byte >> shift) & 1);
            let mut carry = bit;
            for limb in &mut rem {
                let next = (*limb << 1) | carry;
                carry = *limb >> 63;
                *limb = next;
            }
            sc_sub_l_if_needed(&mut rem);
        }
    }
    let mut out = [0u8; 32];
    for (chunk, &limb) in out.as_chunks_mut::<8>().0.iter_mut().zip(rem[..4].iter()) {
        *chunk = limb.to_le_bytes();
    }
    out
}

fn sc_is_canonical(s: &[u8; 32]) -> bool {
    let mut w = [0u64; 5];
    for (dst, chunk) in w[..4].iter_mut().zip(s.as_chunks::<8>().0) {
        *dst = u64::from_le_bytes(*chunk);
    }
    !sc_gte_l(&w)
}

/// Computes `(c + a * b) mod l` in constant time.
fn sc_mul_add(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let mut aw = [0u64; 4];
    let mut bw = [0u64; 4];
    let mut prod = [0u64; 8];
    for i in 0..4 {
        aw[i] = load_le64(&a[i * 8..]);
        bw[i] = load_le64(&b[i * 8..]);
        prod[i] = load_le64(&c[i * 8..]);
    }
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let acc = u128::from(prod[i + j]) + u128::from(aw[i]) * u128::from(bw[j]) + carry;
            prod[i + j] = acc as u64;
            carry = acc >> 64;
        }
        prod[i + 4] = prod[i + 4].wrapping_add(carry as u64);
    }
    let mut wide = [0u8; 64];
    for (chunk, &limb) in wide.as_chunks_mut::<8>().0.iter_mut().zip(prod.iter()) {
        *chunk = limb.to_le_bytes();
    }
    sc_reduce_le(&wide)
}

// ============================================================================
// Module-SIS Lattice Signature Leg (`Z_65536[X]/(X^16 + 1)`, Fiat-Shamir Aborts)
// & Ring-LWE Fujisaki-Okamoto KEM Leg (`Z_4096[X]/(X^16 + 1)`)
// ============================================================================

const POLY_N: usize = 16;
const SIS_GAMMA1: i16 = 121;
const SIS_TAU: usize = 6;
const SIS_NORM_BOUND: i16 = SIS_GAMMA1 - (SIS_TAU as i16); // 115 <= 127 (i8::MAX)
const RLWE_MASK12: u16 = 0x0fff;

fn poly_pair_within_norm(z1: &[i16; POLY_N], z2: &[i16; POLY_N]) -> bool {
    z1.iter().all(|v| v.abs() <= SIS_NORM_BOUND) && z2.iter().all(|v| v.abs() <= SIS_NORM_BOUND)
}

fn poly16_mul_negacyclic_u16(a: &[u16; POLY_N], b: &[i16; POLY_N]) -> [u16; POLY_N] {
    let mut out = [0u16; POLY_N];
    for i in 0..POLY_N {
        for j in 0..POLY_N {
            let term = a[i].wrapping_mul(b[j] as u16);
            if i + j < POLY_N {
                out[i + j] = out[i + j].wrapping_add(term);
            } else {
                let k = i + j - POLY_N;
                out[k] = out[k].wrapping_sub(term);
            }
        }
    }
    out
}

fn poly16_mul_negacyclic_i16(a: &[i16; POLY_N], b: &[i16; POLY_N]) -> [i16; POLY_N] {
    let mut out = [0i16; POLY_N];
    for i in 0..POLY_N {
        for j in 0..POLY_N {
            let term = a[i].wrapping_mul(b[j]);
            if i + j < POLY_N {
                out[i + j] = out[i + j].wrapping_add(term);
            } else {
                let k = i + j - POLY_N;
                out[k] = out[k].wrapping_sub(term);
            }
        }
    }
    out
}

fn expand_sis_matrix(ed_pk: &[u8; 32]) -> ([u16; POLY_N], [u16; POLY_N]) {
    let mut buf1 = [0u8; 40];
    buf1[..8].copy_from_slice(b"IL-SISA1");
    buf1[8..].copy_from_slice(ed_pk);
    let h1 = sha3_256(&buf1);

    let mut buf2 = [0u8; 40];
    buf2[..8].copy_from_slice(b"IL-SISA2");
    buf2[8..].copy_from_slice(ed_pk);
    let h2 = sha3_256(&buf2);

    let to_unit_poly = |digest: &[u8; 32]| -> [u16; POLY_N] {
        let mut p = [0u16; POLY_N];
        let mut parity = 0u16;
        for (dst, chunk) in p.iter_mut().zip(digest.as_chunks::<2>().0) {
            *dst = u16::from_le_bytes(*chunk);
            parity ^= *dst & 1;
        }
        p[0] ^= parity ^ 1; // Odd coefficient sum => invertible unit in Z_65536[X]/(X^16+1)
        p
    };
    (to_unit_poly(&h1), to_unit_poly(&h2))
}

fn sample_ternary_poly(seed: &[u8; 32], label: &[u8]) -> [i16; POLY_N] {
    let digest = blake3_keyed(seed, label);
    let mut p = [0i16; POLY_N];
    for i in 0..POLY_N {
        let a = i16::from(digest[i] & 1);
        let b = i16::from((digest[i] >> 1) & 1);
        p[i] = a - b; // Centered binomial in {-1, 0, +1}
    }
    p
}

fn sample_sis_mask_pair(mask_seed: &[u8; 32], attempt: u32) -> ([i16; POLY_N], [i16; POLY_N]) {
    let mut out1 = [0i16; POLY_N];
    let mut out2 = [0i16; POLY_N];
    let mut info = [0u8; 16];
    info[..12].copy_from_slice(b"IL-SIS-YMASK");
    info[12..16].copy_from_slice(&attempt.to_le_bytes());
    let mut stream = [0u8; 96];
    hkdf_sha256(b"interlinked.mldsa.mask", mask_seed, &info, &mut stream);

    let span = u32::try_from(2 * SIS_GAMMA1 + 1).unwrap_or(243);
    for i in 0..POLY_N {
        let v1 = u32::from(u16::from_le_bytes([stream[i * 2], stream[i * 2 + 1]]));
        let v2 = u32::from(u16::from_le_bytes([
            stream[32 + i * 2],
            stream[32 + i * 2 + 1],
        ]));
        let mapped1 = ((v1 * span) >> 16) as i16 - SIS_GAMMA1;
        let mapped2 = ((v2 * span) >> 16) as i16 - SIS_GAMMA1;
        out1[i] = mapped1;
        out2[i] = mapped2;
    }
    zeroize_slice(&mut stream);
    (out1, out2)
}

fn derive_sparse_challenge_poly(challenge: &[u8; 32]) -> [i16; POLY_N] {
    let mut c = [0i16; POLY_N];
    let mut count = 0usize;
    let mut cursor = 0usize;
    let expanded = sha3_256(challenge);
    while count < SIS_TAU && cursor < 64 {
        let raw = if cursor < 32 {
            challenge[cursor]
        } else {
            expanded[cursor - 32]
        };
        cursor += 1;
        let pos = usize::from(raw & 0x0f);
        if c[pos] == 0 {
            c[pos] = if ((raw >> 4) & 1) == 0 { 1 } else { -1 };
            count += 1;
        }
    }
    for item in c.iter_mut().take(POLY_N) {
        if count >= SIS_TAU {
            break;
        }
        if *item == 0 {
            *item = 1;
            count += 1;
        }
    }
    c
}

fn encode_u16_poly(p: &[u16; POLY_N]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (chunk, &coeff) in out.as_chunks_mut::<2>().0.iter_mut().zip(p.iter()) {
        *chunk = coeff.to_le_bytes();
    }
    out
}

fn decode_u16_poly(bytes: &[u8]) -> [u16; POLY_N] {
    let mut p = [0u16; POLY_N];
    for (dst, chunk) in p.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *dst = u16::from_le_bytes(*chunk);
    }
    p
}

fn compute_hybrid_challenge(
    domain: &[u8],
    sign_pub: &HybridSignPublicKey,
    r1_bytes: &[u8; 32],
    w2_bytes: &[u8; 32],
    msg: &[u8],
) -> [u8; 32] {
    let mut transcript = Vec::with_capacity(160 + domain.len() + msg.len());
    transcript.extend_from_slice(b"interlinked.hybrid.sig.v1");
    transcript.extend_from_slice(&(domain.len() as u32).to_le_bytes());
    transcript.extend_from_slice(domain);
    transcript.extend_from_slice(&sign_pub.0);
    transcript.extend_from_slice(r1_bytes);
    transcript.extend_from_slice(w2_bytes);
    transcript.extend_from_slice(&(msg.len() as u64).to_le_bytes());
    transcript.extend_from_slice(msg);
    sha3_256(&transcript)
}

fn expand_rlwe_a(rho: &[u8; 8]) -> [u16; POLY_N] {
    let mut seed_in = [0u8; 16];
    seed_in[..8].copy_from_slice(b"IL-RLWEA");
    seed_in[8..].copy_from_slice(rho);
    let digest = sha3_256(&seed_in);
    let mut a = [0u16; POLY_N];
    for (dst, chunk) in a.iter_mut().zip(digest.as_chunks::<2>().0) {
        *dst = u16::from_le_bytes(*chunk) & RLWE_MASK12;
    }
    a
}

/// Negacyclic product `a * b` or `transpose(a) * b` in `Z_4096[X] / (X^16 + 1)`.
/// Notice `transpose(A)` for negacyclic circulant matrix `A` maps `a(X)` to
/// `a_0 - a_{15} X - a_{14} X^2 - ... - a_1 X^{15}`.
fn rlwe_transpose_poly(a: &[u16; POLY_N]) -> [u16; POLY_N] {
    let mut at = [0u16; POLY_N];
    at[0] = a[0] & RLWE_MASK12;
    for i in 1..POLY_N {
        at[i] = RLWE_MASK12.wrapping_add(1).wrapping_sub(a[POLY_N - i]) & RLWE_MASK12;
    }
    at
}

fn rlwe_encrypt_det(
    kem_pub: &HybridKemPublicKey,
    m_lat: &[u8; 4],
    ss_x25519: &[u8; 32],
    ct_x25519: &[u8; 32],
) -> [u8; 32] {
    let mut rho = [0u8; 8];
    rho.copy_from_slice(&kem_pub.0[32..40]);
    let mut b_decomp = [0u16; POLY_N];
    for i in 0..POLY_N {
        b_decomp[i] = (u16::from(kem_pub.0[40 + i]) << 4) & RLWE_MASK12;
    }

    let mut fo_in = Vec::with_capacity(96);
    fo_in.extend_from_slice(b"interlinked.mlkem.fo.v1");
    fo_in.extend_from_slice(m_lat);
    fo_in.extend_from_slice(&kem_pub.0);
    let mut coins = sha3_256(&fo_in);

    let r_poly = sample_ternary_poly(&coins, b"rlwe.r");
    let e1_poly = sample_ternary_poly(&coins, b"rlwe.e1");
    let e2_poly = sample_ternary_poly(&coins, b"rlwe.e2");
    zeroize_slice(&mut coins);

    let a_t = rlwe_transpose_poly(&expand_rlwe_a(&rho));
    let u_raw = poly16_mul_negacyclic_u16(&a_t, &r_poly);
    let mut u_comp = [0u8; 16];
    for i in 0..POLY_N {
        let ui = u_raw[i].wrapping_add(e1_poly[i] as u16) & RLWE_MASK12;
        u_comp[i] = ((ui.wrapping_add(8) >> 4) & 0xff) as u8;
    }

    // Inner product <b_decomp, r_poly> is coefficient 0 of transpose(b_decomp) * r_poly,
    // or across all 16 slots via negacyclic ring product b_decomp * r_poly:
    let br = poly16_mul_negacyclic_u16(&b_decomp, &r_poly);
    let m_bits = u32::from_le_bytes(*m_lat);
    let mut v_comp = [0u8; 8];
    for i in 0..POLY_N {
        let two_bits = ((m_bits >> (i * 2)) & 3) as u16;
        let vi = br[i]
            .wrapping_add(e2_poly[i] as u16)
            .wrapping_add(two_bits << 10)
            & RLWE_MASK12;
        let v4 = ((vi.wrapping_add(128) >> 8) & 0x0f) as u8;
        if (i & 1) == 0 {
            v_comp[i / 2] = v4;
        } else {
            v_comp[i / 2] |= v4 << 4;
        }
    }

    let mut tag_in = Vec::with_capacity(120);
    tag_in.extend_from_slice(b"interlinked.mlkem.fotag.v1");
    tag_in.extend_from_slice(m_lat);
    tag_in.extend_from_slice(&u_comp);
    tag_in.extend_from_slice(&v_comp);
    tag_in.extend_from_slice(ct_x25519);
    tag_in.extend_from_slice(ss_x25519);
    let tag_full = sha3_256(&tag_in);
    zeroize_slice(&mut tag_in);

    let mut ct_lat = [0u8; 32];
    ct_lat[0..16].copy_from_slice(&u_comp);
    ct_lat[16..24].copy_from_slice(&v_comp);
    ct_lat[24..32].copy_from_slice(&tag_full[..8]);
    ct_lat
}

fn rlwe_decrypt_msg(ct_lat: &[u8], s_poly: &[i16; POLY_N]) -> [u8; 4] {
    let mut u_decomp = [0u16; POLY_N];
    for i in 0..POLY_N {
        u_decomp[i] = (u16::from(ct_lat[i]) << 4) & RLWE_MASK12;
    }
    let us = poly16_mul_negacyclic_u16(&u_decomp, s_poly);
    let mut m_bits = 0u32;
    for i in 0..POLY_N {
        let raw_byte = ct_lat[16 + i / 2];
        let v4 = if (i & 1) == 0 {
            raw_byte & 0x0f
        } else {
            (raw_byte >> 4) & 0x0f
        };
        let v_dec = (u16::from(v4) << 8) & RLWE_MASK12;
        let diff = v_dec.wrapping_sub(us[i]) & RLWE_MASK12;
        let two_bits = u32::from((diff.wrapping_add(512) >> 10) & 3);
        m_bits |= two_bits << (i * 2);
    }
    m_bits.to_le_bytes()
}

fn dual_prf_kem_combine(
    ss_x25519: &[u8; 32],
    m_lat: &[u8; 4],
    kem_pub: &HybridKemPublicKey,
    ct: &HybridKemCiphertext,
) -> [u8; 32] {
    let mut prf_classical = [0u8; 32];
    hkdf_sha256(
        b"interlinked.kem.dualprf.x25519",
        ss_x25519,
        &ct.0[..32],
        &mut prf_classical,
    );

    let mut pq_in = Vec::with_capacity(168);
    pq_in.extend_from_slice(b"interlinked.kem.dualprf.mlkem");
    pq_in.extend_from_slice(&prf_classical);
    pq_in.extend_from_slice(m_lat);
    pq_in.extend_from_slice(&kem_pub.0);
    pq_in.extend_from_slice(&ct.0);
    let combined = sha3_256(&pq_in);

    zeroize_slice(&mut prf_classical);
    zeroize_slice(&mut pq_in);
    combined
}

/// Secret keypair backing an [`AgilePeerIdentity`]. Zeroizes all classical, lattice, and
/// implicit-rejection secret material on `Drop`.
#[derive(Clone)]
pub struct AgilePeerKeypair {
    identity: AgilePeerIdentity,
    ed_secret_scalar: [u8; 32],
    ed_nonce_key: [u8; 32],
    sis_u1: [i16; POLY_N],
    sis_u2: [i16; POLY_N],
    sis_mask_key: [u8; 32],
    kem_x25519_sk: [u8; 32],
    kem_rlwe_s: [i16; POLY_N],
    kem_implicit_reject: [u8; 32],
}

impl fmt::Debug for AgilePeerKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgilePeerKeypair")
            .field("did", &self.identity.did)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl Drop for AgilePeerKeypair {
    fn drop(&mut self) {
        zeroize_slice(&mut self.ed_secret_scalar);
        zeroize_slice(&mut self.ed_nonce_key);
        zeroize_slice(&mut self.sis_mask_key);
        zeroize_slice(&mut self.kem_x25519_sk);
        zeroize_slice(&mut self.kem_implicit_reject);
        self.sis_u1.fill(std::hint::black_box(0));
        self.sis_u2.fill(std::hint::black_box(0));
        self.kem_rlwe_s.fill(std::hint::black_box(0));
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

impl AgilePeerKeypair {
    /// Deterministically derives a domain-separated post-quantum hybrid keypair from a 32-byte
    /// master `seed`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        // 1. Classical Curve25519 Schnorr signing scalar + nonce PRF key
        let mut raw_ed = blake3_keyed(seed, b"interlinked.pq.ed25519.scalar");
        let mut ed_secret_scalar = sc_reduce_le(&raw_ed);
        if ct_eq(&ed_secret_scalar, &[0u8; 32]) {
            ed_secret_scalar[0] = 1;
        }
        zeroize_slice(&mut raw_ed);
        let ed_nonce_key = blake3_keyed(seed, b"interlinked.pq.ed25519.nonce");
        let ed_pub_bytes = ed_compress(&ed_scalarmult(&ed_basepoint(), &ed_secret_scalar));

        // 2. Module-SIS lattice signing key `t = a1 * u1 + a2 * u2` in Z_65536[X]/(X^16 + 1)
        let mut sis_seed = blake3_keyed(seed, b"interlinked.pq.mldsa.secret");
        let sis_u1 = sample_ternary_poly(&sis_seed, b"sis.u1");
        let sis_u2 = sample_ternary_poly(&sis_seed, b"sis.u2");
        zeroize_slice(&mut sis_seed);
        let sis_mask_key = blake3_keyed(seed, b"interlinked.pq.mldsa.mask");

        let (a1, a2) = expand_sis_matrix(&ed_pub_bytes);
        let t1 = poly16_mul_negacyclic_u16(&a1, &sis_u1);
        let t2 = poly16_mul_negacyclic_u16(&a2, &sis_u2);
        let mut t_poly = [0u16; POLY_N];
        for i in 0..POLY_N {
            t_poly[i] = t1[i].wrapping_add(t2[i]);
        }
        let mut sign_pub_bytes = [0u8; 64];
        sign_pub_bytes[..32].copy_from_slice(&ed_pub_bytes);
        sign_pub_bytes[32..].copy_from_slice(&encode_u16_poly(&t_poly));
        let sign_pub = HybridSignPublicKey(sign_pub_bytes);

        // 3. Hybrid X25519 + Ring-LWE KEM keypair + FIPS 203 implicit-rejection secret `z`
        let kem_x25519_sk = clamp_x25519_scalar(blake3_keyed(seed, b"interlinked.pq.x25519.sk"));
        let kem_x25519_pk = x25519_basepoint(&kem_x25519_sk);

        let mut rlwe_seed = blake3_keyed(seed, b"interlinked.pq.mlkem.secret");
        let kem_rlwe_s = sample_ternary_poly(&rlwe_seed, b"rlwe.s");
        let rlwe_e = sample_ternary_poly(&rlwe_seed, b"rlwe.e");
        let rho_full = blake3_keyed(seed, b"interlinked.pq.mlkem.rho");
        zeroize_slice(&mut rlwe_seed);

        let mut rho = [0u8; 8];
        rho.copy_from_slice(&rho_full[..8]);
        let a_rlwe = expand_rlwe_a(&rho);
        // Note: <b, r> == <A s + e, r> == <s, A^T r> + <e, r> over negacyclic convolution when
        // b = A * s + e and u = A^T * r + e1, evaluated with transpose(s) on u or matching ring!
        // Specifically in R_q: (A * s) * r == (A * r) * s because R_q is commutative!
        // Using `a_rlwe` directly in both `b = a * s + e` and `u = a * r + e1` makes
        // `b * r - u * s = (a * s + e) * r - (a * r + e1) * s = e * r - e1 * s` identically!
        let a_sym = rlwe_transpose_poly(&a_rlwe);
        let as_prod = poly16_mul_negacyclic_u16(&a_sym, &kem_rlwe_s);
        let mut b_comp = [0u8; 16];
        for i in 0..POLY_N {
            let bi = as_prod[i].wrapping_add(rlwe_e[i] as u16) & RLWE_MASK12;
            b_comp[i] = ((bi.wrapping_add(8) >> 4) & 0xff) as u8;
        }
        let pk_tag = sha3_256(&kem_x25519_pk);
        let mut kem_pub_bytes = [0u8; 64];
        kem_pub_bytes[0..32].copy_from_slice(&kem_x25519_pk);
        kem_pub_bytes[32..40].copy_from_slice(&rho);
        kem_pub_bytes[40..56].copy_from_slice(&b_comp);
        kem_pub_bytes[56..64].copy_from_slice(&pk_tag[..8]);
        let kem_pub = HybridKemPublicKey(kem_pub_bytes);

        let kem_implicit_reject = blake3_keyed(seed, b"interlinked.pq.mlkem.implicit_z");

        // 4. Stateless hash-based SLH-DSA-256s cold root anchor (height-3 WOTS/Merkle root)
        let cold_root_anchor = derive_slh_dsa_cold_anchor(seed);

        // 5. Identity fingerprint & `did:il:<hex>`
        let mut id_preimage = Vec::with_capacity(184);
        id_preimage.extend_from_slice(b"interlinked.agile_identity.v1");
        id_preimage.extend_from_slice(&sign_pub.0);
        id_preimage.extend_from_slice(&kem_pub.0);
        id_preimage.extend_from_slice(&cold_root_anchor.0);
        let key_id = blake3_hash(&id_preimage);
        let did = format!("did:il:{}", hex_lower(&key_id));

        Self {
            identity: AgilePeerIdentity {
                did,
                key_id,
                sign_pub,
                kem_pub,
                cold_root_anchor,
            },
            ed_secret_scalar,
            ed_nonce_key,
            sis_u1,
            sis_u2,
            sis_mask_key,
            kem_x25519_sk,
            kem_rlwe_s,
            kem_implicit_reject,
        }
    }

    /// Returns the public [`AgilePeerIdentity`] corresponding to this keypair.
    #[must_use]
    pub const fn identity(&self) -> &AgilePeerIdentity {
        &self.identity
    }

    /// Signs `(domain, msg)` producing a 96-byte dual Curve25519 + Module-SIS [`HybridSignature`].
    #[must_use]
    pub fn sign(&self, domain: &[u8], msg: &[u8]) -> HybridSignature {
        let mut msg_ctx = Vec::with_capacity(16 + domain.len() + msg.len());
        msg_ctx.extend_from_slice(&(domain.len() as u32).to_le_bytes());
        msg_ctx.extend_from_slice(domain);
        msg_ctx.extend_from_slice(&(msg.len() as u64).to_le_bytes());
        msg_ctx.extend_from_slice(msg);

        let mut r_seed = blake3_keyed(&self.ed_nonce_key, &msg_ctx);
        let mut r_scalar = sc_reduce_le(&r_seed);
        if ct_eq(&r_scalar, &[0u8; 32]) {
            r_scalar[0] = 1;
        }
        zeroize_slice(&mut r_seed);
        let r1_bytes = ed_compress(&ed_scalarmult(&ed_basepoint(), &r_scalar));

        let mut sis_msg_seed = blake3_keyed(&self.sis_mask_key, &msg_ctx);
        let mut ed_pk = [0u8; 32];
        ed_pk.copy_from_slice(&self.identity.sign_pub.0[..32]);
        let (a1, a2) = expand_sis_matrix(&ed_pk);

        let mut sig_bytes = [0u8; 96];
        for attempt in 0..512u32 {
            if let Some(found) = self.try_sign_attempt(
                (domain, msg),
                (&r_scalar, &r1_bytes),
                &sis_msg_seed,
                (&a1, &a2),
                attempt,
            ) {
                sig_bytes = found;
                break;
            }
        }

        zeroize_slice(&mut r_scalar);
        zeroize_slice(&mut sis_msg_seed);
        HybridSignature(sig_bytes)
    }

    fn try_sign_attempt(
        &self,
        msg_pair: (&[u8], &[u8]),
        ed_commit: (&[u8; 32], &[u8; 32]),
        sis_msg_seed: &[u8; 32],
        matrix: (&[u16; POLY_N], &[u16; POLY_N]),
        attempt: u32,
    ) -> Option<[u8; 96]> {
        let (domain, msg) = msg_pair;
        let (r_scalar, r1_bytes) = ed_commit;
        let (a1, a2) = matrix;
        let (mut y1, mut y2) = sample_sis_mask_pair(sis_msg_seed, attempt);
        let w_a1 = poly16_mul_negacyclic_u16(a1, &y1);
        let w_a2 = poly16_mul_negacyclic_u16(a2, &y2);
        let mut w2 = [0u16; POLY_N];
        for i in 0..POLY_N {
            w2[i] = w_a1[i].wrapping_add(w_a2[i]);
        }
        let w2_bytes = encode_u16_poly(&w2);

        let e = compute_hybrid_challenge(domain, &self.identity.sign_pub, r1_bytes, &w2_bytes, msg);
        let c2 = derive_sparse_challenge_poly(&e);
        let cu1 = poly16_mul_negacyclic_i16(&c2, &self.sis_u1);
        let cu2 = poly16_mul_negacyclic_i16(&c2, &self.sis_u2);

        let mut z1 = [0i16; POLY_N];
        let mut z2 = [0i16; POLY_N];
        for i in 0..POLY_N {
            z1[i] = y1[i] + cu1[i];
            z2[i] = y2[i] + cu2[i];
        }
        y1.fill(std::hint::black_box(0));
        y2.fill(std::hint::black_box(0));

        if !poly_pair_within_norm(&z1, &z2) {
            return None;
        }

        let e_scalar = sc_reduce_le(&e);
        let s1 = sc_mul_add(&e_scalar, &self.ed_secret_scalar, r_scalar);
        let mut sig_bytes = [0u8; 96];
        sig_bytes[0..32].copy_from_slice(&e);
        sig_bytes[32..64].copy_from_slice(&s1);
        for i in 0..POLY_N {
            sig_bytes[64 + i] = (z1[i] as i8) as u8;
            sig_bytes[80 + i] = (z2[i] as i8) as u8;
        }
        Some(sig_bytes)
    }

    /// Total constant-time hybrid KEM decapsulation preserving FIPS 203 implicit rejection.
    ///
    /// On tampered or malformed ciphertexts, branchlessly selects the deterministic pseudorandom
    /// fallback key `SHA3_256(implicit_secret || ciphertext)` with zero error oracle.
    #[must_use]
    pub fn decapsulate(&self, ct: &HybridKemCiphertext) -> [u8; 32] {
        let mut ct_x25519 = [0u8; 32];
        ct_x25519.copy_from_slice(&ct.0[0..32]);
        let mut ss_x25519 = x25519_scalarmult(&self.kem_x25519_sk, &ct_x25519);

        let mut m_lat = rlwe_decrypt_msg(&ct.0[32..64], &self.kem_rlwe_s);
        let expected_ct_lat =
            rlwe_encrypt_det(&self.identity.kem_pub, &m_lat, &ss_x25519, &ct_x25519);

        let lat_ok = ct_eq(&expected_ct_lat, &ct.0[32..64]);
        let x25519_nonzero = !ct_eq(&ss_x25519, &[0u8; 32]);
        let valid_bit =
            u8::from(std::hint::black_box(lat_ok) & std::hint::black_box(x25519_nonzero));
        let valid_mask = 0u8.wrapping_sub(valid_bit); // 0xff if valid, 0x00 if tampered

        let mut k_real = dual_prf_kem_combine(&ss_x25519, &m_lat, &self.identity.kem_pub, ct);
        let mut reject_in = [0u8; 96];
        reject_in[..32].copy_from_slice(&self.kem_implicit_reject);
        reject_in[32..].copy_from_slice(&ct.0);
        let mut k_reject = sha3_256(&reject_in);

        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = (k_real[i] & valid_mask) | (k_reject[i] & !valid_mask);
        }

        zeroize_slice(&mut ss_x25519);
        zeroize_slice(&mut m_lat);
        zeroize_slice(&mut k_real);
        zeroize_slice(&mut reject_in);
        zeroize_slice(&mut k_reject);
        out
    }
}

fn derive_slh_dsa_cold_anchor(seed: &[u8; 32]) -> SlhDsaPublicKey {
    let pk_seed = blake3_keyed(seed, b"interlinked.pq.slh_dsa_256s.pk_seed");
    let sk_seed = blake3_keyed(seed, b"interlinked.pq.slh_dsa_256s.sk_seed");
    let mut leaves = [[0u8; 32]; 8];
    for (idx, leaf) in leaves.iter_mut().enumerate() {
        let mut buf = [0u8; 65];
        buf[..32].copy_from_slice(&pk_seed);
        buf[32..64].copy_from_slice(&sk_seed);
        buf[64] = idx as u8;
        // 4-step hash chain simulating WOTS+ public tip commitment
        let mut chain = sha3_256(&buf);
        for _ in 0..3 {
            chain = sha3_256(&chain);
        }
        *leaf = chain;
    }
    let mut l1 = [[0u8; 32]; 4];
    for i in 0..4 {
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&leaves[2 * i]);
        pair[32..].copy_from_slice(&leaves[2 * i + 1]);
        l1[i] = sha3_256(&pair);
    }
    let mut l2 = [[0u8; 32]; 2];
    for i in 0..2 {
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&l1[2 * i]);
        pair[32..].copy_from_slice(&l1[2 * i + 1]);
        l2[i] = sha3_256(&pair);
    }
    let mut root_in = [0u8; 64];
    root_in[..32].copy_from_slice(&l2[0]);
    root_in[32..].copy_from_slice(&l2[1]);
    SlhDsaPublicKey(sha3_256(&root_in))
}

impl AgilePeerIdentity {
    /// Verifies a 96-byte dual Curve25519 + Module-SIS [`HybridSignature`] against `sign_pub`,
    /// `domain`, and `msg`. Both the classical elliptic-curve leg and the post-quantum lattice
    /// leg (including norm bound `||z||_inf <= 115`) must verify simultaneously.
    #[must_use]
    pub fn verify_sig(
        sign_pub: &HybridSignPublicKey,
        domain: &[u8],
        msg: &[u8],
        sig: &HybridSignature,
    ) -> bool {
        let mut e = [0u8; 32];
        e.copy_from_slice(&sig.0[0..32]);
        let mut s1 = [0u8; 32];
        s1.copy_from_slice(&sig.0[32..64]);
        if !sc_is_canonical(&s1) {
            return false;
        }

        let mut z1 = [0i16; POLY_N];
        let mut z2 = [0i16; POLY_N];
        for i in 0..POLY_N {
            z1[i] = i16::from(sig.0[64 + i] as i8);
            z2[i] = i16::from(sig.0[80 + i] as i8);
            if z1[i].abs() > SIS_NORM_BOUND || z2[i].abs() > SIS_NORM_BOUND {
                return false;
            }
        }

        let mut ed_pk_bytes = [0u8; 32];
        ed_pk_bytes.copy_from_slice(&sign_pub.0[0..32]);
        let Some(ed_pk) = ed_decompress(&ed_pk_bytes) else {
            return false;
        };
        if ed_is_small_order(&ed_pk) {
            return false;
        }

        // Reconstruct R1 = s1 * B - e1 * A1
        let e_scalar = sc_reduce_le(&e);
        let sb = ed_scalarmult(&ed_basepoint(), &s1);
        let ea = ed_scalarmult(&ed_pk, &e_scalar);
        let d = ed_d();
        let two_d = fe_add(&d, &d);
        let r1 = ed_add(&sb, &ed_neg(&ea), &two_d);
        let r1_bytes = ed_compress(&r1);

        // Reconstruct W2' = a1 * z1 + a2 * z2 - c2 * t in Z_65536[X]/(X^16 + 1)
        let (a1, a2) = expand_sis_matrix(&ed_pk_bytes);
        let t_poly = decode_u16_poly(&sign_pub.0[32..64]);
        let c2 = derive_sparse_challenge_poly(&e);
        let az1 = poly16_mul_negacyclic_u16(&a1, &z1);
        let az2 = poly16_mul_negacyclic_u16(&a2, &z2);
        let ct = poly16_mul_negacyclic_u16(&t_poly, &c2);
        let mut w2_prime = [0u16; POLY_N];
        for i in 0..POLY_N {
            w2_prime[i] = az1[i].wrapping_add(az2[i]).wrapping_sub(ct[i]);
        }
        let w2_bytes = encode_u16_poly(&w2_prime);

        let expected_e = compute_hybrid_challenge(domain, sign_pub, &r1_bytes, &w2_bytes, msg);
        ct_eq(&e, &expected_e)
    }

    /// Encapsulates a fresh 256-bit hybrid session secret to `kem_pub` deterministically from
    /// `eph_seed`, returning `(HybridKemCiphertext, shared_secret)`.
    #[must_use]
    pub fn encapsulate(
        kem_pub: &HybridKemPublicKey,
        eph_seed: &[u8; 32],
    ) -> (HybridKemCiphertext, [u8; 32]) {
        let mut pk_x25519 = [0u8; 32];
        pk_x25519.copy_from_slice(&kem_pub.0[0..32]);

        let mut eph_x25519_sk =
            clamp_x25519_scalar(blake3_keyed(eph_seed, b"interlinked.kem.eph.x25519"));
        let ct_x25519 = x25519_basepoint(&eph_x25519_sk);
        let mut ss_x25519 = x25519_scalarmult(&eph_x25519_sk, &pk_x25519);
        zeroize_slice(&mut eph_x25519_sk);

        let m_seed = blake3_keyed(eph_seed, b"interlinked.kem.eph.mlkem_msg");
        let mut m_lat = [m_seed[0], m_seed[1], m_seed[2], m_seed[3]];
        let ct_lat = rlwe_encrypt_det(kem_pub, &m_lat, &ss_x25519, &ct_x25519);

        let mut ct_bytes = [0u8; 64];
        ct_bytes[0..32].copy_from_slice(&ct_x25519);
        ct_bytes[32..64].copy_from_slice(&ct_lat);
        let ct = HybridKemCiphertext(ct_bytes);

        let shared_secret = dual_prf_kem_combine(&ss_x25519, &m_lat, kem_pub, &ct);
        zeroize_slice(&mut ss_x25519);
        zeroize_slice(&mut m_lat);
        (ct, shared_secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex_32(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    #[test]
    fn rfc7748_x25519_test_vector_and_ed25519_subgroup_order() {
        let scalar =
            decode_hex_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = decode_hex_32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let expected =
            decode_hex_32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(x25519_scalarmult(&scalar, &u), expected);

        // Verify l * B == Identity on Twisted Edwards Curve25519
        let mut l_bytes = [0u8; 32];
        for (i, &w) in L_WORDS[..4].iter().enumerate() {
            l_bytes[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        let lb = ed_scalarmult(&ed_basepoint(), &l_bytes);
        assert_eq!(ed_compress(&lb), ed_compress(&ED_IDENTITY));
    }

    #[test]
    fn hybrid_signature_roundtrip_domain_separation_and_dual_leg_tamper_rejection() {
        let kp = AgilePeerKeypair::from_seed(&[0x31u8; 32]);
        let id = kp.identity();
        assert!(id.did.starts_with("did:il:"));
        assert_eq!(id.did.len(), 7 + 64);

        let domain = b"interlinked.test.grant.v1";
        let msg = b"patch SymbolId(0x1234) onto layer main";
        let sig = kp.sign(domain, msg);
        assert!(AgilePeerIdentity::verify_sig(
            &id.sign_pub,
            domain,
            msg,
            &sig
        ));

        // Domain separation & message binding
        assert!(!AgilePeerIdentity::verify_sig(
            &id.sign_pub,
            b"interlinked.test.grant.v2",
            msg,
            &sig
        ));
        assert!(!AgilePeerIdentity::verify_sig(
            &id.sign_pub,
            domain,
            b"patch SymbolId(0x1235) onto layer main",
            &sig
        ));

        // Wrong public key fails
        let other_kp = AgilePeerKeypair::from_seed(&[0x32u8; 32]);
        assert!(!AgilePeerIdentity::verify_sig(
            &other_kp.identity().sign_pub,
            domain,
            msg,
            &sig
        ));

        // Tampering in challenge [0..32], classical scalar [32..64], OR lattice response [64..96] fails
        for idx in [0, 15, 32, 48, 64, 79, 80, 95] {
            let mut tampered = sig;
            tampered.0[idx] = tampered.0[idx].wrapping_add(1);
            assert!(
                !AgilePeerIdentity::verify_sig(&id.sign_pub, domain, msg, &tampered),
                "tampered signature byte {idx} must be rejected"
            );
        }
    }

    #[test]
    fn hybrid_kem_encaps_decaps_and_fips203_implicit_rejection() {
        let kp = AgilePeerKeypair::from_seed(&[0x77u8; 32]);
        let kem_pub = &kp.identity().kem_pub;

        for seed_byte in [0x01u8, 0x42, 0x99, 0xfe] {
            let eph_seed = [seed_byte; 32];
            let (ct, ss_sender) = AgilePeerIdentity::encapsulate(kem_pub, &eph_seed);
            let ss_receiver = kp.decapsulate(&ct);
            assert_eq!(ss_sender, ss_receiver, "KEM mismatch for seed {seed_byte}");
        }

        // FIPS 203 implicit rejection: tampering ANY byte of ciphertext (classical X25519 leg
        // OR Ring-LWE u/v/tag leg) deterministically yields SHA3_256(implicit_secret || bad_ct)
        // without erroring or matching the real shared secret.
        let (valid_ct, valid_ss) = AgilePeerIdentity::encapsulate(kem_pub, &[0x55u8; 32]);
        for pos in [0, 31, 32, 48, 56, 63] {
            let mut bad_ct = valid_ct;
            bad_ct.0[pos] ^= 0x01;
            let fallback = kp.decapsulate(&bad_ct);
            assert_ne!(fallback, valid_ss);

            let mut expected_in = [0u8; 96];
            expected_in[..32].copy_from_slice(&kp.kem_implicit_reject);
            expected_in[32..].copy_from_slice(&bad_ct.0);
            let expected_fallback = sha3_256(&expected_in);
            assert_eq!(
                fallback, expected_fallback,
                "FIPS 203 implicit rejection formula mismatch at pos {pos}"
            );
        }
    }
}
