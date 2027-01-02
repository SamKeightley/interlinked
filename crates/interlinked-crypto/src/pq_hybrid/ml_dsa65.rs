//! Pure-Rust zero-dependency NIST FIPS 204 `ML-DSA-65` over `R_q = Z_8380417[X] / (X^256 + 1)`.
//!
//! Parameters (`FIPS 204` Table 1 & Table 2, Security Category 3):
//! - `n = 256`, `q = 8_380_417`, `d = 13`, `k = 6`, `l = 5`, `eta = 4`
//! - `tau = 49`, `beta = 196`, `gamma1 = 2^19 = 524_288`, `gamma2 = (q - 1) / 32 = 261_888`
//! - `omega = 55`, `c_tilde = 48` bytes (`2 * lambda / 8`, `lambda = 192`)
//! - 256-point NTT (`zeta = 1753 mod 8_380_417` in 8-bit bit-reversed order)
//! - Constant-time branch-free modular arithmetic (3-fold `reduce_q`, `black_box`-guarded
//!   `add_q`/`sub_q`/`centered`/`canonical`/`abs_centered`, branch-free `decompose`, and
//!   non-short-circuiting infinity-norm checks, ported from `xcr-crypto` `Apache-2.0`).

use std::fmt;
use std::hint::black_box;

use crate::CryptoError;
use crate::aead::ct_eq;
use crate::hashes::{Shake128, Shake256, shake256_squeezed};
use crate::kdf::zeroize_slice;

/// Byte length of an `ML-DSA-65` public key (`32 + 6 * 320 = 1952`).
pub const ML_DSA65_PK_BYTES: usize = 1952;
/// Byte length of an `ML-DSA-65` secret key (`32 + 32 + 64 + 5*128 + 6*128 + 6*416 = 4032`).
pub const ML_DSA65_SK_BYTES: usize = 4032;
/// Byte length of an `ML-DSA-65` signature (`48 + 5*640 + 55 + 6 = 3309`).
pub const ML_DSA65_SIG_BYTES: usize = 3309;
/// Maximum FIPS 204 pure-mode context string length (`255` bytes).
pub const ML_DSA65_MAX_CONTEXT_BYTES: usize = 255;

const N: usize = 256;
const K: usize = 6;
const L: usize = 5;
const Q: i32 = 8_380_417;
const D: u32 = 13;
const ETA: i32 = 4;
const TAU: usize = 49;
const BETA: i32 = 196; // TAU * ETA = 49 * 4
const GAMMA1: i32 = 1 << 19; // 524_288
const GAMMA2: i32 = (Q - 1) >> 5; // 261_888
const TWO_GAMMA2: i32 = GAMMA2 << 1; // 523_776 = (Q - 1) / 16
const HALF_Q: i32 = (Q - 1) >> 1; // 4_190_208
const OMEGA: usize = 55;
const C_TILDE_BYTES: usize = 48;
const INV_256_MOD_Q: i32 = 8_347_681; // 256 * 8_347_681 = 255 * 8_380_417 + 1

type Poly = [i32; N];
type VecL = [Poly; L];
type VecK = [Poly; K];

const fn bitrev8(x: usize) -> u32 {
    let mut r = 0u32;
    let mut i = 0;
    while i < 8 {
        if ((x >> i) & 1) == 1 {
            r |= 1 << (7 - i);
        }
        i += 1;
    }
    r
}

const fn reduce_q_const(x: u64) -> i32 {
    const LO: u64 = (1 << 23) - 1;
    const fn fold(v: u64) -> u64 {
        let hi = v >> 23;
        (hi << 13) - hi + (v & LO)
    }
    let r = fold(fold(fold(x))) as i64 - Q as i64;
    if r < 0 {
        (r + Q as i64) as i32
    } else {
        r as i32
    }
}

const fn mod_pow_dsa(mut base: u64, mut exp: u32) -> i32 {
    let mut acc = 1u64;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = reduce_q_const(acc * base) as u64;
        }
        base = reduce_q_const(base * base) as u64;
        exp >>= 1;
    }
    acc as i32
}

const fn compute_dsa_zetas() -> [i32; 256] {
    let mut out = [0i32; 256];
    let mut i = 0;
    while i < 256 {
        out[i] = mod_pow_dsa(1753, bitrev8(i));
        i += 1;
    }
    out
}

const ZETAS: [i32; 256] = compute_dsa_zetas();
const _: () = assert!(mod_pow_dsa(1753, 256) == Q - 1);
const _: () = assert!(reduce_q_const(256u64 * INV_256_MOD_Q as u64) == 1);

/// NIST FIPS 204 `ML-DSA-65` public key (`1,952` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlDsa65PublicKey(pub Box<[u8; ML_DSA65_PK_BYTES]>);

impl MlDsa65PublicKey {
    /// Borrows the raw `1,952`-byte FIPS 204 public key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_DSA65_PK_BYTES] {
        &self.0
    }

    /// Constructs a public key from an exact `1,952`-byte array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; ML_DSA65_PK_BYTES]) -> Self {
        Self(Box::new(bytes))
    }
}

/// NIST FIPS 204 `ML-DSA-65` secret key (`4,032` bytes). Zeroized on `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa65SecretKey(Box<[u8; ML_DSA65_SK_BYTES]>);

impl MlDsa65SecretKey {
    /// Borrows the raw `4,032`-byte FIPS 204 secret key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_DSA65_SK_BYTES] {
        &self.0
    }

    /// Constructs a secret key from an exact `4,032`-byte array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; ML_DSA65_SK_BYTES]) -> Self {
        Self(Box::new(bytes))
    }
}

impl fmt::Debug for MlDsa65SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65SecretKey")
            .field("sk", &"<redacted>")
            .finish()
    }
}

impl Drop for MlDsa65SecretKey {
    fn drop(&mut self) {
        zeroize_slice(&mut *self.0);
    }
}

/// NIST FIPS 204 `ML-DSA-65` signature (`3,309` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlDsa65Signature(pub Box<[u8; ML_DSA65_SIG_BYTES]>);

impl MlDsa65Signature {
    /// Borrows the raw `3,309`-byte FIPS 204 signature slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_DSA65_SIG_BYTES] {
        &self.0
    }

    /// Constructs a signature from an exact `3,309`-byte array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; ML_DSA65_SIG_BYTES]) -> Self {
        Self(Box::new(bytes))
    }
}

// ============================================================================
// Branch-Free Modular Arithmetic on Canonical Representatives in [0, q)
// ============================================================================

#[inline]
const fn add_q(a: i32, b: i32) -> i32 {
    let s = a + b - Q;
    s + (black_box(s >> 31) & Q)
}

#[inline]
const fn sub_q(a: i32, b: i32) -> i32 {
    let s = a - b;
    s + (black_box(s >> 31) & Q)
}

/// `x mod q` for `x < 2^46` using 3 folds of `2^23 ≡ 2^13 - 1 (mod q)` and one masked subtraction.
#[inline]
const fn reduce_q(x: u64) -> i32 {
    const LO: u64 = (1 << 23) - 1;
    #[inline]
    const fn fold(v: u64) -> u64 {
        let hi = v >> 23;
        (hi << 13) - hi + (v & LO)
    }
    let r = fold(fold(fold(x))) as i64 - Q as i64;
    (r + (black_box(r >> 63) & Q as i64)) as i32
}

#[inline]
const fn mul_q(a: i32, b: i32) -> i32 {
    reduce_q(a as u64 * b as u64)
}

/// Canonical `[0, q)` to centered `(-(q-1)/2, (q-1)/2]`, i.e. `r mod± q`.
#[inline]
const fn centered(a: i32) -> i32 {
    a - (black_box((HALF_Q - a) >> 31) & Q)
}

/// Any value in `(-q, q)` to canonical `[0, q)`.
#[inline]
const fn canonical(a: i32) -> i32 {
    a + (black_box(a >> 31) & Q)
}

#[inline]
const fn abs_centered(a: i32) -> i32 {
    let c = centered(a);
    let mask = black_box(c >> 31);
    (c ^ mask) - mask
}

#[inline]
const fn abs_i32_ct(c: i32) -> i32 {
    let mask = black_box(c >> 31);
    (c ^ mask) - mask
}

/// Non-short-circuiting FIPS 204 infinity norm check across `polys`.
/// Returns `true` iff any coefficient has `|c mod± q| >= bound`.
fn exceeds(polys: &[Poly], bound: i32) -> bool {
    let limit = bound - 1;
    let mut bad = 0u8;
    for p in polys {
        for &c in p {
            bad |= (((limit - abs_centered(c)) >> 31) as u8) & 1;
        }
    }
    black_box(bad) != 0
}

/// FIPS 204 Algorithm 41: forward 256-point `NTT` over `Z_8380417[X]/(X^256 + 1)`.
fn ntt(w: &mut Poly) {
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < N {
            m += 1;
            let z = ZETAS[m];
            for j in start..(start + len) {
                let t = mul_q(z, w[j + len]);
                let wj = w[j];
                w[j + len] = sub_q(wj, t);
                w[j] = add_q(wj, t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// FIPS 204 Algorithm 42: inverse 256-point `NTT^-1` over `Z_8380417[X]/(X^256 + 1)`.
fn inv_ntt(w: &mut Poly) {
    let mut m = 256usize;
    let mut len = 1usize;
    while len < N {
        let mut start = 0usize;
        while start < N {
            m -= 1;
            let z = ZETAS[m];
            for j in start..(start + len) {
                let t = w[j];
                let w_hi = w[j + len];
                w[j] = add_q(t, w_hi);
                w[j + len] = mul_q(z, sub_q(w_hi, t));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in w.iter_mut() {
        *coeff = mul_q(*coeff, INV_256_MOD_Q);
    }
}

fn ntt_mul(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = mul_q(a[i], b[i]);
    }
    out
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = add_q(a[i], b[i]);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = sub_q(a[i], b[i]);
    }
    out
}

/// FIPS 204 Algorithm 35: `Power2Round(r)` with `d = 13` for canonical `r in [0, q)`.
/// Returns `(r1, r0_centered)` where `r = r1 * 2^13 + r0_centered`.
#[inline]
const fn power2round(r: i32) -> (i32, i32) {
    let hi = (r + (1 << (D - 1)) - 1) >> D;
    let lo = r - (hi << D);
    (hi, lo)
}

/// FIPS 204 Algorithm 36: branch-free `Decompose(r)` for `gamma2 = (q - 1) / 32` (`m = 16`).
/// Returns `(r1, r0_centered)` including the `r - r0 = q - 1` wrap case.
#[inline]
const fn decompose(r: i32) -> (i32, i32) {
    let mut r1 = (r + 127) >> 7;
    r1 = (r1 * 1_025 + (1 << 21)) >> 22;
    r1 &= 15;
    let mut r0 = r - r1 * TWO_GAMMA2;
    r0 -= black_box((HALF_Q - r0) >> 31) & Q;
    (r1, r0)
}

#[inline]
const fn high_bits(r: i32) -> i32 {
    decompose(r).0
}

/// FIPS 204 Algorithm 39: `MakeHint(z, r)` (for canonical `z, r in [0, q)`).
#[inline]
const fn make_hint(z: i32, r: i32) -> bool {
    high_bits(r) != high_bits(add_q(r, z))
}

/// FIPS 204 Algorithm 40: `UseHint(h, r)` (`m = 16`). Public verification data only.
#[inline]
const fn use_hint(h: bool, r: i32) -> i32 {
    let (r1, r0) = decompose(r);
    if !h {
        return r1;
    }
    if r0 > 0 {
        (r1 + 1) & 15
    } else {
        (r1 + 15) & 15
    }
}

/// FIPS 204 Algorithm 30: `RejNTTPoly` from `SHAKE128(rho || col_s || row_r)` (public data).
fn rej_ntt_poly(rho: &[u8; 32], col_s: u8, row_r: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.absorb(rho);
    xof.absorb(&[col_s, row_r]);
    xof.finalize_absorb();

    let mut a = [0i32; N];
    let mut idx = 0usize;
    let mut triple = [0u8; 3];
    while idx < N {
        xof.squeeze(&mut triple);
        let candidate = u32::from(triple[0])
            | (u32::from(triple[1]) << 8)
            | (u32::from(triple[2] & 0x7f) << 16);
        if candidate < (Q as u32) {
            a[idx] = candidate as i32;
            idx += 1;
        }
    }
    a
}

fn expand_a(rho: &[u8; 32]) -> [[Poly; L]; K] {
    let mut mat = [[[0i32; N]; L]; K];
    for (r, row) in mat.iter_mut().enumerate() {
        for (s, cell) in row.iter_mut().enumerate() {
            *cell = rej_ntt_poly(rho, s as u8, r as u8);
        }
    }
    mat
}

/// FIPS 204 Algorithm 31 (`eta = 4`): `RejBoundedPoly` from `SHAKE256(rho_prime || nonce_le16)`.
fn rej_bounded_poly_eta4(rho_prime: &[u8; 64], nonce: u16) -> Poly {
    let mut xof = Shake256::new();
    xof.absorb(rho_prime);
    xof.absorb(&nonce.to_le_bytes());
    xof.finalize_absorb();

    let mut p = [0i32; N];
    let mut idx = 0usize;
    let mut byte = [0u8; 1];
    while idx < N {
        xof.squeeze(&mut byte);
        let z0 = byte[0] & 0x0f;
        let z1 = byte[0] >> 4;
        if z0 < 9 {
            p[idx] = canonical(ETA - i32::from(z0));
            idx += 1;
        }
        if idx < N && z1 < 9 {
            p[idx] = canonical(ETA - i32::from(z1));
            idx += 1;
        }
    }
    p
}

/// FIPS 204 Algorithm 34 (`gamma1 = 2^19`): `ExpandMask` polynomial at `nonce`.
fn expand_mask_poly(rho_pp: &[u8; 64], nonce: u16) -> Poly {
    let mut raw = [0u8; 640];
    shake256_squeezed(&[rho_pp, &nonce.to_le_bytes()], &mut raw);
    let out = unpack_poly_gamma1(&raw);
    zeroize_slice(&mut raw);
    out
}

/// FIPS 204 Algorithm 29 (`tau = 49`): `SampleInBall` over 48-byte `c_tilde`.
fn sample_in_ball(c_tilde: &[u8; C_TILDE_BYTES]) -> Poly {
    let mut xof = Shake256::new();
    xof.absorb(c_tilde);
    xof.finalize_absorb();

    let mut sign_bytes = [0u8; 8];
    xof.squeeze(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);

    let mut c = [0i32; N];
    let mut one_byte = [0u8; 1];
    for i in (N - TAU)..N {
        let j = loop {
            xof.squeeze(&mut one_byte);
            let cand = usize::from(one_byte[0]);
            if cand <= i {
                break cand;
            }
        };
        c[i] = c[j];
        c[j] = if (signs & 1) == 1 { Q - 1 } else { 1 };
        signs >>= 1;
    }
    c
}

// ============================================================================
// Bit-Packing & FIPS 204 Key / Signature Codecs
// ============================================================================

fn pack_poly_t1(p: &Poly, dst: &mut [u8]) {
    for (grp, chunk) in dst.as_chunks_mut::<5>().0.iter_mut().take(64).enumerate() {
        let mut acc = 0u64;
        for j in 0..4 {
            acc |= u64::from((p[4 * grp + j] as u32) & 0x03ff) << (10 * j);
        }
        chunk.copy_from_slice(&acc.to_le_bytes()[..5]);
    }
}

fn unpack_poly_t1(src: &[u8]) -> Poly {
    let mut p = [0i32; N];
    for (grp, chunk) in src.as_chunks::<5>().0.iter().take(64).enumerate() {
        let mut buf = [0u8; 8];
        buf[..5].copy_from_slice(chunk);
        let acc = u64::from_le_bytes(buf);
        for j in 0..4 {
            p[4 * grp + j] = ((acc >> (10 * j)) & 0x03ff) as i32;
        }
    }
    p
}

fn pack_poly_eta4(p: &Poly, dst: &mut [u8]) {
    for (idx, out_b) in dst.iter_mut().take(128).enumerate() {
        let c0 = (ETA - centered(p[2 * idx])) as u8;
        let c1 = (ETA - centered(p[2 * idx + 1])) as u8;
        *out_b = (c0 & 0x0f) | ((c1 & 0x0f) << 4);
    }
}

fn unpack_poly_eta4(src: &[u8]) -> Poly {
    let mut p = [0i32; N];
    for (idx, &b) in src.iter().take(128).enumerate() {
        let w0 = i32::from(b & 0x0f).min(2 * ETA);
        let w1 = i32::from(b >> 4).min(2 * ETA);
        p[2 * idx] = canonical(ETA - w0);
        p[2 * idx + 1] = canonical(ETA - w1);
    }
    p
}

fn pack_poly_t0(p: &Poly, dst: &mut [u8]) {
    const B: i32 = 1 << (D - 1); // 4096
    for (grp, chunk) in dst.as_chunks_mut::<13>().0.iter_mut().take(32).enumerate() {
        let mut acc = 0u128;
        for j in 0..8 {
            let w = (B - centered(p[8 * grp + j])) as u128;
            acc |= (w & 0x1fff) << (13 * j);
        }
        chunk.copy_from_slice(&acc.to_le_bytes()[..13]);
    }
}

fn unpack_poly_t0(src: &[u8]) -> Poly {
    const B: i32 = 1 << (D - 1); // 4096
    let mut p = [0i32; N];
    for (grp, chunk) in src.as_chunks::<13>().0.iter().take(32).enumerate() {
        let mut buf = [0u8; 16];
        buf[..13].copy_from_slice(chunk);
        let acc = u128::from_le_bytes(buf);
        for j in 0..8 {
            let w = ((acc >> (13 * j)) & 0x1fff) as i32;
            p[8 * grp + j] = canonical(B - w);
        }
    }
    p
}

fn pack_poly_gamma1(p: &Poly, dst: &mut [u8]) {
    for (grp, chunk) in dst.as_chunks_mut::<5>().0.iter_mut().take(128).enumerate() {
        let w0 = (GAMMA1 - centered(p[2 * grp])) as u64;
        let w1 = (GAMMA1 - centered(p[2 * grp + 1])) as u64;
        let acc = (w0 & 0x000f_ffff) | ((w1 & 0x000f_ffff) << 20);
        chunk.copy_from_slice(&acc.to_le_bytes()[..5]);
    }
}

fn unpack_poly_gamma1(src: &[u8]) -> Poly {
    let mut p = [0i32; N];
    for (grp, chunk) in src.as_chunks::<5>().0.iter().take(128).enumerate() {
        let mut buf = [0u8; 8];
        buf[..5].copy_from_slice(chunk);
        let acc = u64::from_le_bytes(buf);
        let w0 = (acc & 0x000f_ffff) as i32;
        let w1 = ((acc >> 20) & 0x000f_ffff) as i32;
        p[2 * grp] = canonical(GAMMA1 - w0);
        p[2 * grp + 1] = canonical(GAMMA1 - w1);
    }
    p
}

fn w1_encode(w1: &VecK) -> [u8; K * 128] {
    let mut out = [0u8; K * 128];
    for (r, poly) in w1.iter().enumerate() {
        let base = r * 128;
        for idx in 0..128 {
            let lo = (poly[2 * idx] as u8) & 0x0f;
            let hi = (poly[2 * idx + 1] as u8) & 0x0f;
            out[base + idx] = lo | (hi << 4);
        }
    }
    out
}

fn pack_hints(hints: &[[bool; N]; K], dst: &mut [u8; OMEGA + K]) {
    dst.fill(0);
    let mut idx = 0usize;
    for (r, row) in hints.iter().enumerate() {
        for (j, &bit) in row.iter().enumerate() {
            if bit && idx < OMEGA {
                dst[idx] = j as u8;
                idx += 1;
            }
        }
        dst[OMEGA + r] = idx as u8;
    }
}

fn unpack_hints(src: &[u8]) -> Option<[[bool; N]; K]> {
    let mut hints = [[false; N]; K];
    let mut idx = 0usize;
    for (r, row) in hints.iter_mut().enumerate() {
        let limit = usize::from(src[OMEGA + r]);
        if limit < idx || limit > OMEGA {
            return None;
        }
        for pos in idx..limit {
            if pos > idx && src[pos] <= src[pos - 1] {
                return None;
            }
            row[usize::from(src[pos])] = true;
        }
        idx = limit;
    }
    if src[idx..OMEGA].iter().any(|&b| b != 0) {
        return None;
    }
    Some(hints)
}

fn zeroize_vec_l(v: &mut VecL) {
    for poly in v.iter_mut() {
        poly.fill(black_box(0));
    }
}

fn zeroize_vec_k(v: &mut VecK) {
    for poly in v.iter_mut() {
        poly.fill(black_box(0));
    }
}

struct DecodedSk {
    rho: [u8; 32],
    key_k: [u8; 32],
    s1_hat: VecL,
    s2_hat: VecK,
    t0_hat: VecK,
}

impl Drop for DecodedSk {
    fn drop(&mut self) {
        zeroize_slice(&mut self.key_k);
        zeroize_vec_l(&mut self.s1_hat);
        zeroize_vec_k(&mut self.s2_hat);
        zeroize_vec_k(&mut self.t0_hat);
    }
}

fn decode_sk_ntt(sk: &MlDsa65SecretKey) -> DecodedSk {
    let b = sk.as_bytes();
    let mut rho = [0u8; 32];
    let mut key_k = [0u8; 32];
    rho.copy_from_slice(&b[0..32]);
    key_k.copy_from_slice(&b[32..64]);

    let mut s1_hat = [[0i32; N]; L];
    for (i, poly) in s1_hat.iter_mut().enumerate() {
        let off = 128 + i * 128;
        *poly = unpack_poly_eta4(&b[off..off + 128]);
        ntt(poly);
    }
    let mut s2_hat = [[0i32; N]; K];
    for (i, poly) in s2_hat.iter_mut().enumerate() {
        let off = 768 + i * 128;
        *poly = unpack_poly_eta4(&b[off..off + 128]);
        ntt(poly);
    }
    let mut t0_hat = [[0i32; N]; K];
    for (i, poly) in t0_hat.iter_mut().enumerate() {
        let off = 1536 + i * 416;
        *poly = unpack_poly_t0(&b[off..off + 416]);
        ntt(poly);
    }

    DecodedSk {
        rho,
        key_k,
        s1_hat,
        s2_hat,
        t0_hat,
    }
}

/// Generates a deterministic NIST FIPS 204 `ML-DSA-65` keypair from a 32-byte seed `xi`.
#[must_use]
pub fn ml_dsa65_keygen(xi: &[u8; 32]) -> (MlDsa65PublicKey, MlDsa65SecretKey) {
    let mut expanded = [0u8; 128];
    shake256_squeezed(&[xi, &[K as u8, L as u8]], &mut expanded);

    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut key_k = [0u8; 32];
    rho.copy_from_slice(&expanded[0..32]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    key_k.copy_from_slice(&expanded[96..128]);
    zeroize_slice(&mut expanded);

    let a_hat = expand_a(&rho);
    let mut s1 = [[0i32; N]; L];
    let mut s1_hat = [[0i32; N]; L];
    for i in 0..L {
        s1[i] = rej_bounded_poly_eta4(&rho_prime, i as u16);
        s1_hat[i] = s1[i];
        ntt(&mut s1_hat[i]);
    }
    let mut s2 = [[0i32; N]; K];
    for (r, s2_r) in s2.iter_mut().enumerate() {
        *s2_r = rej_bounded_poly_eta4(&rho_prime, (L + r) as u16);
    }
    zeroize_slice(&mut rho_prime);

    let mut pk = Box::new([0u8; ML_DSA65_PK_BYTES]);
    pk[0..32].copy_from_slice(&rho);
    let mut t0 = [[0i32; N]; K];
    for r in 0..K {
        let mut t_r = [0i32; N];
        for j in 0..L {
            let prod = ntt_mul(&a_hat[r][j], &s1_hat[j]);
            t_r = poly_add(&t_r, &prod);
        }
        inv_ntt(&mut t_r);
        t_r = poly_add(&t_r, &s2[r]);

        let mut t1_r = [0i32; N];
        for idx in 0..N {
            let (r1, r0) = power2round(t_r[idx]);
            t1_r[idx] = r1;
            t0[r][idx] = canonical(r0);
        }
        pack_poly_t1(&t1_r, &mut pk[32 + r * 320..32 + (r + 1) * 320]);
    }

    let mut tr = [0u8; 64];
    shake256_squeezed(&[&*pk], &mut tr);

    let mut sk = Box::new([0u8; ML_DSA65_SK_BYTES]);
    sk[0..32].copy_from_slice(&rho);
    sk[32..64].copy_from_slice(&key_k);
    sk[64..128].copy_from_slice(&tr);
    for (i, poly) in s1.iter().enumerate() {
        pack_poly_eta4(poly, &mut sk[128 + i * 128..128 + (i + 1) * 128]);
    }
    for (r, poly) in s2.iter().enumerate() {
        pack_poly_eta4(poly, &mut sk[768 + r * 128..768 + (r + 1) * 128]);
    }
    for (r, poly) in t0.iter().enumerate() {
        pack_poly_t0(poly, &mut sk[1536 + r * 416..1536 + (r + 1) * 416]);
    }

    zeroize_slice(&mut key_k);
    zeroize_vec_l(&mut s1);
    zeroize_vec_l(&mut s1_hat);
    zeroize_vec_k(&mut s2);
    zeroize_vec_k(&mut t0);
    (MlDsa65PublicKey(pk), MlDsa65SecretKey(sk))
}

fn try_mldsa_attempt(
    a_hat: &[[Poly; L]; K],
    sk: &DecodedSk,
    mu: &[u8; 64],
    rho_pp: &[u8; 64],
    kappa: u16,
) -> Option<Box<[u8; ML_DSA65_SIG_BYTES]>> {
    let mut y = [[0i32; N]; L];
    let mut y_hat = [[0i32; N]; L];
    for i in 0..L {
        y[i] = expand_mask_poly(rho_pp, kappa.wrapping_add(i as u16));
        y_hat[i] = y[i];
        ntt(&mut y_hat[i]);
    }

    let mut w = [[0i32; N]; K];
    let mut w1 = [[0i32; N]; K];
    for r in 0..K {
        let mut wr = [0i32; N];
        for j in 0..L {
            wr = poly_add(&wr, &ntt_mul(&a_hat[r][j], &y_hat[j]));
        }
        inv_ntt(&mut wr);
        w[r] = wr;
        w1[r] = wr.map(high_bits);
    }
    zeroize_vec_l(&mut y_hat);

    let mut w1_bytes = w1_encode(&w1);
    let mut c_tilde = [0u8; C_TILDE_BYTES];
    shake256_squeezed(&[mu, &w1_bytes], &mut c_tilde);
    zeroize_slice(&mut w1_bytes);

    let mut c_hat = sample_in_ball(&c_tilde);
    ntt(&mut c_hat);

    let mut z = [[0i32; N]; L];
    for i in 0..L {
        let mut cs1 = ntt_mul(&c_hat, &sk.s1_hat[i]);
        inv_ntt(&mut cs1);
        z[i] = poly_add(&y[i], &cs1);
        cs1.fill(black_box(0));
    }
    zeroize_vec_l(&mut y);
    if exceeds(&z, GAMMA1 - BETA) {
        zeroize_vec_l(&mut z);
        return None;
    }

    let mut w_minus_cs2 = [[0i32; N]; K];
    let low_limit = (GAMMA2 - BETA) - 1;
    let mut low_bad = 0u8;
    for r in 0..K {
        let mut cs2 = ntt_mul(&c_hat, &sk.s2_hat[r]);
        inv_ntt(&mut cs2);
        w_minus_cs2[r] = poly_sub(&w[r], &cs2);
        cs2.fill(black_box(0));
        for &v in &w_minus_cs2[r] {
            let abs_r0 = abs_i32_ct(decompose(v).1);
            low_bad |= (((low_limit - abs_r0) >> 31) as u8) & 1;
        }
    }
    if black_box(low_bad) != 0 {
        zeroize_vec_l(&mut z);
        zeroize_vec_k(&mut w_minus_cs2);
        return None;
    }

    let res = build_hint_and_encode_sig(&c_tilde, &z, &c_hat, &sk.t0_hat, &w_minus_cs2);
    zeroize_vec_l(&mut z);
    zeroize_vec_k(&mut w_minus_cs2);
    res
}

fn build_hint_and_encode_sig(
    c_tilde: &[u8; C_TILDE_BYTES],
    z: &VecL,
    c_hat: &Poly,
    t0_hat: &VecK,
    w_minus_cs2: &VecK,
) -> Option<Box<[u8; ML_DSA65_SIG_BYTES]>> {
    let mut ct0_vec = [[0i32; N]; K];
    for r in 0..K {
        let mut ct0 = ntt_mul(c_hat, &t0_hat[r]);
        inv_ntt(&mut ct0);
        ct0_vec[r] = ct0;
    }
    if exceeds(&ct0_vec, GAMMA2) {
        zeroize_vec_k(&mut ct0_vec);
        return None;
    }

    let mut hints = [[false; N]; K];
    let mut total_ones = 0usize;
    for r in 0..K {
        for idx in 0..N {
            // MakeHint(-ct0, r + ct0) == (HighBits(r) != HighBits(r + ct0)).
            let bit = make_hint(ct0_vec[r][idx], w_minus_cs2[r][idx]);
            hints[r][idx] = bit;
            total_ones += usize::from(bit);
        }
    }
    zeroize_vec_k(&mut ct0_vec);
    if total_ones > OMEGA {
        return None;
    }

    let mut sig = Box::new([0u8; ML_DSA65_SIG_BYTES]);
    sig[0..C_TILDE_BYTES].copy_from_slice(c_tilde);
    for (i, poly) in z.iter().enumerate() {
        let off = C_TILDE_BYTES + i * 640;
        pack_poly_gamma1(poly, &mut sig[off..off + 640]);
    }
    let mut hint_buf = [0u8; OMEGA + K];
    pack_hints(&hints, &mut hint_buf);
    sig[C_TILDE_BYTES + L * 640..].copy_from_slice(&hint_buf);
    Some(sig)
}

fn sign_mu(sk: &MlDsa65SecretKey, mu: &[u8; 64], rnd: &[u8; 32]) -> MlDsa65Signature {
    let decoded = decode_sk_ntt(sk);
    let a_hat = expand_a(&decoded.rho);

    let mut rho_pp = [0u8; 64];
    shake256_squeezed(&[&decoded.key_k, rnd, mu], &mut rho_pp);

    let mut kappa = 0u16;
    let mut out = Box::new([0u8; ML_DSA65_SIG_BYTES]);
    for _ in 0..1024 {
        if let Some(sig) = try_mldsa_attempt(&a_hat, &decoded, mu, &rho_pp, kappa) {
            out = sig;
            break;
        }
        kappa = kappa.wrapping_add(L as u16);
    }

    zeroize_slice(&mut rho_pp);
    MlDsa65Signature(out)
}

/// Signs `msg` under `sk` with 32-byte randomness `rnd` (`[0u8; 32]` for deterministic FIPS 204
/// mode) using pure FIPS 204 empty-context framing (`M' = [0x00, 0x00] || msg`).
#[must_use]
pub fn ml_dsa65_sign(sk: &MlDsa65SecretKey, msg: &[u8], rnd: &[u8; 32]) -> MlDsa65Signature {
    let tr = &sk.as_bytes()[64..128];
    let mut mu = [0u8; 64];
    shake256_squeezed(&[tr, &[0u8, 0u8], msg], &mut mu);
    sign_mu(sk, &mu, rnd)
}

/// FIPS 204 Algorithm 7 (`ML-DSA.Sign_internal`) over pre-framed `m_prime` for NIST ACVP KATs.
#[doc(hidden)]
#[must_use]
pub fn ml_dsa65_sign_internal(
    sk: &MlDsa65SecretKey,
    m_prime: &[u8],
    rnd: &[u8; 32],
) -> MlDsa65Signature {
    let tr = &sk.as_bytes()[64..128];
    let mut mu = [0u8; 64];
    shake256_squeezed(&[tr, m_prime], &mut mu);
    sign_mu(sk, &mu, rnd)
}

/// Signs `msg` under `sk` with FIPS 204 pure-mode context framing
/// (`M' = 0x00 || len(ctx) || ctx || msg`, `ctx.len() <= 255`).
pub fn ml_dsa65_sign_ctx(
    sk: &MlDsa65SecretKey,
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
) -> Result<MlDsa65Signature, CryptoError> {
    if ctx.len() > ML_DSA65_MAX_CONTEXT_BYTES {
        return Err(CryptoError::InvalidKeyMaterial(
            "ML-DSA-65 context exceeds 255 bytes",
        ));
    }
    let header = [0x00u8, ctx.len() as u8];
    let tr = &sk.as_bytes()[64..128];
    let mut mu = [0u8; 64];
    shake256_squeezed(&[tr, &header, ctx, msg], &mut mu);
    Ok(sign_mu(sk, &mu, rnd))
}

fn verify_mu(pk: &MlDsa65PublicKey, mu: &[u8; 64], sig: &MlDsa65Signature) -> bool {
    let pk_b = pk.as_bytes();
    let sig_b = sig.as_bytes();

    let mut c_tilde = [0u8; C_TILDE_BYTES];
    c_tilde.copy_from_slice(&sig_b[0..C_TILDE_BYTES]);

    let mut z_hat = [[0i32; N]; L];
    for (i, poly) in z_hat.iter_mut().enumerate() {
        let off = C_TILDE_BYTES + i * 640;
        *poly = unpack_poly_gamma1(&sig_b[off..off + 640]);
    }
    if exceeds(&z_hat, GAMMA1 - BETA) {
        return false;
    }
    for poly in &mut z_hat {
        ntt(poly);
    }

    let Some(hints) = unpack_hints(&sig_b[C_TILDE_BYTES + L * 640..]) else {
        return false;
    };

    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk_b[0..32]);
    let a_hat = expand_a(&rho);

    let mut c_hat = sample_in_ball(&c_tilde);
    ntt(&mut c_hat);

    let mut w1_prime = [[0i32; N]; K];
    for r in 0..K {
        let mut az_r = [0i32; N];
        for j in 0..L {
            az_r = poly_add(&az_r, &ntt_mul(&a_hat[r][j], &z_hat[j]));
        }
        let mut t1_2d = unpack_poly_t1(&pk_b[32 + r * 320..32 + (r + 1) * 320]);
        for coeff in &mut t1_2d {
            // 10-bit t1 <= 1023 -> (1023 << 13) = 8_380_416 = Q - 1 < Q (already canonical).
            *coeff <<= D;
        }
        ntt(&mut t1_2d);
        let ct1 = ntt_mul(&c_hat, &t1_2d);
        let mut approx = poly_sub(&az_r, &ct1);
        inv_ntt(&mut approx);
        for idx in 0..N {
            w1_prime[r][idx] = use_hint(hints[r][idx], approx[idx]);
        }
    }

    let w1_bytes = w1_encode(&w1_prime);
    let mut expected_c_tilde = [0u8; C_TILDE_BYTES];
    shake256_squeezed(&[mu, &w1_bytes], &mut expected_c_tilde);
    ct_eq(&c_tilde, &expected_c_tilde)
}

/// Verifies a `3,309`-byte NIST FIPS 204 `ML-DSA-65` signature `sig` against `pk` and `msg`
/// with empty context framing.
#[must_use]
pub fn ml_dsa65_verify(pk: &MlDsa65PublicKey, msg: &[u8], sig: &MlDsa65Signature) -> bool {
    ml_dsa65_verify_ctx(pk, msg, b"", sig)
}

/// FIPS 204 Algorithm 8 (`ML-DSA.Verify_internal`) over pre-framed `m_prime` for NIST ACVP KATs.
#[doc(hidden)]
#[must_use]
pub fn ml_dsa65_verify_internal(
    pk: &MlDsa65PublicKey,
    m_prime: &[u8],
    sig: &MlDsa65Signature,
) -> bool {
    let mut tr = [0u8; 64];
    shake256_squeezed(&[pk.as_bytes()], &mut tr);
    let mut mu = [0u8; 64];
    shake256_squeezed(&[&tr, m_prime], &mut mu);
    verify_mu(pk, &mu, sig)
}

/// Verifies a `3,309`-byte NIST FIPS 204 `ML-DSA-65` signature `sig` against `pk`, `msg`, and
/// FIPS 204 context `ctx` (`ctx.len() <= 255`).
#[must_use]
pub fn ml_dsa65_verify_ctx(
    pk: &MlDsa65PublicKey,
    msg: &[u8],
    ctx: &[u8],
    sig: &MlDsa65Signature,
) -> bool {
    if ctx.len() > ML_DSA65_MAX_CONTEXT_BYTES {
        return false;
    }
    let header = [0x00u8, ctx.len() as u8];
    let mut tr = [0u8; 64];
    shake256_squeezed(&[pk.as_bytes()], &mut tr);
    let mut mu = [0u8; 64];
    shake256_squeezed(&[&tr, &header, ctx, msg], &mut mu);
    verify_mu(pk, &mu, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q64: i64 = Q as i64;

    fn schoolbook_negacyclic_dsa(a: &Poly, b: &Poly) -> Poly {
        let mut out = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let prod = i64::from(a[i]) * i64::from(b[j]);
                if i + j < N {
                    out[i + j] = (out[i + j] + prod).rem_euclid(Q64);
                } else {
                    out[i + j - N] = (out[i + j - N] - prod).rem_euclid(Q64);
                }
            }
        }
        out.map(|v| v as i32)
    }

    fn reference_decompose(r: i32) -> (i32, i32) {
        let mut r0 = r.rem_euclid(TWO_GAMMA2);
        if r0 > GAMMA2 {
            r0 -= TWO_GAMMA2;
        }
        if r - r0 == Q - 1 {
            (0, r0 - 1)
        } else {
            ((r - r0) / TWO_GAMMA2, r0)
        }
    }

    #[test]
    fn branchless_reduce_q_and_decompose_match_fips204_reference() {
        let max_prod = (Q as u64 - 1) * (Q as u64 - 1);
        for x in [
            0u64,
            1,
            Q as u64 - 1,
            Q as u64,
            Q as u64 + 1,
            (1 << 23) - 1,
            1 << 23,
            (1 << 32) + 123_456,
            max_prod - 1,
            max_prod,
        ] {
            assert_eq!(reduce_q(x), (x % (Q as u64)) as i32);
        }

        // Exhaustive verification of branchless Decompose over every canonical r in [0, Q).
        for r in 0..Q {
            assert_eq!(decompose(r), reference_decompose(r), "decompose({r})");
        }
    }

    #[test]
    fn fips204_ntt_256_and_rounding_hint_identities_hold() {
        let mut a = [0i32; N];
        let mut b = [0i32; N];
        for i in 0..N {
            a[i] = ((i as i64 * 97_531 + 17) % Q64) as i32;
            b[i] = ((i as i64 * 41_233 + 8_000_001) % Q64) as i32;
        }
        let expected = schoolbook_negacyclic_dsa(&a, &b);

        let mut a_ntt = a;
        let mut b_ntt = b;
        ntt(&mut a_ntt);
        ntt(&mut b_ntt);

        let mut inv_a = a_ntt;
        inv_ntt(&mut inv_a);
        assert_eq!(inv_a, a);

        let mut prod_ntt = ntt_mul(&a_ntt, &b_ntt);
        inv_ntt(&mut prod_ntt);
        assert_eq!(prod_ntt, expected);

        // Power2Round & Decompose + UseHint(MakeHint(-z, r+z), r+z) == HighBits(r)
        for sample in [0i32, 1, 4096, 8191, GAMMA2, TWO_GAMMA2, Q - 2, Q - 1] {
            let (p1, p0) = power2round(sample);
            assert_eq!(((p1 << D) + p0).rem_euclid(Q), sample);
            let (d1, d0) = decompose(sample);
            assert_eq!((d1 * TWO_GAMMA2 + d0).rem_euclid(Q), sample);

            let z_off = 12_345i32;
            let shifted = add_q(sample, z_off);
            let h = make_hint(sub_q(Q, z_off), shifted);
            assert_eq!(use_hint(h, shifted), high_bits(sample));
        }
    }

    #[test]
    fn ml_dsa65_keygen_sign_verify_context_and_tamper_rejection() {
        let (pk, sk) = ml_dsa65_keygen(&[0x55u8; 32]);
        let (other_pk, _) = ml_dsa65_keygen(&[0x56u8; 32]);
        assert_eq!(pk.as_bytes().len(), ML_DSA65_PK_BYTES);
        assert_eq!(sk.as_bytes().len(), ML_DSA65_SK_BYTES);
        assert!(format!("{sk:?}").contains("<redacted>"));

        let msg = b"Interlinked Sprint 4 FIPS 204 ML-DSA-65 lattice attestation";
        let sig_det = ml_dsa65_sign(&sk, msg, &[0u8; 32]);
        let sig_hedged = ml_dsa65_sign(&sk, msg, &[0xa7u8; 32]);
        assert_eq!(sig_det.as_bytes().len(), ML_DSA65_SIG_BYTES);
        assert!(ml_dsa65_verify(&pk, msg, &sig_det));
        assert!(ml_dsa65_verify(&pk, msg, &sig_hedged));
        assert_ne!(sig_det.as_bytes(), sig_hedged.as_bytes());

        // Context-separated FIPS 204 pure mode
        let ctx = b"interlinked.hybrid.v3";
        let sig_ctx = ml_dsa65_sign_ctx(&sk, msg, ctx, &[0u8; 32]).unwrap();
        assert!(ml_dsa65_verify_ctx(&pk, msg, ctx, &sig_ctx));
        assert!(!ml_dsa65_verify_ctx(&pk, msg, b"other.ctx", &sig_ctx));
        assert!(!ml_dsa65_verify(&pk, msg, &sig_ctx));
        assert!(ml_dsa65_sign_ctx(&sk, msg, &[0u8; 256], &[0u8; 32]).is_err());

        // Wrong message or wrong public key rejected
        assert!(!ml_dsa65_verify(&pk, b"tampered msg", &sig_det));
        assert!(!ml_dsa65_verify(&other_pk, msg, &sig_det));

        // Tampering c_tilde [0..48], z [48..3248], or hint vector [3248..3309] rejected
        for pos in [0usize, 47, 48, 1600, 3247, 3308] {
            let mut bad_b = *sig_det.as_bytes();
            bad_b[pos] = bad_b[pos].wrapping_add(1);
            let bad_sig = MlDsa65Signature::from_bytes(bad_b);
            assert!(
                !ml_dsa65_verify(&pk, msg, &bad_sig),
                "ML-DSA-65 tamper at byte {pos} must be rejected"
            );
        }
    }
}
