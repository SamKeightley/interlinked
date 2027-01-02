//! Pure-Rust zero-dependency NIST FIPS 203 `ML-KEM-768` over `R_q = Z_3329[X] / (X^256 + 1)`.
//!
//! Parameters (`FIPS 203` Table 2):
//! - `n = 256`, `q = 3329`, `k = 3`, `eta1 = 2`, `eta2 = 2`, `du = 10`, `dv = 4`
//! - 128-point Zetas (`zeta = 17 mod 3329` in 7-bit bit-reversed order)
//! - Constant-time branch-free modular arithmetic (Barrett reduction `1_290_167`, `black_box`-guarded
//!   conditional subtraction, multiply-shift compression `1_290_168`, ported from `xcr-crypto`
//!   `Apache-2.0`) with zero secret-dependent divisions (KyberSlash-immune).
//! - IND-CPA `K-PKE.{KeyGen, Enc, Dec}` + Fujisaki-Okamoto `ML-KEM.{KeyGen, Encaps, Decaps}`
//!   with constant-time implicit rejection (`J(z || c) = SHAKE256(z || c, 32)`) and FIPS 203
//!   §7.2/§7.3 key validation helpers.

use std::fmt;
use std::hint::black_box;
use std::sync::atomic::{Ordering, compiler_fence};

use crate::aead::ct_eq;
use crate::hashes::{Shake128, sha3_256, sha3_512, shake256_squeezed};
use crate::kdf::zeroize_slice;

/// Byte length of an `ML-KEM-768` encapsulation public key (`384 * 3 + 32 = 1184`).
pub const ML_KEM768_EK_BYTES: usize = 1184;
/// Byte length of an `ML-KEM-768` decapsulation secret key (`768 * 3 + 96 = 2400`).
pub const ML_KEM768_DK_BYTES: usize = 2400;
/// Byte length of an `ML-KEM-768` ciphertext (`32 * (10 * 3 + 4) = 1088`).
pub const ML_KEM768_CT_BYTES: usize = 1088;
/// Byte length of an `ML-KEM-768` shared secret (`32`).
pub const ML_KEM768_SS_BYTES: usize = 32;

const N: usize = 256;
const K: usize = 3;
const Q: u32 = 3_329;
const Q_U16: u16 = 3_329;
const INV_128_MOD_Q: u16 = 3_303; // 128 * 3303 = 422784 = 127 * 3329 + 1

type Poly = [u16; N];
type PolyVec = [Poly; K];

const fn bitrev7(x: usize) -> u32 {
    let mut r = 0u32;
    let mut i = 0;
    while i < 7 {
        if ((x >> i) & 1) == 1 {
            r |= 1 << (6 - i);
        }
        i += 1;
    }
    r
}

const fn reduce_const(x: u32) -> u32 {
    let t = ((x as u64 * 1_290_167) >> 32) as u32;
    let r = x - t * Q;
    if r >= Q { r - Q } else { r }
}

const fn mod_pow_q(mut base: u32, mut exp: u32) -> u16 {
    let mut acc = 1u32;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = reduce_const(acc * base);
        }
        base = reduce_const(base * base);
        exp >>= 1;
    }
    acc as u16
}

const fn compute_zetas() -> [u16; 128] {
    let mut out = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = mod_pow_q(17, bitrev7(i));
        i += 1;
    }
    out
}

const fn compute_gammas() -> [u16; 128] {
    let mut out = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = mod_pow_q(17, 2 * bitrev7(i) + 1);
        i += 1;
    }
    out
}

const ZETAS: [u16; 128] = compute_zetas();
const GAMMAS: [u16; 128] = compute_gammas();
const _: () = assert!(mod_pow_q(17, 128) as u32 == Q - 1);
const _: () = assert!(reduce_const(128 * INV_128_MOD_Q as u32) == 1);

/// NIST FIPS 203 `ML-KEM-768` encapsulation public key (`1,184` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlKem768PublicKey(pub Box<[u8; ML_KEM768_EK_BYTES]>);

impl MlKem768PublicKey {
    /// Borrows the raw `1,184`-byte FIPS 203 encapsulation key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_KEM768_EK_BYTES] {
        &self.0
    }

    /// Constructs an encapsulation key from an exact `1,184`-byte array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; ML_KEM768_EK_BYTES]) -> Self {
        Self(Box::new(bytes))
    }

    /// FIPS 203 §7.2 encapsulation key modulus check (`ek` decodes canonically mod `3329`).
    #[must_use]
    pub fn is_valid_fips203(&self) -> bool {
        ml_kem768_check_encapsulation_key(&*self.0)
    }
}

/// NIST FIPS 203 `ML-KEM-768` decapsulation secret key (`2,400` bytes). Zeroized on `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem768SecretKey(Box<[u8; ML_KEM768_DK_BYTES]>);

impl MlKem768SecretKey {
    /// Borrows the raw `2,400`-byte FIPS 203 decapsulation key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_KEM768_DK_BYTES] {
        &self.0
    }

    /// Constructs a decapsulation key from an exact `2,400`-byte array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; ML_KEM768_DK_BYTES]) -> Self {
        Self(Box::new(bytes))
    }

    /// FIPS 203 §7.3 decapsulation key hash check (`H(ek) == dk[2336..2368]`).
    #[must_use]
    pub fn is_valid_fips203(&self) -> bool {
        ml_kem768_check_decapsulation_key(&*self.0)
    }
}

impl fmt::Debug for MlKem768SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKem768SecretKey")
            .field("dk", &"<redacted>")
            .finish()
    }
}

impl Drop for MlKem768SecretKey {
    fn drop(&mut self) {
        zeroize_slice(&mut *self.0);
    }
}

/// NIST FIPS 203 `ML-KEM-768` ciphertext (`1,088` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlKem768Ciphertext(pub Box<[u8; ML_KEM768_CT_BYTES]>);

impl MlKem768Ciphertext {
    /// Borrows the raw `1,088`-byte FIPS 203 ciphertext slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_KEM768_CT_BYTES] {
        &self.0
    }

    /// Constructs a ciphertext from an exact `1,088`-byte array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; ML_KEM768_CT_BYTES]) -> Self {
        Self(Box::new(bytes))
    }
}

// ============================================================================
// Branch-Free Field Arithmetic mod q = 3329 (KyberSlash-Immune)
// ============================================================================

/// `r - q` if `r >= q`, else `r`, for `r < 2q`, without branching.
///
/// `black_box` prevents LLVM from converting the masked select into a data-dependent branch
/// on x86/ARM.
#[inline]
const fn csub_q(r: u32) -> u32 {
    let d = r.wrapping_sub(Q);
    let keep_r = black_box(0u32.wrapping_sub(d >> 31));
    (d & !keep_r) | (r & keep_r)
}

/// `x mod q` for `x < 2^24` by Barrett reduction (`floor(2^32 / 3329) = 1_290_167`) and one
/// branch-free conditional subtraction.
#[inline]
const fn reduce(x: u32) -> u16 {
    let t = ((x as u64 * 1_290_167) >> 32) as u32;
    let r = x - t * Q;
    csub_q(r) as u16
}

#[inline]
const fn add_q(a: u16, b: u16) -> u16 {
    csub_q(a as u32 + b as u32) as u16
}

#[inline]
const fn sub_q(a: u16, b: u16) -> u16 {
    csub_q(a as u32 + Q - b as u32) as u16
}

#[inline]
const fn mul_q(a: u16, b: u16) -> u16 {
    reduce(a as u32 * b as u32)
}

fn zeroize_poly(p: &mut Poly) {
    for c in p.iter_mut() {
        *c = black_box(0);
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_polyvec(v: &mut PolyVec) {
    for p in v.iter_mut() {
        zeroize_poly(p);
    }
}

/// FIPS 203 Algorithm 9: forward 128-point `NTT` over `Z_3329[X]/(X^256 + 1)`.
fn ntt(f: &mut Poly) {
    let mut idx = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[idx];
            idx += 1;
            for j in start..(start + len) {
                let t = mul_q(zeta, f[j + len]);
                let fj = f[j];
                f[j + len] = sub_q(fj, t);
                f[j] = add_q(fj, t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// FIPS 203 Algorithm 10: inverse `NTT^-1` over `Z_3329[X]/(X^256 + 1)`.
fn inv_ntt(f: &mut Poly) {
    let mut idx = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[idx];
            idx = idx.wrapping_sub(1);
            for j in start..(start + len) {
                let t = f[j];
                let f_hi = f[j + len];
                f[j] = add_q(t, f_hi);
                f[j + len] = mul_q(zeta, sub_q(f_hi, t));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in f.iter_mut() {
        *coeff = mul_q(*coeff, INV_128_MOD_Q);
    }
}

/// FIPS 203 Algorithm 11 & 12: `MultiplyNTTs` across 128 degree-2 factors `X^2 - gamma_i`.
fn multiply_ntts(a: &Poly, b: &Poly) -> Poly {
    let mut h = [0u16; N];
    for (i, &gamma) in GAMMAS.iter().enumerate() {
        let a0 = a[2 * i];
        let a1 = a[2 * i + 1];
        let b0 = b[2 * i];
        let b1 = b[2 * i + 1];
        let a1b1_gamma = mul_q(mul_q(a1, b1), gamma);
        h[2 * i] = add_q(mul_q(a0, b0), a1b1_gamma);
        h[2 * i + 1] = add_q(mul_q(a0, b1), mul_q(a1, b0));
    }
    h
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = add_q(a[i], b[i]);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = sub_q(a[i], b[i]);
    }
    out
}

/// FIPS 203 Algorithm 7: `SampleNTT` from `SHAKE128(rho || j || i)` (public data only).
fn sample_ntt(rho: &[u8; 32], col_j: u8, row_i: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.absorb(rho);
    xof.absorb(&[col_j, row_i]);
    xof.finalize_absorb();

    let mut a = [0u16; N];
    let mut filled = 0usize;
    let mut triple = [0u8; 3];
    while filled < N {
        xof.squeeze(&mut triple);
        let d1 = u16::from(triple[0]) | (u16::from(triple[1] & 0x0f) << 8);
        let d2 = (u16::from(triple[1]) >> 4) | (u16::from(triple[2]) << 4);
        if d1 < Q_U16 {
            a[filled] = d1;
            filled += 1;
        }
        if filled < N && d2 < Q_U16 {
            a[filled] = d2;
            filled += 1;
        }
    }
    a
}

/// FIPS 203 Algorithm 8 (`eta = 2`): `SamplePolyCBD_2(PRF_2(sigma, nonce))`.
fn sample_cbd2(sigma: &[u8; 32], nonce: u8) -> Poly {
    let mut prf_out = [0u8; 128];
    shake256_squeezed(&[sigma, &[nonce]], &mut prf_out);

    let mut f = [0u16; N];
    for (idx, &byte) in prf_out.iter().enumerate() {
        let lo = byte & 0x0f;
        let x0 = u16::from((lo & 1) + ((lo >> 1) & 1));
        let y0 = u16::from(((lo >> 2) & 1) + ((lo >> 3) & 1));
        f[2 * idx] = sub_q(x0, y0);

        let hi = byte >> 4;
        let x1 = u16::from((hi & 1) + ((hi >> 1) & 1));
        let y1 = u16::from(((hi >> 2) & 1) + ((hi >> 3) & 1));
        f[2 * idx + 1] = sub_q(x1, y1);
    }
    zeroize_slice(&mut prf_out);
    f
}

/// Constant-time multiply-shift `Compress_d(x) = round(2^d * x / q) mod 2^d` (no division).
/// `ceil(2^32 / 3329) = 1_290_168` is exact for every `x < 3329` and `d <= 11`.
#[inline]
const fn compress_d<const D: u32>(x: u16) -> u16 {
    let num = ((x as u64) << D) + 1_664;
    (((num * 1_290_168) >> 32) as u32 & ((1u32 << D) - 1)) as u16
}

#[inline]
const fn decompress_d<const D: u32>(y: u16) -> u16 {
    let num = (y as u32) * Q + (1u32 << (D - 1));
    (num >> D) as u16
}

fn byte_encode_1(p: &Poly) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &coeff) in p.iter().enumerate() {
        let bit = (compress_d::<1>(coeff) & 1) as u8;
        out[i >> 3] |= bit << (i & 7);
    }
    out
}

fn byte_decode_1(bytes: &[u8; 32]) -> Poly {
    let mut p = [0u16; N];
    for (i, dst) in p.iter_mut().enumerate() {
        let bit = u16::from((bytes[i >> 3] >> (i & 7)) & 1);
        *dst = decompress_d::<1>(bit);
    }
    p
}

fn byte_encode_4(p: &Poly) -> [u8; 128] {
    let mut out = [0u8; 128];
    for (idx, dst) in out.iter_mut().enumerate() {
        let c0 = compress_d::<4>(p[2 * idx]) as u8;
        let c1 = compress_d::<4>(p[2 * idx + 1]) as u8;
        *dst = c0 | (c1 << 4);
    }
    out
}

fn byte_decode_4(bytes: &[u8]) -> Poly {
    let mut p = [0u16; N];
    for (idx, &b) in bytes.iter().take(128).enumerate() {
        p[2 * idx] = decompress_d::<4>(u16::from(b & 0x0f));
        p[2 * idx + 1] = decompress_d::<4>(u16::from(b >> 4));
    }
    p
}

fn byte_encode_10(p: &Poly, out: &mut [u8]) {
    for (grp, chunk) in out.as_chunks_mut::<5>().0.iter_mut().take(64).enumerate() {
        let mut acc = 0u64;
        for j in 0..4 {
            acc |= u64::from(compress_d::<10>(p[4 * grp + j])) << (10 * j);
        }
        chunk.copy_from_slice(&acc.to_le_bytes()[..5]);
    }
}

fn byte_decode_10(bytes: &[u8]) -> Poly {
    let mut p = [0u16; N];
    for (grp, chunk) in bytes.as_chunks::<5>().0.iter().take(64).enumerate() {
        let mut buf = [0u8; 8];
        buf[..5].copy_from_slice(chunk);
        let acc = u64::from_le_bytes(buf);
        for j in 0..4 {
            let y = ((acc >> (10 * j)) & 0x03ff) as u16;
            p[4 * grp + j] = decompress_d::<10>(y);
        }
    }
    p
}

fn byte_encode_12(p: &Poly, out: &mut [u8]) {
    for (grp, chunk) in out.as_chunks_mut::<3>().0.iter_mut().take(128).enumerate() {
        let c0 = p[2 * grp] & 0x0fff;
        let c1 = p[2 * grp + 1] & 0x0fff;
        chunk[0] = (c0 & 0xff) as u8;
        chunk[1] = ((c0 >> 8) | ((c1 & 0x0f) << 4)) as u8;
        chunk[2] = (c1 >> 4) as u8;
    }
}

fn byte_decode_12(bytes: &[u8]) -> Poly {
    let mut p = [0u16; N];
    for (grp, chunk) in bytes.as_chunks::<3>().0.iter().take(128).enumerate() {
        let c0 = u32::from(chunk[0]) | (u32::from(chunk[1] & 0x0f) << 8);
        let c1 = (u32::from(chunk[1]) >> 4) | (u32::from(chunk[2]) << 4);
        p[2 * grp] = reduce(c0);
        p[2 * grp + 1] = reduce(c1);
    }
    p
}

/// FIPS 203 §7.2 encapsulation key modulus check: exact length (`1,184` bytes) and every
/// 12-bit coefficient is strictly less than `q = 3329` (no unreduced coefficients).
#[must_use]
pub fn ml_kem768_check_encapsulation_key(ek: &[u8]) -> bool {
    if ek.len() != ML_KEM768_EK_BYTES {
        return false;
    }
    let mut re = [0u8; 384];
    for chunk in ek[..1152].as_chunks::<384>().0 {
        let decoded = byte_decode_12(chunk);
        byte_encode_12(&decoded, &mut re);
        if re != *chunk {
            return false;
        }
    }
    true
}

/// FIPS 203 §7.3 decapsulation key hash check: exact length (`2,400` bytes), valid embedded `ek`,
/// and `SHA3-256(ek)` matches `dk[2336..2368]` in constant time.
#[must_use]
pub fn ml_kem768_check_decapsulation_key(dk: &[u8]) -> bool {
    if dk.len() != ML_KEM768_DK_BYTES {
        return false;
    }
    let ek = &dk[1152..2336];
    let h_ek = sha3_256(ek);
    ct_eq(&h_ek, &dk[2336..2368]) && ml_kem768_check_encapsulation_key(ek)
}

fn expand_matrix_a(rho: &[u8; 32]) -> [[Poly; K]; K] {
    let mut a_hat = [[[0u16; N]; K]; K];
    for (i, row) in a_hat.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            *cell = sample_ntt(rho, j as u8, i as u8);
        }
    }
    a_hat
}

fn k_pke_keygen(d: &[u8; 32]) -> ([u8; ML_KEM768_EK_BYTES], [u8; 1152]) {
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(d);
    g_in[32] = K as u8; // FIPS 203 domain separator k = 3
    let mut g_out = sha3_512(&g_in);
    zeroize_slice(&mut g_in);

    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g_out[0..32]);
    sigma.copy_from_slice(&g_out[32..64]);
    zeroize_slice(&mut g_out);

    let a_hat = expand_matrix_a(&rho);
    let mut s_hat: PolyVec = [[0u16; N]; K];
    let mut e_hat: PolyVec = [[0u16; N]; K];
    for i in 0..K {
        s_hat[i] = sample_cbd2(&sigma, i as u8);
        ntt(&mut s_hat[i]);
        e_hat[i] = sample_cbd2(&sigma, (K + i) as u8);
        ntt(&mut e_hat[i]);
    }
    zeroize_slice(&mut sigma);

    let mut ek = [0u8; ML_KEM768_EK_BYTES];
    let mut dk_pke = [0u8; 1152];
    for i in 0..K {
        let mut acc = e_hat[i];
        for j in 0..K {
            let prod = multiply_ntts(&a_hat[i][j], &s_hat[j]);
            acc = poly_add(&acc, &prod);
        }
        byte_encode_12(&acc, &mut ek[i * 384..(i + 1) * 384]);
        byte_encode_12(&s_hat[i], &mut dk_pke[i * 384..(i + 1) * 384]);
    }
    ek[1152..1184].copy_from_slice(&rho);

    zeroize_polyvec(&mut s_hat);
    zeroize_polyvec(&mut e_hat);
    (ek, dk_pke)
}

fn k_pke_encrypt(
    ek: &[u8; ML_KEM768_EK_BYTES],
    m: &[u8; 32],
    r: &[u8; 32],
) -> [u8; ML_KEM768_CT_BYTES] {
    let mut t_hat: PolyVec = [[0u16; N]; K];
    for (i, poly) in t_hat.iter_mut().enumerate() {
        *poly = byte_decode_12(&ek[i * 384..(i + 1) * 384]);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[1152..1184]);
    let a_hat = expand_matrix_a(&rho);

    let mut y_hat: PolyVec = [[0u16; N]; K];
    let mut e1: PolyVec = [[0u16; N]; K];
    for i in 0..K {
        y_hat[i] = sample_cbd2(r, i as u8);
        ntt(&mut y_hat[i]);
        e1[i] = sample_cbd2(r, (K + i) as u8);
    }
    let mut e2 = sample_cbd2(r, (2 * K) as u8);

    let mut ct = [0u8; ML_KEM768_CT_BYTES];
    for i in 0..K {
        let mut u_ntt = [0u16; N];
        for (j, row_j) in a_hat.iter().enumerate() {
            let prod = multiply_ntts(&row_j[i], &y_hat[j]); // A_hat^T[i][j] = A_hat[j][i]
            u_ntt = poly_add(&u_ntt, &prod);
        }
        inv_ntt(&mut u_ntt);
        let mut u_i = poly_add(&u_ntt, &e1[i]);
        byte_encode_10(&u_i, &mut ct[i * 320..(i + 1) * 320]);
        zeroize_poly(&mut u_ntt);
        zeroize_poly(&mut u_i);
    }

    let mut v_ntt = [0u16; N];
    for i in 0..K {
        let prod = multiply_ntts(&t_hat[i], &y_hat[i]);
        v_ntt = poly_add(&v_ntt, &prod);
    }
    inv_ntt(&mut v_ntt);
    let mut mu = byte_decode_1(m);
    let mut v = poly_add(&poly_add(&v_ntt, &e2), &mu);
    ct[960..1088].copy_from_slice(&byte_encode_4(&v));

    zeroize_polyvec(&mut y_hat);
    zeroize_polyvec(&mut e1);
    zeroize_poly(&mut e2);
    zeroize_poly(&mut v_ntt);
    zeroize_poly(&mut mu);
    zeroize_poly(&mut v);
    ct
}

fn k_pke_decrypt(dk_pke: &[u8], ct: &[u8; ML_KEM768_CT_BYTES]) -> [u8; 32] {
    let mut s_hat: PolyVec = [[0u16; N]; K];
    let mut inner_ntt = [0u16; N];
    for (i, s_poly) in s_hat.iter_mut().enumerate() {
        *s_poly = byte_decode_12(&dk_pke[i * 384..(i + 1) * 384]);
        let mut u_i = byte_decode_10(&ct[i * 320..(i + 1) * 320]);
        ntt(&mut u_i);
        let prod = multiply_ntts(s_poly, &u_i);
        inner_ntt = poly_add(&inner_ntt, &prod);
    }
    inv_ntt(&mut inner_ntt);
    let v_prime = byte_decode_4(&ct[960..1088]);
    let mut w = poly_sub(&v_prime, &inner_ntt);
    let m_prime = byte_encode_1(&w);

    zeroize_polyvec(&mut s_hat);
    zeroize_poly(&mut inner_ntt);
    zeroize_poly(&mut w);
    m_prime
}

/// Generates a deterministic NIST FIPS 203 `ML-KEM-768` keypair from 32-byte keygen seed `d`
/// and 32-byte implicit-rejection secret `z`.
#[must_use]
pub fn ml_kem768_keygen(d: &[u8; 32], z: &[u8; 32]) -> (MlKem768PublicKey, MlKem768SecretKey) {
    let (ek, mut dk_pke) = k_pke_keygen(d);
    let h_ek = sha3_256(&ek);

    let mut dk = Box::new([0u8; ML_KEM768_DK_BYTES]);
    dk[0..1152].copy_from_slice(&dk_pke);
    dk[1152..2336].copy_from_slice(&ek);
    dk[2336..2368].copy_from_slice(&h_ek);
    dk[2368..2400].copy_from_slice(z);
    zeroize_slice(&mut dk_pke);

    (MlKem768PublicKey(Box::new(ek)), MlKem768SecretKey(dk))
}

/// Encapsulates a 32-byte shared secret to `ek` using 32-byte randomness `m` (`FIPS 203`
/// `ML-KEM.Encaps_internal`), returning `(MlKem768Ciphertext, shared_secret)`.
#[must_use]
pub fn ml_kem768_encaps(
    ek: &MlKem768PublicKey,
    m: &[u8; 32],
) -> (MlKem768Ciphertext, [u8; ML_KEM768_SS_BYTES]) {
    let h_ek = sha3_256(&*ek.0);
    let mut g_in = [0u8; 64];
    g_in[0..32].copy_from_slice(m);
    g_in[32..64].copy_from_slice(&h_ek);
    let mut kr = sha3_512(&g_in);
    zeroize_slice(&mut g_in);

    let mut shared_secret = [0u8; 32];
    let mut r_coins = [0u8; 32];
    shared_secret.copy_from_slice(&kr[0..32]);
    r_coins.copy_from_slice(&kr[32..64]);
    zeroize_slice(&mut kr);

    let ct = k_pke_encrypt(&ek.0, m, &r_coins);
    zeroize_slice(&mut r_coins);
    (MlKem768Ciphertext(Box::new(ct)), shared_secret)
}

/// Encapsulates a 32-byte shared secret after enforcing the FIPS 203 §7.2 encapsulation key
/// modulus check. Returns `None` if `ek` contains any unreduced `>= 3329` 12-bit coefficient.
#[must_use]
pub fn ml_kem768_checked_encaps(
    ek: &MlKem768PublicKey,
    m: &[u8; 32],
) -> Option<(MlKem768Ciphertext, [u8; ML_KEM768_SS_BYTES])> {
    if !ek.is_valid_fips203() {
        return None;
    }
    Some(ml_kem768_encaps(ek, m))
}

/// Constant-time NIST FIPS 203 `ML-KEM-768` decapsulation (`ML-KEM.Decaps_internal`).
///
/// Re-encrypts `m'` under `ek` and branchlessly returns `J(z || c) = SHAKE256(z || c, 32)`
/// whenever the re-encrypted ciphertext differs from `ct`.
#[must_use]
pub fn ml_kem768_decaps(
    dk: &MlKem768SecretKey,
    ct: &MlKem768Ciphertext,
) -> [u8; ML_KEM768_SS_BYTES] {
    let dk_bytes = dk.as_bytes();
    let mut ek_arr = [0u8; ML_KEM768_EK_BYTES];
    ek_arr.copy_from_slice(&dk_bytes[1152..2336]);

    let mut m_prime = k_pke_decrypt(&dk_bytes[0..1152], &ct.0);
    let mut g_in = [0u8; 64];
    g_in[0..32].copy_from_slice(&m_prime);
    g_in[32..64].copy_from_slice(&dk_bytes[2336..2368]);
    let mut kr_prime = sha3_512(&g_in);
    zeroize_slice(&mut g_in);

    let mut k_prime = [0u8; 32];
    let mut r_prime = [0u8; 32];
    k_prime.copy_from_slice(&kr_prime[0..32]);
    r_prime.copy_from_slice(&kr_prime[32..64]);
    zeroize_slice(&mut kr_prime);

    let mut k_bar = [0u8; 32];
    shake256_squeezed(&[&dk_bytes[2368..2400], &*ct.0], &mut k_bar);

    let ct_prime = k_pke_encrypt(&ek_arr, &m_prime, &r_prime);
    let match_bit = u8::from(black_box(ct_eq(&ct_prime, &*ct.0)));
    let mask = 0u8.wrapping_sub(match_bit); // 0xff on match, 0x00 on mismatch

    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (k_prime[i] & mask) | (k_bar[i] & !mask);
    }

    zeroize_slice(&mut m_prime);
    zeroize_slice(&mut k_prime);
    zeroize_slice(&mut r_prime);
    zeroize_slice(&mut k_bar);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schoolbook_negacyclic_3329(a: &Poly, b: &Poly) -> Poly {
        let q = Q as i32;
        let mut out = [0i32; N];
        for i in 0..N {
            for j in 0..N {
                let prod = i32::from(a[i]) * i32::from(b[j]);
                if i + j < N {
                    out[i + j] = (out[i + j] + prod).rem_euclid(q);
                } else {
                    out[i + j - N] = (out[i + j - N] - prod).rem_euclid(q);
                }
            }
        }
        out.map(|x| x as u16)
    }

    #[test]
    fn barrett_reduce_and_multiply_shift_compress_match_exact_math() {
        for x in 0u32..(Q * Q) {
            if !(10_000..=(Q * Q) - 10_000).contains(&x) || x % 997 == 0 {
                assert_eq!(reduce(x), (x % Q) as u16, "reduce mismatch at {x}");
            }
        }
        for x in 0u16..Q_U16 {
            let exact = |d: u32| -> u16 {
                let num = (u32::from(x) << d) + 1_664;
                ((num / Q) & ((1u32 << d) - 1)) as u16
            };
            assert_eq!(compress_d::<1>(x), exact(1));
            assert_eq!(compress_d::<4>(x), exact(4));
            assert_eq!(compress_d::<10>(x), exact(10));
        }
    }

    #[test]
    fn fips203_ntt_inverse_and_negacyclic_ring_convolution_exact() {
        let mut a = [0u16; N];
        let mut b = [0u16; N];
        for i in 0..N {
            a[i] = ((i as u32 * 73 + 19) % Q) as u16;
            b[i] = ((i as u32 * 131 + 2027) % Q) as u16;
        }
        let expected = schoolbook_negacyclic_3329(&a, &b);

        let mut a_ntt = a;
        let mut b_ntt = b;
        ntt(&mut a_ntt);
        ntt(&mut b_ntt);

        let mut roundtrip_a = a_ntt;
        inv_ntt(&mut roundtrip_a);
        assert_eq!(roundtrip_a, a, "NTT^-1(NTT(a)) must equal a");

        let mut c_ntt = multiply_ntts(&a_ntt, &b_ntt);
        inv_ntt(&mut c_ntt);
        assert_eq!(
            c_ntt, expected,
            "NTT convolution must match Z_3329[X]/(X^256+1)"
        );
    }

    #[test]
    fn ml_kem768_keygen_encaps_decaps_validation_and_implicit_rejection() {
        let d = [0x3au8; 32];
        let z = [0x9cu8; 32];
        let (ek, dk) = ml_kem768_keygen(&d, &z);
        assert_eq!(ek.as_bytes().len(), ML_KEM768_EK_BYTES);
        assert_eq!(dk.as_bytes().len(), ML_KEM768_DK_BYTES);
        assert!(ek.is_valid_fips203());
        assert!(dk.is_valid_fips203());
        assert!(format!("{dk:?}").contains("<redacted>"));

        // §7.2 modulus check rejects non-canonical 12-bit coefficient 0xfff >= 3329.
        let mut bad_ek_bytes = *ek.as_bytes();
        bad_ek_bytes[0] = 0xff;
        bad_ek_bytes[1] |= 0x0f;
        let bad_ek = MlKem768PublicKey::from_bytes(bad_ek_bytes);
        assert!(!bad_ek.is_valid_fips203());
        assert!(ml_kem768_checked_encaps(&bad_ek, &[0x11u8; 32]).is_none());

        // §7.3 hash check rejects corrupted H(ek).
        let mut bad_dk_bytes = *dk.as_bytes();
        bad_dk_bytes[2336] ^= 0x01;
        assert!(!MlKem768SecretKey::from_bytes(bad_dk_bytes).is_valid_fips203());

        for m_byte in [0x00u8, 0x17, 0x80, 0xff] {
            let m = [m_byte; 32];
            let (ct, ss_enc) = ml_kem768_checked_encaps(&ek, &m).unwrap();
            assert_eq!(ct.as_bytes().len(), ML_KEM768_CT_BYTES);
            let ss_dec = ml_kem768_decaps(&dk, &ct);
            assert_eq!(ss_enc, ss_dec, "ML-KEM-768 shared secret mismatch");
        }

        // FIPS 203 implicit rejection: flipping bits in c1 (u) or c2 (v) returns J(z || bad_ct)
        let (valid_ct, valid_ss) = ml_kem768_encaps(&ek, &[0x44u8; 32]);
        for pos in [0usize, 319, 640, 959, 960, 1087] {
            let mut bad_bytes = *valid_ct.as_bytes();
            bad_bytes[pos] ^= 0x04;
            let bad_ct = MlKem768Ciphertext::from_bytes(bad_bytes);
            let rejected_ss = ml_kem768_decaps(&dk, &bad_ct);
            assert_ne!(rejected_ss, valid_ss);

            let mut expected_j = [0u8; 32];
            shake256_squeezed(&[&z, bad_ct.as_bytes()], &mut expected_j);
            assert_eq!(
                rejected_ss, expected_j,
                "FIPS 203 J(z || c) implicit rejection mismatch at byte {pos}"
            );
        }
    }
}
