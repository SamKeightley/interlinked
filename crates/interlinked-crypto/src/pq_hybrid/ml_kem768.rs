//! Pure-Rust zero-dependency NIST FIPS 203 `ML-KEM-768` over `R_q = Z_3329[X] / (X^256 + 1)`.
//!
//! Parameters (`FIPS 203` Table 2):
//! - `n = 256`, `q = 3329`, `k = 3`, `eta1 = 2`, `eta2 = 2`, `du = 10`, `dv = 4`
//! - 128-point Zetas (`zeta = 17 mod 3329` in 7-bit bit-reversed order)
//! - IND-CPA `K-PKE.{KeyGen, Enc, Dec}` + Fujisaki-Okamoto `ML-KEM.{KeyGen, Encaps, Decaps}`
//!   with constant-time implicit rejection (`J(z || c) = SHAKE256(z || c, 32)`).

use std::fmt;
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
const Q: i32 = 3329;
const Q_U16: u16 = 3329;
const INV_128_MOD_Q: i32 = 3303; // 128 * 3303 = 422784 = 127 * 3329 + 1

type Poly = [i16; N];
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

const fn mod_pow_q(mut base: u32, mut exp: u32) -> i16 {
    let mut acc = 1u32;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = (acc * base) % (Q as u32);
        }
        base = (base * base) % (Q as u32);
        exp >>= 1;
    }
    acc as i16
}

const fn compute_zetas() -> [i16; 128] {
    let mut out = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = mod_pow_q(17, bitrev7(i));
        i += 1;
    }
    out
}

const fn compute_gammas() -> [i16; 128] {
    let mut out = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = mod_pow_q(17, 2 * bitrev7(i) + 1);
        i += 1;
    }
    out
}

const ZETAS: [i16; 128] = compute_zetas();
const GAMMAS: [i16; 128] = compute_gammas();
const _: () = assert!(mod_pow_q(17, 128) as i32 == Q - 1);
const _: () = assert!((128 * INV_128_MOD_Q) % Q == 1);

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

#[inline]
fn mod_q(x: i32) -> i16 {
    x.rem_euclid(Q) as i16
}

fn zeroize_poly(p: &mut Poly) {
    for c in p.iter_mut() {
        *c = std::hint::black_box(0);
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
            let zeta = i32::from(ZETAS[idx]);
            idx += 1;
            for j in start..(start + len) {
                let t = (zeta * i32::from(f[j + len])).rem_euclid(Q);
                let fj = i32::from(f[j]);
                f[j + len] = mod_q(fj - t);
                f[j] = mod_q(fj + t);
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
            let zeta = i32::from(ZETAS[idx]);
            idx = idx.wrapping_sub(1);
            for j in start..(start + len) {
                let t = i32::from(f[j]);
                let f_hi = i32::from(f[j + len]);
                f[j] = mod_q(t + f_hi);
                f[j + len] = mod_q(zeta * (f_hi - t));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in f.iter_mut() {
        *coeff = mod_q(i32::from(*coeff) * INV_128_MOD_Q);
    }
}

/// FIPS 203 Algorithm 11 & 12: `MultiplyNTTs` across 128 degree-2 factors `X^2 - gamma_i`.
fn multiply_ntts(a: &Poly, b: &Poly) -> Poly {
    let mut h = [0i16; N];
    for (i, &gamma_i16) in GAMMAS.iter().enumerate() {
        let gamma = i32::from(gamma_i16);
        let a0 = i32::from(a[2 * i]);
        let a1 = i32::from(a[2 * i + 1]);
        let b0 = i32::from(b[2 * i]);
        let b1 = i32::from(b[2 * i + 1]);
        let a1b1_gamma = ((a1 * b1).rem_euclid(Q) * gamma).rem_euclid(Q);
        h[2 * i] = mod_q(a0 * b0 + a1b1_gamma);
        h[2 * i + 1] = mod_q(a0 * b1 + a1 * b0);
    }
    h
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i16; N];
    for i in 0..N {
        out[i] = mod_q(i32::from(a[i]) + i32::from(b[i]));
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i16; N];
    for i in 0..N {
        out[i] = mod_q(i32::from(a[i]) - i32::from(b[i]));
    }
    out
}

/// FIPS 203 Algorithm 7: `SampleNTT` from `SHAKE128(rho || j || i)`.
fn sample_ntt(rho: &[u8; 32], col_j: u8, row_i: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.absorb(rho);
    xof.absorb(&[col_j, row_i]);
    xof.finalize_absorb();

    let mut a = [0i16; N];
    let mut filled = 0usize;
    let mut triple = [0u8; 3];
    while filled < N {
        xof.squeeze(&mut triple);
        let d1 = u16::from(triple[0]) | (u16::from(triple[1] & 0x0f) << 8);
        let d2 = (u16::from(triple[1]) >> 4) | (u16::from(triple[2]) << 4);
        if d1 < Q_U16 {
            a[filled] = d1 as i16;
            filled += 1;
        }
        if filled < N && d2 < Q_U16 {
            a[filled] = d2 as i16;
            filled += 1;
        }
    }
    a
}

/// FIPS 203 Algorithm 8 (`eta = 2`): `SamplePolyCBD_2(PRF_2(sigma, nonce))`.
fn sample_cbd2(sigma: &[u8; 32], nonce: u8) -> Poly {
    let mut prf_out = [0u8; 128];
    shake256_squeezed(&[sigma, &[nonce]], &mut prf_out);

    let mut f = [0i16; N];
    for (idx, &byte) in prf_out.iter().enumerate() {
        let lo = byte & 0x0f;
        let x0 = (lo & 1) + ((lo >> 1) & 1);
        let y0 = ((lo >> 2) & 1) + ((lo >> 3) & 1);
        f[2 * idx] = mod_q(i32::from(x0) - i32::from(y0));

        let hi = byte >> 4;
        let x1 = (hi & 1) + ((hi >> 1) & 1);
        let y1 = ((hi >> 2) & 1) + ((hi >> 3) & 1);
        f[2 * idx + 1] = mod_q(i32::from(x1) - i32::from(y1));
    }
    zeroize_slice(&mut prf_out);
    f
}

#[inline]
fn compress_d<const D: u32>(x: i16) -> u16 {
    let num = (u32::from(x as u16) << D) + 1664;
    ((num / 3329) & ((1u32 << D) - 1)) as u16
}

#[inline]
fn decompress_d<const D: u32>(y: u16) -> i16 {
    let num = u32::from(y) * 3329 + (1u32 << (D - 1));
    (num >> D) as i16
}

fn byte_encode_1(p: &Poly) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..N {
        let bit = (compress_d::<1>(p[i]) & 1) as u8;
        out[i / 8] |= bit << (i % 8);
    }
    out
}

fn byte_decode_1(bytes: &[u8; 32]) -> Poly {
    let mut p = [0i16; N];
    for i in 0..N {
        let bit = u16::from((bytes[i / 8] >> (i % 8)) & 1);
        p[i] = decompress_d::<1>(bit);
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
    let mut p = [0i16; N];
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
    let mut p = [0i16; N];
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
        let c0 = (p[2 * grp] as u16) & 0x0fff;
        let c1 = (p[2 * grp + 1] as u16) & 0x0fff;
        chunk[0] = (c0 & 0xff) as u8;
        chunk[1] = ((c0 >> 8) | ((c1 & 0x0f) << 4)) as u8;
        chunk[2] = (c1 >> 4) as u8;
    }
}

fn byte_decode_12(bytes: &[u8]) -> Poly {
    let mut p = [0i16; N];
    for (grp, chunk) in bytes.as_chunks::<3>().0.iter().take(128).enumerate() {
        let c0 = u16::from(chunk[0]) | (u16::from(chunk[1] & 0x0f) << 8);
        let c1 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        p[2 * grp] = (c0 % Q_U16) as i16;
        p[2 * grp + 1] = (c1 % Q_U16) as i16;
    }
    p
}

fn expand_matrix_a(rho: &[u8; 32]) -> [[Poly; K]; K] {
    let mut a_hat = [[[0i16; N]; K]; K];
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
    let mut s_hat: PolyVec = [[0i16; N]; K];
    let mut e_hat: PolyVec = [[0i16; N]; K];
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
    let mut t_hat: PolyVec = [[0i16; N]; K];
    for (i, poly) in t_hat.iter_mut().enumerate() {
        *poly = byte_decode_12(&ek[i * 384..(i + 1) * 384]);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[1152..1184]);
    let a_hat = expand_matrix_a(&rho);

    let mut y_hat: PolyVec = [[0i16; N]; K];
    let mut e1: PolyVec = [[0i16; N]; K];
    for i in 0..K {
        y_hat[i] = sample_cbd2(r, i as u8);
        ntt(&mut y_hat[i]);
        e1[i] = sample_cbd2(r, (K + i) as u8);
    }
    let mut e2 = sample_cbd2(r, (2 * K) as u8);

    let mut ct = [0u8; ML_KEM768_CT_BYTES];
    for i in 0..K {
        let mut u_ntt = [0i16; N];
        for (j, row_j) in a_hat.iter().enumerate() {
            let prod = multiply_ntts(&row_j[i], &y_hat[j]); // A_hat^T[i][j] = A_hat[j][i]
            u_ntt = poly_add(&u_ntt, &prod);
        }
        inv_ntt(&mut u_ntt);
        let u_i = poly_add(&u_ntt, &e1[i]);
        byte_encode_10(&u_i, &mut ct[i * 320..(i + 1) * 320]);
    }

    let mut v_ntt = [0i16; N];
    for i in 0..K {
        let prod = multiply_ntts(&t_hat[i], &y_hat[i]);
        v_ntt = poly_add(&v_ntt, &prod);
    }
    inv_ntt(&mut v_ntt);
    let mu = byte_decode_1(m);
    let v = poly_add(&poly_add(&v_ntt, &e2), &mu);
    ct[960..1088].copy_from_slice(&byte_encode_4(&v));

    zeroize_polyvec(&mut y_hat);
    zeroize_polyvec(&mut e1);
    zeroize_poly(&mut e2);
    ct
}

fn k_pke_decrypt(dk_pke: &[u8], ct: &[u8; ML_KEM768_CT_BYTES]) -> [u8; 32] {
    let mut s_hat: PolyVec = [[0i16; N]; K];
    let mut inner_ntt = [0i16; N];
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
    let match_bit = u8::from(std::hint::black_box(ct_eq(&ct_prime, &*ct.0)));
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
        let mut out = [0i32; N];
        for i in 0..N {
            for j in 0..N {
                let prod = i32::from(a[i]) * i32::from(b[j]);
                if i + j < N {
                    out[i + j] = (out[i + j] + prod).rem_euclid(Q);
                } else {
                    out[i + j - N] = (out[i + j - N] - prod).rem_euclid(Q);
                }
            }
        }
        out.map(|x| x as i16)
    }

    #[test]
    fn fips203_ntt_inverse_and_negacyclic_ring_convolution_exact() {
        let mut a = [0i16; N];
        let mut b = [0i16; N];
        for i in 0..N {
            a[i] = ((i as i32 * 73 + 19) % Q) as i16;
            b[i] = ((i as i32 * 131 + 2027) % Q) as i16;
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
    fn ml_kem768_keygen_encaps_decaps_and_implicit_rejection() {
        let d = [0x3au8; 32];
        let z = [0x9cu8; 32];
        let (ek, dk) = ml_kem768_keygen(&d, &z);
        assert_eq!(ek.as_bytes().len(), ML_KEM768_EK_BYTES);
        assert_eq!(dk.as_bytes().len(), ML_KEM768_DK_BYTES);
        assert!(format!("{dk:?}").contains("<redacted>"));

        for m_byte in [0x00u8, 0x17, 0x80, 0xff] {
            let m = [m_byte; 32];
            let (ct, ss_enc) = ml_kem768_encaps(&ek, &m);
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
