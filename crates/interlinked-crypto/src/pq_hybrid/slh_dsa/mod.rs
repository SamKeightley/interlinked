//! Pure-Rust zero-dependency **NIST FIPS 205 SLH-DSA** (Stateless Hash-Based Digital Signature
//! Algorithm), ported from `xcr-crypto` (`Apache-2.0`).
//!
//! Supports the SHAKE256 parameter sets at NIST security category 1 (`n = 16`) and category 5
//! (`n = 32`):
//! - [`SlhDsaParams::SHAKE_128S`] (`PK = 32 B`, `SK = 64 B`, `SIG = 7,856 B`)
//! - [`SlhDsaParams::SHAKE_128F`] (`PK = 32 B`, `SK = 64 B`, `SIG = 17,088 B`)
//! - [`SlhDsaParams::SHAKE_256S`] (`PK = 64 B`, `SK = 128 B`, `SIG = 29,792 B`) — used by
//!   `AgilePeerIdentity::cold_root_anchor` for post-lattice cold-root revocation certificates.

#[cfg(test)]
mod tests;

use std::fmt;

use crate::aead::ct_eq;
use crate::hashes::{Shake256, blake3_hash};
use crate::kdf::zeroize_slice;

/// Security parameter `n` in bytes for `SLH-DSA-SHAKE-128{s,f}`.
pub const SLH_DSA_N: usize = 16;
/// Public key length in bytes for `SLH-DSA-SHAKE-128{s,f}` (`2 * n = 32`).
pub const SLH_DSA_PK_BYTES: usize = 32;
/// Secret key length in bytes for `SLH-DSA-SHAKE-128{s,f}` (`4 * n = 64`).
pub const SLH_DSA_SK_BYTES: usize = 64;
/// Seed length in bytes for `SLH-DSA-SHAKE-128{s,f}` (`3 * n = 48`).
pub const SLH_DSA_SEED_BYTES: usize = 48;

/// Security parameter `n` in bytes for `SLH-DSA-SHAKE-256s` (NIST Category 5).
pub const SLH_DSA_256S_N: usize = 32;
/// Public key length in bytes for `SLH-DSA-SHAKE-256s` (`2 * n = 64`).
pub const SLH_DSA_256S_PK_BYTES: usize = 64;
/// Secret key length in bytes for `SLH-DSA-SHAKE-256s` (`4 * n = 128`).
pub const SLH_DSA_256S_SK_BYTES: usize = 128;
/// Seed length in bytes for `SLH-DSA-SHAKE-256s` (`3 * n = 96`).
pub const SLH_DSA_256S_SEED_BYTES: usize = 96;

/// Maximum pure-mode context length in bytes (FIPS 205 §10.2.1).
pub const SLH_DSA_MAX_CONTEXT_BYTES: usize = 255;

/// Signature length in bytes for `SLH-DSA-SHAKE-128s`.
pub const SLH_DSA_SHAKE_128S_SIG_BYTES: usize = 7_856;
/// Signature length in bytes for `SLH-DSA-SHAKE-128f`.
pub const SLH_DSA_SHAKE_128F_SIG_BYTES: usize = 17_088;
/// Signature length in bytes for `SLH-DSA-SHAKE-256s` (FIPS 205 Table 2).
pub const SLH_DSA_SHAKE_256S_SIG_BYTES: usize = 29_792;

/// Domain tag committing a 64-byte `SLH-DSA-SHAKE-256s` public key into a 32-byte digest.
pub const SLH_DSA_256S_PK_COMMITMENT_DOMAIN: &[u8] = b"interlinked.slh_dsa_256s.pk.v1";

const WOTS_LG_W: u32 = 4;
const WOTS_W: u32 = 16;
const WOTS_LEN2: usize = 3;
const MAX_N: usize = SLH_DSA_256S_N;
const MAX_WOTS_LEN: usize = 2 * MAX_N + WOTS_LEN2;
const MAX_WOTS_SIG_BYTES: usize = MAX_WOTS_LEN * MAX_N;
const MAX_HP: usize = 9;
const MAX_M_BYTES: usize = 47;
const MAX_FORS_K: usize = 33;

const ADRS_WOTS_HASH: u32 = 0;
const ADRS_WOTS_PK: u32 = 1;
const ADRS_TREE: u32 = 2;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_FORS_ROOTS: u32 = 4;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;

/// Zeroize-on-drop wrapper for exported secret key byte arrays.
pub struct ZeroizingBytes<const N: usize>([u8; N]);

impl<const N: usize> ZeroizingBytes<N> {
    #[inline]
    #[must_use]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> std::ops::Deref for ZeroizingBytes<N> {
    type Target = [u8; N];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const N: usize> Drop for ZeroizingBytes<N> {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

impl<const N: usize> fmt::Debug for ZeroizingBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingBytes([REDACTED])")
    }
}

/// FIPS 205 SLH-DSA-SHAKE parameter set descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SlhDsaParams {
    name: &'static str,
    n: usize,
    h: usize,
    d: usize,
    hp: usize,
    a: usize,
    k: usize,
    m: usize,
    sig_bytes: usize,
}

/// Enumerated FIPS 205 SLH-DSA-SHAKE parameter sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SlhDsaParamSet {
    Shake128s = 0,
    Shake128f = 1,
    Shake256s = 2,
}

const _: () = {
    assert!(std::mem::size_of::<SlhDsaParamSet>() == 1);
    assert!(SLH_DSA_PK_BYTES == 32);
    assert!(SLH_DSA_SK_BYTES == 64);
    assert!(SLH_DSA_SEED_BYTES == 48);
    assert!(SLH_DSA_SHAKE_128S_SIG_BYTES == 7_856);
    assert!(SLH_DSA_SHAKE_128F_SIG_BYTES == 17_088);
    assert!(SLH_DSA_256S_PK_BYTES == 64);
    assert!(SLH_DSA_256S_SK_BYTES == 128);
    assert!(SLH_DSA_256S_SEED_BYTES == 96);
    assert!(SLH_DSA_SHAKE_256S_SIG_BYTES == 29_792);
};

impl SlhDsaParamSet {
    #[inline]
    #[must_use]
    pub const fn params(self) -> SlhDsaParams {
        match self {
            Self::Shake128s => SlhDsaParams::SHAKE_128S,
            Self::Shake128f => SlhDsaParams::SHAKE_128F,
            Self::Shake256s => SlhDsaParams::SHAKE_256S,
        }
    }
}

impl SlhDsaParams {
    /// **SLH-DSA-SHAKE-128s** (`n=16, h=63, d=7, h'=9, a=12, k=14, lg_w=4, m=30`).
    pub const SHAKE_128S: Self = Self {
        name: "SLH-DSA-SHAKE-128s",
        n: SLH_DSA_N,
        h: 63,
        d: 7,
        hp: 9,
        a: 12,
        k: 14,
        m: 30,
        sig_bytes: SLH_DSA_SHAKE_128S_SIG_BYTES,
    };

    /// **SLH-DSA-SHAKE-128f** (`n=16, h=66, d=22, h'=3, a=6, k=33, lg_w=4, m=34`).
    pub const SHAKE_128F: Self = Self {
        name: "SLH-DSA-SHAKE-128f",
        n: SLH_DSA_N,
        h: 66,
        d: 22,
        hp: 3,
        a: 6,
        k: 33,
        m: 34,
        sig_bytes: SLH_DSA_SHAKE_128F_SIG_BYTES,
    };

    /// **SLH-DSA-SHAKE-256s** (`n=32, h=64, d=8, h'=8, a=14, k=22, lg_w=4, m=47`).
    pub const SHAKE_256S: Self = Self {
        name: "SLH-DSA-SHAKE-256s",
        n: SLH_DSA_256S_N,
        h: 64,
        d: 8,
        hp: 8,
        a: 14,
        k: 22,
        m: 47,
        sig_bytes: SLH_DSA_SHAKE_256S_SIG_BYTES,
    };

    #[inline]
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    #[inline]
    #[must_use]
    pub const fn n(&self) -> usize {
        self.n
    }

    #[inline]
    #[must_use]
    pub const fn pk_bytes(&self) -> usize {
        2 * self.n
    }

    #[inline]
    #[must_use]
    pub const fn sk_bytes(&self) -> usize {
        4 * self.n
    }

    #[inline]
    #[must_use]
    pub const fn seed_bytes(&self) -> usize {
        3 * self.n
    }

    #[inline]
    #[must_use]
    pub const fn h(&self) -> usize {
        self.h
    }

    #[inline]
    #[must_use]
    pub const fn d(&self) -> usize {
        self.d
    }

    #[inline]
    #[must_use]
    pub const fn hp(&self) -> usize {
        self.hp
    }

    #[inline]
    #[must_use]
    pub const fn a(&self) -> usize {
        self.a
    }

    #[inline]
    #[must_use]
    pub const fn k(&self) -> usize {
        self.k
    }

    #[inline]
    #[must_use]
    pub const fn lg_w(&self) -> u32 {
        WOTS_LG_W
    }

    #[inline]
    #[must_use]
    pub const fn m(&self) -> usize {
        self.m
    }

    #[inline]
    #[must_use]
    pub const fn sig_bytes(&self) -> usize {
        self.sig_bytes
    }

    #[inline]
    const fn wots_len(self) -> usize {
        2 * self.n + WOTS_LEN2
    }

    #[inline]
    const fn wots_sig_bytes(self) -> usize {
        self.wots_len() * self.n
    }

    #[inline]
    pub(crate) const fn fors_msg_bytes(self) -> usize {
        (self.k * self.a).div_ceil(8)
    }

    #[inline]
    pub(crate) const fn tree_index_bytes(self) -> usize {
        (self.h - self.hp).div_ceil(8)
    }

    #[inline]
    pub(crate) const fn leaf_index_bytes(self) -> usize {
        self.hp.div_ceil(8)
    }

    #[inline]
    pub(crate) const fn fors_sig_bytes(self) -> usize {
        self.k * (1 + self.a) * self.n
    }

    #[inline]
    pub(crate) const fn xmss_sig_bytes(self) -> usize {
        self.wots_sig_bytes() + self.hp * self.n
    }
}

pub const SLH_DSA_SHAKE_128S: SlhDsaParams = SlhDsaParams::SHAKE_128S;
pub const SLH_DSA_SHAKE_128F: SlhDsaParams = SlhDsaParams::SHAKE_128F;
pub const SLH_DSA_SHAKE_256S: SlhDsaParams = SlhDsaParams::SHAKE_256S;

/// Errors returned by SLH-DSA operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlhDsaError {
    ContextTooLong,
    InvalidParamSet,
}

impl fmt::Display for SlhDsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContextTooLong => {
                write!(
                    f,
                    "SLH-DSA context exceeds {SLH_DSA_MAX_CONTEXT_BYTES} bytes"
                )
            }
            Self::InvalidParamSet => f.write_str(
                "SLH-DSA parameter set n does not match this key type (use SlhDsa256sSecretKey for SHAKE-256s)",
            ),
        }
    }
}

impl std::error::Error for SlhDsaError {}

/// SLH-DSA (`n = 16`) public key (`PK.seed || PK.root`, 32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SlhDsa128PublicKey {
    params: SlhDsaParams,
    bytes: [u8; SLH_DSA_PK_BYTES],
}

impl SlhDsa128PublicKey {
    #[inline]
    #[must_use]
    pub const fn from_bytes(params: SlhDsaParams, bytes: [u8; SLH_DSA_PK_BYTES]) -> Self {
        Self { params, bytes }
    }

    #[inline]
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; SLH_DSA_PK_BYTES] {
        self.bytes
    }

    #[inline]
    #[must_use]
    pub const fn params(&self) -> SlhDsaParams {
        self.params
    }

    #[inline]
    #[must_use]
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        verify_128(self.params, &self.bytes, msg, ctx, sig)
    }
}

/// SLH-DSA (`n = 16`) secret key (`SK.seed || SK.prf || PK.seed || PK.root`, 64 bytes).
/// Zeroized on drop, `!Clone`, redacted `Debug`.
pub struct SlhDsa128SecretKey {
    params: SlhDsaParams,
    bytes: [u8; SLH_DSA_SK_BYTES],
}

impl Drop for SlhDsa128SecretKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.bytes);
    }
}

impl fmt::Debug for SlhDsa128SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsa128SecretKey")
            .field("params", &self.params.name)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl SlhDsa128SecretKey {
    /// Deterministic SLH-DSA (`n = 16`) key generation from a 48-byte seed.
    pub fn try_keygen_from_seed(
        params: SlhDsaParams,
        mut seed: [u8; SLH_DSA_SEED_BYTES],
    ) -> Result<Self, SlhDsaError> {
        if params.n != SLH_DSA_N {
            zeroize_slice(&mut seed);
            return Err(SlhDsaError::InvalidParamSet);
        }
        let mut sk_seed = [0u8; SLH_DSA_N];
        let mut sk_prf = [0u8; SLH_DSA_N];
        let mut pk_seed = [0u8; SLH_DSA_N];
        sk_seed.copy_from_slice(&seed[0..16]);
        sk_prf.copy_from_slice(&seed[16..32]);
        pk_seed.copy_from_slice(&seed[32..48]);
        zeroize_slice(&mut seed);

        let (sk, _pk) = try_slh_keygen_internal(params, &sk_seed, &sk_prf, &pk_seed)?;
        zeroize_slice(&mut sk_seed);
        zeroize_slice(&mut sk_prf);
        zeroize_slice(&mut pk_seed);
        Ok(Self { params, bytes: sk })
    }

    #[inline]
    pub const fn try_from_bytes(
        params: SlhDsaParams,
        bytes: [u8; SLH_DSA_SK_BYTES],
    ) -> Result<Self, SlhDsaError> {
        if params.n != SLH_DSA_N {
            return Err(SlhDsaError::InvalidParamSet);
        }
        Ok(Self { params, bytes })
    }

    #[inline]
    #[must_use]
    pub fn to_bytes(&self) -> ZeroizingBytes<SLH_DSA_SK_BYTES> {
        ZeroizingBytes::new(self.bytes)
    }

    #[inline]
    #[must_use]
    pub const fn params(&self) -> SlhDsaParams {
        self.params
    }

    #[must_use]
    pub fn public_key(&self) -> SlhDsa128PublicKey {
        let mut pk = [0u8; SLH_DSA_PK_BYTES];
        pk.copy_from_slice(&self.bytes[32..64]);
        SlhDsa128PublicKey {
            params: self.params,
            bytes: pk,
        }
    }

    pub fn sign(
        &self,
        msg: &[u8],
        ctx: &[u8],
        opt_rand: Option<[u8; SLH_DSA_N]>,
    ) -> Result<Vec<u8>, SlhDsaError> {
        if ctx.len() > SLH_DSA_MAX_CONTEXT_BYTES {
            return Err(SlhDsaError::ContextTooLong);
        }
        if self.params.n != SLH_DSA_N {
            return Err(SlhDsaError::InvalidParamSet);
        }
        let header = [0x00u8, ctx.len() as u8];
        Ok(slh_sign_internal_parts_const::<SLH_DSA_N>(
            self.params,
            &[&header, ctx, msg],
            &self.bytes,
            opt_rand,
        ))
    }
}

/// `SLH-DSA-SHAKE-256s` public key (`PK.seed || PK.root`, 64 bytes, NIST Category 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlhDsa256sPublicKey {
    bytes: [u8; SLH_DSA_256S_PK_BYTES],
}

impl SlhDsa256sPublicKey {
    #[inline]
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SLH_DSA_256S_PK_BYTES]) -> Self {
        Self { bytes }
    }

    #[inline]
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        let arr: [u8; SLH_DSA_256S_PK_BYTES] = bytes.try_into().ok()?;
        Some(Self { bytes: arr })
    }

    #[inline]
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; SLH_DSA_256S_PK_BYTES] {
        self.bytes
    }

    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SLH_DSA_256S_PK_BYTES] {
        &self.bytes
    }

    #[inline]
    #[must_use]
    pub const fn params(&self) -> SlhDsaParams {
        SlhDsaParams::SHAKE_256S
    }

    /// Computes the canonical 32-byte domain-separated BLAKE3 commitment of this 64-byte key.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(SLH_DSA_256S_PK_COMMITMENT_DOMAIN.len() + 64);
        buf.extend_from_slice(SLH_DSA_256S_PK_COMMITMENT_DOMAIN);
        buf.extend_from_slice(&self.bytes);
        blake3_hash(&buf)
    }

    /// Verifies a pure-mode `SLH-DSA-SHAKE-256s` signature over `(msg, ctx)`.
    #[inline]
    #[must_use]
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        verify_256s(&self.bytes, msg, ctx, sig)
    }
}

/// `SLH-DSA-SHAKE-256s` secret key (`SK.seed || SK.prf || PK.seed || PK.root`, 128 bytes).
/// Zeroized on drop, `!Clone`, redacted `Debug`.
pub struct SlhDsa256sSecretKey {
    bytes: [u8; SLH_DSA_256S_SK_BYTES],
}

impl Drop for SlhDsa256sSecretKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.bytes);
    }
}

impl fmt::Debug for SlhDsa256sSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsa256sSecretKey")
            .field("params", &SlhDsaParams::SHAKE_256S.name)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl SlhDsa256sSecretKey {
    /// Generates a deterministic `SLH-DSA-SHAKE-256s` keypair from a 96-byte seed.
    #[must_use]
    pub fn keygen_from_seed(mut seed: [u8; SLH_DSA_256S_SEED_BYTES]) -> Self {
        let mut sk_seed = [0u8; SLH_DSA_256S_N];
        let mut sk_prf = [0u8; SLH_DSA_256S_N];
        let mut pk_seed = [0u8; SLH_DSA_256S_N];
        sk_seed.copy_from_slice(&seed[0..32]);
        sk_prf.copy_from_slice(&seed[32..64]);
        pk_seed.copy_from_slice(&seed[64..96]);
        zeroize_slice(&mut seed);

        let (sk, _pk) = slh_256s_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
        zeroize_slice(&mut sk_seed);
        zeroize_slice(&mut sk_prf);
        zeroize_slice(&mut pk_seed);
        Self { bytes: sk }
    }

    #[inline]
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SLH_DSA_256S_SK_BYTES]) -> Self {
        Self { bytes }
    }

    #[inline]
    #[must_use]
    pub fn to_bytes(&self) -> ZeroizingBytes<SLH_DSA_256S_SK_BYTES> {
        ZeroizingBytes::new(self.bytes)
    }

    #[inline]
    #[must_use]
    pub const fn params(&self) -> SlhDsaParams {
        SlhDsaParams::SHAKE_256S
    }

    #[must_use]
    pub fn public_key(&self) -> SlhDsa256sPublicKey {
        let mut pk = [0u8; SLH_DSA_256S_PK_BYTES];
        pk.copy_from_slice(&self.bytes[64..128]);
        SlhDsa256sPublicKey { bytes: pk }
    }

    pub fn sign(
        &self,
        msg: &[u8],
        ctx: &[u8],
        opt_rand: Option<[u8; SLH_DSA_256S_N]>,
    ) -> Result<Vec<u8>, SlhDsaError> {
        if ctx.len() > SLH_DSA_MAX_CONTEXT_BYTES {
            return Err(SlhDsaError::ContextTooLong);
        }
        let header = [0x00u8, ctx.len() as u8];
        Ok(slh_sign_internal_parts_const::<SLH_DSA_256S_N>(
            SlhDsaParams::SHAKE_256S,
            &[&header, ctx, msg],
            &self.bytes,
            opt_rand,
        ))
    }
}

/// Verifies a pure-mode FIPS 205 `SLH-DSA-SHAKE-128{s,f}` signature over `(msg, ctx)`.
#[must_use]
pub fn verify_128(
    params: SlhDsaParams,
    pk: &[u8; SLH_DSA_PK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> bool {
    if params.n != SLH_DSA_N || ctx.len() > SLH_DSA_MAX_CONTEXT_BYTES {
        return false;
    }
    let header = [0x00u8, ctx.len() as u8];
    slh_verify_internal_parts_const::<SLH_DSA_N>(params, &[&header, ctx, msg], sig, pk)
}

/// Verifies a pure-mode FIPS 205 `SLH-DSA-SHAKE-256s` signature over `(msg, ctx)`.
#[must_use]
pub fn verify_256s(pk: &[u8; SLH_DSA_256S_PK_BYTES], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > SLH_DSA_MAX_CONTEXT_BYTES {
        return false;
    }
    let header = [0x00u8, ctx.len() as u8];
    slh_verify_internal_parts_const::<SLH_DSA_256S_N>(
        SlhDsaParams::SHAKE_256S,
        &[&header, ctx, msg],
        sig,
        pk,
    )
}

/// Verifies a pure-mode FIPS 205 SLH-DSA signature for any supported SHAKE parameter set.
#[must_use]
pub fn verify_any(params: SlhDsaParams, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > SLH_DSA_MAX_CONTEXT_BYTES || pk.len() != params.pk_bytes() {
        return false;
    }
    let header = [0x00u8, ctx.len() as u8];
    match params.n {
        SLH_DSA_N => {
            slh_verify_internal_parts_const::<SLH_DSA_N>(params, &[&header, ctx, msg], sig, pk)
        }
        SLH_DSA_256S_N => {
            slh_verify_internal_parts_const::<SLH_DSA_256S_N>(params, &[&header, ctx, msg], sig, pk)
        }
        _ => false,
    }
}

pub(crate) fn try_slh_keygen_internal(
    params: SlhDsaParams,
    sk_seed: &[u8; SLH_DSA_N],
    sk_prf: &[u8; SLH_DSA_N],
    pk_seed: &[u8; SLH_DSA_N],
) -> Result<([u8; SLH_DSA_SK_BYTES], [u8; SLH_DSA_PK_BYTES]), SlhDsaError> {
    if params.n != SLH_DSA_N {
        return Err(SlhDsaError::InvalidParamSet);
    }
    let pk_root = slh_keygen_root::<SLH_DSA_N>(params, sk_seed, pk_seed);

    let mut sk = [0u8; SLH_DSA_SK_BYTES];
    sk[0..16].copy_from_slice(sk_seed);
    sk[16..32].copy_from_slice(sk_prf);
    sk[32..48].copy_from_slice(pk_seed);
    sk[48..64].copy_from_slice(&pk_root);

    let mut pk = [0u8; SLH_DSA_PK_BYTES];
    pk[0..16].copy_from_slice(pk_seed);
    pk[16..32].copy_from_slice(&pk_root);
    Ok((sk, pk))
}

/// FIPS 205 Algorithm 18 for `SLH-DSA-SHAKE-256s` (`n = 32`).
#[doc(hidden)]
#[must_use]
pub fn slh_256s_keygen_internal(
    sk_seed: &[u8; SLH_DSA_256S_N],
    sk_prf: &[u8; SLH_DSA_256S_N],
    pk_seed: &[u8; SLH_DSA_256S_N],
) -> ([u8; SLH_DSA_256S_SK_BYTES], [u8; SLH_DSA_256S_PK_BYTES]) {
    let pk_root = slh_keygen_root::<SLH_DSA_256S_N>(SlhDsaParams::SHAKE_256S, sk_seed, pk_seed);

    let mut sk = [0u8; SLH_DSA_256S_SK_BYTES];
    sk[0..32].copy_from_slice(sk_seed);
    sk[32..64].copy_from_slice(sk_prf);
    sk[64..96].copy_from_slice(pk_seed);
    sk[96..128].copy_from_slice(&pk_root);

    let mut pk = [0u8; SLH_DSA_256S_PK_BYTES];
    pk[0..32].copy_from_slice(pk_seed);
    pk[32..64].copy_from_slice(&pk_root);
    (sk, pk)
}

fn slh_keygen_root<const N: usize>(
    params: SlhDsaParams,
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
) -> [u8; N] {
    let mut adrs = Adrs::new();
    adrs.set_layer_address((params.d - 1) as u32);
    xmss_node::<N>(sk_seed, 0, params.hp as u32, pk_seed, &mut adrs)
}

/// FIPS 205 Algorithm 19 for `SLH-DSA-SHAKE-256s` (`n = 32`).
#[doc(hidden)]
#[must_use]
pub fn slh_256s_sign_internal(
    msg: &[u8],
    sk: &[u8; SLH_DSA_256S_SK_BYTES],
    addrnd: Option<[u8; SLH_DSA_256S_N]>,
) -> Vec<u8> {
    slh_sign_internal_parts_const::<SLH_DSA_256S_N>(SlhDsaParams::SHAKE_256S, &[msg], sk, addrnd)
}

fn slh_sign_internal_parts_const<const N: usize>(
    params: SlhDsaParams,
    msg_parts: &[&[u8]],
    sk: &[u8],
    mut addrnd: Option<[u8; N]>,
) -> Vec<u8> {
    debug_assert_eq!(params.n, N);
    debug_assert_eq!(sk.len(), 4 * N);
    let sk_seed = &sk[0..N];
    let sk_prf = &sk[N..2 * N];
    let pk_seed = &sk[2 * N..3 * N];
    let pk_root = &sk[3 * N..4 * N];

    let mut opt_rand_buf = [0u8; N];
    let opt_rand = match &mut addrnd {
        Some(r) => {
            opt_rand_buf.copy_from_slice(r);
            zeroize_slice(r);
            &opt_rand_buf[..]
        }
        None => pk_seed,
    };

    let r = prf_msg::<N>(sk_prf, opt_rand, msg_parts);
    zeroize_slice(&mut opt_rand_buf);

    let mut digest = [0u8; MAX_M_BYTES];
    h_msg(&r, pk_seed, pk_root, msg_parts, &mut digest[..params.m]);
    let (md, idx_tree, idx_leaf) = split_digest(params, &digest[..params.m]);

    let mut sig = Vec::with_capacity(params.sig_bytes);
    sig.extend_from_slice(&r);

    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);

    let fors_start = sig.len();
    fors_sign::<N>(
        md, sk_seed, pk_seed, &mut adrs, params.k, params.a, &mut sig,
    );
    let pk_fors = fors_pk_from_sig::<N>(
        &sig[fors_start..],
        md,
        pk_seed,
        &mut adrs,
        params.k,
        params.a,
    );

    ht_sign::<N>(
        &pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf, params, &mut sig,
    );
    debug_assert_eq!(sig.len(), params.sig_bytes);
    sig
}

/// FIPS 205 Algorithm 20 for `SLH-DSA-SHAKE-256s` (`n = 32`).
#[doc(hidden)]
#[must_use]
pub fn slh_256s_verify_internal(msg: &[u8], sig: &[u8], pk: &[u8; SLH_DSA_256S_PK_BYTES]) -> bool {
    slh_verify_internal_parts_const::<SLH_DSA_256S_N>(SlhDsaParams::SHAKE_256S, &[msg], sig, pk)
}

fn slh_verify_internal_parts_const<const N: usize>(
    params: SlhDsaParams,
    msg_parts: &[&[u8]],
    sig: &[u8],
    pk: &[u8],
) -> bool {
    if params.n != N || pk.len() != 2 * N || sig.len() != params.sig_bytes {
        return false;
    }

    let pk_seed = &pk[0..N];
    let pk_root = &pk[N..2 * N];

    let r = &sig[0..N];
    let fors_len = params.fors_sig_bytes();
    let sig_fors = &sig[N..N + fors_len];
    let sig_ht = &sig[N + fors_len..];

    let mut digest = [0u8; MAX_M_BYTES];
    h_msg(r, pk_seed, pk_root, msg_parts, &mut digest[..params.m]);
    let (md, idx_tree, idx_leaf) = split_digest(params, &digest[..params.m]);

    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);

    let pk_fors = fors_pk_from_sig::<N>(sig_fors, md, pk_seed, &mut adrs, params.k, params.a);
    ht_verify::<N>(
        &pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root, params,
    )
}

#[inline]
fn split_digest(params: SlhDsaParams, digest: &[u8]) -> (&[u8], u64, u32) {
    let ka = params.fors_msg_bytes();
    let ht_bytes = params.tree_index_bytes();
    let hl_bytes = params.leaf_index_bytes();

    let md = &digest[..ka];
    let tmp_idx_tree = &digest[ka..ka + ht_bytes];
    let tmp_idx_leaf = &digest[ka + ht_bytes..ka + ht_bytes + hl_bytes];

    let tree_bits = params.h - params.hp;
    let tree_mask = (1u64 << tree_bits) - 1;
    let leaf_mask = (1u64 << params.hp) - 1;

    let idx_tree = to_int(tmp_idx_tree) & tree_mask;
    let idx_leaf = (to_int(tmp_idx_leaf) & leaf_mask) as u32;
    (md, idx_tree, idx_leaf)
}

#[inline]
fn to_int(bytes: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &b in bytes {
        acc = (acc << 8) | u64::from(b);
    }
    acc
}

#[inline]
fn base_2b(x: &[u8], b: u32, out: &mut [u32]) {
    let mut in_idx = 0usize;
    let mut bits = 0u32;
    let mut total = 0u64;
    let mask = (1u64 << b) - 1;
    for slot in out.iter_mut() {
        while bits < b {
            total = (total << 8) | u64::from(x[in_idx]);
            in_idx += 1;
            bits += 8;
        }
        bits -= b;
        *slot = ((total >> bits) & mask) as u32;
    }
}

/// 32-byte FIPS 205 hash address (`ADRS`, SHAKE256 parameter sets).
#[derive(Clone, Copy)]
struct Adrs([u8; 32]);

impl Adrs {
    #[inline]
    const fn new() -> Self {
        Self([0u8; 32])
    }

    #[inline]
    const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[inline]
    fn set_layer_address(&mut self, layer: u32) {
        self.0[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    #[inline]
    fn set_tree_address(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    #[inline]
    fn set_type_and_clear(&mut self, ty: u32) {
        self.0[16..20].copy_from_slice(&ty.to_be_bytes());
        self.0[20..32].fill(0);
    }

    #[inline]
    fn set_key_pair_address(&mut self, kp: u32) {
        self.0[20..24].copy_from_slice(&kp.to_be_bytes());
    }

    #[inline]
    const fn get_key_pair_address(&self) -> u32 {
        u32::from_be_bytes([self.0[20], self.0[21], self.0[22], self.0[23]])
    }

    #[inline]
    fn set_chain_address(&mut self, chain: u32) {
        self.0[24..28].copy_from_slice(&chain.to_be_bytes());
    }

    #[inline]
    fn set_hash_address(&mut self, hash: u32) {
        self.0[28..32].copy_from_slice(&hash.to_be_bytes());
    }

    #[inline]
    fn set_tree_height(&mut self, height: u32) {
        self.0[24..28].copy_from_slice(&height.to_be_bytes());
    }

    #[inline]
    fn set_tree_index(&mut self, index: u32) {
        self.0[28..32].copy_from_slice(&index.to_be_bytes());
    }

    #[inline]
    const fn get_tree_index(&self) -> u32 {
        u32::from_be_bytes([self.0[28], self.0[29], self.0[30], self.0[31]])
    }
}

// --- FIPS 205 §11.1 SHAKE256 Tweakable Hash Functions ---

#[inline]
fn h_msg(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg_parts: &[&[u8]], out: &mut [u8]) {
    let mut xof = Shake256::new();
    xof.absorb(r);
    xof.absorb(pk_seed);
    xof.absorb(pk_root);
    for part in msg_parts {
        xof.absorb(part);
    }
    xof.squeeze(out);
}

#[inline]
fn prf<const N: usize>(pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> [u8; N] {
    let mut xof = Shake256::new();
    xof.absorb(pk_seed);
    xof.absorb(adrs.as_bytes());
    xof.absorb(sk_seed);
    let mut out = [0u8; N];
    xof.squeeze(&mut out);
    out
}

#[inline]
fn prf_msg<const N: usize>(sk_prf: &[u8], opt_rand: &[u8], msg_parts: &[&[u8]]) -> [u8; N] {
    let mut xof = Shake256::new();
    xof.absorb(sk_prf);
    xof.absorb(opt_rand);
    for part in msg_parts {
        xof.absorb(part);
    }
    let mut out = [0u8; N];
    xof.squeeze(&mut out);
    out
}

#[inline]
fn hash_f<const N: usize>(pk_seed: &[u8], adrs: &Adrs, m1: &[u8]) -> [u8; N] {
    let mut xof = Shake256::new();
    xof.absorb(pk_seed);
    xof.absorb(adrs.as_bytes());
    xof.absorb(m1);
    let mut out = [0u8; N];
    xof.squeeze(&mut out);
    out
}

#[inline]
fn hash_h<const N: usize>(pk_seed: &[u8], adrs: &Adrs, left: &[u8], right: &[u8]) -> [u8; N] {
    let mut xof = Shake256::new();
    xof.absorb(pk_seed);
    xof.absorb(adrs.as_bytes());
    xof.absorb(left);
    xof.absorb(right);
    let mut out = [0u8; N];
    xof.squeeze(&mut out);
    out
}

#[inline]
fn hash_tl<const N: usize>(pk_seed: &[u8], adrs: &Adrs, ml: &[u8]) -> [u8; N] {
    let mut xof = Shake256::new();
    xof.absorb(pk_seed);
    xof.absorb(adrs.as_bytes());
    xof.absorb(ml);
    let mut out = [0u8; N];
    xof.squeeze(&mut out);
    out
}

// --- FIPS 205 §5 WOTS+ ---

#[inline]
fn wots_chain<const N: usize>(
    mut tmp: [u8; N],
    start: u32,
    steps: u32,
    pk_seed: &[u8],
    adrs: &mut Adrs,
) -> [u8; N] {
    for j in start..(start + steps) {
        adrs.set_hash_address(j);
        tmp = hash_f::<N>(pk_seed, adrs, &tmp);
    }
    tmp
}

fn wots_msg_digits<const N: usize>(msg: &[u8; N]) -> ([u32; MAX_WOTS_LEN], usize) {
    let len1 = 2 * N;
    let wots_len = len1 + WOTS_LEN2;
    let mut digits = [0u32; MAX_WOTS_LEN];
    base_2b(msg, WOTS_LG_W, &mut digits[..len1]);
    let mut csum = 0u32;
    for &d in &digits[..len1] {
        csum += (WOTS_W - 1) - d;
    }
    let csum_bytes = ((csum << 4) as u16).to_be_bytes();
    base_2b(&csum_bytes, WOTS_LG_W, &mut digits[len1..wots_len]);
    (digits, wots_len)
}

fn wots_gen_pk<const N: usize>(sk_seed: &[u8], pk_seed: &[u8], adrs: &mut Adrs) -> [u8; N] {
    let wots_len = 2 * N + WOTS_LEN2;
    let kp = adrs.get_key_pair_address();
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_key_pair_address(kp);

    let mut tmp = [0u8; MAX_WOTS_SIG_BYTES];
    for i in 0..wots_len {
        sk_adrs.set_chain_address(i as u32);
        let mut sk = prf::<N>(pk_seed, sk_seed, &sk_adrs);
        adrs.set_chain_address(i as u32);
        let node = wots_chain::<N>(sk, 0, WOTS_W - 1, pk_seed, adrs);
        zeroize_slice(&mut sk);
        tmp[i * N..(i + 1) * N].copy_from_slice(&node);
    }

    let mut wots_pk_adrs = *adrs;
    wots_pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    wots_pk_adrs.set_key_pair_address(kp);
    hash_tl::<N>(pk_seed, &wots_pk_adrs, &tmp[..wots_len * N])
}

fn wots_sign_into<const N: usize>(
    msg: &[u8; N],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &mut Adrs,
    out: &mut Vec<u8>,
) {
    let (digits, wots_len) = wots_msg_digits::<N>(msg);
    let kp = adrs.get_key_pair_address();
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_key_pair_address(kp);

    for (i, &steps) in digits[..wots_len].iter().enumerate() {
        sk_adrs.set_chain_address(i as u32);
        let mut sk = prf::<N>(pk_seed, sk_seed, &sk_adrs);
        adrs.set_chain_address(i as u32);
        let node = wots_chain::<N>(sk, 0, steps, pk_seed, adrs);
        zeroize_slice(&mut sk);
        out.extend_from_slice(&node);
    }
}

fn wots_pk_from_sig<const N: usize>(
    sig: &[u8],
    msg: &[u8; N],
    pk_seed: &[u8],
    adrs: &mut Adrs,
) -> [u8; N] {
    let (digits, wots_len) = wots_msg_digits::<N>(msg);
    let kp = adrs.get_key_pair_address();

    let mut tmp = [0u8; MAX_WOTS_SIG_BYTES];
    for (i, &start) in digits[..wots_len].iter().enumerate() {
        adrs.set_chain_address(i as u32);
        let mut chunk = [0u8; N];
        chunk.copy_from_slice(&sig[i * N..(i + 1) * N]);
        let node = wots_chain::<N>(chunk, start, (WOTS_W - 1) - start, pk_seed, adrs);
        tmp[i * N..(i + 1) * N].copy_from_slice(&node);
    }

    let mut wots_pk_adrs = *adrs;
    wots_pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    wots_pk_adrs.set_key_pair_address(kp);
    hash_tl::<N>(pk_seed, &wots_pk_adrs, &tmp[..wots_len * N])
}

// --- FIPS 205 §6 XMSS ---

fn xmss_node<const N: usize>(
    sk_seed: &[u8],
    i: u32,
    z: u32,
    pk_seed: &[u8],
    adrs: &mut Adrs,
) -> [u8; N] {
    if z == 0 {
        adrs.set_type_and_clear(ADRS_WOTS_HASH);
        adrs.set_key_pair_address(i);
        wots_gen_pk::<N>(sk_seed, pk_seed, adrs)
    } else {
        let lnode = xmss_node::<N>(sk_seed, 2 * i, z - 1, pk_seed, adrs);
        let rnode = xmss_node::<N>(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
        adrs.set_type_and_clear(ADRS_TREE);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        hash_h::<N>(pk_seed, adrs, &lnode, &rnode)
    }
}

fn xmss_sign<const N: usize>(
    msg: &[u8; N],
    sk_seed: &[u8],
    idx: u32,
    pk_seed: &[u8],
    adrs: &mut Adrs,
    hp: usize,
    out: &mut Vec<u8>,
) {
    let mut auth = [[0u8; N]; MAX_HP];
    for (j, slot) in auth.iter_mut().take(hp).enumerate() {
        let k = (idx >> j) ^ 1;
        *slot = xmss_node::<N>(sk_seed, k, j as u32, pk_seed, adrs);
    }

    adrs.set_type_and_clear(ADRS_WOTS_HASH);
    adrs.set_key_pair_address(idx);
    wots_sign_into::<N>(msg, sk_seed, pk_seed, adrs, out);
    for node in auth.iter().take(hp) {
        out.extend_from_slice(node);
    }
}

fn xmss_pk_from_sig<const N: usize>(
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8; N],
    pk_seed: &[u8],
    adrs: &mut Adrs,
    hp: usize,
) -> [u8; N] {
    adrs.set_type_and_clear(ADRS_WOTS_HASH);
    adrs.set_key_pair_address(idx);
    let wots_sig_bytes = (2 * N + WOTS_LEN2) * N;
    let wots_sig = &sig_xmss[..wots_sig_bytes];
    let auth = &sig_xmss[wots_sig_bytes..];

    let mut node = wots_pk_from_sig::<N>(wots_sig, msg, pk_seed, adrs);
    adrs.set_type_and_clear(ADRS_TREE);
    adrs.set_tree_index(idx);

    for k in 0..hp {
        let auth_k = &auth[k * N..(k + 1) * N];
        adrs.set_tree_height((k + 1) as u32);
        let cur_idx = adrs.get_tree_index();
        if ((idx >> k) & 1) == 0 {
            adrs.set_tree_index(cur_idx >> 1);
            node = hash_h::<N>(pk_seed, adrs, &node, auth_k);
        } else {
            adrs.set_tree_index((cur_idx - 1) >> 1);
            node = hash_h::<N>(pk_seed, adrs, auth_k, &node);
        }
    }
    node
}

// --- FIPS 205 §7 Hypertree ---

fn ht_sign<const N: usize>(
    msg: &[u8; N],
    sk_seed: &[u8],
    pk_seed: &[u8],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    params: SlhDsaParams,
    out: &mut Vec<u8>,
) {
    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);

    let start = out.len();
    xmss_sign::<N>(msg, sk_seed, idx_leaf, pk_seed, &mut adrs, params.hp, out);
    let mut root =
        xmss_pk_from_sig::<N>(idx_leaf, &out[start..], msg, pk_seed, &mut adrs, params.hp);

    let leaf_mask = (1u64 << params.hp) - 1;
    for j in 1..params.d {
        idx_leaf = (idx_tree & leaf_mask) as u32;
        idx_tree >>= params.hp;
        adrs.set_layer_address(j as u32);
        adrs.set_tree_address(idx_tree);

        let layer_start = out.len();
        xmss_sign::<N>(&root, sk_seed, idx_leaf, pk_seed, &mut adrs, params.hp, out);
        if j < params.d - 1 {
            root = xmss_pk_from_sig::<N>(
                idx_leaf,
                &out[layer_start..],
                &root,
                pk_seed,
                &mut adrs,
                params.hp,
            );
        }
    }
}

fn ht_verify<const N: usize>(
    msg: &[u8; N],
    sig_ht: &[u8],
    pk_seed: &[u8],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    pk_root: &[u8],
    params: SlhDsaParams,
) -> bool {
    let xmss_len = params.xmss_sig_bytes();
    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);

    let mut node = xmss_pk_from_sig::<N>(
        idx_leaf,
        &sig_ht[..xmss_len],
        msg,
        pk_seed,
        &mut adrs,
        params.hp,
    );

    let leaf_mask = (1u64 << params.hp) - 1;
    for j in 1..params.d {
        idx_leaf = (idx_tree & leaf_mask) as u32;
        idx_tree >>= params.hp;
        adrs.set_layer_address(j as u32);
        adrs.set_tree_address(idx_tree);

        let sig_tmp = &sig_ht[j * xmss_len..(j + 1) * xmss_len];
        node = xmss_pk_from_sig::<N>(idx_leaf, sig_tmp, &node, pk_seed, &mut adrs, params.hp);
    }

    ct_eq(&node, pk_root)
}

// --- FIPS 205 §8 FORS ---

#[inline]
fn fors_sk_gen<const N: usize>(sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs, idx: u32) -> [u8; N] {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_FORS_PRF);
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address());
    sk_adrs.set_tree_index(idx);
    prf::<N>(pk_seed, sk_seed, &sk_adrs)
}

fn fors_node<const N: usize>(
    sk_seed: &[u8],
    i: u32,
    z: u32,
    pk_seed: &[u8],
    adrs: &mut Adrs,
) -> [u8; N] {
    if z == 0 {
        let mut sk = fors_sk_gen::<N>(sk_seed, pk_seed, adrs, i);
        adrs.set_tree_height(0);
        adrs.set_tree_index(i);
        let node = hash_f::<N>(pk_seed, adrs, &sk);
        zeroize_slice(&mut sk);
        node
    } else {
        let lnode = fors_node::<N>(sk_seed, 2 * i, z - 1, pk_seed, adrs);
        let rnode = fors_node::<N>(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        hash_h::<N>(pk_seed, adrs, &lnode, &rnode)
    }
}

fn fors_sign<const N: usize>(
    md: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &mut Adrs,
    k: usize,
    a: usize,
    out: &mut Vec<u8>,
) {
    let mut indices = [0u32; MAX_FORS_K];
    base_2b(md, a as u32, &mut indices[..k]);

    for (i, &idx) in indices.iter().take(k).enumerate() {
        let leaf_idx = ((i as u32) << a) + idx;
        let sk = fors_sk_gen::<N>(sk_seed, pk_seed, adrs, leaf_idx);
        out.extend_from_slice(&sk);

        for j in 0..a {
            let s = (idx >> j) ^ 1;
            let sibling_idx = ((i as u32) << (a - j)) + s;
            let node = fors_node::<N>(sk_seed, sibling_idx, j as u32, pk_seed, adrs);
            out.extend_from_slice(&node);
        }
    }
}

fn fors_pk_from_sig<const N: usize>(
    sig_fors: &[u8],
    md: &[u8],
    pk_seed: &[u8],
    adrs: &mut Adrs,
    k: usize,
    a: usize,
) -> [u8; N] {
    let mut indices = [0u32; MAX_FORS_K];
    base_2b(md, a as u32, &mut indices[..k]);

    let mut roots = [0u8; MAX_FORS_K * MAX_N];
    let tree_stride = (1 + a) * N;

    for (i, &idx) in indices.iter().take(k).enumerate() {
        let base = i * tree_stride;
        let sk = &sig_fors[base..base + N];

        adrs.set_tree_height(0);
        adrs.set_tree_index(((i as u32) << a) + idx);
        let mut node = hash_f::<N>(pk_seed, adrs, sk);

        for j in 0..a {
            let auth_j = &sig_fors[base + (1 + j) * N..base + (2 + j) * N];
            adrs.set_tree_height((j + 1) as u32);
            let cur_idx = adrs.get_tree_index();
            if ((idx >> j) & 1) == 0 {
                adrs.set_tree_index(cur_idx >> 1);
                node = hash_h::<N>(pk_seed, adrs, &node, auth_j);
            } else {
                adrs.set_tree_index((cur_idx - 1) >> 1);
                node = hash_h::<N>(pk_seed, adrs, auth_j, &node);
            }
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }

    let mut fors_pk_adrs = *adrs;
    fors_pk_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    fors_pk_adrs.set_key_pair_address(adrs.get_key_pair_address());
    hash_tl::<N>(pk_seed, &fors_pk_adrs, &roots[..k * N])
}
