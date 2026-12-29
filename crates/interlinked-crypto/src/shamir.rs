//! Exact `GF(2^8)` Shamir Secret Sharing over the Rijndael/AES irreducible polynomial
//! `x^8 + x^4 + x^3 + x + 1` (`0x11b`), plus [`ZeroizingSecret32`] and [`LockedShareBuffer`]
//! secret memory hardening.
//!
//! Uses constant-time branchless field multiplication and Fermat's Little Theorem (`a^254`)
//! inversion with zero lookup tables (preventing cache-timing side-channels).

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{Ordering, compiler_fence};

use crate::CryptoError;
use crate::aead::ct_eq;
use crate::kdf::{hkdf_sha256, zeroize_slice};

const SECRET_LEN: usize = 32;

/// Single threshold share at non-zero `GF(2^8)` abscissa `index` (`1..=255`).
///
/// Overwrites every byte of `self.data` with `0u8` passed through `std::hint::black_box`
/// before truncation on [`Drop`] (`IDB-01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShamirShare {
    pub index: u8,
    pub data: Vec<u8>,
}

fn wipe_vec_before_truncate(buf: &mut Vec<u8>) {
    let cap = buf.capacity();
    if buf.len() < cap {
        buf.resize(cap, 0u8);
    }
    for byte in buf.iter_mut() {
        *byte = std::hint::black_box(0u8);
    }
    std::hint::black_box(buf.as_mut_slice());
    compiler_fence(Ordering::SeqCst);
    buf.clear();
}

impl Drop for ShamirShare {
    fn drop(&mut self) {
        wipe_vec_before_truncate(&mut self.data);
        self.index = std::hint::black_box(0u8);
        std::hint::black_box(&self.index);
        compiler_fence(Ordering::SeqCst);
    }
}

/// 32-byte reconstructed secret wrapper that wipes all 32 bytes via `std::hint::black_box`
/// and a `SeqCst` compiler fence on [`Drop`] (`IDB-01`).
#[derive(Clone)]
pub struct ZeroizingSecret32([u8; SECRET_LEN]);

impl ZeroizingSecret32 {
    /// Wraps a 32-byte secret in a zeroize-on-drop guard.
    #[must_use]
    pub const fn new(secret: [u8; SECRET_LEN]) -> Self {
        Self(secret)
    }
}

impl Deref for ZeroizingSecret32 {
    type Target = [u8; SECRET_LEN];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ZeroizingSecret32 {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl AsRef<[u8; SECRET_LEN]> for ZeroizingSecret32 {
    fn as_ref(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl PartialEq for ZeroizingSecret32 {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl Eq for ZeroizingSecret32 {}

impl fmt::Debug for ZeroizingSecret32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingSecret32([REDACTED])")
    }
}

impl Drop for ZeroizingSecret32 {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            *byte = std::hint::black_box(0u8);
        }
        std::hint::black_box(&mut self.0);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Branchless constant-time multiplication in `GF(2^8)` modulo `0x11b`.
#[inline]
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut prod = 0u8;
    for _ in 0..8 {
        let low_mask = 0u8.wrapping_sub(b & 1);
        prod ^= a & low_mask;
        let hi_mask = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1bu8 & hi_mask);
        b >>= 1;
    }
    prod
}

/// Branchless constant-time multiplicative inverse `a^(254)` in `GF(2^8)` (`0 -> 0`).
#[inline]
fn gf256_inv(a: u8) -> u8 {
    let a2 = gf256_mul(a, a);
    let a4 = gf256_mul(a2, a2);
    let a8 = gf256_mul(a4, a4);
    let a16 = gf256_mul(a8, a8);
    let a32 = gf256_mul(a16, a16);
    let a64 = gf256_mul(a32, a32);
    let a128 = gf256_mul(a64, a64);

    let t1 = gf256_mul(a2, a4);
    let t2 = gf256_mul(t1, a8);
    let t3 = gf256_mul(t2, a16);
    let t4 = gf256_mul(t3, a32);
    let t5 = gf256_mul(t4, a64);
    gf256_mul(t5, a128)
}

fn eval_horner(secret_byte: u8, high_coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in high_coeffs.iter().rev() {
        acc = gf256_mul(acc, x) ^ c;
    }
    let out = gf256_mul(acc, x) ^ secret_byte;
    acc = std::hint::black_box(0u8);
    std::hint::black_box(&acc);
    out
}

/// Splits a 32-byte `secret` into `shares` threshold shares requiring `threshold` shares to
/// reconstruct. Polynomial coefficients `c_1..c_{threshold-1}` are derived exclusively from
/// `seed` (independent of `secret`) to preserve information-theoretic secrecy below `threshold`.
pub fn shamir_split(
    secret: &[u8; 32],
    threshold: u8,
    shares: u8,
    seed: &[u8; 32],
) -> Result<Vec<ShamirShare>, CryptoError> {
    if threshold < 2 {
        return Err(CryptoError::InvalidShamirParams(
            "Shamir threshold must be >= 2",
        ));
    }
    if shares < threshold {
        return Err(CryptoError::InvalidShamirParams(
            "Shamir total shares must be >= threshold",
        ));
    }

    let degree = usize::from(threshold - 1);
    let mut coeff_stream = vec![0u8; SECRET_LEN * degree];
    let info = [b'S', b'S', b'S', threshold, shares];
    hkdf_sha256(
        b"interlinked.shamir.gf256.v1",
        seed,
        &info,
        &mut coeff_stream,
    );

    let mut out = Vec::with_capacity(usize::from(shares));
    for share_idx in 1..=shares {
        let mut data = vec![0u8; SECRET_LEN];
        for (byte_pos, dst) in data.iter_mut().enumerate() {
            let slice_start = byte_pos * degree;
            let high = &coeff_stream[slice_start..slice_start + degree];
            *dst = eval_horner(secret[byte_pos], high, share_idx);
        }
        out.push(ShamirShare {
            index: share_idx,
            data,
        });
    }

    zeroize_slice(&mut coeff_stream);
    Ok(out)
}

fn validate_and_extract_indices(active: &[ShamirShare]) -> Result<Vec<u8>, CryptoError> {
    let mut xs = Vec::with_capacity(active.len());
    for share in active {
        if share.index == 0 {
            return Err(CryptoError::InvalidShamirParams(
                "Shamir share index 0 is forbidden",
            ));
        }
        if share.data.len() != SECRET_LEN {
            return Err(CryptoError::MismatchedShareLength);
        }
        if xs.contains(&share.index) {
            return Err(CryptoError::DuplicateShamirShareIndex(share.index));
        }
        xs.push(share.index);
    }
    Ok(xs)
}

fn lagrange_weights_at_zero(xs: &[u8]) -> Vec<u8> {
    let mut weights = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, &xj) in xs.iter().enumerate() {
            if i != j {
                num = gf256_mul(num, xj);
                den = gf256_mul(den, xi ^ xj);
            }
        }
        weights.push(gf256_mul(num, gf256_inv(den)));
    }
    weights
}

fn interpolate_secret_into(
    active: &[ShamirShare],
    out: &mut [u8; SECRET_LEN],
) -> Result<(), CryptoError> {
    let mut xs = validate_and_extract_indices(active)?;
    let mut weights = lagrange_weights_at_zero(&xs);

    for (byte_pos, dst) in out.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (share, &w) in active.iter().zip(weights.iter()) {
            let mut term = gf256_mul(share.data[byte_pos], w);
            acc ^= term;
            term = std::hint::black_box(0u8);
            std::hint::black_box(&term);
        }
        *dst = acc;
        acc = std::hint::black_box(0u8);
        std::hint::black_box(&acc);
    }

    zeroize_slice(&mut weights);
    zeroize_slice(&mut xs);
    compiler_fence(Ordering::SeqCst);
    Ok(())
}

/// Reconstructs the exact 32-byte secret from at least `threshold` distinct [`ShamirShare`]s
/// via Lagrange interpolation at `x = 0` over `GF(2^8)`.
pub fn shamir_combine(shares: &[ShamirShare], threshold: u8) -> Result<[u8; 32], CryptoError> {
    if threshold < 2 {
        return Err(CryptoError::InvalidShamirParams(
            "Shamir threshold must be >= 2",
        ));
    }
    let k = usize::from(threshold);
    if shares.len() < k {
        return Err(CryptoError::InvalidShamirParams(
            "Insufficient Shamir shares for threshold",
        ));
    }

    let mut secret = [0u8; SECRET_LEN];
    if let Err(err) = interpolate_secret_into(&shares[..k], &mut secret) {
        zeroize_slice(&mut secret);
        return Err(err);
    }
    Ok(secret)
}

/// Reconstructs the 32-byte secret from `shares` (`>= 2` distinct [`ShamirShare`]s) directly
/// into a zeroize-on-drop [`ZeroizingSecret32`] without leaving intermediate copies (`IDB-01`).
pub fn shamir_combine_zeroizing(shares: &[ShamirShare]) -> Result<ZeroizingSecret32, CryptoError> {
    if shares.len() < 2 {
        return Err(CryptoError::InvalidShamirParams(
            "Shamir threshold must be >= 2",
        ));
    }
    let mut secret = ZeroizingSecret32([0u8; SECRET_LEN]);
    interpolate_secret_into(shares, &mut secret.0)?;
    Ok(secret)
}

/// Optional callback invoked by [`LockedShareBuffer`] to pin sensitive share pages in physical RAM
/// (e.g. via an outer OS `VirtualLock`/`mlock` adapter). Returns `true` when page locking succeeded.
pub type PageLockHook = fn(&[u8]) -> bool;

/// Optional callback invoked by [`LockedShareBuffer`] on `Drop` **after** zeroization completes.
pub type PageUnlockHook = fn(&[u8]);

/// Hardened fixed-allocation Shamir threshold share container enforcing:
/// - Non-reallocating `Box<[u8]>` backing storage
/// - `std::hint::black_box` + `compiler_fence(Ordering::SeqCst)` zeroization on `Drop`
/// - `Debug` and `Display` secret redaction
/// - Optional [`PageLockHook`] / [`PageUnlockHook`] integration without `unsafe` code
pub struct LockedShareBuffer {
    index: u8,
    data: Box<[u8]>,
    page_locked: bool,
    unlock_hook: Option<PageUnlockHook>,
}

impl LockedShareBuffer {
    /// Wraps a `32`-byte share slice at non-zero `GF(2^8)` abscissa `index` (`1..=255`).
    pub fn from_bytes(index: u8, bytes: &[u8]) -> Result<Self, CryptoError> {
        Self::from_bytes_with_hooks(index, bytes, None, None)
    }

    /// Wraps a `32`-byte share slice at `index` and invokes optional `(lock_hook, unlock_hook)`.
    pub fn from_bytes_with_hooks(
        index: u8,
        bytes: &[u8],
        lock_hook: Option<PageLockHook>,
        unlock_hook: Option<PageUnlockHook>,
    ) -> Result<Self, CryptoError> {
        if index == 0 {
            return Err(CryptoError::InvalidShamirParams(
                "Shamir share index 0 is forbidden",
            ));
        }
        if bytes.len() != SECRET_LEN {
            return Err(CryptoError::MismatchedShareLength);
        }
        let data: Box<[u8]> = bytes.into();
        let page_locked = lock_hook.is_some_and(|lock| lock(&data));
        Ok(Self {
            index,
            data,
            page_locked,
            unlock_hook,
        })
    }

    /// Consumes a [`ShamirShare`], copying its payload into a non-reallocating [`LockedShareBuffer`]
    /// and zeroizing the source `Vec<u8>` buffer before dropping it.
    pub fn from_share(share: ShamirShare) -> Result<Self, CryptoError> {
        Self::from_share_with_hooks(share, None, None)
    }

    /// Consumes a [`ShamirShare`] with optional `(lock_hook, unlock_hook)`, zeroizing the source buffer.
    pub fn from_share_with_hooks(
        mut share: ShamirShare,
        lock_hook: Option<PageLockHook>,
        unlock_hook: Option<PageUnlockHook>,
    ) -> Result<Self, CryptoError> {
        let res = Self::from_bytes_with_hooks(share.index, &share.data, lock_hook, unlock_hook);
        wipe_vec_before_truncate(&mut share.data);
        res
    }

    /// Non-zero `GF(2^8)` share abscissa (`1..=255`).
    #[must_use]
    pub const fn index(&self) -> u8 {
        self.index
    }

    /// Borrows the protected share payload bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Byte length of the protected share payload (`32`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns `true` if the share buffer has zero length.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Whether an attached [`PageLockHook`] reported active physical-page locking.
    #[must_use]
    pub const fn is_page_locked(&self) -> bool {
        self.page_locked
    }

    /// Materializes a [`ShamirShare`] view for compatibility with [`shamir_combine`].
    #[must_use]
    pub fn to_shamir_share(&self) -> ShamirShare {
        ShamirShare {
            index: self.index,
            data: self.data.to_vec(),
        }
    }
}

impl fmt::Debug for LockedShareBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedShareBuffer")
            .field("index", &self.index)
            .field("len", &self.data.len())
            .field("page_locked", &self.page_locked)
            .field("data", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for LockedShareBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LockedShareBuffer(index={}, len={}, locked={}, data=<redacted>)",
            self.index,
            self.data.len(),
            self.page_locked
        )
    }
}

impl Drop for LockedShareBuffer {
    fn drop(&mut self) {
        for byte in &mut *self.data {
            *byte = std::hint::black_box(0u8);
        }
        self.index = std::hint::black_box(0u8);
        std::hint::black_box(&mut *self.data);
        compiler_fence(Ordering::SeqCst);
        if self.page_locked
            && let Some(unlock) = self.unlock_hook
        {
            unlock(&self.data);
        }
    }
}

/// Splits a 32-byte `secret` directly into hardened [`LockedShareBuffer`] shares, wiping all
/// intermediate buffers before returning.
pub fn shamir_split_locked(
    secret: &[u8; 32],
    threshold: u8,
    shares: u8,
    seed: &[u8; 32],
    hooks: Option<(PageLockHook, PageUnlockHook)>,
) -> Result<Vec<LockedShareBuffer>, CryptoError> {
    let raw_shares = shamir_split(secret, threshold, shares, seed)?;
    let (lock_hook, unlock_hook) = match hooks {
        Some((l, u)) => (Some(l), Some(u)),
        None => (None, None),
    };
    let mut locked = Vec::with_capacity(raw_shares.len());
    for raw in raw_shares {
        locked.push(LockedShareBuffer::from_share_with_hooks(
            raw,
            lock_hook,
            unlock_hook,
        )?);
    }
    Ok(locked)
}

/// Reconstructs the 32-byte secret directly from at least `threshold` [`LockedShareBuffer`]s
/// without cloning heap share vectors.
pub fn shamir_combine_locked(
    shares: &[LockedShareBuffer],
    threshold: u8,
) -> Result<[u8; 32], CryptoError> {
    if threshold < 2 {
        return Err(CryptoError::InvalidShamirParams(
            "Shamir threshold must be >= 2",
        ));
    }
    let k = usize::from(threshold);
    if shares.len() < k {
        return Err(CryptoError::InvalidShamirParams(
            "Insufficient Shamir shares for threshold",
        ));
    }

    let active = &shares[..k];
    let mut xs = Vec::with_capacity(k);
    for share in active {
        if share.index == 0 {
            return Err(CryptoError::InvalidShamirParams(
                "Shamir share index 0 is forbidden",
            ));
        }
        if share.data.len() != SECRET_LEN {
            return Err(CryptoError::MismatchedShareLength);
        }
        if xs.contains(&share.index) {
            return Err(CryptoError::DuplicateShamirShareIndex(share.index));
        }
        xs.push(share.index);
    }

    let mut weights = lagrange_weights_at_zero(&xs);
    let mut secret = [0u8; SECRET_LEN];
    for (byte_pos, dst) in secret.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (share, &w) in active.iter().zip(weights.iter()) {
            let mut term = gf256_mul(share.data[byte_pos], w);
            acc ^= term;
            term = std::hint::black_box(0u8);
            std::hint::black_box(&term);
        }
        *dst = acc;
        acc = std::hint::black_box(0u8);
        std::hint::black_box(&acc);
    }
    zeroize_slice(&mut weights);
    zeroize_slice(&mut xs);
    compiler_fence(Ordering::SeqCst);
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf256_field_inverses_and_distributivity_hold_exhaustively() {
        assert_eq!(gf256_inv(0), 0);
        for a in 1..=255u8 {
            assert_eq!(gf256_mul(a, gf256_inv(a)), 1, "inverse failed for {a}");
        }
        for a in [0u8, 1, 0x53, 0xca, 0xff] {
            for b in [0u8, 1, 0x1b, 0x8e, 0xff] {
                for c in [0u8, 2, 0x77, 0xf0] {
                    assert_eq!(gf256_mul(a, b ^ c), gf256_mul(a, b) ^ gf256_mul(a, c));
                }
            }
        }
    }

    #[test]
    fn all_10_combinations_of_3_of_5_reconstruct_exact_secret() {
        let mut secret = [0u8; 32];
        for (i, b) in secret.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(0xa5);
        }
        let seed = [0x42u8; 32];
        let shares = shamir_split(&secret, 3, 5, &seed).unwrap();
        assert_eq!(shares.len(), 5);

        let mut tested_combos = 0usize;
        for i in 0..5 {
            for j in (i + 1)..5 {
                for k in (j + 1)..5 {
                    let subset = [shares[i].clone(), shares[j].clone(), shares[k].clone()];
                    let recovered = shamir_combine(&subset, 3).unwrap();
                    assert_eq!(recovered, secret, "combo ({i}, {j}, {k}) mismatch");
                    tested_combos += 1;
                }
            }
        }
        assert_eq!(tested_combos, 10);
    }

    #[test]
    fn two_of_five_shares_yield_zero_information_leakage() {
        let secret = [0x7du8; 32];
        let seed = [0x99u8; 32];
        let shares = shamir_split(&secret, 3, 5, &seed).unwrap();

        // 2 shares cannot satisfy threshold 3
        assert!(shamir_combine(&shares[..2], 3).is_err());

        // Information-theoretic zero leakage proof: for ANY arbitrary candidate 32-byte secret
        // `target`, there exists an exact valid share at x = 3 consistent with shares[0] & shares[1]
        // that interpolates to `target`!
        let s1 = &shares[0];
        let s2 = &shares[1];
        for candidate_fill in [0x00u8, 0xffu8, 0x3cu8] {
            let candidate = [candidate_fill; 32];
            // Unique degree-2 curve through (0, candidate), (x1, s1), (x2, s2) evaluated at x3 = 3:
            let x1 = s1.index;
            let x2 = s2.index;
            let x3 = 3u8;
            let l0 = gf256_mul(gf256_mul(x3 ^ x1, x3 ^ x2), gf256_inv(gf256_mul(x1, x2)));
            let l1 = gf256_mul(gf256_mul(x3, x3 ^ x2), gf256_inv(gf256_mul(x1, x1 ^ x2)));
            let l2 = gf256_mul(gf256_mul(x3, x3 ^ x1), gf256_inv(gf256_mul(x2, x2 ^ x1)));
            let mut y3 = vec![0u8; 32];
            for idx in 0..32 {
                y3[idx] = gf256_mul(candidate[idx], l0)
                    ^ gf256_mul(s1.data[idx], l1)
                    ^ gf256_mul(s2.data[idx], l2);
            }
            let consistent_s3 = ShamirShare {
                index: x3,
                data: y3,
            };
            let reconstructed =
                shamir_combine(&[s1.clone(), s2.clone(), consistent_s3], 3).unwrap();
            assert_eq!(reconstructed, candidate);
        }
    }

    #[test]
    fn rejects_invalid_thresholds_duplicate_indices_and_bad_lengths() {
        let secret = [1u8; 32];
        let seed = [2u8; 32];
        assert!(shamir_split(&secret, 1, 3, &seed).is_err());
        assert!(shamir_split(&secret, 4, 3, &seed).is_err());

        let shares = shamir_split(&secret, 2, 3, &seed).unwrap();
        assert_eq!(
            shamir_combine(&[shares[0].clone(), shares[0].clone()], 2),
            Err(CryptoError::DuplicateShamirShareIndex(1))
        );
        assert_eq!(
            shamir_combine(
                &[
                    ShamirShare {
                        index: 0,
                        data: vec![0u8; 32]
                    },
                    shares[1].clone()
                ],
                2
            ),
            Err(CryptoError::InvalidShamirParams(
                "Shamir share index 0 is forbidden"
            ))
        );
        assert_eq!(
            shamir_combine(
                &[
                    ShamirShare {
                        index: 1,
                        data: vec![0u8; 31]
                    },
                    shares[1].clone()
                ],
                2
            ),
            Err(CryptoError::MismatchedShareLength)
        );
    }

    #[test]
    fn shamir_combine_zeroizing_reconstructs_derefs_and_wipes_on_drop() {
        let mut raw_secret = [0u8; 32];
        for (idx, slot) in raw_secret.iter_mut().enumerate() {
            *slot = (idx as u8).wrapping_mul(19) ^ 0x5a;
        }
        let seed = [0x77u8; 32];
        let shares = shamir_split(&raw_secret, 3, 5, &seed).unwrap();

        let z_exact = shamir_combine_zeroizing(&shares[..3]).unwrap();
        assert_eq!(*z_exact, raw_secret);
        assert_eq!(z_exact.as_ref(), &raw_secret);
        assert_eq!(format!("{z_exact:?}"), "ZeroizingSecret32([REDACTED])");

        let z_all = shamir_combine_zeroizing(&shares).unwrap();
        assert_eq!(z_all, z_exact);

        assert_eq!(
            shamir_combine_zeroizing(&shares[..1]),
            Err(CryptoError::InvalidShamirParams(
                "Shamir threshold must be >= 2"
            ))
        );
        assert_eq!(
            shamir_combine_zeroizing(&[shares[0].clone(), shares[0].clone()]),
            Err(CryptoError::DuplicateShamirShareIndex(1))
        );

        let mut share_buf = Vec::with_capacity(64);
        share_buf.extend_from_slice(&[0xeeu8; 32]);
        wipe_vec_before_truncate(&mut share_buf);
        assert!(share_buf.is_empty());
        assert!(share_buf.capacity() >= 64);

        drop(z_exact);
        drop(z_all);
        drop(shares);
    }

    #[test]
    fn locked_share_buffer_redacts_display_debug_and_zeroizes_before_page_unlock_on_drop() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        static LOCK_CALLED: AtomicUsize = AtomicUsize::new(0);
        static UNLOCK_CALLED: AtomicUsize = AtomicUsize::new(0);
        static UNLOCK_SAW_ALL_ZERO: AtomicBool = AtomicBool::new(false);

        fn mock_lock(buf: &[u8]) -> bool {
            assert_eq!(buf.len(), 32);
            assert!(buf.iter().any(|&b| b != 0));
            LOCK_CALLED.fetch_add(1, Ordering::SeqCst);
            true
        }

        fn mock_unlock(buf: &[u8]) {
            UNLOCK_SAW_ALL_ZERO.store(buf.iter().all(|&b| b == 0), Ordering::SeqCst);
            UNLOCK_CALLED.fetch_add(1, Ordering::SeqCst);
        }

        let secret = [0xdeu8; 32];
        let seed = [0xefu8; 32];
        let locked_shares =
            shamir_split_locked(&secret, 3, 4, &seed, Some((mock_lock, mock_unlock))).unwrap();
        assert_eq!(LOCK_CALLED.load(Ordering::SeqCst), 4);
        assert!(locked_shares[0].is_page_locked());
        assert_eq!(locked_shares[0].len(), 32);
        assert!(!locked_shares[0].is_empty());

        // Debug & Display must redact share material
        let dbg_out = format!("{:?}", locked_shares[0]);
        let disp_out = format!("{}", locked_shares[0]);
        assert!(dbg_out.contains("<redacted>"));
        assert!(disp_out.contains("<redacted>"));
        let hex_leak = format!(
            "{:02x}{:02x}",
            locked_shares[0].as_bytes()[0],
            locked_shares[0].as_bytes()[1]
        );
        assert!(!dbg_out.contains(&hex_leak));

        let recovered = shamir_combine_locked(&locked_shares[1..4], 3).unwrap();
        assert_eq!(recovered, secret);

        drop(locked_shares);
        assert_eq!(UNLOCK_CALLED.load(Ordering::SeqCst), 4);
        assert!(
            UNLOCK_SAW_ALL_ZERO.load(Ordering::SeqCst),
            "Drop must zeroize buffer bytes via black_box + compiler_fence prior to page unlock"
        );
    }
}
