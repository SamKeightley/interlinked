//! Stateless 60-second dual-window rotating keyed-BLAKE3 source-address cookies (ported from
//! `xcr-p2p::transport::retry_cookie`, `Apache-2.0`).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use interlinked_crypto::{blake3_hash, blake3_keyed, ct_eq, zeroize_slice};

use crate::session_machine::canonical_peer_addr;

/// Default rotation period (`60` seconds) for [`StatelessCookieGuard`].
pub const COOKIE_ROTATION_WINDOW: Duration = Duration::from_secs(60);

const COOKIE_DOMAIN: &[u8] = b"interlinked.mesh_auth.stateless_cookie.v1";

static SECRET_COUNTER: AtomicU64 = AtomicU64::new(1);

fn fresh_secret(mix: &[u8; 32]) -> [u8; 32] {
    let mut entropy = Vec::with_capacity(96);
    entropy.extend_from_slice(b"interlinked.mesh_auth.cookie_secret.v1");
    entropy.extend_from_slice(mix);
    let seq = SECRET_COUNTER.fetch_add(1, Ordering::Relaxed);
    entropy.extend_from_slice(&seq.to_le_bytes());
    entropy.extend_from_slice(&std::process::id().to_le_bytes());
    if let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) {
        entropy.extend_from_slice(&dur.as_nanos().to_le_bytes());
    }
    for i in 0u64..4 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(seq ^ i);
        entropy.extend_from_slice(&h.finish().to_le_bytes());
    }
    let out = blake3_hash(&entropy);
    zeroize_slice(&mut entropy);
    out
}

/// Computes an 8-byte keyed-BLAKE3 stateless return-routability cookie for canonical `src`.
#[must_use]
pub fn compute_addr_cookie(secret: &[u8; 32], src: SocketAddr) -> [u8; 8] {
    let canonical = canonical_peer_addr(src);
    let mut msg = Vec::with_capacity(COOKIE_DOMAIN.len() + 1 + 16 + 2);
    msg.extend_from_slice(COOKIE_DOMAIN);
    match canonical.ip() {
        IpAddr::V4(v4) => {
            msg.push(4);
            msg.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            msg.push(6);
            msg.extend_from_slice(&v6.octets());
        }
    }
    msg.extend_from_slice(&canonical.port().to_le_bytes());
    let digest = blake3_keyed(secret, &msg);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

struct CookieSecrets {
    current_secret: [u8; 32],
    previous_secret: [u8; 32],
    window_started: Instant,
}

impl Drop for CookieSecrets {
    fn drop(&mut self) {
        zeroize_slice(&mut self.current_secret);
        zeroize_slice(&mut self.previous_secret);
    }
}

/// Stateless keyed-BLAKE3 source-address cookie generator with automatic 60-second secret
/// rotation.
///
/// Accepts cookies from both the active 60-second window and the immediately preceding 60-second
/// window so legitimate peers straddling a rotation boundary never fail return-routability checks.
pub struct StatelessCookieGuard {
    rotation_window: Duration,
    state: Mutex<CookieSecrets>,
}

impl Default for StatelessCookieGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl StatelessCookieGuard {
    /// Creates a new guard using [`COOKIE_ROTATION_WINDOW`] (`60s`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_rotation_window(COOKIE_ROTATION_WINDOW)
    }

    /// Creates a new guard with a custom `rotation_window` (clamped to at least `1 ms`).
    #[must_use]
    pub fn with_rotation_window(rotation_window: Duration) -> Self {
        let current_secret = fresh_secret(&[0x11; 32]);
        let previous_secret = fresh_secret(&current_secret);
        Self {
            rotation_window: rotation_window.max(Duration::from_millis(1)),
            state: Mutex::new(CookieSecrets {
                current_secret,
                previous_secret,
                window_started: Instant::now(),
            }),
        }
    }

    /// Creates a guard anchored at `now` with initial secrets derived deterministically from
    /// `seed`.
    #[must_use]
    pub fn with_seed_at(seed: [u8; 32], rotation_window: Duration, now: Instant) -> Self {
        let current_secret = blake3_keyed(&seed, b"interlinked.cookie.init.current");
        let previous_secret = blake3_keyed(&seed, b"interlinked.cookie.init.previous");
        Self {
            rotation_window: rotation_window.max(Duration::from_millis(1)),
            state: Mutex::new(CookieSecrets {
                current_secret,
                previous_secret,
                window_started: now,
            }),
        }
    }

    /// Computes the current 8-byte return-routability cookie for `src`.
    #[must_use]
    pub fn cookie_for(&self, src: SocketAddr) -> [u8; 8] {
        self.cookie_for_at(src, Instant::now())
    }

    /// Verifies `cookie` against `src` across the current and previous rotation windows.
    #[must_use]
    pub fn verify_cookie(&self, src: SocketAddr, cookie: &[u8; 8]) -> bool {
        self.verify_cookie_at(src, cookie, Instant::now())
    }

    /// Computes the 8-byte return-routability cookie for `src` at explicit monotonic `now`.
    #[must_use]
    pub fn cookie_for_at(&self, src: SocketAddr, now: Instant) -> [u8; 8] {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::maybe_rotate(&mut guard, self.rotation_window, now);
        compute_addr_cookie(&guard.current_secret, src)
    }

    /// Verifies `cookie` against `src` across the current and previous rotation windows at `now`.
    #[must_use]
    pub fn verify_cookie_at(&self, src: SocketAddr, cookie: &[u8; 8], now: Instant) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::maybe_rotate(&mut guard, self.rotation_window, now);
        let cur = compute_addr_cookie(&guard.current_secret, src);
        let prev = compute_addr_cookie(&guard.previous_secret, src);
        ct_eq(&cur, cookie) || ct_eq(&prev, cookie)
    }

    fn maybe_rotate(state: &mut CookieSecrets, rotation_window: Duration, now: Instant) {
        let elapsed = now.saturating_duration_since(state.window_started);
        if elapsed < rotation_window {
            return;
        }
        if elapsed >= rotation_window.saturating_mul(2) {
            let next_prev = fresh_secret(&state.current_secret);
            let next_cur = fresh_secret(&next_prev);
            zeroize_slice(&mut state.previous_secret);
            zeroize_slice(&mut state.current_secret);
            state.previous_secret = next_prev;
            state.current_secret = next_cur;
            state.window_started = now;
        } else {
            let next_cur = fresh_secret(&state.current_secret);
            zeroize_slice(&mut state.previous_secret);
            state.previous_secret = state.current_secret;
            state.current_secret = next_cur;
            state.window_started += rotation_window;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4, SocketAddrV6};

    use super::*;

    fn peer(d: u8, port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, d), port))
    }

    #[test]
    fn stateless_cookie_verifies_across_single_60s_rotation_and_expires_after_two() {
        let t0 = Instant::now();
        let guard = StatelessCookieGuard::with_seed_at([0x5au8; 32], COOKIE_ROTATION_WINDOW, t0);
        let src = peer(10, 7376);

        let c0 = guard.cookie_for_at(src, t0);
        assert!(guard.verify_cookie_at(src, &c0, t0));
        assert!(guard.verify_cookie_at(src, &c0, t0 + Duration::from_secs(59)));

        // Different IP or port must fail verification.
        assert!(!guard.verify_cookie_at(peer(11, 7376), &c0, t0));
        assert!(!guard.verify_cookie_at(peer(10, 7377), &c0, t0));

        // Tampered cookie must fail verification.
        let mut bad = c0;
        bad[0] ^= 0xff;
        assert!(!guard.verify_cookie_at(src, &bad, t0));

        // Across 1 rotation boundary (60s): c0 stays valid via previous_secret, while new c1 differs.
        let t1 = t0 + COOKIE_ROTATION_WINDOW;
        let c1 = guard.cookie_for_at(src, t1);
        assert_ne!(c0, c1);
        assert!(guard.verify_cookie_at(src, &c0, t1));
        assert!(guard.verify_cookie_at(src, &c1, t1));
        assert!(guard.verify_cookie_at(src, &c0, t1 + Duration::from_secs(59)));

        // Across 2 rotation boundaries (120s): c0 expires, c1 remains valid via previous_secret.
        let t2 = t0 + COOKIE_ROTATION_WINDOW * 2;
        assert!(!guard.verify_cookie_at(src, &c0, t2));
        assert!(guard.verify_cookie_at(src, &c1, t2));

        // Jumping >= 2 windows at once invalidates both prior secrets.
        let t_far = t2 + COOKIE_ROTATION_WINDOW * 3;
        assert!(!guard.verify_cookie_at(src, &c1, t_far));
    }

    #[test]
    fn stateless_cookie_canonicalizes_ipv4_mapped_ipv6() {
        let t0 = Instant::now();
        let guard = StatelessCookieGuard::with_seed_at([0x77u8; 32], COOKIE_ROTATION_WINDOW, t0);
        let v4_addr = peer(42, 9730);
        let v6_mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(203, 0, 113, 42).to_ipv6_mapped(),
            9730,
            0,
            0,
        ));
        let cookie = guard.cookie_for_at(v4_addr, t0);
        assert_eq!(cookie, guard.cookie_for_at(v6_mapped, t0));
        assert!(guard.verify_cookie_at(v6_mapped, &cookie, t0));
    }
}
