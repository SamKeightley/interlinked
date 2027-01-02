//! Live peer AEAD [`Session`] pairing [`interlinked_crypto::SessionCipher`] with
//! [`SessionNonceGuard`], proactive jittered soft-rekey, and a 5-second prior-cipher grace
//! window with forward-secret zeroization on both `seal()` and `open()` paths (ported from
//! `xcr-p2p::transport::session`, `Apache-2.0`).

use std::fmt;
use std::time::{Duration, Instant};

use interlinked_crypto::{SessionCipher, blake3_hash, ct_eq, hkdf_sha256, zeroize_slice};

use crate::session_machine::{
    RekeyReason, SessionGuardError, SessionNonceGuard, SessionRekeyPolicy,
};

/// Grace window (`5,000 ms`) during which the previous [`SessionCipher`] remains eligible to
/// decrypt late in-flight packets after [`Session::complete_rekey`], before being dropped and
/// zeroized.
pub const SESSION_REKEY_GRACE_MS: u64 = 5_000;

const REKEY_SID_DOMAIN: &[u8] = b"interlinked.mesh_auth.rekey.session_id.v1";
const REKEY_KEYS_INFO: &[u8] = b"interlinked.mesh_auth.rekey.aead_keys.v1";

/// Errors produced when installing rotated key material into [`Session`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionRekeyError {
    /// Refused to rekey with a `SessionCipher` reusing the current `session_id`.
    SameSessionId,
    /// Refused an all-zero rekey secret.
    ZeroRekeySecret,
}

impl fmt::Display for SessionRekeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SameSessionId => {
                f.write_str("rekey cipher must carry a fresh session_id distinct from the old key")
            }
            Self::ZeroRekeySecret => f.write_str("rekey secret must be non-zero"),
        }
    }
}

impl std::error::Error for SessionRekeyError {}

/// Errors produced when opening an encrypted packet through [`Session`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionOpenError {
    /// Session idle-expiry, zero-nonce, or 1,024-packet sliding anti-replay guard rejected the packet.
    Guard(SessionGuardError),
    /// Packet is shorter than the minimum 24-byte `[nonce: 8B][tag: 16B]` AEAD frame.
    MalformedPacket,
    /// ChaCha20-Poly1305 authentication failed.
    AeadAuthFailed,
}

impl fmt::Display for SessionOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Guard(err) => err.fmt(f),
            Self::MalformedPacket => f.write_str("encrypted session packet is malformed"),
            Self::AeadAuthFailed => f.write_str("session AEAD authentication failed"),
        }
    }
}

impl std::error::Error for SessionOpenError {}

#[inline]
fn elapsed_ms(origin: Instant, now: Instant) -> u64 {
    now.saturating_duration_since(origin)
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn derive_rekey_cipher(
    prev_session_id: &[u8; 32],
    next_epoch: u64,
    rekey_secret: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    is_initiator: bool,
) -> SessionCipher {
    let mut sid_input = Vec::with_capacity(REKEY_SID_DOMAIN.len() + 32 + 8 + 32 + 32 + 32);
    sid_input.extend_from_slice(REKEY_SID_DOMAIN);
    sid_input.extend_from_slice(prev_session_id);
    sid_input.extend_from_slice(&next_epoch.to_le_bytes());
    sid_input.extend_from_slice(client_nonce);
    sid_input.extend_from_slice(server_nonce);
    sid_input.extend_from_slice(rekey_secret);
    let new_session_id = blake3_hash(&sid_input);
    zeroize_slice(&mut sid_input);

    let mut okm = [0u8; 64];
    hkdf_sha256(&new_session_id, rekey_secret, REKEY_KEYS_INFO, &mut okm);
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    c2s.copy_from_slice(&okm[0..32]);
    s2c.copy_from_slice(&okm[32..64]);
    zeroize_slice(&mut okm);

    let cipher = if is_initiator {
        SessionCipher::new(new_session_id, c2s, s2c)
    } else {
        SessionCipher::new(new_session_id, s2c, c2s)
    };
    zeroize_slice(&mut c2s);
    zeroize_slice(&mut s2c);
    cipher
}

/// Authenticated peer AEAD session pairing [`SessionCipher`] with [`SessionNonceGuard`] for
/// outbound nonce tracking, 1,024-packet sliding anti-replay window, proactive jittered
/// soft-rekey scheduling, mandatory hard rekey checks, 5-second prior-cipher overlap grace
/// decryption, and idle-timeout enforcement.
pub struct Session {
    cipher: SessionCipher,
    guard: SessionNonceGuard,
    /// Previous cipher and anti-replay guard retained until `grace_until` (`5,000 ms`) during
    /// overlap rekey so in-flight packets are never dropped. Dropped & zeroized on BOTH `seal()`
    /// and `open()` once `now >= grace_until`.
    prev_epoch: Option<(SessionCipher, SessionNonceGuard, Instant)>,
    jitter_seed: Option<[u8; 32]>,
    policy: SessionRekeyPolicy,
    rekey_epoch: u64,
    created_at: Instant,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("session_id", self.cipher.session_id())
            .field("rekey_epoch", &self.rekey_epoch)
            .field("packets_since_rekey", &self.guard.packets_since_rekey())
            .field("highest_rx_nonce", &self.guard.highest_rx_nonce())
            .field("has_grace_prev_cipher", &self.prev_epoch.is_some())
            .finish()
    }
}

impl Session {
    /// Wraps `cipher` under `policy` starting at monotonic `now`.
    #[must_use]
    pub fn new(cipher: SessionCipher, policy: SessionRekeyPolicy, now: Instant) -> Self {
        Self {
            cipher,
            guard: SessionNonceGuard::new(policy, 0),
            prev_epoch: None,
            jitter_seed: None,
            policy,
            rekey_epoch: 0,
            created_at: now,
        }
    }

    /// Wraps `cipher` under `policy` starting at monotonic `now` with deterministic `75%..=90%`
    /// jittered soft-rekey scheduling derived from `session_seed`, preventing synchronized rekey
    /// storms across fleets.
    #[must_use]
    pub fn new_with_jitter(
        cipher: SessionCipher,
        policy: SessionRekeyPolicy,
        now: Instant,
        session_seed: [u8; 32],
    ) -> Self {
        Self {
            cipher,
            guard: SessionNonceGuard::new_with_jitter(policy, 0, session_seed),
            prev_epoch: None,
            jitter_seed: Some(session_seed),
            policy,
            rekey_epoch: 0,
            created_at: now,
        }
    }

    /// Wraps `cipher` under [`SessionRekeyPolicy::default`] starting at monotonic `now`.
    #[must_use]
    pub fn with_default_policy(cipher: SessionCipher, now: Instant) -> Self {
        Self::new(cipher, SessionRekeyPolicy::default(), now)
    }

    /// Wraps `cipher` under [`SessionRekeyPolicy::default`] starting at monotonic `now` with
    /// deterministic `75%..=90%` soft-rekey jitter derived from `session_seed`.
    #[must_use]
    pub fn with_default_policy_jittered(
        cipher: SessionCipher,
        now: Instant,
        session_seed: [u8; 32],
    ) -> Self {
        Self::new_with_jitter(cipher, SessionRekeyPolicy::default(), now, session_seed)
    }

    /// Session identifier shared by both peers.
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> &[u8; 32] {
        self.cipher.session_id()
    }

    /// Returns whether a prior-epoch cipher is currently retained for grace-window decryption.
    #[inline]
    #[must_use]
    pub const fn has_grace_prev_cipher(&self) -> bool {
        self.prev_epoch.is_some()
    }

    /// Returns whether the session is idle-expired at `now` per [`SessionNonceGuard::is_idle`].
    #[inline]
    #[must_use]
    pub fn is_idle(&self, now: Instant) -> bool {
        self.guard.is_idle(elapsed_ms(self.created_at, now))
    }

    /// Returns `true` when proactive background re-handshake is due at elapsed `now_ms` since key
    /// establishment (`75%..=90%` jittered key age or `75%` packet budget).
    #[inline]
    #[must_use]
    pub const fn soft_rekey_due(&self, now_ms: u64) -> bool {
        self.guard.soft_rekey_due(now_ms)
    }

    /// Convenience [`Instant`] companion to [`Self::soft_rekey_due`].
    #[inline]
    #[must_use]
    pub fn soft_rekey_due_at(&self, now: Instant) -> bool {
        self.soft_rekey_due(elapsed_ms(self.created_at, now))
    }

    /// Returns the mandatory rekey reason at `now`, if any, per [`SessionNonceGuard::needs_rekey`].
    #[inline]
    #[must_use]
    pub fn needs_rekey(&self, now: Instant) -> Option<RekeyReason> {
        self.guard.needs_rekey(elapsed_ms(self.created_at, now))
    }

    /// Rotates the active AEAD [`SessionCipher`] to freshly negotiated key material `new_cipher`
    /// at `now`, retaining the prior cipher + anti-replay guard for [`SESSION_REKEY_GRACE_MS`]
    /// (`5,000 ms`) so in-flight packets are never dropped (zeroizing any older prior cipher
    /// immediately on drop), advancing `rekey_epoch`, and re-initializing [`SessionNonceGuard`].
    pub fn complete_rekey(
        &mut self,
        new_cipher: SessionCipher,
        now: Instant,
    ) -> Result<(), SessionRekeyError> {
        if ct_eq(new_cipher.session_id(), self.cipher.session_id()) {
            return Err(SessionRekeyError::SameSessionId);
        }
        let next_epoch = self.rekey_epoch.saturating_add(1);
        let next_guard = match self.jitter_seed {
            Some(mut seed) => {
                let epoch_bytes = next_epoch.to_le_bytes();
                for (dst, src) in seed.iter_mut().take(8).zip(epoch_bytes) {
                    *dst ^= src;
                }
                SessionNonceGuard::new_with_jitter(self.policy, 0, seed)
            }
            None => SessionNonceGuard::new(self.policy, 0),
        };
        let old_cipher = std::mem::replace(&mut self.cipher, new_cipher);
        let old_guard = std::mem::replace(&mut self.guard, next_guard);
        let grace_until = now + Duration::from_millis(SESSION_REKEY_GRACE_MS);
        // Any cipher older than the immediately preceding epoch is dropped & zeroized here.
        self.prev_epoch = Some((old_cipher, old_guard, grace_until));
        self.rekey_epoch = next_epoch;
        self.created_at = now;
        Ok(())
    }

    /// Rotates the active AEAD session in place using a freshly handshaken [`Session`].
    pub fn complete_rekey_from_session(
        &mut self,
        next: Self,
        now: Instant,
    ) -> Result<(), SessionRekeyError> {
        self.complete_rekey(next.cipher, now)
    }

    /// Derives fresh directional AEAD keys from a non-zero 32-byte `rekey_secret` and peer nonces
    /// (bound to the previous `session_id` and next `rekey_epoch`), then installs them via
    /// [`Self::complete_rekey`].
    pub fn complete_rekey_with_secret(
        &mut self,
        rekey_secret: &[u8; 32],
        client_nonce: &[u8; 32],
        server_nonce: &[u8; 32],
        is_initiator: bool,
        now: Instant,
    ) -> Result<(), SessionRekeyError> {
        if ct_eq(rekey_secret, &[0u8; 32]) {
            return Err(SessionRekeyError::ZeroRekeySecret);
        }
        let next_epoch = self.rekey_epoch.saturating_add(1);
        let new_cipher = derive_rekey_cipher(
            self.cipher.session_id(),
            next_epoch,
            rekey_secret,
            client_nonce,
            server_nonce,
            is_initiator,
        );
        self.complete_rekey(new_cipher, now)
    }

    /// Current rekey epoch (`0` for the initial handshake cipher, incremented on each key swap).
    #[inline]
    #[must_use]
    pub const fn rekey_epoch(&self) -> u64 {
        self.rekey_epoch
    }

    /// Number of packets sent since the current key epoch began.
    #[inline]
    #[must_use]
    pub const fn packets_since_rekey(&self) -> u64 {
        self.guard.packets_since_rekey()
    }

    /// Highest authenticated inbound nonce accepted so far.
    #[inline]
    #[must_use]
    pub const fn highest_rx_nonce(&self) -> u64 {
        self.guard.highest_rx_nonce()
    }

    /// Read-only view of the underlying [`SessionNonceGuard`].
    #[inline]
    #[must_use]
    pub const fn guard(&self) -> &SessionNonceGuard {
        &self.guard
    }

    fn purge_expired_prev(&mut self, now: Instant) {
        if self
            .prev_epoch
            .as_ref()
            .is_some_and(|(_, _, grace_until)| now >= *grace_until)
        {
            // Dropping `SessionCipher` zeroizes its previous tx/rx keys immediately.
            self.prev_epoch = None;
        }
    }

    /// Allocates the next outbound nonce through [`SessionNonceGuard::next_send_nonce`] (enforcing
    /// idle timeout and mandatory rekey limits) and seals `plaintext` with ChaCha20-Poly1305.
    ///
    /// Drops & zeroizes any expired `prev_cipher` once `now >= grace_until` so unidirectional
    /// send-only peers preserve forward secrecy.
    pub fn seal(&mut self, plaintext: &[u8], now: Instant) -> Result<Vec<u8>, SessionGuardError> {
        self.purge_expired_prev(now);
        let now_ms = elapsed_ms(self.created_at, now);
        let expected_nonce = self.guard.next_send_nonce(now_ms)?;
        let sealed = self
            .cipher
            .try_seal(plaintext)
            .ok_or(SessionGuardError::NonceExhausted)?;
        debug_assert_eq!(
            sealed[..8]
                .try_into()
                .map(u64::from_le_bytes)
                .unwrap_or_default(),
            expected_nonce
        );
        Ok(sealed)
    }

    /// Checks idle timeout and the 1,024-packet sliding anti-replay window via
    /// [`SessionNonceGuard::check_rx_nonce`] before AEAD decryption, decrypts with
    /// [`SessionCipher::open`], and commits the authenticated nonce via
    /// [`SessionNonceGuard::accept_rx_nonce`].
    ///
    /// During the [`SESSION_REKEY_GRACE_MS`] (`5,000 ms`) overlap window following
    /// [`Self::complete_rekey`], late unseen in-flight packets encrypted under the immediately
    /// preceding cipher are decrypted via `prev_cipher` (enforcing `prev_guard`'s 1,024-packet
    /// anti-replay window). Once `now >= grace_until`, `prev_cipher` is dropped and zeroized.
    pub fn open(&mut self, packet: &[u8], now: Instant) -> Result<Vec<u8>, SessionOpenError> {
        self.purge_expired_prev(now);
        let now_ms = elapsed_ms(self.created_at, now);
        if self.guard.is_idle(now_ms) {
            return Err(SessionOpenError::Guard(SessionGuardError::IdleExpired));
        }
        if packet.len() < 24 {
            return Err(SessionOpenError::MalformedPacket);
        }
        let nonce_bytes: [u8; 8] = packet[..8]
            .try_into()
            .map_err(|_| SessionOpenError::MalformedPacket)?;
        let nonce = u64::from_le_bytes(nonce_bytes);
        let primary_err = match self.guard.check_rx_nonce(nonce) {
            Ok(()) => {
                if let Some(plaintext) = self.cipher.open(packet) {
                    self.guard
                        .accept_rx_nonce(nonce, now_ms)
                        .map_err(SessionOpenError::Guard)?;
                    return Ok(plaintext);
                }
                SessionOpenError::AeadAuthFailed
            }
            Err(guard_err) => SessionOpenError::Guard(guard_err),
        };

        if let Some((prev_cipher, prev_guard, grace_until)) = self.prev_epoch.as_mut()
            && now < *grace_until
            && prev_guard.check_rx_nonce(nonce).is_ok()
            && let Some(plaintext) = prev_cipher.open(packet)
        {
            let prev_ts = prev_guard.last_activity_ms();
            let _ = prev_guard.accept_rx_nonce(nonce, prev_ts);
            return Ok(plaintext);
        }

        Err(primary_err)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use crate::session_machine::SESSION_REPLAY_WINDOW_PACKETS;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn session_pair(policy: SessionRekeyPolicy, t0: Instant) -> (Session, Session) {
        let sid = [0x5a; 32];
        let k_ab = [0x11; 32];
        let k_ba = [0x22; 32];
        let alice = Session::new(SessionCipher::new(sid, k_ab, k_ba), policy, t0);
        let bob = Session::new(SessionCipher::new(sid, k_ba, k_ab), policy, t0);
        (alice, bob)
    }

    #[test]
    fn session_enforces_replay_and_rekey_secret_validation() -> TestResult {
        let t0 = Instant::now();
        let policy = SessionRekeyPolicy {
            max_packets_per_key: 3,
            max_key_age_ms: 5_000,
            idle_timeout_ms: 10_000,
        };
        let (mut alice, mut bob) = session_pair(policy, t0);

        let p1 = alice.seal(b"msg-1", t0)?;
        let p2 = alice.seal(b"msg-2", t0 + Duration::from_millis(10))?;
        let p3 = alice.seal(b"msg-3", t0 + Duration::from_millis(20))?;
        assert_eq!(bob.open(&p2, t0 + Duration::from_millis(20))?, b"msg-2");
        assert_eq!(bob.open(&p1, t0 + Duration::from_millis(25))?, b"msg-1");
        assert_eq!(
            bob.open(&p1, t0 + Duration::from_millis(30)),
            Err(SessionOpenError::Guard(SessionGuardError::ReplayDuplicate))
        );
        assert_eq!(bob.open(&p3, t0 + Duration::from_millis(35))?, b"msg-3");
        assert_eq!(bob.highest_rx_nonce(), 3);

        assert_eq!(
            alice.needs_rekey(t0 + Duration::from_millis(30)),
            Some(RekeyReason::PacketLimitReached)
        );
        assert_eq!(
            alice.seal(b"msg-4", t0 + Duration::from_millis(30)),
            Err(SessionGuardError::RekeyRequired(
                RekeyReason::PacketLimitReached
            ))
        );

        let rekey_at = t0 + Duration::from_millis(40);
        assert_eq!(
            alice.complete_rekey(
                SessionCipher::new(*alice.session_id(), [0x99; 32], [0x88; 32]),
                rekey_at,
            ),
            Err(SessionRekeyError::SameSessionId)
        );
        assert_eq!(
            alice.complete_rekey_with_secret(&[0u8; 32], &[1u8; 32], &[2u8; 32], true, rekey_at),
            Err(SessionRekeyError::ZeroRekeySecret)
        );

        let old_sid = *alice.session_id();
        let rekey_secret = [0xab; 32];
        let c_nonce = [0xcd; 32];
        let s_nonce = [0xef; 32];
        alice.complete_rekey_with_secret(&rekey_secret, &c_nonce, &s_nonce, true, rekey_at)?;
        assert_ne!(*alice.session_id(), old_sid);
        assert_eq!(alice.rekey_epoch(), 1);
        assert_eq!(alice.packets_since_rekey(), 0);

        let p4 = alice.seal(b"msg-4", t0 + Duration::from_millis(45))?;
        assert_eq!(
            bob.open(&p4, t0 + Duration::from_millis(50)),
            Err(SessionOpenError::Guard(SessionGuardError::ReplayDuplicate))
        );

        bob.complete_rekey_with_secret(&rekey_secret, &c_nonce, &s_nonce, false, rekey_at)?;
        assert_eq!(bob.session_id(), alice.session_id());
        assert_eq!(
            bob.open(&p1, t0 + Duration::from_millis(48)),
            Err(SessionOpenError::AeadAuthFailed)
        );
        assert_eq!(bob.open(&p4, t0 + Duration::from_millis(50))?, b"msg-4");
        Ok(())
    }

    #[test]
    fn session_enforces_key_age_rekey_and_idle_timeout() -> TestResult {
        let t0 = Instant::now();
        let policy = SessionRekeyPolicy {
            max_packets_per_key: 10,
            max_key_age_ms: 5_000,
            idle_timeout_ms: 10_000,
        };
        let (mut alice, mut bob) = session_pair(policy, t0);
        let p1 = alice.seal(b"hello", t0)?;

        let aged = t0 + Duration::from_millis(5_000);
        assert_eq!(alice.needs_rekey(aged), Some(RekeyReason::KeyAgeElapsed));
        assert_eq!(
            alice.seal(b"aged", aged),
            Err(SessionGuardError::RekeyRequired(RekeyReason::KeyAgeElapsed))
        );

        let idle = t0 + Duration::from_millis(10_000);
        assert!(alice.is_idle(idle));
        assert!(bob.is_idle(idle));
        assert_eq!(
            alice.seal(b"late", idle),
            Err(SessionGuardError::IdleExpired)
        );
        assert_eq!(
            bob.open(&p1, idle),
            Err(SessionOpenError::Guard(SessionGuardError::IdleExpired))
        );
        Ok(())
    }

    #[test]
    fn session_enforces_1024_packet_sliding_window_boundary() -> TestResult {
        let t0 = Instant::now();
        let policy = SessionRekeyPolicy {
            max_packets_per_key: 10_000,
            max_key_age_ms: 60_000,
            idle_timeout_ms: 60_000,
        };
        let (mut alice, mut bob) = session_pair(policy, t0);

        let first = alice.seal(b"first", t0)?;
        let mut latest = Vec::new();
        for _ in 0..SESSION_REPLAY_WINDOW_PACKETS {
            latest = alice.seal(b"advance", t0)?;
        }
        assert_eq!(bob.open(&latest, t0)?, b"advance");
        assert_eq!(
            bob.open(&first, t0),
            Err(SessionOpenError::Guard(
                SessionGuardError::ReplayOutOfWindow
            ))
        );
        Ok(())
    }

    #[test]
    fn session_overlap_grace_window_and_dual_path_zeroization() -> TestResult {
        let t0 = Instant::now();
        let policy = SessionRekeyPolicy {
            max_packets_per_key: 1_000,
            max_key_age_ms: 100_000,
            idle_timeout_ms: 600_000,
        };
        let sid0 = [0x41; 32];
        let k_ab0 = [0x11; 32];
        let k_ba0 = [0x22; 32];

        let mut distinct_soft_ages = BTreeSet::new();
        for i in 0..64u8 {
            let s = Session::new_with_jitter(
                SessionCipher::new(sid0, k_ab0, k_ba0),
                policy,
                t0,
                [i; 32],
            );
            let soft_age = s.guard().soft_rekey_age_ms();
            assert!((75_000..=90_000).contains(&soft_age));
            assert!(!s.soft_rekey_due(soft_age - 1));
            assert!(s.soft_rekey_due(soft_age));
            assert!(s.soft_rekey_due_at(t0 + Duration::from_millis(soft_age)));
            assert!(
                s.needs_rekey(t0 + Duration::from_millis(soft_age))
                    .is_none()
            );
            distinct_soft_ages.insert(soft_age);
        }
        assert!(distinct_soft_ages.len() >= 8);

        let mut alice = Session::new_with_jitter(
            SessionCipher::new(sid0, k_ab0, k_ba0),
            policy,
            t0,
            [0xAA; 32],
        );
        let mut bob = Session::new_with_jitter(
            SessionCipher::new(sid0, k_ba0, k_ab0),
            policy,
            t0,
            [0xBB; 32],
        );

        let seen_before = alice.seal(b"epoch0-seen", t0)?;
        let inflight_1 = alice.seal(b"epoch0-inflight-1", t0)?;
        let inflight_2 = alice.seal(b"epoch0-inflight-2", t0)?;
        let inflight_3 = alice.seal(b"epoch0-inflight-3", t0)?;
        assert_eq!(bob.open(&seen_before, t0)?, b"epoch0-seen");

        let t_rekey = t0 + Duration::from_secs(80);
        let rekey_secret = [0x9du8; 32];
        let c_nonce = [0x1eu8; 32];
        let s_nonce = [0x2fu8; 32];
        alice.complete_rekey_with_secret(&rekey_secret, &c_nonce, &s_nonce, true, t_rekey)?;
        bob.complete_rekey_with_secret(&rekey_secret, &c_nonce, &s_nonce, false, t_rekey)?;

        // Epoch-1 packet opens cleanly.
        let epoch1_pkt = alice.seal(b"epoch1-msg", t_rekey + Duration::from_millis(50))?;
        assert_eq!(
            bob.open(&epoch1_pkt, t_rekey + Duration::from_millis(100))?,
            b"epoch1-msg"
        );
        // Replaying epoch-1 packet fails.
        assert_eq!(
            bob.open(&epoch1_pkt, t_rekey + Duration::from_millis(150)),
            Err(SessionOpenError::Guard(SessionGuardError::ReplayDuplicate))
        );

        // Unseen epoch-0 in-flight packets at 0..=4,999 ms decrypt via prev_cipher.
        assert_eq!(
            bob.open(&inflight_1, t_rekey + Duration::from_millis(2_500))?,
            b"epoch0-inflight-1"
        );
        assert_eq!(
            bob.open(
                &inflight_2,
                t_rekey + Duration::from_millis(SESSION_REKEY_GRACE_MS - 1)
            )?,
            b"epoch0-inflight-2"
        );

        // Replaying epoch-0 packets during the grace window is rejected.
        assert_eq!(
            bob.open(&inflight_1, t_rekey + Duration::from_millis(2_600)),
            Err(SessionOpenError::AeadAuthFailed)
        );
        assert_eq!(
            bob.open(&seen_before, t_rekey + Duration::from_millis(2_700)),
            Err(SessionOpenError::Guard(SessionGuardError::ReplayDuplicate))
        );

        // At >= 5,000 ms, open() expires & zeroizes prev_cipher.
        assert_eq!(
            bob.open(
                &inflight_3,
                t_rekey + Duration::from_millis(SESSION_REKEY_GRACE_MS)
            ),
            Err(SessionOpenError::AeadAuthFailed)
        );
        assert!(!bob.has_grace_prev_cipher());

        // Unidirectional sender: seal() MUST ALSO drop & zeroize prev_cipher at >= 5,000 ms.
        assert!(alice.has_grace_prev_cipher());
        let _ = alice.seal(
            b"still-in-grace",
            t_rekey + Duration::from_millis(SESSION_REKEY_GRACE_MS - 1),
        )?;
        assert!(alice.has_grace_prev_cipher());
        let _ = alice.seal(
            b"past-grace-purges-prev",
            t_rekey + Duration::from_millis(SESSION_REKEY_GRACE_MS),
        )?;
        assert!(!alice.has_grace_prev_cipher());
        Ok(())
    }

    #[test]
    fn session_complete_rekey_from_session_rotates_keys_and_rejects_same_id() -> TestResult {
        let t0 = Instant::now();
        let policy = SessionRekeyPolicy::default();
        let (mut alice, mut bob) = session_pair(policy, t0);

        let next_sid = [0x99; 32];
        let next_alice = Session::new(
            SessionCipher::new(next_sid, [0x33; 32], [0x44; 32]),
            policy,
            t0,
        );
        let next_bob = Session::new(
            SessionCipher::new(next_sid, [0x44; 32], [0x33; 32]),
            policy,
            t0,
        );

        let t1 = t0 + Duration::from_secs(5);
        alice.complete_rekey_from_session(next_alice, t1)?;
        bob.complete_rekey_from_session(next_bob, t1)?;
        assert_eq!(alice.rekey_epoch(), 1);
        assert_eq!(alice.session_id(), &next_sid);

        let sealed = alice.seal(b"sealed-rekey-msg", t1)?;
        assert_eq!(bob.open(&sealed, t1)?, b"sealed-rekey-msg");

        let dup = Session::new(
            SessionCipher::new(next_sid, [0x55; 32], [0x66; 32]),
            policy,
            t1,
        );
        assert_eq!(
            alice.complete_rekey_from_session(dup, t1),
            Err(SessionRekeyError::SameSessionId)
        );
        Ok(())
    }
}
