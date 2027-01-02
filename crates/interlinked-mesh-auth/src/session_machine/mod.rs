//! Pure, zero-I/O peer admission, subnet bucketing, and session rekey/nonce replay protection
//! state machines (ported from `xcr-wire-protocol::session_machine`, `Apache-2.0`).

pub mod admission;
#[cfg(test)]
mod tests;

use std::fmt;

use interlinked_crypto::blake3_hash;

pub use admission::{
    DEFAULT_BAN_DURATION_MS, DEFAULT_BAN_SCORE_THRESHOLD, DEFAULT_MAX_PENALTY_ENTRIES,
    DEFAULT_MAX_PREAUTH_ENTRIES, IpSubnetBucket, MAX_ESTABLISHED_SESSIONS, MAX_INBOUND_SESSIONS,
    MAX_INBOUND_SESSIONS_PER_SUBNET, MAX_OUTBOUND_SESSIONS_PER_SUBNET,
    MAX_PEER_SESSIONS_PER_SUBNET, MAX_SESSIONS_PER_IP, MisbehaviorVerdict,
    OUTBOUND_SESSION_RESERVE, PREAUTH_AMPLIFICATION, PREAUTH_ZERO_RECEIVE_COOKIE_MAX,
    PeerAdmissionConfig, PeerAdmissionTable, PeerAdmitError, PeerAdmitOutcome, PeerDirection,
    PreauthByteCount, PreauthSend, canonical_peer_addr, is_unicast_peer,
};

/// Domain tag for deterministic session rekey jitter derivation.
const SESSION_REKEY_JITTER_DOMAIN: &[u8] = b"INTERLINKED.P2P.SESSION_REKEY.V1";

/// Sliding anti-replay window size in packets (matches `interlinked_crypto::REPLAY_WINDOW_PACKETS`).
pub const SESSION_REPLAY_WINDOW_PACKETS: u64 = 1_024;
/// Default packet count threshold triggering mandatory session key rekey (`2^20`).
pub const DEFAULT_REKEY_PACKET_LIMIT: u64 = 1 << 20;
/// Default key age threshold triggering mandatory session key rekey (`1` hour).
pub const DEFAULT_REKEY_AGE_MS: u64 = 3_600_000;
/// Default session idle expiry in milliseconds (`600` seconds).
pub const DEFAULT_SESSION_IDLE_TIMEOUT_MS: u64 = 600_000;

/// Reason why a session must rekey before sending additional packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RekeyReason {
    PacketLimitReached,
    KeyAgeElapsed,
}

/// Errors produced by [`SessionNonceGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionGuardError {
    IdleExpired,
    NonceExhausted,
    RekeyRequired(RekeyReason),
    InvalidZeroNonce,
    ReplayOutOfWindow,
    ReplayDuplicate,
}

impl fmt::Display for SessionGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdleExpired => f.write_str("session expired due to inactivity"),
            Self::NonceExhausted => f.write_str("session 64-bit transmit nonce space exhausted"),
            Self::RekeyRequired(RekeyReason::PacketLimitReached) => {
                f.write_str("session reached packet rekey limit")
            }
            Self::RekeyRequired(RekeyReason::KeyAgeElapsed) => {
                f.write_str("session reached key age rekey limit")
            }
            Self::InvalidZeroNonce => f.write_str("session packet nonce 0 is invalid"),
            Self::ReplayOutOfWindow => f.write_str("packet nonce falls behind the replay window"),
            Self::ReplayDuplicate => f.write_str("packet nonce was already accepted"),
        }
    }
}

impl std::error::Error for SessionGuardError {}

/// Policy parameters governing mandatory session rekey and idle expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRekeyPolicy {
    pub max_packets_per_key: u64,
    pub max_key_age_ms: u64,
    pub idle_timeout_ms: u64,
}

impl Default for SessionRekeyPolicy {
    fn default() -> Self {
        Self {
            max_packets_per_key: DEFAULT_REKEY_PACKET_LIMIT,
            max_key_age_ms: DEFAULT_REKEY_AGE_MS,
            idle_timeout_ms: DEFAULT_SESSION_IDLE_TIMEOUT_MS,
        }
    }
}

impl SessionRekeyPolicy {
    /// Checks whether a session with `packets_since_rekey` sent under a key established at
    /// `key_born_ms` must rekey at `now_ms`.
    #[must_use]
    pub const fn needs_rekey(
        &self,
        packets_since_rekey: u64,
        key_born_ms: u64,
        now_ms: u64,
    ) -> Option<RekeyReason> {
        if self.max_packets_per_key > 0 && packets_since_rekey >= self.max_packets_per_key {
            return Some(RekeyReason::PacketLimitReached);
        }
        if self.max_key_age_ms > 0 && now_ms.saturating_sub(key_born_ms) >= self.max_key_age_ms {
            return Some(RekeyReason::KeyAgeElapsed);
        }
        None
    }

    /// Returns `true` when inactivity since `last_activity_ms` reached `idle_timeout_ms`.
    #[must_use]
    pub const fn is_idle_expired(&self, last_activity_ms: u64, now_ms: u64) -> bool {
        self.idle_timeout_ms > 0 && now_ms.saturating_sub(last_activity_ms) >= self.idle_timeout_ms
    }
}

/// Pure Sans-I/O monotonic send-nonce allocator, 1,024-packet sliding receive replay window,
/// proactive jittered soft-rekey scheduler, mandatory hard rekey gate, and session idle
/// timeout guard.
#[derive(Debug, PartialEq, Eq)]
pub struct SessionNonceGuard {
    policy: SessionRekeyPolicy,
    soft_rekey_age_ms: u64,
    soft_rekey_packets: u64,
    jitter_seed: Option<[u8; 32]>,
    next_tx_nonce: u64,
    packets_since_rekey: u64,
    rekey_epoch: u64,
    key_born_ms: u64,
    last_activity_ms: u64,
    highest_rx_nonce: u64,
    rx_window_bitmap: [u64; 16],
}

impl SessionNonceGuard {
    const fn compute_soft_rekey_packets(max_packets: u64) -> u64 {
        if max_packets == 0 {
            return 0;
        }
        let raw = ((max_packets as u128).saturating_mul(75) / 100) as u64;
        if raw == 0 {
            1
        } else if max_packets > 1 && raw >= max_packets {
            max_packets - 1
        } else {
            raw
        }
    }

    const fn compute_soft_rekey_age_ms(max_age_ms: u64, pct: u64) -> u64 {
        if max_age_ms == 0 {
            return 0;
        }
        let clamped_pct = if pct < 75 {
            75
        } else if pct > 90 {
            90
        } else {
            pct
        };
        let raw = ((max_age_ms as u128).saturating_mul(clamped_pct as u128) / 100) as u64;
        if raw == 0 {
            1
        } else if max_age_ms > 1 && raw >= max_age_ms {
            max_age_ms - 1
        } else {
            raw
        }
    }

    fn jitter_pct_for_epoch(session_seed: &[u8; 32], rekey_epoch: u64) -> u64 {
        let mut preimage = Vec::with_capacity(SESSION_REKEY_JITTER_DOMAIN.len() + 11 + 32 + 8);
        preimage.extend_from_slice(SESSION_REKEY_JITTER_DOMAIN);
        preimage.extend_from_slice(b"soft-jitter");
        preimage.extend_from_slice(session_seed);
        preimage.extend_from_slice(&rekey_epoch.to_le_bytes());
        let digest = blake3_hash(&preimage);
        let raw = u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        75 + (raw % 16)
    }

    /// Initializes a guard for a freshly established session at `now_ms` with deterministic baseline
    /// `75%` soft-rekey thresholds.
    #[must_use]
    pub const fn new(policy: SessionRekeyPolicy, now_ms: u64) -> Self {
        Self {
            policy,
            soft_rekey_age_ms: Self::compute_soft_rekey_age_ms(policy.max_key_age_ms, 75),
            soft_rekey_packets: Self::compute_soft_rekey_packets(policy.max_packets_per_key),
            jitter_seed: None,
            next_tx_nonce: 1,
            packets_since_rekey: 0,
            rekey_epoch: 0,
            key_born_ms: now_ms,
            last_activity_ms: now_ms,
            highest_rx_nonce: 0,
            rx_window_bitmap: [0u64; 16],
        }
    }

    /// Initializes a guard with deterministic `75%..=90%` jittered `soft_rekey_age_ms` derived
    /// from `session_seed`, preventing synchronized rekey storms across fleets while initiating
    /// background re-handshake before `needs_rekey` blocks.
    #[must_use]
    pub fn new_with_jitter(
        policy: SessionRekeyPolicy,
        now_ms: u64,
        session_seed: [u8; 32],
    ) -> Self {
        let pct = Self::jitter_pct_for_epoch(&session_seed, 0);
        Self {
            policy,
            soft_rekey_age_ms: Self::compute_soft_rekey_age_ms(policy.max_key_age_ms, pct),
            soft_rekey_packets: Self::compute_soft_rekey_packets(policy.max_packets_per_key),
            jitter_seed: Some(session_seed),
            next_tx_nonce: 1,
            packets_since_rekey: 0,
            rekey_epoch: 0,
            key_born_ms: now_ms,
            last_activity_ms: now_ms,
            highest_rx_nonce: 0,
            rx_window_bitmap: [0u64; 16],
        }
    }

    /// Proactive soft-rekey age threshold in milliseconds (`75%..=90%` of `max_key_age_ms`).
    #[must_use]
    pub const fn soft_rekey_age_ms(&self) -> u64 {
        self.soft_rekey_age_ms
    }

    /// Proactive soft-rekey packet threshold (`75%` of `max_packets_per_key`).
    #[must_use]
    pub const fn soft_rekey_packets(&self) -> u64 {
        self.soft_rekey_packets
    }

    /// Returns `true` when the session should initiate a background proactive re-handshake
    /// (`75%..=90%` of key age or `75%` of packet budget), before hard fail-closed
    /// [`Self::needs_rekey`] blocks `next_send_nonce`.
    #[must_use]
    pub const fn soft_rekey_due(&self, now_ms: u64) -> bool {
        if self.soft_rekey_packets > 0 && self.packets_since_rekey >= self.soft_rekey_packets {
            return true;
        }
        if self.soft_rekey_age_ms > 0
            && now_ms.saturating_sub(self.key_born_ms) >= self.soft_rekey_age_ms
        {
            return true;
        }
        self.needs_rekey(now_ms).is_some()
    }

    /// Returns whether the session is idle-expired at `now_ms`.
    #[must_use]
    pub const fn is_idle(&self, now_ms: u64) -> bool {
        self.policy.is_idle_expired(self.last_activity_ms, now_ms)
    }

    /// Returns the reason the session must rekey at `now_ms`, if any.
    #[must_use]
    pub const fn needs_rekey(&self, now_ms: u64) -> Option<RekeyReason> {
        self.policy
            .needs_rekey(self.packets_since_rekey, self.key_born_ms, now_ms)
    }

    /// Allocates the next strictly monotonic non-zero send nonce, refusing if the session is
    /// idle-expired, requires a rekey, or exhausted its 64-bit nonce space.
    pub fn next_send_nonce(&mut self, now_ms: u64) -> Result<u64, SessionGuardError> {
        if self.is_idle(now_ms) {
            return Err(SessionGuardError::IdleExpired);
        }
        if let Some(reason) = self.needs_rekey(now_ms) {
            return Err(SessionGuardError::RekeyRequired(reason));
        }
        let nonce = self.next_tx_nonce;
        if nonce == 0 {
            return Err(SessionGuardError::NonceExhausted);
        }
        self.next_tx_nonce = nonce.checked_add(1).unwrap_or(0);
        self.packets_since_rekey = self.packets_since_rekey.saturating_add(1);
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
        Ok(nonce)
    }

    /// Checks whether inbound `nonce` passes the 1,024-packet sliding anti-replay window without
    /// mutating state (call before AEAD decryption).
    pub fn check_rx_nonce(&self, nonce: u64) -> Result<(), SessionGuardError> {
        if nonce == 0 {
            return Err(SessionGuardError::InvalidZeroNonce);
        }
        if nonce <= self.highest_rx_nonce {
            let delta = self.highest_rx_nonce - nonce;
            if delta >= SESSION_REPLAY_WINDOW_PACKETS {
                return Err(SessionGuardError::ReplayOutOfWindow);
            }
            let word = (delta >> 6) as usize;
            let bit = delta & 63;
            if ((self.rx_window_bitmap[word] >> bit) & 1) == 1 {
                return Err(SessionGuardError::ReplayDuplicate);
            }
        }
        Ok(())
    }

    /// Records an authenticated inbound `nonce` into the 1,024-packet sliding anti-replay window
    /// and refreshes session activity at `now_ms`.
    pub fn accept_rx_nonce(&mut self, nonce: u64, now_ms: u64) -> Result<(), SessionGuardError> {
        if self.is_idle(now_ms) {
            return Err(SessionGuardError::IdleExpired);
        }
        self.check_rx_nonce(nonce)?;
        if nonce > self.highest_rx_nonce {
            self.advance_rx_window(nonce - self.highest_rx_nonce);
            self.highest_rx_nonce = nonce;
        } else {
            let delta = self.highest_rx_nonce - nonce;
            self.rx_window_bitmap[(delta >> 6) as usize] |= 1u64 << (delta & 63);
        }
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
        Ok(())
    }

    fn advance_rx_window(&mut self, shift: u64) {
        if shift >= SESSION_REPLAY_WINDOW_PACKETS {
            self.rx_window_bitmap = [0u64; 16];
            self.rx_window_bitmap[0] = 1;
            return;
        }
        let word_shift = (shift >> 6) as usize;
        let bit_shift = (shift & 63) as u32;
        for i in (0..16).rev() {
            if i < word_shift {
                self.rx_window_bitmap[i] = 0;
            } else {
                let mut v = self.rx_window_bitmap[i - word_shift] << bit_shift;
                if bit_shift > 0 && i > word_shift {
                    v |= self.rx_window_bitmap[i - word_shift - 1] >> (64 - bit_shift);
                }
                self.rx_window_bitmap[i] = v;
            }
        }
        self.rx_window_bitmap[0] |= 1;
    }

    /// Records completion of a symmetric key ratchet at `now_ms`, advancing `rekey_epoch` and
    /// resetting per-key packet/age counters (and re-jittering `soft_rekey_age_ms` when seeded)
    /// while keeping `next_tx_nonce` strictly monotonic.
    pub fn complete_rekey(&mut self, now_ms: u64) {
        self.rekey_epoch = self.rekey_epoch.saturating_add(1);
        self.packets_since_rekey = 0;
        self.key_born_ms = now_ms;
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
        if let Some(seed) = self.jitter_seed {
            let pct = Self::jitter_pct_for_epoch(&seed, self.rekey_epoch);
            self.soft_rekey_age_ms =
                Self::compute_soft_rekey_age_ms(self.policy.max_key_age_ms, pct);
        }
    }

    /// Current rekey epoch counter.
    #[must_use]
    pub const fn rekey_epoch(&self) -> u64 {
        self.rekey_epoch
    }

    /// Number of packets sent since the current key was established.
    #[must_use]
    pub const fn packets_since_rekey(&self) -> u64 {
        self.packets_since_rekey
    }

    /// Highest authenticated receive nonce accepted so far.
    #[must_use]
    pub const fn highest_rx_nonce(&self) -> u64 {
        self.highest_rx_nonce
    }

    /// Most recent send or receive timestamp recorded by this guard.
    #[must_use]
    pub const fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms
    }

    /// Next send nonce to be allocated (`None` if the 64-bit nonce space is exhausted).
    #[must_use]
    pub const fn peek_next_tx_nonce(&self) -> Option<u64> {
        if self.next_tx_nonce == 0 {
            None
        } else {
            Some(self.next_tx_nonce)
        }
    }
}
