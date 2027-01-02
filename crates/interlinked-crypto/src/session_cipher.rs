//! Replay-windowed directional ChaCha20-Poly1305 transport session cipher with automatic
//! forward-secret symmetric chain key ratcheting (ported from `xcr-crypto`, `Apache-2.0`).

use crate::aead::{chacha20_poly1305_open_in_place, chacha20_poly1305_try_seal_in_place};
use crate::hashes::blake3_hash;
use crate::kdf::zeroize_slice;

/// Sliding anti-replay window size in packets (`16 * 64 = 1,024` packets).
pub const REPLAY_WINDOW_PACKETS: u64 = 1_024;

/// Automatic symmetric chain-ratchet interval (`2^20 = 1,048,576` packets per key epoch).
pub const REKEY_INTERVAL: u64 = 1 << 20;

/// Maximum forward epoch jump accepted on an unauthenticated datagram before Poly1305 check.
const MAX_SKIPPED_REKEY_EPOCHS: u64 = 4;

/// Hard upper bound on a single sealed session packet (`16 MiB`), preventing unbounded allocation
/// before Poly1305 authentication.
pub const MAX_SESSION_PACKET_BYTES: usize = 16 * 1024 * 1024;

#[inline]
fn ratchet_session_key(session_id: &[u8; 32], current_key: &[u8; 32], next_epoch: u64) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(32 + 32 + 32 + 8);
    preimage.extend_from_slice(b"INTERLINKED.P2P.SESSION_REKEY.V1");
    preimage.extend_from_slice(session_id);
    preimage.extend_from_slice(current_key);
    preimage.extend_from_slice(&next_epoch.to_le_bytes());
    let derived = blake3_hash(&preimage);
    zeroize_slice(&mut preimage);
    derived
}

struct ZeroizeKey([u8; 32]);

impl Drop for ZeroizeKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

/// Directional AEAD session cipher with a 1,024-packet (`[u64; 16]`) anti-replay sliding window
/// and automatic forward-secret symmetric key ratcheting every `REKEY_INTERVAL` (`1 << 20`) packets.
///
/// Intentionally does **not** implement `Clone` so duplicate instances cannot reuse
/// ChaCha20-Poly1305 `(key, nonce)` pairs.
pub struct SessionCipher {
    session_id: [u8; 32],
    tx_key: [u8; 32],
    tx_epoch: u64,
    rx_key: [u8; 32],
    rx_epoch: u64,
    prev_rx_key: Option<(u64, [u8; 32])>,
    next_tx_nonce: u64,
    highest_rx_nonce: u64,
    rx_window_bitmap: [u64; 16],
}

impl std::fmt::Debug for SessionCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCipher")
            .field("session_id", &self.session_id)
            .field("tx_key", &"[REDACTED]")
            .field("tx_epoch", &self.tx_epoch)
            .field("rx_key", &"[REDACTED]")
            .field("rx_epoch", &self.rx_epoch)
            .field("has_prev_rx_key", &self.prev_rx_key.is_some())
            .field("next_tx_nonce", &self.next_tx_nonce)
            .field("highest_rx_nonce", &self.highest_rx_nonce)
            .finish()
    }
}

impl Drop for SessionCipher {
    fn drop(&mut self) {
        zeroize_slice(&mut self.tx_key);
        zeroize_slice(&mut self.rx_key);
        if let Some((_, ref mut prev)) = self.prev_rx_key {
            zeroize_slice(prev);
        }
    }
}

impl SessionCipher {
    /// Creates a new directional [`SessionCipher`] bound to `session_id` (used as AAD).
    #[must_use]
    pub const fn new(session_id: [u8; 32], tx_key: [u8; 32], rx_key: [u8; 32]) -> Self {
        Self {
            session_id,
            tx_key,
            tx_epoch: 0,
            rx_key,
            rx_epoch: 0,
            prev_rx_key: None,
            next_tx_nonce: 1,
            highest_rx_nonce: 0,
            rx_window_bitmap: [0u64; 16],
        }
    }

    /// Returns the 32-byte session identifier bound as Poly1305 AAD.
    #[must_use]
    pub const fn session_id(&self) -> &[u8; 32] {
        &self.session_id
    }

    /// Current transmit key epoch (`nonce / REKEY_INTERVAL`).
    #[must_use]
    pub const fn tx_epoch(&self) -> u64 {
        self.tx_epoch
    }

    /// Current receive key epoch.
    #[must_use]
    pub const fn rx_epoch(&self) -> u64 {
        self.rx_epoch
    }

    /// Highest authenticated receive packet nonce seen so far.
    #[must_use]
    pub const fn highest_rx_nonce(&self) -> u64 {
        self.highest_rx_nonce
    }

    #[inline]
    fn advance_tx_ratchet(&mut self, target_epoch: u64) {
        while self.tx_epoch < target_epoch {
            let next_epoch = self.tx_epoch + 1;
            let mut next_key = ratchet_session_key(&self.session_id, &self.tx_key, next_epoch);
            zeroize_slice(&mut self.tx_key);
            self.tx_key = next_key;
            zeroize_slice(&mut next_key);
            self.tx_epoch = next_epoch;
        }
    }

    /// Encrypts `plaintext` into `[nonce: 8B LE][ciphertext: NB][tag: 16B]`.
    /// Returns `None` if the 64-bit nonce space is exhausted or the packet exceeds `16 MiB`.
    #[must_use]
    pub fn try_seal(&mut self, plaintext: &[u8]) -> Option<Vec<u8>> {
        if plaintext.len() > MAX_SESSION_PACKET_BYTES - 24 {
            return None;
        }
        let nonce = self.next_tx_nonce;
        if nonce == 0 {
            return None;
        }
        self.next_tx_nonce = nonce.checked_add(1).unwrap_or(0);
        let target_epoch = nonce / REKEY_INTERVAL;
        if target_epoch > self.tx_epoch {
            self.advance_tx_ratchet(target_epoch);
        }

        let mut out = Vec::with_capacity(24 + plaintext.len());
        out.extend_from_slice(&nonce.to_le_bytes());
        out.extend_from_slice(plaintext);
        let tag = chacha20_poly1305_try_seal_in_place(
            &self.tx_key,
            &aead_nonce(nonce),
            &self.session_id,
            &mut out[8..],
        )?;
        out.extend_from_slice(&tag);
        Some(out)
    }

    /// Authenticates, verifies the 1,024-packet replay window, ratchets across epoch boundaries,
    /// and returns decrypted plaintext.
    #[must_use]
    pub fn open(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        self.open_into(packet, &mut out).then_some(out)
    }

    /// Authenticates and decrypts `packet` into `out` (zeroizing rejected bytes on failure).
    pub fn open_into(&mut self, packet: &[u8], out: &mut Vec<u8>) -> bool {
        out.clear();
        let Some((nonce, tag, ct_end)) = parse_packet_framing(packet) else {
            return false;
        };
        if !self.is_nonce_fresh(nonce) {
            return false;
        }
        let pkt_epoch = nonce / REKEY_INTERVAL;
        let Some((candidate_key, stepped_prev)) = self.resolve_rx_key_for_epoch(pkt_epoch) else {
            return false;
        };

        out.extend_from_slice(&packet[8..ct_end]);
        if !chacha20_poly1305_open_in_place(
            &candidate_key.0,
            &aead_nonce(nonce),
            &self.session_id,
            out,
            &tag,
        ) {
            zeroize_slice(out);
            out.clear();
            return false;
        }

        self.commit_authenticated_rx(pkt_epoch, candidate_key, stepped_prev, nonce);
        true
    }

    fn is_nonce_fresh(&self, nonce: u64) -> bool {
        if nonce > self.highest_rx_nonce {
            return true;
        }
        let delta = self.highest_rx_nonce - nonce;
        if delta >= REPLAY_WINDOW_PACKETS {
            return false;
        }
        let word = (delta >> 6) as usize;
        let bit = delta & 63;
        ((self.rx_window_bitmap[word] >> bit) & 1) == 0
    }

    fn resolve_rx_key_for_epoch(
        &self,
        pkt_epoch: u64,
    ) -> Option<(ZeroizeKey, Option<(u64, ZeroizeKey)>)> {
        if pkt_epoch == self.rx_epoch {
            return Some((ZeroizeKey(self.rx_key), None));
        }
        if pkt_epoch < self.rx_epoch {
            let (prev_ep, prev_k) = self.prev_rx_key?;
            return (prev_ep == pkt_epoch).then_some((ZeroizeKey(prev_k), None));
        }
        if pkt_epoch - self.rx_epoch > MAX_SKIPPED_REKEY_EPOCHS {
            return None;
        }
        let mut cur_ep = self.rx_epoch;
        let mut cur_k = ZeroizeKey(self.rx_key);
        let mut stepped_prev = None;
        while cur_ep < pkt_epoch {
            let next_ep = cur_ep + 1;
            let next_k = ZeroizeKey(ratchet_session_key(&self.session_id, &cur_k.0, next_ep));
            if next_ep == pkt_epoch {
                stepped_prev = Some((cur_ep, cur_k));
            }
            cur_k = next_k;
            cur_ep = next_ep;
        }
        Some((cur_k, stepped_prev))
    }

    fn commit_authenticated_rx(
        &mut self,
        pkt_epoch: u64,
        candidate_key: ZeroizeKey,
        stepped_prev: Option<(u64, ZeroizeKey)>,
        nonce: u64,
    ) {
        if pkt_epoch > self.rx_epoch {
            if let Some((_, ref mut old_prev)) = self.prev_rx_key {
                zeroize_slice(old_prev);
            }
            self.prev_rx_key = stepped_prev.as_ref().map(|(ep, k)| (*ep, k.0));
            zeroize_slice(&mut self.rx_key);
            self.rx_key = candidate_key.0;
            self.rx_epoch = pkt_epoch;
        }
        drop(stepped_prev);
        drop(candidate_key);
        self.record_rx_nonce(nonce);
        self.gc_expired_prev_rx_key();
    }

    fn record_rx_nonce(&mut self, nonce: u64) {
        if nonce > self.highest_rx_nonce {
            let shift = nonce - self.highest_rx_nonce;
            if shift >= REPLAY_WINDOW_PACKETS {
                self.rx_window_bitmap = [0u64; 16];
                self.rx_window_bitmap[0] = 1;
            } else {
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
            self.highest_rx_nonce = nonce;
        } else {
            let delta = self.highest_rx_nonce - nonce;
            self.rx_window_bitmap[(delta >> 6) as usize] |= 1u64 << (delta & 63);
        }
    }

    fn gc_expired_prev_rx_key(&mut self) {
        if self.rx_epoch > 0
            && self.highest_rx_nonce
                >= self
                    .rx_epoch
                    .saturating_mul(REKEY_INTERVAL)
                    .saturating_add(REPLAY_WINDOW_PACKETS)
            && let Some((_, ref mut old_prev)) = self.prev_rx_key
        {
            zeroize_slice(old_prev);
            self.prev_rx_key = None;
        }
    }
}

fn parse_packet_framing(packet: &[u8]) -> Option<(u64, [u8; 16], usize)> {
    if packet.len() < 24 || packet.len() > MAX_SESSION_PACKET_BYTES {
        return None;
    }
    let nonce_bytes = <[u8; 8]>::try_from(packet.get(0..8)?).ok()?;
    let nonce = u64::from_le_bytes(nonce_bytes);
    if nonce == 0 {
        return None;
    }
    let ct_end = packet.len() - 16;
    let tag = <[u8; 16]>::try_from(packet.get(ct_end..)?).ok()?;
    Some((nonce, tag, ct_end))
}

fn aead_nonce(nonce: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&nonce.to_le_bytes());
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_1024_packet_replay_window_accepts_reversed_bursts_and_exact_boundary() {
        let sid = [0x7au8; 32];
        let mut tx = SessionCipher::new(sid, [0x11; 32], [0x22; 32]);
        let mut rx = SessionCipher::new(sid, [0x22; 32], [0x11; 32]);

        let burst: Vec<(usize, Vec<u8>)> = (0..800usize)
            .map(|i| (i, tx.try_seal(&i.to_le_bytes()).unwrap()))
            .collect();
        for (idx, pkt) in burst.iter().rev() {
            assert_eq!(rx.open(pkt).unwrap(), idx.to_le_bytes());
            assert!(rx.open(pkt).is_none());
        }

        let mut tail = Vec::new();
        for n in 801..=1_825u64 {
            tail.push((n, tx.try_seal(&n.to_le_bytes()).unwrap()));
        }
        assert_eq!(
            rx.open(&tail.last().unwrap().1).unwrap(),
            1_825u64.to_le_bytes()
        );
        assert!(rx.open(&tail[0].1).is_none()); // delta == 1024 -> rejected
        assert_eq!(rx.open(&tail[1].1).unwrap(), 802u64.to_le_bytes()); // delta == 1023 -> accepted
        assert!(rx.open(&tail[1].1).is_none());
    }

    #[test]
    fn symmetric_chain_ratchet_rotates_and_decrypts_out_of_order_across_epoch() {
        let sid = [0x9cu8; 32];
        let initial_k = [0x55; 32];
        let mut tx = SessionCipher::new(sid, initial_k, [0x66; 32]);
        let mut rx = SessionCipher::new(sid, [0x66; 32], initial_k);

        tx.next_tx_nonce = REKEY_INTERVAL - 4;
        let p_sync = tx.try_seal(b"epoch0-sync").unwrap();
        assert_eq!(rx.open(&p_sync).unwrap(), b"epoch0-sync");

        let p_e0_a = tx.try_seal(b"e0-a").unwrap();
        let p_e0_b = tx.try_seal(b"e0-b").unwrap();
        let p_e0_last = tx.try_seal(b"e0-last").unwrap();
        assert_eq!(tx.tx_epoch(), 0);

        let p_e1_first = tx.try_seal(b"e1-first").unwrap();
        let p_e1_second = tx.try_seal(b"e1-second").unwrap();
        assert_eq!(tx.tx_epoch(), 1);

        // Forged future-epoch packet must NOT mutate receiver epoch.
        let mut forged = p_e1_first.clone();
        forged[10] ^= 0xff;
        assert!(rx.open(&forged).is_none());
        assert_eq!(rx.rx_epoch(), 0);

        // Deliver epoch-1 packets before delayed epoch-0 packets.
        assert_eq!(rx.open(&p_e1_second).unwrap(), b"e1-second");
        assert_eq!(rx.rx_epoch(), 1);
        assert_eq!(rx.open(&p_e1_first).unwrap(), b"e1-first");
        assert_eq!(rx.open(&p_e0_last).unwrap(), b"e0-last");
        assert_eq!(rx.open(&p_e0_a).unwrap(), b"e0-a");
        assert_eq!(rx.open(&p_e0_b).unwrap(), b"e0-b");
        assert!(rx.open(&p_e0_last).is_none());

        // Passing REKEY_INTERVAL + REPLAY_WINDOW_PACKETS wipes prev_rx_key.
        tx.next_tx_nonce = REKEY_INTERVAL + REPLAY_WINDOW_PACKETS;
        let p_past = tx.try_seal(b"past-window").unwrap();
        assert_eq!(rx.open(&p_past).unwrap(), b"past-window");
        assert!(rx.prev_rx_key.is_none());
    }

    #[test]
    fn debug_redacts_keys_and_nonce_exhaustion_returns_none() {
        let mut tx = SessionCipher::new([0x11; 32], [0xab; 32], [0xcd; 32]);
        let dbg = format!("{tx:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("171"));

        tx.tx_epoch = u64::MAX / REKEY_INTERVAL;
        tx.next_tx_nonce = u64::MAX;
        assert!(tx.try_seal(b"final").is_some());
        assert!(tx.try_seal(b"wrapped").is_none());
    }
}
