//! Priority-multiplexed [`WireFrame`] transport codec (`ChannelTag`, `ReceivePriority`),
//! 90s [`SemanticIntentLease`] envelopes, and [`PriorityFrameQueue`] guaranteeing `P0` and `P1`
//! real-time frames always preempt `P2 BulkCas` backfill (`DRG-05`).

use std::collections::VecDeque;
use std::time::Instant;

use interlinked_crypto::{
    AgilePeerIdentity, AgilePeerKeypair, HYBRID_SIG_BYTES, HYBRID_SIGN_PK_BYTES,
    HybridSignPublicKey, HybridSignature, chacha20_poly1305_open, chacha20_poly1305_seal,
};
use interlinked_mesh_auth::{EstablishedSession, Session, SessionOpenError};

use crate::MeshError;

/// Default soft refactor intent lease TTL: 90 seconds (`SPECIFICATION.md` §3.4).
pub const DEFAULT_INTENT_LEASE_TTL_SECS: u16 = 90;

/// Maximum permitted `SemanticIntentLease` TTL (`300` seconds) to prevent stale ghost locks.
pub const MAX_INTENT_LEASE_TTL_SECS: u16 = 300;

/// Default background `P2 BulkCas` queue byte cap (`16 MiB`) preventing memory exhaustion while
/// keeping `P0`/`P1` lanes unobstructed.
pub const DEFAULT_MAX_P2_QUEUE_BYTES: usize = 16 * 1024 * 1024;

const WIRE_FRAME_MAGIC: [u8; 4] = *b"DMWF";
const INTENT_LEASE_DOMAIN: &[u8] = b"drongo.mesh.intent_lease.v1";
const SESSION_FRAME_AAD_PREFIX: &[u8] = b"drongo.mesh.session_frame.v1";

/// Strict 3-tier transport priority class (`P0 < P1 < P2` by ordinal rank).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ReceivePriority {
    /// Highest real-time priority (`ChannelTag::IntentLease`): always dequeued first.
    P0 = 0,
    /// Real-time / control priority (`ChannelTag::ShadowStream`, `ChannelTag::SketchSync`).
    P1 = 1,
    /// Quota-bounded background transfer (`ChannelTag::BulkCas`): never blocks `P0` or `P1`.
    P2 = 2,
}

/// Multiplexed channel discriminator on a Drongo Mesh encrypted session (`SPECIFICATION.md` §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ChannelTag {
    IntentLease = 1,
    ShadowStream = 2,
    SketchSync = 3,
    BulkCas = 4,
}

impl ChannelTag {
    /// Converts a wire byte `1..=4` into a [`ChannelTag`].
    pub const fn from_u8(raw: u8) -> Result<Self, MeshError> {
        match raw {
            1 => Ok(Self::IntentLease),
            2 => Ok(Self::ShadowStream),
            3 => Ok(Self::SketchSync),
            4 => Ok(Self::BulkCas),
            _ => Err(MeshError::InvalidChannelTag(raw)),
        }
    }

    /// Maps this channel to its normative [`ReceivePriority`] (`DRG-05`).
    #[must_use]
    pub const fn priority(self) -> ReceivePriority {
        match self {
            Self::IntentLease => ReceivePriority::P0,
            Self::ShadowStream | Self::SketchSync => ReceivePriority::P1,
            Self::BulkCas => ReceivePriority::P2,
        }
    }
}

/// Signed 90-second soft refactor lease gossiped on `ChannelTag::IntentLease` (`ReceivePriority::P0`)
/// so human IDE gutters and sibling AI orchestrators route around active `SymbolId` mutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticIntentLease {
    pub actor_key_id: [u8; 32],
    pub sign_pub: HybridSignPublicKey,
    pub symbols: Vec<u128>,
    pub issued_at_ms: u64,
    pub ttl_secs: u16,
    pub goal: String,
    pub signature: HybridSignature,
}

impl SemanticIntentLease {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            64 + HYBRID_SIGN_PK_BYTES + self.symbols.len() * 16 + self.goal.len(),
        );
        buf.extend_from_slice(&self.actor_key_id);
        buf.extend_from_slice(self.sign_pub.as_bytes());
        buf.extend_from_slice(&(self.symbols.len() as u32).to_le_bytes());
        for &sym in &self.symbols {
            buf.extend_from_slice(&sym.to_le_bytes());
        }
        buf.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        buf.extend_from_slice(&self.ttl_secs.to_le_bytes());
        buf.extend_from_slice(&(self.goal.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.goal.as_bytes());
        buf
    }

    /// Signs a new [`SemanticIntentLease`] (clamping `ttl_secs` to `1..=MAX_INTENT_LEASE_TTL_SECS`,
    /// typically [`DEFAULT_INTENT_LEASE_TTL_SECS`] = `90`s).
    #[must_use]
    pub fn sign(
        symbols: Vec<u128>,
        issued_at_ms: u64,
        ttl_secs: u16,
        goal: impl Into<String>,
        actor_kp: &AgilePeerKeypair,
    ) -> Self {
        let clamped_ttl = ttl_secs.clamp(1, MAX_INTENT_LEASE_TTL_SECS);
        let id = actor_kp.identity();
        let mut lease = Self {
            actor_key_id: id.key_id,
            sign_pub: id.sign_pub.clone(),
            symbols,
            issued_at_ms,
            ttl_secs: clamped_ttl,
            goal: goal.into(),
            signature: HybridSignature::zeroed(),
        };
        let payload = lease.signing_bytes();
        lease.signature = actor_kp.sign(INTENT_LEASE_DOMAIN, &payload);
        lease
    }

    /// Whether this lease is currently active at `now_ms`.
    #[must_use]
    pub const fn is_active_at(&self, now_ms: u64) -> bool {
        let expires = self
            .issued_at_ms
            .saturating_add((self.ttl_secs as u64) * 1_000);
        now_ms >= self.issued_at_ms && now_ms <= expires
    }

    /// Serializes this signed lease for carriage inside a `ChannelTag::IntentLease` [`WireFrame`].
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signing_bytes();
        out.extend_from_slice(self.signature.as_bytes());
        out
    }

    /// Deserializes and verifies the post-quantum signature and TTL bounds of a lease payload.
    pub fn decode_and_verify(bytes: &[u8]) -> Result<Self, MeshError> {
        const SYM_CNT_OFF: usize = 32 + HYBRID_SIGN_PK_BYTES;
        const SYMS_OFF: usize = SYM_CNT_OFF + 4;
        if bytes.len() < SYMS_OFF + 14 + HYBRID_SIG_BYTES {
            return Err(MeshError::MalformedFrame("truncated SemanticIntentLease"));
        }
        let mut actor_key_id = [0u8; 32];
        actor_key_id.copy_from_slice(&bytes[0..32]);
        let sign_pub = HybridSignPublicKey::from_slice(&bytes[32..SYM_CNT_OFF])
            .ok_or(MeshError::MalformedFrame("invalid lease sign_pub"))?;
        let sym_count = read_u32_usize(&bytes[SYM_CNT_OFF..SYMS_OFF]);

        let syms_end = SYMS_OFF
            .checked_add(sym_count.saturating_mul(16))
            .ok_or(MeshError::MalformedFrame("symbol count overflow"))?;
        if syms_end + 14 + HYBRID_SIG_BYTES > bytes.len() {
            return Err(MeshError::MalformedFrame("truncated lease symbol list"));
        }

        let mut symbols = Vec::with_capacity(sym_count);
        for chunk in bytes[SYMS_OFF..syms_end].as_chunks::<16>().0 {
            symbols.push(u128::from_le_bytes(*chunk));
        }

        let issued_at_ms = read_u64_le(&bytes[syms_end..syms_end + 8]);
        let ttl_secs = u16::from_le_bytes([bytes[syms_end + 8], bytes[syms_end + 9]]);
        if ttl_secs == 0 || ttl_secs > MAX_INTENT_LEASE_TTL_SECS {
            return Err(MeshError::MalformedFrame("invalid lease ttl_secs"));
        }

        let goal_len = read_u32_usize(&bytes[syms_end + 10..syms_end + 14]);
        let goal_start = syms_end + 14;
        let goal_end = goal_start
            .checked_add(goal_len)
            .ok_or(MeshError::MalformedFrame("goal length overflow"))?;
        if goal_end + HYBRID_SIG_BYTES != bytes.len() {
            return Err(MeshError::MalformedFrame("lease trailing length mismatch"));
        }

        let goal = std::str::from_utf8(&bytes[goal_start..goal_end])
            .map_err(|_| MeshError::MalformedFrame("non-UTF8 lease goal"))?
            .to_string();
        let signature = HybridSignature::from_slice(&bytes[goal_end..goal_end + HYBRID_SIG_BYTES])
            .ok_or(MeshError::MalformedFrame("invalid lease signature"))?;
        if !AgilePeerIdentity::verify_sig(
            &sign_pub,
            INTENT_LEASE_DOMAIN,
            &bytes[..goal_end],
            &signature,
        ) {
            return Err(MeshError::InvalidSignature("SemanticIntentLease"));
        }

        Ok(Self {
            actor_key_id,
            sign_pub,
            symbols,
            issued_at_ms,
            ttl_secs,
            goal,
            signature,
        })
    }
}

fn read_u32_usize(slice: &[u8]) -> usize {
    u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize
}

fn read_u64_le(slice: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&slice[..8]);
    u64::from_le_bytes(b)
}

/// Priority-tagged multiplexed transport frame over a single Drongo Mesh peer session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireFrame {
    pub channel: ChannelTag,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

impl WireFrame {
    /// Constructs a new [`WireFrame`].
    #[must_use]
    pub const fn new(channel: ChannelTag, sequence: u64, payload: Vec<u8>) -> Self {
        Self {
            channel,
            sequence,
            payload,
        }
    }

    /// Wraps a signed [`SemanticIntentLease`] into a `P0` `ChannelTag::IntentLease` frame.
    #[must_use]
    pub fn from_intent_lease(sequence: u64, lease: &SemanticIntentLease) -> Self {
        Self {
            channel: ChannelTag::IntentLease,
            sequence,
            payload: lease.encode(),
        }
    }

    /// Returns the scheduling [`ReceivePriority`] of this frame (`P0`, `P1`, or `P2`).
    #[must_use]
    pub const fn priority(&self) -> ReceivePriority {
        self.channel.priority()
    }

    /// Encodes this frame into `[b"DMWF" | channel(1B) | sequence(8B LE) | len(4B LE) | payload]`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let len_u32 = u32::try_from(self.payload.len()).unwrap_or(u32::MAX);
        let take = self.payload.len().min(len_u32 as usize);
        let mut out = Vec::with_capacity(17 + take);
        out.extend_from_slice(&WIRE_FRAME_MAGIC);
        out.push(self.channel as u8);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&self.payload[..take]);
        out
    }

    /// Decodes a binary `DMWF` frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, MeshError> {
        if bytes.len() < 17 || bytes[0..4] != WIRE_FRAME_MAGIC {
            return Err(MeshError::MalformedFrame("invalid DMWF header"));
        }
        let channel = ChannelTag::from_u8(bytes[4])?;
        let sequence = read_u64_le(&bytes[5..13]);
        let payload_len = read_u32_usize(&bytes[13..17]);
        if bytes.len() != 17 + payload_len {
            return Err(MeshError::MalformedFrame(
                "WireFrame payload length mismatch",
            ));
        }
        Ok(Self {
            channel,
            sequence,
            payload: bytes[17..].to_vec(),
        })
    }

    /// Encrypts and authenticates this [`WireFrame`] over an [`EstablishedSession`] using
    /// `session.tx_key` and 96-bit sequence nonce `packet_nonce`.
    #[must_use]
    pub fn seal_on_session(&self, session: &EstablishedSession, packet_nonce: u64) -> Vec<u8> {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&(self.channel as u32).to_le_bytes());
        nonce[4..12].copy_from_slice(&packet_nonce.to_le_bytes());
        let mut aad = [0u8; 60];
        aad[..28].copy_from_slice(SESSION_FRAME_AAD_PREFIX);
        aad[28..60].copy_from_slice(&session.transcript_hash);
        chacha20_poly1305_seal(&session.tx_key, &nonce, &aad, &self.encode())
    }

    /// Authenticates and decrypts a sealed [`WireFrame`] using `session.rx_key`.
    pub fn open_on_session(
        ciphertext: &[u8],
        channel_hint: ChannelTag,
        session: &EstablishedSession,
        packet_nonce: u64,
    ) -> Result<Self, MeshError> {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&(channel_hint as u32).to_le_bytes());
        nonce[4..12].copy_from_slice(&packet_nonce.to_le_bytes());
        let mut aad = [0u8; 60];
        aad[..28].copy_from_slice(SESSION_FRAME_AAD_PREFIX);
        aad[28..60].copy_from_slice(&session.transcript_hash);
        let plain = chacha20_poly1305_open(&session.rx_key, &nonce, &aad, ciphertext)
            .map_err(|_| MeshError::SessionDecryptionFailed)?;
        let frame = Self::decode(&plain)?;
        if frame.channel != channel_hint {
            return Err(MeshError::MalformedFrame("channel tag mismatch"));
        }
        Ok(frame)
    }

    /// Encrypts and authenticates this [`WireFrame`] through a live [`Session`], automatically
    /// allocating monotonic nonces, enforcing idle/rekey limits, and purging any expired prior
    /// epoch cipher.
    pub fn seal_session(&self, session: &mut Session, now: Instant) -> Result<Vec<u8>, MeshError> {
        session
            .seal(&self.encode(), now)
            .map_err(|err| MeshError::SessionGuard(err.to_string()))
    }

    /// Authenticates, anti-replay checks (1,024-packet sliding window + 5s dual-cipher overlap
    /// rekey grace), decrypts, and decodes a [`WireFrame`] from a live [`Session`].
    pub fn open_session(
        packet: &[u8],
        session: &mut Session,
        now: Instant,
    ) -> Result<Self, MeshError> {
        let plain = session.open(packet, now).map_err(|err| match err {
            SessionOpenError::AeadAuthFailed => MeshError::SessionDecryptionFailed,
            SessionOpenError::MalformedPacket => {
                MeshError::MalformedFrame("malformed session packet")
            }
            SessionOpenError::Guard(g) => MeshError::SessionGuard(g.to_string()),
            other => MeshError::SessionGuard(other.to_string()),
        })?;
        Self::decode(&plain)
    }
}

/// Strict 3-lane priority multiplexer (`P0 > P1 > P2`) preventing background `BulkCas` (`P2`)
/// streams from inducing head-of-line blocking on `IntentLease` (`P0`), `ShadowStream` (`P1`),
/// or `SketchSync` (`P1`) frames (`DRG-05`).
#[derive(Debug, Clone)]
pub struct PriorityFrameQueue {
    p0: VecDeque<WireFrame>,
    p1: VecDeque<WireFrame>,
    p2: VecDeque<WireFrame>,
    p2_buffered_bytes: usize,
    max_p2_bytes: usize,
}

impl Default for PriorityFrameQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl PriorityFrameQueue {
    /// Creates a new [`PriorityFrameQueue`] with default `16 MiB` `P2` backpressure cap.
    #[must_use]
    pub fn new() -> Self {
        Self::with_p2_byte_cap(DEFAULT_MAX_P2_QUEUE_BYTES)
    }

    /// Creates a [`PriorityFrameQueue`] with an explicit `P2 BulkCas` byte budget.
    #[must_use]
    pub fn with_p2_byte_cap(max_p2_bytes: usize) -> Self {
        Self {
            p0: VecDeque::new(),
            p1: VecDeque::new(),
            p2: VecDeque::new(),
            p2_buffered_bytes: 0,
            max_p2_bytes,
        }
    }

    /// Total queued frames across `P0`, `P1`, and `P2`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.p0.len() + self.p1.len() + self.p2.len()
    }

    /// Returns `true` when all priority lanes are empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.p0.is_empty() && self.p1.is_empty() && self.p2.is_empty()
    }

    /// Enqueues `frame` into its priority lane (`P0`, `P1`, or quota-bounded `P2`).
    pub fn enqueue(&mut self, frame: WireFrame) -> Result<(), MeshError> {
        match frame.priority() {
            ReceivePriority::P0 => self.p0.push_back(frame),
            ReceivePriority::P1 => self.p1.push_back(frame),
            ReceivePriority::P2 => {
                let next_bytes = self.p2_buffered_bytes.saturating_add(frame.payload.len());
                if next_bytes > self.max_p2_bytes {
                    return Err(MeshError::BackgroundQueueFull {
                        buffered_bytes: self.p2_buffered_bytes,
                        max_bytes: self.max_p2_bytes,
                    });
                }
                self.p2_buffered_bytes = next_bytes;
                self.p2.push_back(frame);
            }
        }
        Ok(())
    }

    /// Dequeues the highest-priority pending [`WireFrame`]: all `P0` frames drain before any `P1`
    /// frame, and all `P0`/`P1` frames drain before any `P2 BulkCas` frame (`DRG-05`).
    pub fn dequeue(&mut self) -> Option<WireFrame> {
        if let Some(frame) = self.p0.pop_front() {
            return Some(frame);
        }
        if let Some(frame) = self.p1.pop_front() {
            return Some(frame);
        }
        let frame = self.p2.pop_front()?;
        self.p2_buffered_bytes = self.p2_buffered_bytes.saturating_sub(frame.payload.len());
        Some(frame)
    }

    /// Peeks the priority tier of the next frame that would be dequeued.
    #[must_use]
    pub fn peek_priority(&self) -> Option<ReceivePriority> {
        if !self.p0.is_empty() {
            Some(ReceivePriority::P0)
        } else if !self.p1.is_empty() {
            Some(ReceivePriority::P1)
        } else if !self.p2.is_empty() {
            Some(ReceivePriority::P2)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_queue_guarantees_p0_intent_lease_and_p1_preempt_p2_bulk_cas() {
        let kp = AgilePeerKeypair::from_seed(&[0x55u8; 32]);
        let lease = SemanticIntentLease::sign(
            vec![0x1111, 0x2222],
            10_000,
            DEFAULT_INTENT_LEASE_TTL_SECS,
            "extract handshake state machine",
            &kp,
        );
        assert!(lease.is_active_at(10_000 + 90_000));
        assert!(!lease.is_active_at(10_000 + 90_001));

        let mut q = PriorityFrameQueue::with_p2_byte_cap(1024);

        // Enqueue P2 BulkCas first, then P1 SketchSync, P2 BulkCas, P1 ShadowStream, and P0 IntentLease last!
        q.enqueue(WireFrame::new(ChannelTag::BulkCas, 1, vec![0xaau8; 512]))
            .unwrap();
        q.enqueue(WireFrame::new(ChannelTag::SketchSync, 2, vec![0xbbu8; 32]))
            .unwrap();
        q.enqueue(WireFrame::new(ChannelTag::BulkCas, 3, vec![0xccu8; 512]))
            .unwrap();
        // P2 backpressure cap blocks 3rd BulkCas without impeding P1 or P0!
        assert!(matches!(
            q.enqueue(WireFrame::new(ChannelTag::BulkCas, 99, vec![0xddu8; 1])),
            Err(MeshError::BackgroundQueueFull { .. })
        ));
        q.enqueue(WireFrame::new(
            ChannelTag::ShadowStream,
            4,
            vec![0xeeu8; 16],
        ))
        .unwrap();
        q.enqueue(WireFrame::from_intent_lease(5, &lease)).unwrap();

        assert_eq!(q.len(), 5);
        assert_eq!(q.peek_priority(), Some(ReceivePriority::P0));

        // Dequeue order MUST be: seq 5 (P0 IntentLease), seq 2 (P1 SketchSync), seq 4 (P1 ShadowStream),
        // seq 1 (P2 BulkCas), seq 3 (P2 BulkCas)!
        let f0 = q.dequeue().unwrap();
        assert_eq!((f0.channel, f0.sequence), (ChannelTag::IntentLease, 5));
        let verified_lease = SemanticIntentLease::decode_and_verify(&f0.payload).unwrap();
        assert_eq!(verified_lease, lease);

        let f1 = q.dequeue().unwrap();
        assert_eq!((f1.channel, f1.sequence), (ChannelTag::SketchSync, 2));
        let f2 = q.dequeue().unwrap();
        assert_eq!((f2.channel, f2.sequence), (ChannelTag::ShadowStream, 4));
        let f3 = q.dequeue().unwrap();
        assert_eq!((f3.channel, f3.sequence), (ChannelTag::BulkCas, 1));
        let f4 = q.dequeue().unwrap();
        assert_eq!((f4.channel, f4.sequence), (ChannelTag::BulkCas, 3));
        assert!(q.is_empty());
    }

    #[test]
    fn wire_frame_binary_and_session_aead_roundtrip() {
        let kp = AgilePeerKeypair::from_seed(&[0x77u8; 32]);
        let tx_session = EstablishedSession {
            peer_sign_pub: kp.identity().sign_pub.clone(),
            tx_key: [0x11u8; 32],
            rx_key: [0x22u8; 32],
            transcript_hash: [0x33u8; 32],
        };
        let rx_session = EstablishedSession {
            peer_sign_pub: kp.identity().sign_pub.clone(),
            tx_key: [0x22u8; 32],
            rx_key: [0x11u8; 32],
            transcript_hash: [0x33u8; 32],
        };

        let frame = WireFrame::new(ChannelTag::ShadowStream, 42, b"delta-cst".to_vec());
        let sealed = frame.seal_on_session(&tx_session, 7);
        let opened =
            WireFrame::open_on_session(&sealed, ChannelTag::ShadowStream, &rx_session, 7).unwrap();
        assert_eq!(opened, frame);
    }
}
