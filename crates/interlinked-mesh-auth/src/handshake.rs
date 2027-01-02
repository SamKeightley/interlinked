//! Stateless DoS-resistant [`RetryCookie`] (`blake3_keyed`), QUIC `3x` [`AntiAmplificationGuard`],
//! and [`HandshakePacketV4`] post-quantum Noise-style mutual session key agreement.

use std::fmt;
use std::time::Instant;

use interlinked_crypto::{
    AgilePeerIdentity, AgilePeerKeypair, HYBRID_KEM_CT_BYTES, HYBRID_KEM_PK_BYTES,
    HYBRID_SIG_BYTES, HYBRID_SIGN_PK_BYTES, HybridKemCiphertext, HybridKemPublicKey,
    HybridSignPublicKey, HybridSignature, SessionCipher, blake3_hash, blake3_keyed,
    chacha20_poly1305_open, chacha20_poly1305_seal, ct_eq, hkdf_sha256, zeroize_slice,
};
use interlinked_identity::{DeviceDelegation, IdentityNode};

use crate::MeshAuthError;
use crate::session::Session;
use crate::session_machine::SessionRekeyPolicy;

/// RFC 9000 §8.1 QUIC `3x` pre-validation anti-amplification multiplier.
pub const QUIC_AMPLIFICATION_FACTOR: u64 = 3;

const HANDSHAKE_WIRE_MAGIC: [u8; 4] = *b"IHV4";
const TAG_CLIENT_HELLO: u8 = 1;
const TAG_SERVER_RETRY: u8 = 2;
const TAG_SERVER_RESPONSE: u8 = 3;
const TAG_CLIENT_AUTH: u8 = 4;

const SERVER_SIG_DOMAIN: &[u8] = b"interlinked.mesh_auth.hv4.server_sig";
const CLIENT_SIG_DOMAIN: &[u8] = b"interlinked.mesh_auth.hv4.client_sig";
const CLIENT_CONFIRM_AAD: &[u8] = b"interlinked.mesh_auth.hv4.confirm_aad";
const CLIENT_CONFIRM_PLAIN: &[u8] = b"INTERLINKED-HV4-CLIENT-FINISHED";

/// Per-endpoint byte budget enforcing RFC 9000 `bytes_sent <= 3 * bytes_received` prior to
/// stateless [`RetryCookie`] IP address validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AntiAmplificationGuard {
    bytes_received: u64,
    bytes_sent: u64,
    address_validated: bool,
}

impl AntiAmplificationGuard {
    /// Creates a fresh unvalidated anti-amplification tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes_received: 0,
            bytes_sent: 0,
            address_validated: false,
        }
    }

    /// Credits inbound bytes received from the remote socket address.
    pub fn record_inbound(&mut self, byte_len: usize) {
        self.bytes_received = self.bytes_received.saturating_add(byte_len as u64);
    }

    /// Returns the remaining pre-validation outbound byte allowance (`u64::MAX` once validated).
    #[must_use]
    pub const fn remaining_allowance(&self) -> u64 {
        if self.address_validated {
            return u64::MAX;
        }
        let ceiling = self
            .bytes_received
            .saturating_mul(QUIC_AMPLIFICATION_FACTOR);
        ceiling.saturating_sub(self.bytes_sent)
    }

    /// Whether the peer's source IP address has passed stateless cookie validation.
    #[must_use]
    pub const fn is_validated(&self) -> bool {
        self.address_validated
    }

    /// Marks the peer's source IP address as validated, lifting the `3x` byte ceiling.
    pub fn mark_validated(&mut self) {
        self.address_validated = true;
    }

    /// Attempts to reserve `outbound_bytes` against the `3x` pre-validation budget.
    pub fn try_consume_outbound(&mut self, outbound_bytes: usize) -> Result<(), MeshAuthError> {
        if !self.address_validated {
            let next_sent = self.bytes_sent.saturating_add(outbound_bytes as u64);
            let max_allowed = self
                .bytes_received
                .saturating_mul(QUIC_AMPLIFICATION_FACTOR);
            if next_sent > max_allowed {
                return Err(MeshAuthError::AmplificationBudgetExceeded {
                    attempted_total: next_sent,
                    max_allowed,
                });
            }
        }
        self.bytes_sent = self.bytes_sent.saturating_add(outbound_bytes as u64);
        Ok(())
    }
}

/// Stateless 40-byte DoS-prevention cookie computed via [`blake3_keyed`] over the responder's
/// rotating secret, peer transport address, time slot, and client nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryCookie {
    pub epoch_slot: u64,
    pub mac: [u8; 32],
}

impl RetryCookie {
    /// Wire size of a serialized [`RetryCookie`] (`8 + 32 = 40` bytes).
    pub const WIRE_BYTES: usize = 40;

    fn compute_mac(
        cookie_key: &[u8; 32],
        peer_endpoint: &[u8],
        epoch_slot: u64,
        client_nonce: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(72 + peer_endpoint.len());
        msg.extend_from_slice(b"interlinked.mesh_auth.retry_cookie.v4");
        msg.extend_from_slice(&epoch_slot.to_le_bytes());
        msg.extend_from_slice(client_nonce);
        msg.extend_from_slice(&(peer_endpoint.len() as u32).to_le_bytes());
        msg.extend_from_slice(peer_endpoint);
        blake3_keyed(cookie_key, &msg)
    }

    /// Issues a stateless [`RetryCookie`] without allocating responder session state.
    #[must_use]
    pub fn issue(
        cookie_key: &[u8; 32],
        peer_endpoint: &[u8],
        epoch_slot: u64,
        client_nonce: &[u8; 32],
    ) -> Self {
        Self {
            epoch_slot,
            mac: Self::compute_mac(cookie_key, peer_endpoint, epoch_slot, client_nonce),
        }
    }

    /// Verifies slot freshness (`|now_slot - epoch_slot| <= max_slot_skew`) and constant-time
    /// `blake3_keyed` MAC parity.
    #[must_use]
    pub fn verify(
        &self,
        cookie_key: &[u8; 32],
        peer_endpoint: &[u8],
        now_slot: u64,
        max_slot_skew: u64,
        client_nonce: &[u8; 32],
    ) -> bool {
        if now_slot.abs_diff(self.epoch_slot) > max_slot_skew {
            return false;
        }
        let expected = Self::compute_mac(cookie_key, peer_endpoint, self.epoch_slot, client_nonce);
        ct_eq(&self.mac, &expected)
    }

    /// Encodes this cookie into 40 wire bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::WIRE_BYTES] {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0..8].copy_from_slice(&self.epoch_slot.to_le_bytes());
        out[8..40].copy_from_slice(&self.mac);
        out
    }

    /// Decodes a 40-byte wire slice into a [`RetryCookie`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MeshAuthError> {
        if bytes.len() != Self::WIRE_BYTES {
            return Err(MeshAuthError::MalformedHandshakePacket(
                "invalid cookie length",
            ));
        }
        let mut slot_b = [0u8; 8];
        slot_b.copy_from_slice(&bytes[0..8]);
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[8..40]);
        Ok(Self {
            epoch_slot: u64::from_le_bytes(slot_b),
            mac,
        })
    }
}

/// Wire packet variants for the `HandshakePacketV4` post-quantum mutual Noise-style handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakePacketV4 {
    ClientHello {
        client_nonce: [u8; 32],
        client_sign_pub: HybridSignPublicKey,
        client_kem_pub: HybridKemPublicKey,
        retry_cookie: Option<RetryCookie>,
        zero_padding_len: u16,
    },
    ServerRetry {
        client_nonce: [u8; 32],
        cookie: RetryCookie,
    },
    ServerResponse {
        client_nonce: [u8; 32],
        server_nonce: [u8; 32],
        server_sign_pub: HybridSignPublicKey,
        server_kem_pub: HybridKemPublicKey,
        kem_ct_to_client: HybridKemCiphertext,
        server_sig: HybridSignature,
    },
    ClientAuth {
        kem_ct_to_server: HybridKemCiphertext,
        sealed_confirm: Vec<u8>,
        client_sig: HybridSignature,
    },
}

impl HandshakePacketV4 {
    /// Serializes this handshake packet into canonical `IHV4` wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(384);
        out.extend_from_slice(&HANDSHAKE_WIRE_MAGIC);
        match self {
            Self::ClientHello {
                client_nonce,
                client_sign_pub,
                client_kem_pub,
                retry_cookie,
                zero_padding_len,
            } => {
                out.push(TAG_CLIENT_HELLO);
                out.extend_from_slice(client_nonce);
                out.extend_from_slice(client_sign_pub.as_bytes());
                out.extend_from_slice(client_kem_pub.as_bytes());
                match retry_cookie {
                    Some(c) => {
                        out.push(1);
                        out.extend_from_slice(&c.to_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&zero_padding_len.to_le_bytes());
                out.resize(out.len() + usize::from(*zero_padding_len), 0);
            }
            Self::ServerRetry {
                client_nonce,
                cookie,
            } => {
                out.push(TAG_SERVER_RETRY);
                out.extend_from_slice(client_nonce);
                out.extend_from_slice(&cookie.to_bytes());
            }
            Self::ServerResponse {
                client_nonce,
                server_nonce,
                server_sign_pub,
                server_kem_pub,
                kem_ct_to_client,
                server_sig,
            } => {
                out.push(TAG_SERVER_RESPONSE);
                out.extend_from_slice(client_nonce);
                out.extend_from_slice(server_nonce);
                out.extend_from_slice(server_sign_pub.as_bytes());
                out.extend_from_slice(server_kem_pub.as_bytes());
                out.extend_from_slice(kem_ct_to_client.as_bytes());
                out.extend_from_slice(server_sig.as_bytes());
            }
            Self::ClientAuth {
                kem_ct_to_server,
                sealed_confirm,
                client_sig,
            } => {
                out.push(TAG_CLIENT_AUTH);
                out.extend_from_slice(kem_ct_to_server.as_bytes());
                let len = u16::try_from(sealed_confirm.len()).unwrap_or(0);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&sealed_confirm[..usize::from(len)]);
                out.extend_from_slice(client_sig.as_bytes());
            }
        }
        out
    }

    /// Parses canonical `IHV4` wire bytes into a [`HandshakePacketV4`].
    pub fn decode(bytes: &[u8]) -> Result<Self, MeshAuthError> {
        if bytes.len() < 5 || bytes[0..4] != HANDSHAKE_WIRE_MAGIC {
            return Err(MeshAuthError::MalformedHandshakePacket(
                "invalid IHV4 magic",
            ));
        }
        let body = &bytes[5..];
        match bytes[4] {
            TAG_CLIENT_HELLO => decode_client_hello(body),
            TAG_SERVER_RETRY => decode_server_retry(body),
            TAG_SERVER_RESPONSE => decode_server_response(body),
            TAG_CLIENT_AUTH => decode_client_auth(body),
            _ => Err(MeshAuthError::MalformedHandshakePacket(
                "unknown packet tag",
            )),
        }
    }
}

fn copy_fixed<const N: usize>(src: &[u8], offset: usize) -> Result<[u8; N], MeshAuthError> {
    let end = offset
        .checked_add(N)
        .ok_or(MeshAuthError::MalformedHandshakePacket("truncated field"))?;
    let slice = src
        .get(offset..end)
        .ok_or(MeshAuthError::MalformedHandshakePacket("truncated field"))?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

fn decode_client_hello(body: &[u8]) -> Result<HandshakePacketV4, MeshAuthError> {
    const KEM_OFF: usize = 32 + HYBRID_SIGN_PK_BYTES;
    const COOKIE_FLAG_OFF: usize = KEM_OFF + HYBRID_KEM_PK_BYTES;
    if body.len() < COOKIE_FLAG_OFF + 3 {
        return Err(MeshAuthError::MalformedHandshakePacket(
            "truncated ClientHello",
        ));
    }
    let client_nonce = copy_fixed::<32>(body, 0)?;
    let client_sign_pub = HybridSignPublicKey::from_slice(&body[32..KEM_OFF]).ok_or(
        MeshAuthError::MalformedHandshakePacket("truncated sign_pub"),
    )?;
    let client_kem_pub = HybridKemPublicKey::from_slice(&body[KEM_OFF..COOKIE_FLAG_OFF])
        .ok_or(MeshAuthError::MalformedHandshakePacket("truncated kem_pub"))?;
    let has_cookie = body[COOKIE_FLAG_OFF];
    let (retry_cookie, pad_off) = match has_cookie {
        0 => (None, COOKIE_FLAG_OFF + 1),
        1 => {
            let cookie_end = COOKIE_FLAG_OFF + 1 + RetryCookie::WIRE_BYTES;
            let cookie_slice = body
                .get(COOKIE_FLAG_OFF + 1..cookie_end)
                .ok_or(MeshAuthError::MalformedHandshakePacket("truncated cookie"))?;
            (Some(RetryCookie::from_bytes(cookie_slice)?), cookie_end)
        }
        _ => {
            return Err(MeshAuthError::MalformedHandshakePacket(
                "invalid cookie flag",
            ));
        }
    };
    let pad_len_bytes = copy_fixed::<2>(body, pad_off)?;
    let zero_padding_len = u16::from_le_bytes(pad_len_bytes);
    if body.len() != pad_off + 2 + usize::from(zero_padding_len) {
        return Err(MeshAuthError::MalformedHandshakePacket(
            "ClientHello padding length mismatch",
        ));
    }
    Ok(HandshakePacketV4::ClientHello {
        client_nonce,
        client_sign_pub,
        client_kem_pub,
        retry_cookie,
        zero_padding_len,
    })
}

fn decode_server_retry(body: &[u8]) -> Result<HandshakePacketV4, MeshAuthError> {
    if body.len() != 72 {
        return Err(MeshAuthError::MalformedHandshakePacket(
            "invalid ServerRetry length",
        ));
    }
    let client_nonce = copy_fixed::<32>(body, 0)?;
    let cookie = RetryCookie::from_bytes(&body[32..72])?;
    Ok(HandshakePacketV4::ServerRetry {
        client_nonce,
        cookie,
    })
}

fn decode_server_response(body: &[u8]) -> Result<HandshakePacketV4, MeshAuthError> {
    const SIGN_OFF: usize = 64;
    const KEM_OFF: usize = SIGN_OFF + HYBRID_SIGN_PK_BYTES;
    const CT_OFF: usize = KEM_OFF + HYBRID_KEM_PK_BYTES;
    const SIG_OFF: usize = CT_OFF + HYBRID_KEM_CT_BYTES;
    const TOTAL: usize = SIG_OFF + HYBRID_SIG_BYTES;
    if body.len() != TOTAL {
        return Err(MeshAuthError::MalformedHandshakePacket(
            "invalid ServerResponse length",
        ));
    }
    Ok(HandshakePacketV4::ServerResponse {
        client_nonce: copy_fixed::<32>(body, 0)?,
        server_nonce: copy_fixed::<32>(body, 32)?,
        server_sign_pub: HybridSignPublicKey::from_slice(&body[SIGN_OFF..KEM_OFF])
            .ok_or(MeshAuthError::MalformedHandshakePacket("invalid sign_pub"))?,
        server_kem_pub: HybridKemPublicKey::from_slice(&body[KEM_OFF..CT_OFF])
            .ok_or(MeshAuthError::MalformedHandshakePacket("invalid kem_pub"))?,
        kem_ct_to_client: HybridKemCiphertext::from_slice(&body[CT_OFF..SIG_OFF])
            .ok_or(MeshAuthError::MalformedHandshakePacket("invalid kem_ct"))?,
        server_sig: HybridSignature::from_slice(&body[SIG_OFF..TOTAL]).ok_or(
            MeshAuthError::MalformedHandshakePacket("invalid server_sig"),
        )?,
    })
}

fn decode_client_auth(body: &[u8]) -> Result<HandshakePacketV4, MeshAuthError> {
    const LEN_OFF: usize = HYBRID_KEM_CT_BYTES;
    const CONFIRM_OFF: usize = LEN_OFF + 2;
    if body.len() < CONFIRM_OFF + HYBRID_SIG_BYTES {
        return Err(MeshAuthError::MalformedHandshakePacket(
            "truncated ClientAuth",
        ));
    }
    let kem_ct_to_server = HybridKemCiphertext::from_slice(&body[0..LEN_OFF])
        .ok_or(MeshAuthError::MalformedHandshakePacket("invalid kem_ct"))?;
    let confirm_len = usize::from(u16::from_le_bytes(copy_fixed::<2>(body, LEN_OFF)?));
    if body.len() != CONFIRM_OFF + confirm_len + HYBRID_SIG_BYTES {
        return Err(MeshAuthError::MalformedHandshakePacket(
            "ClientAuth payload mismatch",
        ));
    }
    let sealed_confirm = body[CONFIRM_OFF..CONFIRM_OFF + confirm_len].to_vec();
    let client_sig = HybridSignature::from_slice(&body[CONFIRM_OFF + confirm_len..]).ok_or(
        MeshAuthError::MalformedHandshakePacket("invalid client_sig"),
    )?;
    Ok(HandshakePacketV4::ClientAuth {
        kem_ct_to_server,
        sealed_confirm,
        client_sig,
    })
}

/// Mutually authenticated post-quantum hybrid session keys derived from `HandshakePacketV4`.
#[derive(Clone, PartialEq, Eq)]
pub struct EstablishedSession {
    pub peer_sign_pub: HybridSignPublicKey,
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
    pub transcript_hash: [u8; 32],
}

impl Drop for EstablishedSession {
    fn drop(&mut self) {
        zeroize_slice(&mut self.tx_key);
        zeroize_slice(&mut self.rx_key);
    }
}

impl fmt::Debug for EstablishedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EstablishedSession")
            .field("transcript_hash", &self.transcript_hash)
            .field("keys", &"<redacted>")
            .finish()
    }
}

impl EstablishedSession {
    /// Verifies that the authenticated remote peer key holds a live [`DeviceDelegation`] under
    /// `identity_node` at `now_ms`.
    pub fn verify_peer_delegation(
        &self,
        delegation: &DeviceDelegation,
        identity_node: &IdentityNode,
        now_ms: u64,
    ) -> Result<(), MeshAuthError> {
        if delegation.device_sign_pub != self.peer_sign_pub {
            return Err(MeshAuthError::UnauthorizedIdentityDevice);
        }
        let active_pk = identity_node
            .active_device_sign_key(&delegation.device_key_id, now_ms)
            .map_err(|_| MeshAuthError::UnauthorizedIdentityDevice)?;
        if *active_pk != self.peer_sign_pub {
            return Err(MeshAuthError::UnauthorizedIdentityDevice);
        }
        Ok(())
    }

    /// Consumes this negotiated handshake result into a live [`Session`] governed by
    /// [`SessionRekeyPolicy::default`] with deterministic `75%..=90%` jittered soft-rekey
    /// seeded from `transcript_hash`.
    #[must_use]
    pub fn into_live_session(self, now: Instant) -> Session {
        self.into_live_session_with_policy(SessionRekeyPolicy::default(), now)
    }

    /// Consumes this negotiated handshake result into a live [`Session`] governed by `policy`
    /// with deterministic `75%..=90%` jittered soft-rekey seeded from `transcript_hash`.
    #[must_use]
    pub fn into_live_session_with_policy(
        self,
        policy: SessionRekeyPolicy,
        now: Instant,
    ) -> Session {
        let cipher = SessionCipher::new(self.transcript_hash, self.tx_key, self.rx_key);
        Session::new_with_jitter(cipher, policy, now, self.transcript_hash)
    }
}

fn compute_server_transcript(
    nonces: (&[u8; 32], &[u8; 32]),
    client_keys: (&HybridSignPublicKey, &HybridKemPublicKey),
    server_keys: (&HybridSignPublicKey, &HybridKemPublicKey),
    kem_ct_to_client: &HybridKemCiphertext,
) -> [u8; 32] {
    let (client_nonce, server_nonce) = nonces;
    let (client_sign_pub, client_kem_pub) = client_keys;
    let (server_sign_pub, server_kem_pub) = server_keys;
    let mut buf = Vec::with_capacity(
        32 + 64 + 2 * HYBRID_SIGN_PK_BYTES + 2 * HYBRID_KEM_PK_BYTES + HYBRID_KEM_CT_BYTES,
    );
    buf.extend_from_slice(b"interlinked.hv4.transcript.s1");
    buf.extend_from_slice(client_nonce);
    buf.extend_from_slice(server_nonce);
    buf.extend_from_slice(client_sign_pub.as_bytes());
    buf.extend_from_slice(client_kem_pub.as_bytes());
    buf.extend_from_slice(server_sign_pub.as_bytes());
    buf.extend_from_slice(server_kem_pub.as_bytes());
    buf.extend_from_slice(kem_ct_to_client.as_bytes());
    blake3_hash(&buf)
}

fn derive_directional_keys(
    ss_server_to_client: &[u8; 32],
    ss_client_to_server: &[u8; 32],
    server_transcript: &[u8; 32],
    kem_ct_to_server: &HybridKemCiphertext,
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut full_t = Vec::with_capacity(64 + HYBRID_KEM_CT_BYTES);
    full_t.extend_from_slice(b"interlinked.hv4.transcript.final");
    full_t.extend_from_slice(server_transcript);
    full_t.extend_from_slice(kem_ct_to_server.as_bytes());
    let transcript_hash = blake3_hash(&full_t);

    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(ss_server_to_client);
    ikm[32..64].copy_from_slice(ss_client_to_server);

    let mut okm = [0u8; 64];
    hkdf_sha256(
        &transcript_hash,
        &ikm,
        b"interlinked.hv4.aead_keys",
        &mut okm,
    );
    zeroize_slice(&mut ikm);

    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    c2s.copy_from_slice(&okm[0..32]);
    s2c.copy_from_slice(&okm[32..64]);
    zeroize_slice(&mut okm);
    (c2s, s2c, transcript_hash)
}

/// Initiator state machine for `HandshakePacketV4`.
pub struct InitiatorHandshake {
    local_kp: AgilePeerKeypair,
    client_nonce: [u8; 32],
}

impl InitiatorHandshake {
    /// Creates an initiator state from `local_kp` and 32-byte `client_nonce`.
    #[must_use]
    pub const fn new(local_kp: AgilePeerKeypair, client_nonce: [u8; 32]) -> Self {
        Self {
            local_kp,
            client_nonce,
        }
    }

    /// Builds an initial (or cookie-echoing) `ClientHello` wire packet.
    #[must_use]
    pub fn build_client_hello(
        &self,
        retry_cookie: Option<RetryCookie>,
        zero_padding_len: u16,
    ) -> Vec<u8> {
        let id = self.local_kp.identity();
        HandshakePacketV4::ClientHello {
            client_nonce: self.client_nonce,
            client_sign_pub: id.sign_pub.clone(),
            client_kem_pub: id.kem_pub.clone(),
            retry_cookie,
            zero_padding_len,
        }
        .encode()
    }

    /// Processes a `ServerResponse` wire packet, emitting `(client_auth_wire, EstablishedSession)`.
    pub fn handle_server_response(
        &self,
        wire: &[u8],
        eph_seed: &[u8; 32],
    ) -> Result<(Vec<u8>, EstablishedSession), MeshAuthError> {
        let HandshakePacketV4::ServerResponse {
            client_nonce,
            server_nonce,
            server_sign_pub,
            server_kem_pub,
            kem_ct_to_client,
            server_sig,
        } = HandshakePacketV4::decode(wire)?
        else {
            return Err(MeshAuthError::MalformedHandshakePacket(
                "expected ServerResponse",
            ));
        };

        if !ct_eq(&client_nonce, &self.client_nonce) {
            return Err(MeshAuthError::HandshakeAuthFailed);
        }

        let id = self.local_kp.identity();
        let s1_transcript = compute_server_transcript(
            (&self.client_nonce, &server_nonce),
            (&id.sign_pub, &id.kem_pub),
            (&server_sign_pub, &server_kem_pub),
            &kem_ct_to_client,
        );
        if !AgilePeerIdentity::verify_sig(
            &server_sign_pub,
            SERVER_SIG_DOMAIN,
            &s1_transcript,
            &server_sig,
        ) {
            return Err(MeshAuthError::HandshakeAuthFailed);
        }

        // FIPS 203 implicit-rejection-preserving decapsulation + reverse encapsulation
        let mut ss1 = self.local_kp.decapsulate(&kem_ct_to_client);
        let (kem_ct_to_server, mut ss2) = AgilePeerIdentity::encapsulate(&server_kem_pub, eph_seed);
        let (c2s_key, s2c_key, transcript_hash) =
            derive_directional_keys(&ss1, &ss2, &s1_transcript, &kem_ct_to_server);
        zeroize_slice(&mut ss1);
        zeroize_slice(&mut ss2);

        let sealed_confirm = chacha20_poly1305_seal(
            &c2s_key,
            &[0u8; 12],
            CLIENT_CONFIRM_AAD,
            CLIENT_CONFIRM_PLAIN,
        );
        let client_sig = self.local_kp.sign(CLIENT_SIG_DOMAIN, &transcript_hash);
        let auth_wire = HandshakePacketV4::ClientAuth {
            kem_ct_to_server,
            sealed_confirm,
            client_sig,
        }
        .encode();

        Ok((
            auth_wire,
            EstablishedSession {
                peer_sign_pub: server_sign_pub,
                tx_key: c2s_key,
                rx_key: s2c_key,
                transcript_hash,
            },
        ))
    }
}

/// Pending responder state allocated **only after** stateless [`RetryCookie`] validation passes.
pub struct PendingResponderState {
    local_kp: AgilePeerKeypair,
    peer_sign_pub: HybridSignPublicKey,
    s1_transcript: [u8; 32],
    ss1: [u8; 32],
}

impl Drop for PendingResponderState {
    fn drop(&mut self) {
        zeroize_slice(&mut self.ss1);
    }
}

/// Responder outcome upon receiving an inbound `ClientHello`.
#[derive(Debug)]
pub enum ResponderHelloStep {
    SendRetry(Vec<u8>),
    SendResponse {
        wire: Vec<u8>,
        pending: Box<PendingResponderState>,
    },
}

/// Responder step 1: records `wire.len()` in `budget`, enforces QUIC `3x` anti-amplification
/// **before** cookie validation, issues a stateless `ServerRetry` when no valid cookie is present,
/// and transitions to `ServerResponse` only after `RetryCookie::verify` succeeds.
pub fn responder_process_client_hello(
    local_kp: &AgilePeerKeypair,
    cookie_key: &[u8; 32],
    peer_endpoint: &[u8],
    slot_params: (u64, u64),
    server_secrets: (&[u8; 32], &[u8; 32]),
    budget: &mut AntiAmplificationGuard,
    wire: &[u8],
) -> Result<ResponderHelloStep, MeshAuthError> {
    budget.record_inbound(wire.len());
    let (now_slot, max_slot_skew) = slot_params;
    let (server_nonce, eph_seed) = server_secrets;

    let HandshakePacketV4::ClientHello {
        client_nonce,
        client_sign_pub,
        client_kem_pub,
        retry_cookie,
        ..
    } = HandshakePacketV4::decode(wire)?
    else {
        return Err(MeshAuthError::MalformedHandshakePacket(
            "expected ClientHello",
        ));
    };

    let cookie_valid = retry_cookie.is_some_and(|cookie| {
        cookie.verify(
            cookie_key,
            peer_endpoint,
            now_slot,
            max_slot_skew,
            &client_nonce,
        )
    });

    if !cookie_valid {
        let cookie = RetryCookie::issue(cookie_key, peer_endpoint, now_slot, &client_nonce);
        let retry_wire = HandshakePacketV4::ServerRetry {
            client_nonce,
            cookie,
        }
        .encode();
        budget.try_consume_outbound(retry_wire.len())?;
        return Ok(ResponderHelloStep::SendRetry(retry_wire));
    }

    budget.mark_validated();
    let (kem_ct_to_client, ss1) = AgilePeerIdentity::encapsulate(&client_kem_pub, eph_seed);
    let server_id = local_kp.identity();
    let s1_transcript = compute_server_transcript(
        (&client_nonce, server_nonce),
        (&client_sign_pub, &client_kem_pub),
        (&server_id.sign_pub, &server_id.kem_pub),
        &kem_ct_to_client,
    );
    let server_sig = local_kp.sign(SERVER_SIG_DOMAIN, &s1_transcript);
    let resp_wire = HandshakePacketV4::ServerResponse {
        client_nonce,
        server_nonce: *server_nonce,
        server_sign_pub: server_id.sign_pub.clone(),
        server_kem_pub: server_id.kem_pub.clone(),
        kem_ct_to_client,
        server_sig,
    }
    .encode();
    budget.try_consume_outbound(resp_wire.len())?;

    Ok(ResponderHelloStep::SendResponse {
        wire: resp_wire,
        pending: Box::new(PendingResponderState {
            local_kp: local_kp.clone(),
            peer_sign_pub: client_sign_pub,
            s1_transcript,
            ss1,
        }),
    })
}

impl fmt::Debug for PendingResponderState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingResponderState")
            .field("s1_transcript", &self.s1_transcript)
            .finish()
    }
}

impl PendingResponderState {
    /// Finalizes the responder side upon receiving `ClientAuth`, verifying both the dual PQ
    /// client signature and the AEAD key-confirmation tag (uniformly masking KEM tampering via
    /// FIPS 203 implicit rejection).
    pub fn finalize_client_auth(self, wire: &[u8]) -> Result<EstablishedSession, MeshAuthError> {
        let HandshakePacketV4::ClientAuth {
            kem_ct_to_server,
            sealed_confirm,
            client_sig,
        } = HandshakePacketV4::decode(wire)?
        else {
            return Err(MeshAuthError::MalformedHandshakePacket(
                "expected ClientAuth",
            ));
        };

        let mut ss2 = self.local_kp.decapsulate(&kem_ct_to_server);
        let (c2s_key, s2c_key, transcript_hash) =
            derive_directional_keys(&self.ss1, &ss2, &self.s1_transcript, &kem_ct_to_server);
        zeroize_slice(&mut ss2);

        let sig_ok = AgilePeerIdentity::verify_sig(
            &self.peer_sign_pub,
            CLIENT_SIG_DOMAIN,
            &transcript_hash,
            &client_sig,
        );
        let confirm_ok =
            chacha20_poly1305_open(&c2s_key, &[0u8; 12], CLIENT_CONFIRM_AAD, &sealed_confirm)
                .is_ok_and(|pt| ct_eq(&pt, CLIENT_CONFIRM_PLAIN));

        if !(sig_ok && confirm_ok) {
            return Err(MeshAuthError::HandshakeAuthFailed);
        }

        Ok(EstablishedSession {
            peer_sign_pub: self.peer_sign_pub.clone(),
            tx_key: s2c_key,
            rx_key: c2s_key,
            transcript_hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anti_amplification_3x_guard_blocks_excess_bytes_until_cookie_validated() {
        let mut budget = AntiAmplificationGuard::new();
        budget.record_inbound(20);
        assert_eq!(budget.remaining_allowance(), 60);
        assert!(budget.try_consume_outbound(60).is_ok());
        assert_eq!(
            budget.try_consume_outbound(1),
            Err(MeshAuthError::AmplificationBudgetExceeded {
                attempted_total: 61,
                max_allowed: 60,
            })
        );

        budget.mark_validated();
        assert!(budget.try_consume_outbound(10_000).is_ok());
    }

    #[test]
    fn full_handshake_v4_with_stateless_retry_cookie_and_mutual_pq_session_keys() {
        let client_kp = AgilePeerKeypair::from_seed(&[0x12u8; 32]);
        let server_kp = AgilePeerKeypair::from_seed(&[0x34u8; 32]);
        let cookie_key = [0x9au8; 32];
        let peer_ep = b"203.0.113.42:7376";

        let initiator = InitiatorHandshake::new(client_kp.clone(), [0x51u8; 32]);
        let mut server_budget = AntiAmplificationGuard::new();

        // Flight 1: Initial ClientHello without cookie -> Responder emits small stateless ServerRetry
        let hello1 = initiator.build_client_hello(None, 0);
        let step1 = responder_process_client_hello(
            &server_kp,
            &cookie_key,
            peer_ep,
            (100, 2),
            (&[0x61u8; 32], &[0x62u8; 32]),
            &mut server_budget,
            &hello1,
        )
        .unwrap();
        assert!(!server_budget.is_validated());
        let ResponderHelloStep::SendRetry(retry_wire) = step1 else {
            panic!("expected SendRetry before cookie validation");
        };
        assert!(retry_wire.len() <= hello1.len() * 3);

        let HandshakePacketV4::ServerRetry { cookie, .. } =
            HandshakePacketV4::decode(&retry_wire).unwrap()
        else {
            panic!("expected ServerRetry packet");
        };

        // Spoofed IP trying to replay cookie from a different endpoint gets another Retry, not Response!
        let hello_with_cookie = initiator.build_client_hello(Some(cookie), 0);
        let mut attacker_budget = AntiAmplificationGuard::new();
        let spoof_step = responder_process_client_hello(
            &server_kp,
            &cookie_key,
            b"198.51.100.99:9999",
            (100, 2),
            (&[0x61u8; 32], &[0x62u8; 32]),
            &mut attacker_budget,
            &hello_with_cookie,
        )
        .unwrap();
        assert!(matches!(spoof_step, ResponderHelloStep::SendRetry(_)));

        // Flight 2: Legitimate client echoes valid RetryCookie -> ServerResponse
        let step2 = responder_process_client_hello(
            &server_kp,
            &cookie_key,
            peer_ep,
            (101, 2),
            (&[0x61u8; 32], &[0x62u8; 32]),
            &mut server_budget,
            &hello_with_cookie,
        )
        .unwrap();
        assert!(server_budget.is_validated());
        let ResponderHelloStep::SendResponse {
            wire: resp_wire,
            pending,
        } = step2
        else {
            panic!("expected SendResponse after cookie validation");
        };

        // Flight 3 & 4: Client verifies ServerResponse, emits ClientAuth, both derive opposite tx/rx keys
        let (auth_wire, client_session) = initiator
            .handle_server_response(&resp_wire, &[0x71u8; 32])
            .unwrap();
        let server_session = pending.finalize_client_auth(&auth_wire).unwrap();

        assert_eq!(
            client_session.transcript_hash,
            server_session.transcript_hash
        );
        assert_eq!(client_session.tx_key, server_session.rx_key);
        assert_eq!(client_session.rx_key, server_session.tx_key);
        assert_ne!(client_session.tx_key, client_session.rx_key);
        assert_eq!(client_session.peer_sign_pub, server_kp.identity().sign_pub);
        assert_eq!(server_session.peer_sign_pub, client_kp.identity().sign_pub);

        let t0 = Instant::now();
        let mut client_live = client_session.into_live_session(t0);
        let mut server_live = server_session.into_live_session(t0);
        let c2s = client_live.seal(b"hello-server", t0).unwrap();
        assert_eq!(server_live.open(&c2s, t0).unwrap(), b"hello-server");
        let s2c = server_live.seal(b"hello-client", t0).unwrap();
        assert_eq!(client_live.open(&s2c, t0).unwrap(), b"hello-client");
    }
}
