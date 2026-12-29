//! `interlinked bridge` Pin-on-First-Success OAuth 2.0 callback lock and post-quantum
//! hybrid E2EE (`ML-KEM + X25519` + `ChaCha20-Poly1305`) sequence-cursored delta stream
//! (`SPECIFICATION.md` Section 6.3, Invariant `IDB-01`).

use std::collections::VecDeque;
use std::num::NonZeroU16;

use interlinked_crypto::{
    AgilePeerIdentity, AgilePeerKeypair, HybridKemCiphertext, blake3_keyed, chacha20_poly1305_open,
    chacha20_poly1305_seal, ct_eq, hkdf_sha256, zeroize_slice,
};

/// Canonical Google Gemini Web & Mobile Custom MCP Connector OAuth 2.0 redirect prefix.
pub const GOOGLE_GEMINI_MCP_REDIRECT_PREFIX: &str =
    "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-";

/// Default bounded capacity of the E2EE sequence-cursored delta replay ring.
pub const DEFAULT_BRIDGE_RING_CAPACITY: usize = 256;

const BRIDGE_AEAD_HKDF_SALT: &[u8] = b"interlinked.bridge.e2ee.salt.v1";
const BRIDGE_AEAD_FRAME_DOMAIN: &[u8] = b"interlinked.bridge.delta.aad.v1";
const DEFAULT_OAUTH_SEED: [u8; 32] = *b"IL-BRIDGE-OAUTH-PIN-DEFAULT-SEED";

/// Monotonic `(TurnSeq, PartSeq)` stream cursor (`AGT-01`).
pub type StreamCursor = (u64, u32);

/// Single-user **Pin-on-First-Success OAuth 2.0** `redirect_uri` lock (`IDB-01`).
///
/// Permits `https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-*` or an
/// RFC 8252 loopback callback (`127.0.0.1`, `localhost`, `[::1]`) upon the first verified PIN,
/// pins that exact `redirect_uri`, and rejects any subsequent diverging `redirect_uri`.
#[derive(Debug, Clone)]
pub struct BridgeOAuthPin {
    pinned_redirect_uri: Option<String>,
    auth_counter: u64,
    rejected_attempts: u64,
    code_secret: [u8; 32],
}

impl Default for BridgeOAuthPin {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for BridgeOAuthPin {
    fn drop(&mut self) {
        zeroize_slice(&mut self.code_secret);
    }
}

impl BridgeOAuthPin {
    /// Creates an unpinned [`BridgeOAuthPin`] guard.
    #[must_use]
    pub fn new() -> Self {
        Self::with_seed(DEFAULT_OAUTH_SEED)
    }

    /// Creates an unpinned [`BridgeOAuthPin`] guard with an explicit 32-byte code-minting seed.
    #[must_use]
    pub const fn with_seed(code_secret: [u8; 32]) -> Self {
        Self {
            pinned_redirect_uri: None,
            auth_counter: 0,
            rejected_attempts: 0,
            code_secret,
        }
    }

    /// Returns the currently pinned `redirect_uri`, if locked.
    #[must_use]
    pub fn pinned_redirect_uri(&self) -> Option<&str> {
        self.pinned_redirect_uri.as_deref()
    }

    /// Returns `true` once a valid PIN has permanently locked a `redirect_uri`.
    #[must_use]
    pub const fn is_pinned(&self) -> bool {
        self.pinned_redirect_uri.is_some()
    }

    /// Returns the total count of rejected `/authorize` callback attempts.
    #[must_use]
    pub const fn rejected_attempts(&self) -> u64 {
        self.rejected_attempts
    }

    /// Validates an OAuth 2.0 `/authorize` callback under Pin-on-First-Success rules (`IDB-01`).
    ///
    /// On success, pins `redirect_uri` (if not already pinned) and returns a fresh authorization
    /// code bound to `redirect_uri`.
    pub fn authorize_callback(
        &mut self,
        redirect_uri: &str,
        pin_verified: bool,
    ) -> Result<String, String> {
        if let Some(pinned) = &self.pinned_redirect_uri {
            if !ct_eq(pinned.as_bytes(), redirect_uri.as_bytes()) {
                self.rejected_attempts = self.rejected_attempts.saturating_add(1);
                return Err(
                    "IDB-01: OAuth callback redirect_uri diverges from pinned redirect_uri"
                        .to_string(),
                );
            }
            if !pin_verified {
                self.rejected_attempts = self.rejected_attempts.saturating_add(1);
                return Err("IDB-01: OAuth callback rejected due to unverified PIN".to_string());
            }
            return Ok(self.mint_authorization_code(redirect_uri));
        }

        if !is_allowed_initial_redirect_uri(redirect_uri) {
            self.rejected_attempts = self.rejected_attempts.saturating_add(1);
            return Err(format!(
                "IDB-01: untrusted initial OAuth redirect_uri '{redirect_uri}'"
            ));
        }
        if !pin_verified {
            self.rejected_attempts = self.rejected_attempts.saturating_add(1);
            return Err(
                "IDB-01: initial OAuth redirect_uri cannot be pinned without verified PIN"
                    .to_string(),
            );
        }

        self.pinned_redirect_uri = Some(redirect_uri.to_string());
        Ok(self.mint_authorization_code(redirect_uri))
    }

    fn mint_authorization_code(&mut self, redirect_uri: &str) -> String {
        self.auth_counter = self.auth_counter.saturating_add(1);
        let mut msg = Vec::with_capacity(16 + redirect_uri.len());
        msg.extend_from_slice(b"IL-OAUTH");
        msg.extend_from_slice(&self.auth_counter.to_le_bytes());
        msg.extend_from_slice(redirect_uri.as_bytes());
        let digest = blake3_keyed(&self.code_secret, &msg);
        format!("il_auth_{}", hex_encode(&digest[..16]))
    }
}

/// Checks whether `uri` is eligible to be pinned on first verified PIN (`IDB-01`).
#[must_use]
pub fn is_allowed_initial_redirect_uri(uri: &str) -> bool {
    if uri.is_empty() || has_disallowed_uri_chars(uri) {
        return false;
    }
    if let Some(connector_slug) = uri.strip_prefix(GOOGLE_GEMINI_MCP_REDIRECT_PREFIX) {
        return !connector_slug.is_empty()
            && connector_slug
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    }
    is_loopback_redirect_uri(uri)
}

fn has_disallowed_uri_chars(uri: &str) -> bool {
    uri.contains('#')
        || uri.contains('\\')
        || uri.contains("..")
        || uri
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn is_loopback_redirect_uri(uri: &str) -> bool {
    let Some(after_scheme) = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))
    else {
        return false;
    };
    let authority_end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let Some((host, port_opt)) = split_authority_host_port(authority) else {
        return false;
    };
    if let Some(port_str) = port_opt
        && port_str.parse::<NonZeroU16>().is_err()
    {
        return false;
    }
    host == "127.0.0.1"
        || host.eq_ignore_ascii_case("localhost")
        || host.eq_ignore_ascii_case("[::1]")
}

fn split_authority_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host = &authority[..=close];
        let rest = &authority[close + 1..];
        if rest.is_empty() {
            return Some((host, None));
        }
        let port = rest.strip_prefix(':')?;
        return Some((host, Some(port)));
    }
    match authority.split_once(':') {
        Some((host, port)) if !host.is_empty() && !port.contains(':') => Some((host, Some(port))),
        Some(_) => None,
        None => Some((authority, None)),
    }
}

/// Post-quantum hybrid KEM-encapsulated + `ChaCha20-Poly1305` AEAD-authenticated delta frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedDeltaFrame {
    pub cursor: StreamCursor,
    pub kem_ciphertext: HybridKemCiphertext,
    pub nonce: [u8; 12],
    pub ciphertext_and_tag: Vec<u8>,
}

/// Bounded E2EE (`AgilePeerIdentity::encapsulate` + `chacha20_poly1305_seal`) replay ring
/// indexed by strictly monotonic `(TurnSeq(u64), PartSeq(u32))` cursors (`IDB-01`, `AGT-01`).
pub struct BridgeDeltaStream {
    ring: VecDeque<EncryptedDeltaFrame>,
    capacity: usize,
    last_cursor: Option<StreamCursor>,
    peer_key_id: [u8; 32],
    kem_ciphertext: HybridKemCiphertext,
    aead_key: [u8; 32],
}

impl std::fmt::Debug for BridgeDeltaStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeDeltaStream")
            .field("buffered", &self.ring.len())
            .field("capacity", &self.capacity)
            .field("last_cursor", &self.last_cursor)
            .field("aead_key", &"<redacted>")
            .finish()
    }
}

impl Drop for BridgeDeltaStream {
    fn drop(&mut self) {
        zeroize_slice(&mut self.aead_key);
    }
}

impl BridgeDeltaStream {
    /// Encapsulates a fresh post-quantum hybrid session secret to `peer_identity` via
    /// [`AgilePeerIdentity::encapsulate`] and initializes a bounded replay ring.
    #[must_use]
    pub fn new(peer_identity: &AgilePeerIdentity, eph_seed: &[u8; 32], capacity: usize) -> Self {
        let cap = capacity.max(1);
        let (kem_ciphertext, mut shared_secret) =
            AgilePeerIdentity::encapsulate(&peer_identity.kem_pub, eph_seed);
        let aead_key = derive_bridge_aead_key(&shared_secret, &peer_identity.key_id);
        zeroize_slice(&mut shared_secret);

        Self {
            ring: VecDeque::with_capacity(cap),
            capacity: cap,
            last_cursor: None,
            peer_key_id: peer_identity.key_id,
            kem_ciphertext,
            aead_key,
        }
    }

    /// Returns the number of frames currently retained in the replay ring.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ring.len()
    }

    /// Returns `true` when the replay ring contains zero frames.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    /// Returns the maximum frame capacity of this replay ring.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the highest monotonic `(TurnSeq, PartSeq)` cursor appended so far.
    #[must_use]
    pub const fn latest_cursor(&self) -> Option<StreamCursor> {
        self.last_cursor
    }

    /// Returns the post-quantum hybrid KEM ciphertext encapsulating this stream's AEAD key.
    #[must_use]
    pub const fn kem_ciphertext(&self) -> &HybridKemCiphertext {
        &self.kem_ciphertext
    }

    /// Seals `plaintext_delta` at monotonic `(TurnSeq, PartSeq)` `cursor` using
    /// `ChaCha20-Poly1305` and appends the encrypted frame to the bounded replay ring.
    pub fn append_delta(
        &mut self,
        cursor: StreamCursor,
        plaintext_delta: &[u8],
    ) -> Result<EncryptedDeltaFrame, String> {
        if let Some(prev) = self.last_cursor
            && cursor <= prev
        {
            return Err(format!(
                "AGT-01: bridge delta cursor ({}, {}) must strictly advance past ({}, {})",
                cursor.0, cursor.1, prev.0, prev.1
            ));
        }

        let nonce = encode_cursor_nonce(cursor);
        let aad = build_frame_aad(&self.peer_key_id, &self.kem_ciphertext, cursor);
        let ciphertext_and_tag =
            chacha20_poly1305_seal(&self.aead_key, &nonce, &aad, plaintext_delta);
        let frame = EncryptedDeltaFrame {
            cursor,
            kem_ciphertext: self.kem_ciphertext,
            nonce,
            ciphertext_and_tag,
        };

        if self.ring.len() >= self.capacity {
            self.ring.pop_front();
        }
        self.ring.push_back(frame.clone());
        self.last_cursor = Some(cursor);
        Ok(frame)
    }

    /// Replays all retained encrypted frames strictly newer than `last_seen` (`cursor > last_seen`)
    /// in ascending `(TurnSeq, PartSeq)` order.
    #[must_use]
    pub fn replay_since_cursor(&self, last_seen: StreamCursor) -> Vec<EncryptedDeltaFrame> {
        self.ring
            .iter()
            .filter(|frame| frame.cursor > last_seen)
            .cloned()
            .collect()
    }

    /// Authenticates and decrypts `frame` against this stream's encapsulated session key,
    /// verifying KEM binding, deterministic cursor nonce, and Poly1305 tag in constant time.
    pub fn verify_encrypted_frame(&self, frame: &EncryptedDeltaFrame) -> Result<Vec<u8>, String> {
        if !ct_eq(&frame.kem_ciphertext.0, &self.kem_ciphertext.0) {
            return Err("IDB-01: frame KEM ciphertext does not match active stream".to_string());
        }
        let expected_nonce = encode_cursor_nonce(frame.cursor);
        if !ct_eq(&frame.nonce, &expected_nonce) {
            return Err(
                "IDB-01: frame nonce diverges from canonical (TurnSeq, PartSeq)".to_string(),
            );
        }
        let aad = build_frame_aad(&self.peer_key_id, &frame.kem_ciphertext, frame.cursor);
        chacha20_poly1305_open(
            &self.aead_key,
            &frame.nonce,
            &aad,
            &frame.ciphertext_and_tag,
        )
        .map_err(|err| format!("IDB-01: E2EE frame authentication failed: {err}"))
    }

    /// Recipient-side E2EE frame decapsulation and AEAD verification using `recipient_kp`
    /// (preserving branchless FIPS 203 implicit rejection on tampered KEM ciphertexts).
    pub fn open_frame_with_keypair(
        frame: &EncryptedDeltaFrame,
        recipient_kp: &AgilePeerKeypair,
    ) -> Result<Vec<u8>, String> {
        let expected_nonce = encode_cursor_nonce(frame.cursor);
        if !ct_eq(&frame.nonce, &expected_nonce) {
            return Err(
                "IDB-01: frame nonce diverges from canonical (TurnSeq, PartSeq)".to_string(),
            );
        }
        let mut shared_secret = recipient_kp.decapsulate(&frame.kem_ciphertext);
        let peer_key_id = recipient_kp.identity().key_id;
        let mut aead_key = derive_bridge_aead_key(&shared_secret, &peer_key_id);
        zeroize_slice(&mut shared_secret);

        let aad = build_frame_aad(&peer_key_id, &frame.kem_ciphertext, frame.cursor);
        let opened =
            chacha20_poly1305_open(&aead_key, &frame.nonce, &aad, &frame.ciphertext_and_tag)
                .map_err(|err| format!("IDB-01: E2EE recipient open failed: {err}"));
        zeroize_slice(&mut aead_key);
        opened
    }
}

fn derive_bridge_aead_key(shared_secret: &[u8; 32], peer_key_id: &[u8; 32]) -> [u8; 32] {
    let mut aead_key = [0u8; 32];
    hkdf_sha256(
        BRIDGE_AEAD_HKDF_SALT,
        shared_secret,
        peer_key_id,
        &mut aead_key,
    );
    aead_key
}

fn encode_cursor_nonce(cursor: StreamCursor) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..8].copy_from_slice(&cursor.0.to_le_bytes());
    nonce[8..12].copy_from_slice(&cursor.1.to_le_bytes());
    nonce
}

fn build_frame_aad(
    peer_key_id: &[u8; 32],
    kem_ct: &HybridKemCiphertext,
    cursor: StreamCursor,
) -> [u8; 139] {
    let mut aad = [0u8; 139];
    aad[0..31].copy_from_slice(BRIDGE_AEAD_FRAME_DOMAIN);
    aad[31..63].copy_from_slice(peer_key_id);
    aad[63..127].copy_from_slice(&kem_ct.0);
    aad[127..135].copy_from_slice(&cursor.0.to_le_bytes());
    aad[135..139].copy_from_slice(&cursor.1.to_le_bytes());
    aad
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn oauth_pin_on_first_success_locks_exact_redirect_and_rejects_divergence() {
        let mut pin = BridgeOAuthPin::with_seed([0x42u8; 32]);
        assert!(!pin.is_pinned());
        assert_eq!(pin.pinned_redirect_uri(), None);

        let gemini_uri_a =
            "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-alpha99";
        let gemini_uri_b =
            "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-bravo77";
        let loopback_uri = "http://127.0.0.1:8787/oauth/callback";

        // 1. Untrusted external redirect_uri rejected even with valid PIN
        assert!(
            pin.authorize_callback("https://evil.example/cb", true)
                .is_err()
        );
        assert!(!pin.is_pinned());

        // 2. Unverified PIN on valid URI rejected AND must NOT prematurely pin the URI!
        assert!(pin.authorize_callback(loopback_uri, false).is_err());
        assert!(!pin.is_pinned());

        // 3. First verified PIN pins exact Gemini connector redirect_uri
        let code1 = pin.authorize_callback(gemini_uri_a, true).unwrap();
        assert!(code1.starts_with("il_auth_"));
        assert!(pin.is_pinned());
        assert_eq!(pin.pinned_redirect_uri(), Some(gemini_uri_a));

        // 4. Subsequent request with the EXACT pinned redirect_uri + verified PIN succeeds
        let code2 = pin.authorize_callback(gemini_uri_a, true).unwrap();
        assert_ne!(
            code1, code2,
            "authorization codes must be single-use unique"
        );

        // 5. Any diverging redirect_uri (even another valid Gemini or loopback URI) is rejected!
        assert!(pin.authorize_callback(gemini_uri_b, true).is_err());
        assert!(pin.authorize_callback(loopback_uri, true).is_err());
        assert!(pin.authorize_callback(gemini_uri_a, false).is_err());
        assert_eq!(pin.rejected_attempts(), 5);
    }

    #[test]
    fn oauth_redirect_uri_allowlist_covers_loopback_and_blocks_spoofing() {
        assert!(is_allowed_initial_redirect_uri(
            "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-connector_1.2"
        ));
        assert!(is_allowed_initial_redirect_uri("http://127.0.0.1:51234/cb"));
        assert!(is_allowed_initial_redirect_uri(
            "http://localhost:8080/auth"
        ));
        assert!(is_allowed_initial_redirect_uri(
            "http://[::1]:8787/callback"
        ));

        // Empty wildcard suffix, HTTP downgrade, subdomain spoof, fragment, traversal, bad port
        assert!(!is_allowed_initial_redirect_uri(
            "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-"
        ));
        assert!(!is_allowed_initial_redirect_uri(
            "http://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc"
        ));
        assert!(!is_allowed_initial_redirect_uri(
            "http://localhost.attacker.example:8080/cb"
        ));
        assert!(!is_allowed_initial_redirect_uri(
            "http://127.0.0.1:8787/cb#frag"
        ));
        assert!(!is_allowed_initial_redirect_uri(
            "http://127.0.0.1:8787/../admin"
        ));
        assert!(!is_allowed_initial_redirect_uri("http://127.0.0.1:0/cb"));
        assert!(!is_allowed_initial_redirect_uri(
            "http://127.0.0.1:70000/cb"
        ));
    }

    #[test]
    fn e2ee_delta_stream_cursor_monotonicity_ring_eviction_and_tamper_rejection() {
        let recipient_kp = AgilePeerKeypair::from_seed(&[0x5au8; 32]);
        let mut stream = BridgeDeltaStream::new(recipient_kp.identity(), &[0x99u8; 32], 3);
        assert!(stream.is_empty());
        assert_eq!(stream.capacity(), 3);

        let f1 = stream.append_delta((1, 0), b"@architect plan v1").unwrap();
        let f2 = stream.append_delta((1, 1), b"@worker shard-a").unwrap();
        let f3 = stream
            .append_delta((2, 0), b"[ASSUMPTION] use strict")
            .unwrap();
        assert_eq!(stream.len(), 3);
        assert_eq!(stream.latest_cursor(), Some((2, 0)));

        // Non-monotonic or duplicate cursor rejected
        assert!(stream.append_delta((2, 0), b"dup").is_err());
        assert!(stream.append_delta((1, 9), b"stale").is_err());

        // Appending 4th frame evicts oldest (1, 0) from capacity-3 ring
        let f4 = stream.append_delta((2, 1), b"patch green").unwrap();
        assert_eq!(stream.len(), 3);

        let replay_all = stream.replay_since_cursor((0, 0));
        assert_eq!(
            replay_all.iter().map(|f| f.cursor).collect::<Vec<_>>(),
            vec![(1, 1), (2, 0), (2, 1)]
        );
        let replay_tail = stream.replay_since_cursor((1, 1));
        assert_eq!(replay_tail, vec![f3.clone(), f4.clone()]);

        // Both stream-side verify_encrypted_frame and recipient keypair decapsulate open cleanly
        assert_eq!(
            stream.verify_encrypted_frame(&f1).unwrap(),
            b"@architect plan v1"
        );
        assert_eq!(
            BridgeDeltaStream::open_frame_with_keypair(&f2, &recipient_kp).unwrap(),
            b"@worker shard-a"
        );
        assert_eq!(
            BridgeDeltaStream::open_frame_with_keypair(&f4, &recipient_kp).unwrap(),
            b"patch green"
        );

        // Tampering cursor, KEM ciphertext, nonce, or AEAD tag must fail authentication
        let mut cursor_tampered = f3.clone();
        cursor_tampered.cursor = (2, 9);
        assert!(stream.verify_encrypted_frame(&cursor_tampered).is_err());

        let mut kem_tampered = f3.clone();
        kem_tampered.kem_ciphertext.0[10] ^= 0x01;
        assert!(stream.verify_encrypted_frame(&kem_tampered).is_err());
        assert!(BridgeDeltaStream::open_frame_with_keypair(&kem_tampered, &recipient_kp).is_err());

        let mut ct_tampered = f3;
        ct_tampered.ciphertext_and_tag[0] ^= 0x80;
        assert!(stream.verify_encrypted_frame(&ct_tampered).is_err());
    }
}
