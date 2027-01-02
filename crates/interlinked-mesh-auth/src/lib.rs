//! Serverless `OpenPubkey` OAuth 2.1 `S256` PKCE binder, offline JWKS JWT verifier,
//! stateless `RetryCookie` (`blake3_keyed`), and QUIC `3x` anti-amplification PQ session auth.

#![forbid(unsafe_code)]

pub mod handshake;
pub mod jwt_crypto;
pub mod openpubkey;
pub mod retry_cookie;
pub mod session;
pub mod session_machine;

use std::fmt;

pub use handshake::{
    AntiAmplificationGuard, EstablishedSession, HandshakePacketV4, InitiatorHandshake,
    PendingResponderState, QUIC_AMPLIFICATION_FACTOR, ResponderHelloStep, RetryCookie,
    responder_process_client_hello,
};
pub use jwt_crypto::{EcP256JwkPublicKey, OidcJwkKey, RsaJwkPublicKey, parse_oidc_jwks_json};
pub use openpubkey::{
    JwtClaims, JwtHeader, LoopbackPkceError, LoopbackPkceListener, OfflineJwksKeyring,
    OpenPubkeyAttestation, ParsedJwt, PkceS256Pair, VerifiedOpkPrincipal, base64url_decode,
    base64url_encode, compute_opk_nonce, derive_pkce_s256, parse_jwt, salted_principal_commitment,
    verify_openpubkey_attestation, verify_pkce_s256,
};
pub use retry_cookie::{COOKIE_ROTATION_WINDOW, StatelessCookieGuard, compute_addr_cookie};
pub use session::{SESSION_REKEY_GRACE_MS, Session, SessionOpenError, SessionRekeyError};
pub use session_machine::{
    DEFAULT_BAN_DURATION_MS, DEFAULT_BAN_SCORE_THRESHOLD, DEFAULT_MAX_PENALTY_ENTRIES,
    DEFAULT_MAX_PREAUTH_ENTRIES, DEFAULT_REKEY_AGE_MS, DEFAULT_REKEY_PACKET_LIMIT,
    DEFAULT_SESSION_IDLE_TIMEOUT_MS, IpSubnetBucket, MAX_ESTABLISHED_SESSIONS,
    MAX_INBOUND_SESSIONS, MAX_INBOUND_SESSIONS_PER_SUBNET, MAX_OUTBOUND_SESSIONS_PER_SUBNET,
    MAX_PEER_SESSIONS_PER_SUBNET, MAX_SESSIONS_PER_IP, MisbehaviorVerdict,
    OUTBOUND_SESSION_RESERVE, PREAUTH_AMPLIFICATION, PREAUTH_ZERO_RECEIVE_COOKIE_MAX,
    PeerAdmissionConfig, PeerAdmissionTable, PeerAdmitError, PeerAdmitOutcome, PeerDirection,
    PreauthByteCount, PreauthSend, RekeyReason, SESSION_REPLAY_WINDOW_PACKETS, SessionGuardError,
    SessionNonceGuard, SessionRekeyPolicy, canonical_peer_addr, is_unicast_peer,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-mesh-auth"
}

/// Errors emitted by `OpenPubkey` OIDC attestation and `HandshakePacketV4` session negotiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshAuthError {
    InvalidBase64Url,
    InvalidPkceVerifier,
    PkceChallengeMismatch,
    MalformedJwt(&'static str),
    ForbiddenJwtAlgorithm,
    MissingJwtClaim(&'static str),
    JwtIssuerMismatch,
    JwtExpired {
        now_secs: u64,
        exp_secs: u64,
    },
    UnknownJwksKey,
    InvalidJwtSignature,
    OpkNonceMismatch,
    InvalidCicDeviceSignature,
    UnauthorizedIdentityDevice,
    AmplificationBudgetExceeded {
        attempted_total: u64,
        max_allowed: u64,
    },
    MalformedHandshakePacket(&'static str),
    HandshakeAuthFailed,
}

impl fmt::Display for MeshAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBase64Url => f.write_str("Invalid canonical Base64url encoding"),
            Self::InvalidPkceVerifier => {
                f.write_str("OAuth 2.1 PKCE verifier violates RFC 7636 charset or 43..=128 length")
            }
            Self::PkceChallengeMismatch => f.write_str("OAuth 2.1 S256 PKCE challenge mismatch"),
            Self::MalformedJwt(msg) => write!(f, "Malformed JWT: {msg}"),
            Self::ForbiddenJwtAlgorithm => f.write_str("JWT 'alg: none' is unconditionally denied"),
            Self::MissingJwtClaim(claim) => write!(f, "Missing required JWT claim: {claim}"),
            Self::JwtIssuerMismatch => f.write_str("JWT 'iss' does not match expected OIDC issuer"),
            Self::JwtExpired { now_secs, exp_secs } => {
                write!(f, "JWT expired at {now_secs}s (exp={exp_secs}s)")
            }
            Self::UnknownJwksKey => f.write_str("JWT 'kid' not found in offline JWKS keyring"),
            Self::InvalidJwtSignature => {
                f.write_str("Offline JWKS JWT signature verification failed")
            }
            Self::OpkNonceMismatch => {
                f.write_str("OpenPubkey JWT nonce does not match SHA3-256 device key commitment")
            }
            Self::InvalidCicDeviceSignature => {
                f.write_str("Invalid OpenPubkey CIC device proof-of-possession signature")
            }
            Self::UnauthorizedIdentityDevice => {
                f.write_str("Device public key is not authorized by sovereign IdentityNode")
            }
            Self::AmplificationBudgetExceeded {
                attempted_total,
                max_allowed,
            } => write!(
                f,
                "QUIC 3x anti-amplification budget exceeded: {attempted_total} B > {max_allowed} B"
            ),
            Self::MalformedHandshakePacket(msg) => write!(f, "Malformed HandshakePacketV4: {msg}"),
            Self::HandshakeAuthFailed => {
                f.write_str("HandshakePacketV4 post-quantum mutual authentication failed")
            }
        }
    }
}

impl std::error::Error for MeshAuthError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_id_and_error_display() {
        assert_eq!(crate_id(), "interlinked-mesh-auth");
        let err = MeshAuthError::AmplificationBudgetExceeded {
            attempted_total: 90,
            max_allowed: 60,
        };
        assert!(err.to_string().contains("3x"));
    }
}
