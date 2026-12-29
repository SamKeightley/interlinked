//! Post-quantum sovereign [`IdentityNode`], [`DeviceDelegation`], [`AgentGrant`],
//! [`PatchAttestation`], and [`CollabNode`] CRDT DAG.

#![forbid(unsafe_code)]

pub mod collab;
pub mod grant;

use std::fmt;

pub use collab::{CollabDag, CollabKind, CollabNode, HlcTimestamp};
pub use grant::{
    AgentGrant, AgentGrantSpec, DeviceDelegation, IdentityNode, MAX_AGENT_GRANT_TTL_MS,
    PatchAttestation, verify_patch_attestation, verify_patch_attestation_with_caps,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-identity"
}

/// Errors emitted during sovereign identity delegation, `AgentGrant` patch attestation, and
/// `CollabNode` CRDT verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    RootKeyMismatch,
    UnknownDeviceKey,
    DelegationRevoked,
    DelegationInvalidWindow {
        issued_at_ms: u64,
        expires_at_ms: u64,
    },
    DelegationExpired {
        now_ms: u64,
        expires_at_ms: u64,
    },
    StaleDelegationEpoch {
        provided: u64,
        current: u64,
    },
    InvalidDeviceDelegationSignature,
    GrantInvalidWindow {
        issued_at_ms: u64,
        expires_at_ms: u64,
    },
    GrantTtlExceeded {
        ttl_ms: u64,
        max_ttl_ms: u64,
    },
    GrantNotYetValid {
        now_ms: u64,
        issued_at_ms: u64,
    },
    GrantExpired {
        now_ms: u64,
        expires_at_ms: u64,
    },
    InvalidGrantDeviceSignature,
    InvalidPatchAgentSignature,
    UnauthorizedSymbolMutation(u128),
    FrozenWireMutationForbidden(u128),
    UnsafeInForbidUnsafeForbidden(u128),
    UnauthorizedCollabAuthor,
    CollabNodeIdMismatch,
    SelfParentCycle,
    InvalidCollabSignature,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootKeyMismatch => f.write_str("Delegation root key ID mismatch"),
            Self::UnknownDeviceKey => f.write_str("Device key ID is not registered"),
            Self::DelegationRevoked => f.write_str("Device delegation has been revoked"),
            Self::DelegationInvalidWindow {
                issued_at_ms,
                expires_at_ms,
            } => write!(
                f,
                "Invalid delegation window: issued_at={issued_at_ms} > expires_at={expires_at_ms}"
            ),
            Self::DelegationExpired {
                now_ms,
                expires_at_ms,
            } => write!(
                f,
                "Device delegation inactive at {now_ms} (expires_at={expires_at_ms})"
            ),
            Self::StaleDelegationEpoch { provided, current } => write!(
                f,
                "Delegation epoch {provided} must exceed current epoch {current}"
            ),
            Self::InvalidDeviceDelegationSignature => {
                f.write_str("Invalid root post-quantum signature on DeviceDelegation")
            }
            Self::GrantInvalidWindow {
                issued_at_ms,
                expires_at_ms,
            } => write!(
                f,
                "Invalid AgentGrant window: issued_at={issued_at_ms} > expires_at={expires_at_ms}"
            ),
            Self::GrantTtlExceeded { ttl_ms, max_ttl_ms } => write!(
                f,
                "AgentGrant TTL {ttl_ms} ms exceeds hard ceiling {max_ttl_ms} ms (30 min)"
            ),
            Self::GrantNotYetValid {
                now_ms,
                issued_at_ms,
            } => write!(
                f,
                "AgentGrant not yet valid at {now_ms} (issued_at={issued_at_ms})"
            ),
            Self::GrantExpired {
                now_ms,
                expires_at_ms,
            } => write!(
                f,
                "AgentGrant expired at {now_ms} (expires_at={expires_at_ms})"
            ),
            Self::InvalidGrantDeviceSignature => {
                f.write_str("Invalid device post-quantum signature on AgentGrant")
            }
            Self::InvalidPatchAgentSignature => {
                f.write_str("Invalid agent post-quantum signature on PatchAttestation")
            }
            Self::UnauthorizedSymbolMutation(sym) => {
                write!(
                    f,
                    "Mutated SymbolId(0x{sym:032x}) is outside AgentGrant write_set"
                )
            }
            Self::FrozenWireMutationForbidden(sym) => {
                write!(
                    f,
                    "DRG-02: AgentGrant forbids FROZEN_WIRE mutation on SymbolId(0x{sym:032x})"
                )
            }
            Self::UnsafeInForbidUnsafeForbidden(sym) => {
                write!(
                    f,
                    "DRG-02: FORBID_UNSAFE capability forbids introducing unsafe token on SymbolId(0x{sym:032x})"
                )
            }
            Self::UnauthorizedCollabAuthor => {
                f.write_str("OPS-03: CollabNode author key is not authorized")
            }
            Self::CollabNodeIdMismatch => f.write_str("CollabNode BLAKE3 content digest mismatch"),
            Self::SelfParentCycle => f.write_str("CollabNode cannot reference itself as a parent"),
            Self::InvalidCollabSignature => {
                f.write_str("OPS-03: Invalid offline post-quantum signature on CollabNode")
            }
        }
    }
}

impl std::error::Error for IdentityError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_id_and_error_display() {
        assert_eq!(crate_id(), "interlinked-identity");
        let err = IdentityError::FrozenWireMutationForbidden(7);
        assert!(err.to_string().contains("DRG-02"));
        let unsafe_err = IdentityError::UnsafeInForbidUnsafeForbidden(9);
        assert!(unsafe_err.to_string().contains("FORBID_UNSAFE"));
    }
}
