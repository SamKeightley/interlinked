//! Algebraic dispatch intents, principal identity/origin provenance, ingress codecs,
//! and post-commit effect envelopes.

use interlinked_identity::{IdentityError, IdentityNode};
use interlinked_model::{FocusEpoch, RnaPointer, RnaValue};

use crate::policy_gate::AgentGrantFlags;

/// Provenance of an incoming dispatch intent.
///
/// Hardware-local input originates directly from the local workstation's physical input
/// devices, whereas remote peer input arrives over a network or mesh transport and is
/// rejected for hardware-local-only operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InputOrigin {
    HardwareLocal,
    RemotePeer { peer_key_id: [u8; 32] },
}

impl InputOrigin {
    /// Returns `true` iff this input originated from local physical hardware.
    #[must_use]
    pub const fn is_hardware_local(self) -> bool {
        matches!(self, Self::HardwareLocal)
    }

    /// Returns `true` iff this input arrived from a remote peer.
    #[must_use]
    pub const fn is_remote(self) -> bool {
        matches!(self, Self::RemotePeer { .. })
    }
}

/// Authenticated actor submitting an [`Intent`] into the Ring-1 dispatcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Principal {
    pub key_id: [u8; 32],
    pub autonomy_level: u8,
    pub origin: InputOrigin,
    pub grants: AgentGrantFlags,
}

impl Principal {
    /// Constructs a [`Principal`] with explicit provenance and grant flags.
    #[must_use]
    pub const fn new(
        key_id: [u8; 32],
        autonomy_level: u8,
        origin: InputOrigin,
        grants: AgentGrantFlags,
    ) -> Self {
        Self {
            key_id,
            autonomy_level,
            origin,
            grants,
        }
    }

    /// Constructs a hardware-local [`Principal`].
    #[must_use]
    pub const fn local_hardware(
        key_id: [u8; 32],
        autonomy_level: u8,
        grants: AgentGrantFlags,
    ) -> Self {
        Self {
            key_id,
            autonomy_level,
            origin: InputOrigin::HardwareLocal,
            grants,
        }
    }

    /// Constructs a [`Principal`] only after verifying that `key_id` is currently
    /// authorized (root or active non-expired device delegation) in `node` at `now_ms`.
    pub fn from_verified_identity(
        node: &IdentityNode,
        key_id: [u8; 32],
        now_ms: u64,
        autonomy_level: u8,
        origin: InputOrigin,
        grants: AgentGrantFlags,
    ) -> Result<Self, IdentityError> {
        if node.revoked_device_keys.contains(&key_id) {
            return Err(IdentityError::DelegationRevoked);
        }
        if node.resolve_authorized_signer(&key_id, now_ms).is_none() {
            return Err(IdentityError::UnknownDeviceKey);
        }
        Ok(Self {
            key_id,
            autonomy_level,
            origin,
            grants,
        })
    }
}

/// Algebraic union of all Ring-1 user/agent dispatch intents.
#[derive(Debug, Clone, PartialEq)]
pub enum Intent {
    SetRnaProperty {
        pointer: RnaPointer,
        value: RnaValue,
    },
    UpsertBufferText {
        buffer_id: String,
        text: String,
    },
    SwitchProject {
        project_id: String,
    },
    RequestCommandExec {
        command: String,
    },
    AcquireSymbolLease {
        symbol: String,
    },
    ClipboardTransfer {
        expected_epoch: FocusEpoch,
        payload_bytes: usize,
    },
    NoOp,
}

/// Pure Ring-1 ingress codec translating a wire representation into an [`Intent`].
pub trait IngressCodec<Wire> {
    type Error;

    /// Decodes `wire` into a typed [`Intent`].
    fn decode(&self, wire: Wire) -> Result<Intent, Self::Error>;
}

/// Declarative post-commit side-effect envelope emitted by the Sans-I/O reducer.
///
/// The Ring-1 reducer never executes I/O directly; it emits [`EffectEnvelope`] values
/// for Ring-2/Ring-3 executors to run after the transaction commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectEnvelope {
    AfterCommitBroadcast { topic: String, payload_len: usize },
    AfterCommitReindex { epoch: u64 },
    ExecuteSandboxedCommand { command: String },
}
