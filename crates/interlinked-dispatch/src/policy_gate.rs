//! Curry-Howard capability typestate (`Authorized<P, Cap>`), fail-closed
//! `AgentGrantFlags`, and `PolicyGate` authorization entrypoints.

use std::fmt;
use std::marker::PhantomData;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use interlinked_core::config::RepoConfig;
use interlinked_model::FocusEpoch;
use interlinked_policy::{Decision, evaluate_command};

use crate::intent::Principal;

/// Capability marker permitting buffer text mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutateBufferCap;

/// Capability marker permitting `RNA` property mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutateRnaCap;

/// Capability marker permitting sandboxed command execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecuteCommandCap;

/// Capability marker permitting workspace/project and symbol-lease mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManageWorkspaceCap;

/// Capability marker permitting focus-epoch-checked clipboard transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardTransferCap;

/// Unforgeable Curry-Howard proof that `principal` has been authorized for `Cap`.
///
/// Because `_seal` is private to this module, external callers cannot forge an
/// [`Authorized`] token without passing through [`PolicyGate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized<P, Cap> {
    principal: P,
    _cap: PhantomData<Cap>,
    _seal: (),
}

impl<P, Cap> Authorized<P, Cap> {
    const fn seal(principal: P) -> Self {
        Self {
            principal,
            _cap: PhantomData,
            _seal: (),
        }
    }

    /// Returns a shared reference to the authorized principal.
    #[must_use]
    pub const fn principal(&self) -> &P {
        &self.principal
    }

    /// Consumes the authorization proof and returns the inner principal.
    #[must_use]
    pub fn into_principal(self) -> P {
        self.principal
    }
}

/// Fail-closed bitmask of explicit capability grants assigned to an agent/principal.
///
/// Defaults to [`AgentGrantFlags::NONE`] (`0`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AgentGrantFlags(pub u32);

impl AgentGrantFlags {
    pub const NONE: Self = Self(0);
    pub const READ_FS: Self = Self(1 << 0);
    pub const WRITE_FS: Self = Self(1 << 1);
    pub const SCREEN_CAPTURE: Self = Self(1 << 2);
    pub const SYNTHETIC_INPUT: Self = Self(1 << 3);
    pub const GUEST_EXEC: Self = Self(1 << 4);

    /// Returns the raw underlying `u32` bitmask.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` iff no grant bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` iff every bit in `required` is present in `self`.
    #[must_use]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Bitwise union of two grant masks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Bitwise intersection of two grant masks.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl BitOr for AgentGrantFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl BitOrAssign for AgentGrantFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for AgentGrantFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self {
        self.intersection(rhs)
    }
}

impl BitAndAssign for AgentGrantFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Failure modes returned by [`PolicyGate`] and the Ring-1 reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchError {
    PolicyDenied(String),
    RemoteOriginForbidden,
    InsufficientAutonomy { required: u8, actual: u8 },
    MissingGrant(u32),
    StaleFocusEpoch { expected: u64, current: u64 },
    InvalidIntent(String),
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyDenied(reason) => write!(f, "policy denied: {reason}"),
            Self::RemoteOriginForbidden => {
                f.write_str("remote peer origin is forbidden for hardware-local operation")
            }
            Self::InsufficientAutonomy { required, actual } => write!(
                f,
                "insufficient autonomy level: required {required}, actual {actual}"
            ),
            Self::MissingGrant(bits) => write!(f, "missing required grant bits: 0x{bits:x}"),
            Self::StaleFocusEpoch { expected, current } => write!(
                f,
                "stale focus epoch: expected {expected}, current {current}"
            ),
            Self::InvalidIntent(msg) => write!(f, "invalid intent: {msg}"),
        }
    }
}

impl std::error::Error for DispatchError {}

/// Stateless Ring-1 policy gate minting unforgeable [`Authorized`] capability tokens.
#[derive(Debug, Clone, Copy, Default)]
pub struct PolicyGate;

impl PolicyGate {
    /// Authorizes shell command execution after checking hardware-local origin,
    /// `GUEST_EXEC` grant presence, and [`interlinked_policy::evaluate_command`].
    pub fn authorize_command(
        &self,
        principal: Principal,
        cfg: &RepoConfig,
        cmd: &str,
    ) -> Result<Authorized<Principal, ExecuteCommandCap>, DispatchError> {
        if !principal.origin.is_hardware_local() {
            return Err(DispatchError::RemoteOriginForbidden);
        }
        if !principal.grants.contains(AgentGrantFlags::GUEST_EXEC) {
            return Err(DispatchError::MissingGrant(
                AgentGrantFlags::GUEST_EXEC.bits(),
            ));
        }
        let eval = evaluate_command(cfg, cmd);
        if eval.decision != Decision::Allow {
            return Err(DispatchError::PolicyDenied(eval.reason));
        }
        Ok(Authorized::seal(principal))
    }

    /// Authorizes a state mutation capability `Cap` after checking optional
    /// hardware-local origin and minimum autonomy level.
    pub fn authorize_mutation<Cap>(
        principal: Principal,
        min_autonomy: u8,
        require_hardware_local: bool,
    ) -> Result<Authorized<Principal, Cap>, DispatchError> {
        if require_hardware_local && !principal.origin.is_hardware_local() {
            return Err(DispatchError::RemoteOriginForbidden);
        }
        if principal.autonomy_level < min_autonomy {
            return Err(DispatchError::InsufficientAutonomy {
                required: min_autonomy,
                actual: principal.autonomy_level,
            });
        }
        Ok(Authorized::seal(principal))
    }

    /// Authorizes a state mutation capability `Cap` additionally requiring explicit
    /// `required_grants` bits on `principal`.
    pub fn authorize_mutation_with_grants<Cap>(
        principal: Principal,
        min_autonomy: u8,
        require_hardware_local: bool,
        required_grants: AgentGrantFlags,
    ) -> Result<Authorized<Principal, Cap>, DispatchError> {
        if !principal.grants.contains(required_grants) {
            return Err(DispatchError::MissingGrant(required_grants.bits()));
        }
        Self::authorize_mutation(principal, min_autonomy, require_hardware_local)
    }

    /// Authorizes a clipboard transfer iff the principal is hardware-local and
    /// `expected` matches the current [`FocusEpoch`] (preventing stale-epoch paste races).
    pub fn authorize_clipboard_transfer(
        principal: Principal,
        expected: FocusEpoch,
        current: FocusEpoch,
    ) -> Result<Authorized<Principal, ClipboardTransferCap>, DispatchError> {
        if !principal.origin.is_hardware_local() {
            return Err(DispatchError::RemoteOriginForbidden);
        }
        if !FocusEpoch::matches(expected, current) {
            return Err(DispatchError::StaleFocusEpoch {
                expected: expected.raw(),
                current: current.raw(),
            });
        }
        Ok(Authorized::seal(principal))
    }
}
