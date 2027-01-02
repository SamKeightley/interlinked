//! Pure Sans-I/O `DispatchState` reducer.
//!
//! Every mutating, command-execution, or clipboard entrypoint requires an unforgeable
//! [`Authorized<Principal, Cap>`] proof at compile time and returns deterministic
//! `(DispatchTx, Vec<EffectEnvelope>, NotifierMask)` outputs with zero I/O.

use std::collections::BTreeMap;

use interlinked_model::{FocusEpoch, NotifierMask, RnaPointer, RnaValue};

use crate::intent::{EffectEnvelope, Principal};
use crate::policy_gate::{
    Authorized, ClipboardTransferCap, DispatchError, ExecuteCommandCap, ManageWorkspaceCap,
    MutateBufferCap, MutateRnaCap,
};

/// Deterministic Ring-1 state snapshot managed by the Sans-I/O reducer.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DispatchState {
    pub epoch: u64,
    pub active_project: Option<String>,
    pub buffers: BTreeMap<String, String>,
    pub rna_props: BTreeMap<String, RnaValue>,
    pub leases: BTreeMap<String, [u8; 32]>,
    pub focus_epoch: FocusEpoch,
}

impl DispatchState {
    /// Creates an empty initial [`DispatchState`] at epoch `0`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn next_epoch(&mut self) -> u64 {
        self.epoch = self.epoch.saturating_add(1);
        self.epoch
    }
}

/// Receipt describing a single committed reducer transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchTx {
    pub epoch: u64,
    pub actor_key_id: [u8; 32],
    pub summary: String,
}

/// Capability-gated dispatch intent carrying the exact compile-time [`Authorized`]
/// proof required for each operation.
#[derive(Debug, Clone, PartialEq)]
pub enum AuthorizedIntent {
    SetRnaProperty {
        auth: Authorized<Principal, MutateRnaCap>,
        pointer: RnaPointer,
        value: RnaValue,
    },
    UpsertBufferText {
        auth: Authorized<Principal, MutateBufferCap>,
        buffer_id: String,
        text: String,
    },
    SwitchProject {
        auth: Authorized<Principal, ManageWorkspaceCap>,
        project_id: String,
    },
    RequestCommandExec {
        auth: Authorized<Principal, ExecuteCommandCap>,
        command: String,
    },
    AcquireSymbolLease {
        auth: Authorized<Principal, ManageWorkspaceCap>,
        symbol: String,
    },
    ClipboardTransfer {
        auth: Authorized<Principal, ClipboardTransferCap>,
        expected_epoch: FocusEpoch,
        payload_bytes: usize,
    },
    NoOp {
        principal: Principal,
    },
}

/// Pure Sans-I/O reducer entrypoint dispatching a capability-proven [`AuthorizedIntent`].
pub fn reduce_intent(
    state: &mut DispatchState,
    intent: AuthorizedIntent,
) -> Result<(DispatchTx, Vec<EffectEnvelope>, NotifierMask), DispatchError> {
    match intent {
        AuthorizedIntent::SetRnaProperty {
            auth,
            pointer,
            value,
        } => reduce_set_rna_property(state, &auth, pointer, value),
        AuthorizedIntent::UpsertBufferText {
            auth,
            buffer_id,
            text,
        } => reduce_upsert_buffer(state, &auth, buffer_id, text),
        AuthorizedIntent::SwitchProject { auth, project_id } => {
            reduce_switch_project(state, &auth, project_id)
        }
        AuthorizedIntent::RequestCommandExec { auth, command } => {
            reduce_command_exec(state, &auth, command)
        }
        AuthorizedIntent::AcquireSymbolLease { auth, symbol } => {
            reduce_acquire_lease(state, &auth, symbol)
        }
        AuthorizedIntent::ClipboardTransfer {
            auth,
            expected_epoch,
            payload_bytes,
        } => reduce_clipboard_transfer(state, &auth, expected_epoch, payload_bytes),
        AuthorizedIntent::NoOp { principal } => Ok((
            DispatchTx {
                epoch: state.epoch,
                actor_key_id: principal.key_id,
                summary: "noop".to_string(),
            },
            Vec::new(),
            NotifierMask::EMPTY,
        )),
    }
}

/// Applies an authorized `RNA` property mutation.
pub fn reduce_set_rna_property(
    state: &mut DispatchState,
    auth: &Authorized<Principal, MutateRnaCap>,
    pointer: RnaPointer,
    value: RnaValue,
) -> Result<(DispatchTx, Vec<EffectEnvelope>, NotifierMask), DispatchError> {
    if pointer.property.trim().is_empty() {
        return Err(DispatchError::InvalidIntent(
            "RNA property name must not be empty".to_string(),
        ));
    }
    let uri = pointer.to_uri();
    let mask = pointer.domain.default_notifier_mask();
    state.rna_props.insert(uri.clone(), value);
    let epoch = state.next_epoch();
    let tx = DispatchTx {
        epoch,
        actor_key_id: auth.principal().key_id,
        summary: format!("set_rna:{uri}"),
    };
    let effects = vec![EffectEnvelope::AfterCommitBroadcast {
        topic: uri,
        payload_len: 1,
    }];
    Ok((tx, effects, mask))
}

/// Applies an authorized buffer text upsert.
pub fn reduce_upsert_buffer(
    state: &mut DispatchState,
    auth: &Authorized<Principal, MutateBufferCap>,
    buffer_id: String,
    text: String,
) -> Result<(DispatchTx, Vec<EffectEnvelope>, NotifierMask), DispatchError> {
    if buffer_id.trim().is_empty() {
        return Err(DispatchError::InvalidIntent(
            "buffer_id must not be empty".to_string(),
        ));
    }
    let payload_len = text.len();
    state.buffers.insert(buffer_id.clone(), text);
    let epoch = state.next_epoch();
    let tx = DispatchTx {
        epoch,
        actor_key_id: auth.principal().key_id,
        summary: format!("upsert_buffer:{buffer_id}"),
    };
    let effects = vec![EffectEnvelope::AfterCommitBroadcast {
        topic: format!("buffer:{buffer_id}"),
        payload_len,
    }];
    Ok((tx, effects, NotifierMask::ND_BUFFER))
}

/// Applies an authorized workspace project switch, advancing `focus_epoch`.
pub fn reduce_switch_project(
    state: &mut DispatchState,
    auth: &Authorized<Principal, ManageWorkspaceCap>,
    project_id: String,
) -> Result<(DispatchTx, Vec<EffectEnvelope>, NotifierMask), DispatchError> {
    if project_id.trim().is_empty() {
        return Err(DispatchError::InvalidIntent(
            "project_id must not be empty".to_string(),
        ));
    }
    state.active_project = Some(project_id.clone());
    state.focus_epoch.next();
    let epoch = state.next_epoch();
    let tx = DispatchTx {
        epoch,
        actor_key_id: auth.principal().key_id,
        summary: format!("switch_project:{project_id}"),
    };
    let effects = vec![EffectEnvelope::AfterCommitReindex { epoch }];
    Ok((tx, effects, NotifierMask::ND_WORKSPACE))
}

/// Records an authorized command execution request and emits an executor envelope.
pub fn reduce_command_exec(
    state: &mut DispatchState,
    auth: &Authorized<Principal, ExecuteCommandCap>,
    command: String,
) -> Result<(DispatchTx, Vec<EffectEnvelope>, NotifierMask), DispatchError> {
    if command.trim().is_empty() {
        return Err(DispatchError::InvalidIntent(
            "command must not be empty".to_string(),
        ));
    }
    let epoch = state.next_epoch();
    let tx = DispatchTx {
        epoch,
        actor_key_id: auth.principal().key_id,
        summary: format!("exec:{command}"),
    };
    let effects = vec![EffectEnvelope::ExecuteSandboxedCommand { command }];
    Ok((tx, effects, NotifierMask::ND_TERMINAL))
}

/// Acquires an exclusive symbol lease for `auth.principal().key_id`.
pub fn reduce_acquire_lease(
    state: &mut DispatchState,
    auth: &Authorized<Principal, ManageWorkspaceCap>,
    symbol: String,
) -> Result<(DispatchTx, Vec<EffectEnvelope>, NotifierMask), DispatchError> {
    if symbol.trim().is_empty() {
        return Err(DispatchError::InvalidIntent(
            "symbol must not be empty".to_string(),
        ));
    }
    let actor = auth.principal().key_id;
    if let Some(holder) = state.leases.get(&symbol)
        && *holder != actor
    {
        return Err(DispatchError::PolicyDenied(format!(
            "symbol '{symbol}' is already leased by another principal"
        )));
    }
    state.leases.insert(symbol.clone(), actor);
    let epoch = state.next_epoch();
    let tx = DispatchTx {
        epoch,
        actor_key_id: actor,
        summary: format!("lease:{symbol}"),
    };
    let effects = vec![EffectEnvelope::AfterCommitBroadcast {
        topic: format!("lease:{symbol}"),
        payload_len: 32,
    }];
    Ok((tx, effects, NotifierMask::ND_AGENT))
}

/// Commits an authorized clipboard transfer after defense-in-depth `FocusEpoch` verification.
pub fn reduce_clipboard_transfer(
    state: &mut DispatchState,
    auth: &Authorized<Principal, ClipboardTransferCap>,
    expected_epoch: FocusEpoch,
    payload_bytes: usize,
) -> Result<(DispatchTx, Vec<EffectEnvelope>, NotifierMask), DispatchError> {
    if !FocusEpoch::matches(expected_epoch, state.focus_epoch) {
        return Err(DispatchError::StaleFocusEpoch {
            expected: expected_epoch.raw(),
            current: state.focus_epoch.raw(),
        });
    }
    let epoch = state.next_epoch();
    let tx = DispatchTx {
        epoch,
        actor_key_id: auth.principal().key_id,
        summary: format!("clipboard:{payload_bytes}B"),
    };
    let effects = vec![EffectEnvelope::AfterCommitBroadcast {
        topic: "clipboard".to_string(),
        payload_len: payload_bytes,
    }];
    Ok((tx, effects, NotifierMask::ND_BUFFER))
}
