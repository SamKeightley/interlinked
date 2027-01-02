//! Ring-2 GUI bridge unifying `interlinked-dispatch` (Curry-Howard [`PolicyGate`],
//! deterministic [`DispatchState`] reducer, 4-tier [`ShortcutResolver`], W27 privacy-hardened
//! [`ImeResetBarrier`]/[`ImeQuerySnapshot`], and bounded [`DispatchMailbox`]) with
//! `interlinked-model` ([`FocusEpoch`], [`NotifierMask`]) for [`crate::WorkstationApp`].

#![forbid(unsafe_code)]

use interlinked_core::config::RepoConfig;
use interlinked_dispatch::{
    AgentGrantFlags, AuthorizedIntent, DeliveryMode, DispatchError, DispatchMailbox, DispatchState,
    DispatchTx, EffectEnvelope, ImeQuerySnapshot, ImeResetBarrier, Intent, KeyChord, MailboxFull,
    Modifiers, MutateBufferCap, PolicyGate, Principal, ShortcutMatch, ShortcutResolver,
    ShortcutScope, reduce_intent,
};
use interlinked_model::{FocusEpoch, NotifierMask};

const DEFAULT_MAILBOX_CAPACITY: usize = 256;
const DEFAULT_LOCAL_AUTONOMY_LEVEL: u8 = 3;
const DEFAULT_LOCAL_BUFFER_MIN_AUTONOMY: u8 = 1;
const DEFAULT_REMOTE_BUFFER_MIN_AUTONOMY: u8 = 2;

/// Workstation-level MV/Dispatch bridge owned by [`crate::WorkstationApp`].
///
/// Couples capability-gated Ring-1 [`DispatchState`] mutations, [`FocusEpoch`]-checked
/// clipboard transfers, W27 password-safe IME snapshots, and non-Latin fallback shortcut
/// resolution with zero cross-Space coupling.
#[derive(Debug)]
pub struct WorkstationDispatchBridge {
    state: DispatchState,
    gate: PolicyGate,
    shortcuts: ShortcutResolver,
    scoped_shortcuts: [ShortcutResolver; 4],
    ime_barrier: ImeResetBarrier,
    mailbox: DispatchMailbox<Intent>,
    local_principal: Principal,
    focus_epoch: FocusEpoch,
}

impl WorkstationDispatchBridge {
    /// Creates a new [`WorkstationDispatchBridge`] for a hardware-local workstation identity
    /// and seeds default workstation shortcuts (`Ctrl+C`, `Ctrl+V`, `Ctrl+S`, `Ctrl+X`,
    /// `Ctrl+Z`, `Ctrl+Y`, `Ctrl+Shift+Z`) with Latin layout fallbacks.
    #[must_use]
    pub fn new(local_key_id: [u8; 32]) -> Self {
        let local_grants =
            AgentGrantFlags::READ_FS | AgentGrantFlags::WRITE_FS | AgentGrantFlags::GUEST_EXEC;
        let mut bridge = Self {
            state: DispatchState::new(),
            gate: PolicyGate,
            shortcuts: ShortcutResolver::new(),
            scoped_shortcuts: [
                ShortcutResolver::new(),
                ShortcutResolver::new(),
                ShortcutResolver::new(),
                ShortcutResolver::new(),
            ],
            ime_barrier: ImeResetBarrier::ZERO,
            mailbox: DispatchMailbox::new(DEFAULT_MAILBOX_CAPACITY, DeliveryMode::Queued),
            local_principal: Principal::local_hardware(
                local_key_id,
                DEFAULT_LOCAL_AUTONOMY_LEVEL,
                local_grants,
            ),
            focus_epoch: FocusEpoch::ZERO,
        };
        bridge.seed_default_shortcuts();
        bridge
    }

    fn seed_default_shortcuts(&mut self) {
        let defaults: [(Modifiers, char, &str); 7] = [
            (Modifiers::CTRL, 'c', "edit.copy"),
            (Modifiers::CTRL, 'v', "edit.paste"),
            (Modifiers::CTRL, 's', "file.save"),
            (Modifiers::CTRL, 'x', "edit.cut"),
            (Modifiers::CTRL, 'z', "edit.undo"),
            (Modifiers::CTRL, 'y', "edit.redo"),
            (Modifiers::CTRL | Modifiers::SHIFT, 'z', "edit.redo"),
        ];
        for (mods, key, command_id) in defaults {
            self.register_shortcut(
                ShortcutScope::Global,
                vec![KeyChord::with_latin_fallback(mods, key, key)],
                command_id,
            );
        }
    }

    /// Registers an additional shortcut chord sequence at `scope`.
    pub fn register_shortcut(
        &mut self,
        scope: ShortcutScope,
        sequence: Vec<KeyChord>,
        command_id: impl Into<String>,
    ) {
        let cmd = command_id.into();
        self.scoped_shortcuts[scope as usize].register(scope, sequence.clone(), cmd.clone());
        self.shortcuts.register(scope, sequence, cmd);
    }

    /// Returns the active [`FocusEpoch`] tracked by this workstation.
    #[must_use]
    pub const fn focus_epoch(&self) -> FocusEpoch {
        self.focus_epoch
    }

    /// Returns the current [`ImeResetBarrier`] sequence fence.
    #[must_use]
    pub const fn ime_barrier(&self) -> ImeResetBarrier {
        self.ime_barrier
    }

    /// Returns the hardware-local [`Principal`] bound to this workstation bridge.
    #[must_use]
    pub const fn local_principal(&self) -> Principal {
        self.local_principal
    }

    /// Advances both [`FocusEpoch`] and [`ImeResetBarrier`] whenever the active Space or
    /// focused area changes so stale queued pastes and stale IME commits are rejected.
    pub fn on_focus_area_changed(&mut self) -> FocusEpoch {
        let next = self.focus_epoch.next();
        self.state.focus_epoch = next;
        let _ = self.ime_barrier.advance();
        next
    }

    /// Enqueues a Ring-1 [`Intent`] into the bounded dispatch mailbox.
    pub fn enqueue_intent(&mut self, intent: Intent) -> Result<(), MailboxFull<Intent>> {
        self.mailbox.send(intent)
    }

    /// Drains all queued [`Intent`]s from the bounded dispatch mailbox in FIFO order.
    pub fn drain_mailbox(&mut self) -> Vec<Intent> {
        let mut drained = Vec::with_capacity(self.mailbox.len());
        let _ = self.mailbox.drain_into(&mut drained);
        drained
    }

    /// Authorizes and commits a hardware-local buffer text upsert through [`PolicyGate`].
    pub fn dispatch_local_buffer_upsert(
        &mut self,
        buffer_id: String,
        text: String,
    ) -> Result<(DispatchTx, Vec<EffectEnvelope>, NotifierMask), DispatchError> {
        let auth = PolicyGate::authorize_mutation_with_grants::<MutateBufferCap>(
            self.local_principal,
            DEFAULT_LOCAL_BUFFER_MIN_AUTONOMY,
            true,
            AgentGrantFlags::WRITE_FS,
        )?;
        reduce_intent(
            &mut self.state,
            AuthorizedIntent::UpsertBufferText {
                auth,
                buffer_id,
                text,
            },
        )
    }

    /// Authorizes and commits a remote-peer buffer text upsert requiring `WRITE_FS` and
    /// autonomy level `>= 2`.
    pub fn dispatch_remote_buffer_upsert(
        &mut self,
        remote: Principal,
        buffer_id: String,
        text: String,
    ) -> Result<(DispatchTx, Vec<EffectEnvelope>, NotifierMask), DispatchError> {
        let auth = PolicyGate::authorize_mutation_with_grants::<MutateBufferCap>(
            remote,
            DEFAULT_REMOTE_BUFFER_MIN_AUTONOMY,
            false,
            AgentGrantFlags::WRITE_FS,
        )?;
        reduce_intent(
            &mut self.state,
            AuthorizedIntent::UpsertBufferText {
                auth,
                buffer_id,
                text,
            },
        )
    }

    /// Authorizes and records a sandboxed command execution request via [`PolicyGate`].
    ///
    /// Rejects non-hardware-local origins (`RemoteOriginForbidden`), principals lacking
    /// `GUEST_EXEC` (`MissingGrant`), and commands blocked by `cfg` (`PolicyDenied`).
    pub fn dispatch_command_exec(
        &mut self,
        principal: Principal,
        cfg: &RepoConfig,
        command: String,
    ) -> Result<(DispatchTx, Vec<EffectEnvelope>, NotifierMask), DispatchError> {
        let auth = self.gate.authorize_command(principal, cfg, &command)?;
        reduce_intent(
            &mut self.state,
            AuthorizedIntent::RequestCommandExec { auth, command },
        )
    }

    /// Authorizes and commits a hardware-local clipboard transfer iff `expected_epoch`
    /// matches the current [`FocusEpoch`].
    pub fn dispatch_clipboard_transfer(
        &mut self,
        expected_epoch: FocusEpoch,
        payload_bytes: usize,
    ) -> Result<(DispatchTx, Vec<EffectEnvelope>, NotifierMask), DispatchError> {
        self.dispatch_clipboard_transfer_as(self.local_principal, expected_epoch, payload_bytes)
    }

    /// Authorizes and commits a clipboard transfer for an explicit `principal`, blocking
    /// remote peers (`RemoteOriginForbidden`) and stale epochs (`StaleFocusEpoch`).
    pub fn dispatch_clipboard_transfer_as(
        &mut self,
        principal: Principal,
        expected_epoch: FocusEpoch,
        payload_bytes: usize,
    ) -> Result<(DispatchTx, Vec<EffectEnvelope>, NotifierMask), DispatchError> {
        let auth =
            PolicyGate::authorize_clipboard_transfer(principal, expected_epoch, self.focus_epoch)?;
        reduce_intent(
            &mut self.state,
            AuthorizedIntent::ClipboardTransfer {
                auth,
                expected_epoch,
                payload_bytes,
            },
        )
    }

    /// Builds a W27 privacy-hardened [`ImeQuerySnapshot`].
    ///
    /// When `password_mode` is `true`, `password_suppress_surrounding` is set, surrounding
    /// text is cleared, and cursor/anchor offsets are clamped to `0`.
    #[must_use]
    pub fn build_ime_snapshot(
        &self,
        cursor_rect_px: [i32; 4],
        surrounding_text: String,
        cursor_byte: usize,
        anchor_byte: usize,
        password_mode: bool,
    ) -> ImeQuerySnapshot {
        ImeQuerySnapshot {
            cursor_rect_px,
            surrounding_text: if password_mode {
                String::new()
            } else {
                surrounding_text
            },
            cursor_byte: if password_mode { 0 } else { cursor_byte },
            anchor_byte: if password_mode { 0 } else { anchor_byte },
            hints: u32::from(password_mode),
            locale: "en-US".to_owned(),
            password_suppress_surrounding: password_mode,
        }
    }

    /// Resolves `chords` starting at `scope` and falling back through broader scopes up to
    /// [`ShortcutScope::Global`], honoring non-Latin `first_latin_fallback`.
    #[must_use]
    pub fn resolve_shortcut(&self, scope: ShortcutScope, chords: &[KeyChord]) -> ShortcutMatch {
        if scope == ShortcutScope::Widget {
            return self.shortcuts.resolve(chords);
        }
        for candidate in ShortcutScope::PRECEDENCE {
            if candidate < scope {
                continue;
            }
            let outcome = self.scoped_shortcuts[candidate as usize].resolve(chords);
            if outcome != ShortcutMatch::None {
                return outcome;
            }
        }
        ShortcutMatch::None
    }

    /// Returns a read-only view of the Ring-1 [`DispatchState`].
    #[must_use]
    pub const fn state(&self) -> &DispatchState {
        &self.state
    }

    /// Returns a read-only view of the underlying [`ShortcutResolver`].
    #[must_use]
    pub const fn shortcuts(&self) -> &ShortcutResolver {
        &self.shortcuts
    }
}

#[cfg(test)]
mod tests {
    use interlinked_core::config::{AutonomyLevel, RepoConfig};
    use interlinked_dispatch::InputOrigin;

    use super::*;

    fn remote_peer(autonomy_level: u8, grants: AgentGrantFlags) -> Principal {
        Principal::new(
            [0x55; 32],
            autonomy_level,
            InputOrigin::RemotePeer {
                peer_key_id: [0xAA; 32],
            },
            grants,
        )
    }

    #[test]
    fn focus_epoch_advances_on_area_change_and_rejects_stale_clipboard() -> Result<(), DispatchError>
    {
        let mut bridge = WorkstationDispatchBridge::new([0x11; 32]);
        let initial_epoch = bridge.focus_epoch();
        assert_eq!(initial_epoch, FocusEpoch::ZERO);
        assert!(bridge.ime_barrier().accepts(0));

        let (_, _, mask) = bridge.dispatch_clipboard_transfer(initial_epoch, 64)?;
        assert_eq!(mask, NotifierMask::ND_BUFFER);

        let next_epoch = bridge.on_focus_area_changed();
        assert_eq!(next_epoch, FocusEpoch::new(1));
        assert_eq!(bridge.state().focus_epoch, next_epoch);
        assert!(!bridge.ime_barrier().accepts(0));
        assert!(bridge.ime_barrier().accepts(1));

        let stale = bridge.dispatch_clipboard_transfer(initial_epoch, 64);
        assert_eq!(
            stale,
            Err(DispatchError::StaleFocusEpoch {
                expected: initial_epoch.raw(),
                current: next_epoch.raw(),
            })
        );

        let (tx, _, _) = bridge.dispatch_clipboard_transfer(next_epoch, 128)?;
        assert_eq!(tx.epoch, 2);
        Ok(())
    }

    #[test]
    fn policy_gate_blocks_remote_hardware_local_ops_and_allows_authorized_mutations()
    -> Result<(), DispatchError> {
        let mut bridge = WorkstationDispatchBridge::new([0x22; 32]);
        let cfg = RepoConfig {
            level: AutonomyLevel::L2Standard,
            allow: vec!["cargo".to_owned()],
            ..RepoConfig::default()
        };

        let remote_ok = remote_peer(3, AgentGrantFlags::WRITE_FS | AgentGrantFlags::GUEST_EXEC);
        assert_eq!(
            bridge.dispatch_command_exec(remote_ok, &cfg, "cargo test".to_owned()),
            Err(DispatchError::RemoteOriginForbidden)
        );
        assert_eq!(
            bridge.dispatch_clipboard_transfer_as(remote_ok, bridge.focus_epoch(), 32),
            Err(DispatchError::RemoteOriginForbidden)
        );

        let (remote_tx, _, remote_mask) = bridge.dispatch_remote_buffer_upsert(
            remote_ok,
            "src/remote.rs".to_owned(),
            "pub fn ok() {}\n".to_owned(),
        )?;
        assert_eq!(remote_tx.epoch, 1);
        assert_eq!(remote_mask, NotifierMask::ND_BUFFER);
        assert_eq!(
            bridge
                .state()
                .buffers
                .get("src/remote.rs")
                .map(String::as_str),
            Some("pub fn ok() {}\n")
        );

        let remote_no_grant = remote_peer(3, AgentGrantFlags::NONE);
        assert_eq!(
            bridge.dispatch_remote_buffer_upsert(
                remote_no_grant,
                "src/denied.rs".to_owned(),
                "denied".to_owned(),
            ),
            Err(DispatchError::MissingGrant(
                AgentGrantFlags::WRITE_FS.bits()
            ))
        );

        let local = bridge.local_principal();
        let (cmd_tx, effects, cmd_mask) =
            bridge.dispatch_command_exec(local, &cfg, "cargo test".to_owned())?;
        assert_eq!(cmd_tx.epoch, 2);
        assert_eq!(cmd_mask, NotifierMask::ND_TERMINAL);
        assert_eq!(
            effects,
            vec![EffectEnvelope::ExecuteSandboxedCommand {
                command: "cargo test".to_owned(),
            }]
        );
        Ok(())
    }

    #[test]
    fn w27_ime_password_suppression_and_non_latin_shortcut_fallback() {
        let mut bridge = WorkstationDispatchBridge::new([0x33; 32]);

        let secret = bridge.build_ime_snapshot(
            [12, 24, 2, 18],
            "super-secret-passphrase".to_owned(),
            23,
            23,
            true,
        );
        assert!(secret.password_suppress_surrounding);
        assert_eq!(secret.sanitized_surrounding_text(), "");
        assert_eq!(secret.sanitized_cursor_and_anchor(), (0, 0));

        let plain =
            bridge.build_ime_snapshot([12, 24, 2, 18], "let x = 1;".to_owned(), 5, 5, false);
        assert!(!plain.password_suppress_surrounding);
        assert_eq!(plain.sanitized_surrounding_text(), "let x = 1;");
        assert_eq!(plain.sanitized_cursor_and_anchor(), (5, 5));

        let cyrillic_copy = KeyChord::with_latin_fallback(Modifiers::CTRL, '\u{0441}', 'c');
        let cyrillic_paste = KeyChord::with_latin_fallback(Modifiers::CTRL, '\u{043C}', 'v');
        let cyrillic_save = KeyChord::with_latin_fallback(Modifiers::CTRL, '\u{044B}', 's');

        assert_eq!(
            bridge.resolve_shortcut(ShortcutScope::Global, &[cyrillic_copy]),
            ShortcutMatch::Exact("edit.copy".to_owned())
        );
        assert_eq!(
            bridge.resolve_shortcut(ShortcutScope::Window, &[cyrillic_paste]),
            ShortcutMatch::Exact("edit.paste".to_owned())
        );
        assert_eq!(
            bridge.resolve_shortcut(ShortcutScope::Widget, &[cyrillic_save]),
            ShortcutMatch::Exact("file.save".to_owned())
        );

        bridge.register_shortcut(
            ShortcutScope::Widget,
            vec![KeyChord::with_latin_fallback(Modifiers::CTRL, 'c', 'c')],
            "terminal.interrupt",
        );
        assert_eq!(
            bridge.resolve_shortcut(ShortcutScope::Widget, &[cyrillic_copy]),
            ShortcutMatch::Exact("terminal.interrupt".to_owned())
        );
        assert_eq!(
            bridge.resolve_shortcut(ShortcutScope::Global, &[cyrillic_copy]),
            ShortcutMatch::Exact("edit.copy".to_owned())
        );
    }

    #[test]
    fn mailbox_and_local_buffer_upsert_round_trip() -> Result<(), DispatchError> {
        let mut bridge = WorkstationDispatchBridge::new([0x44; 32]);
        assert!(
            bridge
                .enqueue_intent(Intent::UpsertBufferText {
                    buffer_id: "src/lib.rs".to_owned(),
                    text: "pub fn a() {}\n".to_owned(),
                })
                .is_ok()
        );
        let drained = bridge.drain_mailbox();
        assert_eq!(drained.len(), 1);
        assert!(bridge.drain_mailbox().is_empty());

        let (tx, _, mask) = bridge
            .dispatch_local_buffer_upsert("src/lib.rs".to_owned(), "pub fn a() {}\n".to_owned())?;
        assert_eq!(tx.epoch, 1);
        assert_eq!(mask, NotifierMask::ND_BUFFER);
        assert_eq!(
            bridge.state().buffers.get("src/lib.rs").map(String::as_str),
            Some("pub fn a() {}\n")
        );
        Ok(())
    }
}
