//! Ring-1 Sans-I/O dispatch engine for Interlinked:
//! - [`intent`]: Algebraic `Intent`, `Principal` / `InputOrigin`, `IngressCodec`, and
//!   post-commit `EffectEnvelope`.
//! - [`policy_gate`]: Unforgeable Curry-Howard `Authorized<P, Cap>` typestate,
//!   fail-closed `AgentGrantFlags`, and `PolicyGate`.
//! - [`reducer`]: Pure deterministic `DispatchState` reducer requiring compile-time
//!   `Authorized<Principal, Cap>` proofs.
//! - [`mailbox`]: Bounded `Send` `DispatchMailbox`, lock-free `RtHealthCounters`, and
//!   off-thread `RetirementQueue`.
//! - [`shortcuts_ime`]: 4-tier `ShortcutResolver` with non-Latin layout fallback and
//!   privacy-hardened `ImeResetBarrier` / `ImeQuerySnapshot` / `ImeEvent`.
//! - [`router`]: Declarative non-OOP `DispatchRouter<M>` and deterministic HTML/TUI/JSON
//!   `ViewNode` projections.

#![forbid(unsafe_code)]

pub mod intent;
pub mod mailbox;
pub mod policy_gate;
pub mod reducer;
pub mod router;
pub mod shortcuts_ime;

pub use intent::{EffectEnvelope, IngressCodec, InputOrigin, Intent, Principal};
pub use mailbox::{
    DeliveryMode, DispatchMailbox, MailboxFull, RetirementQueue, RtHealthCounters, RtHealthSnapshot,
};
pub use policy_gate::{
    AgentGrantFlags, Authorized, ClipboardTransferCap, DispatchError, ExecuteCommandCap,
    ManageWorkspaceCap, MutateBufferCap, MutateRnaCap, PolicyGate,
};
pub use reducer::{
    AuthorizedIntent, DispatchState, DispatchTx, reduce_acquire_lease, reduce_clipboard_transfer,
    reduce_command_exec, reduce_intent, reduce_set_rna_property, reduce_switch_project,
    reduce_upsert_buffer,
};
pub use router::{
    DispatchRouter, RouteEntry, RouteHandler, RouteOutcome, RoutePolicy, RouteRequest, RouteStatus,
    ViewNode, escape_html, render_view_document_html, render_view_html, render_view_tui,
    view_node_to_json,
};
pub use shortcuts_ime::{
    ImeEvent, ImeQuerySnapshot, ImeResetBarrier, KeyChord, Modifiers, ShortcutBinding,
    ShortcutMatch, ShortcutResolver, ShortcutScope,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-dispatch"
}

#[cfg(test)]
mod tests {
    use interlinked_core::config::{AutonomyLevel, RepoConfig};
    use interlinked_model::{EntityUid, FocusEpoch, NotifierMask, RnaDomain, RnaPointer, RnaValue};

    use super::*;

    fn local_principal(level: u8, grants: AgentGrantFlags) -> Principal {
        Principal::local_hardware([0x11u8; 32], level, grants)
    }

    fn remote_principal(level: u8, grants: AgentGrantFlags) -> Principal {
        Principal::new(
            [0x22u8; 32],
            level,
            InputOrigin::RemotePeer {
                peer_key_id: [0x99u8; 32],
            },
            grants,
        )
    }

    #[test]
    fn crate_id_matches() {
        assert_eq!(crate_id(), "interlinked-dispatch");
    }

    #[test]
    fn policy_gate_denies_remote_origin_and_missing_grant_for_commands() {
        let gate = PolicyGate;
        let cfg = RepoConfig {
            level: AutonomyLevel::L2Standard,
            allow: vec!["cargo".to_string()],
            ..RepoConfig::default()
        };

        let remote = remote_principal(4, AgentGrantFlags::GUEST_EXEC);
        assert_eq!(
            gate.authorize_command(remote, &cfg, "cargo test"),
            Err(DispatchError::RemoteOriginForbidden)
        );

        let no_grant = local_principal(4, AgentGrantFlags::NONE);
        assert_eq!(
            gate.authorize_command(no_grant, &cfg, "cargo test"),
            Err(DispatchError::MissingGrant(
                AgentGrantFlags::GUEST_EXEC.bits()
            ))
        );

        let local_ok = local_principal(4, AgentGrantFlags::GUEST_EXEC);
        assert!(gate.authorize_command(local_ok, &cfg, "cargo test").is_ok());

        let denied = gate.authorize_command(local_ok, &cfg, "rm -rf /");
        assert!(matches!(denied, Err(DispatchError::PolicyDenied(_))));
    }

    #[test]
    fn policy_gate_enforces_autonomy_and_hardware_origin_on_mutations() {
        let low = local_principal(1, AgentGrantFlags::WRITE_FS);
        assert_eq!(
            PolicyGate::authorize_mutation::<MutateBufferCap>(low, 2, true),
            Err(DispatchError::InsufficientAutonomy {
                required: 2,
                actual: 1,
            })
        );

        let remote = remote_principal(3, AgentGrantFlags::WRITE_FS);
        assert_eq!(
            PolicyGate::authorize_mutation::<MutateBufferCap>(remote, 2, true),
            Err(DispatchError::RemoteOriginForbidden)
        );
        assert!(PolicyGate::authorize_mutation::<MutateBufferCap>(remote, 2, false).is_ok());
    }

    #[test]
    fn policy_gate_rejects_stale_focus_epoch_clipboard_transfer() {
        let local = local_principal(2, AgentGrantFlags::NONE);
        let mut current = FocusEpoch::ZERO;
        let e1 = current.next();
        let e2 = current.next();

        assert_eq!(
            PolicyGate::authorize_clipboard_transfer(local, e1, e2),
            Err(DispatchError::StaleFocusEpoch {
                expected: e1.raw(),
                current: e2.raw(),
            })
        );
        assert!(PolicyGate::authorize_clipboard_transfer(local, e2, e2).is_ok());

        let remote = remote_principal(4, AgentGrantFlags::NONE);
        assert_eq!(
            PolicyGate::authorize_clipboard_transfer(remote, e2, e2),
            Err(DispatchError::RemoteOriginForbidden)
        );
    }

    #[test]
    fn reducer_is_deterministic_and_enforces_capabilities() -> Result<(), DispatchError> {
        let mut s1 = DispatchState::new();
        let mut s2 = DispatchState::new();

        let p = local_principal(3, AgentGrantFlags::WRITE_FS | AgentGrantFlags::GUEST_EXEC);
        let buf_auth_1 = PolicyGate::authorize_mutation::<MutateBufferCap>(p, 2, true)?;
        let buf_auth_2 = PolicyGate::authorize_mutation::<MutateBufferCap>(p, 2, true)?;

        let r1 = reduce_intent(
            &mut s1,
            AuthorizedIntent::UpsertBufferText {
                auth: buf_auth_1,
                buffer_id: "main.rs".to_string(),
                text: "fn main() {}".to_string(),
            },
        )?;
        let r2 = reduce_intent(
            &mut s2,
            AuthorizedIntent::UpsertBufferText {
                auth: buf_auth_2,
                buffer_id: "main.rs".to_string(),
                text: "fn main() {}".to_string(),
            },
        )?;

        assert_eq!(r1, r2);
        assert_eq!(s1, s2);
        assert_eq!(r1.2, NotifierMask::ND_BUFFER);
        assert_eq!(s1.epoch, 1);

        let rna_auth = PolicyGate::authorize_mutation::<MutateRnaCap>(p, 2, true)?;
        let ptr = RnaPointer::new(RnaDomain::Vcs, EntityUid(7), "branch");
        let (_, _, mask) =
            reduce_set_rna_property(&mut s1, &rna_auth, ptr, RnaValue::Str("main".to_string()))?;
        assert_eq!(mask, NotifierMask::ND_VCS);

        let ws_auth = PolicyGate::authorize_mutation::<ManageWorkspaceCap>(p, 2, true)?;
        let (_, effects, ws_mask) =
            reduce_switch_project(&mut s1, &ws_auth, "proj-alpha".to_string())?;
        assert_eq!(ws_mask, NotifierMask::ND_WORKSPACE);
        assert_eq!(s1.focus_epoch, FocusEpoch::new(1));
        assert_eq!(
            effects,
            vec![EffectEnvelope::AfterCommitReindex { epoch: 3 }]
        );

        let clip_auth =
            PolicyGate::authorize_clipboard_transfer(p, s1.focus_epoch, s1.focus_epoch)?;
        let stale = reduce_clipboard_transfer(&mut s1, &clip_auth, FocusEpoch::ZERO, 64);
        assert_eq!(
            stale,
            Err(DispatchError::StaleFocusEpoch {
                expected: 0,
                current: 1,
            })
        );
        Ok(())
    }

    #[test]
    fn mailbox_bounds_rt_counters_and_retirement_queue() -> Result<(), MailboxFull<u32>> {
        let mut mb = DispatchMailbox::new(2, DeliveryMode::Queued);
        mb.send(10)?;
        mb.send(20)?;
        assert_eq!(mb.send(30), Err(MailboxFull(30)));

        let mut drained = Vec::new();
        assert_eq!(mb.drain_into(&mut drained), 2);
        assert_eq!(drained, vec![10, 20]);
        assert!(mb.is_empty());

        let rt = RtHealthCounters::new();
        rt.record_callback(250);
        rt.record_callback(780);
        rt.record_callback(400);
        rt.record_xrun();
        rt.record_drop();
        let snap = rt.snapshot();
        assert_eq!(snap.callbacks, 3);
        assert_eq!(snap.xruns, 1);
        assert_eq!(snap.dropped_messages, 1);
        assert_eq!(snap.worst_load_permille, 780);

        let mut retire = RetirementQueue::new(1);
        assert!(retire.retire(vec![1u8, 2, 3]).is_ok());
        assert!(retire.retire(vec![4u8]).is_err());
        assert_eq!(retire.drain_and_drop(), 1);
        assert!(retire.is_empty());
        Ok(())
    }

    #[test]
    fn shortcut_resolver_non_latin_fallback_and_ambiguity() {
        let mut resolver = ShortcutResolver::new();
        resolver.register(
            ShortcutScope::Global,
            vec![KeyChord::new(Modifiers::CTRL, 'c')],
            "edit.copy",
        );
        resolver.register(
            ShortcutScope::Window,
            vec![
                KeyChord::new(Modifiers::CTRL, 'k'),
                KeyChord::new(Modifiers::CTRL, 'c'),
            ],
            "comment.add",
        );
        resolver.register(
            ShortcutScope::Widget,
            vec![KeyChord::new(Modifiers::CTRL, 'x')],
            "widget.cut_a",
        );
        resolver.register(
            ShortcutScope::Widget,
            vec![KeyChord::new(Modifiers::CTRL, 'x')],
            "widget.cut_b",
        );

        // Russian Cyrillic 'с' (U+0441) with Latin fallback 'c' matches Ctrl+C.
        let russian_copy = KeyChord::with_latin_fallback(Modifiers::CTRL, '\u{0441}', 'c');
        assert_eq!(
            resolver.resolve(&[russian_copy]),
            ShortcutMatch::Exact("edit.copy".to_string())
        );

        // Multi-key chord partial -> exact progression.
        let chord_1 = KeyChord::new(Modifiers::CTRL, 'k');
        let chord_2 = KeyChord::new(Modifiers::CTRL, 'c');
        assert_eq!(resolver.resolve(&[chord_1]), ShortcutMatch::Partial);
        assert_eq!(
            resolver.resolve(&[chord_1, chord_2]),
            ShortcutMatch::Exact("comment.add".to_string())
        );

        // Ambiguity at the same scope reports all matching command IDs deterministically.
        assert_eq!(
            resolver.resolve(&[KeyChord::new(Modifiers::CTRL, 'x')]),
            ShortcutMatch::Ambiguous(vec!["widget.cut_a".to_string(), "widget.cut_b".to_string()])
        );
    }

    #[test]
    fn ime_barrier_and_password_suppression_guard() {
        let mut barrier = ImeResetBarrier::ZERO;
        assert!(barrier.accepts(0));
        let seq = barrier.advance();
        assert_eq!(seq, 1);
        assert!(!barrier.accepts(0));
        assert!(barrier.accepts(1));

        let secret = ImeQuerySnapshot {
            cursor_rect_px: [10, 20, 2, 18],
            surrounding_text: "hunter2".to_string(),
            cursor_byte: 7,
            anchor_byte: 7,
            hints: 0,
            locale: "en-US".to_string(),
            password_suppress_surrounding: true,
        };
        assert_eq!(secret.sanitized_surrounding_text(), "");
        assert_eq!(secret.sanitized_cursor_and_anchor(), (0, 0));

        let plain = ImeQuerySnapshot {
            password_suppress_surrounding: false,
            ..secret
        };
        assert_eq!(plain.sanitized_surrounding_text(), "hunter2");
        assert_eq!(plain.sanitized_cursor_and_anchor(), (7, 7));

        let ev = ImeEvent::Preedit {
            text: "nihon".to_string(),
            cursor: Some((0, 5)),
        };
        assert!(matches!(ev, ImeEvent::Preedit { .. }));
    }
}
