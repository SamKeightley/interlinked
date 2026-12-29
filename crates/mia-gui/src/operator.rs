//! 5-Tier context-routed [`Operator`] calculus (`Tier 1` Modal LIFO -> `Tier 2` ActionZone/Gizmo ->
//! `Tier 3` Focused Widget/IME -> `Tier 4` Region/Space Keymap gated by `poll` -> `Tier 5` Global
//! Keymap), `F3` fuzzy search with live [`PollResult::Disabled`] reasons, and **`F9` Adjust Last
//! Operation Redo** popping 1 `DataCoreSnapshot` and re-running `execute()` with updated [`RnaPropBag`].

use std::collections::BTreeMap;

use interlinked_base::fuzzy_match_items;

use crate::planar_mesh::{AreaId, RegionSlot, SpaceKind};
use crate::rna_notifier::{
    DataCoreHistory, DataCoreSnapshot, DataCoreTx, EntityUid, Notifier, NotifierBus, RnaPointer,
    RnaPropBag, RnaStructDesc,
};

/// Fast (`< 1 us`) read-only eligibility verdict returned by [`Operator::poll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollResult {
    Ready,
    /// Rendered in disabled UI menu tooltips AND returned to AI agents on precondition failure.
    Disabled(&'static str),
}

impl PollResult {
    #[inline]
    #[must_use]
    pub const fn is_ready(self) -> bool {
        matches!(self, Self::Ready)
    }
}

/// Execution outcome of [`Operator::invoke`], [`Operator::execute`], or [`Operator::modal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpStatus {
    Finished,
    Cancelled,
    RunningModal,
    PassThrough,
}

/// Capability bitmask on an [`OperatorDescriptor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OpFlags(pub u8);

impl OpFlags {
    pub const REGISTER: Self = Self(1 << 0);
    pub const UNDO: Self = Self(1 << 1);
    pub const MODAL: Self = Self(1 << 2);

    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    #[must_use]
    pub const fn supports_f9_redo(self) -> bool {
        let req = Self::REGISTER.0 | Self::UNDO.0;
        (self.0 & req) == req
    }
}

/// Static registration header for an [`Operator`].
#[derive(Debug, Clone, Copy)]
pub struct OperatorDescriptor {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub flags: OpFlags,
}

/// Read-only evaluation context passed into [`Operator::poll`], `invoke`, `execute`, and `modal`.
#[derive(Debug, Clone)]
pub struct EvalContext {
    pub active_area: Option<AreaId>,
    pub active_space: SpaceKind,
    pub active_region: RegionSlot,
    pub focused_widget_id: Option<u64>,
    pub active_entity: Option<EntityUid>,
    /// Reserved Phase-7 `SpaceCommandCentre` polymorphic entity pointer list.
    pub custom_entities: Vec<RnaPointer>,
    pub snapshot: DataCoreSnapshot,
}

impl EvalContext {
    #[must_use]
    pub fn new(active_space: SpaceKind, snapshot: DataCoreSnapshot) -> Self {
        Self {
            active_area: Some(AreaId(0)),
            active_space,
            active_region: RegionSlot::Main,
            focused_widget_id: None,
            active_entity: None,
            custom_entities: Vec::new(),
            snapshot,
        }
    }
}

/// Keyboard modifier bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct KeyMods(pub u8);

impl KeyMods {
    pub const NONE: Self = Self(0);
    pub const CTRL: Self = Self(1 << 0);
    pub const SHIFT: Self = Self(1 << 1);
    pub const ALT: Self = Self(1 << 2);
    pub const SUPER: Self = Self(1 << 3);

    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Platform-independent logical key identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyCode {
    Char(char),
    Enter,
    Escape,
    Tab,
    Backspace,
    Space,
    F3,
    F5,
    F6,
    F7,
    F8,
    F9,
}

/// Modifier + key chord used in Tier-4 and Tier-5 keymaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyChord {
    pub mods: KeyMods,
    pub key: KeyCode,
}

impl KeyChord {
    #[must_use]
    pub const fn new(mods: KeyMods, key: KeyCode) -> Self {
        Self { mods, key }
    }
}

/// Input event routed through the 5-tier [`OperatorRegistry`] pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputEvent {
    Key(KeyChord),
    PointerDown { x: i32, y: i32, button: u8 },
    PointerMove { x: i32, y: i32 },
    PointerUp { x: i32, y: i32, button: u8 },
    TextInput(String),
}

/// Universal mutation contract shared by hotkeys, menus, `F3` search, `F9` Redo, and AI agents.
pub trait Operator: Send {
    fn descriptor(&self) -> &'static OperatorDescriptor;
    fn rna_schema(&self) -> &'static RnaStructDesc;
    fn poll(&self, ctx: &EvalContext) -> PollResult;

    fn invoke(
        &mut self,
        ctx: &EvalContext,
        ev: &InputEvent,
        props: &mut RnaPropBag,
        tx: &mut DataCoreTx,
    ) -> OpStatus {
        let _ = ev;
        self.execute(ctx, props, tx)
    }

    fn execute(&mut self, ctx: &EvalContext, props: &RnaPropBag, tx: &mut DataCoreTx) -> OpStatus;

    fn modal(
        &mut self,
        ctx: &EvalContext,
        ev: &InputEvent,
        props: &mut RnaPropBag,
        tx: &mut DataCoreTx,
    ) -> OpStatus {
        let _ = (ctx, ev, props, tx);
        OpStatus::Cancelled
    }
}

/// Tier-2 spatial hit target (`ActionZone` or `GizmoMap` pill) bound to an operator ID.
#[derive(Debug, Clone)]
pub struct SpatialGizmoTarget {
    pub rect_px: [i32; 4],
    pub op_id: &'static str,
    pub preset_props: RnaPropBag,
}

impl SpatialGizmoTarget {
    #[must_use]
    pub const fn contains_px(&self, x: i32, y: i32) -> bool {
        let [rx, ry, rw, rh] = self.rect_px;
        x >= rx && x < rx + rw && y >= ry && y < ry + rh
    }
}

/// Which of the 5 routing tiers handled (or guarded) an [`InputEvent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchTrace {
    Tier1Modal {
        op_id: &'static str,
        status: OpStatus,
    },
    Tier2Gizmo {
        op_id: &'static str,
        status: OpStatus,
    },
    Tier3FocusedWidget {
        widget_id: u64,
    },
    Tier4LocalizedKeymap {
        op_id: &'static str,
        status: OpStatus,
    },
    Tier4BlockedByPoll {
        op_id: &'static str,
        reason: &'static str,
    },
    Tier5GlobalKeymap {
        op_id: &'static str,
        status: OpStatus,
    },
    Unhandled,
}

#[derive(Debug, Clone)]
struct ActiveModalEntry {
    op_id: &'static str,
    props: RnaPropBag,
}

/// Record of the most recently finished undoable operator eligible for `F9` Adjust Last Operation.
#[derive(Debug, Clone)]
pub struct LastOperationRecord {
    pub op_id: &'static str,
    pub ctx: EvalContext,
    pub props: RnaPropBag,
    pub pre_op_revision: u64,
}

/// Error returned when `F9` Adjust Last Operation cannot re-execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedoError {
    NoLastOperation,
    UnknownOperator,
    SnapshotHistoryDiverged,
    PollRejected(&'static str),
}

/// 5-tier context-routed operator registry, modal LIFO stack, keymap table, and `F9` Redo state.
#[derive(Default)]
pub struct OperatorRegistry {
    operators: BTreeMap<&'static str, Box<dyn Operator>>,
    modal_stack: Vec<ActiveModalEntry>,
    gizmo_targets: Vec<SpatialGizmoTarget>,
    region_keymap: BTreeMap<(SpaceKind, RegionSlot, KeyChord), &'static str>,
    space_keymap: BTreeMap<(SpaceKind, KeyChord), &'static str>,
    global_keymap: BTreeMap<KeyChord, &'static str>,
    last_op: Option<LastOperationRecord>,
    last_widget_text: String,
}

impl OperatorRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, op: Box<dyn Operator>) {
        let id = op.descriptor().id;
        self.operators.insert(id, op);
    }

    pub fn bind_region_key(
        &mut self,
        space: SpaceKind,
        region: RegionSlot,
        chord: KeyChord,
        op_id: &'static str,
    ) {
        self.region_keymap.insert((space, region, chord), op_id);
    }

    pub fn bind_space_key(&mut self, space: SpaceKind, chord: KeyChord, op_id: &'static str) {
        self.space_keymap.insert((space, chord), op_id);
    }

    pub fn bind_global_key(&mut self, chord: KeyChord, op_id: &'static str) {
        self.global_keymap.insert(chord, op_id);
    }

    pub fn set_gizmo_targets(&mut self, targets: Vec<SpatialGizmoTarget>) {
        self.gizmo_targets = targets;
    }

    #[must_use]
    pub fn modal_depth(&self) -> usize {
        self.modal_stack.len()
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<&LastOperationRecord> {
        self.last_op.as_ref()
    }

    #[must_use]
    pub fn last_widget_text(&self) -> &str {
        &self.last_widget_text
    }

    /// Directly invokes `op_id` with `custom_props` (shared by menus, `F3` picker, and AI tools).
    pub fn execute_by_id(
        &mut self,
        op_id: &'static str,
        ctx: &EvalContext,
        custom_props: Option<RnaPropBag>,
        history: &mut DataCoreHistory,
        bus: &mut NotifierBus,
    ) -> Result<OpStatus, PollResult> {
        let pre_rev = history.current().revision;
        let Some(op) = self.operators.get_mut(op_id) else {
            return Err(PollResult::Disabled("operator not registered"));
        };
        let poll = op.poll(ctx);
        if !poll.is_ready() {
            return Err(poll);
        }
        let schema = op.rna_schema();
        let defaults = RnaPropBag::from_schema(schema);
        let props = match custom_props {
            Some(ref overrides) => defaults.merged_with_schema(schema, overrides),
            None => defaults,
        };

        let mut tx = DataCoreTx::begin(history.current());
        let status = op.execute(ctx, &props, &mut tx);
        let supports_f9 = op.descriptor().flags.supports_f9_redo();
        if status == OpStatus::Finished {
            history.commit_tx(tx, bus);
            if supports_f9 {
                self.last_op = Some(LastOperationRecord {
                    op_id,
                    ctx: ctx.clone(),
                    props,
                    pre_op_revision: pre_rev,
                });
            }
        }
        Ok(status)
    }

    /// Routes `ev` strictly through the 5-tier Blender precedence hierarchy:
    /// `Tier 1 (Modal LIFO) -> Tier 2 (ActionZone/Gizmo) -> Tier 3 (Focused Widget) ->
    /// Tier 4 (Region/Space Keymap gated by poll) -> Tier 5 (Global Keymap)`.
    pub fn route_event(
        &mut self,
        ev: &InputEvent,
        ctx: &EvalContext,
        history: &mut DataCoreHistory,
        bus: &mut NotifierBus,
    ) -> DispatchTrace {
        if let Some(trace) = self.try_tier1_modal(ev, ctx, history, bus) {
            return trace;
        }
        if let Some(trace) = self.try_tier2_gizmos(ev, ctx, history, bus) {
            return trace;
        }
        if let Some(trace) = self.try_tier3_focused_widget(ev, ctx) {
            return trace;
        }
        if let InputEvent::Key(chord) = *ev {
            if let Some(trace) = self.try_tier4_localized_keymap(chord, ev, ctx, history, bus) {
                return trace;
            }
            if let Some(trace) = self.try_tier5_global_keymap(chord, ev, ctx, history, bus) {
                return trace;
            }
        }
        DispatchTrace::Unhandled
    }

    /// **`F9` Adjust Last Operation Redo**: pops 1 committed `DataCoreSnapshot` back to the
    /// pre-operation state and re-runs `Operator::execute()` with `updated_props`.
    pub fn adjust_last_operation(
        &mut self,
        updated_props: &RnaPropBag,
        history: &mut DataCoreHistory,
        bus: &mut NotifierBus,
    ) -> Result<(OpStatus, Vec<Notifier>), RedoError> {
        let Some(record) = self.last_op.clone() else {
            return Err(RedoError::NoLastOperation);
        };
        let Some(op) = self.operators.get_mut(record.op_id) else {
            return Err(RedoError::UnknownOperator);
        };
        let Some(restored_snap) = history.pop_for_f9_redo(record.pre_op_revision) else {
            return Err(RedoError::SnapshotHistoryDiverged);
        };

        let mut redo_ctx = record.ctx;
        redo_ctx.snapshot = restored_snap;

        if let PollResult::Disabled(reason) = op.poll(&redo_ctx) {
            return Err(RedoError::PollRejected(reason));
        }

        let schema = op.rna_schema();
        let merged_props = record.props.merged_with_schema(schema, updated_props);
        let mut tx = DataCoreTx::begin(history.current());
        let status = op.execute(&redo_ctx, &merged_props, &mut tx);
        let notifiers = if status == OpStatus::Finished {
            let emitted = history.commit_tx(tx, bus);
            self.last_op = Some(LastOperationRecord {
                op_id: record.op_id,
                ctx: redo_ctx,
                props: merged_props,
                pre_op_revision: record.pre_op_revision,
            });
            emitted
        } else {
            Vec::new()
        };
        Ok((status, notifiers))
    }

    /// `F3` universal operator fuzzy search powered by `interlinked_base::fuzzy_match_items`,
    /// returning live `PollResult` eligibility alongside match scores.
    #[must_use]
    pub fn fuzzy_search_operators(
        &self,
        query: &str,
        ctx: &EvalContext,
        limit: usize,
    ) -> Vec<(&'static OperatorDescriptor, PollResult, i32)> {
        let entries: Vec<&dyn Operator> = self.operators.values().map(AsRef::as_ref).collect();
        let labels: Vec<&str> = entries.iter().map(|op| op.descriptor().label).collect();
        let hits = fuzzy_match_items(query, &labels, limit);
        hits.into_iter()
            .filter_map(|(idx, score)| {
                let op = *entries.get(idx)?;
                Some((op.descriptor(), op.poll(ctx), score))
            })
            .collect()
    }

    fn try_tier1_modal(
        &mut self,
        ev: &InputEvent,
        ctx: &EvalContext,
        history: &mut DataCoreHistory,
        bus: &mut NotifierBus,
    ) -> Option<DispatchTrace> {
        let mut idx = self.modal_stack.len();
        while idx > 0 {
            idx -= 1;
            let op_id = self.modal_stack[idx].op_id;
            let mut props = self.modal_stack[idx].props.clone();
            let Some(op) = self.operators.get_mut(op_id) else {
                self.modal_stack.remove(idx);
                continue;
            };

            let mut tx = DataCoreTx::begin(history.current());
            let status = op.modal(ctx, ev, &mut props, &mut tx);
            match status {
                OpStatus::PassThrough => {
                    self.modal_stack[idx].props = props;
                }
                OpStatus::RunningModal => {
                    self.modal_stack[idx].props = props;
                    return Some(DispatchTrace::Tier1Modal { op_id, status });
                }
                OpStatus::Finished => {
                    self.modal_stack.remove(idx);
                    history.commit_tx(tx, bus);
                    return Some(DispatchTrace::Tier1Modal { op_id, status });
                }
                OpStatus::Cancelled => {
                    self.modal_stack.remove(idx);
                    return Some(DispatchTrace::Tier1Modal { op_id, status });
                }
            }
        }
        None
    }

    fn try_tier2_gizmos(
        &mut self,
        ev: &InputEvent,
        ctx: &EvalContext,
        history: &mut DataCoreHistory,
        bus: &mut NotifierBus,
    ) -> Option<DispatchTrace> {
        let InputEvent::PointerDown { x, y, .. } = *ev else {
            return None;
        };
        let hit = self
            .gizmo_targets
            .iter()
            .find(|g| g.contains_px(x, y))
            .cloned()?;
        let status =
            self.invoke_registered(hit.op_id, Some(&hit.preset_props), ev, ctx, history, bus)?;
        Some(DispatchTrace::Tier2Gizmo {
            op_id: hit.op_id,
            status,
        })
    }

    fn try_tier3_focused_widget(
        &mut self,
        ev: &InputEvent,
        ctx: &EvalContext,
    ) -> Option<DispatchTrace> {
        let widget_id = ctx.focused_widget_id?;
        match ev {
            InputEvent::TextInput(text) => {
                self.last_widget_text.push_str(text);
                Some(DispatchTrace::Tier3FocusedWidget { widget_id })
            }
            InputEvent::Key(KeyChord {
                mods: KeyMods::NONE,
                key: KeyCode::Char(ch),
            }) => {
                self.last_widget_text.push(*ch);
                Some(DispatchTrace::Tier3FocusedWidget { widget_id })
            }
            InputEvent::Key(KeyChord {
                mods: KeyMods::NONE,
                key: KeyCode::Backspace,
            }) => {
                self.last_widget_text.pop();
                Some(DispatchTrace::Tier3FocusedWidget { widget_id })
            }
            _ => None,
        }
    }

    fn try_tier4_localized_keymap(
        &mut self,
        chord: KeyChord,
        ev: &InputEvent,
        ctx: &EvalContext,
        history: &mut DataCoreHistory,
        bus: &mut NotifierBus,
    ) -> Option<DispatchTrace> {
        let candidate = self
            .region_keymap
            .get(&(ctx.active_space, ctx.active_region, chord))
            .or_else(|| self.space_keymap.get(&(ctx.active_space, chord)))
            .copied()?;

        if let Some(op) = self.operators.get(candidate)
            && let PollResult::Disabled(reason) = op.poll(ctx)
        {
            return Some(DispatchTrace::Tier4BlockedByPoll {
                op_id: candidate,
                reason,
            });
        }
        let status = self.invoke_registered(candidate, None, ev, ctx, history, bus)?;
        Some(DispatchTrace::Tier4LocalizedKeymap {
            op_id: candidate,
            status,
        })
    }

    fn try_tier5_global_keymap(
        &mut self,
        chord: KeyChord,
        ev: &InputEvent,
        ctx: &EvalContext,
        history: &mut DataCoreHistory,
        bus: &mut NotifierBus,
    ) -> Option<DispatchTrace> {
        let op_id = self.global_keymap.get(&chord).copied()?;
        if let Some(op) = self.operators.get(op_id)
            && !op.poll(ctx).is_ready()
        {
            return None;
        }
        let status = self.invoke_registered(op_id, None, ev, ctx, history, bus)?;
        Some(DispatchTrace::Tier5GlobalKeymap { op_id, status })
    }

    fn invoke_registered(
        &mut self,
        op_id: &'static str,
        preset: Option<&RnaPropBag>,
        ev: &InputEvent,
        ctx: &EvalContext,
        history: &mut DataCoreHistory,
        bus: &mut NotifierBus,
    ) -> Option<OpStatus> {
        let pre_rev = history.current().revision;
        let op = self.operators.get_mut(op_id)?;
        if !op.poll(ctx).is_ready() {
            return None;
        }
        let schema = op.rna_schema();
        let defaults = RnaPropBag::from_schema(schema);
        let mut props = match preset {
            Some(overrides) => defaults.merged_with_schema(schema, overrides),
            None => defaults,
        };

        let mut tx = DataCoreTx::begin(history.current());
        let status = op.invoke(ctx, ev, &mut props, &mut tx);
        let supports_f9 = op.descriptor().flags.supports_f9_redo();
        match status {
            OpStatus::Finished => {
                history.commit_tx(tx, bus);
                if supports_f9 {
                    self.last_op = Some(LastOperationRecord {
                        op_id,
                        ctx: ctx.clone(),
                        props,
                        pre_op_revision: pre_rev,
                    });
                }
            }
            OpStatus::RunningModal => {
                self.modal_stack.push(ActiveModalEntry { op_id, props });
            }
            OpStatus::Cancelled | OpStatus::PassThrough => {}
        }
        Some(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rna_notifier::{
        NotifierAction, NotifierMask, RnaDefault, RnaDomain, RnaPropFlags, RnaPropType,
        RnaPropertyDesc, RnaValue,
    };

    static STAGE_PROPS: [RnaPropertyDesc; 1] = [RnaPropertyDesc {
        identifier: "hunk_count",
        label: "Hunks",
        prop_type: RnaPropType::Int { min: 1, max: 50 },
        default_val: RnaDefault::Int(1),
        flags: RnaPropFlags::UNDOABLE,
        emits_notifier: NotifierMask::ND_VCS,
    }];

    static STAGE_SCHEMA: RnaStructDesc = RnaStructDesc {
        identifier: "VcsStageHunk",
        label: "Stage Hunk",
        domain: RnaDomain::Vcs,
        properties: &STAGE_PROPS,
    };

    static STAGE_DESC: OperatorDescriptor = OperatorDescriptor {
        id: "vcs.stage_hunk",
        label: "Stage Hunk",
        description: "Stages selected diff hunks into Track 0",
        flags: OpFlags::REGISTER.union(OpFlags::UNDO),
    };

    struct StageHunkOp;

    impl Operator for StageHunkOp {
        fn descriptor(&self) -> &'static OperatorDescriptor {
            &STAGE_DESC
        }

        fn rna_schema(&self) -> &'static RnaStructDesc {
            &STAGE_SCHEMA
        }

        fn poll(&self, ctx: &EvalContext) -> PollResult {
            if ctx.active_space == SpaceKind::Vcs {
                PollResult::Ready
            } else {
                PollResult::Disabled("requires active SpaceVcs area")
            }
        }

        fn execute(
            &mut self,
            _ctx: &EvalContext,
            props: &RnaPropBag,
            tx: &mut DataCoreTx,
        ) -> OpStatus {
            let add = u32::try_from(props.get_int("hunk_count").unwrap_or(1)).unwrap_or(1);
            tx.mutate_vcs(NotifierAction::StageChanged, |vcs| {
                vcs.staged_hunk_count = vcs.staged_hunk_count.saturating_add(add);
            });
            OpStatus::Finished
        }
    }

    static MODAL_DESC: OperatorDescriptor = OperatorDescriptor {
        id: "screen.edge_slide_modal",
        label: "Slide Edge",
        description: "Interactive planar edge slide",
        flags: OpFlags::MODAL,
    };

    struct ModalSlideOp;

    impl Operator for ModalSlideOp {
        fn descriptor(&self) -> &'static OperatorDescriptor {
            &MODAL_DESC
        }

        fn rna_schema(&self) -> &'static RnaStructDesc {
            &STAGE_SCHEMA
        }

        fn poll(&self, _ctx: &EvalContext) -> PollResult {
            PollResult::Ready
        }

        fn invoke(
            &mut self,
            _ctx: &EvalContext,
            _ev: &InputEvent,
            _props: &mut RnaPropBag,
            _tx: &mut DataCoreTx,
        ) -> OpStatus {
            OpStatus::RunningModal
        }

        fn execute(
            &mut self,
            _ctx: &EvalContext,
            _props: &RnaPropBag,
            _tx: &mut DataCoreTx,
        ) -> OpStatus {
            OpStatus::Finished
        }

        fn modal(
            &mut self,
            _ctx: &EvalContext,
            ev: &InputEvent,
            _props: &mut RnaPropBag,
            tx: &mut DataCoreTx,
        ) -> OpStatus {
            match ev {
                InputEvent::Key(KeyChord {
                    key: KeyCode::Escape,
                    ..
                }) => OpStatus::Cancelled,
                InputEvent::PointerUp { .. } => {
                    tx.mutate_vcs(NotifierAction::StageChanged, |vcs| {
                        vcs.active_layer_count += 1;
                    });
                    OpStatus::Finished
                }
                _ => OpStatus::RunningModal,
            }
        }
    }

    #[test]
    fn five_tier_precedence_and_f9_adjust_last_operation_redo() {
        let mut reg = OperatorRegistry::new();
        reg.register(Box::new(StageHunkOp));
        reg.register(Box::new(ModalSlideOp));

        let ctrl_s = KeyChord::new(KeyMods::CTRL, KeyCode::Char('s'));
        reg.bind_space_key(SpaceKind::Vcs, ctrl_s, "vcs.stage_hunk");
        reg.bind_space_key(SpaceKind::Editor, ctrl_s, "vcs.stage_hunk");
        reg.set_gizmo_targets(vec![SpatialGizmoTarget {
            rect_px: [10, 10, 40, 20],
            op_id: "screen.edge_slide_modal",
            preset_props: RnaPropBag::new(),
        }]);

        let mut history = DataCoreHistory::default();
        let mut bus = NotifierBus::new();

        // Tier 4 poll guard blocks vcs.stage_hunk while in SpaceEditor
        let editor_ctx = EvalContext::new(SpaceKind::Editor, history.current().clone());
        assert_eq!(
            reg.route_event(
                &InputEvent::Key(ctrl_s),
                &editor_ctx,
                &mut history,
                &mut bus
            ),
            DispatchTrace::Tier4BlockedByPoll {
                op_id: "vcs.stage_hunk",
                reason: "requires active SpaceVcs area",
            }
        );

        // F3 fuzzy search reports live PollResult::Disabled reason in SpaceEditor
        let hits = reg.fuzzy_search_operators("Stage", &editor_ctx, 5);
        assert_eq!(hits[0].0.id, "vcs.stage_hunk");
        assert_eq!(
            hits[0].1,
            PollResult::Disabled("requires active SpaceVcs area")
        );

        // Tier 4 executes vcs.stage_hunk in SpaceVcs (default hunk_count = 1)
        let vcs_ctx = EvalContext::new(SpaceKind::Vcs, history.current().clone());
        assert_eq!(
            reg.route_event(&InputEvent::Key(ctrl_s), &vcs_ctx, &mut history, &mut bus),
            DispatchTrace::Tier4LocalizedKeymap {
                op_id: "vcs.stage_hunk",
                status: OpStatus::Finished,
            }
        );
        assert_eq!(history.current().vcs.staged_hunk_count, 1);
        assert_eq!(history.len(), 2);

        // F9 Adjust Last Operation Redo: pops 1 snapshot (back to 0) and re-executes with hunk_count = 7!
        let mut tweaked = RnaPropBag::new();
        tweaked.set("hunk_count", RnaValue::Int(7));
        let (status, notifiers) = reg
            .adjust_last_operation(&tweaked, &mut history, &mut bus)
            .unwrap();
        assert_eq!(status, OpStatus::Finished);
        assert_eq!(notifiers.len(), 1);
        assert_eq!(history.current().vcs.staged_hunk_count, 7);
        // History depth stays 2 (popped 1 + pushed 1), NOT 3!
        assert_eq!(history.len(), 2);

        // Tier 3 focused widget intercepts plain character input
        let mut widget_ctx = EvalContext::new(SpaceKind::Vcs, history.current().clone());
        widget_ctx.focused_widget_id = Some(55);
        assert_eq!(
            reg.route_event(
                &InputEvent::TextInput("abc".to_string()),
                &widget_ctx,
                &mut history,
                &mut bus
            ),
            DispatchTrace::Tier3FocusedWidget { widget_id: 55 }
        );
        assert_eq!(reg.last_widget_text(), "abc");

        // Tier 2 gizmo hit launches modal operator, and Tier 1 modal LIFO preempts everything until finished!
        assert_eq!(
            reg.route_event(
                &InputEvent::PointerDown {
                    x: 20,
                    y: 15,
                    button: 0
                },
                &vcs_ctx,
                &mut history,
                &mut bus
            ),
            DispatchTrace::Tier2Gizmo {
                op_id: "screen.edge_slide_modal",
                status: OpStatus::RunningModal,
            }
        );
        assert_eq!(reg.modal_depth(), 1);
        assert_eq!(
            reg.route_event(&InputEvent::Key(ctrl_s), &vcs_ctx, &mut history, &mut bus),
            DispatchTrace::Tier1Modal {
                op_id: "screen.edge_slide_modal",
                status: OpStatus::RunningModal,
            }
        );
        assert_eq!(
            reg.route_event(
                &InputEvent::PointerUp {
                    x: 100,
                    y: 15,
                    button: 0
                },
                &vcs_ctx,
                &mut history,
                &mut bus
            ),
            DispatchTrace::Tier1Modal {
                op_id: "screen.edge_slide_modal",
                status: OpStatus::Finished,
            }
        );
        assert_eq!(reg.modal_depth(), 0);
    }
}
