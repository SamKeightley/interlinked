//! Data-First `DNA / RNA` introspection tables, `RnaPointer` (`rna://<domain>/<id>/<prop>`),
//! 64-bit `NotifierMask` bus, immutable `Arc`-shared `DataCoreSnapshot` (surviving complete
//! `ScrArea` closure with zero domain state loss), and undoable `DataCoreTx` / `DataCoreHistory`.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::ops::{BitAnd, BitOr, BitOrAssign};
use std::sync::Arc;

use drongo_cas::ObjectId;

/// 64-bit scoped invalidation bitmask routing domain mutations to subscribed `ARegion`s in `O(1)`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct NotifierMask(pub u64);

impl NotifierMask {
    pub const NONE: Self = Self(0);
    /// `CausalBuffer` edit, save, selection, or live diagnostic change.
    pub const ND_BUFFER: Self = Self(1 << 0);
    /// `HEAD`, `DIRC` index, DAW Layer mix, DAG, `OpLog`, or `ShadowCapsule` change.
    pub const ND_VCS: Self = Self(1 << 1);
    /// Agent `(TurnSeq, PartSeq)` stream delta, tool gate, `[ASSUMPTION]` pill, or `WorkSpec`.
    pub const ND_AGENT: Self = Self(1 << 2);
    /// CST `SymbolId` update, Horizon-1/2 security diagnostics, or bandit prior refresh.
    pub const ND_CORTEX: Self = Self(1 << 3);
    /// PTY VT500 grid damage or task exit receipt.
    pub const ND_TERMINAL: Self = Self(1 << 4);
    /// Reserved Phase-7 `SpaceCommandCentre` seam: multi-project rail, `@symbol` drift, `CollabNode`.
    pub const ND_COMMAND_CENTRE: Self = Self(1 << 5);
    /// Planar mesh split/join, `SpaceKind` MRU swap, maximize, or theme/keymap update.
    pub const ND_WORKSPACE: Self = Self(1 << 6);
    /// `SpaceCreative` viewport camera, studio tool, rational timeline, or coalesced stroke change.
    pub const ND_CREATIVE: Self = Self(1 << 7);

    pub const ALL: Self = Self(0xFF);

    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOr for NotifierMask {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for NotifierMask {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for NotifierMask {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

/// Stable 64-bit domain entity handle targeted by scoped [`Notifier`]s and [`RnaPointer`]s.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct EntityUid(pub u64);

/// Semantic action carried alongside a [`NotifierMask`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifierAction {
    Edited,
    Saved,
    SelectionChanged,
    StageChanged,
    LayerMixed,
    StreamDelta,
    GateChanged,
    PropertyMutated,
    ProjectSwitched,
    WorkspaceLayout,
}

/// Scoped event broadcast across the workstation shell whenever a [`DataCoreTx`] commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Notifier {
    pub mask: NotifierMask,
    pub action: NotifierAction,
    pub target: Option<EntityUid>,
}

/// Bounded queue routing [`Notifier`]s from committed transactions to subscribed `ARegion`s.
#[derive(Debug, Clone, Default)]
pub struct NotifierBus {
    queue: VecDeque<Notifier>,
}

impl NotifierBus {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn emit(&mut self, notifier: Notifier) {
        if !notifier.mask.is_empty() {
            self.queue.push_back(notifier);
        }
    }

    pub fn emit_batch(&mut self, batch: &[Notifier]) {
        for &n in batch {
            self.emit(n);
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Drains all pending notifiers and returns their combined union mask alongside the raw list.
    pub fn drain_all(&mut self) -> (NotifierMask, Vec<Notifier>) {
        let mut combined = NotifierMask::NONE;
        let mut items = Vec::with_capacity(self.queue.len());
        while let Some(n) = self.queue.pop_front() {
            combined |= n.mask;
            items.push(n);
        }
        (combined, items)
    }
}

/// Canonical `RNA` subsystem domain (including the reserved Phase-7 `CommandCentre` domain).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RnaDomain {
    Buffer,
    Vcs,
    Agent,
    Cortex,
    Terminal,
    CommandCentre,
    Workspace,
}

impl RnaDomain {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Buffer => "buffer",
            Self::Vcs => "vcs",
            Self::Agent => "agent",
            Self::Cortex => "cortex",
            Self::Terminal => "terminal",
            Self::CommandCentre => "command_centre",
            Self::Workspace => "workspace",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "buffer" => Some(Self::Buffer),
            "vcs" => Some(Self::Vcs),
            "agent" => Some(Self::Agent),
            "cortex" => Some(Self::Cortex),
            "terminal" => Some(Self::Terminal),
            "command_centre" => Some(Self::CommandCentre),
            "workspace" => Some(Self::Workspace),
            _ => None,
        }
    }

    #[must_use]
    pub const fn default_notifier_mask(self) -> NotifierMask {
        match self {
            Self::Buffer => NotifierMask::ND_BUFFER,
            Self::Vcs => NotifierMask::ND_VCS,
            Self::Agent => NotifierMask::ND_AGENT,
            Self::Cortex => NotifierMask::ND_CORTEX,
            Self::Terminal => NotifierMask::ND_TERMINAL,
            Self::CommandCentre => NotifierMask::ND_COMMAND_CENTRE,
            Self::Workspace => NotifierMask::ND_WORKSPACE,
        }
    }
}

/// Typed `RNA` property address (`rna://<domain>/<entity_uid>/<property>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RnaPointer {
    pub domain: RnaDomain,
    pub entity: EntityUid,
    pub property: String,
}

impl RnaPointer {
    #[must_use]
    pub fn new(domain: RnaDomain, entity: EntityUid, property: impl Into<String>) -> Self {
        Self {
            domain,
            entity,
            property: property.into(),
        }
    }

    #[must_use]
    pub fn to_uri(&self) -> String {
        format!(
            "rna://{}/{}/{}",
            self.domain.as_str(),
            self.entity.0,
            self.property
        )
    }

    #[must_use]
    pub fn parse_uri(uri: &str) -> Option<Self> {
        let rest = uri.strip_prefix("rna://")?;
        let mut parts = rest.splitn(3, '/');
        let domain = RnaDomain::parse(parts.next()?)?;
        let entity_raw = parts.next()?;
        let prop = parts.next()?;
        if prop.is_empty() {
            return None;
        }
        let entity_id = entity_raw.parse::<u64>().ok()?;
        Some(Self {
            domain,
            entity: EntityUid(entity_id),
            property: prop.to_string(),
        })
    }
}

impl fmt::Display for RnaPointer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uri())
    }
}

/// Runtime value stored inside an [`RnaPropBag`] or [`DataCoreSnapshot`] RNA property table.
#[derive(Debug, Clone, PartialEq)]
pub enum RnaValue {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
}

impl RnaValue {
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_int(&self) -> Option<i64> {
        match *self {
            Self::Int(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_float(&self) -> Option<f64> {
        match *self {
            Self::Float(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Compile-time default value attached to an [`RnaPropertyDesc`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RnaDefault {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(&'static str),
}

impl RnaDefault {
    #[must_use]
    pub fn materialize(self) -> RnaValue {
        match self {
            Self::Bool(b) => RnaValue::Bool(b),
            Self::Int(i) => RnaValue::Int(i),
            Self::Float(x) => RnaValue::Float(x),
            Self::Str(s) => RnaValue::Str(s.to_string()),
        }
    }
}

/// Schema constraint and UI widget hint for an [`RnaPropertyDesc`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RnaPropType {
    Bool,
    Int { min: i64, max: i64 },
    Float { min: f64, max: f64 },
    Str,
    Enum(&'static [&'static str]),
}

impl RnaPropType {
    /// Coerces/clamps `val` to match this property's type and numeric bounds, returning `None`
    /// if the variant kind is incompatible or an enum choice is unknown.
    #[must_use]
    pub fn validate_and_clamp(self, val: RnaValue) -> Option<RnaValue> {
        match (self, val) {
            (Self::Bool, RnaValue::Bool(b)) => Some(RnaValue::Bool(b)),
            (Self::Int { min, max }, RnaValue::Int(i)) => Some(RnaValue::Int(i.clamp(min, max))),
            (Self::Float { min, max }, RnaValue::Float(x)) if x.is_finite() => {
                Some(RnaValue::Float(x.clamp(min, max)))
            }
            (Self::Str, RnaValue::Str(s)) => Some(RnaValue::Str(s)),
            (Self::Enum(allowed), RnaValue::Str(s)) if allowed.contains(&s.as_str()) => {
                Some(RnaValue::Str(s))
            }
            _ => None,
        }
    }
}

/// Capability flags on an [`RnaPropertyDesc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RnaPropFlags(pub u8);

impl RnaPropFlags {
    pub const UNDOABLE: Self = Self(1 << 0);
    pub const READ_ONLY: Self = Self(1 << 1);

    #[inline]
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        (self.0 & Self::READ_ONLY.0) != 0
    }
}

/// Static introspection metadata for a single `RNA` property (`N`-panel & `F9` Redo HUD).
#[derive(Debug, Clone, Copy)]
pub struct RnaPropertyDesc {
    pub identifier: &'static str,
    pub label: &'static str,
    pub prop_type: RnaPropType,
    pub default_val: RnaDefault,
    pub flags: RnaPropFlags,
    pub emits_notifier: NotifierMask,
}

/// Static introspection schema for an `Operator` or domain struct.
#[derive(Debug, Clone, Copy)]
pub struct RnaStructDesc {
    pub identifier: &'static str,
    pub label: &'static str,
    pub domain: RnaDomain,
    pub properties: &'static [RnaPropertyDesc],
}

/// Schema-backed property bag passed into [`Operator::execute`](crate::operator::Operator::execute)
/// and adjusted interactively in the `F9` Redo `HudOverlay`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RnaPropBag {
    values: BTreeMap<String, RnaValue>,
}

impl RnaPropBag {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn from_schema(schema: &RnaStructDesc) -> Self {
        let mut bag = Self::new();
        for prop in schema.properties {
            bag.values
                .insert(prop.identifier.to_string(), prop.default_val.materialize());
        }
        bag
    }

    pub fn set(&mut self, key: impl Into<String>, value: RnaValue) {
        self.values.insert(key.into(), value);
    }

    /// Applies `value` validated against `schema`, rejecting `READ_ONLY` or ill-typed updates
    /// and returning the `emits_notifier` mask on success.
    pub fn set_checked(
        &mut self,
        schema: &RnaStructDesc,
        key: &str,
        value: RnaValue,
    ) -> Option<NotifierMask> {
        let desc = schema.properties.iter().find(|p| p.identifier == key)?;
        if desc.flags.is_read_only() {
            return None;
        }
        let clamped = desc.prop_type.validate_and_clamp(value)?;
        self.values.insert(key.to_string(), clamped);
        Some(desc.emits_notifier)
    }

    /// Merges all valid properties from `overrides` onto defaults from `schema`.
    #[must_use]
    pub fn merged_with_schema(&self, schema: &RnaStructDesc, overrides: &Self) -> Self {
        let mut out = Self::from_schema(schema);
        for (k, v) in &self.values {
            let _ = out.set_checked(schema, k, v.clone());
        }
        for (k, v) in &overrides.values {
            let _ = out.set_checked(schema, k, v.clone());
        }
        out
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&RnaValue> {
        self.values.get(key)
    }

    #[must_use]
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(RnaValue::as_bool)
    }

    #[must_use]
    pub fn get_int(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(RnaValue::as_int)
    }

    #[must_use]
    pub fn get_float(&self, key: &str) -> Option<f64> {
        self.get(key).and_then(RnaValue::as_float)
    }

    #[must_use]
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(RnaValue::as_str)
    }
}

/// Immutable `DNA` buffer summary stored inside [`DataCoreSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferDnaRecord {
    pub buffer_id: u64,
    pub path: String,
    pub text: String,
    pub dirty: bool,
    pub indent_width: u8,
}

/// Immutable `DNA` VCS summary stored inside [`DataCoreSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcsDnaRecord {
    pub active_repo_id: u64,
    pub branch: String,
    pub staged_hunk_count: u32,
    pub active_layer_count: u32,
    pub last_green: Option<ObjectId>,
}

impl Default for VcsDnaRecord {
    fn default() -> Self {
        Self {
            active_repo_id: 1,
            branch: "main".to_string(),
            staged_hunk_count: 0,
            active_layer_count: 1,
            last_green: None,
        }
    }
}

/// Immutable `DNA` Agent session summary stored inside [`DataCoreSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentDnaRecord {
    pub active_session_id: u64,
    pub latest_turn_seq: u64,
    pub autonomy_tier: u8,
    pub active_workers: u32,
}

/// Immutable `DNA` Phase-7 `SpaceCommandCentre` seam summary inside [`DataCoreSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommandCentreDnaRecord {
    pub mounted_projects: Vec<String>,
    pub active_project_index: usize,
    pub contract_drift_count: u32,
}

/// Strictly read-only `O(1)` `Arc`-shared `DNA` domain snapshot consumed by `ARegion::draw`.
///
/// Closing every `ScrArea` in the GUI shell destroys zero domain state (`SHL-01`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DataCoreSnapshot {
    pub revision: u64,
    pub buffers: Arc<BTreeMap<u64, BufferDnaRecord>>,
    pub vcs: Arc<VcsDnaRecord>,
    pub agent: Arc<AgentDnaRecord>,
    pub command_centre: Arc<CommandCentreDnaRecord>,
    pub rna_props: Arc<BTreeMap<RnaPointer, RnaValue>>,
}

/// Transactional mutation handle over [`DataCoreSnapshot`] accumulating outgoing [`Notifier`]s.
#[derive(Debug, Clone)]
pub struct DataCoreTx {
    working: DataCoreSnapshot,
    notifiers: Vec<Notifier>,
}

impl DataCoreTx {
    #[must_use]
    pub fn begin(base: &DataCoreSnapshot) -> Self {
        let mut working = base.clone();
        working.revision = working.revision.saturating_add(1);
        Self {
            working,
            notifiers: Vec::new(),
        }
    }

    #[must_use]
    pub const fn snapshot(&self) -> &DataCoreSnapshot {
        &self.working
    }

    #[must_use]
    pub fn notifiers(&self) -> &[Notifier] {
        &self.notifiers
    }

    pub fn upsert_buffer(&mut self, record: BufferDnaRecord) {
        let id = record.buffer_id;
        Arc::make_mut(&mut self.working.buffers).insert(id, record);
        self.notifiers.push(Notifier {
            mask: NotifierMask::ND_BUFFER | NotifierMask::ND_CORTEX,
            action: NotifierAction::Edited,
            target: Some(EntityUid(id)),
        });
    }

    pub fn mutate_vcs<F: FnOnce(&mut VcsDnaRecord)>(&mut self, action: NotifierAction, f: F) {
        let vcs = Arc::make_mut(&mut self.working.vcs);
        f(vcs);
        let id = vcs.active_repo_id;
        self.notifiers.push(Notifier {
            mask: NotifierMask::ND_VCS,
            action,
            target: Some(EntityUid(id)),
        });
    }

    pub fn mutate_agent<F: FnOnce(&mut AgentDnaRecord)>(&mut self, action: NotifierAction, f: F) {
        let agent = Arc::make_mut(&mut self.working.agent);
        f(agent);
        let id = agent.active_session_id;
        self.notifiers.push(Notifier {
            mask: NotifierMask::ND_AGENT,
            action,
            target: Some(EntityUid(id)),
        });
    }

    pub fn mutate_command_centre<F: FnOnce(&mut CommandCentreDnaRecord)>(&mut self, f: F) {
        let cc = Arc::make_mut(&mut self.working.command_centre);
        f(cc);
        self.notifiers.push(Notifier {
            mask: NotifierMask::ND_COMMAND_CENTRE,
            action: NotifierAction::ProjectSwitched,
            target: None,
        });
    }

    pub fn set_rna_property(&mut self, ptr: RnaPointer, value: RnaValue) {
        let mask = ptr.domain.default_notifier_mask();
        let target = Some(ptr.entity);
        Arc::make_mut(&mut self.working.rna_props).insert(ptr, value);
        self.notifiers.push(Notifier {
            mask,
            action: NotifierAction::PropertyMutated,
            target,
        });
    }

    pub fn push_notifier(&mut self, notifier: Notifier) {
        if !notifier.mask.is_empty() {
            self.notifiers.push(notifier);
        }
    }

    #[must_use]
    pub fn finish(self) -> (DataCoreSnapshot, Vec<Notifier>) {
        (self.working, self.notifiers)
    }
}

/// Undoable `DataCoreSnapshot` timeline supporting standard `undo`/`redo` and `F9` Redo rollback.
#[derive(Debug, Clone)]
pub struct DataCoreHistory {
    snapshots: Vec<DataCoreSnapshot>,
    cursor: usize,
}

impl Default for DataCoreHistory {
    fn default() -> Self {
        Self::new(DataCoreSnapshot::default())
    }
}

impl DataCoreHistory {
    #[must_use]
    pub fn new(initial: DataCoreSnapshot) -> Self {
        Self {
            snapshots: vec![initial],
            cursor: 0,
        }
    }

    #[must_use]
    pub fn current(&self) -> &DataCoreSnapshot {
        &self.snapshots[self.cursor]
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.snapshots.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.snapshots.is_empty()
    }

    /// Commits `tx`, truncating any undone redo tail, pushing the new immutable snapshot, and
    /// routing emitted [`Notifier`]s onto `bus`.
    pub fn commit_tx(&mut self, tx: DataCoreTx, bus: &mut NotifierBus) -> Vec<Notifier> {
        let (snap, notifiers) = tx.finish();
        if self.cursor + 1 < self.snapshots.len() {
            self.snapshots.truncate(self.cursor + 1);
        }
        self.snapshots.push(snap);
        self.cursor = self.snapshots.len() - 1;
        bus.emit_batch(&notifiers);
        notifiers
    }

    pub fn undo(&mut self) -> Option<&DataCoreSnapshot> {
        if self.cursor == 0 {
            return None;
        }
        self.cursor -= 1;
        Some(&self.snapshots[self.cursor])
    }

    pub fn redo(&mut self) -> Option<&DataCoreSnapshot> {
        if self.cursor + 1 >= self.snapshots.len() {
            return None;
        }
        self.cursor += 1;
        Some(&self.snapshots[self.cursor])
    }

    /// Pops the top committed `DataCoreSnapshot` back to `expected_pre_revision` so `F9` Adjust
    /// Last Operation Redo can re-run `Operator::execute` cleanly from the pre-op state.
    pub fn pop_for_f9_redo(&mut self, expected_pre_revision: u64) -> Option<DataCoreSnapshot> {
        if self.cursor == 0 || self.cursor + 1 != self.snapshots.len() {
            return None;
        }
        if self.snapshots[self.cursor - 1].revision != expected_pre_revision {
            return None;
        }
        self.snapshots.pop();
        self.cursor -= 1;
        Some(self.snapshots[self.cursor].clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::planar_mesh::{PlanarScreenMesh, SpaceKind};

    static SAMPLE_PROPS: [RnaPropertyDesc; 2] = [
        RnaPropertyDesc {
            identifier: "tab_size",
            label: "Tab Size",
            prop_type: RnaPropType::Int { min: 1, max: 8 },
            default_val: RnaDefault::Int(4),
            flags: RnaPropFlags::UNDOABLE,
            emits_notifier: NotifierMask::ND_BUFFER,
        },
        RnaPropertyDesc {
            identifier: "readonly_hash",
            label: "Hash",
            prop_type: RnaPropType::Str,
            default_val: RnaDefault::Str("blake3"),
            flags: RnaPropFlags::READ_ONLY,
            emits_notifier: NotifierMask::NONE,
        },
    ];

    static SAMPLE_SCHEMA: RnaStructDesc = RnaStructDesc {
        identifier: "BufferSettings",
        label: "Buffer Settings",
        domain: RnaDomain::Buffer,
        properties: &SAMPLE_PROPS,
    };

    #[test]
    fn rna_pointer_roundtrip_and_schema_validation() {
        let ptr = RnaPointer::new(RnaDomain::Buffer, EntityUid(42), "tab_size");
        assert_eq!(ptr.to_uri(), "rna://buffer/42/tab_size");
        assert_eq!(RnaPointer::parse_uri("rna://buffer/42/tab_size"), Some(ptr));
        assert_eq!(RnaPointer::parse_uri("http://buffer/42/tab_size"), None);
        assert_eq!(
            RnaPointer::parse_uri("rna://command_centre/7/active_rail"),
            Some(RnaPointer::new(
                RnaDomain::CommandCentre,
                EntityUid(7),
                "active_rail"
            ))
        );

        let mut bag = RnaPropBag::from_schema(&SAMPLE_SCHEMA);
        assert_eq!(bag.get_int("tab_size"), Some(4));
        // Clamps 32 -> 8 and emits ND_BUFFER
        assert_eq!(
            bag.set_checked(&SAMPLE_SCHEMA, "tab_size", RnaValue::Int(32)),
            Some(NotifierMask::ND_BUFFER)
        );
        assert_eq!(bag.get_int("tab_size"), Some(8));
        // Rejects read-only mutations and wrong types
        assert_eq!(
            bag.set_checked(
                &SAMPLE_SCHEMA,
                "readonly_hash",
                RnaValue::Str("forged".to_string())
            ),
            None
        );
        assert_eq!(
            bag.set_checked(&SAMPLE_SCHEMA, "tab_size", RnaValue::Bool(true)),
            None
        );
    }

    #[test]
    fn closing_all_scr_areas_preserves_datacore_snapshot_state() {
        let mut history = DataCoreHistory::default();
        let mut bus = NotifierBus::new();

        let mut tx = DataCoreTx::begin(history.current());
        tx.upsert_buffer(BufferDnaRecord {
            buffer_id: 99,
            path: "src/main.rs".to_string(),
            text: "fn main() {}\n".to_string(),
            dirty: true,
            indent_width: 4,
        });
        history.commit_tx(tx, &mut bus);

        let mut mesh = PlanarScreenMesh::new(SpaceKind::Editor);
        mesh.close_all_areas();
        assert_eq!(mesh.area_count(), 0);

        // Domain state in DataCoreHistory remains 100% intact!
        let buf = history.current().buffers.get(&99).unwrap();
        assert_eq!(buf.path, "src/main.rs");
        assert_eq!(buf.text, "fn main() {}\n");

        let (mask, events) = bus.drain_all();
        assert!(mask.contains(NotifierMask::ND_BUFFER));
        assert_eq!(events.len(), 1);
    }
}
