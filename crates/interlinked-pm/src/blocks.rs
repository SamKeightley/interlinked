//! AppFlowy-inspired structured block documents and a zero-copy [`ItemModel`]
//! adapter projecting [`WorkItem`] collections into live Kanban and Table boards.

use interlinked_cortex::WorkItemState;
use interlinked_model::{ItemModel, ModelRowId, RoleMask, RoleSink, RoleValue};

use crate::work::{ProjectWorkspace, SymbolLink, WorkItem};

/// Role bitmask for [`WorkItem::title`] (`RoleValue::Text`).
pub const ROLE_TITLE: RoleMask = RoleMask(1);
/// Role bitmask for [`WorkItem::state`] (`RoleValue::Text`).
pub const ROLE_STATE: RoleMask = RoleMask(2);
/// Role bitmask for [`WorkItem::priority`] (`RoleValue::Int`).
pub const ROLE_PRIORITY: RoleMask = RoleMask(4);
/// Role bitmask for [`WorkItem::cycle_id`] (`RoleValue::Text` or `RoleValue::Empty`).
pub const ROLE_CYCLE: RoleMask = RoleMask(8);
/// Role bitmask for [`WorkItem::module_id`] (`RoleValue::Text` or `RoleValue::Empty`).
pub const ROLE_MODULE: RoleMask = RoleMask(16);

const WORK_ITEM_COLUMNS: usize = 5;

/// Stable 64-bit identifier for a block within a [`BlockDoc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId(pub u64);

/// Variant payload for an AppFlowy-style structured document block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockKind {
    Heading { level: u8, text: String },
    Paragraph(String),
    Todo { text: String, done: bool },
    Code { lang: String, source: String },
    Callout(String),
    SymbolRef(SymbolLink),
}

/// Identified block node inside a [`BlockDoc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub id: BlockId,
    pub kind: BlockKind,
}

/// Ordered AppFlowy-style block document with interactive todo toggling and symbol
/// reference extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDoc {
    blocks: Vec<Block>,
    next_id: u64,
}

impl Default for BlockDoc {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockDoc {
    /// Creates an empty [`BlockDoc`] with monotonic IDs starting at `BlockId(1)`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            blocks: Vec::new(),
            next_id: 1,
        }
    }

    /// Appends a block and returns its assigned [`BlockId`].
    pub fn push_block(&mut self, kind: BlockKind) -> BlockId {
        let id = BlockId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.blocks.push(Block { id, kind });
        id
    }

    /// Toggles the `done` state of a `BlockKind::Todo` block, returning its new value
    /// or `None` if `id` does not exist or is not a todo block.
    pub fn toggle_todo(&mut self, id: BlockId) -> Option<bool> {
        let block = self.blocks.iter_mut().find(|entry| entry.id == id)?;
        match &mut block.kind {
            BlockKind::Todo { done, .. } => {
                *done = !*done;
                Some(*done)
            }
            _ => None,
        }
    }

    /// Returns the ordered slice of blocks in this document.
    #[must_use]
    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    /// Returns the next monotonic block identifier to be assigned.
    #[must_use]
    pub(crate) const fn next_id(&self) -> u64 {
        self.next_id
    }

    /// Reconstructs a [`BlockDoc`] from validated persisted parts.
    #[must_use]
    pub(crate) const fn from_parts(blocks: Vec<Block>, next_id: u64) -> Self {
        Self { blocks, next_id }
    }

    /// Collects all [`SymbolLink`] references embedded via `BlockKind::SymbolRef`.
    #[must_use]
    pub fn referenced_symbols(&self) -> Vec<&SymbolLink> {
        self.blocks
            .iter()
            .filter_map(|block| match &block.kind {
                BlockKind::SymbolRef(link) => Some(link),
                _ => None,
            })
            .collect()
    }
}

/// Canonical lowercase label for a [`WorkItemState`], exposed via [`ROLE_STATE`].
#[must_use]
pub const fn work_item_state_label(state: &WorkItemState) -> &'static str {
    match state {
        WorkItemState::NotStarted => "not_started",
        WorkItemState::Working => "working",
        WorkItemState::Waiting { .. } => "waiting",
        WorkItemState::NeedsAnswer { .. } => "needs_answer",
        WorkItemState::OnHold => "on_hold",
        WorkItemState::Merged => "merged",
        WorkItemState::Closed => "closed",
    }
}

/// Ordered [`WorkItem`] table implementing [`ItemModel`] so `FilterProxy` and `SortProxy`
/// can project live Kanban and Table views without copying rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkItemModel {
    rows: Vec<(ModelRowId, WorkItem)>,
    next_row_id: u64,
}

impl Default for WorkItemModel {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkItemModel {
    /// Creates an empty [`WorkItemModel`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rows: Vec::new(),
            next_row_id: 1,
        }
    }

    /// Builds a [`WorkItemModel`] from an ordered vector of work items.
    #[must_use]
    pub fn from_items(items: Vec<WorkItem>) -> Self {
        let mut model = Self::new();
        for item in items {
            model.push(item);
        }
        model
    }

    /// Snapshots all work items from a [`ProjectWorkspace`] in deterministic ID order.
    #[must_use]
    pub fn from_workspace(workspace: &ProjectWorkspace) -> Self {
        let items = workspace.items.values().cloned().collect();
        Self::from_items(items)
    }

    /// Appends a [`WorkItem`] and returns its stable [`ModelRowId`].
    pub fn push(&mut self, item: WorkItem) -> ModelRowId {
        let id = ModelRowId(self.next_row_id);
        self.next_row_id = self.next_row_id.saturating_add(1);
        self.rows.push((id, item));
        id
    }

    /// Returns a reference to the [`WorkItem`] at `row`, if in bounds.
    #[must_use]
    pub fn get(&self, row: usize) -> Option<&WorkItem> {
        self.rows.get(row).map(|(_, item)| item)
    }

    /// Returns the number of rows in the model.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Returns `true` when the model contains no work items.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

impl ItemModel for WorkItemModel {
    fn row_count(&self) -> usize {
        self.rows.len()
    }

    fn column_count(&self) -> usize {
        WORK_ITEM_COLUMNS
    }

    fn row_key(&self, row: usize) -> Option<ModelRowId> {
        self.rows.get(row).map(|(id, _)| *id)
    }

    fn fetch_roles(&self, row: usize, column: usize, mask: RoleMask, sink: &mut RoleSink) {
        if column >= WORK_ITEM_COLUMNS {
            return;
        }
        let Some((_, item)) = self.rows.get(row) else {
            return;
        };

        if mask.contains(ROLE_TITLE) {
            sink.set(ROLE_TITLE, RoleValue::Text(item.title.clone()));
        }
        if mask.contains(ROLE_STATE) {
            sink.set(
                ROLE_STATE,
                RoleValue::Text(work_item_state_label(&item.state).to_string()),
            );
        }
        if mask.contains(ROLE_PRIORITY) {
            sink.set(ROLE_PRIORITY, RoleValue::Int(i64::from(item.priority)));
        }
        if mask.contains(ROLE_CYCLE) {
            let value = match &item.cycle_id {
                Some(cycle) => RoleValue::Text(cycle.clone()),
                None => RoleValue::Empty,
            };
            sink.set(ROLE_CYCLE, value);
        }
        if mask.contains(ROLE_MODULE) {
            let value = match &item.module_id {
                Some(module) => RoleValue::Text(module.clone()),
                None => RoleValue::Empty,
            };
            sink.set(ROLE_MODULE, value);
        }
    }
}
