//! Plane-inspired cycles, modules, work items, and symbol contract links,
//! paired with Leantime-inspired OKRs and a low-WIP neurodivergent [`FocusQueue`].

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use interlinked_core::PrefixedId;
use interlinked_cortex::WorkItemState;

use crate::ideas::{IdeaBoard, PmError};

/// Neurodivergent low-cognitive-load WIP cap enforced by [`FocusQueue`].
pub const MAX_FOCUS_WIP: usize = 3;

/// Link binding a work item or block to a concrete source symbol and its contract digest.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SymbolLink {
    pub path: String,
    pub symbol_name: String,
    pub contract_hash: [u8; 32],
}

/// Tracked engineering work item tied to Plane structure, Leantime OKRs, and code symbols.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkItem {
    pub id: PrefixedId,
    pub title: String,
    pub state: WorkItemState,
    pub cycle_id: Option<String>,
    pub module_id: Option<String>,
    pub goal_id: Option<String>,
    pub priority: u8,
    pub symbol_links: Vec<SymbolLink>,
}

/// Objective and Key Result tracker using exact integer permille accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalOkr {
    pub id: String,
    pub title: String,
    pub target_units: u32,
    pub completed_units: u32,
}

impl GoalOkr {
    /// Computes exact integer completion in permille (`0..=1000`), returning `0`
    /// when `target_units == 0`.
    #[must_use]
    pub const fn progress_permille(&self) -> u16 {
        if self.target_units == 0 {
            return 0;
        }
        let capped = if self.completed_units > self.target_units {
            self.target_units
        } else {
            self.completed_units
        };
        let permille = ((capped as u64) * 1_000) / (self.target_units as u64);
        if permille > 1_000 {
            1_000
        } else {
            permille as u16
        }
    }
}

/// Time-boxed Plane iteration cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cycle {
    pub id: String,
    pub name: String,
    pub start_epoch: u64,
    pub end_epoch: u64,
}

/// Logical Plane subsystem or feature module grouping related work items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    pub id: String,
    pub name: String,
}

/// Leantime-inspired neurodivergent low-cognitive-load WIP guard capping active focus items
/// at [`MAX_FOCUS_WIP`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FocusQueue {
    items: Vec<PrefixedId>,
}

impl FocusQueue {
    /// Creates an empty [`FocusQueue`].
    #[must_use]
    pub const fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Adds `item_id` to the active focus queue, rejecting duplicates and refusing
    /// items once [`MAX_FOCUS_WIP`] is reached.
    pub fn push(&mut self, item_id: PrefixedId) -> Result<(), PmError> {
        if self.items.contains(&item_id) {
            return Err(PmError::DuplicateEntry(item_id.to_string()));
        }
        if self.items.len() >= MAX_FOCUS_WIP {
            return Err(PmError::FocusQueueFull {
                limit: MAX_FOCUS_WIP,
            });
        }
        self.items.push(item_id);
        Ok(())
    }

    /// Removes `item_id` from the active focus queue, returning `true` if it was present.
    pub fn complete(&mut self, item_id: &PrefixedId) -> bool {
        if let Some(pos) = self.items.iter().position(|existing| existing == item_id) {
            self.items.remove(pos);
            true
        } else {
            false
        }
    }

    /// Returns the ordered slice of active focus item IDs.
    #[must_use]
    pub fn items(&self) -> &[PrefixedId] {
        &self.items
    }

    /// Returns the number of active items in the focus queue.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` when no items are currently focused.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns `true` when the focus queue has reached [`MAX_FOCUS_WIP`].
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.items.len() >= MAX_FOCUS_WIP
    }
}

/// Pure Ring-1 project management workspace uniting Ideon ideas, Plane execution
/// structure, Leantime OKRs, and the low-WIP [`FocusQueue`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectWorkspace {
    pub ideas: IdeaBoard,
    pub goals: BTreeMap<String, GoalOkr>,
    pub cycles: BTreeMap<String, Cycle>,
    pub modules: BTreeMap<String, Module>,
    pub items: BTreeMap<PrefixedId, WorkItem>,
    pub focus: FocusQueue,
}

impl ProjectWorkspace {
    /// Creates an empty [`ProjectWorkspace`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ideas: IdeaBoard::new(),
            goals: BTreeMap::new(),
            cycles: BTreeMap::new(),
            modules: BTreeMap::new(),
            items: BTreeMap::new(),
            focus: FocusQueue::new(),
        }
    }

    /// Registers a new OKR goal, rejecting blank or duplicate goal identifiers.
    pub fn add_goal(&mut self, goal: GoalOkr) -> Result<(), PmError> {
        validate_non_empty_id(&goal.id, "goal id")?;
        insert_unique(&mut self.goals, goal.id.clone(), goal)
    }

    /// Registers a new iteration cycle, rejecting blank or duplicate cycle identifiers.
    pub fn add_cycle(&mut self, cycle: Cycle) -> Result<(), PmError> {
        validate_non_empty_id(&cycle.id, "cycle id")?;
        insert_unique(&mut self.cycles, cycle.id.clone(), cycle)
    }

    /// Registers a new project module, rejecting blank or duplicate module identifiers.
    pub fn add_module(&mut self, module: Module) -> Result<(), PmError> {
        validate_non_empty_id(&module.id, "module id")?;
        insert_unique(&mut self.modules, module.id.clone(), module)
    }

    /// Inserts or updates a [`WorkItem`] after validating its [`WorkItemState`].
    pub fn upsert_item(&mut self, item: WorkItem) -> Result<(), PmError> {
        item.state
            .validate()
            .map_err(|err| PmError::InvalidWorkItemState(err.to_string()))?;
        self.items.insert(item.id.clone(), item);
        Ok(())
    }

    /// Promotes an idea on `self.ideas` into a tracked [`WorkItem`] in `self.items`.
    pub fn promote_idea(
        &mut self,
        idea_id: &PrefixedId,
        work_item_id: PrefixedId,
    ) -> Result<&WorkItem, PmError> {
        if self.items.contains_key(&work_item_id) {
            return Err(PmError::DuplicateEntry(work_item_id.to_string()));
        }
        let work_item = self
            .ideas
            .promote_to_work_item(idea_id, work_item_id.clone())?;
        match self.items.entry(work_item_id) {
            Entry::Occupied(entry) => Err(PmError::DuplicateEntry(entry.key().to_string())),
            Entry::Vacant(slot) => Ok(slot.insert(work_item)),
        }
    }

    /// Transitions an existing work item to `next` after enforcing `next.validate()`.
    pub fn transition_state(
        &mut self,
        id: &PrefixedId,
        next: WorkItemState,
    ) -> Result<(), PmError> {
        next.validate()
            .map_err(|err| PmError::InvalidWorkItemState(err.to_string()))?;
        let Some(item) = self.items.get_mut(id) else {
            return Err(PmError::WorkItemNotFound);
        };
        item.state = next;
        Ok(())
    }

    /// Scans all work-item [`SymbolLink`]s against `current_hashes`, returning
    /// `(work_item_id, "path::symbol_name")` for every link whose symbol is missing
    /// or whose contract hash has diverged.
    #[must_use]
    pub fn detect_contract_drift(
        &self,
        current_hashes: &BTreeMap<(String, String), [u8; 32]>,
    ) -> Vec<(PrefixedId, String)> {
        let mut drifted = Vec::new();
        for item in self.items.values() {
            for link in &item.symbol_links {
                let key = (link.path.clone(), link.symbol_name.clone());
                let matches = current_hashes
                    .get(&key)
                    .is_some_and(|actual| *actual == link.contract_hash);
                if !matches {
                    drifted.push((
                        item.id.clone(),
                        format!("{}::{}", link.path, link.symbol_name),
                    ));
                }
            }
        }
        drifted
    }

    /// Computes the exact integer OKR progress rollup in permille (`0..=1000`).
    ///
    /// Returns `0` when `goal_id` is unknown, `GoalOkr::progress_permille()` when no
    /// work items are linked to `goal_id`, or the exact integer average of the goal's
    /// direct permille and its linked work-item completion permille (`Merged` or `Closed`).
    #[must_use]
    pub fn okr_rollup_permille(&self, goal_id: &str) -> u16 {
        let Some(goal) = self.goals.get(goal_id) else {
            return 0;
        };
        let direct = u64::from(goal.progress_permille());

        let mut total_linked: u64 = 0;
        let mut completed_linked: u64 = 0;
        for item in self.items.values() {
            if item.goal_id.as_deref() == Some(goal_id) {
                total_linked = total_linked.saturating_add(1);
                if matches!(item.state, WorkItemState::Merged | WorkItemState::Closed) {
                    completed_linked = completed_linked.saturating_add(1);
                }
            }
        }

        if total_linked == 0 {
            return direct as u16;
        }

        let linked_permille = (completed_linked * 1_000) / total_linked;
        let avg = (direct + linked_permille) / 2;
        avg.min(1_000) as u16
    }
}

fn validate_non_empty_id(id: &str, label: &str) -> Result<(), PmError> {
    if id.trim().is_empty() {
        return Err(PmError::InvalidId(format!("{label} must not be blank")));
    }
    Ok(())
}

fn insert_unique<V>(map: &mut BTreeMap<String, V>, key: String, value: V) -> Result<(), PmError> {
    match map.entry(key) {
        Entry::Occupied(entry) => Err(PmError::DuplicateEntry(entry.key().clone())),
        Entry::Vacant(slot) => {
            slot.insert(value);
            Ok(())
        }
    }
}
