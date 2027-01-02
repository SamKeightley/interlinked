//! Clean-room `QUndoCommand::mergeWith()` transaction history with `clean_epoch` save barrier,
//! `MergedToNoOp` self-deletion, nested `MacroTxGuard`, and Blender-style `pop_for_f9_redo`.

use std::marker::PhantomData;

/// Result of attempting to coalesce a newly pushed transaction into the previous one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeOutcome {
    /// Absorbed `next` into `self`; history length and cursor stay unchanged.
    Merged,
    /// `self` and `next` cancelled each other out; the entry is auto-popped from history.
    MergedToNoOp,
    /// Incompatible transactions; `next` is pushed as a distinct undo step.
    Separate,
}

/// Reversible state mutation that may coalesce with an adjacent transaction.
pub trait CoalescableTx<S> {
    /// Applies the transaction forward onto `state`.
    fn apply(&mut self, state: &mut S);

    /// Reverts the transaction on `state`.
    fn undo(&mut self, state: &mut S);

    /// Attempts to fold `next` (already applied after `self`) into `self`.
    fn merge_with(&mut self, _next: &Self) -> MergeOutcome {
        MergeOutcome::Separate
    }

    /// Human-readable label for undo/redo menus.
    fn label(&self) -> &str {
        "tx"
    }
}

enum HistoryEntry<T> {
    Single(T),
    Macro { label: String, steps: Vec<T> },
}

impl<T> HistoryEntry<T> {
    fn label<S>(&self) -> &str
    where
        T: CoalescableTx<S>,
    {
        match self {
            Self::Single(tx) => tx.label(),
            Self::Macro { label, .. } => label.as_str(),
        }
    }
}

/// Linear undo/redo history with coalescing, save-point barriers, nested macros, and F9 pop.
pub struct CoalescedHistory<S, T> {
    entries: Vec<HistoryEntry<T>>,
    cursor: usize,
    clean_epoch: Option<usize>,
    macro_stack: Vec<(String, Vec<T>)>,
    _state: PhantomData<fn(&mut S)>,
}

impl<S, T> Default for CoalescedHistory<S, T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S, T> CoalescedHistory<S, T> {
    /// Creates an empty history whose initial state (`cursor == 0`) is marked clean.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            cursor: 0,
            clean_epoch: Some(0),
            macro_stack: Vec::new(),
            _state: PhantomData,
        }
    }

    /// Marks the current cursor position as the persisted clean save barrier.
    pub fn mark_clean(&mut self) {
        self.clean_epoch = Some(self.cursor);
    }

    /// Returns `true` iff the current state equals the saved clean epoch and no macro is open.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.macro_stack.is_empty() && self.clean_epoch == Some(self.cursor)
    }

    #[must_use]
    pub fn can_undo(&self) -> bool {
        self.macro_stack.is_empty() && self.cursor > 0
    }

    #[must_use]
    pub fn can_redo(&self) -> bool {
        self.macro_stack.is_empty() && self.cursor < self.entries.len()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    #[must_use]
    pub fn in_macro(&self) -> bool {
        !self.macro_stack.is_empty()
    }

    #[must_use]
    pub fn macro_depth(&self) -> usize {
        self.macro_stack.len()
    }

    fn truncate_redo_tail(&mut self) {
        if self.cursor < self.entries.len() {
            self.entries.truncate(self.cursor);
            if let Some(clean) = self.clean_epoch
                && clean > self.cursor
            {
                self.clean_epoch = None;
            }
        }
    }
}

impl<S, T: CoalescableTx<S>> CoalescedHistory<S, T> {
    /// Returns the label of the most recently applied entry at `cursor - 1`, if any.
    #[must_use]
    pub fn last_label(&self) -> Option<&str> {
        self.cursor
            .checked_sub(1)
            .and_then(|idx| self.entries.get(idx))
            .map(|entry| entry.label::<S>())
    }

    /// Applies `tx` to `state` and records it, coalescing unless blocked by `clean_epoch`.
    pub fn push(&mut self, state: &mut S, mut tx: T) {
        tx.apply(state);
        if self.in_macro() {
            self.push_into_macro(tx);
            return;
        }
        self.truncate_redo_tail();
        if self.try_coalesce_top(&tx) {
            return;
        }
        self.entries.push(HistoryEntry::Single(tx));
        self.cursor += 1;
    }

    fn push_into_macro(&mut self, tx: T) {
        if let Some((_, steps)) = self.macro_stack.last_mut() {
            if let Some(prev) = steps.last_mut() {
                match prev.merge_with(&tx) {
                    MergeOutcome::Merged => return,
                    MergeOutcome::MergedToNoOp => {
                        steps.pop();
                        return;
                    }
                    MergeOutcome::Separate => {}
                }
            }
            steps.push(tx);
        }
    }

    /// Attempts to merge `tx` with the top `Single` entry if no save barrier sits at `cursor`.
    /// Returns `true` if `tx` was consumed (`Merged` or `MergedToNoOp`).
    fn try_coalesce_top(&mut self, tx: &T) -> bool {
        if self.cursor == 0 || self.clean_epoch == Some(self.cursor) {
            return false;
        }
        let Some(HistoryEntry::Single(prev)) = self.entries.get_mut(self.cursor - 1) else {
            return false;
        };
        match prev.merge_with(tx) {
            MergeOutcome::Merged => true,
            MergeOutcome::MergedToNoOp => {
                self.entries.pop();
                self.cursor -= 1;
                true
            }
            MergeOutcome::Separate => false,
        }
    }

    /// Undoes the entry immediately before `cursor`. Returns `false` if unavailable or in a macro.
    pub fn undo(&mut self, state: &mut S) -> bool {
        if !self.can_undo() {
            return false;
        }
        self.cursor -= 1;
        if let Some(entry) = self.entries.get_mut(self.cursor) {
            match entry {
                HistoryEntry::Single(tx) => tx.undo(state),
                HistoryEntry::Macro { steps, .. } => {
                    for tx in steps.iter_mut().rev() {
                        tx.undo(state);
                    }
                }
            }
        }
        true
    }

    /// Redoes the entry at `cursor`. Returns `false` if unavailable or in a macro.
    pub fn redo(&mut self, state: &mut S) -> bool {
        if !self.can_redo() {
            return false;
        }
        if let Some(entry) = self.entries.get_mut(self.cursor) {
            match entry {
                HistoryEntry::Single(tx) => tx.apply(state),
                HistoryEntry::Macro { steps, .. } => {
                    for tx in steps.iter_mut() {
                        tx.apply(state);
                    }
                }
            }
        }
        self.cursor += 1;
        true
    }

    /// Blender-style F9 "Adjust Last Operation": reverts and removes the top single transaction
    /// so the caller can mutate its parameters and re-push it.
    pub fn pop_for_f9_redo(&mut self, state: &mut S) -> Option<T> {
        if !self.can_undo() {
            return None;
        }
        let is_single = matches!(
            self.entries.get(self.cursor - 1),
            Some(HistoryEntry::Single(_))
        );
        if !is_single {
            return None;
        }
        self.truncate_redo_tail();
        if self.clean_epoch == Some(self.cursor) {
            self.clean_epoch = None;
        }
        let entry = self.entries.pop()?;
        self.cursor -= 1;
        match entry {
            HistoryEntry::Single(mut tx) => {
                tx.undo(state);
                Some(tx)
            }
            HistoryEntry::Macro { .. } => None,
        }
    }

    /// Opens a (possibly nested) macro transaction group.
    pub fn begin_macro(&mut self, label: impl Into<String>) {
        self.macro_stack.push((label.into(), Vec::new()));
    }

    /// Closes the innermost macro group; commits an atomic `Macro` entry when depth reaches 0.
    pub fn end_macro(&mut self) -> bool {
        let Some((label, steps)) = self.macro_stack.pop() else {
            return false;
        };
        if let Some((_, parent_steps)) = self.macro_stack.last_mut() {
            parent_steps.extend(steps);
            return true;
        }
        if !steps.is_empty() {
            self.truncate_redo_tail();
            self.entries.push(HistoryEntry::Macro { label, steps });
            self.cursor += 1;
        }
        true
    }

    /// Opens a scoped [`MacroTxGuard`] that automatically calls [`Self::end_macro`] on drop.
    pub fn macro_guard(&mut self, label: impl Into<String>) -> MacroTxGuard<'_, S, T> {
        MacroTxGuard::new(self, label)
    }
}

/// RAII guard guaranteeing balanced `begin_macro` / `end_macro` calls even across early returns.
pub struct MacroTxGuard<'a, S, T: CoalescableTx<S>> {
    history: &'a mut CoalescedHistory<S, T>,
    closed: bool,
}

impl<'a, S, T: CoalescableTx<S>> MacroTxGuard<'a, S, T> {
    pub fn new(history: &'a mut CoalescedHistory<S, T>, label: impl Into<String>) -> Self {
        history.begin_macro(label);
        Self {
            history,
            closed: false,
        }
    }

    pub fn push(&mut self, state: &mut S, tx: T) {
        self.history.push(state, tx);
    }

    pub fn nested(&mut self, label: impl Into<String>) -> MacroTxGuard<'_, S, T> {
        MacroTxGuard::new(self.history, label)
    }

    /// Explicitly closes the macro group.
    pub fn commit(mut self) {
        if !self.closed {
            self.closed = true;
            self.history.end_macro();
        }
    }
}

impl<S, T: CoalescableTx<S>> Drop for MacroTxGuard<'_, S, T> {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            self.history.end_macro();
        }
    }
}
