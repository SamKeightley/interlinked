//! Transactional [`OpLog`] supporting `< 1 us` `O(1)` `rewind_green`, `undo`, `redo`,
//! and [`ShadowCapsule`] failure/invariant anchor registry.

use std::collections::BTreeMap;

use drongo_cas::ObjectId;
use drongo_syntax::SymbolId;
use interlinked_crypto::blake3_hash;

/// 128-byte-class failure/green-anchor capsule binding a broken `(contract_hash, bad_body_hash)`
/// attempt to the last verified `green_root`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowCapsule {
    pub symbol_id: SymbolId,
    pub contract_hash: [u8; 32],
    pub bad_body_hash: [u8; 32],
    pub green_root: [u8; 32],
    pub unix_ms: u64,
    pub note: String,
}

impl ShadowCapsule {
    /// Computes a content-addressed BLAKE3 identifier for this capsule.
    #[must_use]
    pub fn capsule_id(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(128 + self.note.len());
        buf.extend_from_slice(&self.symbol_id.0.to_le_bytes());
        buf.extend_from_slice(&self.contract_hash);
        buf.extend_from_slice(&self.bad_body_hash);
        buf.extend_from_slice(&self.green_root);
        buf.extend_from_slice(&self.unix_ms.to_le_bytes());
        buf.extend_from_slice(self.note.as_bytes());
        blake3_hash(&buf)
    }
}

/// Immutable operation entry inside [`OpLog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpEntry {
    pub seq: u64,
    pub description: String,
    pub root: ObjectId,
    pub is_green: bool,
}

/// Transactional operation log with `< 1 us` `O(1)` `rewind_green`, `undo`, `redo`,
/// and per-symbol [`ShadowCapsule`] lookup.
#[derive(Debug, Clone, Default)]
pub struct OpLog {
    entries: Vec<OpEntry>,
    cursor: Option<usize>,
    next_seq: u64,
    last_green: Option<ObjectId>,
    capsules: BTreeMap<SymbolId, Vec<ShadowCapsule>>,
}

impl OpLog {
    /// Creates an empty transactional operation log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a new operation pointing to `root`, truncating any undone redo tail.
    pub fn record_op(&mut self, desc: &str, root: ObjectId) {
        self.truncate_redo_tail();
        let seq = self.alloc_seq();
        self.entries.push(OpEntry {
            seq,
            description: desc.to_string(),
            root,
            is_green: false,
        });
        self.cursor = Some(self.entries.len() - 1);
    }

    /// Marks `root` as the latest verified green snapshot (`< 1 us`).
    ///
    /// If the active cursor already points to `root`, promotes that entry to `is_green = true`
    /// in place without adding a duplicate undo step; otherwise appends a green anchor entry.
    pub fn record_green(&mut self, root: ObjectId) {
        self.last_green = Some(root);
        if let Some(idx) = self.cursor
            && let Some(entry) = self.entries.get_mut(idx)
            && entry.root == root
        {
            entry.is_green = true;
            return;
        }
        self.truncate_redo_tail();
        let seq = self.alloc_seq();
        self.entries.push(OpEntry {
            seq,
            description: "green".to_string(),
            root,
            is_green: true,
        });
        self.cursor = Some(self.entries.len() - 1);
    }

    /// Rewinds immediately (`< 1 us` `O(1)`) to the most recent green snapshot, if one exists.
    pub fn rewind_green(&mut self) -> Option<ObjectId> {
        let green = self.last_green?;
        if self.current_root() != Some(green) {
            self.truncate_redo_tail();
            let seq = self.alloc_seq();
            self.entries.push(OpEntry {
                seq,
                description: "rewind --green".to_string(),
                root: green,
                is_green: true,
            });
            self.cursor = Some(self.entries.len() - 1);
        }
        Some(green)
    }

    /// Steps backward one operation in the history stack and returns the restored `ObjectId`.
    pub fn undo(&mut self) -> Option<ObjectId> {
        let idx = self.cursor?;
        if idx == 0 {
            return None;
        }
        let prev = idx - 1;
        self.cursor = Some(prev);
        self.entries.get(prev).map(|e| e.root)
    }

    /// Steps forward one previously undone operation and returns the restored `ObjectId`.
    pub fn redo(&mut self) -> Option<ObjectId> {
        let idx = self.cursor?;
        let next = idx + 1;
        let entry = self.entries.get(next)?;
        self.cursor = Some(next);
        Some(entry.root)
    }

    /// Returns the currently active `ObjectId` at the cursor, if any.
    #[must_use]
    pub fn current_root(&self) -> Option<ObjectId> {
        let idx = self.cursor?;
        self.entries.get(idx).map(|e| e.root)
    }

    /// Returns all committed operation entries up to and including any redo tail.
    #[must_use]
    pub fn entries(&self) -> &[OpEntry] {
        &self.entries
    }

    /// Returns the number of recorded entries in the log.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no operations have been recorded.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Registers a [`ShadowCapsule`] indexed under its `symbol_id`.
    pub fn record_capsule(&mut self, capsule: ShadowCapsule) {
        self.capsules
            .entry(capsule.symbol_id)
            .or_default()
            .push(capsule);
    }

    /// Returns all [`ShadowCapsule`]s recorded for `symbol_id`.
    #[must_use]
    pub fn capsules_for(&self, symbol_id: SymbolId) -> &[ShadowCapsule] {
        self.capsules.get(&symbol_id).map_or(&[], Vec::as_slice)
    }

    fn truncate_redo_tail(&mut self) {
        if let Some(idx) = self.cursor
            && idx + 1 < self.entries.len()
        {
            self.entries.truncate(idx + 1);
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undo_redo_rewind_green_and_shadow_capsules_roundtrip() {
        let r0 = ObjectId::from_bytes(b"tree-0");
        let r1 = ObjectId::from_bytes(b"tree-1-green");
        let r2 = ObjectId::from_bytes(b"tree-2-broken");
        let r3 = ObjectId::from_bytes(b"tree-3-branch");

        let mut log = OpLog::new();
        assert!(log.is_empty());
        assert_eq!(log.rewind_green(), None);
        assert_eq!(log.undo(), None);
        assert_eq!(log.redo(), None);

        log.record_op("init", r0);
        log.record_op("implement feature", r1);
        log.record_green(r1);
        // Promoting r1 in-place must not duplicate r1 on the undo stack.
        assert_eq!(log.len(), 2);

        log.record_op("bad refactor", r2);
        assert_eq!(log.current_root(), Some(r2));

        assert_eq!(log.undo(), Some(r1));
        assert_eq!(log.undo(), Some(r0));
        assert_eq!(log.undo(), None);
        assert_eq!(log.redo(), Some(r1));
        assert_eq!(log.redo(), Some(r2));
        assert_eq!(log.redo(), None);

        // Rewind directly to last green root r1.
        assert_eq!(log.rewind_green(), Some(r1));
        assert_eq!(log.current_root(), Some(r1));

        // Undo after rewind returns to r2, and recording r3 truncates the redo tail.
        assert_eq!(log.undo(), Some(r2));
        log.record_op("alternative fix", r3);
        assert_eq!(log.redo(), None);
        assert_eq!(log.current_root(), Some(r3));
        verify_shadow_capsule_storage(&mut log, r1);
    }

    fn verify_shadow_capsule_storage(log: &mut OpLog, r1: ObjectId) {
        let sym = SymbolId(777);
        let cap = ShadowCapsule {
            symbol_id: sym,
            contract_hash: [0x11; 32],
            bad_body_hash: [0x22; 32],
            green_root: r1.0,
            unix_ms: 1_767_000_000_000,
            note: "panicked on empty slice".to_string(),
        };
        assert_ne!(cap.capsule_id(), [0u8; 32]);
        log.record_capsule(cap.clone());
        assert_eq!(log.capsules_for(sym), &[cap]);
        assert!(log.capsules_for(SymbolId(999)).is_empty());
    }
}
