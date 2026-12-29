//! In-process `DrongoAgentTool` (`QuerySymbol`, `PatchSymbol`, `SemanticGraph`), multi-tool
//! read-only vs. mutating batch partitioner (`partition_tool_batches`), Copy-on-Write
//! [`OverlayGreenTree`] (`< 1 us` `rewind_green`), and Curry-Howard [`ZeroHistoryWorker`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use drongo_syntax::{
    Language, ParsedFile, SymbolCaps, SymbolId, SymbolNode, TokenKind, lex_spans, parse_source,
    reconstruct,
};
use interlinked_crypto::blake3_hash;

use super::{AgentDispatchError, GreenSnapshotId, WorkSpec, WorkerTypestate};

const STICKY_SECURITY_CAPS: u32 =
    SymbolCaps::FROZEN_WIRE | SymbolCaps::FORBID_UNSAFE | SymbolCaps::GATED_DOCTRINE;

/// Scans `src` via `drongo_syntax::lex_spans`, returning `true` if an `unsafe` keyword token
/// occurs outside comments and string/character literals (`SymbolCaps::FORBID_UNSAFE`, `DRG-02`).
#[must_use]
pub fn contains_unsafe_code_token(path_hint: &str, src: &str) -> bool {
    let lang = Language::detect(path_hint, src);
    for span in lex_spans(lang, src) {
        if span.kind == TokenKind::Ident && span.slice(src) == "unsafe" {
            return true;
        }
    }
    false
}

/// Concurrency classification for multi-tool LLM turns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolConcurrencyClass {
    ReadOnlyParallel,
    ExclusiveMutating,
}

/// In-process `SymbolId` CST agent tool replacing full-file text reads & fuzzy line patches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrongoAgentTool {
    QuerySymbol {
        symbol_id: SymbolId,
        full_body: bool,
    },
    PatchSymbol {
        base_snapshot: GreenSnapshotId,
        symbol_id: SymbolId,
        new_source: String,
    },
    SemanticGraph {
        symbol_id: SymbolId,
    },
}

impl DrongoAgentTool {
    #[inline]
    #[must_use]
    pub const fn concurrency_class(&self) -> ToolConcurrencyClass {
        match self {
            Self::QuerySymbol { .. } | Self::SemanticGraph { .. } => {
                ToolConcurrencyClass::ReadOnlyParallel
            }
            Self::PatchSymbol { .. } => ToolConcurrencyClass::ExclusiveMutating,
        }
    }
}

/// Tool call queued inside a single model turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedToolCall {
    pub call_id: String,
    pub tool: DrongoAgentTool,
}

/// Partitioned execution stage: either `1..N` parallel read-only calls or `1` exclusive barrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolExecutionBatch {
    pub class: ToolConcurrencyClass,
    pub calls: Vec<QueuedToolCall>,
}

/// Partitions a multi-tool turn into maximal contiguous `ReadOnlyParallel` batches separated by
/// single-call `ExclusiveMutating` barriers.
#[must_use]
pub fn partition_tool_batches(calls: Vec<QueuedToolCall>) -> Vec<ToolExecutionBatch> {
    let mut batches: Vec<ToolExecutionBatch> = Vec::new();
    for call in calls {
        match call.tool.concurrency_class() {
            ToolConcurrencyClass::ReadOnlyParallel => {
                if let Some(last) = batches.last_mut()
                    && last.class == ToolConcurrencyClass::ReadOnlyParallel
                {
                    last.calls.push(call);
                } else {
                    batches.push(ToolExecutionBatch {
                        class: ToolConcurrencyClass::ReadOnlyParallel,
                        calls: vec![call],
                    });
                }
            }
            ToolConcurrencyClass::ExclusiveMutating => {
                batches.push(ToolExecutionBatch {
                    class: ToolConcurrencyClass::ExclusiveMutating,
                    calls: vec![call],
                });
            }
        }
    }
    batches
}

/// Copy-on-Write in-memory Green CST overlay supporting `< 1 us` `O(1)` `rewind_green`.
#[derive(Debug, Clone)]
pub struct OverlayGreenTree {
    current_id: GreenSnapshotId,
    files: Arc<BTreeMap<String, Arc<ParsedFile>>>,
    snapshots: BTreeMap<GreenSnapshotId, Arc<BTreeMap<String, Arc<ParsedFile>>>>,
}

impl Default for OverlayGreenTree {
    fn default() -> Self {
        Self::from_sources(&[])
    }
}

impl OverlayGreenTree {
    #[must_use]
    pub fn from_sources(sources: &[(&str, &str)]) -> Self {
        let mut map = BTreeMap::new();
        for &(path, src) in sources {
            map.insert(path.to_string(), Arc::new(parse_source(path, src)));
        }
        let files = Arc::new(map);
        let current_id = compute_green_snapshot_id(&files);
        let mut snapshots = BTreeMap::new();
        snapshots.insert(current_id, Arc::clone(&files));
        Self {
            current_id,
            files,
            snapshots,
        }
    }

    #[inline]
    #[must_use]
    pub const fn current_id(&self) -> GreenSnapshotId {
        self.current_id
    }

    /// Forks a per-worker CoW `OverlayGreenTree` sharing all immutable `Arc<ParsedFile>` trees in `O(1)`.
    #[must_use]
    pub fn fork_worker_overlay(&self) -> Self {
        self.clone()
    }

    /// Rewinds the active overlay root to `target` in `< 1 us` `O(1)` pointer switch.
    pub fn rewind_green(&mut self, target: GreenSnapshotId) -> bool {
        let Some(saved) = self.snapshots.get(&target) else {
            return false;
        };
        self.files = Arc::clone(saved);
        self.current_id = target;
        true
    }

    /// Returns `true` if `snapshot` is recorded in this overlay's snapshot table.
    #[must_use]
    pub fn has_snapshot(&self, snapshot: GreenSnapshotId) -> bool {
        self.snapshots.contains_key(&snapshot)
    }

    #[must_use]
    pub fn find_symbol(&self, symbol_id: SymbolId) -> Option<(&str, &SymbolNode)> {
        find_symbol_in_files(self.files.as_ref(), symbol_id)
    }

    /// Looks up `symbol_id` inside a specific historical [`GreenSnapshotId`].
    #[must_use]
    pub fn find_symbol_at(
        &self,
        snapshot: GreenSnapshotId,
        symbol_id: SymbolId,
    ) -> Option<(&str, &SymbolNode)> {
        let files = self.snapshots.get(&snapshot)?;
        find_symbol_in_files(files.as_ref(), symbol_id)
    }

    #[must_use]
    pub fn reconstruct_file(&self, path: &str) -> Option<String> {
        self.files.get(path).map(|p| reconstruct(p))
    }

    /// Replaces `symbol_id` inside its containing `ParsedFile`, reparsing losslessly while
    /// preserving the persistent `SymbolId` and sticky security `SymbolCaps`, and records the new `GreenSnapshotId`.
    pub fn patch_symbol_source(
        &mut self,
        symbol_id: SymbolId,
        new_symbol_source: &str,
    ) -> Option<GreenSnapshotId> {
        let mut next_map = (*self.files).clone();
        let target_path = splice_one_symbol_into_map(&mut next_map, symbol_id, new_symbol_source)?;
        recompute_file_totals(&mut next_map, &target_path);

        let next_arc = Arc::new(next_map);
        let next_id = compute_green_snapshot_id(&next_arc);
        self.snapshots.insert(next_id, Arc::clone(&next_arc));
        self.files = next_arc;
        self.current_id = next_id;
        Some(next_id)
    }

    /// Atomically splices `symbols` from `donor` onto `self`, leaving all non-target symbols on
    /// `self` untouched so disjoint concurrent worker overlays merge without clobbering each other.
    pub fn splice_symbols_from(
        &mut self,
        donor: &Self,
        symbols: &[SymbolId],
    ) -> Option<GreenSnapshotId> {
        if symbols.is_empty() {
            return Some(self.current_id);
        }
        let mut next_map = (*self.files).clone();
        let mut dirty_paths = BTreeSet::new();

        for &symbol_id in symbols {
            let (_, donor_node) = donor.find_symbol(symbol_id)?;
            let path =
                splice_one_symbol_into_map(&mut next_map, symbol_id, &donor_node.raw_source)?;
            dirty_paths.insert(path);
        }

        for path in dirty_paths {
            recompute_file_totals(&mut next_map, &path);
        }

        let next_arc = Arc::new(next_map);
        let next_id = compute_green_snapshot_id(&next_arc);
        self.snapshots.insert(next_id, Arc::clone(&next_arc));
        self.files = next_arc;
        self.current_id = next_id;
        Some(next_id)
    }
}

fn find_symbol_in_files(
    files: &BTreeMap<String, Arc<ParsedFile>>,
    symbol_id: SymbolId,
) -> Option<(&str, &SymbolNode)> {
    for (path, parsed) in files {
        if let Some(sym) = parsed.symbols.iter().find(|s| s.id == symbol_id) {
            return Some((path.as_str(), sym));
        }
    }
    None
}

fn locate_symbol_in_map(
    files: &BTreeMap<String, Arc<ParsedFile>>,
    symbol_id: SymbolId,
) -> Option<(String, usize)> {
    for (path, parsed) in files {
        if let Some(idx) = parsed.symbols.iter().position(|s| s.id == symbol_id) {
            return Some((path.clone(), idx));
        }
    }
    None
}

fn splice_one_symbol_into_map(
    files: &mut BTreeMap<String, Arc<ParsedFile>>,
    symbol_id: SymbolId,
    new_symbol_source: &str,
) -> Option<String> {
    let (target_path, sym_idx) = locate_symbol_in_map(files, symbol_id)?;
    let old_parsed = files.get(&target_path)?.as_ref();

    let reparsed_item = parse_source(&target_path, new_symbol_source);
    let mut replacement = reparsed_item.symbols.first()?.clone();
    replacement.id = symbol_id;
    replacement.caps.0 |= old_parsed.symbols[sym_idx].caps.0 & STICKY_SECURITY_CAPS;
    replacement
        .trailing_trivia
        .clone_from(&old_parsed.symbols[sym_idx].trailing_trivia);

    let mut updated_file = old_parsed.clone();
    updated_file.symbols[sym_idx] = replacement;
    files.insert(target_path.clone(), Arc::new(updated_file));
    Some(target_path)
}

fn recompute_file_totals(files: &mut BTreeMap<String, Arc<ParsedFile>>, path: &str) {
    let Some(file_arc) = files.get(path) else {
        return;
    };
    let mut updated = (**file_arc).clone();
    let full_text = reconstruct(&updated);
    updated.total_bytes = full_text.len();
    updated.total_utf16 = full_text.encode_utf16().count();
    updated.total_lines = if full_text.is_empty() {
        0
    } else {
        full_text.lines().count()
    };
    files.insert(path.to_string(), Arc::new(updated));
}

fn compute_green_snapshot_id(files: &BTreeMap<String, Arc<ParsedFile>>) -> GreenSnapshotId {
    let mut acc = Vec::from(&b"DRONGO.GREEN_ROOT.V1\0"[..]);
    for (path, parsed) in files {
        acc.extend_from_slice(&(path.len() as u32).to_le_bytes());
        acc.extend_from_slice(path.as_bytes());
        acc.extend_from_slice(parsed.leading_trivia.as_bytes());
        for sym in &parsed.symbols {
            acc.extend_from_slice(&sym.id.0.to_le_bytes());
            acc.extend_from_slice(&sym.contract_hash);
            acc.extend_from_slice(&sym.body_hash);
            acc.extend_from_slice(&sym.trivia_hash);
        }
    }
    GreenSnapshotId(blake3_hash(&acc))
}

/// Isolated **Zero-History Scoped Worker** swimlane (`0` chat transcript history!).
#[derive(Debug, Clone)]
pub struct ZeroHistoryWorker {
    pub spec: WorkSpec,
    pub typestate: WorkerTypestate,
    pub overlay: OverlayGreenTree,
    pub observed_bodies: BTreeMap<SymbolId, [u8; 32]>,
    pub mutated_symbols: BTreeSet<SymbolId>,
    pub zero_history_prompt: String,
}

impl ZeroHistoryWorker {
    /// Executes an in-process CST tool inside this worker's isolated CoW [`OverlayGreenTree`].
    pub fn execute_tool(&mut self, tool: &DrongoAgentTool) -> Result<String, AgentDispatchError> {
        match tool {
            DrongoAgentTool::QuerySymbol {
                symbol_id,
                full_body,
            } => {
                let (_, node) = self
                    .overlay
                    .find_symbol(*symbol_id)
                    .ok_or(AgentDispatchError::UnknownSymbol(*symbol_id))?;
                if *full_body {
                    self.observed_bodies.insert(*symbol_id, node.body_hash);
                    Ok(node.raw_source.clone())
                } else {
                    Ok(node
                        .raw_source
                        .lines()
                        .next()
                        .unwrap_or(&node.name)
                        .to_string())
                }
            }
            DrongoAgentTool::SemanticGraph { symbol_id } => {
                let (_, node) = self
                    .overlay
                    .find_symbol(*symbol_id)
                    .ok_or(AgentDispatchError::UnknownSymbol(*symbol_id))?;
                Ok(node.callees.join(","))
            }
            DrongoAgentTool::PatchSymbol {
                base_snapshot,
                symbol_id,
                new_source,
            } => self.apply_worker_patch(*base_snapshot, *symbol_id, new_source),
        }
    }

    /// Records the Curry-Howard `RedWitness` failure receipt (`AwaitingRed -> AwaitingGreen`),
    /// permanently freezing `verify_tests` read-only!
    pub fn record_red_witness(&mut self, red_witness: [u8; 32]) {
        if self.typestate == WorkerTypestate::AwaitingRed {
            self.typestate = WorkerTypestate::AwaitingGreen { red_witness };
        }
    }

    /// Records the `GreenWitness` pass receipt (`AwaitingGreen -> RefactorPure`).
    pub fn record_green_witness(&mut self, green_witness: [u8; 32]) {
        self.typestate = match self.typestate {
            WorkerTypestate::AwaitingGreen { red_witness } => WorkerTypestate::RefactorPure {
                red_witness: Some(red_witness),
                green_witness,
            },
            WorkerTypestate::RefactorPure { red_witness, .. } => WorkerTypestate::RefactorPure {
                red_witness,
                green_witness,
            },
            WorkerTypestate::AwaitingRed => WorkerTypestate::RefactorPure {
                red_witness: None,
                green_witness,
            },
        };
    }

    fn apply_worker_patch(
        &mut self,
        base_snapshot: GreenSnapshotId,
        symbol_id: SymbolId,
        new_source: &str,
    ) -> Result<String, AgentDispatchError> {
        if self.overlay.current_id() != base_snapshot {
            return Err(AgentDispatchError::StaleBaseSnapshot {
                expected: base_snapshot,
                actual: self.overlay.current_id(),
            });
        }
        self.verify_patch_permissions(symbol_id, new_source)?;

        let new_id = self
            .overlay
            .patch_symbol_source(symbol_id, new_source)
            .ok_or(AgentDispatchError::UnknownSymbol(symbol_id))?;
        if let Some((_, updated_node)) = self.overlay.find_symbol(symbol_id) {
            self.observed_bodies
                .insert(symbol_id, updated_node.body_hash);
        }
        self.mutated_symbols.insert(symbol_id);
        Ok(format!("green:{:02x}", new_id.0[0]))
    }

    fn verify_patch_permissions(
        &self,
        symbol_id: SymbolId,
        new_source: &str,
    ) -> Result<(), AgentDispatchError> {
        let (live_path, live_node) = self
            .overlay
            .find_symbol(symbol_id)
            .ok_or(AgentDispatchError::UnknownSymbol(symbol_id))?;
        if live_node.caps.contains(SymbolCaps::FORBID_UNSAFE)
            && contains_unsafe_code_token(live_path, new_source)
        {
            return Err(AgentDispatchError::ForbidUnsafeViolation(symbol_id));
        }

        let in_tests = self.spec.verify_tests.contains(&symbol_id);
        match self.typestate {
            WorkerTypestate::AwaitingRed => {
                if !in_tests {
                    return Err(AgentDispatchError::WriteLockedInAwaitingRed(symbol_id));
                }
                Ok(())
            }
            WorkerTypestate::AwaitingGreen { .. } | WorkerTypestate::RefactorPure { .. } => {
                if in_tests {
                    return Err(AgentDispatchError::VerifyTestsFrozenReadOnly(symbol_id));
                }
                let pre = self
                    .spec
                    .write_set
                    .iter()
                    .find(|w| w.symbol == symbol_id)
                    .ok_or(AgentDispatchError::SymbolOutsideWorkSpec(symbol_id))?;
                let base_contract = self
                    .overlay
                    .find_symbol_at(self.spec.base_green, symbol_id)
                    .map_or(live_node.contract_hash, |(_, n)| n.contract_hash);
                if base_contract != pre.expected_contract_hash
                    || (!self.mutated_symbols.contains(&symbol_id)
                        && live_node.contract_hash != pre.expected_contract_hash)
                {
                    return Err(AgentDispatchError::ContractPreconditionMismatch(symbol_id));
                }
                let expected_body = self
                    .observed_bodies
                    .get(&symbol_id)
                    .copied()
                    .or(pre.observed_body_hash)
                    .ok_or(AgentDispatchError::UnobservedSymbolBody(symbol_id))?;
                if live_node.body_hash != expected_body {
                    return Err(AgentDispatchError::ConcurrentBodyHashConflict(symbol_id));
                }
                Ok(())
            }
        }
    }
}
