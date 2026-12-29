//! Clean-room `SpaceAgent`:
//! - Monotonic `(TurnSeq(u64), PartSeq(u32))` `SpacePart` transcript lattice persisted as
//!   append-only WAL event deltas (Immunity Laws #1–#4: zero whole-session clones, zero UUID `<`
//!   chronology bugs).
//! - Commutative `ToolRank` (`Pending < Running < Terminal`) idempotent event folder.
//! - 2-tier skeleton-preserving compaction (`prune_old_tool_outputs` protecting last 2 user turns
//!   and `40_000` recent tool tokens while retaining valid `tool_use`/`tool_result` skeletons) with
//!   `CompactionCircuitBreaker` and `pinned_preserve_directives` preservation.
//! - In-process `DrongoAgentTool` (`QuerySymbol`, `PatchSymbol`, `SemanticGraph`) over CoW
//!   `OverlayGreenTree`s (`drongo_syntax::ParsedFile`) with `< 1 us` `GreenSnapshotId` `rewind_green`.
//! - Two-Pass Architect (`WorkSpec <= 150` BPE tokens via `estimate_bpe_tokens`, `AGT-01`) &
//!   Zero-History Worker Dispatcher (`verify_tests` frozen read-only on `AwaitingRed -> AwaitingGreen`,
//!   PQ `verify_patch_attestation` + `FROZEN_WIRE` guard, and selective `override_assumption`).
//! - Byte-invariant prefix-cache-safe `Diverge` (`L0`) <-> `Converge` transitions + `partition_tool_batches`.
//!
//! Zero cross-Space imports (`0` imports from `space_editor`, `space_vcs`, or `space_terminal`).

pub mod compaction;
mod overlay;

use std::collections::{BTreeMap, BTreeSet};

use drongo_cas::{CasStore, ObjectId};
use drongo_syntax::{SymbolCaps, SymbolId};
use interlinked_broker::{
    BrokerForkMode, CacheKeyDrift, CacheKeyFingerprint, ContentBlock, ConversationMessage,
    MessageRole, PromptCachePlan, SessionCacheGuard, Tier, plan_prompt_cache_for_fork,
};
use interlinked_cortex::PrimitiveSet;
use interlinked_cortex::token_budget::{WORKSPEC_MAX_TOKENS, estimate_bpe_tokens};
use interlinked_crypto::{HybridSignPublicKey, blake3_hash};
use interlinked_identity::{IdentityError, PatchAttestation, verify_patch_attestation};
use mia_gpu::{PrimKind, UberPrimitiveInstance};

pub use self::compaction::{
    MAX_PTL_HEAD_DROP_RETRIES, POST_COMPACT_PER_SYMBOL_MAX_TOKENS, POST_COMPACT_TOP_SYMBOLS,
    POST_COMPACT_TOTAL_SYMBOL_MAX_TOKENS, SESSION_MEMORY_MIN_TOKEN_DELTA,
    SESSION_MEMORY_MIN_TOOL_CALLS, SessionMemoryState, ZeroWaitCompactionReceipt,
    adjust_cut_to_preserve_api_invariants, compact_from_session_memory_zero_wait,
    drop_oldest_head_turns_for_ptl_retry, prune_old_tool_outputs_ttl_gated,
    rehydrate_top5_cst_skeletons,
};
pub use self::overlay::{
    DrongoAgentTool, OverlayGreenTree, QueuedToolCall, ToolConcurrencyClass, ToolExecutionBatch,
    ZeroHistoryWorker, contains_unsafe_code_token, partition_tool_batches,
};

/// Protected recent tool-output token window (`40,000` BPE-estimated tokens) during Tier-1 pruning.
pub const PRUNE_PROTECT_TOOL_TOKENS: usize = 40_000;
/// Minimum reclaimable tool-output token savings (`> 20,000` BPE tokens) required for Tier-1 pruning.
pub const PRUNE_MIN_SAVINGS_TOKENS: usize = 20_000;
/// Default upstream provider prompt-cache TTL (`300,000` ms = 5 min) deferring mid-TTL cache eviction.
pub const DEFAULT_PROVIDER_CACHE_TTL_MS: u64 = 300_000;
/// Number of trailing user turns unconditionally protected from Tier-1 tool-output pruning.
pub const PRUNE_PROTECT_RECENT_USER_TURNS: usize = 2;
/// Hard circuit-breaker ceiling halting infinite auto-compaction retries (`2` consecutive failures).
pub const DEFAULT_COMPACTION_MAX_FAILURES: u32 = 2;
/// Skeleton placeholder replacing pruned oversized tool outputs without orphaning `tool_use` IDs.
pub const CLEARED_TOOL_OUTPUT_PLACEHOLDER: &str = "[Old tool result content cleared]";

const STABLE_SYSTEM_KERNEL_HEADER: &str = "You are Interlinked Sovereign Forge Agent. Operate strictly via deterministic SymbolId CST tools.";
const STABLE_TOOL_SCHEMAS_JSON: &str =
    "[{\"name\":\"query_symbol\"},{\"name\":\"patch_symbol\"},{\"name\":\"semantic_graph\"}]";
const DEFAULT_THINKING_CFG_CANONICAL: &str = "thinking:adaptive";
const DEFAULT_HEADERS_CANONICAL: &str = "anthropic-version:2023-06-01";

/// Monotonic integer turn sequence number — eliminates random UUID string `<` chronology bugs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TurnSeq(pub u64);

/// Monotonic integer part sequence within a [`TurnSeq`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PartSeq(pub u32);

/// Content-addressed 32-byte BLAKE3 Merkle root of an [`OverlayGreenTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct GreenSnapshotId(pub [u8; 32]);

/// 128-bit `WorkSpec` identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct WorkSpecId(pub [u8; 16]);

/// 128-bit `AssumptionPill` identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AssumptionId(pub [u8; 16]);

/// Commutative lattice rank for out-of-order tool lifecycle events (`Pending < Running < Terminal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ToolRank {
    Pending = 0,
    Running = 1,
    Terminal = 2,
}

/// Typed abort provenance ensuring interrupted tool turns never orphan `tool_use` blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolAbortReason {
    UserRejected,
    SiblingFailed,
    StreamFallback,
    SandboxDenied,
}

/// Lifecycle state of a [`SpacePart::ToolCall`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolLifecycle {
    Pending {
        raw_json: String,
    },
    Running {
        input_json: String,
        started_ms: u64,
    },
    Completed {
        input_json: String,
        output: String,
        cas_spill_oid: Option<ObjectId>,
        compacted: bool,
    },
    Failed {
        input_json: String,
        error: String,
        abort_reason: Option<ToolAbortReason>,
    },
}

impl ToolLifecycle {
    #[inline]
    #[must_use]
    pub const fn rank(&self) -> ToolRank {
        match self {
            Self::Pending { .. } => ToolRank::Pending,
            Self::Running { .. } => ToolRank::Running,
            Self::Completed { .. } | Self::Failed { .. } => ToolRank::Terminal,
        }
    }

    fn tie_key(&self) -> (u8, usize) {
        match self {
            Self::Pending { raw_json } => (0, raw_json.len()),
            Self::Running { input_json, .. } => (1, input_json.len()),
            Self::Failed { error, .. } => (2, error.len()),
            Self::Completed {
                output, compacted, ..
            } => (3 + u8::from(*compacted), output.len()),
        }
    }
}

/// Commutative & idempotent tool event folder: higher [`ToolRank`] strictly dominates so late
/// `Pending` or `Running` events never regress a `Completed` or `Failed` card.
#[must_use]
pub fn fold_tool_lifecycle(a: &ToolLifecycle, b: &ToolLifecycle) -> ToolLifecycle {
    match a.rank().cmp(&b.rank()) {
        std::cmp::Ordering::Greater => a.clone(),
        std::cmp::Ordering::Less => b.clone(),
        std::cmp::Ordering::Equal => {
            if a.tie_key() >= b.tie_key() {
                a.clone()
            } else {
                b.clone()
            }
        }
    }
}

/// State of a non-blocking `[ASSUMPTION]` clarification pill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssumptionState {
    Speculative,
    ConfirmedByUser,
    Overridden(String),
}

/// Non-blocking inline `[ASSUMPTION]` pill allowing speculative execution + selective rewind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssumptionPill {
    pub id: AssumptionId,
    pub checkpoint_green: GreenSnapshotId,
    pub question_short: String,
    pub chosen_default: String,
    pub alternatives: Vec<String>,
    pub state: AssumptionState,
    pub dependent_specs: Vec<WorkSpecId>,
}

/// Optimistic concurrency CAS precondition on a `WorkSpec` target symbol (`AGT-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolWritePrecondition {
    pub symbol: SymbolId,
    pub expected_contract_hash: [u8; 32],
    pub observed_body_hash: Option<[u8; 32]>,
}

/// Tokenizer-gated (`<= 150` BPE tokens) Zero-History Worker task contract (`AGT-01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkSpec {
    pub spec_id: WorkSpecId,
    pub base_green: GreenSnapshotId,
    pub target_layer: [u8; 32],
    pub write_set: Vec<SymbolWritePrecondition>,
    pub read_set: Vec<SymbolId>,
    pub verify_tests: Vec<SymbolId>,
    pub required_primitives: PrimitiveSet,
    pub autonomy_tier: u8,
    pub assumption_deps: Vec<AssumptionId>,
    pub contract: String,
}

impl WorkSpec {
    /// Compact canonical serialization gated by `estimate_bpe_tokens(&serialized) <= 150`.
    #[must_use]
    pub fn to_canonical_prompt(&self) -> String {
        let writes: Vec<String> = self
            .write_set
            .iter()
            .map(|w| format!("{:x}", w.symbol.0 & 0xFFFF_FFFF))
            .collect();
        let reads: Vec<String> = self
            .read_set
            .iter()
            .map(|r| format!("{:x}", r.0 & 0xFFFF_FFFF))
            .collect();
        let tests: Vec<String> = self
            .verify_tests
            .iter()
            .map(|t| format!("{:x}", t.0 & 0xFFFF_FFFF))
            .collect();
        format!(
            "L{} W[{}] R[{}] T[{}]: {}",
            self.autonomy_tier,
            writes.join(","),
            reads.join(","),
            tests.join(","),
            self.contract
        )
    }

    #[must_use]
    pub fn estimated_tokens(&self) -> usize {
        estimate_bpe_tokens(&self.to_canonical_prompt())
    }
}

/// Curry-Howard proof-carrying worker typestate (`verify_tests` freeze upon `AwaitingGreen`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerTypestate {
    AwaitingRed,
    AwaitingGreen {
        red_witness: [u8; 32],
    },
    RefactorPure {
        red_witness: Option<[u8; 32]>,
        green_witness: [u8; 32],
    },
}

/// Escalation trigger for a `Tier::TierBFast -> Tier::TierAFrontier` [`AdvisorReviewCheckpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisorCheckpointTrigger {
    PreConvergePlan,
    PreMergeContractReview,
    StuckLoopEscalation { strikes: u32 },
    SecurityBoundaryTouch,
}

/// Tier-B executor -> Tier-A frontier advisor escalation checkpoint (`AGT-01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisorReviewCheckpoint {
    pub turn: TurnSeq,
    pub executor_tier: Tier,
    pub advisor_tier: Tier,
    pub trigger: AdvisorCheckpointTrigger,
    pub snapshot_green: GreenSnapshotId,
    pub focus_symbols: Vec<SymbolId>,
    pub brief: String,
    pub brief_tokens: usize,
}

/// Ephemeral Quick-Ask HUD side-query receipt (`BrokerForkMode::CacheReadEphemeral`, `0` WAL mutations).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickAskEphemeralReceipt {
    pub fork_mode: BrokerForkMode,
    pub cache_fingerprint: CacheKeyFingerprint,
    pub cache_plan: PromptCachePlan,
    pub snapshot_green: GreenSnapshotId,
    pub symbol_excerpt: Option<String>,
}

/// Canonical polymorphic transcript part stored at `(TurnSeq, PartSeq)`.
#[derive(Debug, Clone, PartialEq)]
pub enum SpacePart {
    Prose {
        text: String,
        is_user: bool,
        synthetic: bool,
    },
    Reasoning {
        text: String,
        collapsed: bool,
        duration_ms: Option<u64>,
    },
    SymbolAttachment {
        snapshot: GreenSnapshotId,
        symbol: SymbolId,
    },
    Assumption(AssumptionPill),
    AdvisorCheckpoint(AdvisorReviewCheckpoint),
    WorkSpecBatch {
        specs: Vec<WorkSpec>,
        dag_edges: Vec<(WorkSpecId, WorkSpecId)>,
    },
    SwimlaneCard {
        spec_id: WorkSpecId,
        typestate: WorkerTypestate,
        overlay: GreenSnapshotId,
        autonomy_tier: u8,
    },
    ToolCall {
        call_id: String,
        tool_name: String,
        lifecycle: ToolLifecycle,
    },
    SignedPatch {
        base_green: GreenSnapshotId,
        new_green: GreenSnapshotId,
        symbols: Vec<SymbolId>,
        attestation: Box<PatchAttestation>,
    },
    StepMetrics {
        green_id: GreenSnapshotId,
        model: String,
        input_tokens: u64,
        output_tokens: u64,
        cached_tokens: u64,
    },
    CompactionBoundary {
        summary: String,
        pre_compact_green: GreenSnapshotId,
        pinned_preserve_directives: Vec<String>,
    },
}

/// Append-only WAL event delta (zero whole-session clones, zero SQLite delete-reinsert storms).
#[derive(Debug, Clone, PartialEq)]
pub enum WalEventDelta {
    UpsertPart {
        turn: TurnSeq,
        part: PartSeq,
        payload: SpacePart,
    },
    AppendProseChunk {
        turn: TurnSeq,
        part: PartSeq,
        chunk: String,
    },
    FoldToolLifecycle {
        turn: TurnSeq,
        part: PartSeq,
        call_id: String,
        tool_name: String,
        incoming: ToolLifecycle,
    },
    TruncateAfterTurn(TurnSeq),
}

/// Circuit-breaker halting infinite auto-compaction loops when post-compact token volume remains
/// above threshold for `max_consecutive_failures` (`2`) consecutive attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionCircuitBreaker {
    pub max_consecutive_failures: u32,
    pub consecutive_failures: u32,
    pub tripped: bool,
}

impl Default for CompactionCircuitBreaker {
    fn default() -> Self {
        Self::new(DEFAULT_COMPACTION_MAX_FAILURES)
    }
}

impl CompactionCircuitBreaker {
    #[must_use]
    pub const fn new(max_consecutive_failures: u32) -> Self {
        Self {
            max_consecutive_failures,
            consecutive_failures: 0,
            tripped: false,
        }
    }

    #[must_use]
    pub const fn can_attempt_compaction(&self) -> bool {
        !self.tripped
    }

    pub fn record_post_compact_tokens(
        &mut self,
        post_compact_tokens: usize,
        token_threshold: usize,
    ) -> bool {
        if post_compact_tokens < token_threshold {
            self.consecutive_failures = 0;
            self.tripped = false;
            true
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            if self.consecutive_failures >= self.max_consecutive_failures {
                self.tripped = true;
            }
            false
        }
    }

    pub fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.tripped = false;
    }
}

/// Architect mode (`Diverge` Plan/`L0` read-only vs. `Converge` execute) keeping the prompt
/// prefix cache byte-invariant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentMode {
    #[default]
    DivergePlanL0,
    ConvergeExecute,
}

/// Prefix-cache-invariant LLM request envelope: `stable_system_header` and `stable_tool_schemas_json`
/// stay 100% byte-identical across [`AgentMode`] transitions, placing mode tags in `dynamic_tail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixSafePromptEnvelope {
    pub stable_system_header: &'static str,
    pub stable_tool_schemas_json: &'static str,
    pub dynamic_tail: String,
}

impl PrefixSafePromptEnvelope {
    #[must_use]
    pub fn build(mode: AgentMode, pinned_directives: &[String], user_tail: &str) -> Self {
        let mode_tag = match mode {
            AgentMode::DivergePlanL0 => "<mode:diverge-plan-l0 read_only=\"true\"/>",
            AgentMode::ConvergeExecute => "<mode:converge-execute/>",
        };
        let mut dynamic_tail = String::new();
        for dir in pinned_directives {
            dynamic_tail.push_str("[PRESERVE] ");
            dynamic_tail.push_str(dir);
            dynamic_tail.push('\n');
        }
        dynamic_tail.push_str(mode_tag);
        dynamic_tail.push('\n');
        dynamic_tail.push_str(user_tail);

        Self {
            stable_system_header: STABLE_SYSTEM_KERNEL_HEADER,
            stable_tool_schemas_json: STABLE_TOOL_SCHEMAS_JSON,
            dynamic_tail,
        }
    }

    /// Computes the BLAKE3 KV-prefix-cache fingerprint over `(stable_system_header, stable_tool_schemas_json)`.
    #[must_use]
    pub fn prefix_cache_fingerprint(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(
            self.stable_system_header.len() + self.stable_tool_schemas_json.len() + 2,
        );
        buf.extend_from_slice(self.stable_system_header.as_bytes());
        buf.push(0);
        buf.extend_from_slice(self.stable_tool_schemas_json.as_bytes());
        blake3_hash(&buf)
    }
}

/// Errors enforced by the Two-Pass Architect, Zero-History Worker, and `L0` dispatcher gates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentDispatchError {
    WorkSpecTokenBudgetExceeded {
        measured: usize,
        limit: usize,
    },
    L0ReadOnlyModeDenied,
    UnknownSymbol(SymbolId),
    StaleBaseSnapshot {
        expected: GreenSnapshotId,
        actual: GreenSnapshotId,
    },
    UnobservedSymbolBody(SymbolId),
    ConcurrentBodyHashConflict(SymbolId),
    WriteLockedInAwaitingRed(SymbolId),
    VerifyTestsFrozenReadOnly(SymbolId),
    SymbolOutsideWorkSpec(SymbolId),
    FrozenWireContractMutation(SymbolId),
    ForbidUnsafeViolation(SymbolId),
    ContractPreconditionMismatch(SymbolId),
    AttestationBaseGreenMismatch {
        expected: GreenSnapshotId,
        attested: GreenSnapshotId,
    },
    AttestationNewGreenMismatch {
        expected: GreenSnapshotId,
        attested: GreenSnapshotId,
    },
    AttestationRejected(IdentityError),
    UnknownAssumption(AssumptionId),
    CompactionCircuitTripped,
    CacheKeyDrift(CacheKeyDrift),
}

/// Receipt returned by [`SpaceAgentState::override_assumption`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssumptionOverrideReceipt {
    pub rewound_specs: Vec<WorkSpecId>,
    pub untouched_specs: Vec<WorkSpecId>,
    pub checkpoint_green: GreenSnapshotId,
}

/// Complete `SpaceAgent` session, append-only WAL lattice, Two-Pass Architect, and Worker swarm host.
#[derive(Debug, Clone)]
pub struct SpaceAgentState {
    pub mode: AgentMode,
    parts: BTreeMap<(TurnSeq, PartSeq), SpacePart>,
    wal_log: Vec<WalEventDelta>,
    next_turn_seq: u64,
    pub main_tree: OverlayGreenTree,
    workers: BTreeMap<WorkSpecId, ZeroHistoryWorker>,
    assumptions: BTreeMap<AssumptionId, AssumptionPill>,
    pub pinned_preserve_directives: Vec<String>,
    pub circuit_breaker: CompactionCircuitBreaker,
    pub cache_guard: SessionCacheGuard,
    pub thinking_cfg_canonical: String,
    pub headers_canonical: String,
    pub last_turn_ms: u64,
    pub provider_cache_ttl_ms: u64,
    advisor_checkpoints: Vec<AdvisorReviewCheckpoint>,
}

impl Default for SpaceAgentState {
    fn default() -> Self {
        Self::new(OverlayGreenTree::default())
    }
}

impl SpaceAgentState {
    #[must_use]
    pub fn new(main_tree: OverlayGreenTree) -> Self {
        Self {
            mode: AgentMode::DivergePlanL0,
            parts: BTreeMap::new(),
            wal_log: Vec::new(),
            next_turn_seq: 1,
            main_tree,
            workers: BTreeMap::new(),
            assumptions: BTreeMap::new(),
            pinned_preserve_directives: Vec::new(),
            circuit_breaker: CompactionCircuitBreaker::default(),
            cache_guard: SessionCacheGuard::new(),
            thinking_cfg_canonical: DEFAULT_THINKING_CFG_CANONICAL.to_string(),
            headers_canonical: DEFAULT_HEADERS_CANONICAL.to_string(),
            last_turn_ms: 0,
            provider_cache_ttl_ms: DEFAULT_PROVIDER_CACHE_TTL_MS,
            advisor_checkpoints: Vec::new(),
        }
    }

    pub fn alloc_turn(&mut self) -> TurnSeq {
        let t = TurnSeq(self.next_turn_seq);
        self.next_turn_seq = self.next_turn_seq.saturating_add(1);
        t
    }

    #[must_use]
    pub fn wal_len(&self) -> usize {
        self.wal_log.len()
    }

    #[must_use]
    pub fn transcript_parts(&self) -> &BTreeMap<(TurnSeq, PartSeq), SpacePart> {
        &self.parts
    }

    #[must_use]
    pub fn worker(&self, id: &WorkSpecId) -> Option<&ZeroHistoryWorker> {
        self.workers.get(id)
    }

    pub fn worker_mut(&mut self, id: &WorkSpecId) -> Option<&mut ZeroHistoryWorker> {
        self.workers.get_mut(id)
    }

    pub fn pin_preserve_directive(&mut self, directive: impl Into<String>) {
        let d = directive.into();
        if !self.pinned_preserve_directives.contains(&d) {
            self.pinned_preserve_directives.push(d);
        }
    }

    #[must_use]
    pub fn build_prompt_envelope(&self, user_tail: &str) -> PrefixSafePromptEnvelope {
        PrefixSafePromptEnvelope::build(self.mode, &self.pinned_preserve_directives, user_tail)
    }

    /// Computes the 4-tuple [`CacheKeyFingerprint`] for this session's canonical prefix configuration.
    #[must_use]
    pub fn current_cache_key_fingerprint(&self) -> CacheKeyFingerprint {
        CacheKeyFingerprint::compute(
            STABLE_SYSTEM_KERNEL_HEADER,
            STABLE_TOOL_SCHEMAS_JSON,
            &self.thinking_cfg_canonical,
            &self.headers_canonical,
        )
    }

    /// Pins `fp` on the first turn or verifies zero mid-session prefix drift (`IDB-01` / `AGT-01`).
    pub fn verify_session_cache_key(
        &mut self,
        fp: CacheKeyFingerprint,
    ) -> Result<(), AgentDispatchError> {
        self.cache_guard
            .pin_or_verify(fp)
            .map_err(AgentDispatchError::CacheKeyDrift)
    }

    /// Computes and pins/verifies the session's current [`CacheKeyFingerprint`].
    pub fn pin_or_verify_current_cache_key(
        &mut self,
    ) -> Result<CacheKeyFingerprint, AgentDispatchError> {
        let fp = self.current_cache_key_fingerprint();
        self.verify_session_cache_key(fp)?;
        Ok(fp)
    }

    /// Records the wall/logical timestamp (`unix_ms`) of the most recent provider turn for TTL-aware pruning.
    pub fn record_turn_timestamp(&mut self, now_ms: u64) {
        self.last_turn_ms = now_ms;
    }

    /// Returns all recorded `Tier::TierBFast -> Tier::TierAFrontier` [`AdvisorReviewCheckpoint`]s.
    #[must_use]
    pub fn advisor_checkpoints(&self) -> &[AdvisorReviewCheckpoint] {
        &self.advisor_checkpoints
    }

    /// Plans a Quick-Ask HUD ephemeral side-query sharing the warm parent prefix via
    /// [`BrokerForkMode::CacheReadEphemeral`] (`skip_cache_write: true`) with zero WAL mutation.
    pub fn run_quick_ask_ephemeral(
        &self,
        question: &str,
        focus_symbol: Option<SymbolId>,
    ) -> Result<QuickAskEphemeralReceipt, AgentDispatchError> {
        let fork_mode = BrokerForkMode::CacheReadEphemeral {
            skip_cache_write: true,
        };
        let fp = self.current_cache_key_fingerprint();
        let mut guard_copy = self.cache_guard;
        guard_copy
            .pin_or_verify(fp)
            .map_err(AgentDispatchError::CacheKeyDrift)?;

        let symbol_excerpt = match focus_symbol {
            Some(sym_id) => {
                let (_, node) = self
                    .main_tree
                    .find_symbol(sym_id)
                    .ok_or(AgentDispatchError::UnknownSymbol(sym_id))?;
                Some(node.raw_source.clone())
            }
            None => None,
        };

        let env = self.build_prompt_envelope("");
        let sys_blocks = vec![env.stable_system_header.to_string(), env.dynamic_tail];
        let parent_msgs = self.project_parent_conversation_messages();
        let tail_text = match &symbol_excerpt {
            Some(src) => format!("[QUICK-ASK HUD]\n{src}\n{question}"),
            None => format!("[QUICK-ASK HUD]\n{question}"),
        };
        let ephemeral_tail = [ConversationMessage {
            role: MessageRole::User,
            blocks: vec![ContentBlock::Text {
                text: tail_text,
                cache_control: None,
            }],
        }];
        let cache_plan =
            plan_prompt_cache_for_fork(&sys_blocks, &parent_msgs, &ephemeral_tail, fork_mode);

        Ok(QuickAskEphemeralReceipt {
            fork_mode,
            cache_fingerprint: fp,
            cache_plan,
            snapshot_green: self.main_tree.current_id(),
            symbol_excerpt,
        })
    }

    /// Escalates from `Tier::TierBFast` executor to `Tier::TierAFrontier` advisor at a structured
    /// review checkpoint without copying raw multi-turn tool noise (`AGT-01`).
    pub fn request_advisor_checkpoint(
        &mut self,
        trigger: AdvisorCheckpointTrigger,
        focus_symbols: Vec<SymbolId>,
        brief: impl Into<String>,
    ) -> Result<AdvisorReviewCheckpoint, AgentDispatchError> {
        for &sym_id in &focus_symbols {
            if self.main_tree.find_symbol(sym_id).is_none() {
                return Err(AgentDispatchError::UnknownSymbol(sym_id));
            }
        }
        let brief_str = brief.into();
        let brief_tokens = estimate_bpe_tokens(&brief_str);
        let turn = self.alloc_turn();
        let checkpoint = AdvisorReviewCheckpoint {
            turn,
            executor_tier: Tier::TierBFast,
            advisor_tier: Tier::TierAFrontier,
            trigger,
            snapshot_green: self.main_tree.current_id(),
            focus_symbols,
            brief: brief_str,
            brief_tokens,
        };
        self.advisor_checkpoints.push(checkpoint.clone());
        self.apply_wal_delta(WalEventDelta::UpsertPart {
            turn,
            part: PartSeq(0),
            payload: SpacePart::AdvisorCheckpoint(checkpoint.clone()),
        });
        Ok(checkpoint)
    }

    /// Mid-stream pre-executor for `NormalizedStreamEvent::ToolBlockCompleted`: immediately runs
    /// `ReadOnlyParallel` tools (`QuerySymbol`, `SemanticGraph`) while deferring mutating barriers.
    #[must_use]
    pub fn try_preexecute_readonly_tool(
        &self,
        tool: &DrongoAgentTool,
    ) -> Option<Result<String, AgentDispatchError>> {
        match tool {
            DrongoAgentTool::QuerySymbol {
                symbol_id,
                full_body,
            } => Some(
                self.main_tree
                    .find_symbol(*symbol_id)
                    .map(|(_, node)| {
                        if *full_body {
                            node.raw_source.clone()
                        } else {
                            node.name.clone()
                        }
                    })
                    .ok_or(AgentDispatchError::UnknownSymbol(*symbol_id)),
            ),
            DrongoAgentTool::SemanticGraph { symbol_id } => Some(
                self.main_tree
                    .find_symbol(*symbol_id)
                    .map(|(_, node)| node.callees.join(","))
                    .ok_or(AgentDispatchError::UnknownSymbol(*symbol_id)),
            ),
            DrongoAgentTool::PatchSymbol { .. } => None,
        }
    }

    /// Dispatches an Architect-level tool call, enforcing `L0` read-only gating in Rust so
    /// `stable_tool_schemas_json` stays byte-invariant across `Diverge <-> Converge`.
    pub fn execute_architect_tool(
        &mut self,
        tool: &DrongoAgentTool,
    ) -> Result<String, AgentDispatchError> {
        if self.mode == AgentMode::DivergePlanL0
            && tool.concurrency_class() == ToolConcurrencyClass::ExclusiveMutating
        {
            return Err(AgentDispatchError::L0ReadOnlyModeDenied);
        }
        match tool {
            DrongoAgentTool::QuerySymbol {
                symbol_id,
                full_body,
            } => {
                let (_, node) = self
                    .main_tree
                    .find_symbol(*symbol_id)
                    .ok_or(AgentDispatchError::UnknownSymbol(*symbol_id))?;
                Ok(if *full_body {
                    node.raw_source.clone()
                } else {
                    node.name.clone()
                })
            }
            DrongoAgentTool::SemanticGraph { symbol_id } => {
                let (_, node) = self
                    .main_tree
                    .find_symbol(*symbol_id)
                    .ok_or(AgentDispatchError::UnknownSymbol(*symbol_id))?;
                Ok(node.callees.join(","))
            }
            DrongoAgentTool::PatchSymbol {
                base_snapshot,
                symbol_id,
                new_source,
            } => {
                if self.main_tree.current_id() != *base_snapshot {
                    return Err(AgentDispatchError::StaleBaseSnapshot {
                        expected: *base_snapshot,
                        actual: self.main_tree.current_id(),
                    });
                }
                let (path, existing) = self
                    .main_tree
                    .find_symbol(*symbol_id)
                    .ok_or(AgentDispatchError::UnknownSymbol(*symbol_id))?;
                if existing.caps.contains(SymbolCaps::FORBID_UNSAFE)
                    && contains_unsafe_code_token(path, new_source)
                {
                    return Err(AgentDispatchError::ForbidUnsafeViolation(*symbol_id));
                }
                let id = self
                    .main_tree
                    .patch_symbol_source(*symbol_id, new_source)
                    .ok_or(AgentDispatchError::UnknownSymbol(*symbol_id))?;
                Ok(format!("patched:{:02x}", id.0[0]))
            }
        }
    }

    /// Applies an append-only [`WalEventDelta`] in place (`0` whole-session clones).
    pub fn apply_wal_delta(&mut self, delta: WalEventDelta) {
        match &delta {
            WalEventDelta::UpsertPart {
                turn,
                part,
                payload,
            } => {
                if let SpacePart::Assumption(pill) = payload {
                    self.assumptions.insert(pill.id, pill.clone());
                }
                self.parts.insert((*turn, *part), payload.clone());
            }
            WalEventDelta::AppendProseChunk { turn, part, chunk } => {
                let entry = self
                    .parts
                    .entry((*turn, *part))
                    .or_insert_with(|| SpacePart::Prose {
                        text: String::new(),
                        is_user: false,
                        synthetic: false,
                    });
                if let SpacePart::Prose { text, .. } = entry {
                    text.push_str(chunk);
                }
            }
            WalEventDelta::FoldToolLifecycle {
                turn,
                part,
                call_id,
                tool_name,
                incoming,
            } => {
                let key = (*turn, *part);
                if let Some(SpacePart::ToolCall { lifecycle, .. }) = self.parts.get_mut(&key) {
                    *lifecycle = fold_tool_lifecycle(lifecycle, incoming);
                } else {
                    self.parts.insert(
                        key,
                        SpacePart::ToolCall {
                            call_id: call_id.clone(),
                            tool_name: tool_name.clone(),
                            lifecycle: incoming.clone(),
                        },
                    );
                }
            }
            WalEventDelta::TruncateAfterTurn(cutoff) => {
                self.parts.retain(|&(t, _), _| t <= *cutoff);
            }
        }
        self.wal_log.push(delta);
    }

    /// Tier-1 skeleton-preserving compaction enforcing the `> 20,000` token floor, `QuerySymbol`
    /// exemption, and deterministic BLAKE3 [`ObjectId`] spill digest while keeping every
    /// `ToolCall` skeleton intact (`0` orphan 400s).
    pub fn prune_old_tool_outputs(&mut self) -> usize {
        let expired_now = self
            .last_turn_ms
            .saturating_add(self.provider_cache_ttl_ms)
            .saturating_add(1);
        self.prune_tool_outputs_ttl_aware(expired_now, true, None)
    }

    /// TTL-aware Tier-1 pruning:
    /// - Defers pruning while the upstream provider prompt cache is still warm
    ///   (`now_ms.saturating_sub(last_turn_ms) <= provider_cache_ttl_ms`) unless `on_context_overflow` is `true`.
    /// - Requires strictly `> 20,000` reclaimable tokens ([`PRUNE_MIN_SAVINGS_TOKENS`]).
    /// - Exempts structured `query_symbol` / `QuerySymbol` CST reads.
    /// - Spills evicted payloads into `cas_store` (when provided) or a deterministic BLAKE3 [`ObjectId`].
    pub fn prune_tool_outputs_ttl_aware(
        &mut self,
        now_ms: u64,
        on_context_overflow: bool,
        mut cas_store: Option<&mut CasStore>,
    ) -> usize {
        let ttl_expired = now_ms.saturating_sub(self.last_turn_ms) > self.provider_cache_ttl_ms;
        if !ttl_expired && !on_context_overflow {
            return 0;
        }
        let (candidates, reclaimable_tokens) = self.collect_prunable_tool_keys();
        if reclaimable_tokens <= PRUNE_MIN_SAVINGS_TOKENS {
            return 0;
        }

        let mut pruned_count = 0usize;
        for key in candidates {
            if let Some(SpacePart::ToolCall {
                lifecycle:
                    ToolLifecycle::Completed {
                        output,
                        cas_spill_oid,
                        compacted,
                        ..
                    },
                ..
            }) = self.parts.get_mut(&key)
            {
                let oid = spill_evicted_tool_output(output.as_bytes(), cas_store.as_deref_mut());
                *cas_spill_oid = Some(oid);
                *output = CLEARED_TOOL_OUTPUT_PLACEHOLDER.to_string();
                *compacted = true;
                pruned_count += 1;
            }
        }
        pruned_count
    }

    /// Tier-2 `CompactionBoundary` insertion guarded by [`CompactionCircuitBreaker`] and carrying
    /// all `pinned_preserve_directives` verbatim across chained boundaries.
    pub fn insert_compaction_boundary(
        &mut self,
        turn: TurnSeq,
        summary: String,
        post_compact_tokens: usize,
        token_threshold: usize,
    ) -> Result<(), AgentDispatchError> {
        if !self.circuit_breaker.can_attempt_compaction() {
            return Err(AgentDispatchError::CompactionCircuitTripped);
        }
        let preserved = self.collect_all_preserve_directives();
        self.pinned_preserve_directives.clone_from(&preserved);

        self.apply_wal_delta(WalEventDelta::UpsertPart {
            turn,
            part: PartSeq(0),
            payload: SpacePart::CompactionBoundary {
                summary,
                pre_compact_green: self.main_tree.current_id(),
                pinned_preserve_directives: preserved,
            },
        });
        let _ = self
            .circuit_breaker
            .record_post_compact_tokens(post_compact_tokens, token_threshold);
        Ok(())
    }

    /// Enforces `WorkSpec <= 150` BPE tokens (`AGT-01`) and spawns a **Zero-History Scoped Worker**.
    pub fn dispatch_zero_history_worker(
        &mut self,
        spec: WorkSpec,
    ) -> Result<WorkSpecId, AgentDispatchError> {
        let serialized = spec.to_canonical_prompt();
        let measured = estimate_bpe_tokens(&serialized);
        if measured > WORKSPEC_MAX_TOKENS {
            return Err(AgentDispatchError::WorkSpecTokenBudgetExceeded {
                measured,
                limit: WORKSPEC_MAX_TOKENS,
            });
        }

        let mut worker_overlay = self.main_tree.fork_worker_overlay();
        if worker_overlay.current_id() != spec.base_green {
            let _ = worker_overlay.rewind_green(spec.base_green);
        }
        let hydrated_csts = hydrate_read_set_names(&worker_overlay, &spec.read_set);
        let zero_history_prompt = format!(
            "{STABLE_SYSTEM_KERNEL_HEADER}\n[HYDRATED]\n{hydrated_csts}[WORKSPEC]\n{serialized}"
        );
        let initial_typestate = if spec.verify_tests.is_empty() {
            WorkerTypestate::AwaitingGreen {
                red_witness: [0u8; 32],
            }
        } else {
            WorkerTypestate::AwaitingRed
        };
        let observed_bodies: BTreeMap<SymbolId, [u8; 32]> = spec
            .write_set
            .iter()
            .filter_map(|w| w.observed_body_hash.map(|h| (w.symbol, h)))
            .collect();

        let spec_id = spec.spec_id;
        let overlay_id = worker_overlay.current_id();
        let tier = spec.autonomy_tier;
        self.workers.insert(
            spec_id,
            ZeroHistoryWorker {
                spec,
                typestate: initial_typestate,
                overlay: worker_overlay,
                observed_bodies,
                mutated_symbols: BTreeSet::new(),
                zero_history_prompt,
            },
        );
        let turn = self.alloc_turn();
        self.apply_wal_delta(WalEventDelta::UpsertPart {
            turn,
            part: PartSeq(0),
            payload: SpacePart::SwimlaneCard {
                spec_id,
                typestate: initial_typestate,
                overlay: overlay_id,
                autonomy_tier: tier,
            },
        });
        Ok(spec_id)
    }

    /// Verifies `interlinked_identity::verify_patch_attestation` (`TTL <= 30 min` PQ `AgentGrant`),
    /// snapshot binding (`grant.base_green` & `new_green`), `WorkSpec.write_set` `expected_contract_hash`
    /// preconditions, `SymbolCaps::FROZEN_WIRE` + `SymbolCaps::FORBID_UNSAFE` (`DRG-02`), and
    /// disjoint per-symbol CST splicing onto `self.main_tree`.
    pub fn verify_and_merge_worker_overlay(
        &mut self,
        spec_id: WorkSpecId,
        trusted_device_pk: &HybridSignPublicKey,
        attestation: PatchAttestation,
        now_ms: u64,
    ) -> Result<GreenSnapshotId, AgentDispatchError> {
        verify_patch_attestation(trusted_device_pk, &attestation, now_ms)
            .map_err(AgentDispatchError::AttestationRejected)?;

        let (symbols, donor_overlay) = {
            let worker = self
                .workers
                .get(&spec_id)
                .ok_or(AgentDispatchError::SymbolOutsideWorkSpec(SymbolId(0)))?;

            self.verify_worker_attestation_snapshots(worker, &attestation)?;
            self.verify_workspec_write_preconditions(worker)?;
            for &sym_id in &worker.mutated_symbols {
                self.verify_mutated_symbol_attestation(worker, sym_id, &attestation)?;
            }
            let syms: Vec<SymbolId> = worker.mutated_symbols.iter().copied().collect();
            (syms, worker.overlay.clone())
        };

        let base_green = self.main_tree.current_id();
        let new_green = self
            .main_tree
            .splice_symbols_from(&donor_overlay, &symbols)
            .ok_or(AgentDispatchError::UnknownSymbol(SymbolId(0)))?;

        let turn = self.alloc_turn();
        self.apply_wal_delta(WalEventDelta::UpsertPart {
            turn,
            part: PartSeq(0),
            payload: SpacePart::SignedPatch {
                base_green,
                new_green,
                symbols,
                attestation: Box::new(attestation),
            },
        });
        Ok(new_green)
    }

    /// Non-blocking `[ASSUMPTION]` pill override rewinding **ONLY** `pill.dependent_specs` back to
    /// `pill.checkpoint_green` via `< 1 us` `rewind_green`.
    pub fn override_assumption(
        &mut self,
        id: AssumptionId,
        chosen_alternative: impl Into<String>,
    ) -> Result<AssumptionOverrideReceipt, AgentDispatchError> {
        let choice = chosen_alternative.into();
        let (checkpoint_green, dependent_specs) = {
            let pill = self
                .assumptions
                .get_mut(&id)
                .ok_or(AgentDispatchError::UnknownAssumption(id))?;
            pill.state = AssumptionState::Overridden(choice);
            (pill.checkpoint_green, pill.dependent_specs.clone())
        };

        let mut rewound_specs = Vec::new();
        let mut untouched_specs = Vec::new();
        for (&spec_id, worker) in &mut self.workers {
            if dependent_specs.contains(&spec_id) {
                let _ = worker.overlay.rewind_green(checkpoint_green);
                worker.mutated_symbols.clear();
                rewound_specs.push(spec_id);
            } else {
                untouched_specs.push(spec_id);
            }
        }

        Ok(AssumptionOverrideReceipt {
            rewound_specs,
            untouched_specs,
            checkpoint_green,
        })
    }

    pub fn emit_agent_primitives(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [rx, ry, rw, rh] = rect_px;
        if rw <= 8 || rh <= 8 {
            return;
        }
        let clip = [rx as f32, ry as f32, rw as f32, rh as f32];
        let card_w = (rw - 16).max(16) as f32;
        let mode_color = match self.mode {
            AgentMode::DivergePlanL0 => 0x56B6_C2FF,
            AgentMode::ConvergeExecute => 0x98C3_79FF,
        };
        out_alpha.push(agent_card_quad(
            [(rx + 8) as f32, (ry + 6) as f32, card_w, 16.0],
            clip,
            mode_color,
            z_base + 1,
        ));

        let mut cur_y = (ry + 28) as f32;
        for part in self.parts.values().take(12) {
            if cur_y + 20.0 > (ry + rh) as f32 {
                break;
            }
            out_alpha.push(agent_card_quad(
                [(rx + 8) as f32, cur_y, card_w, 18.0],
                clip,
                part_badge_rgba(part),
                z_base + 1,
            ));
            cur_y += 22.0;
        }
    }

    fn protected_user_turn_floor(&self) -> TurnSeq {
        let user_turns: Vec<TurnSeq> = self
            .parts
            .iter()
            .filter_map(|(&(turn, _), part)| match part {
                SpacePart::Prose { is_user: true, .. } => Some(turn),
                _ => None,
            })
            .collect();
        if user_turns.len() >= PRUNE_PROTECT_RECENT_USER_TURNS {
            user_turns[user_turns.len() - PRUNE_PROTECT_RECENT_USER_TURNS]
        } else {
            TurnSeq(0)
        }
    }

    fn collect_all_preserve_directives(&self) -> Vec<String> {
        let mut preserved = Vec::new();
        for part in self.parts.values() {
            if let SpacePart::CompactionBoundary {
                pinned_preserve_directives,
                ..
            } = part
            {
                extend_unique_strings(&mut preserved, pinned_preserve_directives);
            }
        }
        extend_unique_strings(&mut preserved, &self.pinned_preserve_directives);
        preserved
    }

    fn collect_prunable_tool_keys(&self) -> (Vec<(TurnSeq, PartSeq)>, usize) {
        let protected_min_turn = self.protected_user_turn_floor();
        let mut recent_tool_tokens = 0usize;
        let mut reclaimable_tokens = 0usize;
        let mut candidates = Vec::new();

        for (&key, part) in self.parts.iter().rev() {
            let SpacePart::ToolCall {
                tool_name,
                lifecycle:
                    ToolLifecycle::Completed {
                        output,
                        compacted: false,
                        ..
                    },
                ..
            } = part
            else {
                continue;
            };
            if is_tier1_prune_exempt_tool(tool_name) {
                continue;
            }
            let est = estimate_bpe_tokens(output);
            if key.0 >= protected_min_turn
                || recent_tool_tokens.saturating_add(est) <= PRUNE_PROTECT_TOOL_TOKENS
            {
                recent_tool_tokens = recent_tool_tokens.saturating_add(est);
                continue;
            }
            reclaimable_tokens = reclaimable_tokens.saturating_add(est);
            candidates.push(key);
        }
        (candidates, reclaimable_tokens)
    }

    fn project_parent_conversation_messages(&self) -> Vec<ConversationMessage> {
        let mut out = Vec::new();
        for part in self.parts.values() {
            if let SpacePart::Prose {
                text,
                is_user,
                synthetic: false,
            } = part
            {
                out.push(ConversationMessage {
                    role: if *is_user {
                        MessageRole::User
                    } else {
                        MessageRole::Assistant
                    },
                    blocks: vec![ContentBlock::Text {
                        text: text.clone(),
                        cache_control: None,
                    }],
                });
            }
        }
        out
    }

    fn verify_worker_attestation_snapshots(
        &self,
        worker: &ZeroHistoryWorker,
        attestation: &PatchAttestation,
    ) -> Result<(), AgentDispatchError> {
        if attestation.grant.base_green != worker.spec.base_green.0 {
            return Err(AgentDispatchError::AttestationBaseGreenMismatch {
                expected: worker.spec.base_green,
                attested: GreenSnapshotId(attestation.grant.base_green),
            });
        }
        let actual_worker_green = worker.overlay.current_id();
        if attestation.new_green != actual_worker_green.0 {
            return Err(AgentDispatchError::AttestationNewGreenMismatch {
                expected: actual_worker_green,
                attested: GreenSnapshotId(attestation.new_green),
            });
        }
        if !self.main_tree.has_snapshot(worker.spec.base_green) {
            return Err(AgentDispatchError::StaleBaseSnapshot {
                expected: worker.spec.base_green,
                actual: self.main_tree.current_id(),
            });
        }
        Ok(())
    }

    fn verify_workspec_write_preconditions(
        &self,
        worker: &ZeroHistoryWorker,
    ) -> Result<(), AgentDispatchError> {
        for pre in &worker.spec.write_set {
            let (_, base_node) = self
                .main_tree
                .find_symbol_at(worker.spec.base_green, pre.symbol)
                .ok_or(AgentDispatchError::UnknownSymbol(pre.symbol))?;
            let (_, main_node) = self
                .main_tree
                .find_symbol(pre.symbol)
                .ok_or(AgentDispatchError::UnknownSymbol(pre.symbol))?;
            if base_node.contract_hash != pre.expected_contract_hash
                || main_node.contract_hash != pre.expected_contract_hash
            {
                return Err(AgentDispatchError::ContractPreconditionMismatch(pre.symbol));
            }
        }
        Ok(())
    }

    fn verify_mutated_symbol_attestation(
        &self,
        worker: &ZeroHistoryWorker,
        sym_id: SymbolId,
        attestation: &PatchAttestation,
    ) -> Result<(), AgentDispatchError> {
        let attested = attestation
            .mutated_symbols
            .iter()
            .any(|&(id, _)| id == sym_id.0);
        if !attested {
            return Err(AgentDispatchError::AttestationRejected(
                IdentityError::UnauthorizedSymbolMutation(sym_id.0),
            ));
        }
        let in_write_set = worker.spec.write_set.iter().any(|w| w.symbol == sym_id);
        let in_tests = worker.spec.verify_tests.contains(&sym_id);
        if !in_write_set && !in_tests {
            return Err(AgentDispatchError::SymbolOutsideWorkSpec(sym_id));
        }

        let (base_path, base_node) = self
            .main_tree
            .find_symbol_at(worker.spec.base_green, sym_id)
            .ok_or(AgentDispatchError::UnknownSymbol(sym_id))?;
        let (_, main_node) = self
            .main_tree
            .find_symbol(sym_id)
            .ok_or(AgentDispatchError::UnknownSymbol(sym_id))?;
        let (worker_path, new_node) = worker
            .overlay
            .find_symbol(sym_id)
            .ok_or(AgentDispatchError::UnknownSymbol(sym_id))?;

        if main_node.contract_hash != base_node.contract_hash {
            return Err(AgentDispatchError::ContractPreconditionMismatch(sym_id));
        }
        if main_node.body_hash != base_node.body_hash {
            return Err(AgentDispatchError::ConcurrentBodyHashConflict(sym_id));
        }
        let combined_caps = SymbolCaps(base_node.caps.0 | main_node.caps.0);
        if combined_caps.contains(SymbolCaps::FROZEN_WIRE)
            && base_node.contract_hash != new_node.contract_hash
        {
            return Err(AgentDispatchError::FrozenWireContractMutation(sym_id));
        }
        if combined_caps.contains(SymbolCaps::FORBID_UNSAFE)
            && (contains_unsafe_code_token(base_path, &new_node.raw_source)
                || contains_unsafe_code_token(worker_path, &new_node.raw_source))
        {
            return Err(AgentDispatchError::ForbidUnsafeViolation(sym_id));
        }
        Ok(())
    }
}

fn is_tier1_prune_exempt_tool(tool_name: &str) -> bool {
    let trimmed = tool_name.trim();
    trimmed.eq_ignore_ascii_case("query_symbol") || trimmed.eq_ignore_ascii_case("querysymbol")
}

fn spill_evicted_tool_output(raw: &[u8], cas_store: Option<&mut CasStore>) -> ObjectId {
    if let Some(store) = cas_store
        && let Ok(oid) = store.put_blob(raw)
    {
        return oid;
    }
    ObjectId::from_bytes(raw)
}

fn extend_unique_strings(dst: &mut Vec<String>, items: &[String]) {
    for item in items {
        if !dst.contains(item) {
            dst.push(item.clone());
        }
    }
}

fn hydrate_read_set_names(overlay: &OverlayGreenTree, read_set: &[SymbolId]) -> String {
    let mut out = String::new();
    for &sym_id in read_set {
        if let Some((_, node)) = overlay.find_symbol(sym_id) {
            out.push_str(&node.name);
            out.push('\n');
        }
    }
    out
}

const fn part_badge_rgba(part: &SpacePart) -> u32 {
    match part {
        SpacePart::Assumption(_) => 0xE5C0_7BFF,
        SpacePart::AdvisorCheckpoint(_) => 0xD19A_66FF,
        SpacePart::SwimlaneCard { .. } => 0xC678_DDFF,
        SpacePart::SignedPatch { .. } => 0x98C3_79FF,
        SpacePart::ToolCall { .. } => 0x61AF_EFFF,
        _ => 0x2C31_3CFF,
    }
}

fn agent_card_quad(
    bounds_px: [f32; 4],
    clip_px: [f32; 4],
    color_fill: u32,
    z_order: u32,
) -> UberPrimitiveInstance {
    UberPrimitiveInstance {
        bounds_px,
        clip_px,
        param_a: [4.0; 4],
        param_b: [0.0; 4],
        color_fill,
        color_alt: color_fill,
        kind_tex_flags: PrimKind::RoundedQuad as u32,
        z_order,
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_hardening;
