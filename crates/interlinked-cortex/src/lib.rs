//! 26-family Latent Primitives (`v1.4`), 12-pillar Molecular Specializations (`v1.2`),
//! Ingestion Quotient Compiler, conservative BPE token budgets, exact `i128` Q64.64
//! `LinUcbBandit`, 5-table `b"ILCX"` `cortex.bin`, SZZ commit replay, and Horizon-1/2 security.

#![forbid(unsafe_code)]

pub mod bandit;
pub mod cascade;
pub mod compositional_sec;
pub mod connascence;
pub mod coordinator;
pub mod dream_consolidation;
pub mod harness_planner;
pub mod live_sec_analyzer;
pub mod primitives_dag;
pub mod quotient;
pub mod replay;
pub mod repo_learner;
pub mod skill_provisioner;
pub mod specializations;
pub mod store;
pub mod token_budget;

use std::fmt;

use interlinked_core::CoreError;

pub use bandit::{
    DIM, GAMMA_DEN, GAMMA_NUM, LinUcbBandit, PeerBanditDelta, Q64_ONE, RewardMode,
    encode_context_features, q64_mul,
};
pub use cascade::{
    BudgetAccount, CascadeDecision, CascadeError, DEFAULT_LOCAL_SLM_SETTLE_PERMILLE,
    KillSwitchMask, MicroUsd, ModelTier, NanoUsd, TierEstimate, WorkItemState,
    evaluate_confidence_cascade,
};
pub use compositional_sec::{
    CapabilityPin, ErrorOracleClass, GrammarTag, RelationalSecuritySummary, ScrutinyAxis,
    ScrutinyViolation, SectionScrutiny, TaintLevel, generate_cyclonedx_cbom, proof_cache_key,
    summarize_symbol_security, verify_call_cone_scrutiny,
};
pub use connascence::{
    ConnascenceEdge, ConnascenceGraph, MAX_NEWMAN_COMMIT_FILES, newman_commit_weight_q16,
    path_hash64,
};
pub use coordinator::{
    BanditCoordinator, COORDINATOR_VERIFY_GATE_TASK_COUNT, CoordinatorDecision,
    CoordinatorProvider, CoordinatorRequest, OrchestrationTopology, SimplexCoordinator,
    USL_CHINESE_WALL_BETA, USL_SINGLE_AGENT_BETA, check_multi_task_verification_gate,
    enforce_usl_topology, filter_tools_for_coordinator_mode,
    is_forbidden_coordinator_mutation_tool, validate_workspec_specificity,
};
pub use dream_consolidation::{
    DEFAULT_DREAM_MIN_HOURS, DEFAULT_DREAM_MIN_SESSIONS, DreamCheckpointState,
    DreamConsolidationLease, build_validated_pattern_capsule, has_memory_writes_in_turn,
    normalize_relative_dates_to_utc,
};
pub use harness_planner::{
    HarnessTaskPlan, RiskSurface, TaskTier, VerificationGate, build_harness_plan,
};
pub use live_sec_analyzer::{SecDiagnostic, SecSeverity, TaintSourceKind, analyze_live_edit};
pub use primitives_dag::{
    EnforcementModality, PrimitiveCode, PrimitiveNode, PrimitiveSet, PrimitivesDag,
};
pub use quotient::{
    ClauseDisposition, DuplicateCluster, GateGraduationCandidate, PrimitiveGapEntry,
    ProjectedClause, QuotientAuditReport, QuotientIngestPlan, audit_kit_catalog,
    ingest_external_skill,
};
pub use replay::{
    PrequentialReplayMetrics, ReplayCommit, ReplayConfig, ReplayOutcome, is_szz_fault_fix_message,
    replay_commit_stream,
};
pub use repo_learner::{
    CondensedSkillArtifact, DistilledFact, DistilledFactKind, GitCommitInput, IncrementalSyncStats,
    RepoKnowledgeGraph, RetrievalHit, SkillDistillationCandidate, hamming_similarity_512,
    simhash_512,
};
pub use skill_provisioner::{
    CatalogSkillEntry, ProvisionedContext, ProvisionedSkill, SkillProvisioner,
};
pub use specializations::{
    EXPECTED_PILLAR_COUNT, SpecializationPillar, SpecializationRecord, SpecializationsCatalog,
};
pub use store::{
    BanditTableEntry, CORTEX_FLAG_LITTLE_ENDIAN, CORTEX_FLAG_PQC_SIGNED_MERGE, CORTEX_FOOTER_LEN,
    CORTEX_HEADER_LEN, CORTEX_MAGIC, CORTEX_VERSION, CortexHeader, CortexSnapshot, CortexView,
    FactKind, PEER_NOTE_MAGIC, PeerNoteEnvelope, ScopedBanditDelta, decode_peer_note_binary,
    decode_peer_note_json, encode_peer_note_binary, encode_peer_note_json,
};
pub use token_budget::{
    AGENTS_MAX_LINES, AGENTS_MAX_TOKENS, BudgetViolation, DisclosureTier, INDEX_LINE_MAX_CHARS,
    JIT_CARD_MAX_TOKENS, SKILL_MAX_LINES, SKILL_MAX_TOKENS, WORKSPEC_MAX_TOKENS,
    check_agents_budget, check_index_budget, check_jit_card_budget, check_skill_budget,
    check_workspec_budget, estimate_bpe_tokens, subword_transitions,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-cortex"
}

/// Unified error algebra for `interlinked-cortex`.
#[derive(Debug)]
pub enum CortexError {
    Io(std::io::Error),
    Core(CoreError),
    InvalidSchema(String),
    DagCycle(Vec<String>),
    DanglingPrerequisite {
        node: String,
        missing_prereq: String,
    },
    CorruptStore(String),
    IntegrityMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    CoordinatorFailure(String),
}

impl fmt::Display for CortexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "Cortex I/O error: {err}"),
            Self::Core(err) => write!(f, "Cortex core error: {err}"),
            Self::InvalidSchema(msg) => write!(f, "Invalid Cortex schema: {msg}"),
            Self::DagCycle(nodes) => {
                write!(f, "Cycle detected in Primitives DAG: {}", nodes.join(", "))
            }
            Self::DanglingPrerequisite {
                node,
                missing_prereq,
            } => {
                write!(
                    f,
                    "Primitive '{node}' references missing prerequisite '{missing_prereq}'"
                )
            }
            Self::CorruptStore(msg) => write!(f, "Corrupt cortex.bin / peer note: {msg}"),
            Self::IntegrityMismatch { .. } => {
                write!(f, "SHA-256 integrity digest mismatch on cortex.bin")
            }
            Self::CoordinatorFailure(msg) => write!(f, "Coordinator routing failure: {msg}"),
        }
    }
}

impl std::error::Error for CortexError {}

impl From<std::io::Error> for CortexError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<CoreError> for CortexError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_id_and_error_display_are_well_formed() {
        assert_eq!(crate_id(), "interlinked-cortex");
        let cycle_err = CortexError::DagCycle(vec!["a".to_string(), "b".to_string()]);
        assert!(cycle_err.to_string().contains("a, b"));
        let dangling = CortexError::DanglingPrerequisite {
            node: "n".to_string(),
            missing_prereq: "p".to_string(),
        };
        assert!(dangling.to_string().contains("'n'"));
    }
}
