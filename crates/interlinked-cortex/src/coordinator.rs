//! Sha's Simplex Cortex `CoordinatorProvider` Trait & Deterministic `BanditCoordinator` Fallback
//! (`SPECIFICATION.md` Section 1.4 Ring C & Section 2.4).
//!
//! Routes `PreToolUse` / `orchestrate` turns strictly through a closed enum action grammar
//! (never authoring code or plans directly), enforcing Top-2 JIT micro-card caps (`CYB-05`),
//! 8-turn `WatermarkState` cooldowns, Gunther USL `beta` coherency downshifting, and 3-strike
//! `DOOM_LOOP_BREAKER` resets.

use std::collections::BTreeMap;

use interlinked_core::json::JsonValue;
use interlinked_gates::{DEFAULT_DOOM_STRIKE_LIMIT, SessionPhase};
use interlinked_jit::{
    DOMAIN_AND_EPOCH_CARDS, MAX_REFLEXIVE_CARDS, SEMANTIC_HAZARD_CARDS, SemanticHazardCard,
    WatermarkState, scan_domain_and_epoch_hazards, scan_semantic_hazards,
};

use crate::CortexError;
use crate::bandit::{LinUcbBandit, RewardMode, encode_context_features};
use crate::primitives_dag::{PrimitiveCode, PrimitivesDag};
use crate::token_budget::{WORKSPEC_MAX_TOKENS, estimate_bpe_tokens};

/// Gunther USL coherency threshold above which multi-agent fan-out downshifts to 2-agent Chinese-Wall.
pub const USL_CHINESE_WALL_BETA: f64 = 0.15;
/// Gunther USL coherency threshold above which execution downshifts to `SingleAgent`.
pub const USL_SINGLE_AGENT_BETA: f64 = 0.22;

/// Closed orchestration topology enum permitted by the Simplex action grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrchestrationTopology {
    SingleAgent,
    ChineseWallPair,
    ParallelFanOut { workers: u8 },
}

impl OrchestrationTopology {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleAgent => "single_agent",
            Self::ChineseWallPair => "chinese_wall_pair",
            Self::ParallelFanOut { .. } => "parallel_fan_out",
        }
    }
}

/// Turn routing context presented to [`CoordinatorProvider::route_turn`].
#[derive(Debug, Clone)]
pub struct CoordinatorRequest {
    pub module_path: String,
    pub content_or_diff: String,
    pub phase: SessionPhase,
    pub consecutive_failures: u32,
    pub usl_beta_conductance: f64,
    pub failed_gate_tags: Vec<String>,
}

/// Validated, safety-bounded routing decision returned by a [`CoordinatorProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorDecision {
    pub selected_jit_tags: Vec<String>,
    pub ranked_primitives: Vec<PrimitiveCode>,
    pub bisociative_pair: Option<(PrimitiveCode, PrimitiveCode)>,
    pub recommended_topology: OrchestrationTopology,
    pub trigger_doom_loop_reset: bool,
    pub used_fallback: bool,
}

impl CoordinatorDecision {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "selectedJitTags".to_string(),
            JsonValue::Array(
                self.selected_jit_tags
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        map.insert(
            "rankedPrimitives".to_string(),
            JsonValue::Array(
                self.ranked_primitives
                    .iter()
                    .map(|c| JsonValue::Str(c.to_hex_string()))
                    .collect(),
            ),
        );
        if let Some((a, b)) = self.bisociative_pair {
            map.insert(
                "bisociativePair".to_string(),
                JsonValue::Array(vec![
                    JsonValue::Str(a.to_hex_string()),
                    JsonValue::Str(b.to_hex_string()),
                ]),
            );
        }
        map.insert(
            "recommendedTopology".to_string(),
            JsonValue::Str(self.recommended_topology.as_str().to_string()),
        );
        map.insert(
            "triggerDoomLoopReset".to_string(),
            JsonValue::Bool(self.trigger_doom_loop_reset),
        );
        map.insert(
            "usedFallback".to_string(),
            JsonValue::Bool(self.used_fallback),
        );
        JsonValue::Object(map)
    }

    /// Parses and validates a constrained JSON decision from an external `interlinked-brain` sidecar.
    pub fn from_json(val: &JsonValue) -> Result<Self, CortexError> {
        let Some(obj) = val.as_object() else {
            return Err(CortexError::CoordinatorFailure(
                "coordinator decision must be a JSON object".to_string(),
            ));
        };
        let Some(tags_arr) = obj.get("selectedJitTags").and_then(JsonValue::as_array) else {
            return Err(CortexError::CoordinatorFailure(
                "missing selectedJitTags array".to_string(),
            ));
        };
        if tags_arr.len() > MAX_REFLEXIVE_CARDS {
            return Err(CortexError::CoordinatorFailure(format!(
                "CYB-05 violation: sidecar emitted {} JIT cards (max {MAX_REFLEXIVE_CARDS})",
                tags_arr.len()
            )));
        }
        let mut selected_jit_tags = Vec::with_capacity(tags_arr.len());
        for item in tags_arr {
            let Some(tag) = item.as_str() else {
                return Err(CortexError::CoordinatorFailure(
                    "JIT tag must be a string".to_string(),
                ));
            };
            if !is_known_jit_tag(tag) {
                return Err(CortexError::CoordinatorFailure(format!(
                    "out-of-grammar unknown JIT tag '{tag}'"
                )));
            }
            selected_jit_tags.push(tag.to_string());
        }

        let topo_raw = obj
            .get("recommendedTopology")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let recommended_topology = match topo_raw {
            "single_agent" => OrchestrationTopology::SingleAgent,
            "chinese_wall_pair" => OrchestrationTopology::ChineseWallPair,
            "parallel_fan_out" => OrchestrationTopology::ParallelFanOut { workers: 4 },
            _ => {
                return Err(CortexError::CoordinatorFailure(format!(
                    "unknown topology enum '{topo_raw}'"
                )));
            }
        };

        Ok(Self {
            selected_jit_tags,
            ranked_primitives: parse_optional_primitives(obj)?,
            bisociative_pair: None,
            recommended_topology,
            trigger_doom_loop_reset: obj
                .get("triggerDoomLoopReset")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            used_fallback: obj
                .get("usedFallback")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
        })
    }
}

/// Pluggable Simplex Cortex coordinator interface (in-binary [`BanditCoordinator`] or optional
/// local `interlinked-brain` SLM sidecar).
pub trait CoordinatorProvider {
    fn provider_name(&self) -> &'static str;

    fn route_turn(
        &mut self,
        req: &CoordinatorRequest,
        watermark: &mut WatermarkState,
    ) -> Result<CoordinatorDecision, CortexError>;
}

/// Deterministic zero-dependency in-binary contextual bandit router (`< 100 us`).
#[derive(Debug, Clone)]
pub struct BanditCoordinator {
    pub bandit: LinUcbBandit,
    pub dag: Option<PrimitivesDag>,
    pub co_occurrence: BTreeMap<(u8, u8), u32>,
    pub step_seed: u64,
}

impl Default for BanditCoordinator {
    fn default() -> Self {
        Self::new(LinUcbBandit::new())
    }
}

impl BanditCoordinator {
    #[must_use]
    pub fn new(bandit: LinUcbBandit) -> Self {
        Self {
            bandit,
            dag: PrimitivesDag::load_embedded().ok(),
            co_occurrence: BTreeMap::new(),
            step_seed: 0x51A0_C0DE_2026_0001,
        }
    }

    #[must_use]
    pub const fn with_dag(
        bandit: LinUcbBandit,
        dag: PrimitivesDag,
        co_occurrence: BTreeMap<(u8, u8), u32>,
    ) -> Self {
        Self {
            bandit,
            dag: Some(dag),
            co_occurrence,
            step_seed: 0x51A0_C0DE_2026_0001,
        }
    }
}

impl CoordinatorProvider for BanditCoordinator {
    fn provider_name(&self) -> &'static str {
        "in-binary-linucb-bandit"
    }

    fn route_turn(
        &mut self,
        req: &CoordinatorRequest,
        watermark: &mut WatermarkState,
    ) -> Result<CoordinatorDecision, CortexError> {
        let mode = match req.phase {
            SessionPhase::Diverge { .. } => RewardMode::Diverge,
            _ => RewardMode::Converge,
        };

        let candidates = collect_candidate_cards(&req.module_path, &req.content_or_diff);
        let tag_refs: Vec<&str> = candidates.iter().map(|c| c.tag).collect();

        let mut scored: Vec<(&'static SemanticHazardCard, f64)> = candidates
            .into_iter()
            .map(|card| {
                let prim = PrimitiveCode(card.primitive_code);
                let feats = encode_context_features(&req.module_path, prim, &tag_refs);
                let ucb = self.bandit.ucb_score(&feats, mode);
                let failed_boost = if is_failed_gate(card.tag, &req.failed_gate_tags) {
                    100.0
                } else {
                    0.0
                };
                let score = failed_boost + (f64::from(card.weight) * 0.1) + ucb;
                (card, score)
            })
            .collect();

        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.tag.cmp(b.0.tag)));

        let mut selected_jit_tags = Vec::with_capacity(MAX_REFLEXIVE_CARDS);
        let mut ranked_primitives = Vec::with_capacity(scored.len());
        for (card, _) in &scored {
            ranked_primitives.push(PrimitiveCode(card.primitive_code));
            if selected_jit_tags.len() >= MAX_REFLEXIVE_CARDS {
                continue;
            }
            let bypass_cooldown = is_failed_gate(card.tag, &req.failed_gate_tags);
            if !bypass_cooldown && is_card_cooling_down(watermark, card) {
                continue;
            }
            selected_jit_tags.push(card.tag.to_string());
        }

        let turn = watermark.current_turn;
        for tag in &selected_jit_tags {
            watermark.last_emitted_turn.insert(tag.clone(), turn);
        }
        watermark.current_turn = watermark.current_turn.saturating_add(1);

        let bisociative_pair = if mode == RewardMode::Diverge {
            self.step_seed = self.step_seed.wrapping_add(1);
            sample_diverge_codes(self.dag.as_ref(), &self.co_occurrence, self.step_seed)
        } else {
            None
        };

        Ok(CoordinatorDecision {
            selected_jit_tags,
            ranked_primitives,
            bisociative_pair,
            recommended_topology: enforce_usl_topology(req.usl_beta_conductance),
            trigger_doom_loop_reset: req.consecutive_failures
                >= u32::from(DEFAULT_DOOM_STRIKE_LIMIT),
            used_fallback: false,
        })
    }
}

/// Simplex safety monitor wrapping an optional neural/external [`CoordinatorProvider`] and
/// falling back deterministically to [`BanditCoordinator`] on error or invariant violation.
pub struct SimplexCoordinator<P: CoordinatorProvider> {
    primary: P,
    fallback: BanditCoordinator,
}

impl<P: CoordinatorProvider> SimplexCoordinator<P> {
    #[must_use]
    pub const fn new(primary: P, fallback: BanditCoordinator) -> Self {
        Self { primary, fallback }
    }

    pub fn route_turn_safe(
        &mut self,
        req: &CoordinatorRequest,
        watermark: &mut WatermarkState,
    ) -> Result<CoordinatorDecision, CortexError> {
        let mut snap_wm = watermark.clone();
        if let Ok(mut decision) = self.primary.route_turn(req, &mut snap_wm)
            && decision.selected_jit_tags.len() <= MAX_REFLEXIVE_CARDS
            && decision
                .selected_jit_tags
                .iter()
                .all(|t| is_known_jit_tag(t))
        {
            // Enforce deterministic Simplex safety overrides unconditionally
            decision.recommended_topology = enforce_usl_topology(req.usl_beta_conductance);
            if req.consecutive_failures >= u32::from(DEFAULT_DOOM_STRIKE_LIMIT) {
                decision.trigger_doom_loop_reset = true;
            }
            *watermark = snap_wm;
            return Ok(decision);
        }

        let mut fallback_decision = self.fallback.route_turn(req, watermark)?;
        fallback_decision.used_fallback = true;
        Ok(fallback_decision)
    }
}

/// Computes Gunther USL coherency-gated agent topology (`SPECIFICATION.md` Section 2.4).
#[must_use]
pub fn enforce_usl_topology(beta: f64) -> OrchestrationTopology {
    if !beta.is_finite() || beta > USL_SINGLE_AGENT_BETA {
        OrchestrationTopology::SingleAgent
    } else if beta > USL_CHINESE_WALL_BETA {
        OrchestrationTopology::ChineseWallPair
    } else {
        OrchestrationTopology::ParallelFanOut { workers: 4 }
    }
}

/// Minimum completed unverified tasks (`3`) triggering the structural Coordinator verification gate (`Track B.9`).
pub const COORDINATOR_VERIFY_GATE_TASK_COUNT: usize = 3;

const LAZY_DELEGATION_PHRASES: &[&str] = &[
    "based on your findings",
    "based on the research",
    "based on above",
    "fix the issues above",
    "handle what you found",
    "as discussed earlier",
    "see previous output",
    "do whatever is needed",
];

/// Strips direct mutation and shell-execution tools from a Coordinator-mode tool list (`Track B.9`),
/// structurally forcing the Coordinator to delegate edits through scoped `WorkSpec` workers.
#[must_use]
pub fn filter_tools_for_coordinator_mode(tool_names: &[&str]) -> Vec<String> {
    tool_names
        .iter()
        .copied()
        .filter(|name| !is_forbidden_coordinator_mutation_tool(name))
        .map(str::to_string)
        .collect()
}

/// Returns `true` when `tool_name` performs direct workspace edits or shell execution that a
/// Coordinator thread is forbidden from invoking directly.
#[must_use]
pub fn is_forbidden_coordinator_mutation_tool(tool_name: &str) -> bool {
    let lower = tool_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "interlinked_edit_file"
            | "interlinked_submit_ast_patch"
            | "edit_file"
            | "write_file"
            | "patch_symbol"
            | "apply_patch"
            | "bash"
            | "exec"
            | "interlinked_exec"
    )
}

/// Validates a delegated `WorkSpec` contract against lazy non-self-contained handoff phrases,
/// missing explicit `SymbolId`/file targets, and the `<= 150` BPE token budget (`Track B.9`).
pub fn validate_workspec_specificity(
    contract: &str,
    has_explicit_targets: bool,
) -> Result<(), CortexError> {
    let trimmed = contract.trim();
    if trimmed.is_empty() {
        return Err(CortexError::CoordinatorFailure(
            "WorkSpec contract must not be empty.".to_string(),
        ));
    }
    if !has_explicit_targets {
        return Err(CortexError::CoordinatorFailure(
            "WorkSpec rejected: delegation must declare explicit SymbolId or file targets."
                .to_string(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    for phrase in LAZY_DELEGATION_PHRASES {
        if lower.contains(phrase) {
            return Err(CortexError::CoordinatorFailure(format!(
                "Anti-laziness gate rejected WorkSpec containing '{phrase}'; write a self-contained specification with exact targets."
            )));
        }
    }
    let tokens = estimate_bpe_tokens(trimmed);
    if tokens > WORKSPEC_MAX_TOKENS {
        return Err(CortexError::CoordinatorFailure(format!(
            "WorkSpec contract ({tokens} BPE tokens) exceeds {WORKSPEC_MAX_TOKENS}-token ceiling."
        )));
    }
    Ok(())
}

/// Structural loop-exit gate (`Track B.9`): requires an independent verification pass whenever
/// `>= 3` orchestrated tasks have completed without recorded verification evidence.
#[must_use]
pub fn check_multi_task_verification_gate(
    completed_tasks_without_verification: usize,
    has_independent_verification_receipt: bool,
) -> Option<String> {
    if completed_tasks_without_verification >= COORDINATOR_VERIFY_GATE_TASK_COUNT
        && !has_independent_verification_receipt
    {
        Some(format!(
            "[Coordinator Verification Gate] {completed_tasks_without_verification} tasks completed without independent verification (>= {COORDINATOR_VERIFY_GATE_TASK_COUNT}); run an independent verification pass before exiting."
        ))
    } else {
        None
    }
}

fn collect_candidate_cards(
    module_path: &str,
    content_or_diff: &str,
) -> Vec<&'static SemanticHazardCard> {
    let mut cards = scan_semantic_hazards(content_or_diff);
    for extra in scan_domain_and_epoch_hazards(Some(module_path), content_or_diff) {
        if !cards.iter().any(|c| c.tag == extra.tag) {
            cards.push(extra);
        }
    }
    cards
}

fn is_card_cooling_down(watermark: &WatermarkState, card: &SemanticHazardCard) -> bool {
    let Some(&last_turn) = watermark.last_emitted_turn.get(card.tag) else {
        return false;
    };
    watermark.current_turn >= last_turn
        && (watermark.current_turn - last_turn) < card.cooldown_turns
}

fn is_failed_gate(tag: &str, failed_gate_tags: &[String]) -> bool {
    failed_gate_tags
        .iter()
        .any(|f| f == tag || f.trim_matches(['[', ']']) == tag)
}

fn is_known_jit_tag(tag: &str) -> bool {
    SEMANTIC_HAZARD_CARDS.iter().any(|c| c.tag == tag)
        || DOMAIN_AND_EPOCH_CARDS.iter().any(|c| c.tag == tag)
}

fn sample_diverge_codes(
    dag: Option<&PrimitivesDag>,
    co_occurrence: &BTreeMap<(u8, u8), u32>,
    seed: u64,
) -> Option<(PrimitiveCode, PrimitiveCode)> {
    let dag = dag?;
    let (b1, b2) = dag
        .all_mask()
        .sample_bisociative_pair(dag, co_occurrence, seed)?;
    let n1 = dag.node_by_bit(b1)?;
    let n2 = dag.node_by_bit(b2)?;
    Some((n1.code, n2.code))
}

fn parse_optional_primitives(
    obj: &BTreeMap<String, JsonValue>,
) -> Result<Vec<PrimitiveCode>, CortexError> {
    let Some(arr) = obj.get("rankedPrimitives").and_then(JsonValue::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let raw = item.as_str().unwrap_or("");
        let Some(code) = PrimitiveCode::from_hex_str(raw) else {
            return Err(CortexError::CoordinatorFailure(format!(
                "invalid primitive hex '{raw}'"
            )));
        };
        out.push(code);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BrokenSidecar;

    impl CoordinatorProvider for BrokenSidecar {
        fn provider_name(&self) -> &'static str {
            "broken-slm-sidecar"
        }

        fn route_turn(
            &mut self,
            _req: &CoordinatorRequest,
            _watermark: &mut WatermarkState,
        ) -> Result<CoordinatorDecision, CortexError> {
            Err(CortexError::CoordinatorFailure(
                "socket timeout".to_string(),
            ))
        }
    }

    #[test]
    fn bandit_coordinator_enforces_top2_cap_cooldown_diverge_sampling_and_usl_downshift() {
        let mut coord = BanditCoordinator::default();
        let mut wm = WatermarkState::new();
        let req = CoordinatorRequest {
            module_path: "src/kem.rs".to_string(),
            content_or_diff:
                "unsafe { RsaPrivateKey::new(&mut rng, 2048); tokio::select! {}; SELECT * FROM t }"
                    .to_string(),
            phase: SessionPhase::diverge_default(),
            consecutive_failures: 3,
            usl_beta_conductance: 0.25,
            failed_gate_tags: Vec::new(),
        };

        let d1 = coord.route_turn(&req, &mut wm).unwrap();
        assert_eq!(d1.selected_jit_tags.len(), 2, "CYB-05 Top-2 cap");
        assert!(d1.bisociative_pair.is_some());
        assert_eq!(d1.recommended_topology, OrchestrationTopology::SingleAgent);
        assert!(d1.trigger_doom_loop_reset);

        let json = d1.to_json();
        assert!(CoordinatorDecision::from_json(&json).is_ok());

        // Immediate next turn respects 8-turn cooldown unless gate failed
        let d2 = coord.route_turn(&req, &mut wm).unwrap();
        for tag in &d1.selected_jit_tags {
            assert!(!d2.selected_jit_tags.contains(tag));
        }

        // Failed gate tag bypasses cooldown
        let mut req_failed = req.clone();
        req_failed.failed_gate_tags = vec![d1.selected_jit_tags[0].clone()];
        req_failed.usl_beta_conductance = 0.18;
        let d3 = coord.route_turn(&req_failed, &mut wm).unwrap();
        assert!(d3.selected_jit_tags.contains(&d1.selected_jit_tags[0]));
        assert_eq!(
            d3.recommended_topology,
            OrchestrationTopology::ChineseWallPair
        );
    }

    #[test]
    fn simplex_coordinator_falls_back_cleanly_when_sidecar_fails_or_violates_grammar() {
        let mut simplex = SimplexCoordinator::new(BrokenSidecar, BanditCoordinator::default());
        let mut wm = WatermarkState::new();
        let req = CoordinatorRequest {
            module_path: "src/auth.rs".to_string(),
            content_or_diff: "let _ = ml_kem_decaps(ct);".to_string(),
            phase: SessionPhase::AwaitingGreen,
            consecutive_failures: 0,
            usl_beta_conductance: 0.05,
            failed_gate_tags: Vec::new(),
        };

        let decision = simplex.route_turn_safe(&req, &mut wm).unwrap();
        assert!(decision.used_fallback);
        assert_eq!(
            decision.recommended_topology,
            OrchestrationTopology::ParallelFanOut { workers: 4 }
        );

        let bad_json = interlinked_core::json::parse_json(
            r#"{"selectedJitTags":["JIT:PQC-CRYPTO","JIT:CRYPTO-SOUNDNESS","JIT:PARSER-STORAGE"],"recommendedTopology":"single_agent"}"#,
        )
        .unwrap();
        assert!(CoordinatorDecision::from_json(&bad_json).is_err());
    }

    #[test]
    fn coordinator_tool_stripping_anti_laziness_and_3_task_verification_gate_work() {
        let filtered = filter_tools_for_coordinator_mode(&[
            "interlinked_map",
            "interlinked_edit_file",
            "interlinked_query_symbol_contract",
            "interlinked_submit_ast_patch",
            "bash",
        ]);
        assert_eq!(
            filtered,
            vec!["interlinked_map", "interlinked_query_symbol_contract"]
        );

        assert!(
            validate_workspec_specificity("Based on your findings, patch auth.", true).is_err()
        );
        assert!(validate_workspec_specificity("Patch verify_token", false).is_err());
        assert!(
            validate_workspec_specificity(
                "In src/auth.rs::verify_token reject empty bearer tokens and return AuthError::Empty.",
                true
            )
            .is_ok()
        );

        assert!(check_multi_task_verification_gate(2, false).is_none());
        assert!(check_multi_task_verification_gate(3, false).is_some());
        assert!(check_multi_task_verification_gate(4, true).is_none());
    }
}
