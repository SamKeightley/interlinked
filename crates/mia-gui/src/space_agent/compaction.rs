//! Cache-TTL-Gated Tier-1 Pruning, Continuous `SessionMemory` Zero-Wait Compaction,
//! API-Invariant Cut Adjustment, and Top-5 `SymbolId` CST Skeleton Re-Hydration (`Track B.5`).
//!
//! 1. **Cache-TTL-Gated Pruning:** Skips mutating old tool outputs while the upstream `5m`/`1h`
//!    prompt cache is still warm (unless recovering from `ContextOverflow`), avoiding `1.25x`
//!    cache re-creation penalties.
//! 2. **0-API-Call `SessionMemory` Compaction:** Maintains an incremental structured
//!    [`SessionMemoryState`] checkpoint and compacts older history in `0 ms` with zero blocking
//!    summarization API calls, adjusting the cut index via [`adjust_cut_to_preserve_api_invariants`]
//!    so `Reasoning` + `ToolCall` turns are never severed.
//! 3. **Top-5 CST Skeleton Re-Hydration:** Automatically re-attaches up to `5` (`<= 5,000` tokens
//!    each, `<= 25,000` total) recently touched `SymbolId` signature/contract skeletons after
//!    compaction, deduplicating any symbol already present in the surviving tail.

use std::collections::BTreeMap;

use drongo_syntax::SymbolId;
use interlinked_cortex::token_budget::estimate_bpe_tokens;

use super::{
    AgentDispatchError, OverlayGreenTree, PartSeq, SpaceAgentState, SpacePart, TurnSeq,
    WalEventDelta,
};

/// Minimum new transcript tokens (`10,000`) before refreshing [`SessionMemoryState`].
pub const SESSION_MEMORY_MIN_TOKEN_DELTA: usize = 10_000;
/// Minimum completed tool calls (`3`) since last refresh before updating [`SessionMemoryState`].
pub const SESSION_MEMORY_MIN_TOOL_CALLS: usize = 3;
/// Maximum Prompt-Too-Long head-group drop retries (`3`) during emergency overflow recovery.
pub const MAX_PTL_HEAD_DROP_RETRIES: usize = 3;
/// Maximum number of recently touched `SymbolId` CST skeletons re-hydrated post-compaction (`5`).
pub const POST_COMPACT_TOP_SYMBOLS: usize = 5;
/// Per-symbol token cap (`5,000` BPE tokens) during post-compaction CST skeleton re-hydration.
pub const POST_COMPACT_PER_SYMBOL_MAX_TOKENS: usize = 5_000;
/// Aggregate token cap (`25,000` BPE tokens) for post-compaction CST skeleton re-hydration.
pub const POST_COMPACT_TOTAL_SYMBOL_MAX_TOKENS: usize = 25_000;

/// Incremental structured session memory checkpoint supporting `0`-LLM-call compaction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionMemoryState {
    pub title: String,
    pub current_state: String,
    pub active_workspec_summary: String,
    pub key_symbols: Vec<(String, SymbolId)>,
    pub errors_and_corrections: Vec<String>,
    pub mounted_shards: Vec<String>,
    pub last_summarized_turn: TurnSeq,
    pub tokens_at_last_refresh: usize,
    pub tool_calls_at_last_refresh: usize,
}

impl SessionMemoryState {
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            ..Self::default()
        }
    }

    /// Returns `true` when enough new tokens (`>= 10,000`) and tool calls (`>= 3`) have accumulated
    /// to trigger a background [`SessionMemoryState`] checkpoint update.
    #[must_use]
    pub const fn should_refresh(&self, current_tokens: usize, current_tool_calls: usize) -> bool {
        current_tokens.saturating_sub(self.tokens_at_last_refresh) >= SESSION_MEMORY_MIN_TOKEN_DELTA
            && current_tool_calls.saturating_sub(self.tool_calls_at_last_refresh)
                >= SESSION_MEMORY_MIN_TOOL_CALLS
    }

    /// Renders the structured checkpoint into a deterministic compaction boundary summary.
    #[must_use]
    pub fn render_checkpoint_markdown(&self, rehydrated_cst_block: &str) -> String {
        let mut out = String::new();
        out.push_str("# Session Memory Checkpoint\n");
        if !self.title.is_empty() {
            out.push_str(&format!("## Title\n{}\n", self.title));
        }
        if !self.current_state.is_empty() {
            out.push_str(&format!("## Current State\n{}\n", self.current_state));
        }
        if !self.active_workspec_summary.is_empty() {
            out.push_str(&format!(
                "## Active WorkSpec\n{}\n",
                self.active_workspec_summary
            ));
        }
        if !self.mounted_shards.is_empty() {
            out.push_str(&format!(
                "## Mounted Shards\n{}\n",
                self.mounted_shards.join(", ")
            ));
        }
        if !self.errors_and_corrections.is_empty() {
            out.push_str("## Errors & Corrections\n");
            for item in &self.errors_and_corrections {
                out.push_str(&format!("- {item}\n"));
            }
        }
        if !rehydrated_cst_block.is_empty() {
            out.push_str("## Re-Hydrated CST Contracts\n");
            out.push_str(rehydrated_cst_block);
        }
        out
    }
}

/// Receipt emitted by [`compact_from_session_memory_zero_wait`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZeroWaitCompactionReceipt {
    pub boundary_turn: TurnSeq,
    pub preserved_from_turn: TurnSeq,
    pub evicted_part_count: usize,
    pub rehydrated_symbol_count: usize,
    pub post_compact_tokens: usize,
}

/// Executes Tier-1 `prune_old_tool_outputs` **only** when the upstream prompt cache TTL has
/// already expired (`now_ms - last_turn_ms > provider_cache_ttl_ms`) or `force_on_overflow` is set.
pub fn prune_old_tool_outputs_ttl_gated(
    agent: &mut SpaceAgentState,
    now_ms: u64,
    last_turn_ms: u64,
    provider_cache_ttl_ms: u64,
    force_on_overflow: bool,
) -> usize {
    if !force_on_overflow && now_ms.saturating_sub(last_turn_ms) <= provider_cache_ttl_ms {
        return 0;
    }
    agent.prune_old_tool_outputs()
}

/// Adjusts a candidate tail-start [`TurnSeq`] backward so the compaction cut **never** severs a
/// `Reasoning` block or `ToolCall` sequence from the user/assistant turn header that initiated it.
#[must_use]
pub fn adjust_cut_to_preserve_api_invariants(
    parts: &BTreeMap<(TurnSeq, PartSeq), SpacePart>,
    candidate_tail_start: TurnSeq,
) -> TurnSeq {
    let mut adjusted = candidate_tail_start;
    loop {
        let starts_mid_tool_or_reasoning = parts
            .range((adjusted, PartSeq(0))..=(adjusted, PartSeq(u32::MAX)))
            .next()
            .is_some_and(|(_, first_part)| {
                matches!(
                    first_part,
                    SpacePart::Reasoning { .. } | SpacePart::ToolCall { .. }
                )
            });
        if !starts_mid_tool_or_reasoning || adjusted.0 <= 1 {
            break;
        }
        adjusted = TurnSeq(adjusted.0 - 1);
    }
    adjusted
}

/// Re-hydrates up to Top-5 recently touched `SymbolId` CST contract skeletons (`<= 5,000` tokens
/// each, `<= 25,000` total), skipping any symbol whose name already appears in `preserved_tail_text`.
#[must_use]
pub fn rehydrate_top5_cst_skeletons(
    tree: &OverlayGreenTree,
    recent_symbols: &[SymbolId],
    preserved_tail_text: &str,
) -> (String, usize) {
    let mut out = String::new();
    let mut total_tokens = 0usize;
    let mut count = 0usize;

    for &sym_id in recent_symbols {
        if count >= POST_COMPACT_TOP_SYMBOLS {
            break;
        }
        let Some((path, node)) = tree.find_symbol(sym_id) else {
            continue;
        };
        if preserved_tail_text.contains(&node.name) {
            continue;
        }
        let header_line = node.raw_source.lines().next().unwrap_or(&node.name).trim();
        let entry = format!(
            "- `{path}::{}` (`{:016x}`): `{header_line}`\n",
            node.name,
            sym_id.0 & 0xFFFF_FFFF_FFFF_FFFF
        );
        let entry_tokens = estimate_bpe_tokens(&entry);
        if entry_tokens > POST_COMPACT_PER_SYMBOL_MAX_TOKENS {
            continue;
        }
        if total_tokens.saturating_add(entry_tokens) > POST_COMPACT_TOTAL_SYMBOL_MAX_TOKENS {
            break;
        }
        out.push_str(&entry);
        total_tokens = total_tokens.saturating_add(entry_tokens);
        count += 1;
    }
    (out, count)
}

/// Performs zero-API-call, zero-wait compaction from [`SessionMemoryState`], evicting turns strictly
/// older than the API-invariant-adjusted cut point, inserting a `CompactionBoundary` with all
/// `pinned_preserve_directives`, and re-hydrating Top-5 CST skeletons.
pub fn compact_from_session_memory_zero_wait(
    agent: &mut SpaceAgentState,
    mem: &SessionMemoryState,
    recent_symbols: &[SymbolId],
    token_threshold: usize,
) -> Result<ZeroWaitCompactionReceipt, AgentDispatchError> {
    if !agent.circuit_breaker.can_attempt_compaction() {
        return Err(AgentDispatchError::CompactionCircuitTripped);
    }
    let candidate_tail = TurnSeq(mem.last_summarized_turn.0.saturating_add(1));
    let safe_tail_start =
        adjust_cut_to_preserve_api_invariants(agent.transcript_parts(), candidate_tail);

    let tail_text = collect_tail_text(agent.transcript_parts(), safe_tail_start);
    let (cst_block, rehydrated_count) =
        rehydrate_top5_cst_skeletons(&agent.main_tree, recent_symbols, &tail_text);
    let summary = mem.render_checkpoint_markdown(&cst_block);

    let evicted = agent.evict_turns_before(safe_tail_start);
    let post_tokens = estimate_bpe_tokens(&summary).saturating_add(estimate_bpe_tokens(&tail_text));
    let boundary_turn = TurnSeq(safe_tail_start.0.saturating_sub(1));
    agent.insert_compaction_boundary(boundary_turn, summary, post_tokens, token_threshold)?;

    Ok(ZeroWaitCompactionReceipt {
        boundary_turn,
        preserved_from_turn: safe_tail_start,
        evicted_part_count: evicted,
        rehydrated_symbol_count: rehydrated_count,
        post_compact_tokens: post_tokens,
    })
}

/// Drops up to `MAX_PTL_HEAD_DROP_RETRIES` (`3`) oldest surviving turn groups when a compaction or
/// payload itself encounters `PromptTooLong` (`ContextOverflow`).
pub fn drop_oldest_head_turns_for_ptl_retry(
    agent: &mut SpaceAgentState,
    retry_attempt: usize,
) -> usize {
    if retry_attempt == 0 || retry_attempt > MAX_PTL_HEAD_DROP_RETRIES {
        return 0;
    }
    let Some((&(oldest_turn, _), _)) = agent.transcript_parts().iter().next() else {
        return 0;
    };
    agent.evict_turns_before(TurnSeq(oldest_turn.0.saturating_add(1)))
}

impl SpaceAgentState {
    pub(crate) fn evict_turns_before(&mut self, keep_from: TurnSeq) -> usize {
        let before = self.parts.len();
        self.parts.retain(|&(turn, _), _| turn >= keep_from);
        let removed = before.saturating_sub(self.parts.len());
        if removed > 0 {
            self.wal_log.push(WalEventDelta::UpsertPart {
                turn: TurnSeq(keep_from.0.saturating_sub(1)),
                part: PartSeq(u32::MAX),
                payload: SpacePart::Prose {
                    text: String::new(),
                    is_user: false,
                    synthetic: true,
                },
            });
            self.parts
                .remove(&(TurnSeq(keep_from.0.saturating_sub(1)), PartSeq(u32::MAX)));
        }
        removed
    }
}

fn collect_tail_text(
    parts: &BTreeMap<(TurnSeq, PartSeq), SpacePart>,
    from_turn: TurnSeq,
) -> String {
    let mut out = String::new();
    for (&(turn, _), part) in parts {
        if turn < from_turn {
            continue;
        }
        if let SpacePart::Prose { text, .. } = part {
            out.push_str(text);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use drongo_syntax::parse_source;

    use super::super::ToolLifecycle;
    use super::*;

    #[test]
    fn ttl_gate_protects_warm_cache_and_zero_wait_compaction_preserves_invariants_and_csts() {
        let src = "\
pub fn verify_token(tok: &str) -> bool { !tok.is_empty() }
pub fn refresh_lease(id: u64) -> u64 { id + 1 }
";
        let tree = OverlayGreenTree::from_sources(&[("src/auth.rs", src)]);
        let parsed = parse_source("src/auth.rs", src);
        let sym_verify = parsed.symbols[0].id;
        let sym_refresh = parsed.symbols[1].id;

        let mut agent = SpaceAgentState::new(tree);
        agent.pin_preserve_directive("Keep zero external dependencies.");

        for idx in 1..=6u64 {
            let t = TurnSeq(idx);
            let payload = if idx == 5 {
                // Turn 5 begins directly with Reasoning + ToolCall (continuation turn!)
                SpacePart::Reasoning {
                    text: "checking auth".to_string(),
                    collapsed: true,
                    duration_ms: Some(10),
                }
            } else {
                SpacePart::Prose {
                    text: format!("turn-{idx} touching refresh_lease"),
                    is_user: true,
                    synthetic: false,
                }
            };
            agent.apply_wal_delta(WalEventDelta::UpsertPart {
                turn: t,
                part: PartSeq(0),
                payload,
            });
            agent.apply_wal_delta(WalEventDelta::FoldToolLifecycle {
                turn: t,
                part: PartSeq(1),
                call_id: format!("c-{idx}"),
                tool_name: "semantic_graph".to_string(),
                incoming: ToolLifecycle::Completed {
                    input_json: "{}".to_string(),
                    output: "payload ".repeat(8_000),
                    cas_spill_oid: None,
                    compacted: false,
                },
            });
        }

        // Warm 5m cache (elapsed 60s <= 300s TTL) -> 0 pruned!
        assert_eq!(
            prune_old_tool_outputs_ttl_gated(&mut agent, 60_000, 0, 300_000, false),
            0
        );
        // Expired TTL (elapsed 400s > 300s TTL) -> prunes old tool outputs!
        assert!(prune_old_tool_outputs_ttl_gated(&mut agent, 400_000, 0, 300_000, false) >= 1);

        // Candidate cut at Turn 5 (starts with Reasoning) must walk back to Turn 4!
        assert_eq!(
            adjust_cut_to_preserve_api_invariants(agent.transcript_parts(), TurnSeq(5)),
            TurnSeq(4)
        );

        let mut mem = SessionMemoryState::new("Auth hardening");
        mem.current_state = "Implemented lease refresh".to_string();
        mem.last_summarized_turn = TurnSeq(4);

        let receipt = compact_from_session_memory_zero_wait(
            &mut agent,
            &mem,
            &[sym_verify, sym_refresh],
            150_000,
        )
        .unwrap();

        assert_eq!(receipt.preserved_from_turn, TurnSeq(4));
        // `refresh_lease` is already mentioned in preserved tail -> only `verify_token` rehydrated!
        assert_eq!(receipt.rehydrated_symbol_count, 1);
        let Some(SpacePart::CompactionBoundary { summary, .. }) = agent
            .transcript_parts()
            .get(&(receipt.boundary_turn, PartSeq(0)))
        else {
            panic!("missing CompactionBoundary");
        };
        assert!(summary.contains("verify_token"));
        assert!(!summary.contains("refresh_lease"));
    }
}
