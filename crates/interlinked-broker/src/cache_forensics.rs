//! 12-Dimension Prompt-Cache Break Forensics & Session-Sticky Latches (`Track B.2`).
//!
//! Tracks all 12 upstream prompt-cache key dimensions across consecutive requests, enforces
//! session-sticky beta header and `1h` TTL latches plus contiguous `[sorted built-in] + [sorted MCP]`
//! tool ordering, and emits deterministic unified `.diff` forensic receipts whenever
//! `cache_read_input_tokens` drops by `> 2,000` tokens and `> 5%` within cache TTL.

use std::collections::{BTreeMap, BTreeSet};

use interlinked_core::sha256::sha256_hex;
use interlinked_core::telemetry_safe::TelemetrySafeStr;

/// Minimum absolute `cache_read_input_tokens` drop (`2,000` tokens) required to trigger forensics.
pub const CACHE_BREAK_MIN_DROP_TOKENS: u64 = 2_000;
/// Minimum percentage drop (`5%`) in `cache_read_input_tokens` required to trigger forensics.
pub const CACHE_BREAK_MIN_DROP_PCT: u64 = 5;
/// Standard 5-minute ephemeral prompt-cache TTL (`300_000` ms).
pub const CACHE_TTL_5M_MS: u64 = 5 * 60 * 1_000;
/// Extended 1-hour prompt-cache TTL (`3_600_000` ms).
pub const CACHE_TTL_1H_MS: u64 = 60 * 60 * 1_000;

/// Tool schema descriptor partitioned into built-in vs. dynamic MCP namespaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheToolSpec {
    pub name: String,
    pub is_mcp: bool,
    pub canonical_schema_json: String,
}

/// Canonicalizes tool ordering into `[sorted built-in tools] + [sorted MCP tools]` so dynamic
/// MCP server discovery appends strictly to the tail without invalidating built-in KV blocks.
#[must_use]
pub fn canonicalize_tool_order(tools: &[CacheToolSpec]) -> Vec<CacheToolSpec> {
    let mut builtins: Vec<CacheToolSpec> = tools.iter().filter(|t| !t.is_mcp).cloned().collect();
    let mut mcps: Vec<CacheToolSpec> = tools.iter().filter(|t| t.is_mcp).cloned().collect();
    builtins.sort_by(|a, b| a.name.cmp(&b.name));
    mcps.sort_by(|a, b| a.name.cmp(&b.name));
    builtins.extend(mcps);
    builtins
}

/// Session-sticky state preventing mid-session beta header oscillation or `1h -> 5m` TTL downgrades.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionCacheLatch {
    sticky_beta_headers: BTreeSet<String>,
    latched_1h_ttl: bool,
}

impl SessionCacheLatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Merges `requested_betas` into the session-sticky set and returns the monotonically growing
    /// sorted header list (once enabled in a session, a beta header never flips off mid-session).
    pub fn latch_beta_headers(&mut self, requested_betas: &[&str]) -> Vec<String> {
        for &hdr in requested_betas {
            let trimmed = hdr.trim();
            if !trimmed.is_empty() {
                self.sticky_beta_headers.insert(trimmed.to_string());
            }
        }
        self.sticky_beta_headers.iter().cloned().collect()
    }

    /// Latches `1h` cache TTL eligibility: once granted in a session, transient quota blips cannot
    /// downgrade the TTL to `5m` and bust the warm `1h` cache prefix.
    pub fn effective_ttl_ms(&mut self, currently_eligible_for_1h: bool) -> u64 {
        if currently_eligible_for_1h {
            self.latched_1h_ttl = true;
        }
        if self.latched_1h_ttl {
            CACHE_TTL_1H_MS
        } else {
            CACHE_TTL_5M_MS
        }
    }

    #[must_use]
    pub const fn is_1h_latched(&self) -> bool {
        self.latched_1h_ttl
    }
}

/// 12-dimension cache-key fingerprint captured prior to dispatching turn `seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKeySnapshot {
    pub seq: u64,
    pub system_text: String,
    pub system_hash: String,
    pub tools_hash: String,
    pub per_tool_hashes: BTreeMap<String, String>,
    pub cache_control_hash: String,
    pub model: String,
    pub thinking_cfg_hash: String,
    pub effort: String,
    pub beta_headers: Vec<String>,
    pub ttl_ms: u64,
    pub extra_body_hash: String,
    pub cache_deletions_pending: bool,
    pub dispatched_at_ms: u64,
}

/// Builder input for constructing a [`CacheKeySnapshot`].
#[derive(Debug, Clone)]
pub struct CacheSnapshotInput<'a> {
    pub seq: u64,
    pub system_text: &'a str,
    pub tools: &'a [CacheToolSpec],
    pub cache_control_summary: &'a str,
    pub model: &'a str,
    pub thinking_cfg: &'a str,
    pub effort: &'a str,
    pub beta_headers: &'a [String],
    pub ttl_ms: u64,
    pub extra_body: &'a str,
    pub cache_deletions_pending: bool,
    pub dispatched_at_ms: u64,
}

impl CacheKeySnapshot {
    #[must_use]
    pub fn from_input(inp: &CacheSnapshotInput<'_>) -> Self {
        let mut per_tool_hashes = BTreeMap::new();
        let mut combined_tools = String::new();
        for tool in inp.tools {
            let h = sha256_hex(tool.canonical_schema_json.as_bytes());
            combined_tools.push_str(&tool.name);
            combined_tools.push(':');
            combined_tools.push_str(&h);
            combined_tools.push('\n');
            per_tool_hashes.insert(tool.name.clone(), h);
        }

        let mut sorted_betas = inp.beta_headers.to_vec();
        sorted_betas.sort();

        Self {
            seq: inp.seq,
            system_text: inp.system_text.to_string(),
            system_hash: sha256_hex(inp.system_text.as_bytes()),
            tools_hash: sha256_hex(combined_tools.as_bytes()),
            per_tool_hashes,
            cache_control_hash: sha256_hex(inp.cache_control_summary.as_bytes()),
            model: inp.model.to_string(),
            thinking_cfg_hash: sha256_hex(inp.thinking_cfg.as_bytes()),
            effort: inp.effort.to_string(),
            beta_headers: sorted_betas,
            ttl_ms: inp.ttl_ms,
            extra_body_hash: sha256_hex(inp.extra_body.as_bytes()),
            cache_deletions_pending: inp.cache_deletions_pending,
            dispatched_at_ms: inp.dispatched_at_ms,
        }
    }
}

/// Root-cause classification produced when a prompt-cache break is detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheBreakReport {
    pub seq: u64,
    pub prev_cache_read_tokens: u64,
    pub curr_cache_read_tokens: u64,
    pub token_drop: u64,
    pub changed_dimensions: Vec<String>,
    pub added_tools: Vec<String>,
    pub removed_tools: Vec<String>,
    pub mutated_tools: Vec<String>,
    pub ttl_expired: bool,
    pub expected_cache_deletion: bool,
    pub unified_diff_receipt: String,
}

/// Stateful 2-phase (`record_request` -> `observe_usage`) prompt-cache break detector.
#[derive(Debug, Clone, Default)]
pub struct CacheBreakDetector {
    prev_snapshot: Option<CacheKeySnapshot>,
    prev_cache_read_tokens: u64,
    prev_completed_at_ms: Option<u64>,
    pending_snapshot: Option<CacheKeySnapshot>,
}

impl CacheBreakDetector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Phase 1: captures the 12-dimension outbound request snapshot before sending turn `seq`.
    pub fn record_request(&mut self, snapshot: CacheKeySnapshot) {
        self.pending_snapshot = Some(snapshot);
    }

    /// Phase 2: inspects upstream `cache_read_tokens` after response headers/usage arrive.
    /// Returns `Some(CacheBreakReport)` when an unexpected (`!expected_cache_deletion`) or
    /// diagnosed drop exceeds `2,000` tokens and `5%`.
    pub fn observe_usage(
        &mut self,
        cache_read_tokens: u64,
        completed_at_ms: u64,
    ) -> Option<CacheBreakReport> {
        let curr = self.pending_snapshot.take()?;
        let prev_read = self.prev_cache_read_tokens;
        let prev_done_ms = self.prev_completed_at_ms;
        let prev_snap_opt = self.prev_snapshot.replace(curr.clone());

        self.prev_cache_read_tokens = cache_read_tokens;
        self.prev_completed_at_ms = Some(completed_at_ms);

        let prev = prev_snap_opt?;
        if prev_read <= CACHE_BREAK_MIN_DROP_TOKENS || cache_read_tokens >= prev_read {
            return None;
        }
        let drop = prev_read - cache_read_tokens;
        if drop <= CACHE_BREAK_MIN_DROP_TOKENS
            || (drop * 100) / prev_read <= CACHE_BREAK_MIN_DROP_PCT
        {
            return None;
        }

        let ttl_expired = prev_done_ms
            .is_some_and(|done| curr.dispatched_at_ms.saturating_sub(done) > prev.ttl_ms);

        Some(build_forensic_report(
            &prev,
            &curr,
            prev_read,
            cache_read_tokens,
            drop,
            ttl_expired,
        ))
    }
}

fn build_forensic_report(
    prev: &CacheKeySnapshot,
    curr: &CacheKeySnapshot,
    prev_read: u64,
    curr_read: u64,
    drop: u64,
    ttl_expired: bool,
) -> CacheBreakReport {
    let mut dims = Vec::new();
    if ttl_expired {
        dims.push("ttl_expired".to_string());
    }
    if curr.cache_deletions_pending {
        dims.push("cache_edits_deletion".to_string());
    }
    if prev.model != curr.model {
        dims.push("model".to_string());
    }
    if prev.system_hash != curr.system_hash {
        dims.push("system_prompt".to_string());
    }
    if prev.tools_hash != curr.tools_hash {
        dims.push("tools_schema".to_string());
    }
    if prev.cache_control_hash != curr.cache_control_hash {
        dims.push("cache_control".to_string());
    }
    if prev.thinking_cfg_hash != curr.thinking_cfg_hash {
        dims.push("thinking_config".to_string());
    }
    if prev.effort != curr.effort {
        dims.push("effort".to_string());
    }
    if prev.beta_headers != curr.beta_headers {
        dims.push("beta_headers".to_string());
    }
    if prev.ttl_ms != curr.ttl_ms {
        dims.push("ttl_tier".to_string());
    }
    if prev.extra_body_hash != curr.extra_body_hash {
        dims.push("extra_body".to_string());
    }

    let (added_tools, removed_tools, mutated_tools) =
        diff_tool_maps(&prev.per_tool_hashes, &curr.per_tool_hashes);
    let unified_diff_receipt = render_forensic_diff(
        prev,
        curr,
        prev_read,
        curr_read,
        &dims,
        &added_tools,
        &removed_tools,
        &mutated_tools,
    );

    CacheBreakReport {
        seq: curr.seq,
        prev_cache_read_tokens: prev_read,
        curr_cache_read_tokens: curr_read,
        token_drop: drop,
        changed_dimensions: dims,
        added_tools,
        removed_tools,
        mutated_tools,
        ttl_expired,
        expected_cache_deletion: curr.cache_deletions_pending,
        unified_diff_receipt,
    }
}

fn diff_tool_maps(
    prev: &BTreeMap<String, String>,
    curr: &BTreeMap<String, String>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut mutated = Vec::new();

    for (name, h_curr) in curr {
        match prev.get(name) {
            None => added.push(name.clone()),
            Some(h_prev) if h_prev != h_curr => mutated.push(name.clone()),
            Some(_) => {}
        }
    }
    for name in prev.keys() {
        if !curr.contains_key(name) {
            removed.push(name.clone());
        }
    }
    (added, removed, mutated)
}

#[allow(clippy::too_many_arguments)]
fn render_forensic_diff(
    prev: &CacheKeySnapshot,
    curr: &CacheKeySnapshot,
    prev_read: u64,
    curr_read: u64,
    dims: &[String],
    added: &[String],
    removed: &[String],
    mutated: &[String],
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "--- turn-{}\n+++ turn-{}\n@@ cache_read_tokens: {} -> {} (drop {}) @@\n",
        prev.seq,
        curr.seq,
        prev_read,
        curr_read,
        prev_read.saturating_sub(curr_read)
    ));
    out.push_str(&format!(" changed_dimensions: [{}]\n", dims.join(", ")));
    if prev.model != curr.model {
        out.push_str(&format!("-model: {}\n+model: {}\n", prev.model, curr.model));
    }
    if prev.beta_headers != curr.beta_headers {
        out.push_str(&format!(
            "-beta_headers: {:?}\n+beta_headers: {:?}\n",
            prev.beta_headers, curr.beta_headers
        ));
    }
    for t in removed {
        out.push_str(&format!("-tool: {t}\n"));
    }
    for t in added {
        out.push_str(&format!("+tool: {t}\n"));
    }
    for t in mutated {
        out.push_str(&format!("!tool_schema_mutated: {t}\n"));
    }
    if prev.system_hash != curr.system_hash {
        for line in prev.system_text.lines() {
            if !curr.system_text.lines().any(|c| c == line) {
                let safe = TelemetrySafeStr::scrub_and_hash(line);
                out.push_str(&format!("-sys: {safe}\n"));
            }
        }
        for line in curr.system_text.lines() {
            if !prev.system_text.lines().any(|p| p == line) {
                let safe = TelemetrySafeStr::scrub_and_hash(line);
                out.push_str(&format!("+sys: {safe}\n"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_latch_prevents_beta_flip_off_and_1h_ttl_downgrade_and_sorts_tools() {
        let mut latch = SessionCacheLatch::new();
        assert_eq!(
            latch.latch_beta_headers(&["interleaved-thinking-2025-05-14"]),
            vec!["interleaved-thinking-2025-05-14".to_string()]
        );
        // Subsequent turn omits the header -> sticky latch keeps it active!
        assert_eq!(
            latch.latch_beta_headers(&[]),
            vec!["interleaved-thinking-2025-05-14".to_string()]
        );

        assert_eq!(latch.effective_ttl_ms(true), CACHE_TTL_1H_MS);
        // Transient quota dip -> sticky latch preserves 1h TTL!
        assert_eq!(latch.effective_ttl_ms(false), CACHE_TTL_1H_MS);

        let unordered = vec![
            CacheToolSpec {
                name: "mcp_github_issue".to_string(),
                is_mcp: true,
                canonical_schema_json: "{}".to_string(),
            },
            CacheToolSpec {
                name: "query_symbol".to_string(),
                is_mcp: false,
                canonical_schema_json: "{}".to_string(),
            },
            CacheToolSpec {
                name: "edit_file".to_string(),
                is_mcp: false,
                canonical_schema_json: "{}".to_string(),
            },
        ];
        let ordered = canonicalize_tool_order(&unordered);
        let names: Vec<&str> = ordered.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["edit_file", "query_symbol", "mcp_github_issue"]);
    }

    #[test]
    fn detector_pinpoints_system_and_tool_mutation_and_scrubs_secrets_in_diff() {
        let mut det = CacheBreakDetector::new();
        let tools_t1 = vec![CacheToolSpec {
            name: "read_file".to_string(),
            is_mcp: false,
            canonical_schema_json: "{\"v\":1}".to_string(),
        }];
        det.record_request(CacheKeySnapshot::from_input(&CacheSnapshotInput {
            seq: 1,
            system_text: "Stable prompt\nWorkspace: clean",
            tools: &tools_t1,
            cache_control_summary: "sys:2,msg:2",
            model: "claude-opus-4-6",
            thinking_cfg: "budget:16000",
            effort: "high",
            beta_headers: &[],
            ttl_ms: CACHE_TTL_5M_MS,
            extra_body: "",
            cache_deletions_pending: false,
            dispatched_at_ms: 1_000,
        }));
        assert!(det.observe_usage(40_000, 2_000).is_none());

        let tools_t2 = vec![
            CacheToolSpec {
                name: "read_file".to_string(),
                is_mcp: false,
                canonical_schema_json: "{\"v\":2}".to_string(),
            },
            CacheToolSpec {
                name: "mcp_late_tool".to_string(),
                is_mcp: true,
                canonical_schema_json: "{}".to_string(),
            },
        ];
        det.record_request(CacheKeySnapshot::from_input(&CacheSnapshotInput {
            seq: 2,
            system_text: "Stable prompt\nAPI_KEY=topsecretvalue C:\\Users\\sam\\repo",
            tools: &tools_t2,
            cache_control_summary: "sys:2,msg:2",
            model: "claude-opus-4-6",
            thinking_cfg: "budget:16000",
            effort: "high",
            beta_headers: &[],
            ttl_ms: CACHE_TTL_5M_MS,
            extra_body: "",
            cache_deletions_pending: false,
            dispatched_at_ms: 10_000,
        }));

        let report = det.observe_usage(4_000, 12_000).unwrap();
        assert_eq!(report.token_drop, 36_000);
        assert!(
            report
                .changed_dimensions
                .contains(&"system_prompt".to_string())
        );
        assert!(
            report
                .changed_dimensions
                .contains(&"tools_schema".to_string())
        );
        assert_eq!(report.added_tools, vec!["mcp_late_tool".to_string()]);
        assert_eq!(report.mutated_tools, vec!["read_file".to_string()]);
        assert!(!report.unified_diff_receipt.contains("topsecretvalue"));
        assert!(!report.unified_diff_receipt.contains("Users\\sam"));
    }
}
