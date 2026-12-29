//! `[stable_header, dynamic_tail]` prompt-cache planner, cross-model history sanitizer,
//! cache-deducted `>200K` token accounting, and 13 compiled `ContextOverflow` detectors.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::OnceLock;

use interlinked_core::pattern::NfaRegex;
use interlinked_core::sha256::sha256_hex;
use interlinked_crypto::blake3_hash;

// ============================================================================
// 4-Tuple CacheKeyFingerprint, SessionCacheGuard, and BrokerForkMode
// ============================================================================

/// Four-tuple BLAKE3 prompt-cache prefix fingerprint (`IDB-01` / `AGT-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CacheKeyFingerprint {
    pub system_hash: [u8; 32],
    pub per_tool_hash: [u8; 32],
    pub thinking_cfg_hash: [u8; 32],
    pub headers_hash: [u8; 32],
}

impl CacheKeyFingerprint {
    /// Computes the 4-tuple BLAKE3 cache-key fingerprint over canonical session prefix components.
    #[must_use]
    pub fn compute(
        system_prompt: &str,
        tools_json: &str,
        thinking_cfg: &str,
        headers_canonical: &str,
    ) -> Self {
        Self {
            system_hash: blake3_hash(system_prompt.as_bytes()),
            per_tool_hash: blake3_hash(tools_json.as_bytes()),
            thinking_cfg_hash: blake3_hash(thinking_cfg.as_bytes()),
            headers_hash: blake3_hash(headers_canonical.as_bytes()),
        }
    }

    /// Folds all four 32-byte component digests into one 32-byte combined BLAKE3 digest.
    #[must_use]
    pub fn combined_digest(&self) -> [u8; 32] {
        let mut buf = [0u8; 128];
        buf[0..32].copy_from_slice(&self.system_hash);
        buf[32..64].copy_from_slice(&self.per_tool_hash);
        buf[64..96].copy_from_slice(&self.thinking_cfg_hash);
        buf[96..128].copy_from_slice(&self.headers_hash);
        blake3_hash(&buf)
    }
}

/// Diagnostic payload emitted by [`SessionCacheGuard`] when a mid-session prefix component mutates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKeyDrift {
    pub pinned: Box<CacheKeyFingerprint>,
    pub observed: Box<CacheKeyFingerprint>,
    pub system_changed: bool,
    pub tools_changed: bool,
    pub thinking_cfg_changed: bool,
    pub headers_changed: bool,
}

impl fmt::Display for CacheKeyDrift {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "mid-session prompt-cache key drift (system={}, tools={}, thinking_cfg={}, headers={})",
            self.system_changed,
            self.tools_changed,
            self.thinking_cfg_changed,
            self.headers_changed
        )
    }
}

impl std::error::Error for CacheKeyDrift {}

/// Per-session guard pinning the initial [`CacheKeyFingerprint`] and rejecting mid-session
/// mutations of headers, tool schemas, thinking parameters, or system prefix blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionCacheGuard {
    pinned: Option<CacheKeyFingerprint>,
}

impl SessionCacheGuard {
    /// Creates an unpinned [`SessionCacheGuard`].
    #[must_use]
    pub const fn new() -> Self {
        Self { pinned: None }
    }

    /// Returns the pinned [`CacheKeyFingerprint`], if a turn has already been pinned.
    #[must_use]
    pub const fn pinned(&self) -> Option<CacheKeyFingerprint> {
        self.pinned
    }

    /// Clears the pinned fingerprint upon explicit session reset.
    pub fn reset(&mut self) {
        self.pinned = None;
    }

    /// Pins `fp` on the initial session turn or verifies exact equality on subsequent turns.
    pub fn pin_or_verify(&mut self, fp: CacheKeyFingerprint) -> Result<(), CacheKeyDrift> {
        let Some(pinned) = self.pinned else {
            self.pinned = Some(fp);
            return Ok(());
        };
        if pinned == fp {
            return Ok(());
        }
        Err(CacheKeyDrift {
            pinned: Box::new(pinned),
            observed: Box::new(fp),
            system_changed: pinned.system_hash != fp.system_hash,
            tools_changed: pinned.per_tool_hash != fp.per_tool_hash,
            thinking_cfg_changed: pinned.thinking_cfg_hash != fp.thinking_cfg_hash,
            headers_changed: pinned.headers_hash != fp.headers_hash,
        })
    }
}

/// Execution fork mode controlling provider cache-write markers and session WAL persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BrokerForkMode {
    /// Primary stateful turn: advances tail cache-write breakpoints and commits WAL events.
    #[default]
    Primary,
    /// Ephemeral side-query (e.g. Quick-Ask HUD): shares the warm parent prefix cache without
    /// writing ephemeral tail blocks to provider cache (`skip_cache_write: true`) or session WAL.
    CacheReadEphemeral { skip_cache_write: bool },
}

impl BrokerForkMode {
    /// Canonical Quick-Ask HUD mode sharing the warm parent prefix without provider cache writes.
    #[must_use]
    pub const fn quick_ask_ephemeral() -> Self {
        Self::CacheReadEphemeral {
            skip_cache_write: true,
        }
    }

    /// Returns `true` when new tail cache-write markers must be omitted.
    #[must_use]
    pub const fn skips_cache_write(self) -> bool {
        matches!(
            self,
            Self::CacheReadEphemeral {
                skip_cache_write: true
            }
        )
    }

    /// Returns `true` when this request is an ephemeral fork that must not mutate WAL state.
    #[must_use]
    pub const fn is_ephemeral(self) -> bool {
        matches!(self, Self::CacheReadEphemeral { .. })
    }
}

/// Prompt-cache retention directive attached to pinned blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CacheControl {
    Ephemeral,
}

/// Model family taxonomy governing thinking-signature compatibility and cache semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModelFamily {
    Anthropic,
    BedrockAnthropic,
    VertexAnthropic,
    OpenAi,
    Gemini,
    Xai,
    DeepSeek,
    Mistral,
    OpenWeights,
}

/// Canonical conversation message role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageRole {
    User,
    Assistant,
    Tool,
}

/// System prompt folded into `[stable_header, dynamic_tail]` segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemPromptSplit {
    pub stable_header: String,
    pub dynamic_tail: String,
}

impl SystemPromptSplit {
    /// Folds stable kernel/shard clauses and dynamic workspace tail clauses into 2 blocks.
    #[must_use]
    pub fn fold(stable_clauses: &[&str], dynamic_clauses: &[&str]) -> Self {
        let stable_header = join_non_empty(stable_clauses);
        let dynamic_tail = join_non_empty(dynamic_clauses);
        Self {
            stable_header,
            dynamic_tail,
        }
    }

    /// Emits the non-empty `[stable_header, dynamic_tail]` blocks for cache breakpoint planning.
    #[must_use]
    pub fn to_blocks(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(2);
        if !self.stable_header.is_empty() {
            out.push(self.stable_header.clone());
        }
        if !self.dynamic_tail.is_empty() {
            out.push(self.dynamic_tail.clone());
        }
        out
    }
}

fn join_non_empty(parts: &[&str]) -> String {
    let filtered: Vec<&str> = parts
        .iter()
        .copied()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    filtered.join("\n\n")
}

/// System prompt block annotated with an optional `ephemeral` cache breakpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptBlock {
    pub text: String,
    pub cache_control: Option<CacheControl>,
}

/// Typed content block inside a [`ConversationMessage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentBlock {
    Text {
        text: String,
        cache_control: Option<CacheControl>,
    },
    Thinking {
        provider_family: ModelFamily,
        thinking: String,
        signature: Option<String>,
        encrypted_blob: Option<String>,
    },
    ToolUse {
        id: String,
        name: String,
        input_json: String,
        cache_control: Option<CacheControl>,
    },
    ToolResult {
        tool_use_id: String,
        content: String,
        is_error: bool,
        cache_control: Option<CacheControl>,
    },
}

impl ContentBlock {
    fn clear_cache_control(&mut self) {
        match self {
            Self::Text { cache_control, .. }
            | Self::ToolUse { cache_control, .. }
            | Self::ToolResult { cache_control, .. } => *cache_control = None,
            Self::Thinking { .. } => {}
        }
    }

    fn try_pin_ephemeral(&mut self) -> bool {
        match self {
            Self::Text {
                text,
                cache_control,
            } if !text.is_empty() => {
                *cache_control = Some(CacheControl::Ephemeral);
                true
            }
            Self::ToolUse { cache_control, .. } | Self::ToolResult { cache_control, .. } => {
                *cache_control = Some(CacheControl::Ephemeral);
                true
            }
            Self::Text { .. } | Self::Thinking { .. } => false,
        }
    }
}

/// Multi-block conversation turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationMessage {
    pub role: MessageRole,
    pub blocks: Vec<ContentBlock>,
}

/// Planned prompt payload with `<= 4` `ephemeral` breakpoints (first 2 system + final 2 messages).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptCachePlan {
    pub system_blocks: Vec<PromptBlock>,
    pub messages: Vec<ConversationMessage>,
    pub pinned_system_indices: Vec<usize>,
    pub pinned_message_indices: Vec<usize>,
}

/// Pins `ephemeral` cache breakpoints on the first 2 non-empty system blocks (`[stable_header,
/// dynamic_tail]`) and the final 2 eligible conversation messages.
#[must_use]
pub fn pin_prompt_cache_breakpoints(
    system_blocks: &[String],
    messages: &[ConversationMessage],
) -> PromptCachePlan {
    let mut planned_sys = Vec::with_capacity(system_blocks.len());
    let mut pinned_system_indices = Vec::new();

    for (idx, raw) in system_blocks.iter().enumerate() {
        let should_pin = !raw.trim().is_empty() && pinned_system_indices.len() < 2;
        if should_pin {
            pinned_system_indices.push(idx);
        }
        planned_sys.push(PromptBlock {
            text: raw.clone(),
            cache_control: should_pin.then_some(CacheControl::Ephemeral),
        });
    }

    let mut planned_msgs = messages.to_vec();
    clear_message_cache_controls(&mut planned_msgs);

    let mut pinned_rev = Vec::new();
    for (msg_idx, msg) in planned_msgs.iter_mut().enumerate().rev() {
        if pinned_rev.len() >= 2 {
            break;
        }
        if pin_last_eligible_block(&mut msg.blocks) {
            pinned_rev.push(msg_idx);
        }
    }
    pinned_rev.reverse();

    PromptCachePlan {
        system_blocks: planned_sys,
        messages: planned_msgs,
        pinned_system_indices,
        pinned_message_indices: pinned_rev,
    }
}

/// Plans prompt-cache breakpoints respecting [`BrokerForkMode`]:
/// - [`BrokerForkMode::Primary`] (or `skip_cache_write: false`) pins across `parent_messages + ephemeral_tail`.
/// - [`BrokerForkMode::CacheReadEphemeral`] with `skip_cache_write: true` preserves the warm parent
///   prefix breakpoints on `parent_messages` and appends `ephemeral_tail` with `cache_control: None`.
#[must_use]
pub fn plan_prompt_cache_for_fork(
    system_blocks: &[String],
    parent_messages: &[ConversationMessage],
    ephemeral_tail: &[ConversationMessage],
    fork_mode: BrokerForkMode,
) -> PromptCachePlan {
    if !fork_mode.skips_cache_write() {
        let mut combined = Vec::with_capacity(parent_messages.len() + ephemeral_tail.len());
        combined.extend_from_slice(parent_messages);
        combined.extend_from_slice(ephemeral_tail);
        return pin_prompt_cache_breakpoints(system_blocks, &combined);
    }

    let mut plan = pin_prompt_cache_breakpoints(system_blocks, parent_messages);
    let mut clean_tail = ephemeral_tail.to_vec();
    clear_message_cache_controls(&mut clean_tail);
    plan.messages.extend(clean_tail);
    plan
}

fn clear_message_cache_controls(messages: &mut [ConversationMessage]) {
    for msg in messages {
        for block in &mut msg.blocks {
            block.clear_cache_control();
        }
    }
}

fn pin_last_eligible_block(blocks: &mut [ContentBlock]) -> bool {
    for block in blocks.iter_mut().rev() {
        if block.try_pin_ephemeral() {
            return true;
        }
    }
    false
}

// ============================================================================
// StepTokenAccounting (>200K Tier Pricing & Cache-Deducted Input Accounting)
// ============================================================================

/// Prompt-context threshold above which long-context (`> 200_000`) tier rates apply.
pub const LONG_CONTEXT_TIER_THRESHOLD: u64 = 200_000;

/// Per-million-token USD pricing rates for a single context tier.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TierRates {
    pub input_per_mtok: f64,
    pub output_per_mtok: f64,
    pub cache_read_per_mtok: f64,
    pub cache_write_per_mtok: f64,
    pub reasoning_per_mtok: f64,
}

/// Model pricing schedule supporting `> 200_000` long-context tier escalation and cache deduction.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelPricing {
    pub base: TierRates,
    pub over_200k: Option<TierRates>,
    /// When `true`, `raw_input` includes cached tokens so `uncached = input - cache_read - cache_write`.
    pub deduct_cache_from_input: bool,
}

impl ModelPricing {
    /// Standard frontier Anthropic Sonnet pricing with 90% cache-read discount and `>200K` tier.
    #[must_use]
    pub const fn anthropic_frontier_deducted() -> Self {
        Self {
            base: TierRates {
                input_per_mtok: 3.00,
                output_per_mtok: 15.00,
                cache_read_per_mtok: 0.30,
                cache_write_per_mtok: 3.75,
                reasoning_per_mtok: 15.00,
            },
            over_200k: Some(TierRates {
                input_per_mtok: 6.00,
                output_per_mtok: 22.50,
                cache_read_per_mtok: 0.60,
                cache_write_per_mtok: 7.50,
                reasoning_per_mtok: 22.50,
            }),
            deduct_cache_from_input: true,
        }
    }
}

/// Exact per-step token and USD cost breakdown with `input - cache_read - cache_write` deduction.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StepTokenAccounting {
    pub raw_input: u64,
    pub uncached_input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub reasoning: u64,
    pub total_prompt_tokens: u64,
    pub is_over_200k_tier: bool,
    pub cost_usd: f64,
}

impl StepTokenAccounting {
    /// Computes cache-deducted prompt accounting and `> 200_000` tier cost.
    #[must_use]
    pub fn compute(
        raw_input: u64,
        output: u64,
        cache_read: u64,
        cache_write: u64,
        reasoning: u64,
        pricing: &ModelPricing,
    ) -> Self {
        let uncached_input = if pricing.deduct_cache_from_input {
            raw_input
                .saturating_sub(cache_read)
                .saturating_sub(cache_write)
        } else {
            raw_input
        };
        let total_prompt_tokens = uncached_input
            .saturating_add(cache_read)
            .saturating_add(cache_write);
        let is_over_200k_tier = total_prompt_tokens > LONG_CONTEXT_TIER_THRESHOLD;
        let rates = match (is_over_200k_tier, pricing.over_200k) {
            (true, Some(high)) => high,
            _ => pricing.base,
        };
        let uncached_output = if pricing.deduct_cache_from_input && output >= reasoning {
            output - reasoning
        } else {
            output
        };
        let cost_usd = compute_tier_cost(
            uncached_input,
            uncached_output,
            cache_read,
            cache_write,
            reasoning,
            &rates,
        );
        Self {
            raw_input,
            uncached_input,
            output,
            cache_read,
            cache_write,
            reasoning,
            total_prompt_tokens,
            is_over_200k_tier,
            cost_usd,
        }
    }
}

fn compute_tier_cost(
    uncached_input: u64,
    output: u64,
    cache_read: u64,
    cache_write: u64,
    reasoning: u64,
    rates: &TierRates,
) -> f64 {
    let mtok = 1_000_000.0_f64;
    let in_cost = (uncached_input as f64 / mtok) * rates.input_per_mtok;
    let out_cost = (output as f64 / mtok) * rates.output_per_mtok;
    let read_cost = (cache_read as f64 / mtok) * rates.cache_read_per_mtok;
    let write_cost = (cache_write as f64 / mtok) * rates.cache_write_per_mtok;
    let reason_cost = (reasoning as f64 / mtok) * rates.reasoning_per_mtok;
    in_cost + out_cost + read_cost + write_cost + reason_cost
}

// ============================================================================
// Cross-Model History Sanitizer
// ============================================================================

/// Result of cross-model history sanitization and orphan tool-call repair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedHistory {
    pub messages: Vec<ConversationMessage>,
    pub stripped_thinking_blocks: usize,
    pub normalized_tool_ids: usize,
    pub synthesized_tool_results: usize,
    pub dropped_orphan_tool_results: usize,
}

struct ToolIdNormalizer {
    raw_to_norm: BTreeMap<String, String>,
    used_norms: BTreeSet<String>,
    rewritten_count: usize,
}

impl ToolIdNormalizer {
    fn new() -> Self {
        Self {
            raw_to_norm: BTreeMap::new(),
            used_norms: BTreeSet::new(),
            rewritten_count: 0,
        }
    }

    fn map_id(&mut self, raw: &str) -> String {
        if let Some(existing) = self.raw_to_norm.get(raw) {
            if existing != raw {
                self.rewritten_count += 1;
            }
            return existing.clone();
        }
        let candidate = normalize_tool_call_id(raw);
        let final_id = if self.used_norms.contains(&candidate) {
            hashed_tool_id(raw)
        } else {
            candidate
        };
        if final_id != raw {
            self.rewritten_count += 1;
        }
        self.used_norms.insert(final_id.clone());
        self.raw_to_norm.insert(raw.to_string(), final_id.clone());
        final_id
    }
}

/// Normalizes an arbitrary provider tool-call ID into `[A-Za-z0-9_-]{1,64}`.
#[must_use]
pub fn normalize_tool_call_id(raw: &str) -> String {
    if is_valid_tool_id(raw) {
        return raw.to_string();
    }
    if raw.is_empty() {
        return "call_empty_0".to_string();
    }
    let mut scrubbed = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            scrubbed.push(ch);
        } else {
            scrubbed.push('_');
        }
    }
    if scrubbed.len() <= 64 && !scrubbed.is_empty() {
        return scrubbed;
    }
    hashed_tool_id(raw)
}

fn hashed_tool_id(raw: &str) -> String {
    let digest = sha256_hex(raw.as_bytes());
    let suffix = digest.get(..16).unwrap_or(&digest);
    let mut prefix = String::with_capacity(44);
    for ch in raw.chars() {
        if prefix.len() >= 44 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            prefix.push(ch);
        } else {
            prefix.push('_');
        }
    }
    if prefix.is_empty() {
        format!("call_{suffix}")
    } else {
        format!("{prefix}_{suffix}")
    }
}

fn is_valid_tool_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_compatible_thinking(
    provider_family: ModelFamily,
    signature: Option<&str>,
    encrypted_blob: Option<&str>,
    target_family: ModelFamily,
) -> bool {
    if provider_family != target_family {
        return false;
    }
    match target_family {
        ModelFamily::Anthropic | ModelFamily::BedrockAnthropic | ModelFamily::VertexAnthropic => {
            signature.is_some_and(|s| !s.is_empty())
                || encrypted_blob.is_some_and(|e| !e.is_empty())
        }
        ModelFamily::OpenAi
        | ModelFamily::Gemini
        | ModelFamily::Xai
        | ModelFamily::DeepSeek
        | ModelFamily::Mistral
        | ModelFamily::OpenWeights => true,
    }
}

/// Sanitizes conversation history for `target_family`:
/// 1. Strips foreign or unsigned cryptographic `Thinking` / signature blocks across model switches.
/// 2. Normalizes every `ToolUse.id` and `ToolResult.tool_use_id` into `[A-Za-z0-9_-]{1,64}`.
/// 3. Repairs orphan `ToolUse`s (synthesizing missing `ToolResult`s) and drops orphan `ToolResult`s.
#[must_use]
pub fn sanitize_history_for_target_model(
    messages: &[ConversationMessage],
    target_family: ModelFamily,
) -> SanitizedHistory {
    let mut id_norm = ToolIdNormalizer::new();
    let mut stripped_thinking_blocks = 0usize;
    let mut synthesized_tool_results = 0usize;
    let mut dropped_orphan_tool_results = 0usize;
    let mut pending_tool_ids: Vec<String> = Vec::new();
    let mut out_messages: Vec<ConversationMessage> = Vec::with_capacity(messages.len());

    for msg in messages {
        process_message_for_target(
            msg,
            target_family,
            &mut id_norm,
            &mut stripped_thinking_blocks,
            &mut synthesized_tool_results,
            &mut dropped_orphan_tool_results,
            &mut pending_tool_ids,
            &mut out_messages,
        );
    }

    flush_missing_tool_results(
        &mut pending_tool_ids,
        &mut synthesized_tool_results,
        &mut out_messages,
    );

    SanitizedHistory {
        messages: out_messages,
        stripped_thinking_blocks,
        normalized_tool_ids: id_norm.rewritten_count,
        synthesized_tool_results,
        dropped_orphan_tool_results,
    }
}

#[allow(clippy::too_many_arguments)]
fn process_message_for_target(
    msg: &ConversationMessage,
    target_family: ModelFamily,
    id_norm: &mut ToolIdNormalizer,
    stripped_thinking: &mut usize,
    synthesized_results: &mut usize,
    dropped_results: &mut usize,
    pending_tool_ids: &mut Vec<String>,
    out_messages: &mut Vec<ConversationMessage>,
) {
    let has_any_tool_result = msg
        .blocks
        .iter()
        .any(|b| matches!(b, ContentBlock::ToolResult { .. }));

    if !pending_tool_ids.is_empty() && (msg.role == MessageRole::Assistant || !has_any_tool_result)
    {
        flush_missing_tool_results(pending_tool_ids, synthesized_results, out_messages);
    }

    let mut clean_results = Vec::new();
    let mut other_blocks = Vec::new();
    let mut new_assistant_tools = Vec::new();

    for block in &msg.blocks {
        classify_sanitized_block(
            block,
            msg.role,
            target_family,
            id_norm,
            stripped_thinking,
            dropped_results,
            pending_tool_ids,
            &mut clean_results,
            &mut other_blocks,
            &mut new_assistant_tools,
        );
    }

    emit_repaired_turn_blocks(
        msg.role,
        clean_results,
        other_blocks,
        new_assistant_tools,
        pending_tool_ids,
        synthesized_results,
        out_messages,
    );
}

#[allow(clippy::too_many_arguments)]
fn classify_sanitized_block(
    block: &ContentBlock,
    role: MessageRole,
    target_family: ModelFamily,
    id_norm: &mut ToolIdNormalizer,
    stripped_thinking: &mut usize,
    dropped_results: &mut usize,
    pending_tool_ids: &mut Vec<String>,
    clean_results: &mut Vec<ContentBlock>,
    other_blocks: &mut Vec<ContentBlock>,
    new_assistant_tools: &mut Vec<String>,
) {
    match block {
        ContentBlock::Thinking {
            provider_family,
            thinking,
            signature,
            encrypted_blob,
        } => {
            if is_compatible_thinking(
                *provider_family,
                signature.as_deref(),
                encrypted_blob.as_deref(),
                target_family,
            ) {
                other_blocks.push(ContentBlock::Thinking {
                    provider_family: *provider_family,
                    thinking: thinking.clone(),
                    signature: signature.clone(),
                    encrypted_blob: encrypted_blob.clone(),
                });
            } else {
                *stripped_thinking += 1;
            }
        }
        ContentBlock::ToolUse {
            id,
            name,
            input_json,
            cache_control,
        } if role == MessageRole::Assistant => {
            let norm_id = id_norm.map_id(id);
            new_assistant_tools.push(norm_id.clone());
            other_blocks.push(ContentBlock::ToolUse {
                id: norm_id,
                name: name.clone(),
                input_json: input_json.clone(),
                cache_control: *cache_control,
            });
        }
        ContentBlock::ToolResult {
            tool_use_id,
            content,
            is_error,
            cache_control,
        } => {
            let norm_id = id_norm.map_id(tool_use_id);
            if let Some(pos) = pending_tool_ids.iter().position(|p| p == &norm_id) {
                pending_tool_ids.remove(pos);
                clean_results.push(ContentBlock::ToolResult {
                    tool_use_id: norm_id,
                    content: content.clone(),
                    is_error: *is_error,
                    cache_control: *cache_control,
                });
            } else {
                *dropped_results += 1;
            }
        }
        ContentBlock::Text { .. } | ContentBlock::ToolUse { .. } => {
            other_blocks.push(block.clone());
        }
    }
}

fn emit_repaired_turn_blocks(
    role: MessageRole,
    mut clean_results: Vec<ContentBlock>,
    other_blocks: Vec<ContentBlock>,
    new_assistant_tools: Vec<String>,
    pending_tool_ids: &mut Vec<String>,
    synthesized_results: &mut usize,
    out_messages: &mut Vec<ConversationMessage>,
) {
    if !clean_results.is_empty() && !other_blocks.is_empty() && !pending_tool_ids.is_empty() {
        for missing_id in pending_tool_ids.drain(..) {
            *synthesized_results += 1;
            clean_results.push(make_synthetic_tool_result(missing_id));
        }
    }

    let mut combined = clean_results;
    combined.extend(other_blocks);
    if !combined.is_empty() {
        out_messages.push(ConversationMessage {
            role,
            blocks: combined,
        });
    }

    if !new_assistant_tools.is_empty() {
        flush_missing_tool_results(pending_tool_ids, synthesized_results, out_messages);
        *pending_tool_ids = new_assistant_tools;
    }
}

fn flush_missing_tool_results(
    pending_tool_ids: &mut Vec<String>,
    synthesized_results: &mut usize,
    out_messages: &mut Vec<ConversationMessage>,
) {
    if pending_tool_ids.is_empty() {
        return;
    }
    let mut blocks = Vec::with_capacity(pending_tool_ids.len());
    for missing_id in pending_tool_ids.drain(..) {
        *synthesized_results += 1;
        blocks.push(make_synthetic_tool_result(missing_id));
    }
    if let Some(last) = out_messages.last_mut()
        && last.role == MessageRole::Tool
    {
        last.blocks.extend(blocks);
        return;
    }
    out_messages.push(ConversationMessage {
        role: MessageRole::Tool,
        blocks,
    });
}

fn make_synthetic_tool_result(tool_use_id: String) -> ContentBlock {
    ContentBlock::ToolResult {
        tool_use_id,
        content: "[Tool result synthesized after interrupted turn or cross-model failover]"
            .to_string(),
        is_error: true,
        cache_control: None,
    }
}

// ============================================================================
// 13 Compiled ContextOverflow Error Detector Patterns
// ============================================================================

/// Exact number of compiled provider `ContextOverflow` patterns.
pub const CONTEXT_OVERFLOW_PATTERN_COUNT: usize = 13;

struct OverflowRuleSpec {
    provider: &'static str,
    pattern: &'static str,
}

const OVERFLOW_RULE_SPECS: [OverflowRuleSpec; CONTEXT_OVERFLOW_PATTERN_COUNT] = [
    // 1. Anthropic Messages API
    OverflowRuleSpec {
        provider: "anthropic",
        pattern: r"(?i)prompt is too long:\s*\d+\s*tokens\s*>\s*\d+\s*maximum|input length and .?max_tokens.? exceed context limit",
    },
    // 2. DeepSeek (evaluated ahead of generic OpenAI message to preserve `(you requested N)` specificity)
    OverflowRuleSpec {
        provider: "deepseek",
        pattern: r"(?i)requested tokens \(\d+\) exceed maximum context length|maximum context length is \d+ tokens \(you requested \d+",
    },
    // 3. OpenAI Chat & Responses API
    OverflowRuleSpec {
        provider: "openai",
        pattern: r"(?i)context_length_exceeded|this model's maximum context length is \d+ tokens",
    },
    // 4. Google Gemini API
    OverflowRuleSpec {
        provider: "gemini",
        pattern: r"(?i)input token count.*exceeds the maximum number of tokens|token count exceeds the maximum",
    },
    // 5. AWS Bedrock Runtime
    OverflowRuleSpec {
        provider: "bedrock",
        pattern: r"(?i)input is too long for requested model|too many input tokens\.?\s*max input tokens",
    },
    // 6. Google Cloud Vertex AI
    OverflowRuleSpec {
        provider: "vertex",
        pattern: r"(?i)input token count is \d+ but the model supports up to \d+|prompt token count of \d+ exceeds the limit of \d+",
    },
    // 7. OpenRouter
    OverflowRuleSpec {
        provider: "openrouter",
        pattern: r"(?i)this endpoint's maximum context length is \d+ tokens|requested \d+ tokens.*exceeds.*endpoint.*context",
    },
    // 8. xAI (Grok)
    OverflowRuleSpec {
        provider: "xai",
        pattern: r"(?i)prompt token count.*exceeds model maximum context|maximum prompt length is \d+",
    },
    // 9. Mistral
    OverflowRuleSpec {
        provider: "mistral",
        pattern: r"(?i)prompt contains \d+ tokens,?\s*too large for model|model_max_tokens_exceeded",
    },
    // 10. Groq
    OverflowRuleSpec {
        provider: "groq",
        pattern: r"(?i)please reduce the length of the messages or completion|reduce your prompt;?\s*or completion length",
    },
    // 11. Fireworks AI
    OverflowRuleSpec {
        provider: "fireworks",
        pattern: r"(?i)exceeds (?:the model's )?max_seq_len|prompt length \(\d+\) exceeds max",
    },
    // 12. Together AI
    OverflowRuleSpec {
        provider: "together",
        pattern: r"(?i)inputs.? tokens \+ .?max_new_tokens.? must be <=|inputs.? must have less than \d+ tokens",
    },
    // 13. Local llama.cpp / GGUF server
    OverflowRuleSpec {
        provider: "llamacpp",
        pattern: r"(?i)exceed_context_size_error|request \(\d+ tokens\) exceeds the available context size|prompt exceeds n_ctx",
    },
];

struct CompiledOverflowRule {
    provider: &'static str,
    regex: NfaRegex,
}

fn compiled_overflow_rules() -> &'static [CompiledOverflowRule] {
    static RULES: OnceLock<Vec<CompiledOverflowRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let mut list = Vec::with_capacity(CONTEXT_OVERFLOW_PATTERN_COUNT);
        for spec in OVERFLOW_RULE_SPECS {
            if let Ok(regex) = NfaRegex::compile(spec.pattern) {
                list.push(CompiledOverflowRule {
                    provider: spec.provider,
                    regex,
                });
            }
        }
        list
    })
}

/// Classifies an HTTP error status + response body against the 13 compiled `ContextOverflow`
/// provider patterns, returning the matched provider rule slug when compaction should trigger.
#[must_use]
pub fn classify_context_overflow(status: u16, body: &str) -> Option<&'static str> {
    if !status_eligible_for_context_overflow(status) || body.trim().is_empty() {
        return None;
    }
    let single_line = collapse_ascii_whitespace(body);
    for rule in compiled_overflow_rules() {
        if rule.regex.is_match(&single_line) {
            return Some(rule.provider);
        }
    }
    None
}

/// Returns `true` if `(status, body)` matches any of the 13 provider context-window overflow
/// diagnostics so the caller routes directly to 2-tier compaction instead of backoff retries.
#[must_use]
pub fn is_context_overflow_error(status: u16, body: &str) -> bool {
    classify_context_overflow(status, body).is_some()
}

const fn status_eligible_for_context_overflow(status: u16) -> bool {
    // Exclude auth (401/403), missing route (404), and pure rate-limit (429) responses.
    // Permit 400/413/422 client errors, 200/0 in-stream SSE error envelopes, and 500 llama.cpp slot errors.
    matches!(status, 0 | 200 | 400 | 413 | 422 | 500)
}

fn collapse_ascii_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_ws = false;
    for ch in input.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
            }
            prev_ws = true;
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_first_two_system_blocks_and_final_two_messages_only() {
        let split = SystemPromptSplit::fold(
            &["Kernel invariant A", "Kernel invariant B"],
            &["Mounted shard: crates/interlinked-broker"],
        );
        let sys_blocks = split.to_blocks();
        assert_eq!(sys_blocks.len(), 2);

        let msgs: Vec<ConversationMessage> = (0..4)
            .map(|i| ConversationMessage {
                role: if (i & 1) == 0 {
                    MessageRole::User
                } else {
                    MessageRole::Assistant
                },
                blocks: vec![ContentBlock::Text {
                    text: format!("turn-{i}"),
                    cache_control: Some(CacheControl::Ephemeral), // stale marker must be cleared!
                }],
            })
            .collect();

        let plan = pin_prompt_cache_breakpoints(&sys_blocks, &msgs);
        assert_eq!(plan.pinned_system_indices, vec![0, 1]);
        assert_eq!(plan.pinned_message_indices, vec![2, 3]);
        for (idx, msg) in plan.messages.iter().enumerate() {
            let expected = (idx >= 2).then_some(CacheControl::Ephemeral);
            let ContentBlock::Text { cache_control, .. } = &msg.blocks[0] else {
                panic!("expected text block");
            };
            assert_eq!(*cache_control, expected);
        }
    }

    #[test]
    fn computes_anthropic_cache_deducted_and_over_200k_tier_pricing() {
        let pricing = ModelPricing::anthropic_frontier_deducted();

        // Base tier (total 100k <= 200k): raw_input=100k, cache_read=80k, cache_write=10k -> uncached=10k
        let base = StepTokenAccounting::compute(100_000, 2_000, 80_000, 10_000, 0, &pricing);
        assert_eq!(base.uncached_input, 10_000);
        assert_eq!(base.total_prompt_tokens, 100_000);
        assert!(!base.is_over_200k_tier);
        // 0.01*3.0 + 0.002*15.0 + 0.08*0.30 + 0.01*3.75 = 0.03 + 0.03 + 0.024 + 0.0375 = 0.1215
        assert!((base.cost_usd - 0.1215).abs() < 1e-9);

        // >200K tier (total 250k > 200k): raw_input=250k, cache_read=180k, cache_write=20k -> uncached=50k
        let high = StepTokenAccounting::compute(250_000, 4_000, 180_000, 20_000, 1_000, &pricing);
        assert_eq!(high.uncached_input, 50_000);
        assert_eq!(high.total_prompt_tokens, 250_000);
        assert!(high.is_over_200k_tier);
        // 0.05*6.0 + 0.003*22.5 + 0.18*0.60 + 0.02*7.50 + 0.001*22.5 = 0.30 + 0.0675 + 0.108 + 0.15 + 0.0225 = 0.648
        assert!((high.cost_usd - 0.648).abs() < 1e-9);
    }

    #[test]
    fn sanitizes_foreign_thinking_normalizes_tool_ids_and_repairs_orphans() {
        let long_raw_id = format!("call:openai/slot.0|{}", "x".repeat(80));
        let history = vec![
            // Orphan tool result at start of sliced window -> must be dropped!
            ConversationMessage {
                role: MessageRole::Tool,
                blocks: vec![ContentBlock::ToolResult {
                    tool_use_id: "orphan_old_id".to_string(),
                    content: "stale".to_string(),
                    is_error: false,
                    cache_control: None,
                }],
            },
            ConversationMessage {
                role: MessageRole::User,
                blocks: vec![ContentBlock::Text {
                    text: "Refactor broker failover".to_string(),
                    cache_control: None,
                }],
            },
            // Assistant turn from OpenAI switching to Anthropic: foreign thinking + 2 dirty tool_use IDs
            ConversationMessage {
                role: MessageRole::Assistant,
                blocks: vec![
                    ContentBlock::Thinking {
                        provider_family: ModelFamily::OpenAi,
                        thinking: "encrypted openai trace".to_string(),
                        signature: None,
                        encrypted_blob: Some("enc_blob".to_string()),
                    },
                    ContentBlock::ToolUse {
                        id: long_raw_id.clone(),
                        name: "query_symbol".to_string(),
                        input_json: "{}".to_string(),
                        cache_control: None,
                    },
                    ContentBlock::ToolUse {
                        id: "call:unanswered/2".to_string(),
                        name: "patch_symbol".to_string(),
                        input_json: "{}".to_string(),
                        cache_control: None,
                    },
                ],
            },
            // Only the first tool call got a result before user interrupted!
            ConversationMessage {
                role: MessageRole::Tool,
                blocks: vec![ContentBlock::ToolResult {
                    tool_use_id: long_raw_id,
                    content: "symbol found".to_string(),
                    is_error: false,
                    cache_control: None,
                }],
            },
            ConversationMessage {
                role: MessageRole::User,
                blocks: vec![ContentBlock::Text {
                    text: "Proceed on Anthropic instead".to_string(),
                    cache_control: None,
                }],
            },
        ];

        let sanitized = sanitize_history_for_target_model(&history, ModelFamily::Anthropic);
        assert_eq!(sanitized.stripped_thinking_blocks, 1);
        assert_eq!(sanitized.dropped_orphan_tool_results, 1);
        assert_eq!(sanitized.synthesized_tool_results, 1);
        assert!(sanitized.normalized_tool_ids >= 3);
        assert_eq!(sanitized.messages.len(), 4);

        let assistant_blocks = &sanitized.messages[1].blocks;
        assert_eq!(assistant_blocks.len(), 2);
        let mut emitted_ids = Vec::new();
        for b in assistant_blocks {
            let ContentBlock::ToolUse { id, .. } = b else {
                panic!("expected ToolUse");
            };
            assert!(is_valid_tool_id(id), "invalid normalized id: {id}");
            emitted_ids.push(id.clone());
        }

        let tool_blocks = &sanitized.messages[2].blocks;
        assert_eq!(tool_blocks.len(), 2);
        let result_ids: Vec<String> = tool_blocks
            .iter()
            .map(|b| match b {
                ContentBlock::ToolResult { tool_use_id, .. } => tool_use_id.clone(),
                _ => panic!("expected ToolResult"),
            })
            .collect();
        assert_eq!(emitted_ids, result_ids);
    }

    #[test]
    fn all_13_compiled_context_overflow_patterns_match_and_reject_rate_limits() {
        assert_eq!(
            compiled_overflow_rules().len(),
            CONTEXT_OVERFLOW_PATTERN_COUNT
        );

        let samples: [(&str, u16, &str); 13] = [
            (
                "anthropic",
                400,
                r#"{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 214532 tokens > 200000 maximum"}}"#,
            ),
            (
                "openai",
                400,
                r#"{"error":{"code":"context_length_exceeded","message":"This model's maximum context length is 128000 tokens."}}"#,
            ),
            (
                "gemini",
                400,
                r#"{"error":{"status":"INVALID_ARGUMENT","message":"The input token count (1054321) exceeds the maximum number of tokens allowed (1048576)."}}"#,
            ),
            (
                "bedrock",
                400,
                r#"{"message":"ValidationException: Input is too long for requested model."}"#,
            ),
            (
                "vertex",
                400,
                r#"{"error":{"message":"Unable to submit request because the input token count is 210000 but the model supports up to 200000."}}"#,
            ),
            (
                "openrouter",
                400,
                r#"{"error":{"message":"This endpoint's maximum context length is 131072 tokens"}}"#,
            ),
            (
                "xai",
                400,
                r#"{"error":"Prompt token count (135000) exceeds model maximum context length (131072)"}"#,
            ),
            (
                "deepseek",
                400,
                r#"{"error":{"message":"Requested tokens (70112) exceed maximum context length 65536"}}"#,
            ),
            (
                "mistral",
                400,
                r#"{"message":"Prompt contains 135000 tokens, too large for model with 131072 maximum context length"}"#,
            ),
            (
                "groq",
                413,
                r#"{"error":{"message":"Please reduce the length of the messages or completion."}}"#,
            ),
            (
                "fireworks",
                400,
                r#"{"error":{"message":"Prompt length (68000) exceeds max_seq_len (65536)"}}"#,
            ),
            (
                "together",
                422,
                r#"{"error":{"message":"Input validation error: `inputs` tokens + `max_new_tokens` must be <= 32768"}}"#,
            ),
            (
                "llamacpp",
                500,
                r#"{"error":{"type":"exceed_context_size_error","message":"request (5120 tokens) exceeds the available context size (4096 tokens)"}}"#,
            ),
        ];

        for (expected_provider, status, body) in samples {
            assert_eq!(
                classify_context_overflow(status, body),
                Some(expected_provider),
                "failed for {expected_provider}: {body}"
            );
            assert!(is_context_overflow_error(status, body));
        }

        // Pure 429 TPM rate limits and 401 auth errors must NOT route to compaction!
        assert!(!is_context_overflow_error(
            429,
            r#"{"error":{"message":"Rate limit reached for tokens per min (TPM): Limit 30000"}}"#,
        ));
        assert!(!is_context_overflow_error(
            401,
            r#"{"error":{"message":"Invalid authentication credentials"}}"#,
        ));
        assert!(!is_context_overflow_error(
            500,
            r#"{"error":{"message":"upstream gateway timeout"}}"#,
        ));
    }

    #[test]
    fn preserves_consecutive_multi_message_tool_results_without_spurious_synthesis() {
        let history = vec![
            ConversationMessage {
                role: MessageRole::Assistant,
                blocks: vec![
                    ContentBlock::ToolUse {
                        id: "call_1".to_string(),
                        name: "read_a".to_string(),
                        input_json: "{}".to_string(),
                        cache_control: None,
                    },
                    ContentBlock::ToolUse {
                        id: "call_2".to_string(),
                        name: "read_b".to_string(),
                        input_json: "{}".to_string(),
                        cache_control: None,
                    },
                ],
            },
            ConversationMessage {
                role: MessageRole::Tool,
                blocks: vec![ContentBlock::ToolResult {
                    tool_use_id: "call_1".to_string(),
                    content: "res_1".to_string(),
                    is_error: false,
                    cache_control: None,
                }],
            },
            ConversationMessage {
                role: MessageRole::Tool,
                blocks: vec![ContentBlock::ToolResult {
                    tool_use_id: "call_2".to_string(),
                    content: "res_2".to_string(),
                    is_error: false,
                    cache_control: None,
                }],
            },
        ];

        let sanitized = sanitize_history_for_target_model(&history, ModelFamily::OpenAi);
        assert_eq!(sanitized.synthesized_tool_results, 0);
        assert_eq!(sanitized.dropped_orphan_tool_results, 0);
        assert_eq!(sanitized.messages.len(), 3);
    }

    #[test]
    fn cache_key_fingerprint_and_session_guard_reject_mid_session_prefix_drift() {
        let base_fp = CacheKeyFingerprint::compute(
            "system kernel v1",
            "[{\"name\":\"query_symbol\"}]",
            "thinking:adaptive:8192",
            "anthropic-version:2023-06-01",
        );
        let same_fp = CacheKeyFingerprint::compute(
            "system kernel v1",
            "[{\"name\":\"query_symbol\"}]",
            "thinking:adaptive:8192",
            "anthropic-version:2023-06-01",
        );
        assert_eq!(base_fp, same_fp);
        assert_eq!(base_fp.combined_digest(), same_fp.combined_digest());

        let mut guard = SessionCacheGuard::new();
        assert_eq!(guard.pinned(), None);
        assert!(guard.pin_or_verify(base_fp).is_ok());
        assert_eq!(guard.pinned(), Some(base_fp));
        assert!(guard.pin_or_verify(same_fp).is_ok());

        let drifted_headers = CacheKeyFingerprint::compute(
            "system kernel v1",
            "[{\"name\":\"query_symbol\"}]",
            "thinking:adaptive:8192",
            "anthropic-version:2023-06-01\nanthropic-beta:mutated",
        );
        let err = guard.pin_or_verify(drifted_headers).unwrap_err();
        assert!(!err.system_changed);
        assert!(!err.tools_changed);
        assert!(!err.thinking_cfg_changed);
        assert!(err.headers_changed);
        assert!(err.to_string().contains("headers=true"));

        let drifted_tools_and_thinking = CacheKeyFingerprint::compute(
            "system kernel v1",
            "[{\"name\":\"query_symbol\"},{\"name\":\"extra\"}]",
            "thinking:disabled",
            "anthropic-version:2023-06-01",
        );
        let err2 = guard.pin_or_verify(drifted_tools_and_thinking).unwrap_err();
        assert!(err2.tools_changed);
        assert!(err2.thinking_cfg_changed);
        assert!(!err2.system_changed);
    }

    #[test]
    fn quick_ask_cache_read_ephemeral_preserves_parent_prefix_and_skips_tail_cache_write() {
        let sys = vec!["stable kernel".to_string(), "workspace shard".to_string()];
        let parent = vec![
            ConversationMessage {
                role: MessageRole::User,
                blocks: vec![ContentBlock::Text {
                    text: "turn-1".to_string(),
                    cache_control: None,
                }],
            },
            ConversationMessage {
                role: MessageRole::Assistant,
                blocks: vec![ContentBlock::Text {
                    text: "turn-2".to_string(),
                    cache_control: None,
                }],
            },
        ];
        let side_query = vec![ConversationMessage {
            role: MessageRole::User,
            blocks: vec![ContentBlock::Text {
                text: "Quick-Ask HUD: explain SymbolId".to_string(),
                cache_control: Some(CacheControl::Ephemeral),
            }],
        }];

        let eph_mode = BrokerForkMode::quick_ask_ephemeral();
        assert!(eph_mode.is_ephemeral());
        assert!(eph_mode.skips_cache_write());
        let eph_plan = plan_prompt_cache_for_fork(&sys, &parent, &side_query, eph_mode);
        assert_eq!(eph_plan.pinned_system_indices, vec![0, 1]);
        assert_eq!(eph_plan.pinned_message_indices, vec![0, 1]);
        assert_eq!(eph_plan.messages.len(), 3);
        assert_eq!(
            eph_plan.messages[2].blocks[0],
            ContentBlock::Text {
                text: "Quick-Ask HUD: explain SymbolId".to_string(),
                cache_control: None,
            }
        );

        let primary_plan =
            plan_prompt_cache_for_fork(&sys, &parent, &side_query, BrokerForkMode::Primary);
        assert_eq!(primary_plan.pinned_message_indices, vec![1, 2]);
    }
}
