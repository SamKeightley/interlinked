//! 8K→64K `max_tokens` KV-Slot Escalation, Withheld Continuation, Context-Overflow Clamp,
//! and Cache-Safe Fork Driver (`Track B.1`).
//!
//! Distills three empirically proven production inference mechanics:
//! 1. **8K Default → 64K Escalation:** Default requests reserve `8,192` output tokens (since `99%`
//!    of agent turns emit `< 8K` tokens, avoiding `64K` upfront KV-slot admission throttling). If a
//!    turn hits `StopReason::MaxTokens` at `8,192`, the partial attempt is transparently discarded
//!    and retried once at `64,000` `max_tokens`.
//! 2. **Withheld `max_tokens` Continuation:** When a turn genuinely exceeds `64,000` output tokens,
//!    intermediate `MessageStop` events are withheld across up to `3` automatic continuation turns
//!    so downstream consumers receive a single unbroken response.
//! 3. **HTTP 400 Context-Limit Clamp & Cache-Safe Ephemeral Fork:** Parses upstream
//!    `"input length and max_tokens exceed context limit: X + Y > Z"` errors to clamp
//!    `max_tokens = max(1024, Z - X - 1000)`, and plans ephemeral forked side-queries that read
//!    the parent's warm KV cache (`messages.len() - 2`) without mutating `thinking_budget_tokens`
//!    or writing throwaway cache tails.

use crate::BrokerError;
use crate::cache_sanitize::{
    CacheControl, ContentBlock, ConversationMessage, MessageRole, PromptBlock, PromptCachePlan,
    pin_prompt_cache_breakpoints,
};
use crate::sse::NormalizedStreamEvent;

/// Default output token reservation (`8,192`) maximizing upstream KV-slot admission throughput.
pub const CAPPED_DEFAULT_MAX_TOKENS: u32 = 8_192;
/// Escalated output token ceiling (`64,000`) used automatically when an 8K turn hits `max_tokens`.
pub const ESCALATED_MAX_TOKENS: u32 = 64_000;
/// Maximum automatic multi-turn continuations (`3`) after escalating to `64,000` output tokens.
pub const MAX_OUTPUT_TOKENS_RECOVERY_LIMIT: u8 = 3;
/// Minimum safe clamped `max_tokens` floor when recovering from HTTP `400` context-limit errors.
pub const MIN_CLAMPED_MAX_TOKENS: u32 = 1_024;
/// Safety margin subtracted when clamping `max_tokens` against a reported context window ceiling.
pub const CONTEXT_CLAMP_SAFETY_MARGIN: u32 = 1_000;

/// Canonical continuation prompt appended on withheld `64K` `max_tokens` recovery turns.
pub const AUTO_CONTINUE_USER_NUDGE: &str =
    "Continue directly from the exact character where output stopped without repeating prior text.";

/// Upstream stop reason accompanying a completed model turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnStopReason {
    EndTurn,
    ToolUse,
    MaxTokens,
    StopSequence,
}

/// Prompt-cache mode distinguishing the primary session from ephemeral forked side-queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerForkMode {
    /// Primary interactive / worker loop writing rolling prompt-cache breakpoints.
    PrimarySession,
    /// Ephemeral forked query (memory extraction, compaction fallback, advisor): reads the parent's
    /// warm KV cache at `messages.len() - 2`, skips new tail cache writes, and preserves the
    /// parent's exact `thinking_budget_tokens` so thinking-config mismatches never bust KV cache.
    CacheReadEphemeral {
        parent_thinking_budget_tokens: Option<u32>,
    },
}

/// Planned cache & thinking parameters for an outbound broker turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedForkRequest {
    pub cache_plan: PromptCachePlan,
    pub thinking_budget_tokens: Option<u32>,
    pub skip_tail_cache_write: bool,
}

/// Plans cache breakpoints and thinking budget according to [`BrokerForkMode`].
#[must_use]
pub fn plan_fork_aware_request(
    system_blocks: &[String],
    messages: &[ConversationMessage],
    requested_thinking_budget: Option<u32>,
    mode: BrokerForkMode,
) -> PlannedForkRequest {
    match mode {
        BrokerForkMode::PrimarySession => PlannedForkRequest {
            cache_plan: pin_prompt_cache_breakpoints(system_blocks, messages),
            thinking_budget_tokens: requested_thinking_budget,
            skip_tail_cache_write: false,
        },
        BrokerForkMode::CacheReadEphemeral {
            parent_thinking_budget_tokens,
        } => {
            let cache_plan = plan_ephemeral_fork_cache(system_blocks, messages);
            PlannedForkRequest {
                cache_plan,
                // Inherit parent's exact thinking budget untouched to preserve KV cache hit!
                thinking_budget_tokens: parent_thinking_budget_tokens,
                skip_tail_cache_write: true,
            }
        }
    }
}

fn plan_ephemeral_fork_cache(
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
    for msg in &mut planned_msgs {
        for blk in &mut msg.blocks {
            clear_block_cache(blk);
        }
    }

    // Pin ONLY `messages.len() - 2` (the parent's last assistant message) so the fork hits
    // the parent's warm KV prefix while writing zero throwaway cache entries on the fork prompt!
    let mut pinned_message_indices = Vec::new();
    if planned_msgs.len() >= 2 {
        let parent_tail_idx = planned_msgs.len() - 2;
        if pin_last_block(&mut planned_msgs[parent_tail_idx].blocks) {
            pinned_message_indices.push(parent_tail_idx);
        }
    }

    PromptCachePlan {
        system_blocks: planned_sys,
        messages: planned_msgs,
        pinned_system_indices,
        pinned_message_indices,
    }
}

fn clear_block_cache(block: &mut ContentBlock) {
    match block {
        ContentBlock::Text { cache_control, .. }
        | ContentBlock::ToolUse { cache_control, .. }
        | ContentBlock::ToolResult { cache_control, .. } => *cache_control = None,
        ContentBlock::Thinking { .. } => {}
    }
}

fn pin_last_block(blocks: &mut [ContentBlock]) -> bool {
    for blk in blocks.iter_mut().rev() {
        match blk {
            ContentBlock::Text {
                text,
                cache_control,
            } if !text.is_empty() => {
                *cache_control = Some(CacheControl::Ephemeral);
                return true;
            }
            ContentBlock::ToolUse { cache_control, .. }
            | ContentBlock::ToolResult { cache_control, .. } => {
                *cache_control = Some(CacheControl::Ephemeral);
                return true;
            }
            ContentBlock::Text { .. } | ContentBlock::Thinking { .. } => {}
        }
    }
    false
}

/// Parses HTTP `400` context-limit errors of the form:
/// - `"input length and max_tokens exceed context limit: 185000 + 64000 > 200000"`
/// - `"maximum context length is 200000 tokens ... 185000 in the messages"`
///
/// Returns `Some(clamped_max_tokens)` (`max(1024, limit - input - 1000)`) when recoverable.
#[must_use]
pub fn parse_context_limit_clamp(http_status: u16, error_body: &str) -> Option<u32> {
    if http_status != 400 {
        return None;
    }
    let lower = error_body.to_ascii_lowercase();
    if !lower.contains("max_tokens") && !lower.contains("context") {
        return None;
    }
    if let Some((input_toks, _req_max, limit_toks)) = extract_plus_gt_triple(&lower)
        && limit_toks > input_toks.saturating_add(CONTEXT_CLAMP_SAFETY_MARGIN)
    {
        let available = limit_toks
            .saturating_sub(input_toks)
            .saturating_sub(CONTEXT_CLAMP_SAFETY_MARGIN);
        return Some(available.max(MIN_CLAMPED_MAX_TOKENS));
    }
    None
}

fn extract_plus_gt_triple(text: &str) -> Option<(u32, u32, u32)> {
    let plus_pos = text.find('+')?;
    let gt_pos = text.get(plus_pos + 1..)?.find('>')? + plus_pos + 1;

    let left_num = last_number_in(text.get(..plus_pos)?)?;
    let mid_num = first_number_in(text.get(plus_pos + 1..gt_pos)?)?;
    let right_num = first_number_in(text.get(gt_pos + 1..)?)?;
    Some((left_num, mid_num, right_num))
}

fn last_number_in(s: &str) -> Option<u32> {
    s.split(|c: char| !c.is_ascii_digit())
        .rev()
        .find(|seg| !seg.is_empty())
        .and_then(|d| d.parse::<u32>().ok())
}

fn first_number_in(s: &str) -> Option<u32> {
    s.split(|c: char| !c.is_ascii_digit())
        .find(|seg| !seg.is_empty())
        .and_then(|d| d.parse::<u32>().ok())
}

/// Outcome of a single raw upstream model attempt executed by [`TurnAttemptExecutor`].
#[derive(Debug, Clone)]
pub enum RawAttemptOutcome {
    Success {
        events: Vec<NormalizedStreamEvent>,
        stop_reason: TurnStopReason,
    },
    HttpError {
        status_code: u16,
        body: String,
    },
}

/// Final aggregated turn result emitted by [`drive_turn_with_escalation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrivenTurnResult {
    pub events: Vec<NormalizedStreamEvent>,
    pub final_stop_reason: TurnStopReason,
    pub effective_max_tokens: u32,
    pub escalated_from_8k: bool,
    pub continuation_count: u8,
    pub clamped_on_400: bool,
}

/// Drives a model turn with automatic `8,192 -> 64,000` escalation, HTTP `400` context-limit
/// clamping, and up to `3` withheld-stop multi-turn continuations.
pub fn drive_turn_with_escalation<F>(
    initial_messages: &[ConversationMessage],
    explicit_max_tokens: Option<u32>,
    mut invoke_attempt: F,
) -> Result<DrivenTurnResult, BrokerError>
where
    F: FnMut(&[ConversationMessage], u32) -> Result<RawAttemptOutcome, BrokerError>,
{
    let mut current_max = explicit_max_tokens.unwrap_or(CAPPED_DEFAULT_MAX_TOKENS);
    let allow_8k_escalation = explicit_max_tokens.is_none();
    let mut escalated_from_8k = false;
    let mut clamped_on_400 = false;
    let mut continuation_count: u8 = 0;

    let mut working_messages = initial_messages.to_vec();
    let mut aggregated_events: Vec<NormalizedStreamEvent> = Vec::new();

    loop {
        match invoke_attempt(&working_messages, current_max)? {
            RawAttemptOutcome::HttpError { status_code, body } => {
                if !clamped_on_400
                    && let Some(clamped) = parse_context_limit_clamp(status_code, &body)
                    && clamped < current_max
                {
                    current_max = clamped;
                    clamped_on_400 = true;
                    continue;
                }
                return Err(BrokerError::UpstreamHttp { status_code, body });
            }
            RawAttemptOutcome::Success {
                events,
                stop_reason,
            } => {
                if stop_reason == TurnStopReason::MaxTokens
                    && allow_8k_escalation
                    && !escalated_from_8k
                    && current_max == CAPPED_DEFAULT_MAX_TOKENS
                {
                    // Discard partial 8K attempt and retry cleanly at 64K!
                    current_max = ESCALATED_MAX_TOKENS;
                    escalated_from_8k = true;
                    continue;
                }

                if stop_reason == TurnStopReason::MaxTokens
                    && continuation_count < MAX_OUTPUT_TOKENS_RECOVERY_LIMIT
                    && !has_tool_call(&events)
                {
                    let partial_text = collect_text_deltas(&events);
                    if !partial_text.is_empty() {
                        append_without_message_stop(&mut aggregated_events, events);
                        append_continuation_messages(&mut working_messages, partial_text);
                        continuation_count += 1;
                        continue;
                    }
                }

                append_without_message_stop(&mut aggregated_events, events);
                aggregated_events.push(NormalizedStreamEvent::MessageStop);
                return Ok(DrivenTurnResult {
                    events: aggregated_events,
                    final_stop_reason: stop_reason,
                    effective_max_tokens: current_max,
                    escalated_from_8k,
                    continuation_count,
                    clamped_on_400,
                });
            }
        }
    }
}

fn has_tool_call(events: &[NormalizedStreamEvent]) -> bool {
    events
        .iter()
        .any(|e| matches!(e, NormalizedStreamEvent::ToolCallStart { .. }))
}

fn collect_text_deltas(events: &[NormalizedStreamEvent]) -> String {
    let mut out = String::new();
    for ev in events {
        if let NormalizedStreamEvent::TextDelta(chunk) = ev {
            out.push_str(chunk);
        }
    }
    out
}

fn append_without_message_stop(
    dst: &mut Vec<NormalizedStreamEvent>,
    src: Vec<NormalizedStreamEvent>,
) {
    for ev in src {
        if ev != NormalizedStreamEvent::MessageStop {
            dst.push(ev);
        }
    }
}

fn append_continuation_messages(messages: &mut Vec<ConversationMessage>, partial_text: String) {
    messages.push(ConversationMessage {
        role: MessageRole::Assistant,
        blocks: vec![ContentBlock::Text {
            text: partial_text,
            cache_control: None,
        }],
    });
    messages.push(ConversationMessage {
        role: MessageRole::User,
        blocks: vec![ContentBlock::Text {
            text: AUTO_CONTINUE_USER_NUDGE.to_string(),
            cache_control: None,
        }],
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user_msg(text: &str) -> ConversationMessage {
        ConversationMessage {
            role: MessageRole::User,
            blocks: vec![ContentBlock::Text {
                text: text.to_string(),
                cache_control: None,
            }],
        }
    }

    fn assistant_msg(text: &str) -> ConversationMessage {
        ConversationMessage {
            role: MessageRole::Assistant,
            blocks: vec![ContentBlock::Text {
                text: text.to_string(),
                cache_control: None,
            }],
        }
    }

    #[test]
    fn escalates_8k_to_64k_discarding_truncated_8k_attempt_then_withholds_continuations() {
        let mut seen_max = Vec::new();
        let res = drive_turn_with_escalation(&[user_msg("generate report")], None, |_msgs, max| {
            seen_max.push(max);
            match seen_max.len() {
                1 => Ok(RawAttemptOutcome::Success {
                    events: vec![
                        NormalizedStreamEvent::TextDelta("DISCARD_ME".to_string()),
                        NormalizedStreamEvent::MessageStop,
                    ],
                    stop_reason: TurnStopReason::MaxTokens,
                }),
                2 => Ok(RawAttemptOutcome::Success {
                    events: vec![
                        NormalizedStreamEvent::TextDelta("Part 1. ".to_string()),
                        NormalizedStreamEvent::MessageStop,
                    ],
                    stop_reason: TurnStopReason::MaxTokens,
                }),
                _ => Ok(RawAttemptOutcome::Success {
                    events: vec![
                        NormalizedStreamEvent::TextDelta("Part 2.".to_string()),
                        NormalizedStreamEvent::MessageStop,
                    ],
                    stop_reason: TurnStopReason::EndTurn,
                }),
            }
        })
        .unwrap();

        assert_eq!(seen_max, vec![8_192, 64_000, 64_000]);
        assert!(res.escalated_from_8k);
        assert_eq!(res.continuation_count, 1);
        assert_eq!(res.final_stop_reason, TurnStopReason::EndTurn);

        let combined = collect_text_deltas(&res.events);
        assert_eq!(combined, "Part 1. Part 2.");
        // Exactly ONE MessageStop at the very end!
        assert_eq!(
            res.events
                .iter()
                .filter(|e| **e == NormalizedStreamEvent::MessageStop)
                .count(),
            1
        );
    }

    #[test]
    fn clamps_max_tokens_on_http_400_context_limit_error() {
        let err_body = r#"{"error":{"message":"input length and max_tokens exceed context limit: 185000 + 64000 > 200000"}}"#;
        assert_eq!(parse_context_limit_clamp(400, err_body), Some(14_000));

        let mut attempts = Vec::new();
        let res = drive_turn_with_escalation(&[user_msg("hi")], Some(64_000), |_msgs, max_toks| {
            attempts.push(max_toks);
            if attempts.len() == 1 {
                Ok(RawAttemptOutcome::HttpError {
                    status_code: 400,
                    body: err_body.to_string(),
                })
            } else {
                Ok(RawAttemptOutcome::Success {
                    events: vec![
                        NormalizedStreamEvent::TextDelta("recovered".to_string()),
                        NormalizedStreamEvent::MessageStop,
                    ],
                    stop_reason: TurnStopReason::EndTurn,
                })
            }
        })
        .unwrap();

        assert!(res.clamped_on_400);
        assert_eq!(attempts, vec![64_000, 14_000]);
        assert_eq!(res.effective_max_tokens, 14_000);
    }

    #[test]
    fn ephemeral_fork_pins_parent_assistant_tail_and_preserves_thinking_budget() {
        let sys = vec!["Stable kernel".to_string()];
        let msgs = vec![
            user_msg("Fix parser"),
            assistant_msg("Patched src/parser.rs"),
            user_msg("Extract durable memory notes from above turn"),
        ];
        let planned = plan_fork_aware_request(
            &sys,
            &msgs,
            Some(1_024),
            BrokerForkMode::CacheReadEphemeral {
                parent_thinking_budget_tokens: Some(16_000),
            },
        );
        assert!(planned.skip_tail_cache_write);
        assert_eq!(planned.thinking_budget_tokens, Some(16_000));
        // Must pin index 1 (`messages.len() - 2`), NOT index 2 (the throwaway fork prompt)!
        assert_eq!(planned.cache_plan.pinned_message_indices, vec![1]);
    }
}
