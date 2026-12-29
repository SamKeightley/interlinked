//! Shared byte-ring SSE frame accumulator and multi-provider stream event normalizer.
//!
//! Eliminates unbuffered TCP packet-split drops, mid-codepoint UTF-8 corruption, and block-0
//! premature stream termination across Anthropic Messages, OpenAI Chat Completions, OpenAI
//! Responses (rotating encrypted reasoning `item_id`s), and Gemini SSE streams.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use interlinked_core::json::{JsonValue, parse_json};

use crate::BrokerError;

/// Default maximum buffered bytes inside [`SseFrameDecoder`] (16 MiB).
pub const DEFAULT_MAX_SSE_BUFFER_BYTES: usize = 16 * 1024 * 1024;

/// A complete W3C Server-Sent Events frame reassembled from arbitrary byte chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseRawFrame {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
    pub retry_ms: Option<u64>,
    pub is_done: bool,
}

/// Stateful byte-ring SSE frame accumulator resilient to 1-byte TCP splits and CRLF/LF boundaries.
#[derive(Debug, Clone)]
pub struct SseFrameDecoder {
    ring: VecDeque<u8>,
    max_buffer_bytes: usize,
    pending_event: Option<String>,
    pending_data: Vec<u8>,
    has_data_field: bool,
    pending_id: Option<String>,
    pending_retry_ms: Option<u64>,
}

impl Default for SseFrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SseFrameDecoder {
    /// Creates a new byte-ring SSE decoder with [`DEFAULT_MAX_SSE_BUFFER_BYTES`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_buffer_bytes(DEFAULT_MAX_SSE_BUFFER_BYTES)
    }

    /// Creates a new byte-ring SSE decoder with a custom buffer ceiling.
    #[must_use]
    pub fn with_max_buffer_bytes(max_buffer_bytes: usize) -> Self {
        Self {
            ring: VecDeque::new(),
            max_buffer_bytes: max_buffer_bytes.max(1024),
            pending_event: None,
            pending_data: Vec::new(),
            has_data_field: false,
            pending_id: None,
            pending_retry_ms: None,
        }
    }

    /// Returns the number of unread raw bytes currently waiting for a newline boundary.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.ring.len().saturating_add(self.pending_data.len())
    }

    /// Pushes an arbitrary TCP byte slice into the ring and drains all completed SSE frames.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<VecDeque<SseRawFrame>, BrokerError> {
        let projected = self.buffered_bytes().saturating_add(chunk.len());
        if projected > self.max_buffer_bytes {
            return Err(BrokerError::FrameOverflow {
                buffered_bytes: projected,
                max_bytes: self.max_buffer_bytes,
            });
        }
        self.ring.extend(chunk.iter().copied());
        let mut frames = VecDeque::new();
        while let Some(line) = self.pop_complete_line() {
            if let Some(frame) = self.ingest_line(&line)? {
                frames.push_back(frame);
            }
        }
        Ok(frames)
    }

    /// Flushes any trailing unterminated line and pending `data:` payload upon clean EOF.
    pub fn finish_eof(&mut self) -> Result<VecDeque<SseRawFrame>, BrokerError> {
        let mut frames = VecDeque::new();
        if !self.ring.is_empty() {
            let mut tail: Vec<u8> = self.ring.drain(..).collect();
            if tail.last() == Some(&b'\r') {
                tail.pop();
            }
            if let Some(frame) = self.ingest_line(&tail)? {
                frames.push_back(frame);
            }
        }
        if let Some(frame) = self.dispatch_pending_frame()? {
            frames.push_back(frame);
        }
        Ok(frames)
    }

    fn pop_complete_line(&mut self) -> Option<Vec<u8>> {
        let nl_pos = self.ring.iter().position(|&b| b == b'\n')?;
        let mut line = Vec::with_capacity(nl_pos);
        for _ in 0..nl_pos {
            if let Some(b) = self.ring.pop_front() {
                line.push(b);
            }
        }
        let _ = self.ring.pop_front();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Some(line)
    }

    fn ingest_line(&mut self, line: &[u8]) -> Result<Option<SseRawFrame>, BrokerError> {
        let stripped = strip_utf8_bom_bytes(line);
        if stripped.is_empty() {
            return self.dispatch_pending_frame();
        }
        if stripped.first() == Some(&b':') {
            return Ok(None);
        }
        let (field, value) = split_sse_field(stripped);
        self.apply_field(field, value)?;
        Ok(None)
    }

    fn apply_field(&mut self, field: &[u8], value: &[u8]) -> Result<(), BrokerError> {
        match field {
            b"event" => {
                self.pending_event = Some(decode_utf8_slice(value)?);
            }
            b"data" => {
                if self.has_data_field {
                    self.pending_data.push(b'\n');
                }
                self.pending_data.extend_from_slice(value);
                self.has_data_field = true;
            }
            b"id" if !value.contains(&0) => {
                self.pending_id = Some(decode_utf8_slice(value)?);
            }
            b"retry" => {
                let text = decode_utf8_slice(value)?;
                if let Ok(ms) = text.trim().parse::<u64>() {
                    self.pending_retry_ms = Some(ms);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn dispatch_pending_frame(&mut self) -> Result<Option<SseRawFrame>, BrokerError> {
        if !self.has_data_field {
            self.pending_event = None;
            self.pending_retry_ms = None;
            return Ok(None);
        }
        let raw_bytes = std::mem::take(&mut self.pending_data);
        self.has_data_field = false;
        let event = self.pending_event.take();
        let retry_ms = self.pending_retry_ms.take();
        let id = self.pending_id.clone();
        let data = String::from_utf8(raw_bytes)
            .map_err(|err| BrokerError::InvalidUtf8Frame(err.to_string()))?;
        let is_done = data.trim() == "[DONE]";
        Ok(Some(SseRawFrame {
            event,
            data,
            id,
            retry_ms,
            is_done,
        }))
    }
}

fn strip_utf8_bom_bytes(line: &[u8]) -> &[u8] {
    line.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(line)
}

fn split_sse_field(line: &[u8]) -> (&[u8], &[u8]) {
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return (line, &[]);
    };
    let field = &line[..colon];
    let after = &line[colon + 1..];
    let value = after.strip_prefix(b" ").unwrap_or(after);
    (field, value)
}

fn decode_utf8_slice(bytes: &[u8]) -> Result<String, BrokerError> {
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|err| BrokerError::InvalidUtf8Frame(err.to_string()))
}

/// Wire protocol dialect parsed by [`ProviderStreamNormalizer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProviderWireFormat {
    AnthropicMessages,
    OpenAiChatCompletions,
    OpenAiResponses,
    GeminiSse,
}

/// Canonical provider-agnostic streaming event emitted by `interlinked-broker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizedStreamEvent {
    TextDelta(String),
    ReasoningStart,
    ReasoningDelta {
        index: u32,
        text: String,
    },
    ReasoningEnd,
    ToolCallStart {
        slot: u32,
        id: String,
        name: String,
    },
    ToolCallArgsDelta {
        slot: u32,
        json_chunk: String,
    },
    /// Emitted immediately upon tool-block completion (`content_block_stop`, `output_item.done`,
    /// `finish_reason`, or complete `functionCall` part) BEFORE `MessageStop`, enabling mid-stream
    /// read-only `QuerySymbol` / `SemanticGraph` pre-execution.
    ToolBlockCompleted {
        index: u32,
        name: String,
        input_json: String,
    },
    Usage {
        input: u64,
        output: u64,
        cache_read: u64,
        cache_write: u64,
        reasoning: u64,
    },
    MessageStop,
}

/// Default maximum transparent continuation hops (`3`) for output-token-truncated turns.
pub const DEFAULT_MAX_CONTINUATION_HOPS: u8 = 3;

/// Routing decision emitted by [`ContinuationBudget`] at a stream hop boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinuationDecision {
    /// Withhold intermediate `MessageStop` and issue transparent continuation hop `hop` (`1..=3`).
    ContinueHop { hop: u8, remaining_hops: u8 },
    /// Surface final `MessageStop` (either natural completion or hop ceiling reached).
    SurfaceStop {
        hops_used: u8,
        exhausted_budget: bool,
    },
}

/// Bounded (`<= 3` hops) continuation controller withholding intermediate `max_output_tokens` /
/// `max_tokens` / `length` truncation stop signals before surfacing final completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContinuationBudget {
    pub max_hops: u8,
    pub hops_used: u8,
}

impl Default for ContinuationBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl ContinuationBudget {
    /// Creates a [`ContinuationBudget`] with [`DEFAULT_MAX_CONTINUATION_HOPS`] (`3`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_hops: DEFAULT_MAX_CONTINUATION_HOPS,
            hops_used: 0,
        }
    }

    /// Creates a [`ContinuationBudget`] capped at `<= DEFAULT_MAX_CONTINUATION_HOPS` (`3`).
    #[must_use]
    pub const fn with_max_hops(max_hops: u8) -> Self {
        let capped = if max_hops > DEFAULT_MAX_CONTINUATION_HOPS {
            DEFAULT_MAX_CONTINUATION_HOPS
        } else {
            max_hops
        };
        Self {
            max_hops: capped,
            hops_used: 0,
        }
    }

    /// Remaining continuation hops available in this turn.
    #[must_use]
    pub const fn remaining_hops(&self) -> u8 {
        self.max_hops.saturating_sub(self.hops_used)
    }

    /// Resets `hops_used` back to `0` for a new turn.
    pub fn reset(&mut self) {
        self.hops_used = 0;
    }

    /// Returns `true` when `reason` denotes output-token truncation (`max_output_tokens`,
    /// `max_tokens`, `length`, or `MAX_TOKENS`).
    #[must_use]
    pub fn is_truncation_stop_reason(reason: &str) -> bool {
        let trimmed = reason.trim();
        trimmed.eq_ignore_ascii_case("max_output_tokens")
            || trimmed.eq_ignore_ascii_case("max_tokens")
            || trimmed.eq_ignore_ascii_case("length")
    }

    /// Evaluates a hop stop reason, consuming one continuation hop when truncated and budget remains.
    pub fn evaluate_stop_reason(&mut self, stop_reason: Option<&str>) -> ContinuationDecision {
        let is_truncated = stop_reason.is_some_and(Self::is_truncation_stop_reason);
        if !is_truncated {
            return ContinuationDecision::SurfaceStop {
                hops_used: self.hops_used,
                exhausted_budget: false,
            };
        }
        if self.hops_used < self.max_hops {
            self.hops_used = self.hops_used.saturating_add(1);
            ContinuationDecision::ContinueHop {
                hop: self.hops_used,
                remaining_hops: self.remaining_hops(),
            }
        } else {
            ContinuationDecision::SurfaceStop {
                hops_used: self.hops_used,
                exhausted_budget: true,
            }
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveToolBlock {
    name: String,
    input_json: String,
    initial_input: Option<String>,
}

impl ActiveToolBlock {
    fn into_final_json(self) -> (String, String) {
        let json = if self.input_json.is_empty() {
            self.initial_input.unwrap_or_else(|| "{}".to_string())
        } else {
            self.input_json
        };
        (self.name, json)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct CumulativeUsage {
    input: u64,
    output: u64,
    cache_read: u64,
    cache_write: u64,
    reasoning: u64,
}

/// Stateful stream normalizer mapping provider SSE frames onto [`NormalizedStreamEvent`]s.
#[derive(Debug, Clone)]
pub struct ProviderStreamNormalizer {
    format: ProviderWireFormat,
    open_reasoning_indices: BTreeSet<u32>,
    started_tool_slots: BTreeSet<u32>,
    active_tool_blocks: BTreeMap<u32, ActiveToolBlock>,
    encrypted_reasoning_by_index: BTreeMap<u32, String>,
    next_gemini_tool_slot: u32,
    anthropic_usage: CumulativeUsage,
    continuation_budget: ContinuationBudget,
    observed_stop_reason: Option<String>,
    pending_continuation_hop: Option<u8>,
    emitted_stop: bool,
}

impl ProviderStreamNormalizer {
    /// Creates a new stream normalizer for the given [`ProviderWireFormat`].
    #[must_use]
    pub fn new(format: ProviderWireFormat) -> Self {
        Self::with_continuation_budget(format, ContinuationBudget::default())
    }

    /// Creates a new stream normalizer with an explicit [`ContinuationBudget`].
    #[must_use]
    pub fn with_continuation_budget(
        format: ProviderWireFormat,
        continuation_budget: ContinuationBudget,
    ) -> Self {
        Self {
            format,
            open_reasoning_indices: BTreeSet::new(),
            started_tool_slots: BTreeSet::new(),
            active_tool_blocks: BTreeMap::new(),
            encrypted_reasoning_by_index: BTreeMap::new(),
            next_gemini_tool_slot: 0,
            anthropic_usage: CumulativeUsage::default(),
            continuation_budget,
            observed_stop_reason: None,
            pending_continuation_hop: None,
            emitted_stop: false,
        }
    }

    /// Returns the active [`ContinuationBudget`] state.
    #[must_use]
    pub const fn continuation_budget(&self) -> &ContinuationBudget {
        &self.continuation_budget
    }

    /// Drains the 1-based continuation hop index when an intermediate truncation stop was withheld.
    pub fn take_continuation_hop(&mut self) -> Option<u8> {
        self.pending_continuation_hop.take()
    }

    /// Returns any encrypted reasoning payload captured for `output_index` on OpenAI Responses.
    #[must_use]
    pub fn encrypted_reasoning(&self, output_index: u32) -> Option<&str> {
        self.encrypted_reasoning_by_index
            .get(&output_index)
            .map(String::as_str)
    }

    /// Normalizes one completed [`SseRawFrame`] into zero or more [`NormalizedStreamEvent`]s.
    pub fn normalize_frame(
        &mut self,
        frame: &SseRawFrame,
    ) -> Result<VecDeque<NormalizedStreamEvent>, BrokerError> {
        let mut out = VecDeque::new();
        if frame.is_done {
            self.close_all_reasoning(&mut out);
            self.flush_all_tool_blocks(&mut out);
            self.handle_hop_boundary(&mut out);
            return Ok(out);
        }
        let trimmed = frame.data.trim();
        if trimmed.is_empty() || frame.event.as_deref() == Some("ping") {
            return Ok(out);
        }
        let json =
            parse_json(trimmed).map_err(|err| BrokerError::MalformedStreamJson(err.to_string()))?;
        match self.format {
            ProviderWireFormat::AnthropicMessages => {
                self.normalize_anthropic(frame.event.as_deref(), &json, &mut out);
            }
            ProviderWireFormat::OpenAiChatCompletions => {
                self.normalize_openai_chat(&json, &mut out);
            }
            ProviderWireFormat::OpenAiResponses => {
                self.normalize_openai_responses(frame.event.as_deref(), &json, &mut out);
            }
            ProviderWireFormat::GeminiSse => {
                self.normalize_gemini(&json, &mut out);
            }
        }
        Ok(out)
    }

    /// Finalizes the stream on clean transport EOF, closing open reasoning/tool blocks and evaluating stop.
    #[must_use]
    pub fn finish_eof(&mut self) -> VecDeque<NormalizedStreamEvent> {
        let mut out = VecDeque::new();
        self.close_all_reasoning(&mut out);
        self.flush_all_tool_blocks(&mut out);
        if !self.emitted_stop && self.pending_continuation_hop.is_none() {
            self.handle_hop_boundary(&mut out);
        }
        out
    }

    fn open_reasoning(&mut self, index: u32, out: &mut VecDeque<NormalizedStreamEvent>) {
        if self.open_reasoning_indices.insert(index) {
            out.push_back(NormalizedStreamEvent::ReasoningStart);
        }
    }

    fn close_reasoning(&mut self, index: u32, out: &mut VecDeque<NormalizedStreamEvent>) {
        if self.open_reasoning_indices.remove(&index) {
            out.push_back(NormalizedStreamEvent::ReasoningEnd);
        }
    }

    fn close_all_reasoning(&mut self, out: &mut VecDeque<NormalizedStreamEvent>) {
        while self.open_reasoning_indices.pop_first().is_some() {
            out.push_back(NormalizedStreamEvent::ReasoningEnd);
        }
    }

    fn complete_tool_block(&mut self, index: u32, out: &mut VecDeque<NormalizedStreamEvent>) {
        if let Some(active) = self.active_tool_blocks.remove(&index) {
            self.started_tool_slots.remove(&index);
            let (name, input_json) = active.into_final_json();
            out.push_back(NormalizedStreamEvent::ToolBlockCompleted {
                index,
                name,
                input_json,
            });
        }
    }

    fn flush_all_tool_blocks(&mut self, out: &mut VecDeque<NormalizedStreamEvent>) {
        while let Some((index, active)) = self.active_tool_blocks.pop_first() {
            self.started_tool_slots.remove(&index);
            let (name, input_json) = active.into_final_json();
            out.push_back(NormalizedStreamEvent::ToolBlockCompleted {
                index,
                name,
                input_json,
            });
        }
    }

    fn handle_hop_boundary(&mut self, out: &mut VecDeque<NormalizedStreamEvent>) {
        let stop_reason = self.observed_stop_reason.take();
        match self
            .continuation_budget
            .evaluate_stop_reason(stop_reason.as_deref())
        {
            ContinuationDecision::ContinueHop { hop, .. } => {
                self.pending_continuation_hop = Some(hop);
                self.emitted_stop = false;
            }
            ContinuationDecision::SurfaceStop { .. } => {
                self.pending_continuation_hop = None;
                self.emit_stop_once(out);
            }
        }
    }

    fn emit_stop_once(&mut self, out: &mut VecDeque<NormalizedStreamEvent>) {
        if !self.emitted_stop {
            self.emitted_stop = true;
            out.push_back(NormalizedStreamEvent::MessageStop);
        }
    }

    // ------------------------------------------------------------------------
    // Anthropic Messages SSE
    // ------------------------------------------------------------------------

    fn normalize_anthropic(
        &mut self,
        event_hint: Option<&str>,
        json: &JsonValue,
        out: &mut VecDeque<NormalizedStreamEvent>,
    ) {
        let ev = json.get("type").and_then(JsonValue::as_str).or(event_hint);
        match ev {
            Some("message_start") => {
                if let Some(usage) = json.get("message").and_then(|m| m.get("usage")) {
                    self.merge_anthropic_usage(usage);
                }
            }
            Some("content_block_start") => self.anthropic_block_start(json, out),
            Some("content_block_delta") => self.anthropic_block_delta(json, out),
            Some("content_block_stop") => {
                // Immunity Law #11: never emit MessageStop on content_block_stop (especially index 0)!
                // Instead, emit ToolBlockCompleted immediately when a tool_use block finishes so
                // read-only QuerySymbol/SemanticGraph calls can pre-execute before message_stop!
                let idx = json_u32(json.get("index")).unwrap_or(0);
                self.close_reasoning(idx, out);
                self.complete_tool_block(idx, out);
            }
            Some("message_delta") => self.anthropic_message_delta(json, out),
            Some("message_stop") => {
                self.close_all_reasoning(out);
                self.flush_all_tool_blocks(out);
                self.handle_hop_boundary(out);
            }
            _ => {}
        }
    }

    fn anthropic_block_start(
        &mut self,
        json: &JsonValue,
        out: &mut VecDeque<NormalizedStreamEvent>,
    ) {
        let idx = json_u32(json.get("index")).unwrap_or(0);
        let Some(block) = json.get("content_block") else {
            return;
        };
        match block.get("type").and_then(JsonValue::as_str) {
            Some("thinking" | "redacted_thinking") => {
                self.open_reasoning(idx, out);
                if let Some(text) = non_empty_str(block.get("thinking")) {
                    out.push_back(NormalizedStreamEvent::ReasoningDelta {
                        index: idx,
                        text: text.to_string(),
                    });
                }
            }
            Some("tool_use") => {
                let id = str_or_empty(block.get("id")).to_string();
                let name = str_or_empty(block.get("name")).to_string();
                let initial_input = block
                    .get("input")
                    .filter(|v| !matches!(v, JsonValue::Null))
                    .map(JsonValue::to_compact_string);
                self.started_tool_slots.insert(idx);
                self.active_tool_blocks.insert(
                    idx,
                    ActiveToolBlock {
                        name: name.clone(),
                        input_json: String::new(),
                        initial_input,
                    },
                );
                out.push_back(NormalizedStreamEvent::ToolCallStart {
                    slot: idx,
                    id,
                    name,
                });
            }
            Some("text") => {
                if let Some(text) = non_empty_str(block.get("text")) {
                    out.push_back(NormalizedStreamEvent::TextDelta(text.to_string()));
                }
            }
            _ => {}
        }
    }

    fn anthropic_block_delta(
        &mut self,
        json: &JsonValue,
        out: &mut VecDeque<NormalizedStreamEvent>,
    ) {
        let idx = json_u32(json.get("index")).unwrap_or(0);
        let Some(delta) = json.get("delta") else {
            return;
        };
        match delta.get("type").and_then(JsonValue::as_str) {
            Some("text_delta") => {
                if let Some(text) = non_empty_str(delta.get("text")) {
                    out.push_back(NormalizedStreamEvent::TextDelta(text.to_string()));
                }
            }
            Some("thinking_delta") => {
                self.open_reasoning(idx, out);
                if let Some(text) = non_empty_str(delta.get("thinking")) {
                    out.push_back(NormalizedStreamEvent::ReasoningDelta {
                        index: idx,
                        text: text.to_string(),
                    });
                }
            }
            Some("input_json_delta") => {
                if let Some(chunk) = non_empty_str(delta.get("partial_json")) {
                    if let Some(active) = self.active_tool_blocks.get_mut(&idx) {
                        active.input_json.push_str(chunk);
                    }
                    out.push_back(NormalizedStreamEvent::ToolCallArgsDelta {
                        slot: idx,
                        json_chunk: chunk.to_string(),
                    });
                }
            }
            _ => {}
        }
    }

    fn merge_anthropic_usage(&mut self, usage: &JsonValue) {
        if let Some(v) = json_u64(usage.get("input_tokens")) {
            self.anthropic_usage.input = v;
        }
        if let Some(v) = json_u64(usage.get("output_tokens")) {
            self.anthropic_usage.output = v;
        }
        if let Some(v) = json_u64(usage.get("cache_read_input_tokens")) {
            self.anthropic_usage.cache_read = v;
        }
        if let Some(v) = json_u64(usage.get("cache_creation_input_tokens")) {
            self.anthropic_usage.cache_write = v;
        }
    }

    fn anthropic_message_delta(
        &mut self,
        json: &JsonValue,
        out: &mut VecDeque<NormalizedStreamEvent>,
    ) {
        if let Some(reason) = json
            .get("delta")
            .and_then(|d| non_empty_str(d.get("stop_reason")))
        {
            self.observed_stop_reason = Some(reason.to_string());
        }
        if let Some(usage) = json.get("usage") {
            self.merge_anthropic_usage(usage);
            out.push_back(NormalizedStreamEvent::Usage {
                input: self.anthropic_usage.input,
                output: self.anthropic_usage.output,
                cache_read: self.anthropic_usage.cache_read,
                cache_write: self.anthropic_usage.cache_write,
                reasoning: self.anthropic_usage.reasoning,
            });
        }
    }

    // ------------------------------------------------------------------------
    // OpenAI Chat Completions SSE (OpenAI, OpenRouter, DeepSeek, xAI, Groq, etc.)
    // ------------------------------------------------------------------------

    fn normalize_openai_chat(
        &mut self,
        json: &JsonValue,
        out: &mut VecDeque<NormalizedStreamEvent>,
    ) {
        if let Some(choices) = json.get("choices").and_then(JsonValue::as_array)
            && let Some(choice) = choices.first()
        {
            if let Some(delta) = choice.get("delta") {
                self.openai_chat_delta(delta, out);
            }
            if let Some(finish_val) = choice
                .get("finish_reason")
                .filter(|v| !matches!(v, JsonValue::Null))
            {
                if let Some(reason_str) = finish_val.as_str() {
                    self.observed_stop_reason = Some(reason_str.to_string());
                }
                self.close_all_reasoning(out);
                self.flush_all_tool_blocks(out);
            }
        }
        if let Some(usage) = json.get("usage")
            && !matches!(usage, JsonValue::Null)
        {
            out.push_back(extract_openai_chat_usage(usage));
        }
    }

    fn openai_chat_delta(&mut self, delta: &JsonValue, out: &mut VecDeque<NormalizedStreamEvent>) {
        let reasoning_str = non_empty_str(delta.get("reasoning_content"))
            .or_else(|| non_empty_str(delta.get("reasoning_text")))
            .or_else(|| non_empty_str(delta.get("reasoning")));
        if let Some(r_text) = reasoning_str {
            self.open_reasoning(0, out);
            out.push_back(NormalizedStreamEvent::ReasoningDelta {
                index: 0,
                text: r_text.to_string(),
            });
        }
        if let Some(content) = non_empty_str(delta.get("content")) {
            self.close_all_reasoning(out);
            out.push_back(NormalizedStreamEvent::TextDelta(content.to_string()));
        }
        if let Some(tool_calls) = delta.get("tool_calls").and_then(JsonValue::as_array)
            && !tool_calls.is_empty()
        {
            self.close_all_reasoning(out);
            for tc in tool_calls {
                self.openai_chat_tool_chunk(tc, out);
            }
        }
    }

    fn openai_chat_tool_chunk(
        &mut self,
        tc: &JsonValue,
        out: &mut VecDeque<NormalizedStreamEvent>,
    ) {
        let slot = json_u32(tc.get("index")).unwrap_or(0);
        let func = tc.get("function");
        let id_opt = non_empty_str(tc.get("id"));
        let name_opt = func.and_then(|f| non_empty_str(f.get("name")));

        if (id_opt.is_some() || name_opt.is_some()) && self.started_tool_slots.insert(slot) {
            let name = name_opt.unwrap_or_default().to_string();
            self.active_tool_blocks.insert(
                slot,
                ActiveToolBlock {
                    name: name.clone(),
                    input_json: String::new(),
                    initial_input: None,
                },
            );
            out.push_back(NormalizedStreamEvent::ToolCallStart {
                slot,
                id: id_opt.unwrap_or_default().to_string(),
                name,
            });
        } else if let Some(name) = name_opt
            && let Some(active) = self.active_tool_blocks.get_mut(&slot)
            && active.name.is_empty()
        {
            active.name = name.to_string();
        }
        if let Some(args) = func.and_then(|f| non_empty_str(f.get("arguments"))) {
            if let Some(active) = self.active_tool_blocks.get_mut(&slot) {
                active.input_json.push_str(args);
            }
            out.push_back(NormalizedStreamEvent::ToolCallArgsDelta {
                slot,
                json_chunk: args.to_string(),
            });
        }
    }

    // ------------------------------------------------------------------------
    // OpenAI Responses SSE (output_index-keyed reasoning & tool slots)
    // ------------------------------------------------------------------------

    fn normalize_openai_responses(
        &mut self,
        event_hint: Option<&str>,
        json: &JsonValue,
        out: &mut VecDeque<NormalizedStreamEvent>,
    ) {
        let ev = json.get("type").and_then(JsonValue::as_str).or(event_hint);
        let output_index = json_u32(json.get("output_index")).unwrap_or(0);
        match ev {
            Some("response.output_item.added") => {
                self.responses_item_added(output_index, json, out);
            }
            Some(
                "response.reasoning_summary_text.delta"
                | "response.reasoning_text.delta"
                | "response.reasoning.delta",
            ) => {
                self.responses_reasoning_delta(output_index, json, out);
            }
            Some("response.output_text.delta") => {
                self.close_all_reasoning(out);
                if let Some(delta) = non_empty_str(json.get("delta")) {
                    out.push_back(NormalizedStreamEvent::TextDelta(delta.to_string()));
                }
            }
            Some("response.function_call_arguments.delta") => {
                self.close_all_reasoning(out);
                if let Some(delta) = non_empty_str(json.get("delta")) {
                    if let Some(active) = self.active_tool_blocks.get_mut(&output_index) {
                        active.input_json.push_str(delta);
                    }
                    out.push_back(NormalizedStreamEvent::ToolCallArgsDelta {
                        slot: output_index,
                        json_chunk: delta.to_string(),
                    });
                }
            }
            Some("response.function_call_arguments.done") => {
                if let Some(args) = non_empty_str(json.get("arguments"))
                    && let Some(active) = self.active_tool_blocks.get_mut(&output_index)
                    && active.input_json.is_empty()
                {
                    active.input_json = args.to_string();
                }
                self.complete_tool_block(output_index, out);
            }
            Some("response.output_item.done") => {
                self.responses_item_done(output_index, json, out);
            }
            Some("response.completed" | "response.done" | "response.incomplete") => {
                self.responses_completed(json, out);
            }
            _ => {}
        }
    }

    fn responses_item_added(
        &mut self,
        output_index: u32,
        json: &JsonValue,
        out: &mut VecDeque<NormalizedStreamEvent>,
    ) {
        let Some(item) = json.get("item") else {
            return;
        };
        match item.get("type").and_then(JsonValue::as_str) {
            Some("reasoning") => {
                self.capture_encrypted_reasoning(output_index, item);
                self.open_reasoning(output_index, out);
            }
            Some("function_call") => {
                self.close_all_reasoning(out);
                let id = non_empty_str(item.get("call_id"))
                    .or_else(|| non_empty_str(item.get("id")))
                    .unwrap_or_default()
                    .to_string();
                let name = str_or_empty(item.get("name")).to_string();
                let initial_input = non_empty_str(item.get("arguments")).map(str::to_string);
                if self.started_tool_slots.insert(output_index) {
                    self.active_tool_blocks.insert(
                        output_index,
                        ActiveToolBlock {
                            name: name.clone(),
                            input_json: String::new(),
                            initial_input,
                        },
                    );
                    out.push_back(NormalizedStreamEvent::ToolCallStart {
                        slot: output_index,
                        id,
                        name,
                    });
                }
            }
            _ => {}
        }
    }

    fn responses_reasoning_delta(
        &mut self,
        output_index: u32,
        json: &JsonValue,
        out: &mut VecDeque<NormalizedStreamEvent>,
    ) {
        // Key strictly by `output_index` so Copilot's per-chunk rotating `item_id`s never drop traces!
        self.capture_encrypted_reasoning(output_index, json);
        self.open_reasoning(output_index, out);
        if let Some(delta) = non_empty_str(json.get("delta")) {
            out.push_back(NormalizedStreamEvent::ReasoningDelta {
                index: output_index,
                text: delta.to_string(),
            });
        }
    }

    fn responses_item_done(
        &mut self,
        output_index: u32,
        json: &JsonValue,
        out: &mut VecDeque<NormalizedStreamEvent>,
    ) {
        if let Some(item) = json.get("item") {
            self.capture_encrypted_reasoning(output_index, item);
            if item.get("type").and_then(JsonValue::as_str) == Some("reasoning") {
                self.close_reasoning(output_index, out);
                return;
            }
            if let Some(args) = non_empty_str(item.get("arguments"))
                && let Some(active) = self.active_tool_blocks.get_mut(&output_index)
                && active.input_json.is_empty()
            {
                active.input_json = args.to_string();
            }
        }
        self.close_reasoning(output_index, out);
        self.complete_tool_block(output_index, out);
    }

    fn capture_encrypted_reasoning(&mut self, output_index: u32, obj: &JsonValue) {
        if let Some(enc) = non_empty_str(obj.get("encrypted_content")) {
            self.encrypted_reasoning_by_index
                .insert(output_index, enc.to_string());
        }
    }

    fn responses_completed(&mut self, json: &JsonValue, out: &mut VecDeque<NormalizedStreamEvent>) {
        self.close_all_reasoning(out);
        self.flush_all_tool_blocks(out);
        let resp_obj = json.get("response").unwrap_or(json);
        if let Some(reason) = resp_obj
            .get("incomplete_details")
            .and_then(|d| non_empty_str(d.get("reason")))
            .or_else(|| non_empty_str(resp_obj.get("stop_reason")))
        {
            self.observed_stop_reason = Some(reason.to_string());
        }
        if let Some(usage) = resp_obj.get("usage").or_else(|| json.get("usage")) {
            out.push_back(extract_openai_responses_usage(usage));
        }
        self.handle_hop_boundary(out);
    }

    // ------------------------------------------------------------------------
    // Google Gemini / Vertex streamGenerateContent?alt=sse
    // ------------------------------------------------------------------------

    fn normalize_gemini(&mut self, json: &JsonValue, out: &mut VecDeque<NormalizedStreamEvent>) {
        if let Some(candidates) = json.get("candidates").and_then(JsonValue::as_array)
            && let Some(first) = candidates.first()
        {
            if let Some(parts) = first
                .get("content")
                .and_then(|c| c.get("parts"))
                .and_then(JsonValue::as_array)
            {
                for part in parts {
                    self.gemini_part(part, out);
                }
            }
            if let Some(reason) = first.get("finishReason").and_then(JsonValue::as_str) {
                self.observed_stop_reason = Some(reason.to_string());
                self.close_all_reasoning(out);
            }
        }
        if let Some(meta) = json.get("usageMetadata") {
            out.push_back(extract_gemini_usage(meta));
        }
    }

    fn gemini_part(&mut self, part: &JsonValue, out: &mut VecDeque<NormalizedStreamEvent>) {
        let is_thought = part.get("thought").and_then(JsonValue::as_bool) == Some(true);
        if is_thought {
            self.open_reasoning(0, out);
            if let Some(text) = non_empty_str(part.get("text")) {
                out.push_back(NormalizedStreamEvent::ReasoningDelta {
                    index: 0,
                    text: text.to_string(),
                });
            }
            return;
        }
        if let Some(text) = non_empty_str(part.get("text")) {
            self.close_all_reasoning(out);
            out.push_back(NormalizedStreamEvent::TextDelta(text.to_string()));
        }
        if let Some(fc) = part.get("functionCall") {
            self.close_all_reasoning(out);
            let slot = self.next_gemini_tool_slot;
            self.next_gemini_tool_slot = self.next_gemini_tool_slot.saturating_add(1);
            let name = str_or_empty(fc.get("name")).to_string();
            let id = non_empty_str(fc.get("id"))
                .map_or_else(|| format!("gemini_call_{slot}"), str::to_string);
            out.push_back(NormalizedStreamEvent::ToolCallStart {
                slot,
                id,
                name: name.clone(),
            });
            let args_json = fc
                .get("args")
                .map_or_else(|| "{}".to_string(), JsonValue::to_compact_string);
            if fc.get("args").is_some() {
                out.push_back(NormalizedStreamEvent::ToolCallArgsDelta {
                    slot,
                    json_chunk: args_json.clone(),
                });
            }
            out.push_back(NormalizedStreamEvent::ToolBlockCompleted {
                index: slot,
                name,
                input_json: args_json,
            });
        }
    }
}

/// Combined byte-ring SSE decoder and provider stream normalizer pipeline.
#[derive(Debug, Clone)]
pub struct ProviderSsePipeline {
    decoder: SseFrameDecoder,
    normalizer: ProviderStreamNormalizer,
}

impl ProviderSsePipeline {
    /// Creates a new end-to-end SSE byte-ring + provider normalizer pipeline.
    #[must_use]
    pub fn new(format: ProviderWireFormat) -> Self {
        Self {
            decoder: SseFrameDecoder::new(),
            normalizer: ProviderStreamNormalizer::new(format),
        }
    }

    /// Creates a new pipeline configured with an explicit [`ContinuationBudget`].
    #[must_use]
    pub fn with_continuation_budget(
        format: ProviderWireFormat,
        budget: ContinuationBudget,
    ) -> Self {
        Self {
            decoder: SseFrameDecoder::new(),
            normalizer: ProviderStreamNormalizer::with_continuation_budget(format, budget),
        }
    }

    /// Returns the active [`ContinuationBudget`] state.
    #[must_use]
    pub fn continuation_budget(&self) -> &ContinuationBudget {
        self.normalizer.continuation_budget()
    }

    /// Drains the 1-based continuation hop index when an intermediate truncation stop was withheld.
    pub fn take_continuation_hop(&mut self) -> Option<u8> {
        self.normalizer.take_continuation_hop()
    }

    /// Feeds raw TCP bytes and drains all normalized stream events.
    pub fn push_bytes(
        &mut self,
        chunk: &[u8],
    ) -> Result<VecDeque<NormalizedStreamEvent>, BrokerError> {
        let frames = self.decoder.push_bytes(chunk)?;
        let mut events = VecDeque::new();
        for frame in &frames {
            let mut batch = self.normalizer.normalize_frame(frame)?;
            events.append(&mut batch);
        }
        Ok(events)
    }

    /// Flushes any remaining buffered bytes at EOF and finalizes the stream.
    pub fn finish_eof(&mut self) -> Result<VecDeque<NormalizedStreamEvent>, BrokerError> {
        let frames = self.decoder.finish_eof()?;
        let mut events = VecDeque::new();
        for frame in &frames {
            let mut batch = self.normalizer.normalize_frame(frame)?;
            events.append(&mut batch);
        }
        let mut tail = self.normalizer.finish_eof();
        events.append(&mut tail);
        Ok(events)
    }

    /// Exposes the underlying normalizer (e.g. for `encrypted_reasoning` lookup).
    #[must_use]
    pub fn normalizer(&self) -> &ProviderStreamNormalizer {
        &self.normalizer
    }
}

fn extract_openai_chat_usage(usage: &JsonValue) -> NormalizedStreamEvent {
    let input = json_u64(usage.get("prompt_tokens"))
        .or_else(|| json_u64(usage.get("input_tokens")))
        .unwrap_or(0);
    let output = json_u64(usage.get("completion_tokens"))
        .or_else(|| json_u64(usage.get("output_tokens")))
        .unwrap_or(0);
    let cache_read = usage
        .get("prompt_tokens_details")
        .and_then(|d| json_u64(d.get("cached_tokens")))
        .or_else(|| json_u64(usage.get("cache_read_input_tokens")))
        .unwrap_or(0);
    let cache_write = json_u64(usage.get("cache_creation_input_tokens")).unwrap_or(0);
    let reasoning = usage
        .get("completion_tokens_details")
        .and_then(|d| json_u64(d.get("reasoning_tokens")))
        .unwrap_or(0);
    NormalizedStreamEvent::Usage {
        input,
        output,
        cache_read,
        cache_write,
        reasoning,
    }
}

fn extract_openai_responses_usage(usage: &JsonValue) -> NormalizedStreamEvent {
    let input = json_u64(usage.get("input_tokens")).unwrap_or(0);
    let output = json_u64(usage.get("output_tokens")).unwrap_or(0);
    let cache_read = usage
        .get("input_tokens_details")
        .and_then(|d| json_u64(d.get("cached_tokens")))
        .unwrap_or(0);
    let cache_write = json_u64(usage.get("cache_creation_input_tokens")).unwrap_or(0);
    let reasoning = usage
        .get("output_tokens_details")
        .and_then(|d| json_u64(d.get("reasoning_tokens")))
        .unwrap_or(0);
    NormalizedStreamEvent::Usage {
        input,
        output,
        cache_read,
        cache_write,
        reasoning,
    }
}

fn extract_gemini_usage(meta: &JsonValue) -> NormalizedStreamEvent {
    let input = json_u64(meta.get("promptTokenCount")).unwrap_or(0);
    let output = json_u64(meta.get("candidatesTokenCount")).unwrap_or(0);
    let cache_read = json_u64(meta.get("cachedContentTokenCount")).unwrap_or(0);
    let reasoning = json_u64(meta.get("thoughtsTokenCount")).unwrap_or(0);
    NormalizedStreamEvent::Usage {
        input,
        output,
        cache_read,
        cache_write: 0,
        reasoning,
    }
}

fn json_u64(val: Option<&JsonValue>) -> Option<u64> {
    match val? {
        JsonValue::Int(n) => u64::try_from(*n).ok(),
        JsonValue::Float(f) if *f >= 0.0 && f.is_finite() => Some(*f as u64),
        JsonValue::Null
        | JsonValue::Bool(_)
        | JsonValue::Float(_)
        | JsonValue::Str(_)
        | JsonValue::Array(_)
        | JsonValue::Object(_) => None,
    }
}

fn json_u32(val: Option<&JsonValue>) -> Option<u32> {
    json_u64(val).and_then(|n| u32::try_from(n).ok())
}

fn str_or_empty(val: Option<&JsonValue>) -> &str {
    val.and_then(JsonValue::as_str).unwrap_or("")
}

fn non_empty_str(val: Option<&JsonValue>) -> Option<&str> {
    val.and_then(JsonValue::as_str).filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_byte_tcp_splits_preserve_multibyte_utf8_crlf_and_multiline_data() {
        let stream = concat!(
            ": keep-alive ping\r\n",
            "event: content_block_start\r\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,",
            "\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\r\n\r\n",
            "event: content_block_delta\n",
            "data: {\n",
            "data: \"type\":\"content_block_delta\",\"index\":0,",
            "\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Plan 🚀 αβγ\"}\n",
            "data: }\n\n",
            "event: content_block_stop\r\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\r\n\r\n",
            "event: content_block_delta\r\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,",
            "\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello Sovereign Forge ✨\"}}\r\n\r\n",
            "event: message_delta\r\n",
            "data: {\"type\":\"message_delta\",\"usage\":{\"input_tokens\":1200,",
            "\"output_tokens\":45,\"cache_read_input_tokens\":900,",
            "\"cache_creation_input_tokens\":100}}\r\n\r\n",
            "event: message_stop\r\n",
            "data: {\"type\":\"message_stop\"}\r\n\r\n",
        );

        let mut pipeline = ProviderSsePipeline::new(ProviderWireFormat::AnthropicMessages);
        let mut collected = Vec::new();
        for &byte in stream.as_bytes() {
            let events = pipeline.push_bytes(&[byte]).unwrap();
            collected.extend(events);
        }
        collected.extend(pipeline.finish_eof().unwrap());

        assert_eq!(
            collected,
            vec![
                NormalizedStreamEvent::ReasoningStart,
                NormalizedStreamEvent::ReasoningDelta {
                    index: 0,
                    text: "Plan 🚀 αβγ".to_string(),
                },
                NormalizedStreamEvent::ReasoningEnd,
                NormalizedStreamEvent::TextDelta("Hello Sovereign Forge ✨".to_string()),
                NormalizedStreamEvent::Usage {
                    input: 1200,
                    output: 45,
                    cache_read: 900,
                    cache_write: 100,
                    reasoning: 0,
                },
                NormalizedStreamEvent::MessageStop,
            ]
        );
    }

    #[test]
    fn openai_responses_rotating_item_ids_keep_output_index_continuity() {
        let frames = concat!(
            "data: {\"type\":\"response.output_item.added\",\"output_index\":0,",
            "\"item\":{\"id\":\"rs_ephemeral_001\",\"type\":\"reasoning\",",
            "\"encrypted_content\":\"enc_v1\"}}\n\n",
            "data: {\"type\":\"response.reasoning_summary_text.delta\",\"output_index\":0,",
            "\"item_id\":\"rs_rotated_002\",\"delta\":\"Step 1: inspect \"}\n\n",
            "data: {\"type\":\"response.reasoning_summary_text.delta\",\"output_index\":0,",
            "\"item_id\":\"rs_rotated_003\",\"delta\":\"CST SymbolId.\"}\n\n",
            "data: {\"type\":\"response.output_item.done\",\"output_index\":0,",
            "\"item\":{\"id\":\"rs_rotated_004\",\"type\":\"reasoning\",",
            "\"encrypted_content\":\"enc_final_blob\"}}\n\n",
            "data: {\"type\":\"response.output_item.added\",\"output_index\":1,",
            "\"item\":{\"id\":\"fc_1\",\"call_id\":\"call_sym_42\",\"type\":\"function_call\",",
            "\"name\":\"query_symbol\"}}\n\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,",
            "\"item_id\":\"fc_rot_9\",\"delta\":\"{\\\"id\\\":\\\"0x1\\\"}\"}\n\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{",
            "\"input_tokens\":4000,\"output_tokens\":320,",
            "\"input_tokens_details\":{\"cached_tokens\":3500},",
            "\"output_tokens_details\":{\"reasoning_tokens\":210}}}}\n\n",
        );

        let mut pipeline = ProviderSsePipeline::new(ProviderWireFormat::OpenAiResponses);
        let mut events = Vec::new();
        for chunk in frames.as_bytes().chunks(7) {
            events.extend(pipeline.push_bytes(chunk).unwrap());
        }
        assert_eq!(
            pipeline.normalizer().encrypted_reasoning(0),
            Some("enc_final_blob")
        );
        assert_eq!(
            events,
            vec![
                NormalizedStreamEvent::ReasoningStart,
                NormalizedStreamEvent::ReasoningDelta {
                    index: 0,
                    text: "Step 1: inspect ".to_string(),
                },
                NormalizedStreamEvent::ReasoningDelta {
                    index: 0,
                    text: "CST SymbolId.".to_string(),
                },
                NormalizedStreamEvent::ReasoningEnd,
                NormalizedStreamEvent::ToolCallStart {
                    slot: 1,
                    id: "call_sym_42".to_string(),
                    name: "query_symbol".to_string(),
                },
                NormalizedStreamEvent::ToolCallArgsDelta {
                    slot: 1,
                    json_chunk: "{\"id\":\"0x1\"}".to_string(),
                },
                NormalizedStreamEvent::ToolBlockCompleted {
                    index: 1,
                    name: "query_symbol".to_string(),
                    input_json: "{\"id\":\"0x1\"}".to_string(),
                },
                NormalizedStreamEvent::Usage {
                    input: 4000,
                    output: 320,
                    cache_read: 3500,
                    cache_write: 0,
                    reasoning: 210,
                },
                NormalizedStreamEvent::MessageStop,
            ]
        );
    }

    #[test]
    fn openai_chat_indexes_parallel_tool_chunks_by_u32_slot_and_brackets_reasoning() {
        let raw = concat!(
            "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Thinking...\"}}]}\r\n\r\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[",
            "{\"index\":0,\"id\":\"call_a\",\"function\":{\"name\":\"read_sym\",\"arguments\":\"{\\\"a\\\":\"}},",
            "{\"index\":1,\"id\":\"call_b\",\"function\":{\"name\":\"patch_sym\",\"arguments\":\"\"}}",
            "]}}]}\r\n\r\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[",
            "{\"index\":0,\"function\":{\"arguments\":\"1}\"}},",
            "{\"index\":1,\"function\":{\"arguments\":\"{\\\"ok\\\":true}\"}}",
            "]}}]}\r\n\r\n",
            "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\r\n\r\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":500,\"completion_tokens\":80,",
            "\"prompt_tokens_details\":{\"cached_tokens\":384},",
            "\"completion_tokens_details\":{\"reasoning_tokens\":25}}}\r\n\r\n",
            "data: [DONE]\r\n\r\n",
        );

        let mut pipeline = ProviderSsePipeline::new(ProviderWireFormat::OpenAiChatCompletions);
        let events: Vec<_> = pipeline.push_bytes(raw.as_bytes()).unwrap().into();
        assert_eq!(
            events,
            vec![
                NormalizedStreamEvent::ReasoningStart,
                NormalizedStreamEvent::ReasoningDelta {
                    index: 0,
                    text: "Thinking...".to_string(),
                },
                NormalizedStreamEvent::ReasoningEnd,
                NormalizedStreamEvent::ToolCallStart {
                    slot: 0,
                    id: "call_a".to_string(),
                    name: "read_sym".to_string(),
                },
                NormalizedStreamEvent::ToolCallArgsDelta {
                    slot: 0,
                    json_chunk: "{\"a\":".to_string(),
                },
                NormalizedStreamEvent::ToolCallStart {
                    slot: 1,
                    id: "call_b".to_string(),
                    name: "patch_sym".to_string(),
                },
                NormalizedStreamEvent::ToolCallArgsDelta {
                    slot: 0,
                    json_chunk: "1}".to_string(),
                },
                NormalizedStreamEvent::ToolCallArgsDelta {
                    slot: 1,
                    json_chunk: "{\"ok\":true}".to_string(),
                },
                NormalizedStreamEvent::ToolBlockCompleted {
                    index: 0,
                    name: "read_sym".to_string(),
                    input_json: "{\"a\":1}".to_string(),
                },
                NormalizedStreamEvent::ToolBlockCompleted {
                    index: 1,
                    name: "patch_sym".to_string(),
                    input_json: "{\"ok\":true}".to_string(),
                },
                NormalizedStreamEvent::Usage {
                    input: 500,
                    output: 80,
                    cache_read: 384,
                    cache_write: 0,
                    reasoning: 25,
                },
                NormalizedStreamEvent::MessageStop,
            ]
        );
    }

    #[test]
    fn rejects_unbounded_frame_overflow() {
        let mut decoder = SseFrameDecoder::with_max_buffer_bytes(1024);
        let oversized = vec![b'x'; 2048];
        let err = decoder.push_bytes(&oversized).unwrap_err();
        assert!(matches!(err, BrokerError::FrameOverflow { .. }));
    }

    #[test]
    fn gemini_sse_normalizes_thought_text_tool_and_usage_without_premature_stop() {
        let raw = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[",
            "{\"thought\":true,\"text\":\"Analyzing call graph...\"}]}}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[",
            "{\"text\":\"Found 2 callers.\"},",
            "{\"functionCall\":{\"name\":\"query_symbol\",\"args\":{\"id\":\"0x2a\"}}}",
            "]},\"finishReason\":\"STOP\"}],",
            "\"usageMetadata\":{\"promptTokenCount\":900,\"candidatesTokenCount\":60,",
            "\"cachedContentTokenCount\":700,\"thoughtsTokenCount\":40}}\n\n",
        );

        let mut pipeline = ProviderSsePipeline::new(ProviderWireFormat::GeminiSse);
        let mut events: Vec<_> = pipeline.push_bytes(raw.as_bytes()).unwrap().into();
        // Block-0 / finishReason chunk alone does not prematurely drop trailing frames before EOF
        assert!(!events.contains(&NormalizedStreamEvent::MessageStop));
        events.extend(pipeline.finish_eof().unwrap());

        assert_eq!(
            events,
            vec![
                NormalizedStreamEvent::ReasoningStart,
                NormalizedStreamEvent::ReasoningDelta {
                    index: 0,
                    text: "Analyzing call graph...".to_string(),
                },
                NormalizedStreamEvent::ReasoningEnd,
                NormalizedStreamEvent::TextDelta("Found 2 callers.".to_string()),
                NormalizedStreamEvent::ToolCallStart {
                    slot: 0,
                    id: "gemini_call_0".to_string(),
                    name: "query_symbol".to_string(),
                },
                NormalizedStreamEvent::ToolCallArgsDelta {
                    slot: 0,
                    json_chunk: "{\"id\":\"0x2a\"}".to_string(),
                },
                NormalizedStreamEvent::ToolBlockCompleted {
                    index: 0,
                    name: "query_symbol".to_string(),
                    input_json: "{\"id\":\"0x2a\"}".to_string(),
                },
                NormalizedStreamEvent::Usage {
                    input: 900,
                    output: 60,
                    cache_read: 700,
                    cache_write: 0,
                    reasoning: 40,
                },
                NormalizedStreamEvent::MessageStop,
            ]
        );
    }

    #[test]
    fn mid_stream_tool_block_completed_fires_on_content_block_stop_before_message_stop() {
        let block0_and_stop = concat!(
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,",
            "\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_01\",",
            "\"name\":\"query_symbol\",\"input\":{}}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,",
            "\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"symbol_id\\\":\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,",
            "\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"0x42\\\"}\"}}\n\n",
            "event: content_block_stop\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        );

        let mut pipeline = ProviderSsePipeline::new(ProviderWireFormat::AnthropicMessages);
        let mid_events: Vec<_> = pipeline
            .push_bytes(block0_and_stop.as_bytes())
            .unwrap()
            .into();

        // ToolBlockCompleted MUST arrive mid-stream BEFORE block 1 or message_stop arrives!
        assert!(
            mid_events.contains(&NormalizedStreamEvent::ToolBlockCompleted {
                index: 0,
                name: "query_symbol".to_string(),
                input_json: "{\"symbol_id\":\"0x42\"}".to_string(),
            })
        );
        assert!(!mid_events.contains(&NormalizedStreamEvent::MessageStop));

        let tail = concat!(
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,",
            "\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_02\",",
            "\"name\":\"semantic_graph\",\"input\":{}}}\n\n",
            "event: content_block_stop\n",
            "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},",
            "\"usage\":{\"output_tokens\":22}}\n\n",
            "event: message_stop\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        );
        let tail_events: Vec<_> = pipeline.push_bytes(tail.as_bytes()).unwrap().into();
        assert!(
            tail_events.contains(&NormalizedStreamEvent::ToolBlockCompleted {
                index: 1,
                name: "semantic_graph".to_string(),
                input_json: "{}".to_string(),
            })
        );
        assert_eq!(
            tail_events.last(),
            Some(&NormalizedStreamEvent::MessageStop)
        );
    }

    #[test]
    fn continuation_budget_withholds_up_to_three_truncation_hops_then_surfaces_stop() {
        let truncated_hop = concat!(
            "data: {\"type\":\"content_block_delta\",\"index\":0,",
            "\"delta\":{\"type\":\"text_delta\",\"text\":\"chunk \"}}\n\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},",
            "\"usage\":{\"output_tokens\":4096}}\n\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        );

        let mut pipeline = ProviderSsePipeline::new(ProviderWireFormat::AnthropicMessages);
        assert_eq!(
            pipeline.continuation_budget().max_hops,
            DEFAULT_MAX_CONTINUATION_HOPS
        );

        // Hops 1, 2, and 3 withhold intermediate MessageStop!
        for expected_hop in 1..=3u8 {
            let events: Vec<_> = pipeline
                .push_bytes(truncated_hop.as_bytes())
                .unwrap()
                .into();
            assert!(!events.contains(&NormalizedStreamEvent::MessageStop));
            assert_eq!(pipeline.take_continuation_hop(), Some(expected_hop));
            assert_eq!(pipeline.continuation_budget().hops_used, expected_hop);
        }

        // On the 4th truncated response (after 3 continuation hops), budget is exhausted -> surface MessageStop!
        let final_events: Vec<_> = pipeline
            .push_bytes(truncated_hop.as_bytes())
            .unwrap()
            .into();
        assert!(final_events.contains(&NormalizedStreamEvent::MessageStop));
        assert_eq!(pipeline.take_continuation_hop(), None);

        // OpenAI length -> natural stop after 1 continuation hop also surfaces MessageStop immediately
        let mut oai = ProviderSsePipeline::new(ProviderWireFormat::OpenAiChatCompletions);
        let oai_trunc = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"part-1 \"},\"finish_reason\":\"length\"}]}\n\n",
            "data: [DONE]\n\n",
        );
        let ev1: Vec<_> = oai.push_bytes(oai_trunc.as_bytes()).unwrap().into();
        assert!(!ev1.contains(&NormalizedStreamEvent::MessageStop));
        assert_eq!(oai.take_continuation_hop(), Some(1));

        let oai_done = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"part-2\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n",
        );
        let ev2: Vec<_> = oai.push_bytes(oai_done.as_bytes()).unwrap().into();
        assert!(ev2.contains(&NormalizedStreamEvent::MessageStop));
        assert_eq!(oai.take_continuation_hop(), None);
    }
}
