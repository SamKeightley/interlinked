//! Shared byte-ring SSE frame decoder, `[stable_header, dynamic_tail]` prompt-cache pinner,
//! cross-model history sanitizer, 13 compiled `ContextOverflow` detectors, zero-leak
//! `CredentialVault` (`IDB-01`), and rolling 5-hour `QuotaLedger` failover.

#![forbid(unsafe_code)]

pub mod cache_forensics;
pub mod cache_sanitize;
pub mod driver;
pub mod quota;
pub mod spill_ledger;
pub mod sse;
pub mod stream_executor;
pub mod transport;
pub mod vault;

use std::fmt;

pub use cache_forensics::{
    CACHE_BREAK_MIN_DROP_PCT, CACHE_BREAK_MIN_DROP_TOKENS, CACHE_TTL_1H_MS, CACHE_TTL_5M_MS,
    CacheBreakDetector, CacheBreakReport, CacheKeySnapshot, CacheSnapshotInput, CacheToolSpec,
    SessionCacheLatch, canonicalize_tool_order,
};
pub use cache_sanitize::{
    BrokerForkMode, CONTEXT_OVERFLOW_PATTERN_COUNT, CacheControl, CacheKeyDrift,
    CacheKeyFingerprint, ContentBlock, ConversationMessage, MessageRole, ModelFamily, ModelPricing,
    PromptBlock, PromptCachePlan, SanitizedHistory, SessionCacheGuard, StepTokenAccounting,
    SystemPromptSplit, TierRates, classify_context_overflow, is_context_overflow_error,
    normalize_tool_call_id, pin_prompt_cache_breakpoints, plan_prompt_cache_for_fork,
    sanitize_history_for_target_model,
};
pub use driver::{
    AUTO_CONTINUE_USER_NUDGE, BrokerForkMode as DriverForkMode, CAPPED_DEFAULT_MAX_TOKENS,
    DrivenTurnResult, ESCALATED_MAX_TOKENS, MAX_OUTPUT_TOKENS_RECOVERY_LIMIT, PlannedForkRequest,
    RawAttemptOutcome, TurnStopReason, drive_turn_with_escalation, parse_context_limit_clamp,
    plan_fork_aware_request,
};
pub use quota::{
    ARCHITECT_CACHE_PIN_MIN_5H_PCT, AccountPool, EndpointKey, EndpointQuotaState,
    ParsedRateLimitHeaders, ProviderEndpoint, QuotaLedger, RouteDecision, Tier,
    WORKER_PROACTIVE_MIN_TOKENS, WORKER_PROACTIVE_SHED_5H_PCT, WorkloadRole,
    parse_ratelimit_headers,
};
pub use spill_ledger::{
    DEFAULT_TOOL_RESULT_CAP_BYTES, FrozenReplacementEntry, FrozenSpillLedger,
    PER_TURN_AGGREGATE_CAP_BYTES, SEARCH_TOOL_RESULT_CAP_BYTES, SHELL_TOOL_RESULT_CAP_BYTES,
    SPILL_PREVIEW_BYTES, ToolResultCandidate, normalize_empty_tool_output, per_tool_cap_bytes,
};
pub use sse::{
    ContinuationBudget, ContinuationDecision, DEFAULT_MAX_CONTINUATION_HOPS,
    DEFAULT_MAX_SSE_BUFFER_BYTES, NormalizedStreamEvent, ProviderSsePipeline,
    ProviderStreamNormalizer, ProviderWireFormat, SseFrameDecoder, SseRawFrame,
};
pub use stream_executor::{
    OrderedToolResult, SharedToolRunner, StreamToolClass, StreamingToolExecutor, ToolExecOutput,
    classify_stream_tool,
};
pub use transport::{
    HttpsRequest, HttpsResponseHead, HttpsStreamTransport, MockHttpsExchange, MockHttpsTransport,
    OsHttpsTransport, OsSealedVaultBackend, VaultStorageBackend, execute_sse_request,
};
pub use vault::{
    CredentialEntry, CredentialKind, CredentialVault, REDACTED_LITERAL, SecretToken,
    zeroize_secret_slice,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-broker"
}

/// Unified error algebra for `interlinked-broker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerError {
    /// SSE byte-ring buffer exceeded configured memory ceiling without encountering a frame delimiter.
    FrameOverflow {
        buffered_bytes: usize,
        max_bytes: usize,
    },
    /// Completed SSE frame contained invalid UTF-8 bytes.
    InvalidUtf8Frame(String),
    /// Provider SSE JSON payload failed RFC 8259 parsing.
    MalformedStreamJson(String),
    /// Invariant `IDB-01` violation: attempted to serialize credentials into JSON, CAS, or Git notes.
    VaultSerializationForbidden,
    /// Empty or malformed credential rejected by [`CredentialVault`].
    InvalidCredential(String),
    /// Requested `credential_id` is absent from [`CredentialVault`].
    CredentialNotFound(String),
    /// All candidate endpoints in the requested compute tier are throttled or exhausted.
    QuotaExhausted {
        tier: String,
        retry_after_ms: Option<u64>,
    },
    /// Underlying OS HTTPS transport or sealed vault I/O error.
    TransportIo(String),
    /// Non-2xx upstream HTTP status returned by model provider.
    UpstreamHttp { status_code: u16, body: String },
    /// Background side-query immediately shed upon HTTP `529` capacity overload (`Track B.7`).
    BackgroundShedOn529,
}

impl fmt::Display for BrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameOverflow {
                buffered_bytes,
                max_bytes,
            } => write!(
                f,
                "SSE byte-ring frame overflow ({buffered_bytes} bytes > {max_bytes} max)"
            ),
            Self::InvalidUtf8Frame(msg) => write!(f, "invalid UTF-8 in SSE frame: {msg}"),
            Self::MalformedStreamJson(msg) => write!(f, "malformed stream JSON: {msg}"),
            Self::VaultSerializationForbidden => write!(
                f,
                "IDB-01 violation: serializing broker credentials into JSON/CAS/notes is forbidden"
            ),
            Self::InvalidCredential(msg) => write!(f, "invalid credential: {msg}"),
            Self::CredentialNotFound(id) => write!(f, "credential not found: {id}"),
            Self::QuotaExhausted {
                tier,
                retry_after_ms: Some(ms),
            } => write!(
                f,
                "compute quota exhausted for {tier} (retry after {ms} ms)"
            ),
            Self::QuotaExhausted {
                tier,
                retry_after_ms: None,
            } => write!(f, "compute quota exhausted for {tier}"),
            Self::TransportIo(msg) => write!(f, "broker transport I/O error: {msg}"),
            Self::UpstreamHttp { status_code, body } => {
                write!(f, "upstream HTTP {status_code}: {body}")
            }
            Self::BackgroundShedOn529 => {
                write!(
                    f,
                    "background side-query shed immediately on HTTP 529 overload"
                )
            }
        }
    }
}

impl std::error::Error for BrokerError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_id_and_error_display_are_well_formed() {
        assert_eq!(crate_id(), "interlinked-broker");
        let err = BrokerError::VaultSerializationForbidden;
        assert!(err.to_string().contains("IDB-01"));
    }
}
