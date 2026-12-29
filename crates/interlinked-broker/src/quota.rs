//! Rolling 5-hour `QuotaLedger`, `AccountPool`, and cache-preserving vs. Zero-History failover.
//!
//! Parses `anthropic-ratelimit-unified-5h-utilization`, `anthropic-ratelimit-unified-5h-reset`,
//! `x-ratelimit-remaining-tokens`, `x-ratelimit-remaining-requests`, and `retry-after-ms`.
//! Pins active Architect sessions while `remaining_5h_pct > 0.05` to preserve warm 90%-discount
//! prompt caches, while proactively failing over Zero-History Workers across healthy endpoints
//! before HTTP `429` stalls occur.

use std::collections::BTreeMap;

use crate::BrokerError;
use crate::cache_sanitize::ModelFamily;

/// Minimum 5-hour rolling quota remaining fraction (`5%`) required to keep an Architect session
/// pinned to its warm prompt-cache endpoint.
pub const ARCHITECT_CACHE_PIN_MIN_5H_PCT: f64 = 0.05;

/// Proactive remaining 5-hour quota threshold (`15%`) below which Zero-History Workers shed load
/// onto healthier accounts to protect warm Architect caches and avoid `429` stalls.
pub const WORKER_PROACTIVE_SHED_5H_PCT: f64 = 0.15;

/// Proactive token headroom floor below which Zero-History Workers prefer healthier endpoints.
pub const WORKER_PROACTIVE_MIN_TOKENS: u64 = 4_000;

/// Compute capability tier across cloud OAuth/BYOK providers and the local `interlinked-brain` SLM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    TierAFrontier,
    TierBFast,
    TierCLocalBrain,
}

impl Tier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TierAFrontier => "TierAFrontier",
            Self::TierBFast => "TierBFast",
            Self::TierCLocalBrain => "TierCLocalBrain",
        }
    }

    const fn fallback_chain(self) -> &'static [Self] {
        match self {
            Self::TierAFrontier => &[Self::TierAFrontier, Self::TierBFast, Self::TierCLocalBrain],
            Self::TierBFast => &[Self::TierBFast, Self::TierCLocalBrain],
            Self::TierCLocalBrain => &[Self::TierCLocalBrain],
        }
    }
}

/// Unique `(account, provider, model)` endpoint coordinate inside an [`AccountPool`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointKey {
    pub account_id: String,
    pub provider_id: String,
    pub model_id: String,
}

impl EndpointKey {
    #[must_use]
    pub fn new(
        account_id: impl Into<String>,
        provider_id: impl Into<String>,
        model_id: impl Into<String>,
    ) -> Self {
        Self {
            account_id: account_id.into(),
            provider_id: provider_id.into(),
            model_id: model_id.into(),
        }
    }
}

/// Registered compute endpoint referencing an opaque `credential_id` inside `CredentialVault`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderEndpoint {
    pub key: EndpointKey,
    pub tier: Tier,
    pub family: ModelFamily,
    pub credential_id: String,
    pub supports_prompt_cache: bool,
    pub priority: u32,
}

/// Multi-account, multi-provider pool ordered deterministically by `(tier, priority, key)`.
#[derive(Debug, Clone, Default)]
pub struct AccountPool {
    endpoints: Vec<ProviderEndpoint>,
}

impl AccountPool {
    #[must_use]
    pub fn new() -> Self {
        Self {
            endpoints: Vec::new(),
        }
    }

    /// Registers or replaces an endpoint in the pool, maintaining priority order (`higher` first).
    pub fn register(&mut self, endpoint: ProviderEndpoint) {
        self.endpoints.retain(|e| e.key != endpoint.key);
        self.endpoints.push(endpoint);
        self.endpoints
            .sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.key.cmp(&b.key)));
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    #[must_use]
    pub fn get(&self, key: &EndpointKey) -> Option<&ProviderEndpoint> {
        self.endpoints.iter().find(|e| &e.key == key)
    }

    #[must_use]
    pub fn endpoints_for_tier(&self, tier: Tier) -> Vec<&ProviderEndpoint> {
        self.endpoints.iter().filter(|e| e.tier == tier).collect()
    }
}

/// Parsed rate-limit header observations from an upstream HTTP response.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ParsedRateLimitHeaders {
    pub utilization_5h: Option<f64>,
    pub reset_5h_unix_ms: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub remaining_requests: Option<u64>,
    pub retry_after_ms: Option<u64>,
}

/// Parses case-insensitive rolling 5-hour and token/request rate-limit headers.
#[must_use]
pub fn parse_ratelimit_headers(headers: &[(&str, &str)]) -> ParsedRateLimitHeaders {
    let mut parsed = ParsedRateLimitHeaders::default();
    let mut fallback_retry_secs: Option<f64> = None;

    for &(raw_name, raw_val) in headers {
        let name = raw_name.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        apply_single_ratelimit_header(&name, val, &mut parsed, &mut fallback_retry_secs);
    }

    if parsed.retry_after_ms.is_none()
        && let Some(secs) = fallback_retry_secs
    {
        parsed.retry_after_ms = Some((secs * 1000.0).round() as u64);
    }
    parsed
}

fn apply_single_ratelimit_header(
    lower_name: &str,
    val: &str,
    out: &mut ParsedRateLimitHeaders,
    fallback_retry_secs: &mut Option<f64>,
) {
    match lower_name {
        "anthropic-ratelimit-unified-5h-utilization" => {
            out.utilization_5h = parse_utilization_fraction(val);
        }
        "anthropic-ratelimit-unified-5h-reset" => {
            out.reset_5h_unix_ms = parse_epoch_to_unix_ms(val);
        }
        "x-ratelimit-remaining-tokens" | "anthropic-ratelimit-tokens-remaining" => {
            out.remaining_tokens = val.parse::<u64>().ok();
        }
        "x-ratelimit-remaining-requests" | "anthropic-ratelimit-requests-remaining" => {
            out.remaining_requests = val.parse::<u64>().ok();
        }
        "retry-after-ms" => {
            out.retry_after_ms = parse_non_negative_ms(val);
        }
        "retry-after" => {
            *fallback_retry_secs = val
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v >= 0.0);
        }
        _ => {}
    }
}

fn parse_utilization_fraction(raw: &str) -> Option<f64> {
    if let Some(pct_str) = raw.strip_suffix('%') {
        let pct = pct_str.trim().parse::<f64>().ok()?;
        if !pct.is_finite() {
            return None;
        }
        return Some((pct / 100.0).clamp(0.0, 1.0));
    }
    let v = raw.parse::<f64>().ok()?;
    if !v.is_finite() {
        return None;
    }
    Some(v.clamp(0.0, 1.0))
}

fn parse_epoch_to_unix_ms(raw: &str) -> Option<u64> {
    let n = raw.parse::<u64>().ok()?;
    // Values below 10^11 are Unix epoch seconds; values >= 10^11 are already milliseconds.
    if n < 100_000_000_000 {
        Some(n.saturating_mul(1_000))
    } else {
        Some(n)
    }
}

fn parse_non_negative_ms(raw: &str) -> Option<u64> {
    if let Ok(ms) = raw.parse::<u64>() {
        return Some(ms);
    }
    let f = raw.parse::<f64>().ok()?;
    if f.is_finite() && f >= 0.0 {
        Some(f.round() as u64)
    } else {
        None
    }
}

/// Live effective quota health for one [`EndpointKey`] evaluated at `now_ms`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EndpointQuotaState {
    pub remaining_5h_pct: f64,
    pub reset_5h_unix_ms: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub remaining_requests: Option<u64>,
    pub cooldown_until_ms: Option<u64>,
}

impl Default for EndpointQuotaState {
    fn default() -> Self {
        Self {
            remaining_5h_pct: 1.0,
            reset_5h_unix_ms: None,
            remaining_tokens: None,
            remaining_requests: None,
            cooldown_until_ms: None,
        }
    }
}

impl EndpointQuotaState {
    #[must_use]
    pub fn effective_at(self, now_ms: u64) -> Self {
        let mut eff = self;
        if let Some(reset_ms) = eff.reset_5h_unix_ms
            && now_ms >= reset_ms
        {
            eff.remaining_5h_pct = 1.0;
            eff.reset_5h_unix_ms = None;
        }
        if let Some(until_ms) = eff.cooldown_until_ms
            && now_ms >= until_ms
        {
            eff.cooldown_until_ms = None;
        }
        eff
    }

    #[must_use]
    pub fn is_in_cooldown(&self, now_ms: u64) -> bool {
        self.cooldown_until_ms.is_some_and(|until| now_ms < until)
    }

    #[must_use]
    pub fn is_hard_exhausted(&self, now_ms: u64) -> bool {
        let eff = self.effective_at(now_ms);
        eff.is_in_cooldown(now_ms)
            || eff.remaining_5h_pct <= 0.0
            || eff.remaining_requests == Some(0)
            || eff.remaining_tokens == Some(0)
    }
}

/// Caller workload role governing prompt-cache pinning vs. proactive Zero-History failover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadRole {
    /// Stateful Two-Pass Architect session carrying a warm 90%-discount prompt cache.
    Architect { session_id: String },
    /// Ephemeral `<= 150`-token `WorkSpec` worker with zero multi-turn cache dependency.
    ZeroHistoryWorker,
    /// Non-critical background side-query (title generation, memory extraction, telemetry):
    /// sheds immediately on HTTP `529` Overload instead of joining exponential backoff storms.
    BackgroundSideQuery,
}

/// Routing outcome returned by [`QuotaLedger`].
#[derive(Debug, Clone, PartialEq)]
pub struct RouteDecision {
    pub endpoint: ProviderEndpoint,
    pub maintained_cache_pin: bool,
    pub proactive_failover: bool,
    pub previous_family: Option<ModelFamily>,
    pub requires_history_sanitization: bool,
    pub remaining_5h_pct: f64,
}

/// Rolling 5-hour rate-limit tracker and cache-aware failover router.
#[derive(Debug, Clone, Default)]
pub struct QuotaLedger {
    states: BTreeMap<EndpointKey, EndpointQuotaState>,
    architect_pins: BTreeMap<String, (EndpointKey, ModelFamily)>,
    worker_rr_cursor: u64,
}

impl QuotaLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates quota telemetry for `key` from HTTP response headers observed at `now_ms`.
    pub fn update_from_headers(
        &mut self,
        key: &EndpointKey,
        headers: &[(&str, &str)],
        now_ms: u64,
    ) {
        let parsed = parse_ratelimit_headers(headers);
        let entry = self
            .states
            .get(key)
            .copied()
            .unwrap_or_default()
            .effective_at(now_ms);
        let updated = merge_parsed_headers(entry, parsed, now_ms);
        self.states.insert(key.clone(), updated);
    }

    /// Records an HTTP `429` throttle event, applying `retry-after-ms` or `default_backoff_ms`.
    pub fn record_http_429(
        &mut self,
        key: &EndpointKey,
        headers: &[(&str, &str)],
        now_ms: u64,
        default_backoff_ms: u64,
    ) {
        let parsed = parse_ratelimit_headers(headers);
        let entry = self
            .states
            .get(key)
            .copied()
            .unwrap_or_default()
            .effective_at(now_ms);
        let mut updated = merge_parsed_headers(entry, parsed, now_ms);
        let wait_ms = parsed.retry_after_ms.unwrap_or(default_backoff_ms.max(100));
        updated.cooldown_until_ms = Some(now_ms.saturating_add(wait_ms));
        self.states.insert(key.clone(), updated);
    }

    /// Records an HTTP `529` upstream overload event: places `key` into cooldown for foreground
    /// traffic and returns `Err(BrokerError::BackgroundShedOn529)` immediately when `role` is
    /// [`WorkloadRole::BackgroundSideQuery`] (`Track B.7` capacity cascade defense).
    pub fn record_http_529(
        &mut self,
        key: &EndpointKey,
        role: &WorkloadRole,
        headers: &[(&str, &str)],
        now_ms: u64,
        default_backoff_ms: u64,
    ) -> Result<(), BrokerError> {
        self.record_http_429(key, headers, now_ms, default_backoff_ms);
        if *role == WorkloadRole::BackgroundSideQuery {
            return Err(BrokerError::BackgroundShedOn529);
        }
        Ok(())
    }

    /// Returns the effective quota state for `key` at `now_ms`.
    #[must_use]
    pub fn quota_state(&self, key: &EndpointKey, now_ms: u64) -> EndpointQuotaState {
        self.states
            .get(key)
            .copied()
            .unwrap_or_default()
            .effective_at(now_ms)
    }

    /// Returns the currently pinned [`EndpointKey`] for an Architect session, if any.
    #[must_use]
    pub fn pinned_endpoint(&self, session_id: &str) -> Option<&EndpointKey> {
        self.architect_pins.get(session_id).map(|(k, _)| k)
    }

    /// Selects an endpoint strictly within `tier`, preserving Architect prompt caches while
    /// `remaining_5h_pct > 0.05` and proactively failing over Zero-History Workers.
    pub fn select_endpoint(
        &mut self,
        pool: &AccountPool,
        tier: Tier,
        role: &WorkloadRole,
        now_ms: u64,
    ) -> Result<RouteDecision, BrokerError> {
        let candidates = pool.endpoints_for_tier(tier);
        if candidates.is_empty() {
            return Err(BrokerError::QuotaExhausted {
                tier: tier.as_str().to_string(),
                retry_after_ms: None,
            });
        }
        match role {
            WorkloadRole::Architect { session_id } => {
                self.route_architect(session_id, &candidates, tier, now_ms)
            }
            WorkloadRole::ZeroHistoryWorker | WorkloadRole::BackgroundSideQuery => {
                self.route_worker(&candidates, tier, now_ms)
            }
        }
    }

    /// Selects an endpoint in `preferred_tier`, cascading down `Tier A -> Tier B -> Tier C` on exhaustion.
    pub fn select_endpoint_with_tier_fallback(
        &mut self,
        pool: &AccountPool,
        preferred_tier: Tier,
        role: &WorkloadRole,
        now_ms: u64,
    ) -> Result<RouteDecision, BrokerError> {
        let mut earliest_retry: Option<u64> = None;
        for &tier in preferred_tier.fallback_chain() {
            match self.select_endpoint(pool, tier, role, now_ms) {
                Ok(decision) => return Ok(decision),
                Err(BrokerError::QuotaExhausted { retry_after_ms, .. }) => {
                    earliest_retry = min_optional_u64(earliest_retry, retry_after_ms);
                }
                Err(other) => return Err(other),
            }
        }
        Err(BrokerError::QuotaExhausted {
            tier: preferred_tier.as_str().to_string(),
            retry_after_ms: earliest_retry,
        })
    }

    fn route_architect(
        &mut self,
        session_id: &str,
        candidates: &[&ProviderEndpoint],
        tier: Tier,
        now_ms: u64,
    ) -> Result<RouteDecision, BrokerError> {
        let prev_pin = self.architect_pins.get(session_id).cloned();
        if let Some((ref pinned_key, _)) = prev_pin
            && let Some(&ep) = candidates.iter().find(|e| &e.key == pinned_key)
        {
            let state = self.quota_state(pinned_key, now_ms);
            if !state.is_hard_exhausted(now_ms)
                && state.remaining_5h_pct > ARCHITECT_CACHE_PIN_MIN_5H_PCT
            {
                return Ok(RouteDecision {
                    endpoint: ep.clone(),
                    maintained_cache_pin: true,
                    proactive_failover: false,
                    previous_family: Some(ep.family),
                    requires_history_sanitization: false,
                    remaining_5h_pct: state.remaining_5h_pct,
                });
            }
        }

        let primary_key = &candidates[0].key;
        let best = self
            .best_architect_candidate(candidates, now_ms)
            .ok_or_else(|| BrokerError::QuotaExhausted {
                tier: tier.as_str().to_string(),
                retry_after_ms: self.earliest_cooldown_wait(candidates, now_ms),
            })?;

        let prev_family = prev_pin.as_ref().map(|(_, fam)| *fam);
        let proactive_failover = prev_pin.is_some() || &best.key != primary_key;
        self.architect_pins
            .insert(session_id.to_string(), (best.key.clone(), best.family));
        let state = self.quota_state(&best.key, now_ms);

        Ok(RouteDecision {
            endpoint: best.clone(),
            maintained_cache_pin: false,
            proactive_failover,
            previous_family: prev_family,
            requires_history_sanitization: prev_family.is_some_and(|f| f != best.family),
            remaining_5h_pct: state.remaining_5h_pct,
        })
    }

    fn best_architect_candidate<'a>(
        &self,
        candidates: &[&'a ProviderEndpoint],
        now_ms: u64,
    ) -> Option<&'a ProviderEndpoint> {
        let mut best: Option<(&'a ProviderEndpoint, f64)> = None;
        for &ep in candidates {
            let st = self.quota_state(&ep.key, now_ms);
            if st.is_hard_exhausted(now_ms) {
                continue;
            }
            let bonus = if st.remaining_5h_pct > ARCHITECT_CACHE_PIN_MIN_5H_PCT {
                1.0
            } else {
                0.0
            };
            let cache_bonus = if ep.supports_prompt_cache { 0.05 } else { 0.0 };
            let score = bonus + st.remaining_5h_pct + cache_bonus;
            if best.is_none_or(|(_, best_score)| score > best_score) {
                best = Some((ep, score));
            }
        }
        best.map(|(ep, _)| ep)
    }

    fn route_worker(
        &mut self,
        candidates: &[&ProviderEndpoint],
        tier: Tier,
        now_ms: u64,
    ) -> Result<RouteDecision, BrokerError> {
        let primary_key = &candidates[0].key;
        let pinned_keys: Vec<&EndpointKey> = self.architect_pins.values().map(|(k, _)| k).collect();

        let mut best: Option<(&ProviderEndpoint, i64, f64)> = None;
        let rr_slot = (self.worker_rr_cursor as usize) % candidates.len();
        self.worker_rr_cursor = self.worker_rr_cursor.wrapping_add(1);

        for (idx, &ep) in candidates.iter().enumerate() {
            let st = self.quota_state(&ep.key, now_ms);
            if st.is_hard_exhausted(now_ms) {
                continue;
            }
            let health_bucket = worker_health_bucket(&st, pinned_keys.contains(&&ep.key));
            let rr_nudge = if idx == rr_slot { 0.001 } else { 0.0 };
            let score = st.remaining_5h_pct + rr_nudge;
            if is_better_worker_choice(health_bucket, score, best) {
                best = Some((ep, health_bucket, score));
            }
        }

        let Some((chosen, _, _)) = best else {
            return Err(BrokerError::QuotaExhausted {
                tier: tier.as_str().to_string(),
                retry_after_ms: self.earliest_cooldown_wait(candidates, now_ms),
            });
        };

        let chosen_state = self.quota_state(&chosen.key, now_ms);
        Ok(RouteDecision {
            endpoint: chosen.clone(),
            maintained_cache_pin: false,
            proactive_failover: &chosen.key != primary_key,
            previous_family: None,
            requires_history_sanitization: false,
            remaining_5h_pct: chosen_state.remaining_5h_pct,
        })
    }

    fn earliest_cooldown_wait(&self, candidates: &[&ProviderEndpoint], now_ms: u64) -> Option<u64> {
        let mut best: Option<u64> = None;
        for &ep in candidates {
            let st = self.quota_state(&ep.key, now_ms);
            if let Some(until) = st.cooldown_until_ms
                && until > now_ms
            {
                best = min_optional_u64(best, Some(until - now_ms));
            } else if let Some(reset) = st.reset_5h_unix_ms
                && reset > now_ms
            {
                best = min_optional_u64(best, Some(reset - now_ms));
            }
        }
        best
    }
}

fn worker_health_bucket(state: &EndpointQuotaState, is_architect_pinned: bool) -> i64 {
    let low_5h = state.remaining_5h_pct <= WORKER_PROACTIVE_SHED_5H_PCT;
    let low_tok = state
        .remaining_tokens
        .is_some_and(|t| t < WORKER_PROACTIVE_MIN_TOKENS);
    let low_req = state.remaining_requests.is_some_and(|r| r <= 1);
    if low_5h || low_tok || low_req {
        return 0;
    }
    if is_architect_pinned && state.remaining_5h_pct < 0.50 {
        return 1;
    }
    2
}

fn is_better_worker_choice(
    bucket: i64,
    score: f64,
    current: Option<(&ProviderEndpoint, i64, f64)>,
) -> bool {
    let Some((_, cur_bucket, cur_score)) = current else {
        return true;
    };
    if bucket != cur_bucket {
        bucket > cur_bucket
    } else {
        score > cur_score
    }
}

fn merge_parsed_headers(
    mut state: EndpointQuotaState,
    parsed: ParsedRateLimitHeaders,
    now_ms: u64,
) -> EndpointQuotaState {
    if let Some(util) = parsed.utilization_5h {
        state.remaining_5h_pct = (1.0 - util).clamp(0.0, 1.0);
    }
    if let Some(reset_ms) = parsed.reset_5h_unix_ms {
        state.reset_5h_unix_ms = Some(reset_ms);
    }
    if let Some(rem_tok) = parsed.remaining_tokens {
        state.remaining_tokens = Some(rem_tok);
    }
    if let Some(rem_req) = parsed.remaining_requests {
        state.remaining_requests = Some(rem_req);
    }
    if let Some(wait_ms) = parsed.retry_after_ms {
        state.cooldown_until_ms = Some(now_ms.saturating_add(wait_ms));
    }
    state
}

fn min_optional_u64(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pool() -> (AccountPool, EndpointKey, EndpointKey, EndpointKey) {
        let mut pool = AccountPool::new();
        let k1 = EndpointKey::new("acct-1", "anthropic", "claude-sonnet-4-5");
        let k2 = EndpointKey::new("acct-2", "openai", "gpt-5-codex");
        let k3 = EndpointKey::new("local", "interlinked-brain", "qwen-2.5-coder-3b");

        pool.register(ProviderEndpoint {
            key: k1.clone(),
            tier: Tier::TierAFrontier,
            family: ModelFamily::Anthropic,
            credential_id: "cred-ant-1".to_string(),
            supports_prompt_cache: true,
            priority: 100,
        });
        pool.register(ProviderEndpoint {
            key: k2.clone(),
            tier: Tier::TierAFrontier,
            family: ModelFamily::OpenAi,
            credential_id: "cred-oai-2".to_string(),
            supports_prompt_cache: true,
            priority: 90,
        });
        pool.register(ProviderEndpoint {
            key: k3.clone(),
            tier: Tier::TierCLocalBrain,
            family: ModelFamily::OpenWeights,
            credential_id: "cred-local".to_string(),
            supports_prompt_cache: false,
            priority: 10,
        });
        (pool, k1, k2, k3)
    }

    #[test]
    fn pins_architect_above_5pct_while_proactively_failing_over_zero_history_workers() {
        let (pool, k1, k2, _k3) = sample_pool();
        let mut ledger = QuotaLedger::new();
        let now = 1_750_000_000_000_u64;
        let arch = WorkloadRole::Architect {
            session_id: "sess-architect-1".to_string(),
        };

        // Initial Architect turn pins onto primary acct-1 (k1)
        let first = ledger
            .select_endpoint(&pool, Tier::TierAFrontier, &arch, now)
            .unwrap();
        assert_eq!(first.endpoint.key, k1);
        assert!(!first.maintained_cache_pin);

        // acct-1 reaches 92% 5h utilization -> remaining_5h_pct = 0.08 (> 0.05 threshold!)
        ledger.update_from_headers(
            &k1,
            &[
                ("anthropic-ratelimit-unified-5h-utilization", "0.92"),
                ("anthropic-ratelimit-unified-5h-reset", "1750003600"),
                ("x-ratelimit-remaining-tokens", "18000"),
                ("x-ratelimit-remaining-requests", "40"),
            ],
            now,
        );

        // Architect MUST stay pinned on k1 to preserve warm 90%-discount prompt cache!
        let second = ledger
            .select_endpoint(&pool, Tier::TierAFrontier, &arch, now + 100)
            .unwrap();
        assert_eq!(second.endpoint.key, k1);
        assert!(second.maintained_cache_pin);
        assert!(!second.requires_history_sanitization);

        // Meanwhile, Zero-History Worker has 0 prompt-cache dependency and k1 is at 8% (< 15% shed threshold):
        // Worker MUST proactively fail over to healthy k2 BEFORE k1 hits HTTP 429!
        let worker_route = ledger
            .select_endpoint(
                &pool,
                Tier::TierAFrontier,
                &WorkloadRole::ZeroHistoryWorker,
                now + 150,
            )
            .unwrap();
        assert_eq!(worker_route.endpoint.key, k2);
        assert!(worker_route.proactive_failover);

        // Now k1 drops to 96% utilization -> remaining_5h_pct = 0.04 (<= 0.05!):
        // Architect unpins from k1, fails over to k2 (OpenAI), and flags cross-model sanitization!
        ledger.update_from_headers(
            &k1,
            &[("anthropic-ratelimit-unified-5h-utilization", "0.96")],
            now + 200,
        );
        let third = ledger
            .select_endpoint(&pool, Tier::TierAFrontier, &arch, now + 250)
            .unwrap();
        assert_eq!(third.endpoint.key, k2);
        assert!(!third.maintained_cache_pin);
        assert!(third.proactive_failover);
        assert!(third.requires_history_sanitization);
        assert_eq!(third.previous_family, Some(ModelFamily::Anthropic));
    }

    #[test]
    fn rolling_5h_reset_and_retry_after_ms_cooldown_cascade_to_fallback_tier() {
        let (pool, k1, k2, k3) = sample_pool();
        let mut ledger = QuotaLedger::new();
        let now = 1_750_000_000_000_u64;

        ledger.record_http_429(
            &k1,
            &[
                ("anthropic-ratelimit-unified-5h-utilization", "1.0"),
                ("anthropic-ratelimit-unified-5h-reset", "1750001800"),
                ("retry-after-ms", "15000"),
            ],
            now,
            5_000,
        );
        ledger.record_http_429(&k2, &[("retry-after", "30")], now, 5_000);

        // TierAFrontier is completely in cooldown, reporting exact 15_000 ms earliest wait
        let err = ledger
            .select_endpoint(
                &pool,
                Tier::TierAFrontier,
                &WorkloadRole::ZeroHistoryWorker,
                now + 1_000,
            )
            .unwrap_err();
        assert_eq!(
            err,
            BrokerError::QuotaExhausted {
                tier: "TierAFrontier".to_string(),
                retry_after_ms: Some(14_000),
            }
        );

        // Tier fallback cascades cleanly to TierCLocalBrain (`interlinked-brain`)
        let fallback = ledger
            .select_endpoint_with_tier_fallback(
                &pool,
                Tier::TierAFrontier,
                &WorkloadRole::ZeroHistoryWorker,
                now + 1_000,
            )
            .unwrap();
        assert_eq!(fallback.endpoint.key, k3);

        // Once the 5h reset epoch passes (1_750_001_800_000), k1 recovers to 100% remaining
        let recovered = ledger.quota_state(&k1, 1_750_001_800_001);
        assert!((recovered.remaining_5h_pct - 1.0).abs() < 1e-9);
        assert!(!recovered.is_hard_exhausted(1_750_001_800_001));
    }
}
