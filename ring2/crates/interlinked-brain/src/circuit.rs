//! Fail-closed circuit breaker for the local SLM sidecar client.
//!
//! Tracks consecutive failures and trips open for a bounded cooldown window so
//! stalled or unhealthy local inference servers never block the confidence cascade.

/// Default consecutive failure count required to trip the circuit open.
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 3;

/// Default cooldown window in milliseconds before an open circuit permits a probe.
pub const DEFAULT_COOLDOWN_MS: u64 = 15_000;

/// Current state of a [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open { tripped_at_ms: u64 },
}

/// Consecutive-failure circuit breaker driven by an explicit millisecond clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreaker {
    failure_threshold: u32,
    cooldown_ms: u64,
    consecutive_failures: u32,
    state: CircuitState,
}

impl CircuitBreaker {
    /// Creates a closed circuit breaker with the given failure threshold and cooldown window.
    ///
    /// A `failure_threshold` of `0` is clamped to `1` so at least one failure is required
    /// before tripping open.
    #[must_use]
    pub const fn new(failure_threshold: u32, cooldown_ms: u64) -> Self {
        let threshold = if failure_threshold == 0 {
            1
        } else {
            failure_threshold
        };
        Self {
            failure_threshold: threshold,
            cooldown_ms,
            consecutive_failures: 0,
            state: CircuitState::Closed,
        }
    }

    /// Returns the current [`CircuitState`].
    #[must_use]
    pub const fn state(&self) -> CircuitState {
        self.state
    }

    /// Returns the number of consecutive failures recorded since the last success.
    #[must_use]
    pub const fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Returns the configured consecutive failure threshold.
    #[must_use]
    pub const fn failure_threshold(&self) -> u32 {
        self.failure_threshold
    }

    /// Returns the configured cooldown duration in milliseconds.
    #[must_use]
    pub const fn cooldown_ms(&self) -> u64 {
        self.cooldown_ms
    }

    /// Returns `true` when a request is allowed to execute at `now_ms`.
    ///
    /// Closed circuits always allow requests. Open circuits reject requests until
    /// `now_ms.saturating_sub(tripped_at_ms) >= cooldown_ms`, allowing a half-open probe.
    #[must_use]
    pub const fn allow_request(&self, now_ms: u64) -> bool {
        match self.state {
            CircuitState::Closed => true,
            CircuitState::Open { tripped_at_ms } => {
                now_ms.saturating_sub(tripped_at_ms) >= self.cooldown_ms
            }
        }
    }

    /// Records a successful request, closing the circuit and resetting the failure counter.
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.state = CircuitState::Closed;
    }

    /// Records a failed request at `now_ms`, tripping the circuit open once the threshold is met.
    pub fn record_failure(&mut self, now_ms: u64) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= self.failure_threshold {
            self.state = CircuitState::Open {
                tripped_at_ms: now_ms,
            };
        }
    }
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self::new(DEFAULT_FAILURE_THRESHOLD, DEFAULT_COOLDOWN_MS)
    }
}
