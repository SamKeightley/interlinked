//! Crash-containment supervisor, automatic 3-crash blocklist, and BLAKE3-verified
//! bounded exchange regions for Ring-2 out-of-process helpers.

use std::collections::BTreeMap;

use interlinked_crypto::{blake3_hash, ct_eq};

use crate::protocol::{
    HelperError, HelperLimits, HelperRequest, HelperResponse, decode_helper_response_line,
};

/// Number of consecutive helper crashes that triggers automatic blocklisting.
pub const MAX_CONSECUTIVE_CRASHES: u32 = 3;

/// Recorded abnormal termination of an out-of-process helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashRecord {
    pub exit_code: i32,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
struct HelperTrackState {
    consecutive_crashes: u32,
    blocklisted: bool,
    history: Vec<CrashRecord>,
}

/// Tracks consecutive helper crashes and automatically blocklists unstable helpers
/// after [`MAX_CONSECUTIVE_CRASHES`] consecutive failures.
#[derive(Debug, Clone, Default)]
pub struct HelperBlocklist {
    entries: BTreeMap<String, HelperTrackState>,
}

impl HelperBlocklist {
    /// Creates an empty helper blocklist.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `helper_id` is currently blocklisted.
    #[must_use]
    pub fn is_blocklisted(&self, helper_id: &str) -> bool {
        self.entries
            .get(helper_id)
            .is_some_and(|state| state.blocklisted)
    }

    /// Returns the current consecutive crash streak for `helper_id`.
    #[must_use]
    pub fn consecutive_crashes(&self, helper_id: &str) -> u32 {
        self.entries
            .get(helper_id)
            .map_or(0, |state| state.consecutive_crashes)
    }

    /// Records a crash for `helper_id`, returning `true` if the helper is now blocklisted.
    pub fn record_crash(&mut self, helper_id: impl Into<String>, record: CrashRecord) -> bool {
        let state = self.entries.entry(helper_id.into()).or_default();
        state.consecutive_crashes = state.consecutive_crashes.saturating_add(1);
        state.history.push(record);
        if state.consecutive_crashes >= MAX_CONSECUTIVE_CRASHES {
            state.blocklisted = true;
        }
        state.blocklisted
    }

    /// Resets the consecutive crash streak after a healthy helper run.
    ///
    /// Does not clear an active blocklist; an explicit [`Self::reset_operator_override`]
    /// is required to re-enable a blocklisted helper.
    pub fn record_healthy_run(&mut self, helper_id: &str) {
        if let Some(state) = self.entries.get_mut(helper_id)
            && !state.blocklisted
        {
            state.consecutive_crashes = 0;
        }
    }

    /// Explicitly clears the blocklist and consecutive crash counter for `helper_id`,
    /// preserving crash history for auditability. Returns `true` if previously blocklisted.
    pub fn reset_operator_override(&mut self, helper_id: &str) -> bool {
        let Some(state) = self.entries.get_mut(helper_id) else {
            return false;
        };
        let was_blocklisted = state.blocklisted;
        state.blocklisted = false;
        state.consecutive_crashes = 0;
        was_blocklisted
    }

    /// Returns the recorded crash history for `helper_id`.
    #[must_use]
    pub fn crash_history(&self, helper_id: &str) -> &[CrashRecord] {
        self.entries
            .get(helper_id)
            .map_or(&[], |state| state.history.as_slice())
    }
}

/// Bounded in-memory/shared exchange buffer sealed with a BLAKE3 integrity digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeRegion {
    pub id: String,
    pub bytes: Vec<u8>,
    pub blake3: [u8; 32],
}

impl ExchangeRegion {
    /// Creates a new [`ExchangeRegion`] after enforcing `limits.max_exchange_bytes`
    /// and computing its BLAKE3 digest.
    pub fn new_bounded(
        id: impl Into<String>,
        bytes: Vec<u8>,
        limits: &HelperLimits,
    ) -> Result<Self, HelperError> {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(HelperError::InvalidRequest(
                "exchange id must not be empty".to_string(),
            ));
        }
        if bytes.len() > limits.max_exchange_bytes {
            return Err(HelperError::ExchangeLimitExceeded {
                actual: bytes.len(),
                max: limits.max_exchange_bytes,
            });
        }
        let blake3 = blake3_hash(&bytes);
        Ok(Self { id, bytes, blake3 })
    }

    /// Verifies that `self.bytes` matches `self.blake3` in constant time.
    pub fn verify_integrity(&self) -> Result<(), HelperError> {
        let actual = blake3_hash(&self.bytes);
        if !ct_eq(&self.blake3, &actual) {
            return Err(HelperError::ExchangeIntegrityMismatch {
                id: self.id.clone(),
                expected: self.blake3,
                actual,
            });
        }
        Ok(())
    }
}

/// Host-side supervisor validating helper requests, enforcing resource limits and
/// crash blocklists, and checking BLAKE3 integrity on exchange payloads.
#[derive(Debug, Clone, Default)]
pub struct HelperSupervisor {
    limits: HelperLimits,
    blocklist: HelperBlocklist,
    exchanges: BTreeMap<String, ExchangeRegion>,
}

impl HelperSupervisor {
    /// Creates a supervisor with the supplied resource and framing limits.
    #[must_use]
    pub fn new(limits: HelperLimits) -> Self {
        Self {
            limits,
            blocklist: HelperBlocklist::new(),
            exchanges: BTreeMap::new(),
        }
    }

    /// Returns the active [`HelperLimits`].
    #[must_use]
    pub const fn limits(&self) -> &HelperLimits {
        &self.limits
    }

    /// Returns the supervisor's [`HelperBlocklist`].
    #[must_use]
    pub const fn blocklist(&self) -> &HelperBlocklist {
        &self.blocklist
    }

    /// Registers a bounded exchange payload and returns its BLAKE3 digest.
    pub fn register_exchange(
        &mut self,
        id: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Result<[u8; 32], HelperError> {
        let region = ExchangeRegion::new_bounded(id, bytes, &self.limits)?;
        let digest = region.blake3;
        self.exchanges.insert(region.id.clone(), region);
        Ok(digest)
    }

    /// Retrieves a registered [`ExchangeRegion`] by identifier.
    #[must_use]
    pub fn get_exchange(&self, id: &str) -> Option<&ExchangeRegion> {
        self.exchanges.get(id)
    }

    /// Mutably retrieves a registered [`ExchangeRegion`] by identifier.
    pub fn get_exchange_mut(&mut self, id: &str) -> Option<&mut ExchangeRegion> {
        self.exchanges.get_mut(id)
    }

    /// Removes and returns a registered [`ExchangeRegion`].
    pub fn remove_exchange(&mut self, id: &str) -> Option<ExchangeRegion> {
        self.exchanges.remove(id)
    }

    /// Verifies that the named exchange region exists, matches its own BLAKE3 digest,
    /// and (when supplied) matches `expected_blake3`.
    pub fn verify_exchange(
        &self,
        id: &str,
        expected_blake3: Option<[u8; 32]>,
    ) -> Result<&ExchangeRegion, HelperError> {
        let region = self
            .exchanges
            .get(id)
            .ok_or_else(|| HelperError::ExchangeMissing { id: id.to_string() })?;
        region.verify_integrity()?;
        if let Some(expected) = expected_blake3
            && !ct_eq(&expected, &region.blake3)
        {
            return Err(HelperError::ExchangeIntegrityMismatch {
                id: region.id.clone(),
                expected,
                actual: region.blake3,
            });
        }
        Ok(region)
    }

    /// Validates a [`HelperRequest`] against the blocklist, limits, and registered exchange state.
    pub fn validate_request(
        &self,
        helper_id: &str,
        req: &HelperRequest,
    ) -> Result<(), HelperError> {
        if self.blocklist.is_blocklisted(helper_id) {
            return Err(HelperError::HelperBlocklisted {
                helper_id: helper_id.to_string(),
                consecutive_crashes: self.blocklist.consecutive_crashes(helper_id),
            });
        }
        if req.op.trim().is_empty() {
            return Err(HelperError::InvalidRequest(
                "request operation must not be empty".to_string(),
            ));
        }
        if req.exchange_bytes > self.limits.max_exchange_bytes {
            return Err(HelperError::ExchangeLimitExceeded {
                actual: req.exchange_bytes,
                max: self.limits.max_exchange_bytes,
            });
        }
        self.validate_request_exchange(req)
    }

    fn validate_request_exchange(&self, req: &HelperRequest) -> Result<(), HelperError> {
        match &req.exchange_id {
            Some(id) => {
                let region = self.verify_exchange(id, req.exchange_blake3)?;
                if region.bytes.len() != req.exchange_bytes {
                    return Err(HelperError::InvalidRequest(format!(
                        "exchange '{id}' byte count mismatch: request={} region={}",
                        req.exchange_bytes,
                        region.bytes.len()
                    )));
                }
                Ok(())
            }
            None if req.exchange_bytes > 0 || req.exchange_blake3.is_some() => {
                Err(HelperError::InvalidRequest(
                    "exchange metadata supplied without exchange_id".to_string(),
                ))
            }
            None => Ok(()),
        }
    }

    /// Validates a decoded [`HelperResponse`] against its originating [`HelperRequest`].
    pub fn validate_response(
        &self,
        req: &HelperRequest,
        resp: &HelperResponse,
    ) -> Result<(), HelperError> {
        if resp.seq != req.seq {
            return Err(HelperError::MalformedMessage(format!(
                "response seq {} does not match request seq {}",
                resp.seq, req.seq
            )));
        }
        if resp.exchange_bytes > self.limits.max_exchange_bytes {
            return Err(HelperError::ExchangeLimitExceeded {
                actual: resp.exchange_bytes,
                max: self.limits.max_exchange_bytes,
            });
        }
        if resp.ok
            && let (Some(id), Some(expected)) = (&req.exchange_id, resp.exchange_blake3)
        {
            let region = self.verify_exchange(id, Some(expected))?;
            if region.bytes.len() != resp.exchange_bytes {
                return Err(HelperError::InvalidRequest(format!(
                    "response exchange '{id}' byte count mismatch: response={} region={}",
                    resp.exchange_bytes,
                    region.bytes.len()
                )));
            }
        }
        Ok(())
    }

    /// Decodes a helper stdout line using the supervisor's configured `max_stdout_bytes`.
    pub fn decode_response_line(&self, line: &str) -> Result<Option<HelperResponse>, HelperError> {
        decode_helper_response_line(line, self.limits.max_stdout_bytes)
    }

    /// Records a helper crash and returns `true` if the helper is now blocklisted.
    pub fn record_crash(&mut self, helper_id: impl Into<String>, record: CrashRecord) -> bool {
        self.blocklist.record_crash(helper_id, record)
    }

    /// Records a healthy run for `helper_id`, clearing any non-blocklisted crash streak.
    pub fn record_healthy_run(&mut self, helper_id: &str) {
        self.blocklist.record_healthy_run(helper_id);
    }

    /// Applies an explicit operator override to clear a helper's blocklist entry.
    pub fn reset_operator_override(&mut self, helper_id: &str) -> bool {
        self.blocklist.reset_operator_override(helper_id)
    }
}
