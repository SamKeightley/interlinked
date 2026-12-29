//! Closed Curry-Howard `SessionPhase` and `SessionTypestate` automaton.
//!
//! Persists deterministic session typestate leases to `.agents/.state.json`,
//! enforcing the 4-cell Anti-Vibe-Coding matrix during `Framing`, red/green TDD
//! test-digest pinning via SHA-256, `Diverge -> Converge` exploration leases, and
//! `DoomLocked` strike/oscillation circuit-breaking.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::pattern::GlobMatcher;
use interlinked_core::sha256::sha256_hex;
use interlinked_core::util::{atomic_write_lf, canonicalize_confined, ensure_git_exclude};

/// Repository-relative path for persisted `SessionTypestate` JSON.
pub const STATE_REL_PATH: &str = ".agents/.state.json";

/// Default minimum orthogonal candidates required before leaving `Diverge` for `Converge`.
pub const DEFAULT_MIN_DIVERGE_CANDIDATES: u8 = 3;

/// Default consecutive identical error-fingerprint strikes triggering `DoomLocked`.
pub const DEFAULT_DOOM_STRIKE_LIMIT: u8 = 3;

/// Minimum non-empty hypothesis lines required by `submit_bisection_hypothesis`.
pub const MIN_BISECTION_HYPOTHESIS_LINES: usize = 4;

const MAX_SNAPSHOT_HISTORY: usize = 16;

/// Closed Curry-Howard engineering session phase.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SessionPhase {
    #[default]
    Stateless,
    Framing,
    AwaitingRed,
    AwaitingGreen,
    MutationVerify,
    Verified,
    RefactorPure,
    Diverge {
        min_candidates: u8,
        logged_candidates: u8,
    },
    Converge,
    DoomLocked,
}

impl SessionPhase {
    /// Stable lowercase identifier for JSON serialization and telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stateless => "stateless",
            Self::Framing => "framing",
            Self::AwaitingRed => "awaiting-red",
            Self::AwaitingGreen => "awaiting-green",
            Self::MutationVerify => "mutation-verify",
            Self::Verified => "verified",
            Self::RefactorPure => "refactor-pure",
            Self::Diverge { .. } => "diverge",
            Self::Converge => "converge",
            Self::DoomLocked => "doom-locked",
        }
    }

    /// Constructs a `Diverge` phase requiring the default 3 candidates.
    #[must_use]
    pub const fn diverge_default() -> Self {
        Self::Diverge {
            min_candidates: DEFAULT_MIN_DIVERGE_CANDIDATES,
            logged_candidates: 0,
        }
    }

    fn to_json(self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "kind".to_string(),
            JsonValue::Str(self.as_str().to_string()),
        );
        if let Self::Diverge {
            min_candidates,
            logged_candidates,
        } = self
        {
            obj.insert(
                "minCandidates".to_string(),
                JsonValue::Int(i64::from(min_candidates)),
            );
            obj.insert(
                "loggedCandidates".to_string(),
                JsonValue::Int(i64::from(logged_candidates)),
            );
        }
        JsonValue::Object(obj)
    }

    fn from_json(val: &JsonValue) -> Result<Self, CoreError> {
        if let Some(tag) = val.as_str() {
            return parse_simple_phase_tag(tag, DEFAULT_MIN_DIVERGE_CANDIDATES, 0);
        }
        let obj = val
            .as_object()
            .ok_or_else(|| CoreError::InvalidJson("phase must be string or object".to_string()))?;
        let kind = obj
            .get("kind")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| CoreError::InvalidJson("phase object missing 'kind'".to_string()))?;
        let min_c = read_u8_field(obj, "minCandidates", DEFAULT_MIN_DIVERGE_CANDIDATES);
        let logged_c = read_u8_field(obj, "loggedCandidates", 0);
        parse_simple_phase_tag(kind, min_c, logged_c)
    }
}

fn parse_simple_phase_tag(
    tag: &str,
    min_candidates: u8,
    logged_candidates: u8,
) -> Result<SessionPhase, CoreError> {
    match tag.trim().to_ascii_lowercase().as_str() {
        "stateless" => Ok(SessionPhase::Stateless),
        "framing" => Ok(SessionPhase::Framing),
        "awaiting-red" | "awaiting_red" => Ok(SessionPhase::AwaitingRed),
        "awaiting-green" | "awaiting_green" => Ok(SessionPhase::AwaitingGreen),
        "mutation-verify" | "mutation_verify" => Ok(SessionPhase::MutationVerify),
        "verified" => Ok(SessionPhase::Verified),
        "refactor-pure" | "refactor_pure" => Ok(SessionPhase::RefactorPure),
        "diverge" => Ok(SessionPhase::Diverge {
            min_candidates: min_candidates.max(1),
            logged_candidates,
        }),
        "converge" => Ok(SessionPhase::Converge),
        "doom-locked" | "doom_locked" => Ok(SessionPhase::DoomLocked),
        other => Err(CoreError::InvalidJson(format!(
            "unknown SessionPhase '{other}'"
        ))),
    }
}

fn read_u8_field(obj: &BTreeMap<String, JsonValue>, key: &str, default: u8) -> u8 {
    obj.get(key)
        .and_then(JsonValue::as_i64)
        .and_then(|n| u8::try_from(n).ok())
        .unwrap_or(default)
}

/// 4-cell Anti-Vibe-Coding governance matrix required before leaving `Framing`
/// for schema, persistence, or route edits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AntiVibeMatrix {
    pub pii_class: String,
    pub residency: String,
    pub tenant_rls_binding: String,
    pub store_compliance_gate: String,
}

impl AntiVibeMatrix {
    /// Returns `true` when all four governance cells contain non-empty trimmed values.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        !self.pii_class.trim().is_empty()
            && !self.residency.trim().is_empty()
            && !self.tenant_rls_binding.trim().is_empty()
            && !self.store_compliance_gate.trim().is_empty()
    }

    /// Lists the names of any unpopulated governance cells in deterministic order.
    #[must_use]
    pub fn missing_cells(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.pii_class.trim().is_empty() {
            missing.push("pii_class");
        }
        if self.residency.trim().is_empty() {
            missing.push("residency");
        }
        if self.tenant_rls_binding.trim().is_empty() {
            missing.push("tenant_rls_binding");
        }
        if self.store_compliance_gate.trim().is_empty() {
            missing.push("store_compliance_gate");
        }
        missing
    }

    /// Serializes the 4-cell matrix to a deterministic JSON object.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "piiClass".to_string(),
            JsonValue::Str(self.pii_class.clone()),
        );
        map.insert(
            "residency".to_string(),
            JsonValue::Str(self.residency.clone()),
        );
        map.insert(
            "tenantRlsBinding".to_string(),
            JsonValue::Str(self.tenant_rls_binding.clone()),
        );
        map.insert(
            "storeComplianceGate".to_string(),
            JsonValue::Str(self.store_compliance_gate.clone()),
        );
        JsonValue::Object(map)
    }

    /// Deserializes an [`AntiVibeMatrix`] from JSON.
    pub fn from_json(val: &JsonValue) -> Result<Self, CoreError> {
        let obj = val.as_object().ok_or_else(|| {
            CoreError::InvalidJson("antiVibe matrix must be a JSON object".to_string())
        })?;
        Ok(Self {
            pii_class: read_str_field(obj, "piiClass"),
            residency: read_str_field(obj, "residency"),
            tenant_rls_binding: read_str_field(obj, "tenantRlsBinding"),
            store_compliance_gate: read_str_field(obj, "storeComplianceGate"),
        })
    }
}

fn read_str_field(obj: &BTreeMap<String, JsonValue>, key: &str) -> String {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string()
}

/// Session-scoped Curry-Howard typestate automaton persisted at `.agents/.state.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTypestate {
    pub session_id: String,
    pub task_lease_id: String,
    pub phase: SessionPhase,
    pub previous_phase: Option<SessionPhase>,
    pub anti_vibe: AntiVibeMatrix,
    pub pinned_test_digests: BTreeMap<String, String>,
    pub doom_strike_limit: u8,
    pub consecutive_error_strikes: u8,
    pub last_error_fingerprint: Option<u64>,
    pub snapshot_history: Vec<[u8; 32]>,
    pub diverge_candidates: Vec<String>,
    pub last_bisection_hypothesis: Vec<String>,
    pub last_reset_reason: Option<String>,
}

impl Default for SessionTypestate {
    fn default() -> Self {
        Self {
            session_id: String::new(),
            task_lease_id: String::new(),
            phase: SessionPhase::Stateless,
            previous_phase: None,
            anti_vibe: AntiVibeMatrix::default(),
            pinned_test_digests: BTreeMap::new(),
            doom_strike_limit: DEFAULT_DOOM_STRIKE_LIMIT,
            consecutive_error_strikes: 0,
            last_error_fingerprint: None,
            snapshot_history: Vec::new(),
            diverge_candidates: Vec::new(),
            last_bisection_hypothesis: Vec::new(),
            last_reset_reason: None,
        }
    }
}

impl SessionTypestate {
    /// Creates a new session typestate lease starting in `phase`.
    #[must_use]
    pub fn new(
        session_id: impl Into<String>,
        task_lease_id: impl Into<String>,
        phase: SessionPhase,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            task_lease_id: task_lease_id.into(),
            phase,
            ..Self::default()
        }
    }

    /// Pins the SHA-256 hex digest of a test file for `AwaitingGreen` / `RefactorPure` protection.
    pub fn pin_test_digest(&mut self, rel_path: &str, test_content: &str) -> String {
        let norm = normalize_rel_path(rel_path);
        let digest = sha256_hex(test_content.as_bytes());
        if !norm.is_empty() {
            self.pinned_test_digests.insert(norm, digest.clone());
        }
        digest
    }

    /// Leaves `Framing` for `AwaitingRed`, requiring a complete [`AntiVibeMatrix`] when
    /// `touches_schema_or_routes` is `true`.
    pub fn leave_framing(
        &mut self,
        touches_schema_or_routes: bool,
    ) -> Result<SessionPhase, String> {
        if self.phase != SessionPhase::Framing {
            return Err(format!(
                "leave_framing requires Framing phase (currently '{}')",
                self.phase.as_str()
            ));
        }
        if touches_schema_or_routes && !self.anti_vibe.is_complete() {
            return Err(format!(
                "Cannot leave Framing for schema/route edits: AntiVibeMatrix incomplete (missing: {})",
                self.anti_vibe.missing_cells().join(", ")
            ));
        }
        self.phase = SessionPhase::AwaitingRed;
        Ok(self.phase)
    }

    /// Advances from `AwaitingRed` to `AwaitingGreen` once a red test failure has been observed.
    pub fn transition_to_green(&mut self, red_test_failed: bool) -> Result<(), String> {
        if self.phase != SessionPhase::AwaitingRed {
            return Err(format!(
                "transition_to_green requires AwaitingRed phase (currently '{}')",
                self.phase.as_str()
            ));
        }
        if !red_test_failed {
            return Err(
                "AwaitingRed requires a failing test assertion exit before entering AwaitingGreen"
                    .to_string(),
            );
        }
        self.phase = SessionPhase::AwaitingGreen;
        Ok(())
    }

    /// Advances from `AwaitingGreen` to `MutationVerify` once tests pass.
    pub fn transition_to_mutation_verify(&mut self, all_tests_green: bool) -> Result<(), String> {
        if self.phase != SessionPhase::AwaitingGreen {
            return Err(format!(
                "transition_to_mutation_verify requires AwaitingGreen phase (currently '{}')",
                self.phase.as_str()
            ));
        }
        if !all_tests_green {
            return Err("Cannot enter MutationVerify while tests are failing".to_string());
        }
        self.phase = SessionPhase::MutationVerify;
        Ok(())
    }

    /// Advances from `MutationVerify` to `Verified` when zero mutants survive on the diff.
    pub fn transition_to_verified(&mut self, surviving_mutants: u32) -> Result<(), String> {
        if self.phase != SessionPhase::MutationVerify {
            return Err(format!(
                "transition_to_verified requires MutationVerify phase (currently '{}')",
                self.phase.as_str()
            ));
        }
        if surviving_mutants > 0 {
            return Err(format!(
                "MutationVerify failed: {surviving_mutants} surviving mutants remain"
            ));
        }
        self.phase = SessionPhase::Verified;
        Ok(())
    }

    /// Explicitly resets test locks back to `AwaitingRed` with an audited non-empty `reason`.
    pub fn reset_to_red(&mut self, reason: &str) -> Result<(), String> {
        let trimmed = reason.trim();
        if trimmed.is_empty() {
            return Err("reset_to_red requires a non-empty reason".to_string());
        }
        if self.phase == SessionPhase::DoomLocked {
            return Err(
                "Cannot reset_to_red while DoomLocked; submit_bisection_hypothesis first"
                    .to_string(),
            );
        }
        self.pinned_test_digests.clear();
        self.last_reset_reason = Some(trimmed.to_string());
        self.phase = SessionPhase::AwaitingRed;
        Ok(())
    }

    /// Enters a `Diverge` exploration lease suspending LOC/refactor locks until at least
    /// `min_candidates` (defaulting `0` to `3`) orthogonal candidates are logged.
    pub fn enter_diverge(&mut self, min_candidates: u8) {
        let effective_min = if min_candidates == 0 {
            DEFAULT_MIN_DIVERGE_CANDIDATES
        } else {
            min_candidates
        };
        self.diverge_candidates.clear();
        self.phase = SessionPhase::Diverge {
            min_candidates: effective_min,
            logged_candidates: 0,
        };
    }

    /// Logs an exploration candidate during `Diverge` and returns the updated count.
    pub fn log_diverge_candidate(&mut self, candidate_summary: &str) -> Result<u8, String> {
        let trimmed = candidate_summary.trim();
        if trimmed.is_empty() {
            return Err("Diverge candidate summary must not be empty".to_string());
        }
        let SessionPhase::Diverge {
            min_candidates,
            logged_candidates,
        } = self.phase
        else {
            return Err(format!(
                "log_diverge_candidate requires Diverge phase (currently '{}')",
                self.phase.as_str()
            ));
        };
        let next = logged_candidates.saturating_add(1);
        self.diverge_candidates.push(trimmed.to_string());
        self.phase = SessionPhase::Diverge {
            min_candidates,
            logged_candidates: next,
        };
        Ok(next)
    }

    /// Locks transition from `Diverge` into `Converge` once `logged_candidates >= min_candidates`.
    pub fn lock_converge(&mut self) -> Result<(), String> {
        let SessionPhase::Diverge {
            min_candidates,
            logged_candidates,
        } = self.phase
        else {
            return Err(format!(
                "lock_converge requires Diverge phase (currently '{}')",
                self.phase.as_str()
            ));
        };
        if logged_candidates < min_candidates {
            return Err(format!(
                "Cannot lock Converge: logged {logged_candidates} of {min_candidates} required candidates"
            ));
        }
        self.phase = SessionPhase::Converge;
        Ok(())
    }

    /// Returns `true` when LOC and `RefactorPure` locks are suspended under an active `Diverge` lease.
    #[must_use]
    pub const fn are_locks_suspended(&self) -> bool {
        matches!(self.phase, SessionPhase::Diverge { .. })
    }

    /// Unlocks `DoomLocked` when provided at least 4 non-empty fault-bisection hypothesis lines.
    pub fn submit_bisection_hypothesis(
        &mut self,
        lines: &[String],
    ) -> Result<SessionPhase, String> {
        let valid_lines: Vec<String> = lines
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if valid_lines.len() < MIN_BISECTION_HYPOTHESIS_LINES {
            return Err(format!(
                "DoomLocked requires >= {MIN_BISECTION_HYPOTHESIS_LINES} non-empty bisection hypothesis lines (got {})",
                valid_lines.len()
            ));
        }
        self.last_bisection_hypothesis = valid_lines;
        self.consecutive_error_strikes = 0;
        self.last_error_fingerprint = None;
        self.snapshot_history.clear();

        if self.phase == SessionPhase::DoomLocked {
            let restored = match self.previous_phase.take() {
                Some(prev) if prev != SessionPhase::DoomLocked => prev,
                _ => SessionPhase::AwaitingGreen,
            };
            self.phase = restored;
        }
        Ok(self.phase)
    }

    /// Records a compile/test/gate outcome, tripping `DoomLocked` upon `>= 3` consecutive
    /// identical `error_fingerprint` strikes OR an oscillating snapshot cycle (`S_t == S_{t-2}`).
    pub fn record_gate_outcome(
        &mut self,
        passed: bool,
        error_fingerprint: u64,
        snapshot_hash: Option<[u8; 32]>,
    ) {
        let strike_tripped = self.update_error_strikes(passed, error_fingerprint);
        let cycle_tripped = self.update_snapshot_history(snapshot_hash);
        if strike_tripped || cycle_tripped {
            self.trip_doom_lock();
        }
    }

    fn update_error_strikes(&mut self, passed: bool, error_fingerprint: u64) -> bool {
        if passed {
            self.consecutive_error_strikes = 0;
            self.last_error_fingerprint = None;
            return false;
        }
        if self.last_error_fingerprint == Some(error_fingerprint) {
            self.consecutive_error_strikes = self.consecutive_error_strikes.saturating_add(1);
        } else {
            self.last_error_fingerprint = Some(error_fingerprint);
            self.consecutive_error_strikes = 1;
        }
        let limit = self.doom_strike_limit.max(1);
        self.consecutive_error_strikes >= limit
    }

    fn update_snapshot_history(&mut self, snapshot_hash: Option<[u8; 32]>) -> bool {
        let Some(hash) = snapshot_hash else {
            return false;
        };
        if self.snapshot_history.last().copied() == Some(hash) {
            return false;
        }
        self.snapshot_history.push(hash);
        if self.snapshot_history.len() > MAX_SNAPSHOT_HISTORY {
            let excess = self.snapshot_history.len() - MAX_SNAPSHOT_HISTORY;
            self.snapshot_history.drain(0..excess);
        }
        let len = self.snapshot_history.len();
        len >= 3 && self.snapshot_history[len - 1] == self.snapshot_history[len - 3]
    }

    fn trip_doom_lock(&mut self) {
        if self.phase != SessionPhase::DoomLocked {
            self.previous_phase = Some(self.phase);
            self.phase = SessionPhase::DoomLocked;
        }
    }

    /// Evaluates whether writing `rel_path` (with optional `new_content`) is permitted
    /// under the active [`SessionPhase`].
    pub fn check_write_permission(
        &self,
        rel_path: &str,
        new_content: Option<&str>,
    ) -> Result<(), String> {
        self.check_write_permission_with_globs(rel_path, new_content, &[])
    }

    /// Evaluates whether writing `rel_path` (with optional `new_content`) is permitted
    /// under the active [`SessionPhase`], honoring additional repository `test_globs`.
    pub fn check_write_permission_with_globs(
        &self,
        rel_path: &str,
        new_content: Option<&str>,
        test_globs: &[String],
    ) -> Result<(), String> {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return Err("Write rejected: target path must not be empty".to_string());
        }
        match self.phase {
            SessionPhase::Stateless
            | SessionPhase::Verified
            | SessionPhase::Diverge { .. }
            | SessionPhase::Converge => Ok(()),
            SessionPhase::Framing => self.check_framing_write(&norm),
            SessionPhase::AwaitingRed => self.check_awaiting_red_write(&norm, test_globs),
            SessionPhase::AwaitingGreen
            | SessionPhase::MutationVerify
            | SessionPhase::RefactorPure => {
                self.check_locked_test_write(&norm, new_content, test_globs)
            }
            SessionPhase::DoomLocked => self.check_doom_locked_write(&norm),
        }
    }

    fn check_framing_write(&self, norm: &str) -> Result<(), String> {
        if is_doc_or_agents_path(norm) {
            return Ok(());
        }
        if !self.anti_vibe.is_complete() {
            return Err(format!(
                "Framing phase blocks '{norm}': AntiVibeMatrix incomplete (missing: {})",
                self.anti_vibe.missing_cells().join(", ")
            ));
        }
        Ok(())
    }

    fn check_awaiting_red_write(&self, norm: &str, test_globs: &[String]) -> Result<(), String> {
        if matches_test_path_or_globs(norm, test_globs) || norm.starts_with(".agents/") {
            return Ok(());
        }
        Err(format!(
            "AwaitingRed phase blocks implementation file '{norm}': write a failing test under tests/**, *_test.*, or *.spec.* first"
        ))
    }

    fn check_locked_test_write(
        &self,
        norm: &str,
        new_content: Option<&str>,
        test_globs: &[String],
    ) -> Result<(), String> {
        let phase_name = self.phase.as_str();
        if matches_test_path_or_globs(norm, test_globs) {
            return Err(format!(
                "{phase_name} vetoes modification to test file '{norm}' (pinned SHA-256 test digests locked): call reset_to_red(reason) first"
            ));
        }
        self.check_pinned_digest_only(norm, new_content)
    }

    fn check_pinned_digest_only(
        &self,
        norm: &str,
        new_content: Option<&str>,
    ) -> Result<(), String> {
        let Some(expected_digest) = self.pinned_test_digests.get(norm) else {
            return Ok(());
        };
        let phase_name = self.phase.as_str();
        let Some(content) = new_content else {
            return Err(format!(
                "{phase_name} vetoes unverified write to pinned SHA-256 test digest '{norm}': call reset_to_red(reason) first"
            ));
        };
        let actual_digest = sha256_hex(content.as_bytes());
        if actual_digest != *expected_digest {
            return Err(format!(
                "{phase_name} vetoes modification to pinned SHA-256 test digest for '{norm}': call reset_to_red(reason) first"
            ));
        }
        Ok(())
    }

    fn check_doom_locked_write(&self, norm: &str) -> Result<(), String> {
        if is_doc_or_agents_path(norm) {
            return Ok(());
        }
        Err(format!(
            "DoomLocked blocks '{norm}': call submit_bisection_hypothesis with >= {MIN_BISECTION_HYPOTHESIS_LINES} non-empty hypothesis lines"
        ))
    }

    /// Serializes this [`SessionTypestate`] to a deterministic [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "sessionId".to_string(),
            JsonValue::Str(self.session_id.clone()),
        );
        root.insert(
            "taskLeaseId".to_string(),
            JsonValue::Str(self.task_lease_id.clone()),
        );
        root.insert("phase".to_string(), self.phase.to_json());
        root.insert(
            "previousPhase".to_string(),
            self.previous_phase
                .map_or(JsonValue::Null, SessionPhase::to_json),
        );
        root.insert("antiVibe".to_string(), self.anti_vibe.to_json());
        root.insert(
            "pinnedTestDigests".to_string(),
            encode_str_map(&self.pinned_test_digests),
        );
        root.insert(
            "doomStrikeLimit".to_string(),
            JsonValue::Int(i64::from(self.doom_strike_limit)),
        );
        root.insert(
            "consecutiveErrorStrikes".to_string(),
            JsonValue::Int(i64::from(self.consecutive_error_strikes)),
        );
        root.insert(
            "lastErrorFingerprint".to_string(),
            self.last_error_fingerprint
                .map_or(JsonValue::Null, |fp| JsonValue::Str(format!("{fp:016x}"))),
        );
        root.insert(
            "snapshotHistory".to_string(),
            JsonValue::Array(
                self.snapshot_history
                    .iter()
                    .map(|h| JsonValue::Str(encode_hex_32(h)))
                    .collect(),
            ),
        );
        root.insert(
            "divergeCandidates".to_string(),
            encode_str_vec(&self.diverge_candidates),
        );
        root.insert(
            "lastBisectionHypothesis".to_string(),
            encode_str_vec(&self.last_bisection_hypothesis),
        );
        root.insert(
            "lastResetReason".to_string(),
            self.last_reset_reason
                .as_ref()
                .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
        );
        JsonValue::Object(root)
    }

    /// Deserializes a [`SessionTypestate`] from a [`JsonValue`].
    pub fn from_json(val: &JsonValue) -> Result<Self, CoreError> {
        let obj = val.as_object().ok_or_else(|| {
            CoreError::InvalidJson("SessionTypestate root must be a JSON object".to_string())
        })?;
        let phase_val = obj
            .get("phase")
            .ok_or_else(|| CoreError::InvalidJson("missing 'phase' field".to_string()))?;
        let phase = SessionPhase::from_json(phase_val)?;
        let previous_phase = match obj.get("previousPhase") {
            None | Some(JsonValue::Null) => None,
            Some(v) => Some(SessionPhase::from_json(v)?),
        };
        let anti_vibe = match obj.get("antiVibe") {
            None | Some(JsonValue::Null) => AntiVibeMatrix::default(),
            Some(v) => AntiVibeMatrix::from_json(v)?,
        };
        let last_error_fingerprint = decode_opt_u64_hex(obj.get("lastErrorFingerprint"))?;
        let snapshot_history = decode_snapshot_history(obj.get("snapshotHistory"))?;

        Ok(Self {
            session_id: read_str_field(obj, "sessionId"),
            task_lease_id: read_str_field(obj, "taskLeaseId"),
            phase,
            previous_phase,
            anti_vibe,
            pinned_test_digests: decode_str_map(obj.get("pinnedTestDigests"))?,
            doom_strike_limit: read_u8_field(obj, "doomStrikeLimit", DEFAULT_DOOM_STRIKE_LIMIT)
                .max(1),
            consecutive_error_strikes: read_u8_field(obj, "consecutiveErrorStrikes", 0),
            last_error_fingerprint,
            snapshot_history,
            diverge_candidates: decode_str_vec(obj.get("divergeCandidates"))?,
            last_bisection_hypothesis: decode_str_vec(obj.get("lastBisectionHypothesis"))?,
            last_reset_reason: decode_opt_string(obj.get("lastResetReason"))?,
        })
    }

    /// Saves this typestate atomically to `<repo_root>/.agents/.state.json`.
    pub fn save_to_repo(&self, repo_root: &Path) -> Result<(), CoreError> {
        ensure_git_exclude(repo_root, STATE_REL_PATH);
        let dest = canonicalize_confined(repo_root, Path::new(STATE_REL_PATH))?;
        atomic_write_lf(&dest, &self.to_json().to_pretty_string())
    }

    /// Loads `<repo_root>/.agents/.state.json`, returning `SessionTypestate::default()`
    /// if no state file has been written yet and failing closed on malformed JSON.
    pub fn load_from_repo(repo_root: &Path) -> Result<Self, CoreError> {
        let dest = canonicalize_confined(repo_root, Path::new(STATE_REL_PATH))?;
        if !dest.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&dest)?;
        let val = parse_json(&raw)?;
        Self::from_json(&val)
    }
}

/// Normalizes a relative repository path to forward-slash POSIX form without leading `./`.
#[must_use]
pub fn normalize_rel_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut collapsed = String::with_capacity(trimmed.len());
    let mut prev_slash = false;
    for ch in trimmed.chars() {
        let mapped = if ch == '\\' { '/' } else { ch };
        if mapped == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(mapped);
            prev_slash = false;
        }
    }
    let mut slice = collapsed.as_str();
    while let Some(rest) = slice.strip_prefix("./") {
        slice = rest;
    }
    slice.trim_matches('/').to_string()
}

/// Returns `true` for documentation and `.agents/` control-plane paths permitted in `Framing`.
#[must_use]
pub fn is_doc_or_agents_path(rel_path: &str) -> bool {
    let norm = normalize_rel_path(rel_path);
    norm == "AGENTS.md"
        || norm == "docs"
        || norm.starts_with("docs/")
        || norm == ".agents"
        || norm.starts_with(".agents/")
}

/// Returns `true` when `rel_path` matches canonical test globs (`tests/**`, `*_test.*`, `*.spec.*`, `*.test.*`).
#[must_use]
pub fn is_test_path(rel_path: &str) -> bool {
    let norm = normalize_rel_path(rel_path);
    if norm.is_empty() {
        return false;
    }
    if norm.starts_with("tests/") || norm.contains("/tests/") {
        return true;
    }
    let file_name = norm.rsplit('/').next().unwrap_or(norm.as_str());
    let lower = file_name.to_ascii_lowercase();
    if lower.starts_with("test_") || lower.contains(".spec.") || lower.contains(".test.") {
        return true;
    }
    lower
        .rsplit_once('.')
        .is_some_and(|(stem, _)| stem.ends_with("_test"))
}

/// Returns `true` when `rel_path` matches [`is_test_path`] or any custom glob pattern in
/// `test_globs` (such as `tests/**`, `*_spec.rs`, or `e2e/**`).
#[must_use]
pub fn matches_test_path_or_globs(rel_path: &str, test_globs: &[String]) -> bool {
    let norm = normalize_rel_path(rel_path);
    if norm.is_empty() {
        return false;
    }
    if is_test_path(&norm) {
        return true;
    }
    let file_name = norm.rsplit('/').next().unwrap_or(norm.as_str());
    test_globs
        .iter()
        .any(|pat| matches_custom_test_glob(&norm, file_name, pat))
}

fn matches_custom_test_glob(norm: &str, file_name: &str, raw_pat: &str) -> bool {
    let trimmed = raw_pat.trim();
    if trimmed.is_empty() {
        return false;
    }
    let slash_pat = trimmed.replace('\\', "/");
    let stripped = slash_pat.strip_prefix("./").unwrap_or(&slash_pat);
    let effective = if let Some(dir) = stripped.strip_suffix('/') {
        format!("{}/**", dir.trim_matches('/'))
    } else {
        stripped.trim_start_matches('/').to_string()
    };
    if effective.is_empty() {
        return false;
    }
    let Ok(matcher) = GlobMatcher::compile_for_fs(&effective, true) else {
        return false;
    };
    matcher.is_match(norm) || (!effective.contains('/') && matcher.is_match(file_name))
}

fn encode_str_map(map: &BTreeMap<String, String>) -> JsonValue {
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(k.clone(), JsonValue::Str(v.clone()));
    }
    JsonValue::Object(out)
}

fn decode_str_map(val: Option<&JsonValue>) -> Result<BTreeMap<String, String>, CoreError> {
    let Some(v) = val else {
        return Ok(BTreeMap::new());
    };
    let obj = v.as_object().ok_or_else(|| {
        CoreError::InvalidJson("pinnedTestDigests must be a JSON object".to_string())
    })?;
    let mut out = BTreeMap::new();
    for (k, item) in obj {
        let s = item.as_str().ok_or_else(|| {
            CoreError::InvalidJson("pinnedTestDigests values must be strings".to_string())
        })?;
        out.insert(k.clone(), s.to_string());
    }
    Ok(out)
}

fn encode_str_vec(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().cloned().map(JsonValue::Str).collect())
}

fn decode_str_vec(val: Option<&JsonValue>) -> Result<Vec<String>, CoreError> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| CoreError::InvalidJson("expected JSON string array".to_string()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| CoreError::InvalidJson("array element must be string".to_string()))?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn decode_opt_string(val: Option<&JsonValue>) -> Result<Option<String>, CoreError> {
    match val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(CoreError::InvalidJson(
            "expected string or null".to_string(),
        )),
    }
}

fn decode_opt_u64_hex(val: Option<&JsonValue>) -> Result<Option<u64>, CoreError> {
    match val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(hex)) => u64::from_str_radix(hex.trim(), 16)
            .map(Some)
            .map_err(|_| CoreError::InvalidJson(format!("invalid hex u64 '{hex}'"))),
        Some(JsonValue::Int(n)) => u64::try_from(*n)
            .map(Some)
            .map_err(|_| CoreError::InvalidJson("negative error fingerprint".to_string())),
        Some(_) => Err(CoreError::InvalidJson(
            "lastErrorFingerprint must be hex string, int, or null".to_string(),
        )),
    }
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], CoreError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(CoreError::InvalidJson(
            "snapshot hash must be 64 hex chars".to_string(),
        ));
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let off = idx * 2;
        let pair = trimmed.get(off..off + 2).ok_or_else(|| {
            CoreError::InvalidJson("invalid UTF-8 boundary in hex digest".to_string())
        })?;
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| CoreError::InvalidJson(format!("invalid hex byte '{pair}'")))?;
    }
    Ok(out)
}

fn decode_snapshot_history(val: Option<&JsonValue>) -> Result<Vec<[u8; 32]>, CoreError> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| CoreError::InvalidJson("snapshotHistory must be an array".to_string()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let hex = item.as_str().ok_or_else(|| {
            CoreError::InvalidJson("snapshotHistory element must be hex string".to_string())
        })?;
        out.push(decode_hex_32(hex)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_repo(label: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-gates-typestate-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn complete_matrix() -> AntiVibeMatrix {
        AntiVibeMatrix {
            pii_class: "none".to_string(),
            residency: "au-syd".to_string(),
            tenant_rls_binding: "deny-by-default-tenant-id".to_string(),
            store_compliance_gate: "apache-2.0-verified".to_string(),
        }
    }

    #[test]
    fn framing_enforces_four_cell_anti_vibe_matrix() {
        let mut ts = SessionTypestate::new("sess-1", "lease-1", SessionPhase::Framing);
        assert!(!ts.anti_vibe.is_complete());
        assert_eq!(ts.anti_vibe.missing_cells().len(), 4);

        // docs/** and .agents/** are permitted during Framing even while matrix is incomplete
        assert!(ts.check_write_permission("docs/SPEC.md", None).is_ok());
        assert!(
            ts.check_write_permission(".agents/interlinked.toml", None)
                .is_ok()
        );

        // src/** and crates/** are blocked while AntiVibeMatrix is incomplete
        assert!(ts.check_write_permission("src/routes.rs", None).is_err());
        assert!(
            ts.check_write_permission("crates/api/src/schema.rs", None)
                .is_err()
        );
        assert!(ts.leave_framing(true).is_err());

        // Completing all 4 cells unlocks schema/route departure from Framing
        ts.anti_vibe = complete_matrix();
        assert!(ts.anti_vibe.is_complete());
        assert!(ts.check_write_permission("src/routes.rs", None).is_ok());
        assert_eq!(ts.leave_framing(true).unwrap(), SessionPhase::AwaitingRed);
    }

    #[test]
    fn red_green_tdd_pins_test_digests_and_requires_reset_to_red() {
        let mut ts = SessionTypestate::new("sess-2", "lease-2", SessionPhase::AwaitingRed);

        // AwaitingRed permits test paths and blocks implementation paths
        assert!(
            ts.check_write_permission("tests/auth_test.rs", Some("assert!(false);"))
                .is_ok()
        );
        assert!(
            ts.check_write_permission("src/login.spec.ts", Some("expect(1).toBe(2)"))
                .is_ok()
        );
        assert!(
            ts.check_write_permission("crates/auth/src/lib.rs", Some("pub fn ok() {}"))
                .is_err()
        );

        // Cannot transition to green without a failing red test run
        assert!(ts.transition_to_green(false).is_err());

        let pinned_body = "fn test_token() { assert_eq!(issue(), 42); }\n";
        let digest = ts.pin_test_digest("tests/auth_test.rs", pinned_body);
        assert_eq!(digest, sha256_hex(pinned_body.as_bytes()));
        ts.pin_test_digest("fixtures/golden_case.txt", "expected=42\n");
        ts.transition_to_green(true).unwrap();
        assert_eq!(ts.phase, SessionPhase::AwaitingGreen);

        // AwaitingGreen permits implementation writes
        assert!(
            ts.check_write_permission(
                "crates/auth/src/lib.rs",
                Some("pub fn issue() -> i32 { 42 }")
            )
            .is_ok()
        );
        assert!(
            ts.check_write_permission("src/lib.rs", Some("pub fn helper() {}"))
                .is_ok()
        );

        // AwaitingGreen vetoes ANY test file edit and ANY pinned SHA-256 test digest mutation
        assert!(
            ts.check_write_permission(
                "tests/auth_test.rs",
                Some("fn test_token() { assert_eq!(issue(), 0); }")
            )
            .is_err()
        );
        assert!(
            ts.check_write_permission("tests/new_test.rs", None)
                .is_err()
        );
        assert!(
            ts.check_write_permission("fixtures/golden_case.txt", Some("expected=0\n"))
                .is_err()
        );
        assert!(
            ts.check_write_permission("fixtures/golden_case.txt", Some("expected=42\n"))
                .is_ok()
        );

        // Explicit reset_to_red(reason) unlocks test files again and re-locks implementation files
        assert!(ts.reset_to_red("   ").is_err());
        ts.reset_to_red("Need additional negative expiry assertion")
            .unwrap();
        assert_eq!(ts.phase, SessionPhase::AwaitingRed);
        assert!(
            ts.check_write_permission("tests/auth_test.rs", Some("updated test"))
                .is_ok()
        );
        assert!(
            ts.check_write_permission("crates/auth/src/lib.rs", None)
                .is_err()
        );
    }

    #[test]
    fn mutation_verify_and_diverge_to_converge_transitions() {
        let mut ts = SessionTypestate::new("sess-3", "lease-3", SessionPhase::AwaitingGreen);
        assert!(ts.transition_to_mutation_verify(false).is_err());
        ts.transition_to_mutation_verify(true).unwrap();
        assert_eq!(ts.phase, SessionPhase::MutationVerify);
        assert!(ts.check_write_permission("tests/t.rs", None).is_err());

        assert!(ts.transition_to_verified(2).is_err());
        ts.transition_to_verified(0).unwrap();
        assert_eq!(ts.phase, SessionPhase::Verified);

        // Diverge suspends locks and requires >= 3 candidates before lock_converge()
        ts.enter_diverge(0);
        assert!(ts.are_locks_suspended());
        assert_eq!(
            ts.phase,
            SessionPhase::Diverge {
                min_candidates: 3,
                logged_candidates: 0
            }
        );
        assert!(ts.lock_converge().is_err());
        assert_eq!(
            ts.log_diverge_candidate("Option A: ring buffer").unwrap(),
            1
        );
        assert_eq!(ts.log_diverge_candidate("Option B: SoA slab").unwrap(), 2);
        assert!(ts.lock_converge().is_err());
        assert_eq!(
            ts.log_diverge_candidate("Option C: CoW SumTree").unwrap(),
            3
        );
        ts.lock_converge().unwrap();
        assert_eq!(ts.phase, SessionPhase::Converge);
        assert!(!ts.are_locks_suspended());
    }

    #[test]
    fn doom_lock_trips_on_three_identical_error_strikes_and_unlocks_on_four_line_hypothesis() {
        let mut ts = SessionTypestate::new("sess-4", "lease-4", SessionPhase::AwaitingGreen);
        let fp = 0xdead_beef_cafe_f00d_u64;

        ts.record_gate_outcome(false, fp, None);
        assert_eq!(ts.phase, SessionPhase::AwaitingGreen);
        ts.record_gate_outcome(false, fp, None);
        assert_eq!(ts.phase, SessionPhase::AwaitingGreen);
        ts.record_gate_outcome(false, fp, None);
        assert_eq!(ts.phase, SessionPhase::DoomLocked);

        // Blocks src/** and crates/** while DoomLocked
        assert!(ts.check_write_permission("src/lib.rs", None).is_err());
        assert!(
            ts.check_write_permission("crates/core/src/lib.rs", None)
                .is_err()
        );
        assert!(ts.check_write_permission("docs/bisect.md", None).is_ok());

        // Fewer than 4 non-empty lines rejected
        let too_short = vec![
            "1. Observed failure in parser".to_string(),
            "   ".to_string(),
            "2. Suspect off-by-one".to_string(),
            "3. Checked UTF-8 boundary".to_string(),
        ];
        assert!(ts.submit_bisection_hypothesis(&too_short).is_err());
        assert_eq!(ts.phase, SessionPhase::DoomLocked);

        let valid = vec![
            "1. Observed repeated E0502 borrow conflict at cursor.rs:48".to_string(),
            "2. Falsified hypothesis A: lifetime 'a is invariant over &mut T".to_string(),
            "3. Minimized repro via ddmin to split_at_mut index calculation".to_string(),
            "4. Fix: split slice borrow before mutating header metadata".to_string(),
        ];
        let restored = ts.submit_bisection_hypothesis(&valid).unwrap();
        assert_eq!(restored, SessionPhase::AwaitingGreen);
        assert!(ts.check_write_permission("src/lib.rs", None).is_ok());
    }

    #[test]
    fn doom_lock_trips_on_oscillating_snapshot_cycle() {
        let mut ts = SessionTypestate::new("sess-5", "lease-5", SessionPhase::AwaitingGreen);
        let snap_a = [0x11_u8; 32];
        let snap_b = [0x22_u8; 32];

        // Repeated runs on identical passing snapshot must NOT false-trip oscillation
        ts.record_gate_outcome(true, 0, Some(snap_a));
        ts.record_gate_outcome(true, 0, Some(snap_a));
        ts.record_gate_outcome(true, 0, Some(snap_a));
        assert_eq!(ts.phase, SessionPhase::AwaitingGreen);

        // Oscillating S_t == S_{t-2} (A -> B -> A) trips DoomLocked immediately
        ts.record_gate_outcome(false, 101, Some(snap_b));
        assert_eq!(ts.phase, SessionPhase::AwaitingGreen);
        ts.record_gate_outcome(false, 202, Some(snap_a));
        assert_eq!(ts.phase, SessionPhase::DoomLocked);
    }

    #[test]
    fn json_and_repo_persistence_round_trip_losslessly() {
        let dir = temp_repo("persist");

        // Fresh repo without .agents/.state.json loads default Stateless typestate
        let fresh = SessionTypestate::load_from_repo(&dir).unwrap();
        assert_eq!(fresh.phase, SessionPhase::Stateless);

        let mut ts = SessionTypestate::new(
            "sess-persist",
            "lease-99",
            SessionPhase::Diverge {
                min_candidates: 4,
                logged_candidates: 2,
            },
        );
        ts.previous_phase = Some(SessionPhase::RefactorPure);
        ts.anti_vibe = complete_matrix();
        ts.pin_test_digest("tests/smoke.rs", "assert!(true);\n");
        ts.last_error_fingerprint = Some(u64::MAX - 7);
        ts.consecutive_error_strikes = 2;
        ts.snapshot_history.push([0xab_u8; 32]);
        ts.diverge_candidates.push("Candidate 1".to_string());
        ts.diverge_candidates.push("Candidate 2".to_string());
        ts.last_reset_reason = Some("prior reset".to_string());

        ts.save_to_repo(&dir).unwrap();
        assert!(dir.join(STATE_REL_PATH).is_file());

        let loaded = SessionTypestate::load_from_repo(&dir).unwrap();
        assert_eq!(loaded, ts);

        // Corrupt .agents/.state.json must fail closed
        fs::write(dir.join(STATE_REL_PATH), "{not valid json").unwrap();
        assert!(SessionTypestate::load_from_repo(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refactor_pure_blocks_all_test_files_and_permits_implementation_writes() {
        let mut ts = SessionTypestate::new("sess-rp", "lease-rp", SessionPhase::RefactorPure);
        ts.pin_test_digest("fixtures/golden_snapshot.txt", "expected=7\n");

        // Implementation files remain writable during RefactorPure
        assert!(
            ts.check_write_permission("crates/engine/src/lib.rs", Some("pub fn clean() {}"))
                .is_ok()
        );

        // Unpinned AND pinned test paths are blocked unconditionally in RefactorPure
        assert!(
            ts.check_write_permission("tests/unpinned_new_test.rs", Some("assert!(true);"))
                .is_err()
        );
        assert!(
            ts.check_write_permission("src/auth.spec.ts", Some("expect(1).toBe(1)"))
                .is_err()
        );
        assert!(
            ts.check_write_permission("crates/engine/src/parser_test.rs", None)
                .is_err()
        );

        // Non-test pinned fixture digest remains protected against mutation
        assert!(
            ts.check_write_permission("fixtures/golden_snapshot.txt", Some("expected=99\n"))
                .is_err()
        );
        assert!(
            ts.check_write_permission("fixtures/golden_snapshot.txt", Some("expected=7\n"))
                .is_ok()
        );
    }

    #[test]
    fn custom_test_globs_enforced_across_red_green_mutation_and_refactor_pure() {
        let globs = vec![
            "tests/**".to_string(),
            "*_spec.rs".to_string(),
            "e2e/**".to_string(),
        ];

        assert!(matches_test_path_or_globs("tests/smoke.rs", &globs));
        assert!(matches_test_path_or_globs(
            "crates/api/src/login_spec.rs",
            &globs
        ));
        assert!(matches_test_path_or_globs("e2e/checkout/flow.rs", &globs));
        assert!(!matches_test_path_or_globs(
            "crates/api/src/login.rs",
            &globs
        ));

        // AwaitingRed permits custom test_globs and blocks implementation files
        let mut ts = SessionTypestate::new("sess-glob", "lease-glob", SessionPhase::AwaitingRed);
        assert!(
            ts.check_write_permission_with_globs(
                "crates/api/src/login_spec.rs",
                Some("#[test] fn red() {}"),
                &globs,
            )
            .is_ok()
        );
        assert!(
            ts.check_write_permission_with_globs("e2e/checkout/flow.rs", None, &globs)
                .is_ok()
        );
        assert!(
            ts.check_write_permission_with_globs("crates/api/src/login.rs", None, &globs)
                .is_err()
        );

        // AwaitingGreen, MutationVerify, and RefactorPure veto custom test_globs
        for locked_phase in [
            SessionPhase::AwaitingGreen,
            SessionPhase::MutationVerify,
            SessionPhase::RefactorPure,
        ] {
            ts.phase = locked_phase;
            assert!(
                ts.check_write_permission_with_globs("crates/api/src/login_spec.rs", None, &globs)
                    .is_err()
            );
            assert!(
                ts.check_write_permission_with_globs("e2e/checkout/flow.rs", None, &globs)
                    .is_err()
            );
            assert!(
                ts.check_write_permission_with_globs(
                    "crates/api/src/login.rs",
                    Some("pub fn login() {}"),
                    &globs,
                )
                .is_ok()
            );
        }
    }
}
