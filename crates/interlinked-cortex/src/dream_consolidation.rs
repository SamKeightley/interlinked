//! Zero-Waste Memory Mutual Exclusion, Positive-Choice Capture, Temporal Normalization,
//! and Rollback-Safe `--dream` Consolidation Lock (`Track B.11`).
//!
//! Distills four production memory invariants into `interlinked-cortex`:
//! 1. **Mutual Exclusion (`has_memory_writes_since`):** Skips redundant post-turn background
//!    extraction whenever the main turn already persisted a shard rule, ADR, or tombstone.
//! 2. **Balanced Positive-Choice Capture (`ValidatedPattern`):** Captures zero-edit confirmed
//!    `Diverge` choices alongside `DeadEnd` corrections so priors do not drift overly timid.
//! 3. **Temporal Anchor Normalization:** Rewrites relative day terms (`today`, `tomorrow`,
//!    `yesterday`) into explicit ISO UTC dates (`YYYY-MM-DD`) before persisting capsules.
//! 4. **Rollback-Safe Dream Lock:** Gates automatic `--dream` consolidation on `>= 24h` elapsed
//!    and `>= 5` distinct sessions, restoring the previous lock checkpoint if consolidation fails.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use drongo_graph::ShadowCapsule;
use drongo_syntax::SymbolId;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::telemetry_safe::TelemetrySafeStr;
use interlinked_core::util::{acquire_advisory_lock, atomic_write_lf};

use crate::CortexError;
use crate::store::FactKind;

/// Default minimum hours between automatic `--dream` consolidations (`24` hours).
pub const DEFAULT_DREAM_MIN_HOURS: u64 = 24;
/// Default minimum distinct sessions between automatic `--dream` consolidations (`5` sessions).
pub const DEFAULT_DREAM_MIN_SESSIONS: usize = 5;

const MEMORY_PATH_PREFIXES: &[&str] = &[
    ".agents/rules/",
    ".agents/skills/",
    "shards/",
    "docs/decisions/",
    "AGENTS.md",
];

/// Returns `true` if any path written during the current turn already updated repository
/// memory/governance artifacts—signaling background post-turn extraction to skip (`0` waste).
#[must_use]
pub fn has_memory_writes_in_turn(written_paths: &[String]) -> bool {
    written_paths.iter().any(|raw| {
        let norm = raw.trim().replace('\\', "/");
        let clean = norm.strip_prefix("./").unwrap_or(&norm);
        MEMORY_PATH_PREFIXES
            .iter()
            .any(|prefix| clean == *prefix || clean.starts_with(prefix))
            || clean.ends_with("/TOMBSTONES.md")
            || clean.ends_with("/MEMORY.md")
    })
}

/// Normalizes relative day words (`today`, `yesterday`, `tomorrow`) into explicit ISO UTC
/// dates (`YYYY-MM-DD`) anchored at `anchor_unix_secs` so stored capsules stay interpretable.
#[must_use]
pub fn normalize_relative_dates_to_utc(note: &str, anchor_unix_secs: u64) -> String {
    let today_iso = unix_secs_to_ymd(anchor_unix_secs);
    let yesterday_iso = unix_secs_to_ymd(anchor_unix_secs.saturating_sub(86_400));
    let tomorrow_iso = unix_secs_to_ymd(anchor_unix_secs.saturating_add(86_400));

    let mut out = Vec::new();
    for tok in note.split_whitespace() {
        let (core, trail) = split_trailing_punct(tok);
        let mapped = if core.eq_ignore_ascii_case("today") {
            format!("{today_iso}{trail}")
        } else if core.eq_ignore_ascii_case("yesterday") {
            format!("{yesterday_iso}{trail}")
        } else if core.eq_ignore_ascii_case("tomorrow") {
            format!("{tomorrow_iso}{trail}")
        } else {
            tok.to_string()
        };
        out.push(mapped);
    }
    out.join(" ")
}

/// Synthesizes a sanitized [`FactKind::ValidatedPattern`] capsule for a zero-edit human-accepted
/// `Diverge` architectural choice (`r_t = 1` positive reinforcement).
#[must_use]
pub fn build_validated_pattern_capsule(
    symbol_id: SymbolId,
    contract_hash: [u8; 32],
    body_hash: [u8; 32],
    green_root: [u8; 32],
    unix_ms: u64,
    rationale: &str,
) -> (FactKind, ShadowCapsule) {
    let normalized = normalize_relative_dates_to_utc(rationale, unix_ms / 1_000);
    let safe = TelemetrySafeStr::scrub_and_hash(&normalized);
    (
        FactKind::ValidatedPattern,
        ShadowCapsule {
            symbol_id,
            contract_hash,
            bad_body_hash: body_hash,
            green_root,
            unix_ms,
            note: safe.into_inner(),
        },
    )
}

/// Persisted checkpoint state for rollback-safe `--dream` consolidation gating.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DreamCheckpointState {
    pub last_consolidated_ms: u64,
    pub touched_sessions: Vec<String>,
}

impl DreamCheckpointState {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "lastConsolidatedMs".to_string(),
            JsonValue::Int(i64::try_from(self.last_consolidated_ms).unwrap_or(i64::MAX)),
        );
        m.insert(
            "touchedSessions".to_string(),
            JsonValue::Array(
                self.touched_sessions
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, CortexError> {
        let val = parse_json(raw)?;
        let last_ms = val
            .get("lastConsolidatedMs")
            .and_then(JsonValue::as_i64)
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(0);
        let mut sessions = Vec::new();
        if let Some(arr) = val.get("touchedSessions").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(s) = item.as_str()
                    && !s.trim().is_empty()
                    && !sessions.iter().any(|e| e == s)
                {
                    sessions.push(s.to_string());
                }
            }
        }
        Ok(Self {
            last_consolidated_ms: last_ms,
            touched_sessions: sessions,
        })
    }
}

/// Rollback-safe `--dream` consolidation lease.
///
/// Unless [`DreamConsolidationLease::commit`] is called before drop, the previous
/// [`DreamCheckpointState`] is left intact on disk (or restored), preventing aborted
/// dream runs from resetting the 24h / 5-session consolidation clock.
pub struct DreamConsolidationLease {
    state_path: PathBuf,
    previous_state: DreamCheckpointState,
    now_ms: u64,
    committed: bool,
}

impl DreamConsolidationLease {
    /// Records `session_id` and attempts to open a consolidation lease if at least
    /// `min_hours` (`24h`) and `min_sessions` (`5`) have accumulated since `last_consolidated_ms`.
    pub fn try_acquire_if_due(
        cortex_dir: &Path,
        session_id: &str,
        now_ms: u64,
        min_hours: u64,
        min_sessions: usize,
        force: bool,
    ) -> Result<Option<Self>, CortexError> {
        fs::create_dir_all(cortex_dir)?;
        let adv_lock_path = cortex_dir.join(".dream.advisory.lock");
        let _guard = acquire_advisory_lock(&adv_lock_path)?;

        let state_path = cortex_dir.join("dream-checkpoint.json");
        let mut state = fs::read_to_string(&state_path)
            .ok()
            .and_then(|raw| DreamCheckpointState::from_json_str(&raw).ok())
            .unwrap_or_default();

        if !session_id.trim().is_empty() && !state.touched_sessions.iter().any(|s| s == session_id)
        {
            state.touched_sessions.push(session_id.to_string());
            atomic_write_lf(&state_path, &state.to_json().to_pretty_string())?;
        }

        let elapsed_ms = now_ms.saturating_sub(state.last_consolidated_ms);
        let required_ms = min_hours.saturating_mul(3_600_000);
        let is_due =
            force || (elapsed_ms >= required_ms && state.touched_sessions.len() >= min_sessions);
        if !is_due {
            return Ok(None);
        }

        let previous_state = state.clone();
        // Optimistically stamp active timestamp so concurrent callers see the in-flight run;
        // rolled back on Drop if `commit()` is not reached.
        let optimistic = DreamCheckpointState {
            last_consolidated_ms: now_ms,
            touched_sessions: Vec::new(),
        };
        atomic_write_lf(&state_path, &optimistic.to_json().to_pretty_string())?;

        Ok(Some(Self {
            state_path,
            previous_state,
            now_ms,
            committed: false,
        }))
    }

    /// Permanently commits the completed `--dream` consolidation timestamp.
    pub fn commit(mut self) -> Result<(), CortexError> {
        let final_state = DreamCheckpointState {
            last_consolidated_ms: self.now_ms,
            touched_sessions: Vec::new(),
        };
        atomic_write_lf(&self.state_path, &final_state.to_json().to_pretty_string())?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for DreamConsolidationLease {
    fn drop(&mut self) {
        if !self.committed {
            let _ = atomic_write_lf(
                &self.state_path,
                &self.previous_state.to_json().to_pretty_string(),
            );
        }
    }
}

fn split_trailing_punct(tok: &str) -> (&str, &str) {
    let trimmed = tok.trim_end_matches(['.', ',', ';', ':', '!', '?']);
    let trail = &tok[trimmed.len()..];
    (trimmed, trail)
}

/// Howard Hinnant civil-from-days algorithm converting Unix epoch seconds to `YYYY-MM-DD`.
fn unix_secs_to_ymd(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutual_exclusion_and_relative_date_normalization_work() {
        assert!(has_memory_writes_in_turn(&[
            "src/lib.rs".into(),
            "docs/decisions/0002-auth.md".into()
        ]));
        assert!(!has_memory_writes_in_turn(&["src/lib.rs".into()]));

        // 2026-03-05 00:00:00 UTC = 1772668800
        let norm =
            normalize_relative_dates_to_utc("Freeze starts tomorrow, not today.", 1_772_668_800);
        assert_eq!(norm, "Freeze starts 2026-03-06, not 2026-03-05.");
    }

    #[test]
    fn dream_lease_enforces_24h_5_sessions_and_rolls_back_on_abort() {
        let dir = std::env::temp_dir().join(format!("il-dream-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let t0 = 1_000_000_000_u64;
        for i in 1..=4 {
            let lease = DreamConsolidationLease::try_acquire_if_due(
                &dir,
                &format!("s{i}"),
                t0 + 90_000_000,
                24,
                5,
                false,
            )
            .unwrap();
            assert!(lease.is_none(), "should require 5 sessions");
        }

        // 5th session + >= 24h acquires lease; dropping without commit() rolls back!
        {
            let lease = DreamConsolidationLease::try_acquire_if_due(
                &dir,
                "s5",
                t0 + 90_000_000,
                24,
                5,
                false,
            )
            .unwrap();
            assert!(lease.is_some());
            // Dropped here without commit!
        }

        // Because previous run rolled back, retry immediately succeeds and commits
        let retry =
            DreamConsolidationLease::try_acquire_if_due(&dir, "s5", t0 + 90_000_001, 24, 5, false)
                .unwrap()
                .expect("rollback should preserve 5 accumulated sessions");
        retry.commit().unwrap();

        // Subsequent immediate check is not due
        let after =
            DreamConsolidationLease::try_acquire_if_due(&dir, "s6", t0 + 90_000_002, 24, 5, false)
                .unwrap();
        assert!(after.is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
