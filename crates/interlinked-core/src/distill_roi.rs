//! Counterfactual Token-ROI & Shapley lift analyzer over session turn-triples.
//!
//! Evaluates per-card and per-primitive empirical first-pass (`k = 0`) success rates,
//! coalition-damped counterfactual lift against out-of-coalition baseline turns,
//! and attributed prompt token rent to classify rules into actionable lifecycle
//! recommendations (`KeepActive`, `PromoteToStageCGate`, `DemoteZeroLift`, `NeedsMoreSamples`).

use std::collections::{BTreeMap, BTreeSet};

use crate::CoreError;
use crate::json::JsonValue;

pub const BPS_SCALE: u32 = 10_000;
pub const DEFAULT_MIN_SAMPLES: usize = 3;
pub const DEFAULT_PROMOTE_MIN_INVOCATIONS: usize = 5;
pub const DEFAULT_PROMOTE_MIN_LIFT_BPS: i32 = 1_500;
pub const DEFAULT_PROMOTE_MIN_RATE_BPS: u32 = 7_500;

/// Single session turn-triple observation pairing active context items, token rent,
/// and empirical verification outcome (`k = 0` first-pass vs retries to green).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnObservation {
    pub turn_idx: u32,
    pub active_primitives: Vec<String>,
    pub active_cards: Vec<String>,
    pub prompt_tokens_est: usize,
    pub first_pass_ok: bool,
    pub retries_to_green: u32,
}

impl TurnObservation {
    /// Returns `true` iff the turn succeeded cleanly on the first pass (`k = 0` retries).
    #[must_use]
    pub fn is_first_pass_k0(&self) -> bool {
        self.first_pass_ok && self.retries_to_green == 0
    }

    /// Serializes this turn observation to deterministic JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "turnIdx".to_string(),
            JsonValue::Int(i64::from(self.turn_idx)),
        );
        map.insert(
            "activePrimitives".to_string(),
            JsonValue::Array(
                self.active_primitives
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        map.insert(
            "activeCards".to_string(),
            JsonValue::Array(
                self.active_cards
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        map.insert(
            "promptTokensEst".to_string(),
            JsonValue::Int(i64::try_from(self.prompt_tokens_est).unwrap_or(i64::MAX)),
        );
        map.insert(
            "firstPassOk".to_string(),
            JsonValue::Bool(self.first_pass_ok),
        );
        map.insert(
            "retriesToGreen".to_string(),
            JsonValue::Int(i64::from(self.retries_to_green)),
        );
        JsonValue::Object(map)
    }

    /// Parses a [`TurnObservation`] from a JSON object.
    pub fn from_json(val: &JsonValue) -> Result<Self, CoreError> {
        let obj = val.as_object().ok_or_else(|| {
            CoreError::InvalidJson("TurnObservation must be a JSON object".to_string())
        })?;
        let turn_idx = read_u32_field(obj, "turnIdx")?;
        let active_primitives = read_opt_str_list(obj, "activePrimitives")?;
        let active_cards = read_opt_str_list(obj, "activeCards")?;
        let prompt_tokens_est = read_usize_field(obj, "promptTokensEst")?;
        let first_pass_ok = obj
            .get("firstPassOk")
            .and_then(JsonValue::as_bool)
            .ok_or_else(|| CoreError::InvalidJson("missing boolean 'firstPassOk'".to_string()))?;
        let retries_to_green = obj
            .get("retriesToGreen")
            .map_or(Ok(0), |v| parse_nonneg_u32(v, "retriesToGreen"))?;

        Ok(Self {
            turn_idx,
            active_primitives,
            active_cards,
            prompt_tokens_est,
            first_pass_ok,
            retries_to_green,
        })
    }
}

fn read_u32_field(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<u32, CoreError> {
    let val = obj
        .get(key)
        .ok_or_else(|| CoreError::InvalidJson(format!("missing '{key}'")))?;
    parse_nonneg_u32(val, key)
}

fn parse_nonneg_u32(val: &JsonValue, key: &str) -> Result<u32, CoreError> {
    val.as_i64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| CoreError::InvalidJson(format!("invalid u32 for '{key}'")))
}

fn read_usize_field(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<usize, CoreError> {
    let val = obj
        .get(key)
        .ok_or_else(|| CoreError::InvalidJson(format!("missing '{key}'")))?;
    val.as_i64()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| CoreError::InvalidJson(format!("invalid usize for '{key}'")))
}

fn read_opt_str_list(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Vec<String>, CoreError> {
    let Some(val) = obj.get(key) else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| CoreError::InvalidJson(format!("'{key}' must be an array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| CoreError::InvalidJson(format!("'{key}' items must be strings")))?;
        out.push(s.to_string());
    }
    Ok(out)
}

/// Lifecycle tuning action derived from counterfactual Shapley lift and token rent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoiAction {
    KeepActive,
    PromoteToStageCGate,
    DemoteZeroLift,
    NeedsMoreSamples,
}

impl RoiAction {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeepActive => "keep-active",
            Self::PromoteToStageCGate => "promote-to-stage-c-gate",
            Self::DemoteZeroLift => "demote-zero-lift",
            Self::NeedsMoreSamples => "needs-more-samples",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "keep-active" | "keep_active" | "keepactive" => Some(Self::KeepActive),
            "promote-to-stage-c-gate" | "promote_to_stage_c_gate" | "promote" => {
                Some(Self::PromoteToStageCGate)
            }
            "demote-zero-lift" | "demote_zero_lift" | "demote" => Some(Self::DemoteZeroLift),
            "needs-more-samples" | "needs_more_samples" => Some(Self::NeedsMoreSamples),
            _ => None,
        }
    }
}

/// Counterfactual Token-ROI and Shapley lift metrics for a single card or primitive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapleyRoiEntry {
    pub id: String,
    pub invocations: usize,
    pub first_pass_rate_bps: u32,
    pub lift_bps: i32,
    pub token_cost: usize,
    pub recommendation: RoiAction,
}

impl ShapleyRoiEntry {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("id".to_string(), JsonValue::Str(self.id.clone()));
        map.insert(
            "invocations".to_string(),
            JsonValue::Int(i64::try_from(self.invocations).unwrap_or(i64::MAX)),
        );
        map.insert(
            "firstPassRateBps".to_string(),
            JsonValue::Int(i64::from(self.first_pass_rate_bps)),
        );
        map.insert(
            "liftBps".to_string(),
            JsonValue::Int(i64::from(self.lift_bps)),
        );
        map.insert(
            "tokenCost".to_string(),
            JsonValue::Int(i64::try_from(self.token_cost).unwrap_or(i64::MAX)),
        );
        map.insert(
            "recommendation".to_string(),
            JsonValue::Str(self.recommendation.as_str().to_string()),
        );
        JsonValue::Object(map)
    }
}

/// Configurable classification thresholds for [`analyze_turn_roi_with_thresholds`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoiThresholds {
    pub min_samples: usize,
    pub promote_min_invocations: usize,
    pub promote_min_lift_bps: i32,
    pub promote_min_rate_bps: u32,
}

impl Default for RoiThresholds {
    fn default() -> Self {
        Self {
            min_samples: DEFAULT_MIN_SAMPLES,
            promote_min_invocations: DEFAULT_PROMOTE_MIN_INVOCATIONS,
            promote_min_lift_bps: DEFAULT_PROMOTE_MIN_LIFT_BPS,
            promote_min_rate_bps: DEFAULT_PROMOTE_MIN_RATE_BPS,
        }
    }
}

/// Aggregate session ROI report pairing global baseline metrics with ranked entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistillRoiReport {
    pub total_turns: usize,
    pub baseline_first_pass_bps: u32,
    pub total_token_cost: usize,
    pub entries: Vec<ShapleyRoiEntry>,
}

impl DistillRoiReport {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "totalTurns".to_string(),
            JsonValue::Int(i64::try_from(self.total_turns).unwrap_or(i64::MAX)),
        );
        map.insert(
            "baselineFirstPassBps".to_string(),
            JsonValue::Int(i64::from(self.baseline_first_pass_bps)),
        );
        map.insert(
            "totalTokenCost".to_string(),
            JsonValue::Int(i64::try_from(self.total_token_cost).unwrap_or(i64::MAX)),
        );
        map.insert(
            "entries".to_string(),
            JsonValue::Array(self.entries.iter().map(ShapleyRoiEntry::to_json).collect()),
        );
        JsonValue::Object(map)
    }
}

struct NormalizedTurn {
    coalition: BTreeSet<String>,
    k0_ok: bool,
    tokens: usize,
}

#[derive(Default)]
struct ItemAccumulator {
    invocations: usize,
    k0_passes: usize,
    token_cost: usize,
    /// Sum of `(turn_outcome_bps - baseline_bps) / coalition_size` in `i64` micro-bps (`* 1_000`)
    /// for exact integer rounding without floating-point non-determinism.
    shapley_excess_mbps: i64,
}

/// Computes ranked per-card/per-primitive [`ShapleyRoiEntry`] items using default thresholds.
#[must_use]
pub fn compute_shapley_roi(observations: &[TurnObservation]) -> Vec<ShapleyRoiEntry> {
    analyze_turn_roi(observations).entries
}

/// Analyzes `observations` into a full [`DistillRoiReport`] using [`RoiThresholds::default`].
#[must_use]
pub fn analyze_turn_roi(observations: &[TurnObservation]) -> DistillRoiReport {
    analyze_turn_roi_with_thresholds(observations, &RoiThresholds::default())
}

/// Analyzes `observations` into a [`DistillRoiReport`] under explicit `thresholds`.
#[must_use]
pub fn analyze_turn_roi_with_thresholds(
    observations: &[TurnObservation],
    thresholds: &RoiThresholds,
) -> DistillRoiReport {
    let turns = normalize_turns(observations);
    let total_turns = turns.len();
    let total_k0 = turns.iter().filter(|t| t.k0_ok).count();
    let total_token_cost = turns
        .iter()
        .fold(0usize, |acc, t| acc.saturating_add(t.tokens));

    let baseline_first_pass_bps = compute_global_baseline_bps(&turns, total_k0);
    let all_ids = collect_distinct_ids(&turns);
    let mut entries = Vec::with_capacity(all_ids.len());

    for id in all_ids {
        entries.push(evaluate_item_roi(&id, &turns, total_k0, thresholds));
    }

    entries.sort_by(|a, b| {
        b.lift_bps
            .cmp(&a.lift_bps)
            .then_with(|| b.invocations.cmp(&a.invocations))
            .then_with(|| a.id.cmp(&b.id))
    });

    DistillRoiReport {
        total_turns,
        baseline_first_pass_bps,
        total_token_cost,
        entries,
    }
}

fn normalize_turns(observations: &[TurnObservation]) -> Vec<NormalizedTurn> {
    let mut out = Vec::with_capacity(observations.len());
    for obs in observations {
        let mut coalition = BTreeSet::new();
        for raw in obs.active_primitives.iter().chain(obs.active_cards.iter()) {
            let clean = raw.trim();
            if !clean.is_empty() {
                coalition.insert(clean.to_string());
            }
        }
        out.push(NormalizedTurn {
            coalition,
            k0_ok: obs.is_first_pass_k0(),
            tokens: obs.prompt_tokens_est,
        });
    }
    out
}

fn collect_distinct_ids(turns: &[NormalizedTurn]) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for turn in turns {
        for id in &turn.coalition {
            ids.insert(id.clone());
        }
    }
    ids
}

fn compute_global_baseline_bps(turns: &[NormalizedTurn], total_k0: usize) -> u32 {
    let mut unassisted_total = 0usize;
    let mut unassisted_ok = 0usize;
    for turn in turns {
        if turn.coalition.is_empty() {
            unassisted_total += 1;
            if turn.k0_ok {
                unassisted_ok += 1;
            }
        }
    }
    if unassisted_total > 0 {
        ratio_to_bps(unassisted_ok, unassisted_total)
    } else {
        ratio_to_bps(total_k0, turns.len())
    }
}

fn evaluate_item_roi(
    id: &str,
    turns: &[NormalizedTurn],
    total_k0: usize,
    thresholds: &RoiThresholds,
) -> ShapleyRoiEntry {
    let (active_count, active_ok) = count_item_turns(id, turns);
    let absent_count = turns.len().saturating_sub(active_count);
    let absent_ok = total_k0.saturating_sub(active_ok);

    // Counterfactual baseline: empirical first-pass rate across turns where `id` was absent
    // (falling back to global session rate only when `id` was active on 100% of turns).
    let counterfactual_bps = if absent_count > 0 {
        ratio_to_bps(absent_ok, absent_count)
    } else {
        ratio_to_bps(total_k0, turns.len())
    };

    let mut acc = ItemAccumulator::default();
    let baseline_mbps = i64::from(counterfactual_bps) * 1_000;

    for turn in turns {
        if !turn.coalition.contains(id) {
            continue;
        }
        let m = turn.coalition.len().max(1);
        acc.invocations += 1;
        if turn.k0_ok {
            acc.k0_passes += 1;
        }
        acc.token_cost = acc.token_cost.saturating_add(turn.tokens.div_ceil(m));

        let outcome_mbps = if turn.k0_ok {
            i64::from(BPS_SCALE) * 1_000
        } else {
            0
        };
        let m_i64 = i64::try_from(m).unwrap_or(1);
        acc.shapley_excess_mbps += (outcome_mbps - baseline_mbps) / m_i64;
    }

    let first_pass_rate_bps = ratio_to_bps(acc.k0_passes, acc.invocations);
    let inv_i64 = i64::try_from(acc.invocations.max(1)).unwrap_or(1);
    let avg_lift_mbps = acc.shapley_excess_mbps / inv_i64;
    let rounded_lift = round_mbps_to_bps(avg_lift_mbps);

    let recommendation = classify_roi_action(
        acc.invocations,
        first_pass_rate_bps,
        rounded_lift,
        thresholds,
    );

    ShapleyRoiEntry {
        id: id.to_string(),
        invocations: acc.invocations,
        first_pass_rate_bps,
        lift_bps: rounded_lift,
        token_cost: acc.token_cost,
        recommendation,
    }
}

fn count_item_turns(id: &str, turns: &[NormalizedTurn]) -> (usize, usize) {
    let mut count = 0usize;
    let mut ok = 0usize;
    for turn in turns {
        if turn.coalition.contains(id) {
            count += 1;
            if turn.k0_ok {
                ok += 1;
            }
        }
    }
    (count, ok)
}

fn ratio_to_bps(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let num = u128::try_from(numerator).unwrap_or(0);
    let den = u128::try_from(denominator).unwrap_or(1);
    let scaled = (num * u128::from(BPS_SCALE) + (den / 2)) / den;
    u32::try_from(scaled).unwrap_or(BPS_SCALE).min(BPS_SCALE)
}

fn round_mbps_to_bps(mbps: i64) -> i32 {
    let adjusted = if mbps >= 0 { mbps + 500 } else { mbps - 500 };
    let bps = adjusted / 1_000;
    let clamped = bps.clamp(-i64::from(BPS_SCALE), i64::from(BPS_SCALE));
    i32::try_from(clamped).unwrap_or(0)
}

fn classify_roi_action(
    invocations: usize,
    first_pass_rate_bps: u32,
    lift_bps: i32,
    thresholds: &RoiThresholds,
) -> RoiAction {
    if invocations < thresholds.min_samples {
        return RoiAction::NeedsMoreSamples;
    }
    if lift_bps <= 0 {
        return RoiAction::DemoteZeroLift;
    }
    if invocations >= thresholds.promote_min_invocations
        && lift_bps >= thresholds.promote_min_lift_bps
        && first_pass_rate_bps >= thresholds.promote_min_rate_bps
    {
        return RoiAction::PromoteToStageCGate;
    }
    RoiAction::KeepActive
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;

    fn obs(
        turn_idx: u32,
        prims: &[&str],
        cards: &[&str],
        tokens: usize,
        ok: bool,
        retries: u32,
    ) -> TurnObservation {
        TurnObservation {
            turn_idx,
            active_primitives: prims.iter().map(|s| (*s).to_string()).collect(),
            active_cards: cards.iter().map(|s| (*s).to_string()).collect(),
            prompt_tokens_est: tokens,
            first_pass_ok: ok,
            retries_to_green: retries,
        }
    }

    #[test]
    fn empty_and_unassisted_sessions_produce_deterministic_zero_entries() {
        let empty = analyze_turn_roi(&[]);
        assert_eq!(empty.total_turns, 0);
        assert_eq!(empty.baseline_first_pass_bps, 0);
        assert!(empty.entries.is_empty());

        let bare = analyze_turn_roi(&[
            obs(1, &[], &[], 100, true, 0),
            obs(2, &[], &[], 100, false, 2),
        ]);
        assert_eq!(bare.total_turns, 2);
        assert_eq!(bare.baseline_first_pass_bps, 5_000);
        assert_eq!(bare.total_token_cost, 200);
        assert!(bare.entries.is_empty());
    }

    #[test]
    fn classifies_promote_keep_demote_and_needs_more_samples_deterministically() {
        // 4 baseline turns: 1/4 = 2500 bps first-pass k=0
        let mut turns = vec![
            obs(1, &[], &[], 200, true, 0),
            obs(2, &[], &[], 200, false, 1),
            obs(3, &[], &[], 200, false, 2),
            obs(4, &[], &[], 200, false, 3),
        ];

        // 5 invocations of `rust-unwrap-prod`: 5/5 = 10_000 bps -> PromoteToStageCGate
        for i in 5..=9 {
            turns.push(obs(i, &[], &["rust-unwrap-prod"], 120, true, 0));
        }

        // 3 invocations of `LP-verify`: 2/3 = 6_667 bps (< 7_500 promote rate, positive lift) -> KeepActive
        turns.push(obs(10, &["LP-verify"], &[], 90, true, 0));
        turns.push(obs(11, &["LP-verify"], &[], 90, true, 0));
        turns.push(obs(12, &["LP-verify"], &[], 90, false, 1));

        // 3 invocations of `noisy-card`: 0/3 = 0 bps (retries > 0 even when first_pass_ok=true!) -> DemoteZeroLift
        turns.push(obs(13, &[], &["noisy-card"], 150, false, 2));
        turns.push(obs(14, &[], &["noisy-card"], 150, true, 1));
        turns.push(obs(15, &[], &["noisy-card"], 150, false, 1));

        // 2 invocations of `rare-card`: 2/2 (< 3 min_samples) -> NeedsMoreSamples
        turns.push(obs(16, &[], &["rare-card"], 80, true, 0));
        turns.push(obs(17, &[], &["rare-card"], 80, true, 0));

        let report = analyze_turn_roi(&turns);
        assert_eq!(report.total_turns, 17);
        assert_eq!(report.baseline_first_pass_bps, 2_500);

        let by_id: BTreeMap<&str, &ShapleyRoiEntry> =
            report.entries.iter().map(|e| (e.id.as_str(), e)).collect();

        let unwrap_entry = by_id["rust-unwrap-prod"];
        assert_eq!(unwrap_entry.invocations, 5);
        assert_eq!(unwrap_entry.first_pass_rate_bps, 10_000);
        assert!(unwrap_entry.lift_bps >= 5_000);
        assert_eq!(unwrap_entry.token_cost, 600);
        assert_eq!(unwrap_entry.recommendation, RoiAction::PromoteToStageCGate);

        let keep_entry = by_id["LP-verify"];
        assert_eq!(keep_entry.invocations, 3);
        assert_eq!(keep_entry.first_pass_rate_bps, 6_667);
        assert!(keep_entry.lift_bps > 0);
        assert_eq!(keep_entry.recommendation, RoiAction::KeepActive);

        let demote_entry = by_id["noisy-card"];
        assert_eq!(demote_entry.invocations, 3);
        assert_eq!(demote_entry.first_pass_rate_bps, 0);
        assert!(demote_entry.lift_bps < 0);
        assert_eq!(demote_entry.recommendation, RoiAction::DemoteZeroLift);

        let rare_entry = by_id["rare-card"];
        assert_eq!(rare_entry.invocations, 2);
        assert_eq!(rare_entry.recommendation, RoiAction::NeedsMoreSamples);
    }

    #[test]
    fn shapley_coalition_splits_credit_and_token_rent_across_co_occurring_items() {
        let turns = vec![
            obs(1, &[], &[], 100, false, 1),
            obs(2, &[], &[], 100, false, 1),
            // Solo primitive succeeds on its own
            obs(3, &["solo-prim"], &[], 120, true, 0),
            obs(4, &["solo-prim"], &[], 120, true, 0),
            obs(5, &["solo-prim"], &[], 120, true, 0),
            // Trio coalition shares credit 3 ways on each turn
            obs(6, &["co-a", "co-b"], &["co-c"], 300, true, 0),
            obs(7, &["co-a", "co-b"], &["co-c"], 300, true, 0),
            obs(8, &["co-a", "co-b"], &["co-c"], 300, true, 0),
        ];

        let entries = compute_shapley_roi(&turns);
        let by_id: BTreeMap<&str, &ShapleyRoiEntry> =
            entries.iter().map(|e| (e.id.as_str(), e)).collect();

        let solo = by_id["solo-prim"];
        let co_a = by_id["co-a"];
        assert!(
            solo.lift_bps > co_a.lift_bps,
            "solo item ({}) must out-lift 3-way coalition rider ({})",
            solo.lift_bps,
            co_a.lift_bps
        );
        // 300 tokens / 3 coalition members * 3 invocations = 300 attributed tokens each
        assert_eq!(co_a.token_cost, 300);
    }

    #[test]
    fn json_round_trip_and_roi_action_names_are_stable() {
        for action in [
            RoiAction::KeepActive,
            RoiAction::PromoteToStageCGate,
            RoiAction::DemoteZeroLift,
            RoiAction::NeedsMoreSamples,
        ] {
            assert_eq!(RoiAction::from_name(action.as_str()), Some(action));
        }
        assert_eq!(RoiAction::from_name("unknown"), None);

        let sample = obs(7, &["P01"], &["rust-async-lock"], 256, true, 0);
        let serialized = sample.to_json().to_compact_string();
        let reparsed = TurnObservation::from_json(&parse_json(&serialized).unwrap()).unwrap();
        assert_eq!(reparsed, sample);
    }
}
