//! Confidence-gated 4-tier model cascade, single-state work-item machine,
//! granular fail-closed kill switches, and exact integer `NanoUsd`/`MicroUsd` accounting.
//!
//! Inspired by AutoCraft's clean-room production discipline:
//! 1. **Exact Integer Accounting:** Zero floating-point arithmetic; sub-microdollar precision
//!    with half-up rounding to microdollars and atomic quote/settle/refund reservations.
//! 2. **Confidence-Gated 4-Tier Cascade:** Local SLM settles immediately at or above threshold
//!    (`0` frontier spend), escalating through `FastFrontier` -> `MidFrontier` -> `TopArbiter`
//!    only on low confidence or inter-tier disagreement.
//! 3. **Single-State Work-Item Machine:** Enforces *"One Question, One Concrete Recommendation"*
//!    for `NeedsAnswer` and explicit unblock conditions for `Waiting`.
//! 4. **Fail-Closed Kill Switches:** Every capability check requires both the global `ENABLED`
//!    bit and every requested capability bit.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::{BitAnd, BitOr};

/// Default confidence threshold (in permille, out of 1000) for settling directly at `LocalSlm`.
pub const DEFAULT_LOCAL_SLM_SETTLE_PERMILLE: u16 = 900;

/// Exact currency amount in nanodollars (`10^-9` USD). Zero floating-point math.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NanoUsd(pub u128);

impl NanoUsd {
    /// Zero nanodollars.
    pub const ZERO: Self = Self(0);

    /// Checked addition returning `None` on `u128` overflow.
    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }

    /// Saturating addition clamping at `u128::MAX`.
    #[must_use]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    /// Rounds nanodollars half-up to microdollars (`(self.0 + 500) / 1000`), clamped to `u64::MAX`.
    #[must_use]
    pub const fn round_half_up_to_micro(self) -> MicroUsd {
        let micros = self.0.saturating_add(500) / 1_000;
        if micros > u64::MAX as u128 {
            MicroUsd(u64::MAX)
        } else {
            MicroUsd(micros as u64)
        }
    }
}

impl fmt::Display for NanoUsd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} nUSD", self.0)
    }
}

/// Exact currency amount in microdollars (`10^-6` USD). Zero floating-point math.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct MicroUsd(pub u64);

impl MicroUsd {
    /// Zero microdollars.
    pub const ZERO: Self = Self(0);

    /// Exact lossless conversion to nanodollars (`self.0 * 1_000`).
    #[must_use]
    pub const fn to_nano(self) -> NanoUsd {
        NanoUsd((self.0 as u128) * 1_000)
    }
}

impl fmt::Display for MicroUsd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} uUSD", self.0)
    }
}

/// Tier in the 4-level confidence-gated evaluation cascade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModelTier {
    LocalSlm,
    FastFrontier,
    MidFrontier,
    TopArbiter,
}

impl fmt::Display for ModelTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::LocalSlm => "LocalSlm",
            Self::FastFrontier => "FastFrontier",
            Self::MidFrontier => "MidFrontier",
            Self::TopArbiter => "TopArbiter",
        };
        f.write_str(name)
    }
}

/// Single tier's classification estimate, confidence (permille), and exact cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierEstimate {
    pub tier: ModelTier,
    pub label: String,
    pub confidence_permille: u16,
    pub cost: NanoUsd,
}

/// Outcome of evaluating the 4-tier confidence-gated cascade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CascadeDecision {
    pub final_label: String,
    pub settled_at: ModelTier,
    pub total_cost: NanoUsd,
    pub escalated_steps: u8,
}

/// Errors returned by cascade evaluation, budget accounting, and work-item validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CascadeError {
    MissingTierEstimate(ModelTier),
    BudgetExceeded {
        requested: NanoUsd,
        available: NanoUsd,
    },
    UnknownReservation(u64),
    InvalidWorkItemState(&'static str),
}

impl fmt::Display for CascadeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTierEstimate(tier) => {
                write!(f, "Missing required tier estimate for {tier}")
            }
            Self::BudgetExceeded {
                requested,
                available,
            } => {
                write!(
                    f,
                    "Budget exceeded: requested {requested}, available {available}"
                )
            }
            Self::UnknownReservation(id) => {
                write!(f, "Unknown budget reservation id {id}")
            }
            Self::InvalidWorkItemState(reason) => {
                write!(f, "Invalid work-item state: {reason}")
            }
        }
    }
}

impl std::error::Error for CascadeError {}

/// Exact integer budget ledger supporting atomic quote reservation, settlement, and refund.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetAccount {
    limit: NanoUsd,
    reserved: NanoUsd,
    spent: NanoUsd,
    next_reservation_id: u64,
    reservations: BTreeMap<u64, NanoUsd>,
}

impl BudgetAccount {
    /// Creates a new budget account with the given hard ceiling.
    #[must_use]
    pub const fn new(limit: NanoUsd) -> Self {
        Self {
            limit,
            reserved: NanoUsd::ZERO,
            spent: NanoUsd::ZERO,
            next_reservation_id: 1,
            reservations: BTreeMap::new(),
        }
    }

    /// Returns the configured budget ceiling.
    #[must_use]
    pub const fn limit(&self) -> NanoUsd {
        self.limit
    }

    /// Returns the sum of all currently active reservations.
    #[must_use]
    pub const fn reserved(&self) -> NanoUsd {
        self.reserved
    }

    /// Returns the cumulative settled spend.
    #[must_use]
    pub const fn spent(&self) -> NanoUsd {
        self.spent
    }

    /// Returns the unallocated budget remaining (`limit - spent - reserved`).
    #[must_use]
    pub const fn remaining(&self) -> NanoUsd {
        let allocated = self.spent.saturating_add(self.reserved);
        NanoUsd(self.limit.0.saturating_sub(allocated.0))
    }

    /// Reserves `quote` against remaining budget, returning a unique reservation id.
    pub fn reserve_quote(&mut self, quote: NanoUsd) -> Result<u64, CascadeError> {
        let available = self.remaining();
        if quote > available {
            return Err(CascadeError::BudgetExceeded {
                requested: quote,
                available,
            });
        }
        let Some(new_reserved) = self.reserved.checked_add(quote) else {
            return Err(CascadeError::BudgetExceeded {
                requested: quote,
                available,
            });
        };
        let id = self.next_reservation_id;
        self.next_reservation_id = id.wrapping_add(1);
        self.reserved = new_reserved;
        self.reservations.insert(id, quote);
        Ok(id)
    }

    /// Settles an active reservation with `actual` spend, releasing any unused quoted amount
    /// or consuming additional remaining headroom if `actual` exceeded the quote within `limit`.
    pub fn settle(&mut self, reservation_id: u64, actual: NanoUsd) -> Result<(), CascadeError> {
        let Some(&quoted) = self.reservations.get(&reservation_id) else {
            return Err(CascadeError::UnknownReservation(reservation_id));
        };
        let reserved_after = NanoUsd(self.reserved.0.saturating_sub(quoted.0));
        let allocated_after = self.spent.saturating_add(reserved_after);
        let available_for_settle = NanoUsd(self.limit.0.saturating_sub(allocated_after.0));
        if actual > available_for_settle {
            return Err(CascadeError::BudgetExceeded {
                requested: actual,
                available: available_for_settle,
            });
        }
        let Some(new_spent) = self.spent.checked_add(actual) else {
            return Err(CascadeError::BudgetExceeded {
                requested: actual,
                available: available_for_settle,
            });
        };
        self.reservations.remove(&reservation_id);
        self.reserved = reserved_after;
        self.spent = new_spent;
        Ok(())
    }

    /// Cancels an active reservation and restores its quoted amount to `remaining()`.
    pub fn refund(&mut self, reservation_id: u64) -> Result<(), CascadeError> {
        let Some(quoted) = self.reservations.remove(&reservation_id) else {
            return Err(CascadeError::UnknownReservation(reservation_id));
        };
        self.reserved = NanoUsd(self.reserved.0.saturating_sub(quoted.0));
        Ok(())
    }
}

/// Evaluates the confidence-gated 4-tier cascade:
/// - Settles at `LocalSlm` (`escalated_steps = 0`) when `local.confidence_permille >= settle_threshold_permille`.
/// - Otherwise consults `FastFrontier`; settles (`escalated_steps = 1`) on agreement with `local`.
/// - On disagreement consults `MidFrontier`; settles (`escalated_steps = 2`) if it matches either `local` or `fast`.
/// - On 3-way disagreement consults `TopArbiter` (`escalated_steps = 3`).
///
/// Sums `total_cost` strictly across consulted tiers.
pub fn evaluate_confidence_cascade(
    local: TierEstimate,
    fast: Option<TierEstimate>,
    mid: Option<TierEstimate>,
    arbiter: Option<TierEstimate>,
    settle_threshold_permille: u16,
) -> Result<CascadeDecision, CascadeError> {
    let mut total_cost = local.cost;
    if local.confidence_permille >= settle_threshold_permille {
        return Ok(CascadeDecision {
            final_label: local.label,
            settled_at: ModelTier::LocalSlm,
            total_cost,
            escalated_steps: 0,
        });
    }

    let fast = fast.ok_or(CascadeError::MissingTierEstimate(ModelTier::FastFrontier))?;
    total_cost = total_cost.saturating_add(fast.cost);
    if fast.label == local.label {
        return Ok(CascadeDecision {
            final_label: fast.label,
            settled_at: ModelTier::FastFrontier,
            total_cost,
            escalated_steps: 1,
        });
    }

    let mid = mid.ok_or(CascadeError::MissingTierEstimate(ModelTier::MidFrontier))?;
    total_cost = total_cost.saturating_add(mid.cost);
    if mid.label == local.label || mid.label == fast.label {
        return Ok(CascadeDecision {
            final_label: mid.label,
            settled_at: ModelTier::MidFrontier,
            total_cost,
            escalated_steps: 2,
        });
    }

    let arbiter = arbiter.ok_or(CascadeError::MissingTierEstimate(ModelTier::TopArbiter))?;
    total_cost = total_cost.saturating_add(arbiter.cost);
    Ok(CascadeDecision {
        final_label: arbiter.label,
        settled_at: ModelTier::TopArbiter,
        total_cost,
        escalated_steps: 3,
    })
}

/// Single-state work-item lifecycle enforcing *"One Question, One Concrete Recommendation"*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkItemState {
    NotStarted,
    Working,
    Waiting {
        unblock_event: String,
    },
    NeedsAnswer {
        question: String,
        recommendation: String,
    },
    OnHold,
    Merged,
    Closed,
}

impl WorkItemState {
    /// Validates state invariants:
    /// - `Waiting` must specify a non-blank `unblock_event`.
    /// - `NeedsAnswer` must specify non-blank `question` and `recommendation`, and at most one `'?'`.
    pub fn validate(&self) -> Result<(), CascadeError> {
        match self {
            Self::Waiting { unblock_event } => {
                if unblock_event.trim().is_empty() {
                    return Err(CascadeError::InvalidWorkItemState(
                        "Waiting state requires a non-blank unblock_event",
                    ));
                }
                Ok(())
            }
            Self::NeedsAnswer {
                question,
                recommendation,
            } => {
                if question.trim().is_empty() {
                    return Err(CascadeError::InvalidWorkItemState(
                        "NeedsAnswer state requires a non-blank question",
                    ));
                }
                if recommendation.trim().is_empty() {
                    return Err(CascadeError::InvalidWorkItemState(
                        "NeedsAnswer state requires a non-blank recommendation",
                    ));
                }
                if question.matches('?').count() > 1 {
                    return Err(CascadeError::InvalidWorkItemState(
                        "NeedsAnswer question must contain at most one '?' (One Question rule)",
                    ));
                }
                Ok(())
            }
            Self::NotStarted | Self::Working | Self::OnHold | Self::Merged | Self::Closed => Ok(()),
        }
    }
}

/// Granular per-capability fail-closed kill-switch bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct KillSwitchMask(pub u32);

impl KillSwitchMask {
    /// All capabilities disabled (fail-closed default).
    pub const NONE: Self = Self(0);
    /// Global master enable switch; required in addition to any capability bit.
    pub const ENABLED: Self = Self(1 << 0);
    /// Permits training/tuning operations.
    pub const TRAIN: Self = Self(1 << 1);
    /// Permits automated code review operations.
    pub const REVIEW: Self = Self(1 << 2);
    /// Permits automated fix generation.
    pub const FIX: Self = Self(1 << 3);
    /// Permits automated merge operations.
    pub const MERGE: Self = Self(1 << 4);
    /// Permits automated main-branch repair operations.
    pub const MAINFIX: Self = Self(1 << 5);

    /// Combines two capability masks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Removes capability bits from `self`.
    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Fail-closed check: returns `true` iff BOTH `ENABLED` and all bits of `cap` are set.
    #[must_use]
    pub const fn is_allowed(self, cap: Self) -> bool {
        let required = Self::ENABLED.0 | cap.0;
        (self.0 & required) == required
    }
}

impl BitOr for KillSwitchMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitAnd for KillSwitchMask {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tier_est(tier: ModelTier, label: &str, conf: u16, cost_nano: u128) -> TierEstimate {
        TierEstimate {
            tier,
            label: label.to_string(),
            confidence_permille: conf,
            cost: NanoUsd(cost_nano),
        }
    }

    #[test]
    fn nano_and_micro_usd_rounding_and_overflow_bounds() {
        assert_eq!(NanoUsd::ZERO.round_half_up_to_micro(), MicroUsd::ZERO);
        assert_eq!(NanoUsd(499).round_half_up_to_micro(), MicroUsd(0));
        assert_eq!(NanoUsd(500).round_half_up_to_micro(), MicroUsd(1));
        assert_eq!(NanoUsd(1_499).round_half_up_to_micro(), MicroUsd(1));
        assert_eq!(NanoUsd(1_500).round_half_up_to_micro(), MicroUsd(2));

        let max_micro = MicroUsd(u64::MAX);
        assert_eq!(max_micro.to_nano().round_half_up_to_micro(), max_micro);
        assert_eq!(NanoUsd(u128::MAX).round_half_up_to_micro(), max_micro);

        assert_eq!(NanoUsd(100).checked_add(NanoUsd(250)), Some(NanoUsd(350)));
        assert_eq!(NanoUsd(u128::MAX).checked_add(NanoUsd(1)), None);
        assert_eq!(
            NanoUsd(u128::MAX).saturating_add(NanoUsd(50)),
            NanoUsd(u128::MAX)
        );
    }

    #[test]
    fn budget_account_reserve_settle_and_refund_lifecycle() -> Result<(), CascadeError> {
        let mut acct = BudgetAccount::new(MicroUsd(10).to_nano()); // 10_000 nUSD
        assert_eq!(acct.remaining(), NanoUsd(10_000));

        let r1 = acct.reserve_quote(NanoUsd(4_000))?;
        let r2 = acct.reserve_quote(NanoUsd(3_500))?;
        assert_eq!(acct.reserved(), NanoUsd(7_500));
        assert_eq!(acct.remaining(), NanoUsd(2_500));

        // Settle r1 below quote: unused 1_500 returns to remaining
        acct.settle(r1, NanoUsd(2_500))?;
        assert_eq!(acct.spent(), NanoUsd(2_500));
        assert_eq!(acct.reserved(), NanoUsd(3_500));
        assert_eq!(acct.remaining(), NanoUsd(4_000));

        // Refund r2 completely restores its 3_500 reservation
        acct.refund(r2)?;
        assert_eq!(acct.reserved(), NanoUsd::ZERO);
        assert_eq!(acct.remaining(), NanoUsd(7_500));
        assert_eq!(acct.limit(), NanoUsd(10_000));
        Ok(())
    }

    #[test]
    fn budget_account_rejects_overruns_and_unknown_ids() -> Result<(), CascadeError> {
        let mut acct = BudgetAccount::new(NanoUsd(1_000));
        let err = acct.reserve_quote(NanoUsd(1_001));
        assert_eq!(
            err,
            Err(CascadeError::BudgetExceeded {
                requested: NanoUsd(1_001),
                available: NanoUsd(1_000),
            })
        );

        let r1 = acct.reserve_quote(NanoUsd(600))?;
        // Overrun beyond total budget fails atomically without losing reservation
        let settle_err = acct.settle(r1, NanoUsd(1_200));
        assert_eq!(
            settle_err,
            Err(CascadeError::BudgetExceeded {
                requested: NanoUsd(1_200),
                available: NanoUsd(1_000),
            })
        );
        assert_eq!(acct.reserved(), NanoUsd(600));

        // Settlement exceeding quote but within limit succeeds
        acct.settle(r1, NanoUsd(800))?;
        assert_eq!(acct.spent(), NanoUsd(800));
        assert_eq!(acct.remaining(), NanoUsd(200));

        // Settling or refunding already-closed / unknown id fails
        assert_eq!(
            acct.settle(r1, NanoUsd(1)),
            Err(CascadeError::UnknownReservation(r1))
        );
        assert_eq!(acct.refund(999), Err(CascadeError::UnknownReservation(999)));
        Ok(())
    }

    #[test]
    fn cascade_settles_at_local_slm_with_zero_frontier_spend() -> Result<(), CascadeError> {
        let decision = evaluate_confidence_cascade(
            tier_est(ModelTier::LocalSlm, "safe", 900, 0),
            Some(tier_est(ModelTier::FastFrontier, "unsafe", 990, 500)),
            None,
            None,
            DEFAULT_LOCAL_SLM_SETTLE_PERMILLE,
        )?;
        assert_eq!(decision.final_label, "safe");
        assert_eq!(decision.settled_at, ModelTier::LocalSlm);
        assert_eq!(decision.total_cost, NanoUsd::ZERO);
        assert_eq!(decision.escalated_steps, 0);
        Ok(())
    }

    #[test]
    fn cascade_settles_at_fast_frontier_on_agreement() -> Result<(), CascadeError> {
        let decision = evaluate_confidence_cascade(
            tier_est(ModelTier::LocalSlm, "bug", 720, 10),
            Some(tier_est(ModelTier::FastFrontier, "bug", 880, 400)),
            Some(tier_est(ModelTier::MidFrontier, "feature", 950, 2_000)),
            None,
            DEFAULT_LOCAL_SLM_SETTLE_PERMILLE,
        )?;
        assert_eq!(decision.final_label, "bug");
        assert_eq!(decision.settled_at, ModelTier::FastFrontier);
        assert_eq!(decision.total_cost, NanoUsd(410));
        assert_eq!(decision.escalated_steps, 1);
        Ok(())
    }

    #[test]
    fn cascade_settles_at_mid_frontier_referee() -> Result<(), CascadeError> {
        // Mid matches fast
        let match_fast = evaluate_confidence_cascade(
            tier_est(ModelTier::LocalSlm, "a", 500, 5),
            Some(tier_est(ModelTier::FastFrontier, "b", 800, 100)),
            Some(tier_est(ModelTier::MidFrontier, "b", 910, 1_000)),
            Some(tier_est(ModelTier::TopArbiter, "c", 990, 9_000)),
            DEFAULT_LOCAL_SLM_SETTLE_PERMILLE,
        )?;
        assert_eq!(match_fast.final_label, "b");
        assert_eq!(match_fast.settled_at, ModelTier::MidFrontier);
        assert_eq!(match_fast.total_cost, NanoUsd(1_105));
        assert_eq!(match_fast.escalated_steps, 2);

        // Mid matches local
        let match_local = evaluate_confidence_cascade(
            tier_est(ModelTier::LocalSlm, "a", 500, 5),
            Some(tier_est(ModelTier::FastFrontier, "b", 800, 100)),
            Some(tier_est(ModelTier::MidFrontier, "a", 910, 1_000)),
            None,
            DEFAULT_LOCAL_SLM_SETTLE_PERMILLE,
        )?;
        assert_eq!(match_local.final_label, "a");
        assert_eq!(match_local.settled_at, ModelTier::MidFrontier);
        assert_eq!(match_local.escalated_steps, 2);
        Ok(())
    }

    #[test]
    fn cascade_escalates_to_top_arbiter_and_errors_on_missing_tiers() -> Result<(), CascadeError> {
        let arbiter_decision = evaluate_confidence_cascade(
            tier_est(ModelTier::LocalSlm, "a", 400, 5),
            Some(tier_est(ModelTier::FastFrontier, "b", 700, 100)),
            Some(tier_est(ModelTier::MidFrontier, "c", 800, 1_000)),
            Some(tier_est(ModelTier::TopArbiter, "d", 980, 10_000)),
            DEFAULT_LOCAL_SLM_SETTLE_PERMILLE,
        )?;
        assert_eq!(arbiter_decision.final_label, "d");
        assert_eq!(arbiter_decision.settled_at, ModelTier::TopArbiter);
        assert_eq!(arbiter_decision.total_cost, NanoUsd(11_105));
        assert_eq!(arbiter_decision.escalated_steps, 3);

        // Missing fast
        let missing_fast = evaluate_confidence_cascade(
            tier_est(ModelTier::LocalSlm, "a", 899, 0),
            None,
            None,
            None,
            DEFAULT_LOCAL_SLM_SETTLE_PERMILLE,
        );
        assert_eq!(
            missing_fast,
            Err(CascadeError::MissingTierEstimate(ModelTier::FastFrontier))
        );

        // Missing mid
        let missing_mid = evaluate_confidence_cascade(
            tier_est(ModelTier::LocalSlm, "a", 500, 0),
            Some(tier_est(ModelTier::FastFrontier, "b", 700, 100)),
            None,
            None,
            DEFAULT_LOCAL_SLM_SETTLE_PERMILLE,
        );
        assert_eq!(
            missing_mid,
            Err(CascadeError::MissingTierEstimate(ModelTier::MidFrontier))
        );

        // Missing arbiter
        let missing_arbiter = evaluate_confidence_cascade(
            tier_est(ModelTier::LocalSlm, "a", 500, 0),
            Some(tier_est(ModelTier::FastFrontier, "b", 700, 100)),
            Some(tier_est(ModelTier::MidFrontier, "c", 800, 1_000)),
            None,
            DEFAULT_LOCAL_SLM_SETTLE_PERMILLE,
        );
        assert_eq!(
            missing_arbiter,
            Err(CascadeError::MissingTierEstimate(ModelTier::TopArbiter))
        );
        Ok(())
    }

    #[test]
    fn work_item_state_validation_enforces_one_question_one_recommendation() {
        assert!(WorkItemState::NotStarted.validate().is_ok());
        assert!(WorkItemState::Working.validate().is_ok());
        assert!(WorkItemState::OnHold.validate().is_ok());
        assert!(WorkItemState::Merged.validate().is_ok());
        assert!(WorkItemState::Closed.validate().is_ok());

        let valid_waiting = WorkItemState::Waiting {
            unblock_event: "CI matrix green".to_string(),
        };
        assert!(valid_waiting.validate().is_ok());

        let blank_waiting = WorkItemState::Waiting {
            unblock_event: "   ".to_string(),
        };
        assert!(matches!(
            blank_waiting.validate(),
            Err(CascadeError::InvalidWorkItemState(_))
        ));

        let valid_answer = WorkItemState::NeedsAnswer {
            question: "Should we retain legacy v1 tokens?".to_string(),
            recommendation: "Drop v1 tokens after the 30-day deprecation window.".to_string(),
        };
        assert!(valid_answer.validate().is_ok());

        let multi_question = WorkItemState::NeedsAnswer {
            question: "Drop v1? Or keep v1?".to_string(),
            recommendation: "Drop v1.".to_string(),
        };
        assert!(matches!(
            multi_question.validate(),
            Err(CascadeError::InvalidWorkItemState(_))
        ));

        let blank_question = WorkItemState::NeedsAnswer {
            question: " \t ".to_string(),
            recommendation: "Proceed with option A.".to_string(),
        };
        assert!(matches!(
            blank_question.validate(),
            Err(CascadeError::InvalidWorkItemState(_))
        ));

        let blank_rec = WorkItemState::NeedsAnswer {
            question: "Proceed with option A?".to_string(),
            recommendation: String::new(),
        };
        assert!(matches!(
            blank_rec.validate(),
            Err(CascadeError::InvalidWorkItemState(_))
        ));
    }

    #[test]
    fn kill_switch_mask_is_fail_closed_and_granular() {
        assert!(!KillSwitchMask::NONE.is_allowed(KillSwitchMask::REVIEW));
        assert!(!KillSwitchMask::NONE.is_allowed(KillSwitchMask::NONE));
        // Capability set without global ENABLED still fails closed
        assert!(!KillSwitchMask::REVIEW.is_allowed(KillSwitchMask::REVIEW));
        assert!(
            !(KillSwitchMask::TRAIN | KillSwitchMask::FIX | KillSwitchMask::MERGE)
                .is_allowed(KillSwitchMask::FIX)
        );

        let mask = KillSwitchMask::ENABLED | KillSwitchMask::REVIEW | KillSwitchMask::FIX;
        assert!(mask.is_allowed(KillSwitchMask::REVIEW));
        assert!(mask.is_allowed(KillSwitchMask::FIX));
        assert!(mask.is_allowed(KillSwitchMask::REVIEW | KillSwitchMask::FIX));
        assert!(!mask.is_allowed(KillSwitchMask::MERGE));
        assert!(!mask.is_allowed(KillSwitchMask::MAINFIX));
        assert!(!mask.is_allowed(KillSwitchMask::REVIEW | KillSwitchMask::MERGE));

        let disabled = mask.without(KillSwitchMask::ENABLED);
        assert!(!disabled.is_allowed(KillSwitchMask::REVIEW));

        let intersected = mask & KillSwitchMask::REVIEW;
        assert_eq!(intersected, KillSwitchMask::REVIEW);
    }

    #[test]
    fn cascade_error_display_messages_are_descriptive() {
        let missing = CascadeError::MissingTierEstimate(ModelTier::MidFrontier);
        assert!(missing.to_string().contains("MidFrontier"));

        let exceeded = CascadeError::BudgetExceeded {
            requested: NanoUsd(500),
            available: NanoUsd(100),
        };
        assert!(exceeded.to_string().contains("500 nUSD"));
        assert!(exceeded.to_string().contains("100 nUSD"));

        let unknown = CascadeError::UnknownReservation(42);
        assert!(unknown.to_string().contains("42"));

        let invalid = CascadeError::InvalidWorkItemState("blank");
        assert!(invalid.to_string().contains("blank"));
    }
}
