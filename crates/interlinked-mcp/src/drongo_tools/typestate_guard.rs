//! `[CYB-02 / AGT-03]` Autonomy policy, `SessionTypestate`, and `RefactorLease` write guards
//! for `interlinked_submit_ast_patch`, plus the `interlinked_transition` MCP tool handler.

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::config::RepoConfig;
use interlinked_core::fs_walk::read_utf8_bounded_single_open;
use interlinked_core::json::JsonValue;
use interlinked_core::util::canonicalize_confined;
use interlinked_gates::refactor_bisimulation::RefactorLease;
use interlinked_gates::typestate::{AntiVibeMatrix, SessionPhase, SessionTypestate};
use interlinked_policy::Decision;

use super::{DrongoToolError, MAX_CST_FILE_BYTES, optional_trimmed_str, parse_optional_bool};

/// Enforces `RepoConfig` edit autonomy (`CYB-02`), `SessionTypestate` TDD/Framing/DoomLocked
/// rules (`AGT-03`), and active `RefactorLease` characterization locks before disk persistence.
pub(super) fn enforce_write_policy_and_leases(
    repo_root: &Path,
    rel_path: &str,
    reconstructed: &str,
) -> Result<(), DrongoToolError> {
    let test_globs = enforce_repo_edit_policy(repo_root, rel_path)?;
    let locks_suspended =
        enforce_session_typestate_write(repo_root, rel_path, reconstructed, &test_globs)?;
    if locks_suspended {
        return Ok(());
    }
    enforce_refactor_lease_write(repo_root, rel_path, reconstructed, &test_globs)
}

fn enforce_repo_edit_policy(
    repo_root: &Path,
    rel_path: &str,
) -> Result<Vec<String>, DrongoToolError> {
    match RepoConfig::load_opt(repo_root) {
        Ok(Some(cfg)) => {
            let eval = interlinked_policy::evaluate_edit(&cfg, rel_path);
            if eval.decision != Decision::Allow {
                return Err(DrongoToolError::Execution(format!(
                    "CYB-02 policy guard rejected write to '{rel_path}' (decision={}, rule={}): {}",
                    eval.decision.as_str(),
                    eval.matched_rule,
                    eval.reason
                )));
            }
            Ok(cfg.typestate_test_globs)
        }
        Ok(None) => Ok(Vec::new()),
        Err(err) => Err(DrongoToolError::Execution(format!(
            "CYB-02 policy guard rejected write (malformed repo config, fail-closed): {err}"
        ))),
    }
}

fn enforce_session_typestate_write(
    repo_root: &Path,
    rel_path: &str,
    reconstructed: &str,
    test_globs: &[String],
) -> Result<bool, DrongoToolError> {
    let ts = SessionTypestate::load_from_repo(repo_root).map_err(|err| {
        DrongoToolError::Execution(format!(
            "AGT-03 typestate guard failed loading .agents/.state.json (fail-closed): {err}"
        ))
    })?;
    if ts.phase != SessionPhase::Stateless {
        ts.check_write_permission_with_globs(rel_path, Some(reconstructed), test_globs)
            .map_err(|reason| {
                DrongoToolError::Execution(format!(
                    "AGT-03 typestate guard ({}) rejected write to '{rel_path}': {reason}",
                    ts.phase.as_str()
                ))
            })?;
    }
    Ok(ts.are_locks_suspended())
}

fn enforce_refactor_lease_write(
    repo_root: &Path,
    rel_path: &str,
    reconstructed: &str,
    test_globs: &[String],
) -> Result<(), DrongoToolError> {
    match RefactorLease::load_from_repo(repo_root) {
        Ok(Some(lease)) => lease
            .check_pre_tool_edit_with_globs(rel_path, Some(reconstructed), test_globs)
            .map_err(|reason| {
                DrongoToolError::Execution(format!(
                    "AGT-03 RefactorPure lease rejected write to '{rel_path}': {reason}"
                ))
            }),
        Ok(None) => Ok(()),
        Err(err) => Err(DrongoToolError::Execution(format!(
            "AGT-03 RefactorPure lease failed loading (fail-closed): {err}"
        ))),
    }
}

/// Handler for `interlinked_transition`: safely transitions `.agents/.state.json`
/// [`SessionTypestate`] phases, 4-cell [`AntiVibeMatrix`] fields, exploration candidates,
/// bisection hypotheses, and audited `reset_to_red` locks.
pub fn interlinked_transition(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<JsonValue, DrongoToolError> {
    let Some(args_obj) = args.and_then(JsonValue::as_object) else {
        return Err(DrongoToolError::InvalidParams(
            "Missing arguments object for interlinked_transition.".to_string(),
        ));
    };

    let mut ts = SessionTypestate::load_from_repo(repo_root)
        .map_err(|err| DrongoToolError::Execution(err.to_string()))?;
    let previous_phase = ts.phase.as_str().to_string();

    let mut mutated = apply_session_identity_fields(&mut ts, args);
    if apply_anti_vibe_fields(&mut ts.anti_vibe, args_obj)? {
        mutated = true;
    }
    if apply_pin_tests_field(repo_root, &mut ts, args_obj)? {
        mutated = true;
    }
    if apply_bisection_field(&mut ts, args_obj)? {
        mutated = true;
    }
    if apply_diverge_candidate_field(&mut ts, args)? {
        mutated = true;
    }
    if apply_reset_to_red_field(&mut ts, args)? {
        mutated = true;
    }
    if let Some(target_phase) = optional_trimmed_str(args, "phase") {
        apply_phase_transition(&mut ts, target_phase, args)?;
        mutated = true;
    }

    if !mutated {
        return Err(DrongoToolError::InvalidParams(
            "interlinked_transition requires at least one of: phase, anti_vibe, reset_to_red, diverge_candidate, bisection_hypothesis, or pin_tests."
                .to_string(),
        ));
    }

    if ts.session_id.is_empty() && ts.phase != SessionPhase::Stateless {
        ts.session_id = "mcp-session".to_string();
    }
    ts.save_to_repo(repo_root)
        .map_err(|err| DrongoToolError::Execution(err.to_string()))?;

    Ok(build_transition_response_json(&previous_phase, &ts))
}

fn apply_session_identity_fields(ts: &mut SessionTypestate, args: Option<&JsonValue>) -> bool {
    let mut changed = false;
    if let Some(sid) =
        optional_trimmed_str(args, "session_id").or_else(|| optional_trimmed_str(args, "sessionId"))
    {
        ts.session_id = sid.to_string();
        changed = true;
    }
    if let Some(lid) = optional_trimmed_str(args, "task_lease_id")
        .or_else(|| optional_trimmed_str(args, "taskLeaseId"))
    {
        ts.task_lease_id = lid.to_string();
        changed = true;
    }
    changed
}

fn apply_anti_vibe_fields(
    matrix: &mut AntiVibeMatrix,
    args_obj: &BTreeMap<String, JsonValue>,
) -> Result<bool, DrongoToolError> {
    let Some(val) = args_obj
        .get("anti_vibe")
        .or_else(|| args_obj.get("antiVibe"))
    else {
        return Ok(false);
    };
    let Some(av_obj) = val.as_object() else {
        return Err(DrongoToolError::InvalidParams(
            "Invalid 'anti_vibe': expected JSON object.".to_string(),
        ));
    };

    update_cell_if_present(&mut matrix.pii_class, av_obj, "pii_class", "piiClass")?;
    update_cell_if_present(&mut matrix.residency, av_obj, "residency", "residency")?;
    update_cell_if_present(
        &mut matrix.tenant_rls_binding,
        av_obj,
        "tenant_rls_binding",
        "tenantRlsBinding",
    )?;
    update_cell_if_present(
        &mut matrix.store_compliance_gate,
        av_obj,
        "store_compliance_gate",
        "storeComplianceGate",
    )?;
    Ok(true)
}

fn update_cell_if_present(
    slot: &mut String,
    obj: &BTreeMap<String, JsonValue>,
    snake_key: &str,
    camel_key: &str,
) -> Result<(), DrongoToolError> {
    let Some(val) = obj.get(snake_key).or_else(|| obj.get(camel_key)) else {
        return Ok(());
    };
    let Some(s) = val.as_str() else {
        return Err(DrongoToolError::InvalidParams(format!(
            "Invalid 'anti_vibe.{snake_key}': expected string."
        )));
    };
    *slot = s.trim().to_string();
    Ok(())
}

fn apply_pin_tests_field(
    repo_root: &Path,
    ts: &mut SessionTypestate,
    args_obj: &BTreeMap<String, JsonValue>,
) -> Result<bool, DrongoToolError> {
    let Some(val) = args_obj
        .get("pin_tests")
        .or_else(|| args_obj.get("pinTests"))
    else {
        return Ok(false);
    };
    let Some(arr) = val.as_array() else {
        return Err(DrongoToolError::InvalidParams(
            "Invalid 'pin_tests': expected array of relative test paths.".to_string(),
        ));
    };
    for item in arr {
        let Some(rel) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(DrongoToolError::InvalidParams(
                "Invalid 'pin_tests': entries must be non-empty path strings.".to_string(),
            ));
        };
        let confined = canonicalize_confined(repo_root, Path::new(rel))
            .map_err(|err| DrongoToolError::Execution(err.to_string()))?;
        let content =
            read_utf8_bounded_single_open(&confined, MAX_CST_FILE_BYTES).ok_or_else(|| {
                DrongoToolError::Execution(format!("Unable to read test file '{rel}' to pin."))
            })?;
        let _ = ts.pin_test_digest(rel, &content);
    }
    Ok(true)
}

fn apply_bisection_field(
    ts: &mut SessionTypestate,
    args_obj: &BTreeMap<String, JsonValue>,
) -> Result<bool, DrongoToolError> {
    let Some(val) = args_obj
        .get("bisection_hypothesis")
        .or_else(|| args_obj.get("bisectionHypothesis"))
    else {
        return Ok(false);
    };
    let Some(arr) = val.as_array() else {
        return Err(DrongoToolError::InvalidParams(
            "Invalid 'bisection_hypothesis': expected array of hypothesis strings.".to_string(),
        ));
    };
    let mut lines = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(DrongoToolError::InvalidParams(
                "Invalid 'bisection_hypothesis': elements must be strings.".to_string(),
            ));
        };
        lines.push(s.to_string());
    }
    ts.submit_bisection_hypothesis(&lines)
        .map_err(DrongoToolError::Execution)?;
    Ok(true)
}

fn apply_diverge_candidate_field(
    ts: &mut SessionTypestate,
    args: Option<&JsonValue>,
) -> Result<bool, DrongoToolError> {
    let Some(cand) = optional_trimmed_str(args, "diverge_candidate")
        .or_else(|| optional_trimmed_str(args, "divergeCandidate"))
    else {
        return Ok(false);
    };
    ts.log_diverge_candidate(cand)
        .map_err(DrongoToolError::Execution)?;
    Ok(true)
}

fn apply_reset_to_red_field(
    ts: &mut SessionTypestate,
    args: Option<&JsonValue>,
) -> Result<bool, DrongoToolError> {
    let Some(val) = args.and_then(|a| a.get("reset_to_red").or_else(|| a.get("resetToRed"))) else {
        return Ok(false);
    };
    match val {
        JsonValue::Str(reason) => {
            ts.reset_to_red(reason)
                .map_err(DrongoToolError::Execution)?;
            Ok(true)
        }
        JsonValue::Bool(true) => {
            let reason = optional_trimmed_str(args, "reason").unwrap_or("");
            ts.reset_to_red(reason)
                .map_err(DrongoToolError::Execution)?;
            Ok(true)
        }
        JsonValue::Bool(false) => Ok(false),
        _ => Err(DrongoToolError::InvalidParams(
            "Invalid 'reset_to_red': expected reason string or boolean.".to_string(),
        )),
    }
}

fn apply_phase_transition(
    ts: &mut SessionTypestate,
    target_raw: &str,
    args: Option<&JsonValue>,
) -> Result<(), DrongoToolError> {
    if ts.phase == SessionPhase::DoomLocked {
        return Err(DrongoToolError::Execution(
            "Session is DoomLocked: submit >= 4 non-empty 'bisection_hypothesis' lines to unlock."
                .to_string(),
        ));
    }

    let tag = target_raw.trim().to_ascii_lowercase();
    match tag.as_str() {
        "framing" => transition_into_framing(ts),
        "awaiting-red" | "awaiting_red" => transition_into_awaiting_red(ts, args),
        "awaiting-green" | "awaiting_green" => {
            let red_failed = parse_optional_bool(args, "red_test_failed", false)?;
            ts.transition_to_green(red_failed)
                .map_err(DrongoToolError::Execution)
        }
        "mutation-verify" | "mutation_verify" => {
            let green = parse_optional_bool(args, "all_tests_green", false)?;
            ts.transition_to_mutation_verify(green)
                .map_err(DrongoToolError::Execution)
        }
        "verified" => {
            let mutants = parse_required_nonneg_u32(args, "surviving_mutants")?;
            ts.transition_to_verified(mutants)
                .map_err(DrongoToolError::Execution)
        }
        "diverge" => transition_into_diverge(ts, args),
        "converge" => ts.lock_converge().map_err(DrongoToolError::Execution),
        "refactor-pure" | "refactor_pure" => {
            transition_into_unlocked_phase(ts, SessionPhase::RefactorPure)
        }
        "stateless" => transition_into_unlocked_phase(ts, SessionPhase::Stateless),
        other => Err(DrongoToolError::InvalidParams(format!(
            "Unknown SessionPhase '{other}'."
        ))),
    }
}

fn transition_into_framing(ts: &mut SessionTypestate) -> Result<(), DrongoToolError> {
    if matches!(
        ts.phase,
        SessionPhase::AwaitingGreen | SessionPhase::MutationVerify
    ) {
        return Err(DrongoToolError::Execution(
            "Cannot enter Framing while test digests are locked; pass 'reset_to_red' reason first."
                .to_string(),
        ));
    }
    ts.phase = SessionPhase::Framing;
    Ok(())
}

fn transition_into_awaiting_red(
    ts: &mut SessionTypestate,
    args: Option<&JsonValue>,
) -> Result<(), DrongoToolError> {
    match ts.phase {
        SessionPhase::Framing => {
            let touches = parse_optional_bool(args, "touches_schema_or_routes", true)?;
            ts.leave_framing(touches)
                .map(|_| ())
                .map_err(DrongoToolError::Execution)
        }
        SessionPhase::AwaitingRed => Ok(()),
        SessionPhase::AwaitingGreen | SessionPhase::MutationVerify | SessionPhase::RefactorPure => {
            let reason = optional_trimmed_str(args, "reason").unwrap_or("");
            ts.reset_to_red(reason).map_err(DrongoToolError::Execution)
        }
        _ => {
            ts.phase = SessionPhase::AwaitingRed;
            Ok(())
        }
    }
}

fn transition_into_diverge(
    ts: &mut SessionTypestate,
    args: Option<&JsonValue>,
) -> Result<(), DrongoToolError> {
    if matches!(
        ts.phase,
        SessionPhase::AwaitingGreen | SessionPhase::MutationVerify
    ) {
        return Err(DrongoToolError::Execution(
            "Cannot enter Diverge while test digests are locked; pass 'reset_to_red' reason first."
                .to_string(),
        ));
    }
    let min_c = parse_optional_u8(args, "min_candidates", 0)?;
    ts.enter_diverge(min_c);
    Ok(())
}

fn transition_into_unlocked_phase(
    ts: &mut SessionTypestate,
    next: SessionPhase,
) -> Result<(), DrongoToolError> {
    if matches!(
        ts.phase,
        SessionPhase::AwaitingGreen | SessionPhase::MutationVerify
    ) {
        return Err(DrongoToolError::Execution(format!(
            "Cannot enter '{}' while test digests are locked; pass 'reset_to_red' reason first.",
            next.as_str()
        )));
    }
    if ts.phase == SessionPhase::Framing
        && next == SessionPhase::RefactorPure
        && !ts.anti_vibe.is_complete()
    {
        return Err(DrongoToolError::Execution(
            "Cannot enter RefactorPure from Framing while AntiVibeMatrix is incomplete."
                .to_string(),
        ));
    }
    ts.phase = next;
    Ok(())
}

fn parse_required_nonneg_u32(args: Option<&JsonValue>, key: &str) -> Result<u32, DrongoToolError> {
    let val = args.and_then(|a| a.get(key)).ok_or_else(|| {
        DrongoToolError::InvalidParams(format!(
            "Missing required non-negative integer '{key}' for phase transition."
        ))
    })?;
    val.as_i64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| {
            DrongoToolError::InvalidParams(format!(
                "Invalid '{key}': expected non-negative integer."
            ))
        })
}

fn parse_optional_u8(
    args: Option<&JsonValue>,
    key: &str,
    default: u8,
) -> Result<u8, DrongoToolError> {
    let Some(val) = args.and_then(|a| a.get(key)) else {
        return Ok(default);
    };
    val.as_i64()
        .and_then(|n| u8::try_from(n).ok())
        .ok_or_else(|| {
            DrongoToolError::InvalidParams(format!("Invalid '{key}': expected integer in 0..=255."))
        })
}

fn build_transition_response_json(previous_phase: &str, ts: &SessionTypestate) -> JsonValue {
    let missing: Vec<JsonValue> = ts
        .anti_vibe
        .missing_cells()
        .into_iter()
        .map(|s| JsonValue::Str(s.to_string()))
        .collect();
    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert(
        "previousPhase".to_string(),
        JsonValue::Str(previous_phase.to_string()),
    );
    root.insert(
        "phase".to_string(),
        JsonValue::Str(ts.phase.as_str().to_string()),
    );
    root.insert(
        "antiVibeComplete".to_string(),
        JsonValue::Bool(ts.anti_vibe.is_complete()),
    );
    root.insert(
        "missingAntiVibeCells".to_string(),
        JsonValue::Array(missing),
    );
    root.insert("state".to_string(), ts.to_json());
    JsonValue::Object(root)
}
