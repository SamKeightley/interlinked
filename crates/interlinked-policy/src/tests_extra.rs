use super::*;

fn cfg_with_level(level: AutonomyLevel) -> RepoConfig {
    RepoConfig {
        level,
        ..RepoConfig::default()
    }
}

#[test]
fn policy_eval_to_json_emits_canonical_schema() {
    let l2 = cfg_with_level(AutonomyLevel::L2Standard);
    let cmd = "echo evil > .claude/settings.json";
    let eval = evaluate_command(&l2, cmd);
    let json = eval.to_json(cmd);

    assert_eq!(json.get("command").and_then(JsonValue::as_str), Some(cmd));
    assert_eq!(
        json.get("decision").and_then(JsonValue::as_str),
        Some("ask")
    );
    assert_eq!(json.get("level").and_then(JsonValue::as_i64), Some(2));
    assert_eq!(
        json.get("profile").and_then(JsonValue::as_str),
        Some("standard")
    );
    assert_eq!(
        json.get("families")
            .and_then(JsonValue::as_array)
            .map(|a| a.len()),
        Some(1)
    );
    assert_eq!(
        json.get("matchedRule").and_then(JsonValue::as_str),
        Some("control-plane-protection")
    );
    assert!(json.get("reason").and_then(JsonValue::as_str).is_some());
    assert_eq!(json.get("homographWarning"), Some(&JsonValue::Null));
    assert_eq!(
        json.get("controlPlaneHit").and_then(JsonValue::as_str),
        Some(".claude/settings.json")
    );
}

#[test]
fn evaluate_command_pr_workflow_alias_and_gh_pr_reads() {
    let mut cfg = cfg_with_level(AutonomyLevel::L2Standard);
    cfg.allow = vec!["pr-workflow".to_string()];
    assert_eq!(
        evaluate_command(&cfg, "git push origin feat").decision,
        Decision::Allow
    );
    assert_eq!(
        evaluate_command(&cfg, "gh pr create --draft").decision,
        Decision::Allow
    );
    assert_eq!(
        evaluate_command(&cfg, "gh pr view 12").decision,
        Decision::Allow
    );

    let mut create_only = cfg_with_level(AutonomyLevel::L2Standard);
    create_only.allow = vec!["gh pr create".to_string()];
    assert_eq!(
        evaluate_command(&create_only, "gh pr view 12").decision,
        Decision::Allow
    );
    assert_eq!(
        evaluate_command(&create_only, "gh pr merge 12").decision,
        Decision::Ask
    );
}

#[test]
fn evaluate_command_keeps_powershell_herestring_as_one_family() {
    let mut cfg = cfg_with_level(AutonomyLevel::L2Standard);
    cfg.allow = vec!["gh pr create".to_string()];
    let cmd = "gh pr create --draft --body @\"\n## What\nline two\n\"@";
    let eval = evaluate_command(&cfg, cmd);
    assert_eq!(eval.decision, Decision::Allow, "{eval:?}");
    assert_eq!(eval.families, vec!["gh pr create".to_string()]);
}
