#![forbid(unsafe_code)]
//! `interlinked plan` — Deterministic Tier-1/2/3 harness task planner backed by
//! [`interlinked_cortex::build_harness_plan`], embedded catalog skills, and optional
//! persisted `RepoKnowledgeGraph` context (in-repo or `--off-root`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::off_root::{AgentStoreMode, resolve_agent_data_dir};
use interlinked_cortex::{
    HarnessTaskPlan, RepoKnowledgeGraph, SkillProvisioner, build_harness_plan,
};

use super::{fail_err, fail_usage, next_flag_val, parse_csv, resolve_target};

const DEFAULT_PLAN_MAX_TOKENS: usize = 1_200;
const DEFAULT_PLAN_MAX_SKILLS: usize = 6;
const REPO_KNOWLEDGE_FILE: &str = "repo_knowledge.json";

fn j_obj<const N: usize>(entries: [(&str, JsonValue); N]) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

fn j_usize(n: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

fn j_u64(n: u64) -> JsonValue {
    match i64::try_from(n) {
        Ok(v) => JsonValue::Int(v),
        Err(_) => JsonValue::Str(n.to_string()),
    }
}

fn parse_positive_usize(raw: &str, flag: &str) -> Result<usize, String> {
    raw.parse::<usize>()
        .ok()
        .filter(|&n| n >= 1)
        .ok_or_else(|| format!("invalid {flag} '{raw}' (expected integer >= 1)"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlanCliArgs {
    task: String,
    paths: Vec<String>,
    target: Option<String>,
    off_root: bool,
    max_tokens: usize,
    max_skills: usize,
    as_json: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct PlanReport {
    pub(crate) store_mode: &'static str,
    pub(crate) store_path: String,
    pub(crate) graph_loaded: bool,
    pub(crate) plan: HarnessTaskPlan,
}

pub(crate) fn cmd_plan(args: &[String]) -> i32 {
    run_plan_with_home(args, None)
}

pub(crate) fn run_plan_with_home(args: &[String], home_override: Option<&Path>) -> i32 {
    let parsed = match parse_plan_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(parsed.target.as_deref());
    let report = match build_plan_report(&root, &parsed, home_override) {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };
    if parsed.as_json {
        println!(
            "{}",
            plan_report_to_json(&report).to_pretty_string().trim_end()
        );
    } else {
        print_plan_human(&report);
    }
    0
}

fn parse_plan_args(args: &[String]) -> Result<PlanCliArgs, String> {
    let mut task: Option<String> = None;
    let mut paths: Vec<String> = Vec::new();
    let mut target: Option<String> = None;
    let mut off_root = false;
    let mut max_tokens = DEFAULT_PLAN_MAX_TOKENS;
    let mut max_skills = DEFAULT_PLAN_MAX_SKILLS;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--task" => {
                let raw = next_flag_val(args, &mut i, "--task")?.trim();
                if raw.is_empty() {
                    return Err("--task requires a non-empty task description".to_string());
                }
                task = Some(raw.to_string());
            }
            "--paths" => paths.extend(parse_csv(next_flag_val(args, &mut i, "--paths")?)),
            "--target" => target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--off-root" => off_root = true,
            "--max-tokens" => {
                let raw = next_flag_val(args, &mut i, "--max-tokens")?;
                max_tokens = parse_positive_usize(raw, "--max-tokens")?;
            }
            "--max-skills" => {
                let raw = next_flag_val(args, &mut i, "--max-skills")?;
                max_skills = parse_positive_usize(raw, "--max-skills")?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown option '{other}' for plan")),
        }
        i += 1;
    }

    let task = task.ok_or_else(|| "plan requires --task <prompt>".to_string())?;
    Ok(PlanCliArgs {
        task,
        paths,
        target,
        off_root,
        max_tokens,
        max_skills,
        as_json,
    })
}

fn load_optional_knowledge_graph(path: &Path) -> Option<RepoKnowledgeGraph> {
    if !path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let val = parse_json(&raw).ok()?;
    RepoKnowledgeGraph::from_json(&val).ok()
}

fn build_plan_report(
    root: &Path,
    args: &PlanCliArgs,
    home_override: Option<&Path>,
) -> Result<PlanReport, String> {
    let provisioner = SkillProvisioner::from_embedded_catalog();
    let (mode, data_dir) = resolve_agent_data_dir(root, args.off_root, home_override);
    let knowledge_path = data_dir.join(REPO_KNOWLEDGE_FILE);
    let graph = load_optional_knowledge_graph(&knowledge_path);
    let graph_loaded = graph.is_some();

    let plan = build_harness_plan(
        &args.task,
        &args.paths,
        graph.as_ref(),
        &provisioner,
        args.max_tokens,
        args.max_skills,
    );

    let store_mode = match mode {
        AgentStoreMode::InRepo => "in-repo",
        AgentStoreMode::OffRoot => "off-root",
    };

    Ok(PlanReport {
        store_mode,
        store_path: knowledge_path.to_string_lossy().replace('\\', "/"),
        graph_loaded,
        plan,
    })
}

pub(crate) fn plan_report_to_json(report: &PlanReport) -> JsonValue {
    let risk_surfaces = report
        .plan
        .risk_surfaces
        .iter()
        .map(|s| JsonValue::Str(s.as_str().to_string()))
        .collect();

    let steps = report
        .plan
        .recommended_steps
        .iter()
        .cloned()
        .map(JsonValue::Str)
        .collect();

    let gates = report
        .plan
        .verification_gates
        .iter()
        .map(|g| {
            j_obj([
                ("id", JsonValue::Str(g.id.clone())),
                ("command", JsonValue::Str(g.command.clone())),
                ("reason", JsonValue::Str(g.reason.clone())),
            ])
        })
        .collect();

    let skills = report
        .plan
        .context
        .skills
        .iter()
        .map(|s| {
            j_obj([
                ("id", JsonValue::Str(s.id.clone())),
                ("source", JsonValue::Str(s.source.clone())),
                ("score", JsonValue::Int(i64::from(s.score))),
                ("description", JsonValue::Str(s.description.clone())),
                ("estimated_tokens", j_usize(s.estimated_tokens)),
            ])
        })
        .collect();

    let facts = report
        .plan
        .context
        .facts
        .iter()
        .map(|f| {
            j_obj([
                ("fact_id", JsonValue::Str(f.fact_id.clone())),
                ("kind", JsonValue::Str(f.kind.as_str().to_string())),
                ("subject_path", JsonValue::Str(f.subject_path.clone())),
                ("summary", JsonValue::Str(f.summary.clone())),
                ("score", j_u64(f.score)),
                ("token_estimate", j_usize(f.token_estimate)),
            ])
        })
        .collect();

    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("task", JsonValue::Str(report.plan.task.clone())),
        (
            "tier",
            JsonValue::Str(report.plan.tier.as_str().to_string()),
        ),
        ("risk_surfaces", JsonValue::Array(risk_surfaces)),
        ("recommended_steps", JsonValue::Array(steps)),
        ("verification_gates", JsonValue::Array(gates)),
        ("skills", JsonValue::Array(skills)),
        ("facts", JsonValue::Array(facts)),
        ("total_tokens", j_usize(report.plan.context.total_tokens)),
        ("max_tokens", j_usize(report.plan.context.max_tokens)),
        (
            "dropped_for_budget",
            j_usize(report.plan.context.dropped_for_budget),
        ),
        ("store_mode", JsonValue::Str(report.store_mode.to_string())),
        ("store_path", JsonValue::Str(report.store_path.clone())),
        ("graph_loaded", JsonValue::Bool(report.graph_loaded)),
    ])
}

fn print_plan_human(report: &PlanReport) {
    let surfaces = if report.plan.risk_surfaces.is_empty() {
        "none".to_string()
    } else {
        report
            .plan
            .risk_surfaces
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };

    println!(
        "plan: tier={} | risks=[{surfaces}] | context={}/{} tok ({} skills, {} facts) | store={} (graph={})",
        report.plan.tier.as_str(),
        report.plan.context.total_tokens,
        report.plan.context.max_tokens,
        report.plan.context.skills.len(),
        report.plan.context.facts.len(),
        report.store_mode,
        report.graph_loaded
    );
    println!("  task: {}", report.plan.task);
    println!("  steps:");
    for (idx, step) in report.plan.recommended_steps.iter().enumerate() {
        println!("    {}. {step}", idx + 1);
    }
    println!("  verification gates:");
    for gate in &report.plan.verification_gates {
        println!("    - [{}] `{}` — {}", gate.id, gate.command, gate.reason);
    }
    if !report.plan.context.skills.is_empty() {
        println!("  provisioned skills:");
        for skill in &report.plan.context.skills {
            println!(
                "    - [score={:<4} {:>3} tok] {} ({}) — {}",
                skill.score, skill.estimated_tokens, skill.id, skill.source, skill.description
            );
        }
    }
    if !report.plan.context.facts.is_empty() {
        println!("  relevant repo notes:");
        for fact in &report.plan.context.facts {
            println!(
                "    - [score={:<4} {:>3} tok] ({}) {} — {}",
                fact.score,
                fact.token_estimate,
                fact.kind.as_str(),
                fact.subject_path,
                fact.summary
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use interlinked_core::off_root::off_root_layout;
    use interlinked_core::util::atomic_write_lf;
    use interlinked_cortex::{DistilledFactKind, RiskSurface, TaskTier};

    use super::*;

    static PLAN_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn create(tag: &str) -> Result<Self, String> {
            let seq = PLAN_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-cli-plan-{tag}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(path.join("repo")).map_err(|e| e.to_string())?;
            fs::create_dir_all(path.join("home")).map_err(|e| e.to_string())?;
            Ok(Self { path })
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn plan_classifies_tier1_localized_edit_without_graph_cleanly() -> Result<(), String> {
        let guard = TempDirGuard::create("tier1")?;
        let repo = guard.path.join("repo");
        let home = guard.path.join("home");
        let target = repo.to_string_lossy().to_string();

        let args = s(&[
            "--task",
            "Fix typo in README quickstart",
            "--paths",
            "README.md",
            "--target",
            &target,
            "--max-tokens",
            "600",
            "--max-skills",
            "3",
            "--json",
        ]);
        let parsed = parse_plan_args(&args)?;
        let report = build_plan_report(&repo, &parsed, Some(&home))?;

        assert!(!report.graph_loaded);
        assert_eq!(report.plan.tier, TaskTier::Tier1Localized);
        assert!(report.plan.risk_surfaces.is_empty());
        assert!(report.plan.context.total_tokens <= 600);
        assert!(report.plan.context.skills.len() <= 3);

        let json = plan_report_to_json(&report);
        assert_eq!(json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            json.get("tier").and_then(JsonValue::as_str),
            Some("tier-1-localized")
        );
        assert_eq!(run_plan_with_home(&args, Some(&home)), 0);
        assert_eq!(cmd_plan(&[]), 2);
        Ok(())
    }

    #[test]
    fn plan_classifies_tier3_crypto_and_loads_off_root_knowledge_graph() -> Result<(), String> {
        let guard = TempDirGuard::create("tier3-crypto")?;
        let repo = guard.path.join("repo");
        let home = guard.path.join("home");

        let mut graph = RepoKnowledgeGraph::new();
        for epoch in 1..=3 {
            graph.ingest_fact(
                DistilledFactKind::BugRootCause,
                "crates/interlinked-crypto/src/lib.rs",
                [0x55; 32],
                epoch,
                "Enforce constant-time ML-KEM keypair verification and zeroization",
            );
        }
        let layout = off_root_layout(&repo, Some(&home));
        atomic_write_lf(
            &layout.repo_knowledge_json,
            &graph.to_json().to_pretty_string(),
        )
        .map_err(|e| e.to_string())?;

        let target = repo.to_string_lossy().to_string();
        let args = s(&[
            "--task",
            "Harden ML-KEM crypto keypair verification",
            "--paths",
            "crates/interlinked-crypto/src/lib.rs",
            "--target",
            &target,
            "--off-root",
            "--max-tokens",
            "800",
            "--max-skills",
            "4",
            "--json",
        ]);
        let parsed = parse_plan_args(&args)?;
        let report = build_plan_report(&repo, &parsed, Some(&home))?;

        assert!(report.graph_loaded);
        assert_eq!(report.store_mode, "off-root");
        assert_eq!(report.plan.tier, TaskTier::Tier3HighAssurance);
        assert!(report.plan.risk_surfaces.contains(&RiskSurface::Crypto));
        assert!(
            report
                .plan
                .verification_gates
                .iter()
                .any(|g| g.id == "crypto-vectors")
        );
        assert!(report.plan.context.total_tokens <= 800);
        assert!(
            report
                .plan
                .context
                .facts
                .iter()
                .any(|f| f.summary.contains("ML-KEM"))
        );
        assert!(!repo.join(".agents").exists());

        let json = plan_report_to_json(&report);
        assert_eq!(
            json.get("tier").and_then(JsonValue::as_str),
            Some("tier-3-high-assurance")
        );
        let risks = json
            .get("risk_surfaces")
            .and_then(JsonValue::as_array)
            .ok_or("missing risk_surfaces")?;
        assert!(risks.iter().any(|v| v.as_str() == Some("crypto")));

        assert_eq!(run_plan_with_home(&args, Some(&home)), 0);
        Ok(())
    }
}
