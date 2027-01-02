#![forbid(unsafe_code)]
//! `interlinked skills provision` — On-demand dynamic skill provisioning backed by
//! the compiled-in embedded catalog plus optional read-only distilled repository skills
//! and facts from `repo_knowledge.json` (in-repo or off-root).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::off_root::{AgentStoreMode, resolve_agent_data_dir};
use interlinked_cortex::{ProvisionedContext, RepoKnowledgeGraph, SkillProvisioner};

use super::{fail_err, fail_usage, next_flag_val, parse_csv, resolve_target};

const DEFAULT_PROVISION_MAX_TOKENS: usize = 1_200;
const DEFAULT_PROVISION_MAX_SKILLS: usize = 6;
const CONDENSED_MIN_OCCURRENCES: u32 = 2;
const CONDENSED_MAX_TOKENS: usize = 350;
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
struct SkillsProvisionArgs {
    query: String,
    paths: Vec<String>,
    target: Option<String>,
    off_root: bool,
    max_tokens: usize,
    max_skills: usize,
    as_json: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct SkillsProvisionReport {
    pub(crate) catalog_skill_count: usize,
    pub(crate) store_mode: &'static str,
    pub(crate) store_path: String,
    pub(crate) graph_loaded: bool,
    pub(crate) context: ProvisionedContext,
}

pub(crate) fn cmd_skills(args: &[String]) -> i32 {
    run_skills_with_home(args, None)
}

pub(crate) fn run_skills_with_home(args: &[String], home_override: Option<&Path>) -> i32 {
    let parsed = match parse_skills_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(parsed.target.as_deref());
    let report = match build_skills_report(&root, &parsed, home_override) {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };
    if parsed.as_json {
        println!(
            "{}",
            skills_report_to_json(&report).to_pretty_string().trim_end()
        );
    } else {
        print_skills_human(&report);
    }
    0
}

fn parse_skills_args(args: &[String]) -> Result<SkillsProvisionArgs, String> {
    let Some((subcmd, rest)) = args.split_first() else {
        return Err("skills requires subcommand: provision".to_string());
    };
    if subcmd != "provision" {
        return Err(format!(
            "unknown skills subcommand '{subcmd}' (expected 'provision')"
        ));
    }

    let mut query: Option<String> = None;
    let mut paths: Vec<String> = Vec::new();
    let mut target: Option<String> = None;
    let mut off_root = false;
    let mut max_tokens = DEFAULT_PROVISION_MAX_TOKENS;
    let mut max_skills = DEFAULT_PROVISION_MAX_SKILLS;
    let mut as_json = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--query" => query = Some(next_flag_val(rest, &mut i, "--query")?.to_string()),
            "--paths" => paths.extend(parse_csv(next_flag_val(rest, &mut i, "--paths")?)),
            "--target" => target = Some(next_flag_val(rest, &mut i, "--target")?.to_string()),
            "--off-root" => off_root = true,
            "--max-tokens" => {
                let raw = next_flag_val(rest, &mut i, "--max-tokens")?;
                max_tokens = parse_positive_usize(raw, "--max-tokens")?;
            }
            "--max-skills" => {
                let raw = next_flag_val(rest, &mut i, "--max-skills")?;
                max_skills = parse_positive_usize(raw, "--max-skills")?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown option '{other}' for skills provision")),
        }
        i += 1;
    }

    let query = query.ok_or_else(|| "skills provision requires --query <query>".to_string())?;
    Ok(SkillsProvisionArgs {
        query,
        paths,
        target,
        off_root,
        max_tokens,
        max_skills,
        as_json,
    })
}

fn load_optional_knowledge_graph(path: &Path) -> Result<Option<RepoKnowledgeGraph>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
    let val = parse_json(&raw).map_err(|e| format!("invalid JSON in '{}': {e}", path.display()))?;
    let graph = RepoKnowledgeGraph::from_json(&val)
        .map_err(|e| format!("invalid RepoKnowledgeGraph in '{}': {e}", path.display()))?;
    Ok(Some(graph))
}

fn build_skills_report(
    root: &Path,
    args: &SkillsProvisionArgs,
    home_override: Option<&Path>,
) -> Result<SkillsProvisionReport, String> {
    let mut provisioner = SkillProvisioner::from_embedded_catalog();
    let (mode, data_dir) = resolve_agent_data_dir(root, args.off_root, home_override);
    let knowledge_path = data_dir.join(REPO_KNOWLEDGE_FILE);
    let graph = load_optional_knowledge_graph(&knowledge_path)?;
    let graph_loaded = graph.is_some();

    if let Some(ref g) = graph {
        let condensed = g.distill_condensed_skills(CONDENSED_MIN_OCCURRENCES, CONDENSED_MAX_TOKENS);
        provisioner = provisioner.with_condensed_skills(condensed);
    }

    let catalog_skill_count = provisioner.skill_count();
    let context = provisioner.provision_for_task(
        &args.query,
        &args.paths,
        graph.as_ref(),
        args.max_tokens,
        args.max_skills,
    );

    let store_mode = match mode {
        AgentStoreMode::InRepo => "in-repo",
        AgentStoreMode::OffRoot => "off-root",
    };

    Ok(SkillsProvisionReport {
        catalog_skill_count,
        store_mode,
        store_path: knowledge_path.to_string_lossy().replace('\\', "/"),
        graph_loaded,
        context,
    })
}

pub(crate) fn skills_report_to_json(report: &SkillsProvisionReport) -> JsonValue {
    let skills_json: Vec<JsonValue> = report
        .context
        .skills
        .iter()
        .map(|s| {
            j_obj([
                ("id", JsonValue::Str(s.id.clone())),
                ("source", JsonValue::Str(s.source.clone())),
                ("score", JsonValue::Int(i64::from(s.score))),
                ("description", JsonValue::Str(s.description.clone())),
                ("excerpt", JsonValue::Str(s.excerpt.clone())),
                ("estimated_tokens", j_usize(s.estimated_tokens)),
            ])
        })
        .collect();

    let facts_json: Vec<JsonValue> = report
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
        ("query", JsonValue::Str(report.context.query.clone())),
        ("catalog_skill_count", j_usize(report.catalog_skill_count)),
        ("skills", JsonValue::Array(skills_json)),
        ("facts", JsonValue::Array(facts_json)),
        ("total_tokens", j_usize(report.context.total_tokens)),
        ("max_tokens", j_usize(report.context.max_tokens)),
        (
            "dropped_for_budget",
            j_usize(report.context.dropped_for_budget),
        ),
        ("store_mode", JsonValue::Str(report.store_mode.to_string())),
        ("store_path", JsonValue::Str(report.store_path.clone())),
        ("graph_loaded", JsonValue::Bool(report.graph_loaded)),
    ])
}

fn print_skills_human(report: &SkillsProvisionReport) {
    println!(
        "skills provision: query=\"{}\" | catalog={} | packed={} skills + {} facts | tokens={}/{} | dropped={} | store={} (graph={})",
        report.context.query,
        report.catalog_skill_count,
        report.context.skills.len(),
        report.context.facts.len(),
        report.context.total_tokens,
        report.context.max_tokens,
        report.context.dropped_for_budget,
        report.store_mode,
        report.graph_loaded
    );
    for skill in &report.context.skills {
        println!(
            "  [score={:<4} {:>3} tok] {} ({}) — {}",
            skill.score, skill.estimated_tokens, skill.id, skill.source, skill.description
        );
    }
    for fact in &report.context.facts {
        println!(
            "  [fact score={:<4} {:>3} tok] ({}) {} — {}",
            fact.score,
            fact.token_estimate,
            fact.kind.as_str(),
            fact.subject_path,
            fact.summary
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use interlinked_core::off_root::off_root_layout;
    use interlinked_core::util::atomic_write_lf;

    static SKILLS_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn unique_dir(tag: &str) -> Result<PathBuf, String> {
        let seq = SKILLS_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "interlinked-cli-skills-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    #[test]
    fn skills_provision_ranks_embedded_catalog_within_budget() -> Result<(), String> {
        let sandbox = unique_dir("embedded")?;
        let repo = sandbox.join("repo");
        let home = sandbox.join("home");
        fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
        fs::create_dir_all(&home).map_err(|e| e.to_string())?;
        let target = repo.to_string_lossy().to_string();

        let args = s(&[
            "provision",
            "--query",
            "rust crypto pqc",
            "--max-tokens",
            "600",
            "--target",
            &target,
            "--json",
        ]);
        let parsed = parse_skills_args(&args)?;
        let report = build_skills_report(&repo, &parsed, Some(&home))?;
        let json = skills_report_to_json(&report);

        assert_eq!(json.get("ok").and_then(JsonValue::as_bool), Some(true));
        let count = json
            .get("catalog_skill_count")
            .and_then(JsonValue::as_i64)
            .ok_or("missing catalog_skill_count")?;
        assert!(count >= 50, "expected >= 50 catalog skills, got {count}");
        let total_tokens = json
            .get("total_tokens")
            .and_then(JsonValue::as_i64)
            .ok_or("missing total_tokens")?;
        assert!(
            total_tokens <= 600,
            "expected total_tokens <= 600, got {total_tokens}"
        );
        let skills_arr = json
            .get("skills")
            .and_then(JsonValue::as_array)
            .ok_or("missing skills array")?;
        assert!(!skills_arr.is_empty(), "expected ranked skills");
        assert!(!repo.join(".agents").exists());

        assert_eq!(run_skills_with_home(&args, Some(&home)), 0);
        assert_eq!(cmd_skills(&[]), 2);
        assert_eq!(cmd_skills(&s(&["bogus"])), 2);
        assert_eq!(cmd_skills(&s(&["provision"])), 2);

        let _ = fs::remove_dir_all(&sandbox);
        Ok(())
    }

    #[test]
    fn skills_provision_loads_off_root_knowledge_graph_readonly() -> Result<(), String> {
        let sandbox = unique_dir("offroot-graph")?;
        let repo = sandbox.join("repo");
        let home = sandbox.join("home");
        fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
        fs::create_dir_all(&home).map_err(|e| e.to_string())?;

        let mut graph = RepoKnowledgeGraph::new();
        let _ = graph.incremental_sync_files(
            1,
            &[(
                "src/pqc_handshake.rs".to_string(),
                "// TODO: verify kyber nonce\n// FIXME: enforce replay guard\npub fn pqc_verify_handshake() -> bool { true }\n".to_string(),
            )],
        );
        let layout = off_root_layout(&repo, Some(&home));
        atomic_write_lf(
            &layout.repo_knowledge_json,
            &graph.to_json().to_pretty_string(),
        )
        .map_err(|e| e.to_string())?;

        let target = repo.to_string_lossy().to_string();
        let parsed = parse_skills_args(&s(&[
            "provision",
            "--query",
            "pqc_verify_handshake kyber",
            "--paths",
            "src/pqc_handshake.rs",
            "--target",
            &target,
            "--off-root",
            "--max-tokens",
            "900",
            "--max-skills",
            "4",
            "--json",
        ]))?;
        let report = build_skills_report(&repo, &parsed, Some(&home))?;
        assert!(report.graph_loaded);
        assert_eq!(report.store_mode, "off-root");
        assert!(report.context.total_tokens <= 900);
        assert!(!report.context.facts.is_empty());
        assert!(!repo.join(".agents").exists());

        let _ = fs::remove_dir_all(&sandbox);
        Ok(())
    }
}
