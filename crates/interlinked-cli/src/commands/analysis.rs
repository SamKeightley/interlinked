//! Analysis, verification, PageRank map, IPOG matrix, receipt/distill, and PID-leased task queue commands.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::config::RepoConfig;
use interlinked_core::json::JsonValue;
use interlinked_core::receipt::Receipt;

use super::{fail_err, fail_usage, next_flag_val, parse_csv, parse_target_json, resolve_target};
use crate::workflow::{collect_git_changed_files, is_git_worktree};

pub(crate) fn cmd_verify(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut changed = false;
    let mut base: Option<String> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--changed" => changed = true,
            "--base" => match next_flag_val(args, &mut i, "--base") {
                Ok(v) => {
                    base = Some(v.to_string());
                    changed = true;
                }
                Err(e) => return fail_usage(&e),
            },
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for verify")),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    let changed_list = if changed && is_git_worktree(&root) {
        Some(collect_git_changed_files(&root, base.as_deref()))
    } else {
        None
    };

    let report = match RepoConfig::load_or_default(&root) {
        Ok(cfg) => {
            interlinked_mcp::verify::run_verify_filtered(&root, &cfg, changed_list.as_deref())
        }
        Err(err) => interlinked_mcp::verify::VerifyReport {
            ok: false,
            agents_lines: 0,
            errors: vec![format!("Malformed config (fail-closed): {err}")],
            warnings: Vec::new(),
            scanned_files: 0,
        },
    };

    if as_json {
        println!("{}", report.to_json().to_pretty_string().trim_end());
    } else {
        println!(
            "verify: ok={} | agents_lines={} | scanned_files={} | errors={} | warnings={}",
            report.ok,
            report.agents_lines,
            report.scanned_files,
            report.errors.len(),
            report.warnings.len()
        );
        for err in &report.errors {
            println!("  ERROR: {err}");
        }
        for warn in &report.warnings {
            println!("  WARN:  {warn}");
        }
    }
    if report.ok { 0 } else { 1 }
}

pub(crate) fn cmd_doctor(args: &[String]) -> i32 {
    let (target, as_json) = match parse_target_json(args, "doctor") {
        Ok(v) => v,
        Err(e) => return fail_usage(&e),
    };
    let root = resolve_target(target.as_deref());
    let report = interlinked_mcp::doctor::run_doctor(&root);
    if as_json {
        println!("{}", report.to_json().to_pretty_string().trim_end());
    } else {
        println!(
            "doctor: grade={} ({}/100) | config={} | sandbox={}",
            report.grade, report.score, report.config_mode, report.sandbox_backend
        );
        for finding in &report.findings {
            println!("  - {finding}");
        }
    }
    if report.ok { 0 } else { 1 }
}

#[derive(Default)]
struct MapCliArgs {
    target: Option<String>,
    max_files: Option<usize>,
    max_tokens: Option<usize>,
    changed: bool,
    base: Option<String>,
    focus: Vec<String>,
    as_json: bool,
}

pub(crate) fn cmd_map(args: &[String]) -> i32 {
    let parsed = match parse_map_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };

    let max_files = match (parsed.max_files, parsed.max_tokens) {
        (Some(mf), _) => mf,
        (None, Some(toks)) => (toks / 30).clamp(5, 500),
        (None, None) => 50,
    };

    let root = resolve_target(parsed.target.as_deref());
    let mut boost_set: BTreeSet<String> = parsed
        .focus
        .into_iter()
        .map(|p| p.replace('\\', "/").trim_start_matches("./").to_string())
        .filter(|p| !p.is_empty())
        .collect();
    if parsed.changed && is_git_worktree(&root) {
        boost_set.extend(collect_git_changed_files(&root, parsed.base.as_deref()));
    }
    let boost_files: Vec<String> = boost_set.into_iter().collect();

    let (files, topology) =
        interlinked_mcp::map::build_repo_map_boosted(&root, max_files, &boost_files);
    if parsed.as_json {
        let mut obj = BTreeMap::new();
        obj.insert("ok".to_string(), JsonValue::Bool(true));
        obj.insert(
            "count".to_string(),
            JsonValue::Int(i64::try_from(files.len()).unwrap_or(i64::MAX)),
        );
        obj.insert(
            "files".to_string(),
            JsonValue::Array(files.iter().map(|f| f.to_json()).collect()),
        );
        obj.insert("topology".to_string(), topology.to_json());
        println!("{}", JsonValue::Object(obj).to_pretty_string().trim_end());
    } else {
        for f in &files {
            println!("{:.4}  {}  [{}]", f.score, f.rel_path, f.symbols.join(", "));
        }
        println!(
            "topology: treewidth<={} | cycles={} | hubs={} | shared_kernels={}",
            topology.treewidth_upper_bound,
            topology.scc_cycles.len(),
            topology.coupling_hubs.len(),
            topology.shared_kernels.len()
        );
    }
    0
}

fn parse_map_args(args: &[String]) -> Result<MapCliArgs, String> {
    let mut out = MapCliArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--max-files" => {
                let v = next_flag_val(args, &mut i, "--max-files")?;
                out.max_files = Some(
                    v.parse::<usize>()
                        .map_err(|_| format!("invalid --max-files '{v}'"))?,
                );
            }
            "--max-tokens" => {
                let v = next_flag_val(args, &mut i, "--max-tokens")?;
                let n = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-tokens '{v}'"))?;
                if n == 0 {
                    return Err("invalid --max-tokens '0' (must be >= 1)".to_string());
                }
                out.max_tokens = Some(n);
            }
            "--changed" => out.changed = true,
            "--base" => {
                out.base = Some(next_flag_val(args, &mut i, "--base")?.to_string());
                out.changed = true;
            }
            "--focus" => out
                .focus
                .extend(parse_csv(next_flag_val(args, &mut i, "--focus")?)),
            "--json" => out.as_json = true,
            other => return Err(format!("unknown option '{other}' for map")),
        }
        i += 1;
    }
    Ok(out)
}

pub(crate) fn cmd_impact(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--files" => match next_flag_val(args, &mut i, "--files") {
                Ok(v) => files.extend(parse_csv(v)),
                Err(e) => return fail_usage(&e),
            },
            "--json" => as_json = true,
            other if other.starts_with('-') => {
                return fail_usage(&format!("unknown option '{other}' for impact"));
            }
            other => files.extend(parse_csv(other)),
        }
        i += 1;
    }

    if files.is_empty() {
        return fail_usage("impact requires --files <csv>");
    }

    let root = resolve_target(target.as_deref());
    let report = interlinked_mcp::map::compute_impact(&root, &files);
    if as_json {
        println!("{}", report.to_json().to_pretty_string().trim_end());
    } else {
        println!("changed:        {}", report.changed.join(", "));
        println!("dependents:     {}", report.dependents.join(", "));
        println!("affected tests: {}", report.affected_tests.join(", "));
    }
    0
}

pub(crate) fn cmd_matrix(args: &[String]) -> i32 {
    use interlinked_core::covering_array::{
        DEFAULT_SEED, DEFAULT_STRENGTH, generate_covering_array, parse_matrix_spec,
    };
    use interlinked_core::json::parse_json;

    let mut spec_raw: Option<String> = None;
    let mut file_path: Option<String> = None;
    let mut strength: usize = DEFAULT_STRENGTH;
    let mut seed: u64 = DEFAULT_SEED;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" => match next_flag_val(args, &mut i, "--spec") {
                Ok(v) => spec_raw = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--file" => match next_flag_val(args, &mut i, "--file") {
                Ok(v) => file_path = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--strength" => match next_flag_val(args, &mut i, "--strength") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(t) if (1..=3).contains(&t) => strength = t,
                    _ => {
                        return fail_usage(&format!(
                            "invalid --strength '{v}' (expected 1, 2, or 3)"
                        ));
                    }
                },
                Err(e) => return fail_usage(&e),
            },
            "--seed" => match next_flag_val(args, &mut i, "--seed") {
                Ok(v) => match parse_u64_seed(v) {
                    Some(s) => seed = s,
                    None => return fail_usage(&format!("invalid --seed '{v}' (expected u64)")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for matrix")),
        }
        i += 1;
    }

    let json_source = match (spec_raw, file_path) {
        (Some(_), Some(_)) => {
            return fail_usage(
                "matrix accepts either --spec <json-object> or --file <path>, not both",
            );
        }
        (None, None) => {
            return fail_usage("matrix requires --spec <json-object> or --file <path>");
        }
        (Some(inline), None) => inline,
        (None, Some(path)) => match std::fs::read_to_string(&path) {
            Ok(contents) => contents,
            Err(err) => return fail_err(&format!("failed to read '{path}': {err}")),
        },
    };

    let parsed = match parse_json(&json_source) {
        Ok(val) => val,
        Err(err) => return fail_err(&err.to_string()),
    };
    let params = match parse_matrix_spec(&parsed) {
        Ok(p) => p,
        Err(err) => return fail_err(&err.to_string()),
    };
    let array = match generate_covering_array(params, strength, seed) {
        Ok(ca) => ca,
        Err(err) => return fail_err(&err.to_string()),
    };

    if as_json {
        println!("{}", array.to_json().to_compact_string());
    } else {
        println!("{}", array.to_markdown_table());
    }
    0
}

fn parse_u64_seed(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

pub(crate) fn cmd_receipt(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut reset = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--reset" => reset = true,
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for receipt")),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    if reset {
        let lock_path = root.join(".agents/.receipt.lock");
        let _guard = interlinked_core::util::acquire_advisory_lock(&lock_path);
        if let Err(err) = Receipt::reset(&root) {
            return fail_err(&err.to_string());
        }
        if as_json {
            println!("{{\"ok\":true,\"reset\":true}}");
        } else {
            println!("Receipt reset cleanly.");
        }
        return 0;
    }

    let receipt = Receipt::load(&root);
    if as_json {
        println!("{}", receipt.to_json().to_pretty_string().trim_end());
    } else {
        println!(
            "receipt v{}: sessions={} checks={} (allow={} ask={} deny={}) jit_cards={}",
            receipt.version,
            receipt.session_starts,
            receipt.tool_checks,
            receipt.allow_count,
            receipt.ask_count,
            receipt.deny_count,
            receipt.jit_injections.len()
        );
    }
    0
}

pub(crate) fn cmd_distill(args: &[String]) -> i32 {
    let (target, as_json) = match parse_target_json(args, "distill") {
        Ok(v) => v,
        Err(e) => return fail_usage(&e),
    };
    let root = resolve_target(target.as_deref());
    let report = interlinked_mcp::distill::run_distill(&root);
    if as_json {
        println!("{}", report.to_json().to_pretty_string().trim_end());
    } else {
        println!(
            "distill: sessions={} checks={} allow_rate={:.2}% hot_jit={} cold_jit={}",
            report.total_sessions,
            report.total_checks,
            report.allow_rate_pct,
            report.hot_jit_cards.len(),
            report.cold_jit_cards.len()
        );
        for rec in &report.recommendations {
            println!("  - {rec}");
        }
    }
    0
}

#[derive(Default)]
struct TasksCliArgs {
    target: Option<String>,
    as_json: bool,
    id_opt: Option<String>,
    title_opt: Option<String>,
    owner_opt: Option<String>,
    pid_opt: Option<u32>,
    evidence_opt: Option<String>,
    priority_opt: Option<i64>,
    spec_opt: Option<String>,
    files: Vec<String>,
    depends_on: Vec<String>,
    positional: Vec<String>,
}

pub(crate) fn cmd_tasks(args: &[String]) -> i32 {
    let mut parsed = match parse_tasks_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };

    let positional = std::mem::take(&mut parsed.positional);
    let Some((action, pos_rest)) = positional.split_first() else {
        return fail_usage("tasks requires subcommand: list|ready|add|claim|done");
    };

    let root = resolve_target(parsed.target.as_deref());
    match action.as_str() {
        "list" => print_task_list(interlinked_mcp::tasks::load_tasks(&root), parsed.as_json),
        "ready" => print_task_list(interlinked_mcp::tasks::ready_tasks(&root), parsed.as_json),
        "add" => execute_tasks_add(&root, parsed, pos_rest),
        "claim" => execute_tasks_claim(&root, parsed, pos_rest),
        "done" => execute_tasks_done(&root, parsed, pos_rest),
        other => fail_usage(&format!("unknown tasks subcommand '{other}'")),
    }
}

fn parse_tasks_args(args: &[String]) -> Result<TasksCliArgs, String> {
    let mut out = TasksCliArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--id" => out.id_opt = Some(next_flag_val(args, &mut i, "--id")?.to_string()),
            "--title" => out.title_opt = Some(next_flag_val(args, &mut i, "--title")?.to_string()),
            "--owner" => out.owner_opt = Some(next_flag_val(args, &mut i, "--owner")?.to_string()),
            "--pid" | "--owner-pid" => {
                let v = next_flag_val(args, &mut i, "--pid")?;
                out.pid_opt = Some(
                    v.parse::<u32>()
                        .map_err(|_| format!("invalid --pid '{v}'"))?,
                );
            }
            "--evidence" => {
                out.evidence_opt = Some(next_flag_val(args, &mut i, "--evidence")?.to_string());
            }
            "--priority" => {
                let v = next_flag_val(args, &mut i, "--priority")?;
                out.priority_opt = Some(
                    v.parse::<i64>()
                        .map_err(|_| format!("invalid --priority '{v}'"))?,
                );
            }
            "--spec" => out.spec_opt = Some(next_flag_val(args, &mut i, "--spec")?.to_string()),
            "--files" => out
                .files
                .extend(parse_csv(next_flag_val(args, &mut i, "--files")?)),
            "--depends" | "--depends-on" => {
                out.depends_on
                    .extend(parse_csv(next_flag_val(args, &mut i, "--depends")?))
            }
            "--json" => out.as_json = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for tasks"));
            }
            other => out.positional.push(other.to_string()),
        }
        i += 1;
    }
    Ok(out)
}

fn execute_tasks_add(root: &Path, parsed: TasksCliArgs, pos_rest: &[String]) -> i32 {
    let _ = (&parsed.priority_opt, &parsed.spec_opt);
    let title = parsed.title_opt.or_else(|| {
        if parsed.id_opt.is_some() && !pos_rest.is_empty() {
            Some(pos_rest.join(" "))
        } else if pos_rest.len() > 1 {
            Some(pos_rest[1..].join(" "))
        } else {
            None
        }
    });
    let Some(title) = title else {
        return fail_usage("tasks add requires --title <title> (or <id> <title>)");
    };

    let id = parsed
        .id_opt
        .or_else(|| pos_rest.first().cloned())
        .unwrap_or_else(|| mint_next_task_id(root));

    print_single_task(
        interlinked_mcp::tasks::add_task(root, &id, &title, parsed.files, parsed.depends_on),
        parsed.as_json,
    )
}

fn mint_next_task_id(root: &Path) -> String {
    let existing = interlinked_mcp::tasks::load_tasks(root).unwrap_or_default();
    let mut seq = existing.len() + 1;
    loop {
        let candidate = format!("T-{seq}");
        if !existing.iter().any(|t| t.id == candidate) {
            return candidate;
        }
        seq += 1;
    }
}

fn execute_tasks_claim(root: &Path, parsed: TasksCliArgs, pos_rest: &[String]) -> i32 {
    let Some(id) = parsed.id_opt.or_else(|| pos_rest.first().cloned()) else {
        return fail_usage("tasks claim requires <id> (or --id <id>)");
    };
    let owner = parsed
        .owner_opt
        .or_else(|| pos_rest.get(1).cloned())
        .unwrap_or_else(|| "agent".to_string());
    let pid = parsed.pid_opt.unwrap_or_else(std::process::id);
    let files_override = if parsed.files.is_empty() {
        None
    } else {
        Some(parsed.files)
    };
    print_single_task(
        interlinked_mcp::tasks::claim_task_with_files(root, &id, &owner, pid, files_override),
        parsed.as_json,
    )
}

fn execute_tasks_done(root: &Path, parsed: TasksCliArgs, pos_rest: &[String]) -> i32 {
    let Some(id) = parsed.id_opt.or_else(|| pos_rest.first().cloned()) else {
        return fail_usage("tasks done requires <id> (or --id <id>)");
    };
    print_single_task(
        interlinked_mcp::tasks::done_task_with_evidence(root, &id, parsed.evidence_opt),
        parsed.as_json,
    )
}

fn print_task_list(
    res: Result<Vec<interlinked_mcp::tasks::TaskItem>, CoreError>,
    as_json: bool,
) -> i32 {
    match res {
        Ok(tasks) => {
            if as_json {
                let mut root = BTreeMap::new();
                root.insert(
                    "tasks".to_string(),
                    JsonValue::Array(tasks.iter().map(|t| t.to_json()).collect()),
                );
                println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
            } else if tasks.is_empty() {
                println!("(no tasks)");
            } else {
                for t in &tasks {
                    println!(
                        "{:<10} {:<12} {} (owner={})",
                        t.id,
                        t.status,
                        t.title,
                        t.owner.as_deref().unwrap_or("-")
                    );
                }
            }
            0
        }
        Err(err) => fail_err(&err.to_string()),
    }
}

fn print_single_task(
    res: Result<interlinked_mcp::tasks::TaskItem, CoreError>,
    as_json: bool,
) -> i32 {
    match res {
        Ok(task) => {
            if as_json {
                println!("{}", task.to_json().to_pretty_string().trim_end());
            } else {
                println!("{} [{}] {}", task.id, task.status, task.title);
            }
            0
        }
        Err(err) => fail_err(&err.to_string()),
    }
}
