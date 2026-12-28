//! Kit validation, empirical eval harness, and Day-2 engineering workflow CLI entrypoints.

use std::path::{Path, PathBuf};

use super::{fail_usage, next_flag_val, parse_csv, parse_target_json, resolve_target};
use crate::eval::{EvalAction, EvalCliOptions, EvalFormat, run_eval_cmd};
use crate::validate_kit::{run_scan_skills_cmd, run_validate_kit_cmd, run_validate_pack_cmd};
use crate::workflow::{
    FragmentAction, GuardOptions, OrchestrateAction, PrCheckOptions, RunOptions,
    run_backpressure_cmd, run_fragment_cmd, run_guard_cmd, run_orchestrate_cmd, run_pr_check_cmd,
};

pub(crate) fn cmd_scan_skills(args: &[String]) -> i32 {
    let (target, as_json) = match parse_target_json(args, "scan-skills") {
        Ok(v) => v,
        Err(e) => return fail_usage(&e),
    };
    let root = resolve_target(target.as_deref());
    run_scan_skills_cmd(&root, as_json)
}

pub(crate) fn cmd_validate_pack(args: &[String]) -> i32 {
    let mut pack: Option<String> = None;
    let mut kit_root: Option<String> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pack" => match next_flag_val(args, &mut i, "--pack") {
                Ok(v) => pack = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--kit-root" => match next_flag_val(args, &mut i, "--kit-root") {
                Ok(v) => kit_root = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--json" => as_json = true,
            other if !other.starts_with('-') && pack.is_none() => {
                pack = Some(other.to_string());
            }
            other => return fail_usage(&format!("unknown option '{other}' for validate-pack")),
        }
        i += 1;
    }

    let Some(pack_str) = pack else {
        return fail_usage("validate-pack requires --pack <pack.json>");
    };
    let kit_path = kit_root.map(PathBuf::from);
    run_validate_pack_cmd(Path::new(&pack_str), kit_path.as_deref(), as_json)
}

pub(crate) fn cmd_validate_kit(args: &[String]) -> i32 {
    let (target, as_json) = match parse_target_json(args, "validate-kit") {
        Ok(v) => v,
        Err(e) => return fail_usage(&e),
    };
    let root = resolve_target(target.as_deref());
    run_validate_kit_cmd(&root, as_json)
}

pub(crate) fn cmd_eval(args: &[String]) -> i32 {
    let opts = match parse_eval_args(args) {
        Ok(o) => o,
        Err(msg) => return fail_usage(&msg),
    };
    run_eval_cmd(&opts)
}

fn parse_eval_args(args: &[String]) -> Result<EvalCliOptions, String> {
    let mut action: Option<EvalAction> = None;
    let mut tasks_path: Option<String> = None;
    let mut format = EvalFormat::Markdown;
    let mut as_json_flag = false;
    let mut trials: usize = 3;
    let mut out_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--validate" => action = Some(EvalAction::Validate),
            "--check-fixtures" => action = Some(EvalAction::CheckFixtures),
            "--export-matrix" => action = Some(EvalAction::ExportMatrix),
            "--tasks" | "--tasks-file" => {
                tasks_path = Some(next_flag_val(args, &mut i, "--tasks")?.to_string());
            }
            "--format" => match next_flag_val(args, &mut i, "--format")? {
                "markdown" => format = EvalFormat::Markdown,
                "json" => format = EvalFormat::Json,
                other => {
                    return Err(format!(
                        "invalid --format '{other}' (expected markdown or json)"
                    ));
                }
            },
            "--trials" => {
                let v = next_flag_val(args, &mut i, "--trials")?;
                trials = v
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| format!("invalid --trials '{v}'"))?;
            }
            "--out" => out_path = Some(next_flag_val(args, &mut i, "--out")?.to_string()),
            "--json" => as_json_flag = true,
            other => return Err(format!("unknown option '{other}' for eval")),
        }
        i += 1;
    }

    if as_json_flag {
        format = EvalFormat::Json;
    }
    Ok(EvalCliOptions {
        action: action.unwrap_or(EvalAction::Validate),
        tasks_path,
        format,
        trials,
        out_path,
    })
}

pub(crate) fn cmd_run(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut opts = RunOptions {
        max_lines: 80,
        label: None,
        timeout_secs: 300,
        reset_loop: false,
        as_json: false,
    };
    let mut cmd_parts: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                cmd_parts.extend(args[i + 1..].iter().cloned());
                break;
            }
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--max-lines" => match next_flag_val(args, &mut i, "--max-lines") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) if n >= 1 => opts.max_lines = n,
                    _ => return fail_usage(&format!("invalid --max-lines '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--label" => match next_flag_val(args, &mut i, "--label") {
                Ok(v) => opts.label = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--timeout" => match next_flag_val(args, &mut i, "--timeout") {
                Ok(v) => match v.parse::<u64>() {
                    Ok(secs) => opts.timeout_secs = secs,
                    Err(_) => return fail_usage(&format!("invalid --timeout '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--reset-loop" => opts.reset_loop = true,
            "--json" => opts.as_json = true,
            other if other.starts_with('-') => {
                return fail_usage(&format!("unknown option '{other}' for run"));
            }
            _ => {
                cmd_parts.extend(args[i..].iter().cloned());
                break;
            }
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    run_backpressure_cmd(&root, &cmd_parts, &opts)
}

pub(crate) fn cmd_guard(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut opts = GuardOptions::default();

    let mut i = 0;
    while i < args.len() {
        if let Err(msg) = apply_guard_flag(args, &mut i, &mut target, &mut opts) {
            return fail_usage(&msg);
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    run_guard_cmd(&root, &opts)
}

fn apply_guard_flag(
    args: &[String],
    i: &mut usize,
    target: &mut Option<String>,
    opts: &mut GuardOptions,
) -> Result<(), String> {
    match args[*i].as_str() {
        "--target" => *target = Some(next_flag_val(args, i, "--target")?.to_string()),
        "--staged" => opts.staged = true,
        "--commit-msg" => {
            opts.commit_msg = Some(next_flag_val(args, i, "--commit-msg")?.to_string())
        }
        "--scan-paths" => {
            opts.scan_paths
                .extend(parse_csv(next_flag_val(args, i, "--scan-paths")?))
        }
        "--allow-ai-trailers" => opts.allow_ai_trailers = true,
        "--allow-main" => opts.allow_main = true,
        "--allow-constitution-edit" => opts.allow_constitution_edit = true,
        "--allow-migration-edit" => opts.allow_migration_edit = true,
        "--owner" => opts.owner = Some(next_flag_val(args, i, "--owner")?.to_string()),
        "--json" => opts.as_json = true,
        other => return Err(format!("unknown option '{other}' for guard")),
    }
    Ok(())
}

pub(crate) fn cmd_pr_check(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut opts = PrCheckOptions {
        base: None,
        max_loc: 400,
        strict: false,
        as_json: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--base" => match next_flag_val(args, &mut i, "--base") {
                Ok(v) => opts.base = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--max-loc" => match next_flag_val(args, &mut i, "--max-loc") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) if n >= 1 => opts.max_loc = n,
                    _ => return fail_usage(&format!("invalid --max-loc '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--strict" => opts.strict = true,
            "--json" => opts.as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for pr-check")),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    run_pr_check_cmd(&root, &opts)
}

#[derive(Default)]
struct FragmentCliArgs {
    target: Option<String>,
    dir: String,
    title: Option<String>,
    kind: String,
    id: Option<String>,
    body: Option<String>,
    into: Option<String>,
    heading: Option<String>,
    keep: bool,
    dry_run: bool,
    as_json: bool,
    positional: Vec<String>,
}

pub(crate) fn cmd_fragment(args: &[String]) -> i32 {
    let parsed = match parse_fragment_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let Some(sub) = parsed.positional.first().map(String::as_str) else {
        return fail_usage("fragment requires subcommand: new|list|preview|rollup");
    };

    let action = match sub {
        "new" => {
            let Some(t) = parsed.title else {
                return fail_usage("fragment new requires --title <title>");
            };
            FragmentAction::New {
                title: t,
                kind: parsed.kind,
                id: parsed.id,
                body: parsed.body,
            }
        }
        "list" => FragmentAction::List,
        "preview" => FragmentAction::Preview {
            heading: parsed.heading,
        },
        "rollup" => {
            let Some(dest) = parsed.into else {
                return fail_usage("fragment rollup requires --into <file>");
            };
            FragmentAction::Rollup {
                into: dest,
                heading: parsed.heading,
                keep: parsed.keep,
                dry_run: parsed.dry_run,
            }
        }
        other => return fail_usage(&format!("unknown fragment subcommand '{other}'")),
    };

    let root = resolve_target(parsed.target.as_deref());
    run_fragment_cmd(&root, &parsed.dir, &action, parsed.as_json)
}

fn parse_fragment_args(args: &[String]) -> Result<FragmentCliArgs, String> {
    let mut out = FragmentCliArgs {
        dir: "docs/fragments".to_string(),
        kind: "changed".to_string(),
        ..FragmentCliArgs::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--dir" => out.dir = next_flag_val(args, &mut i, "--dir")?.to_string(),
            "--title" => out.title = Some(next_flag_val(args, &mut i, "--title")?.to_string()),
            "--kind" => out.kind = next_flag_val(args, &mut i, "--kind")?.to_string(),
            "--id" => out.id = Some(next_flag_val(args, &mut i, "--id")?.to_string()),
            "--body" => out.body = Some(next_flag_val(args, &mut i, "--body")?.to_string()),
            "--into" => out.into = Some(next_flag_val(args, &mut i, "--into")?.to_string()),
            "--heading" => {
                out.heading = Some(next_flag_val(args, &mut i, "--heading")?.to_string())
            }
            "--keep" => out.keep = true,
            "--dry-run" => out.dry_run = true,
            "--json" => out.as_json = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for fragment"));
            }
            other => out.positional.push(other.to_string()),
        }
        i += 1;
    }
    Ok(out)
}

#[derive(Default)]
struct OrchestrateCliArgs {
    target: Option<String>,
    goal: Option<String>,
    files: Vec<String>,
    workers: usize,
    write_tasks: bool,
    strict: bool,
    base: Option<String>,
    as_json: bool,
    positional: Vec<String>,
}

pub(crate) fn cmd_orchestrate(args: &[String]) -> i32 {
    let parsed = match parse_orchestrate_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let Some(sub) = parsed.positional.first().map(String::as_str) else {
        return fail_usage("orchestrate requires subcommand: plan|verify|status");
    };

    let action = match sub {
        "plan" => {
            let Some(g) = parsed.goal else {
                return fail_usage("orchestrate plan requires --goal <goal>");
            };
            OrchestrateAction::Plan {
                goal: g,
                files: parsed.files,
                workers: parsed.workers,
                write_tasks: parsed.write_tasks,
            }
        }
        "status" => OrchestrateAction::Status,
        "verify" => OrchestrateAction::Verify {
            strict: parsed.strict,
            base: parsed.base,
        },
        other => return fail_usage(&format!("unknown orchestrate subcommand '{other}'")),
    };

    let root = resolve_target(parsed.target.as_deref());
    run_orchestrate_cmd(&root, &action, parsed.as_json)
}

fn parse_orchestrate_args(args: &[String]) -> Result<OrchestrateCliArgs, String> {
    let mut out = OrchestrateCliArgs {
        workers: 3,
        ..OrchestrateCliArgs::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--goal" => out.goal = Some(next_flag_val(args, &mut i, "--goal")?.to_string()),
            "--files" => out
                .files
                .extend(parse_csv(next_flag_val(args, &mut i, "--files")?)),
            "--workers" => {
                let v = next_flag_val(args, &mut i, "--workers")?;
                out.workers = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --workers '{v}'"))?;
            }
            "--write-tasks" => out.write_tasks = true,
            "--strict" => out.strict = true,
            "--base" => out.base = Some(next_flag_val(args, &mut i, "--base")?.to_string()),
            "--json" => out.as_json = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for orchestrate"));
            }
            other => out.positional.push(other.to_string()),
        }
        i += 1;
    }
    Ok(out)
}
