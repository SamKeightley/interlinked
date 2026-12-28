//! Zero-dependency CLI argument parser and command dispatcher for `interlinked` v21.

use std::collections::BTreeMap;
use std::env;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use interlinked_core::CoreError;
use interlinked_core::config::{AutonomyLevel, RepoConfig, SandboxMode};
use interlinked_core::json::JsonValue;
use interlinked_core::receipt::Receipt;
use interlinked_core::registry::Registry;
use interlinked_core::util::home_dir;
use interlinked_policy::Decision;
use interlinked_sandbox::{ExecRequest, platform_capabilities, run_sandboxed};

use crate::eval::{EvalAction, EvalCliOptions, EvalFormat, run_eval_cmd};
use crate::hooks::{HookEvent, RuntimeKind, run_hook};
use crate::init::{InitOptions, gate_status_label, run_init};
use crate::setup_global::{run_install_hooks, run_setup_global};
use crate::validate_kit::{run_scan_skills_cmd, run_validate_kit_cmd, run_validate_pack_cmd};
use crate::workflow::{
    FragmentAction, GuardOptions, OrchestrateAction, PrCheckOptions, RunOptions,
    run_backpressure_cmd, run_fragment_cmd, run_guard_cmd, run_orchestrate_cmd, run_pr_check_cmd,
};

pub(crate) fn dispatch(args: &[String]) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        print_help();
        return 0;
    };

    match cmd.as_str() {
        "--help" | "-h" | "help" => {
            print_help();
            0
        }
        "--version" | "-V" | "version" => cmd_version(rest),
        "init" => cmd_init(rest),
        "inspect" => cmd_inspect(rest),
        "apply" => cmd_apply(rest),
        "upgrade" => cmd_upgrade(rest),
        "budget" => cmd_budget(rest),
        "setup-global" => cmd_setup_global(rest),
        "install-hooks" => cmd_install_hooks(rest),
        "sync" => cmd_sync(rest),
        "hook" => cmd_hook(rest),
        "autonomy" => cmd_autonomy(rest),
        "compile-gates" => cmd_compile_gates(rest),
        "exec" => cmd_exec(rest),
        "verify" | "check" => cmd_verify(rest),
        "doctor" => cmd_doctor(rest),
        "map" => cmd_map(rest),
        "impact" => cmd_impact(rest),
        "matrix" => cmd_matrix(rest),
        "receipt" => cmd_receipt(rest),
        "distill" => cmd_distill(rest),
        "tasks" => cmd_tasks(rest),
        "mcp" => cmd_mcp(rest),
        "scan-skills" => cmd_scan_skills(rest),
        "validate-pack" => cmd_validate_pack(rest),
        "validate-kit" => cmd_validate_kit(rest),
        "eval" => cmd_eval(rest),
        "run" => cmd_run(rest),
        "guard" => cmd_guard(rest),
        "pr-check" => cmd_pr_check(rest),
        "fragment" => cmd_fragment(rest),
        "orchestrate" => cmd_orchestrate(rest),
        "schema" => cmd_schema(rest),
        other => {
            eprintln!("error: unknown command '{other}' (run `interlinked --help`)");
            2
        }
    }
}

fn print_help() {
    println!(
        "\
interlinked v{version} — Thin, zero-dependency Rust agent harness

USAGE:
  interlinked <command> [options]

COMMANDS:
  version         Show binary version and OS sandbox backend (--json)
  init            Bootstrap .agents/interlinked.toml and AGENTS.md (--target, --packs, --domains, --level, --sandbox, --compile-gates, --stealth, --emit-agents, --emit-commands, --force, --json)
  inspect         Detect stacks, domains, and preset for a repository (--target, --json)
  apply           Install or refresh the hub + catalog from detected or explicit packs (--target, --packs, --domains, --preset, --stealth, --emit-agents, --emit-commands, --force, --json)
  upgrade         Refresh unmodified catalog files from the lockfile (--target, --dry-run, --json)
  budget          Measure always-loaded context token rent (--target, --json)
  setup-global    Register global hooks & MCP once across supported runtimes (--home, --dry-run, --json)
  install-hooks   Install or remove repo-local lifecycle hooks across 9 runtimes (--target, --agent, --dry-run, --uninstall, --json)
  sync            Sync local kit templates into INTERLINKED_HOME registry (--from, --json)
  hook            Run lifecycle hook (--runtime <rt> --event <ev> [--target <dir>])
  autonomy        Manage autonomy policy (show | set <lvl> | allow <fam> | deny <fam> | remove <fam> | simulate <cmd>)
  compile-gates   Compile deterministic quality-gate files (--target, --dry-run, --force, --json)
  exec            Evaluate policy and execute a command inside OS sandbox (--target, --sandbox, --timeout, --no-scrub, --allow-ask -- <cmd> [args...])
  verify / check  Verify AGENTS.md budget, placeholders, links, and pack rules (--target, --json)
  doctor          Score repository harness health 0-100 / A-F (--target, --json)
  map             Generate PageRank polyglot symbol map (--target, --max-files, --json)
  impact          Compute dependent files and affected tests (--target, --files <csv>, --json)
  matrix          Generate IPOG t-way combinatorial covering array (--spec, --file, --strength, --seed, --json)
  receipt         Inspect or reset Proof-of-Use telemetry receipt (--target, --reset, --json)
  distill         Distill receipt telemetry into recommendations (--target, --json)
  tasks           Manage PID-leased task queue (list | ready | add | claim | done)
  run             Execute command under context-efficient backpressure & stuck-loop guard (--target, --max-lines, --label, --timeout, --reset-loop, --json -- <cmd>)
  guard           Guard staged files, paths, and commit messages against secrets & AI trailers (--target, --staged, --commit-msg, --scan-paths, --allow-ai-trailers, --json)
  pr-check        Check PR non-lockfile LOC budget and governance scope isolation (--target, --base, --max-loc, --strict, --json)
  fragment        Manage conflict-free Markdown changelog fragments (new | list | preview | rollup)
  orchestrate     Plan disjoint worker shards, check status, or verify fan-in (plan | status | verify)
  scan-skills     Scan skills and rules for prompt injection, BiDi Unicode, and exfil threats (--target, --json)
  validate-pack   Validate a stack or domain pack.json manifest and frontmatter (--pack, --kit-root, --json)
  validate-kit    Validate full interlinked kit repository parity, packs, links, and security (--target, --json)
  eval            Validate empirical 3-arm eval suite, check fixtures, or export matrix (--validate, --check-fixtures, --export-matrix, --tasks, --format, --json)
  mcp             Start MCP JSON-RPC 2.0 server over stdio or Streamable HTTP (--target, --http, --endpoint, --auth-token, --allow-origin, --no-auth, --max-requests)
  schema          Emit JSON Schema Draft 2020-12 for CLI commands (--command <name>)
  help            Show this usage guide",
        version = interlinked_core::VERSION
    );
}

fn resolve_target(opt: Option<&str>) -> PathBuf {
    match opt {
        Some(p) if !p.trim().is_empty() => PathBuf::from(p),
        _ => env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    }
}

fn parse_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn next_flag_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn fail_err(msg: &str) -> i32 {
    eprintln!("error: {msg}");
    1
}

fn fail_usage(msg: &str) -> i32 {
    eprintln!("error: {msg}");
    2
}

// ---- version ----

fn cmd_version(args: &[String]) -> i32 {
    let as_json = args.iter().any(|a| a == "--json");
    let caps = platform_capabilities();
    if as_json {
        let mut root = BTreeMap::new();
        root.insert(
            "version".to_string(),
            JsonValue::Str(interlinked_core::VERSION.to_string()),
        );
        root.insert("runtime".to_string(), JsonValue::Str("rust".to_string()));
        root.insert(
            "sandbox".to_string(),
            JsonValue::Str(caps.backend.to_string()),
        );
        println!("{}", JsonValue::Object(root).to_compact_string());
    } else {
        println!(
            "interlinked {} (rust, sandbox: {})",
            interlinked_core::VERSION,
            caps.backend
        );
    }
    0
}

// ---- init ----

fn cmd_init(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut packs: Option<Vec<String>> = None;
    let mut domains: Vec<String> = Vec::new();
    let mut level: Option<AutonomyLevel> = None;
    let mut sandbox: Option<SandboxMode> = None;
    let mut compile = false;
    let mut force = false;
    let mut stealth = false;
    let mut emit_agents = false;
    let mut emit_commands = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--packs" => match next_flag_val(args, &mut i, "--packs") {
                Ok(v) => packs = Some(parse_csv(v)),
                Err(e) => return fail_usage(&e),
            },
            "--domains" => match next_flag_val(args, &mut i, "--domains") {
                Ok(v) => domains = parse_csv(v),
                Err(e) => return fail_usage(&e),
            },
            "--level" => match next_flag_val(args, &mut i, "--level") {
                Ok(v) => match AutonomyLevel::from_name(v) {
                    Some(lvl) => level = Some(lvl),
                    None => return fail_usage(&format!("invalid autonomy level '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--sandbox" => match next_flag_val(args, &mut i, "--sandbox") {
                Ok(v) => match SandboxMode::from_name(v) {
                    Some(mode) => sandbox = Some(mode),
                    None => return fail_usage(&format!("invalid sandbox mode '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--compile-gates" => compile = true,
            "--force" => force = true,
            "--stealth" => stealth = true,
            "--emit-agents" => emit_agents = true,
            "--emit-commands" => emit_commands = true,
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for init")),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    let opts = InitOptions {
        packs,
        domains,
        level,
        sandbox,
        compile_gates: compile,
        force,
        stealth,
        emit_agents,
        emit_commands,
    };

    match run_init(&root, &opts) {
        Ok(report) => {
            if as_json {
                println!("{}", report.to_json().to_pretty_string().trim_end());
            } else {
                println!(
                    "Initialized interlinked v{} in {} (level=L{}, packs=[{}], domains=[{}], AGENTS.md={})",
                    report.config.version,
                    root.display(),
                    report.config.level.as_u8(),
                    report.config.packs.join(", "),
                    report.config.domains.join(", "),
                    report.agents_status
                );
                for g in &report.gates {
                    println!("  gate {}: {}", g.rel_path, gate_status_label(g.status));
                }
            }
            0
        }
        Err(err) => fail_err(&err.to_string()),
    }
}

fn parse_target_json_flag(
    args: &[String],
    cmd: &str,
) -> Result<(std::path::PathBuf, bool), String> {
    let mut target: Option<String> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--json" => as_json = true,
            other => return Err(format!("unknown option '{other}' for {cmd}")),
        }
        i += 1;
    }
    Ok((resolve_target(target.as_deref()), as_json))
}

fn cmd_inspect(args: &[String]) -> i32 {
    let (root, _) = match parse_target_json_flag(args, "inspect") {
        Ok(v) => v,
        Err(e) => return fail_usage(&e),
    };
    match crate::catalog::run_inspect(&root) {
        Ok(report) => {
            println!("{}", report.to_pretty_string().trim_end());
            0
        }
        Err(err) => fail_err(&err.to_string()),
    }
}

fn cmd_apply(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut packs: Option<Vec<String>> = None;
    let mut domains: Vec<String> = Vec::new();
    let mut preset: Option<String> = None;
    let mut force = false;
    let mut stealth = false;
    let mut emit_agents = false;
    let mut emit_commands = false;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--packs" => match next_flag_val(args, &mut i, "--packs") {
                Ok(v) => packs = Some(parse_csv(v)),
                Err(e) => return fail_usage(&e),
            },
            "--domains" => match next_flag_val(args, &mut i, "--domains") {
                Ok(v) => domains = parse_csv(v),
                Err(e) => return fail_usage(&e),
            },
            "--preset" => match next_flag_val(args, &mut i, "--preset") {
                Ok(v) => preset = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--force" => force = true,
            "--stealth" => stealth = true,
            "--emit-agents" => emit_agents = true,
            "--emit-commands" => emit_commands = true,
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for apply")),
        }
        i += 1;
    }
    let root = resolve_target(target.as_deref());
    match crate::catalog::run_apply(
        &root,
        &crate::catalog::ApplyOptions {
            packs,
            domains,
            preset,
            force,
            stealth,
            emit_agents,
            emit_commands,
        },
    ) {
        Ok(report) => {
            if as_json {
                println!("{}", report.to_pretty_string().trim_end());
            } else {
                println!("Applied catalog in {}", root.display());
            }
            0
        }
        Err(err) => fail_err(&err.to_string()),
    }
}

fn cmd_upgrade(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--dry-run" => dry_run = true,
            "--json" => {}
            other => return fail_usage(&format!("unknown option '{other}' for upgrade")),
        }
        i += 1;
    }
    let root = resolve_target(target.as_deref());
    match crate::catalog::run_upgrade(&root, dry_run) {
        Ok(report) => {
            println!("{}", report.to_pretty_string().trim_end());
            0
        }
        Err(err) => fail_err(&err.to_string()),
    }
}

fn cmd_budget(args: &[String]) -> i32 {
    let (root, _) = match parse_target_json_flag(args, "budget") {
        Ok(v) => v,
        Err(e) => return fail_usage(&e),
    };
    let report = crate::catalog::run_budget(&root, 6000, 160);
    println!("{}", report.to_pretty_string().trim_end());
    if report.get("ok").and_then(JsonValue::as_bool) == Some(true) {
        0
    } else {
        1
    }
}

// ---- setup-global ----

fn cmd_setup_global(args: &[String]) -> i32 {
    let mut home_override: Option<String> = None;
    let mut dry_run = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--home" => match next_flag_val(args, &mut i, "--home") {
                Ok(v) => home_override = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--dry-run" => dry_run = true,
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for setup-global")),
        }
        i += 1;
    }

    let Some(home) = home_override.map(PathBuf::from).or_else(home_dir) else {
        return fail_err("unable to determine home directory; pass --home <dir>");
    };

    match run_setup_global(&home, dry_run) {
        Ok(entries) => {
            if as_json {
                let mut root = BTreeMap::new();
                root.insert("ok".to_string(), JsonValue::Bool(true));
                root.insert("dryRun".to_string(), JsonValue::Bool(dry_run));
                root.insert(
                    "home".to_string(),
                    JsonValue::Str(home.to_string_lossy().replace('\\', "/")),
                );
                root.insert(
                    "entries".to_string(),
                    JsonValue::Array(entries.iter().map(|e| e.to_json()).collect()),
                );
                println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
            } else {
                for entry in &entries {
                    println!(
                        "{:<18} {:<15} {}",
                        entry.runtime,
                        entry.status,
                        entry.path.display()
                    );
                }
            }
            0
        }
        Err(err) => fail_err(&err.to_string()),
    }
}

// ---- sync ----

fn cmd_sync(args: &[String]) -> i32 {
    let mut from_dir: Option<String> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" => match next_flag_val(args, &mut i, "--from") {
                Ok(v) => from_dir = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for sync")),
        }
        i += 1;
    }

    let kit_root = resolve_target(from_dir.as_deref());
    let reg = Registry::open_default();
    match reg.sync_from_local_kit(&kit_root) {
        Ok(count) => {
            if as_json {
                let mut root = BTreeMap::new();
                root.insert("ok".to_string(), JsonValue::Bool(true));
                root.insert(
                    "syncedFiles".to_string(),
                    JsonValue::Int(i64::try_from(count).unwrap_or(i64::MAX)),
                );
                root.insert(
                    "registryRoot".to_string(),
                    JsonValue::Str(reg.live_root().to_string_lossy().replace('\\', "/")),
                );
                println!("{}", JsonValue::Object(root).to_compact_string());
            } else {
                println!("Synced {count} file(s) into {}", reg.live_root().display());
            }
            0
        }
        Err(err) => fail_err(&err.to_string()),
    }
}

// ---- hook ----

fn cmd_install_hooks(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut agent = "git".to_string();
    let mut dry_run = false;
    let mut uninstall = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--agent" => match next_flag_val(args, &mut i, "--agent") {
                Ok(v) => agent = v.to_string(),
                Err(e) => return fail_usage(&e),
            },
            "--dry-run" => dry_run = true,
            "--uninstall" => uninstall = true,
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for install-hooks")),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    match run_install_hooks(&root, &agent, dry_run, uninstall) {
        Ok(entries) => {
            if as_json {
                let mut m = BTreeMap::new();
                m.insert("ok".to_string(), JsonValue::Bool(true));
                m.insert("dryRun".to_string(), JsonValue::Bool(dry_run));
                m.insert("uninstall".to_string(), JsonValue::Bool(uninstall));
                m.insert(
                    "entries".to_string(),
                    JsonValue::Array(entries.iter().map(|e| e.to_json()).collect()),
                );
                println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
            } else {
                for e in &entries {
                    println!("{}: {} ({})", e.runtime, e.path.display(), e.status);
                }
            }
            0
        }
        Err(err) => fail_err(&err.to_string()),
    }
}

fn cmd_hook(args: &[String]) -> i32 {
    let mut runtime_str: Option<String> = None;
    let mut event_str: Option<String> = None;
    let mut target: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--runtime" => match next_flag_val(args, &mut i, "--runtime") {
                Ok(v) => runtime_str = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--event" => match next_flag_val(args, &mut i, "--event") {
                Ok(v) => event_str = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            other => return fail_usage(&format!("unknown option '{other}' for hook")),
        }
        i += 1;
    }

    let Some(rt) = runtime_str.as_deref().and_then(RuntimeKind::from_name) else {
        return fail_usage(
            "missing or invalid --runtime (antigravity|claude|cursor|opencode|gemini|codex|copilot|windsurf)",
        );
    };
    let Some(ev) = event_str.as_deref().and_then(HookEvent::from_name) else {
        return fail_usage("missing or invalid --event (session-start|pre-tool|post-tool|stop)");
    };

    let mut stdin_text = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_text);

    let root = resolve_target(target.as_deref());
    let (code, output) = run_hook(&root, rt, ev, &stdin_text);
    println!("{output}");
    code
}

// ---- autonomy ----

fn cmd_autonomy(args: &[String]) -> i32 {
    let Some((action, rest)) = args.split_first() else {
        return fail_usage("autonomy requires subcommand: show|set|allow|deny|remove|simulate");
    };

    let mut target: Option<String> = None;
    let mut as_json = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--target" => match next_flag_val(rest, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--json" => as_json = true,
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    match action.as_str() {
        "show" => autonomy_show(&root, as_json),
        "set" => {
            let Some(raw) = positional.first() else {
                return fail_usage("autonomy set requires <0..4|name>");
            };
            let Some(lvl) = AutonomyLevel::from_name(raw) else {
                return fail_usage(&format!("invalid autonomy level '{raw}'"));
            };
            autonomy_mutate(&root, as_json, |cfg| {
                cfg.level = lvl;
            })
        }
        "allow" => {
            let fam = positional.join(" ");
            if fam.trim().is_empty() {
                return fail_usage("autonomy allow requires <family>");
            }
            autonomy_mutate(&root, as_json, |cfg| {
                cfg.deny.retain(|x| !x.eq_ignore_ascii_case(&fam));
                if !cfg.allow.iter().any(|x| x.eq_ignore_ascii_case(&fam)) {
                    cfg.allow.push(fam.clone());
                }
            })
        }
        "deny" => {
            let fam = positional.join(" ");
            if fam.trim().is_empty() {
                return fail_usage("autonomy deny requires <family>");
            }
            autonomy_mutate(&root, as_json, |cfg| {
                cfg.allow.retain(|x| !x.eq_ignore_ascii_case(&fam));
                if !cfg.deny.iter().any(|x| x.eq_ignore_ascii_case(&fam)) {
                    cfg.deny.push(fam.clone());
                }
            })
        }
        "remove" => {
            let fam = positional.join(" ");
            if fam.trim().is_empty() {
                return fail_usage("autonomy remove requires <family>");
            }
            autonomy_mutate(&root, as_json, |cfg| {
                cfg.allow.retain(|x| !x.eq_ignore_ascii_case(&fam));
                cfg.deny.retain(|x| !x.eq_ignore_ascii_case(&fam));
            })
        }
        "simulate" => {
            let cmd = positional.join(" ");
            if cmd.trim().is_empty() {
                return fail_usage("autonomy simulate requires <command>");
            }
            autonomy_simulate(&root, &cmd, as_json)
        }
        other => fail_usage(&format!("unknown autonomy subcommand '{other}'")),
    }
}

fn autonomy_json(cfg: &RepoConfig) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "level".to_string(),
        JsonValue::Int(i64::from(cfg.level.as_u8())),
    );
    m.insert(
        "profile".to_string(),
        JsonValue::Str(cfg.level.profile_name().to_string()),
    );
    m.insert(
        "stopGate".to_string(),
        JsonValue::Str(cfg.stop_gate.as_str().to_string()),
    );
    m.insert(
        "allow".to_string(),
        JsonValue::Array(cfg.allow.iter().cloned().map(JsonValue::Str).collect()),
    );
    m.insert(
        "deny".to_string(),
        JsonValue::Array(cfg.deny.iter().cloned().map(JsonValue::Str).collect()),
    );
    JsonValue::Object(m)
}

fn autonomy_show(root: &Path, as_json: bool) -> i32 {
    let cfg = match RepoConfig::load_or_default(root) {
        Ok(c) => c,
        Err(err) => return fail_err(&err.to_string()),
    };
    if as_json {
        println!("{}", autonomy_json(&cfg).to_pretty_string().trim_end());
    } else {
        println!(
            "Autonomy: L{} ({}) | stop_gate={}",
            cfg.level.as_u8(),
            cfg.level.profile_name(),
            cfg.stop_gate.as_str()
        );
        println!("  allow: [{}]", cfg.allow.join(", "));
        println!("  deny:  [{}]", cfg.deny.join(", "));
    }
    0
}

fn autonomy_mutate<F: FnOnce(&mut RepoConfig)>(root: &Path, as_json: bool, f: F) -> i32 {
    let mut cfg = match RepoConfig::load_or_default(root) {
        Ok(c) => c,
        Err(err) => return fail_err(&err.to_string()),
    };
    f(&mut cfg);
    if let Err(err) = cfg.save(root) {
        return fail_err(&err.to_string());
    }
    if as_json {
        println!("{}", autonomy_json(&cfg).to_pretty_string().trim_end());
    } else {
        println!(
            "Updated autonomy: L{} ({}) | allow=[{}] | deny=[{}]",
            cfg.level.as_u8(),
            cfg.level.profile_name(),
            cfg.allow.join(", "),
            cfg.deny.join(", ")
        );
    }
    0
}

fn autonomy_simulate(root: &Path, cmd: &str, as_json: bool) -> i32 {
    let cfg = match RepoConfig::load_or_default(root) {
        Ok(c) => c,
        Err(err) => {
            let reason = format!("Malformed config (fail-closed): {err}");
            if as_json {
                let mut m = BTreeMap::new();
                m.insert("command".to_string(), JsonValue::Str(cmd.to_string()));
                m.insert("decision".to_string(), JsonValue::Str("deny".to_string()));
                m.insert(
                    "matchedRule".to_string(),
                    JsonValue::Str("malformed-config".to_string()),
                );
                m.insert("reason".to_string(), JsonValue::Str(reason));
                println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
            } else {
                println!("decision=deny | rule=malformed-config | {reason}");
            }
            return 0;
        }
    };

    let eval = interlinked_policy::evaluate_command(&cfg, cmd);
    if as_json {
        let mut m = BTreeMap::new();
        m.insert("command".to_string(), JsonValue::Str(cmd.to_string()));
        m.insert(
            "decision".to_string(),
            JsonValue::Str(eval.decision.as_str().to_string()),
        );
        m.insert(
            "level".to_string(),
            JsonValue::Int(i64::from(eval.level.as_u8())),
        );
        m.insert(
            "profile".to_string(),
            JsonValue::Str(eval.level.profile_name().to_string()),
        );
        m.insert(
            "families".to_string(),
            JsonValue::Array(eval.families.iter().cloned().map(JsonValue::Str).collect()),
        );
        m.insert("matchedRule".to_string(), JsonValue::Str(eval.matched_rule));
        m.insert("reason".to_string(), JsonValue::Str(eval.reason));
        m.insert(
            "homographWarning".to_string(),
            match eval.homograph_warning {
                Some(w) => JsonValue::Str(w),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "controlPlaneHit".to_string(),
            match eval.control_plane_hit {
                Some(hit) => JsonValue::Str(hit),
                None => JsonValue::Null,
            },
        );
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        println!(
            "decision={} | level=L{} | rule={} | {}",
            eval.decision.as_str(),
            eval.level.as_u8(),
            eval.matched_rule,
            eval.reason
        );
    }
    0
}

// ---- compile-gates ----

fn cmd_compile_gates(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut dry_run = false;
    let mut force = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--dry-run" => dry_run = true,
            "--force" => force = true,
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for compile-gates")),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    let cfg = match RepoConfig::load_or_default(&root) {
        Ok(c) => c,
        Err(err) => return fail_err(&err.to_string()),
    };

    match interlinked_gates::compile_gates(&root, &cfg, dry_run, force) {
        Ok(gates) => {
            if as_json {
                let items: Vec<JsonValue> = gates
                    .iter()
                    .map(|g| {
                        let mut m = BTreeMap::new();
                        m.insert("path".to_string(), JsonValue::Str(g.rel_path.clone()));
                        m.insert(
                            "kind".to_string(),
                            JsonValue::Str(g.kind.as_str().to_string()),
                        );
                        m.insert(
                            "status".to_string(),
                            JsonValue::Str(gate_status_label(g.status).to_string()),
                        );
                        JsonValue::Object(m)
                    })
                    .collect();
                let mut out = BTreeMap::new();
                out.insert("ok".to_string(), JsonValue::Bool(true));
                out.insert("dryRun".to_string(), JsonValue::Bool(dry_run));
                out.insert("gates".to_string(), JsonValue::Array(items));
                println!("{}", JsonValue::Object(out).to_pretty_string().trim_end());
            } else {
                for g in &gates {
                    println!("{:<20} {}", g.rel_path, gate_status_label(g.status));
                }
            }
            0
        }
        Err(err) => fail_err(&err.to_string()),
    }
}

// ---- exec ----

fn cmd_exec(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut sandbox_override: Option<SandboxMode> = None;
    let mut timeout_override: Option<u64> = None;
    let mut no_scrub = false;
    let mut allow_ask = false;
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
            "--sandbox" => match next_flag_val(args, &mut i, "--sandbox") {
                Ok(v) => match SandboxMode::from_name(v) {
                    Some(m) => sandbox_override = Some(m),
                    None => return fail_usage(&format!("invalid sandbox mode '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--timeout" => match next_flag_val(args, &mut i, "--timeout") {
                Ok(v) => match v.parse::<u64>() {
                    Ok(secs) => timeout_override = Some(secs),
                    Err(_) => return fail_usage(&format!("invalid timeout seconds '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--no-scrub" => no_scrub = true,
            "--allow-ask" => allow_ask = true,
            other if other.starts_with('-') => {
                return fail_usage(&format!("unknown option '{other}' for exec"));
            }
            _ => {
                cmd_parts.extend(args[i..].iter().cloned());
                break;
            }
        }
        i += 1;
    }

    let Some((program, prog_args)) = cmd_parts.split_first() else {
        return fail_usage("exec requires -- <program> [args...]");
    };

    let root = resolve_target(target.as_deref());
    let cfg = match RepoConfig::load_or_default(&root) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("policy blocked (fail-closed): {err}");
            return 126;
        }
    };

    let policy_cmd = format_policy_command(program, prog_args);
    let eval = interlinked_policy::evaluate_command(&cfg, &policy_cmd);
    match eval.decision {
        Decision::Deny => {
            eprintln!("policy denied [{}]: {}", eval.matched_rule, eval.reason);
            return 126;
        }
        Decision::Ask if !allow_ask => {
            eprintln!(
                "policy requires approval [{}]: {} (pass --allow-ask to override)",
                eval.matched_rule, eval.reason
            );
            return 126;
        }
        Decision::Ask | Decision::Allow => {}
    }

    let req = ExecRequest {
        program: program.clone(),
        args: prog_args.to_vec(),
        cwd: root,
        sandbox: sandbox_override.unwrap_or(cfg.sandbox),
        timeout_secs: timeout_override.unwrap_or(cfg.timeout_secs),
        scrub_secrets: !no_scrub,
    };

    match run_sandboxed(&req) {
        Ok(res) => {
            if !res.stdout.is_empty() {
                print!("{}", res.stdout);
            }
            if !res.stderr.is_empty() {
                eprint!("{}", res.stderr);
            }
            res.exit_code
        }
        Err(err) => fail_err(&err.to_string()),
    }
}

fn format_policy_command(program: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(shell_quote_if_needed(program));
    for arg in args {
        parts.push(shell_quote_if_needed(arg));
    }
    parts.join(" ")
}

fn shell_quote_if_needed(token: &str) -> String {
    if token.is_empty()
        || token
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '"' | '\''))
    {
        let escaped = token.replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        token.to_string()
    }
}

// ---- verify / doctor / map / impact / receipt / distill ----

fn cmd_verify(args: &[String]) -> i32 {
    let (target, as_json) = match parse_target_json(args, "verify") {
        Ok(v) => v,
        Err(e) => return fail_usage(&e),
    };
    let root = resolve_target(target.as_deref());
    let report = match RepoConfig::load_or_default(&root) {
        Ok(cfg) => interlinked_mcp::verify::run_verify(&root, &cfg),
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

fn cmd_doctor(args: &[String]) -> i32 {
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

fn cmd_map(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut max_files: usize = 50;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--max-files" => match next_flag_val(args, &mut i, "--max-files") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) => max_files = n,
                    Err(_) => return fail_usage(&format!("invalid --max-files '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for map")),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    let (files, topology) = interlinked_mcp::map::build_repo_map_with_topology(&root, max_files);
    if as_json {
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

fn cmd_impact(args: &[String]) -> i32 {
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

fn cmd_matrix(args: &[String]) -> i32 {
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

fn cmd_receipt(args: &[String]) -> i32 {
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

fn cmd_distill(args: &[String]) -> i32 {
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

// ---- tasks ----

fn cmd_tasks(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut as_json = false;
    let mut id_opt: Option<String> = None;
    let mut title_opt: Option<String> = None;
    let mut owner_opt: Option<String> = None;
    let mut pid_opt: Option<u32> = None;
    let mut files: Vec<String> = Vec::new();
    let mut depends_on: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--id" => match next_flag_val(args, &mut i, "--id") {
                Ok(v) => id_opt = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--title" => match next_flag_val(args, &mut i, "--title") {
                Ok(v) => title_opt = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--owner" => match next_flag_val(args, &mut i, "--owner") {
                Ok(v) => owner_opt = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--pid" | "--owner-pid" => match next_flag_val(args, &mut i, "--pid") {
                Ok(v) => match v.parse::<u32>() {
                    Ok(p) => pid_opt = Some(p),
                    Err(_) => return fail_usage(&format!("invalid --pid '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--evidence" => {
                if let Err(e) = next_flag_val(args, &mut i, "--evidence") {
                    return fail_usage(&e);
                }
            }
            "--files" => match next_flag_val(args, &mut i, "--files") {
                Ok(v) => files.extend(parse_csv(v)),
                Err(e) => return fail_usage(&e),
            },
            "--depends-on" => match next_flag_val(args, &mut i, "--depends-on") {
                Ok(v) => depends_on.extend(parse_csv(v)),
                Err(e) => return fail_usage(&e),
            },
            "--json" => as_json = true,
            other if other.starts_with('-') => {
                return fail_usage(&format!("unknown option '{other}' for tasks"));
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let Some((action, pos_rest)) = positional.split_first() else {
        return fail_usage("tasks requires subcommand: list|ready|add|claim|done");
    };

    let root = resolve_target(target.as_deref());
    match action.as_str() {
        "list" => print_task_list(interlinked_mcp::tasks::load_tasks(&root), as_json),
        "ready" => print_task_list(interlinked_mcp::tasks::ready_tasks(&root), as_json),
        "add" => {
            let id = id_opt.or_else(|| pos_rest.first().cloned());
            let title = title_opt.or_else(|| {
                if pos_rest.len() > 1 {
                    Some(pos_rest[1..].join(" "))
                } else {
                    None
                }
            });
            let (Some(id), Some(title)) = (id, title) else {
                return fail_usage(
                    "tasks add requires <id> <title> (or --id <id> --title <title>)",
                );
            };
            print_single_task(
                interlinked_mcp::tasks::add_task(&root, &id, &title, files, depends_on),
                as_json,
            )
        }
        "claim" => {
            let Some(id) = id_opt.or_else(|| pos_rest.first().cloned()) else {
                return fail_usage("tasks claim requires <id>");
            };
            let owner = owner_opt
                .or_else(|| pos_rest.get(1).cloned())
                .unwrap_or_else(|| "agent".to_string());
            let pid = pid_opt.unwrap_or_else(std::process::id);
            print_single_task(
                interlinked_mcp::tasks::claim_task(&root, &id, &owner, pid),
                as_json,
            )
        }
        "done" => {
            let Some(id) = id_opt.or_else(|| pos_rest.first().cloned()) else {
                return fail_usage("tasks done requires <id>");
            };
            print_single_task(interlinked_mcp::tasks::done_task(&root, &id), as_json)
        }
        other => fail_usage(&format!("unknown tasks subcommand '{other}'")),
    }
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

// ---- mcp ----

fn cmd_mcp(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut http_bind: Option<String> = None;
    let mut endpoint = "/mcp".to_string();
    let mut auth_token: Option<String> = None;
    let mut allowed_origins: Vec<String> = Vec::new();
    let mut allow_unauthenticated_loopback = false;
    let mut max_requests: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--http" => match next_flag_val(args, &mut i, "--http") {
                Ok(v) => http_bind = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--endpoint" => match next_flag_val(args, &mut i, "--endpoint") {
                Ok(v) => endpoint = v.to_string(),
                Err(e) => return fail_usage(&e),
            },
            "--auth-token" => match next_flag_val(args, &mut i, "--auth-token") {
                Ok(v) => {
                    if !v.trim().is_empty() {
                        auth_token = Some(v.to_string());
                    }
                }
                Err(e) => return fail_usage(&e),
            },
            "--allow-origin" => match next_flag_val(args, &mut i, "--allow-origin") {
                Ok(v) => allowed_origins.extend(parse_csv(v)),
                Err(e) => return fail_usage(&e),
            },
            "--no-auth" | "--allow-unauthenticated-loopback" => {
                allow_unauthenticated_loopback = true;
            }
            "--max-requests" => match next_flag_val(args, &mut i, "--max-requests") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) => max_requests = Some(n),
                    Err(_) => return fail_usage(&format!("invalid --max-requests '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            other => return fail_usage(&format!("unknown option '{other}' for mcp")),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    let reg = Registry::open_default();

    if let Some(bind_addr) = http_bind {
        let resolved_token = auth_token.or_else(|| {
            env::var("INTERLINKED_MCP_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
        let cfg = interlinked_mcp::http::HttpMcpConfig {
            bind_addr,
            endpoint,
            auth_token: resolved_token,
            allow_unauthenticated_loopback,
            allowed_origins,
            max_requests,
        };
        match interlinked_mcp::http::serve_http(&cfg, &root, &reg) {
            Ok(()) => 0,
            Err(err) => fail_err(&err.to_string()),
        }
    } else {
        match interlinked_mcp::server::serve_stdio(&root, &reg) {
            Ok(()) => 0,
            Err(err) => fail_err(&err.to_string()),
        }
    }
}

// ---- scan-skills / validate-pack / validate-kit / eval ----

fn cmd_scan_skills(args: &[String]) -> i32 {
    let (target, as_json) = match parse_target_json(args, "scan-skills") {
        Ok(v) => v,
        Err(e) => return fail_usage(&e),
    };
    let root = resolve_target(target.as_deref());
    run_scan_skills_cmd(&root, as_json)
}

fn cmd_validate_pack(args: &[String]) -> i32 {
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

fn cmd_validate_kit(args: &[String]) -> i32 {
    let (target, as_json) = match parse_target_json(args, "validate-kit") {
        Ok(v) => v,
        Err(e) => return fail_usage(&e),
    };
    let root = resolve_target(target.as_deref());
    run_validate_kit_cmd(&root, as_json)
}

fn cmd_eval(args: &[String]) -> i32 {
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
            "--tasks" | "--tasks-file" => match next_flag_val(args, &mut i, "--tasks") {
                Ok(v) => tasks_path = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--format" => match next_flag_val(args, &mut i, "--format") {
                Ok("markdown") => format = EvalFormat::Markdown,
                Ok("json") => format = EvalFormat::Json,
                Ok(other) => {
                    return fail_usage(&format!(
                        "invalid --format '{other}' (expected markdown or json)"
                    ));
                }
                Err(e) => return fail_usage(&e),
            },
            "--trials" => match next_flag_val(args, &mut i, "--trials") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) if n >= 1 => trials = n,
                    _ => return fail_usage(&format!("invalid --trials '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--out" => match next_flag_val(args, &mut i, "--out") {
                Ok(v) => out_path = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--json" => as_json_flag = true,
            other => return fail_usage(&format!("unknown option '{other}' for eval")),
        }
        i += 1;
    }

    if as_json_flag {
        format = EvalFormat::Json;
    }
    let opts = EvalCliOptions {
        action: action.unwrap_or(EvalAction::Validate),
        tasks_path,
        format,
        trials,
        out_path,
    };
    run_eval_cmd(&opts)
}

// ---- run / guard / pr-check / fragment / orchestrate ----

fn cmd_run(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut max_lines: usize = 80;
    let mut label: Option<String> = None;
    let mut timeout_secs: u64 = 300;
    let mut reset_loop = false;
    let mut as_json = false;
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
                    Ok(n) if n >= 1 => max_lines = n,
                    _ => return fail_usage(&format!("invalid --max-lines '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--label" => match next_flag_val(args, &mut i, "--label") {
                Ok(v) => label = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--timeout" => match next_flag_val(args, &mut i, "--timeout") {
                Ok(v) => match v.parse::<u64>() {
                    Ok(secs) => timeout_secs = secs,
                    Err(_) => return fail_usage(&format!("invalid --timeout '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--reset-loop" => reset_loop = true,
            "--json" => as_json = true,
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
    let opts = RunOptions {
        max_lines,
        label,
        timeout_secs,
        reset_loop,
        as_json,
    };
    run_backpressure_cmd(&root, &cmd_parts, &opts)
}

fn cmd_guard(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut staged = false;
    let mut commit_msg: Option<String> = None;
    let mut scan_paths: Vec<String> = Vec::new();
    let mut allow_ai_trailers = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--staged" => staged = true,
            "--commit-msg" => match next_flag_val(args, &mut i, "--commit-msg") {
                Ok(v) => commit_msg = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--scan-paths" => match next_flag_val(args, &mut i, "--scan-paths") {
                Ok(v) => scan_paths.extend(parse_csv(v)),
                Err(e) => return fail_usage(&e),
            },
            "--allow-ai-trailers" => allow_ai_trailers = true,
            "--allow-main" | "--allow-constitution-edit" | "--allow-migration-edit" => {}
            "--owner" => {
                if let Err(e) = next_flag_val(args, &mut i, "--owner") {
                    return fail_usage(&e);
                }
            }
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for guard")),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    let opts = GuardOptions {
        staged,
        commit_msg,
        scan_paths,
        allow_ai_trailers,
        as_json,
    };
    run_guard_cmd(&root, &opts)
}

fn cmd_pr_check(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut base: Option<String> = None;
    let mut max_loc: usize = 400;
    let mut strict = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--base" => match next_flag_val(args, &mut i, "--base") {
                Ok(v) => base = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--max-loc" => match next_flag_val(args, &mut i, "--max-loc") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) if n >= 1 => max_loc = n,
                    _ => return fail_usage(&format!("invalid --max-loc '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--strict" => strict = true,
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for pr-check")),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    let opts = PrCheckOptions {
        base,
        max_loc,
        strict,
        as_json,
    };
    run_pr_check_cmd(&root, &opts)
}

fn cmd_fragment(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut dir = "docs/fragments".to_string();
    let mut title: Option<String> = None;
    let mut kind = "changed".to_string();
    let mut id: Option<String> = None;
    let mut body: Option<String> = None;
    let mut into: Option<String> = None;
    let mut heading: Option<String> = None;
    let mut keep = false;
    let mut dry_run = false;
    let mut as_json = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--dir" => match next_flag_val(args, &mut i, "--dir") {
                Ok(v) => dir = v.to_string(),
                Err(e) => return fail_usage(&e),
            },
            "--title" => match next_flag_val(args, &mut i, "--title") {
                Ok(v) => title = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--kind" => match next_flag_val(args, &mut i, "--kind") {
                Ok(v) => kind = v.to_string(),
                Err(e) => return fail_usage(&e),
            },
            "--id" => match next_flag_val(args, &mut i, "--id") {
                Ok(v) => id = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--body" => match next_flag_val(args, &mut i, "--body") {
                Ok(v) => body = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--into" => match next_flag_val(args, &mut i, "--into") {
                Ok(v) => into = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--heading" => match next_flag_val(args, &mut i, "--heading") {
                Ok(v) => heading = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--keep" => keep = true,
            "--dry-run" => dry_run = true,
            "--json" => as_json = true,
            other if other.starts_with('-') => {
                return fail_usage(&format!("unknown option '{other}' for fragment"));
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let Some(sub) = positional.first().map(String::as_str) else {
        return fail_usage("fragment requires subcommand: new|list|preview|rollup");
    };

    let action = match sub {
        "new" => {
            let Some(t) = title else {
                return fail_usage("fragment new requires --title <title>");
            };
            FragmentAction::New {
                title: t,
                kind,
                id,
                body,
            }
        }
        "list" => FragmentAction::List,
        "preview" => FragmentAction::Preview { heading },
        "rollup" => {
            let Some(dest) = into else {
                return fail_usage("fragment rollup requires --into <file>");
            };
            FragmentAction::Rollup {
                into: dest,
                heading,
                keep,
                dry_run,
            }
        }
        other => return fail_usage(&format!("unknown fragment subcommand '{other}'")),
    };

    let root = resolve_target(target.as_deref());
    run_fragment_cmd(&root, &dir, &action, as_json)
}

fn cmd_orchestrate(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut goal: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut workers: usize = 3;
    let mut write_tasks = false;
    let mut as_json = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--goal" => match next_flag_val(args, &mut i, "--goal") {
                Ok(v) => goal = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--files" => match next_flag_val(args, &mut i, "--files") {
                Ok(v) => files.extend(parse_csv(v)),
                Err(e) => return fail_usage(&e),
            },
            "--workers" => match next_flag_val(args, &mut i, "--workers") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) => workers = n,
                    Err(_) => return fail_usage(&format!("invalid --workers '{v}'")),
                },
                Err(e) => return fail_usage(&e),
            },
            "--write-tasks" => write_tasks = true,
            "--json" => as_json = true,
            other if other.starts_with('-') => {
                return fail_usage(&format!("unknown option '{other}' for orchestrate"));
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let Some(sub) = positional.first().map(String::as_str) else {
        return fail_usage("orchestrate requires subcommand: plan|verify|status");
    };

    let action = match sub {
        "plan" => {
            let Some(g) = goal else {
                return fail_usage("orchestrate plan requires --goal <goal>");
            };
            OrchestrateAction::Plan {
                goal: g,
                files,
                workers,
                write_tasks,
            }
        }
        "status" => OrchestrateAction::Status,
        "verify" => OrchestrateAction::Verify,
        other => return fail_usage(&format!("unknown orchestrate subcommand '{other}'")),
    };

    let root = resolve_target(target.as_deref());
    run_orchestrate_cmd(&root, &action, as_json)
}

// ---- schema ----

fn cmd_schema(args: &[String]) -> i32 {
    let mut filter_cmd: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--command" => match next_flag_val(args, &mut i, "--command") {
                Ok(v) => filter_cmd = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            other => return fail_usage(&format!("unknown option '{other}' for schema")),
        }
        i += 1;
    }

    let schema = build_cli_schema(filter_cmd.as_deref());
    match schema {
        Some(val) => {
            println!("{}", val.to_pretty_string().trim_end());
            0
        }
        None => fail_usage(&format!(
            "unknown command '{}' for schema",
            filter_cmd.as_deref().unwrap_or("")
        )),
    }
}

fn build_cli_schema(filter: Option<&str>) -> Option<JsonValue> {
    let all_commands: &[(&str, &str, &[&str])] = &[
        (
            "version",
            "Print interlinked version and OS sandbox backend.",
            &["--json"],
        ),
        (
            "init",
            "Bootstrap AGENTS.md, .agents catalog, and interlinked.toml.",
            &[
                "--target",
                "--packs",
                "--domains",
                "--level",
                "--sandbox",
                "--compile-gates",
                "--stealth",
                "--emit-agents",
                "--emit-commands",
                "--force",
                "--json",
            ],
        ),
        (
            "inspect",
            "Detect stacks, domains, and preset for a repository.",
            &["--target", "--json"],
        ),
        (
            "apply",
            "Install or refresh the hub and catalog.",
            &[
                "--target",
                "--packs",
                "--domains",
                "--preset",
                "--stealth",
                "--emit-agents",
                "--emit-commands",
                "--force",
                "--json",
            ],
        ),
        (
            "upgrade",
            "Refresh unmodified catalog files from the lockfile.",
            &["--target", "--dry-run", "--json"],
        ),
        (
            "budget",
            "Measure always-loaded context token rent.",
            &["--target", "--json"],
        ),
        (
            "setup-global",
            "Register global runtime hooks and MCP config once.",
            &["--home", "--dry-run", "--json"],
        ),
        (
            "sync",
            "Sync local kit templates into INTERLINKED_HOME registry.",
            &["--from", "--json"],
        ),
        (
            "hook",
            "Execute lifecycle hook for a runtime and event.",
            &["--runtime", "--event", "--target"],
        ),
        (
            "autonomy",
            "Inspect, modify, or simulate repository autonomy policy.",
            &["--target", "--json"],
        ),
        (
            "compile-gates",
            "Compile deterministic quality-gate files from RepoConfig.",
            &["--target", "--dry-run", "--force", "--json"],
        ),
        (
            "exec",
            "Evaluate command policy and execute inside OS sandbox.",
            &[
                "--target",
                "--sandbox",
                "--timeout",
                "--no-scrub",
                "--allow-ask",
            ],
        ),
        (
            "verify",
            "Verify AGENTS.md budget, links, placeholders, and pack checks.",
            &["--target", "--json"],
        ),
        ("check", "Alias for verify.", &["--target", "--json"]),
        (
            "doctor",
            "Compute 0-100 health score and A-F grade.",
            &["--target", "--json"],
        ),
        (
            "map",
            "Generate PageRank polyglot symbol map.",
            &["--target", "--max-files", "--json"],
        ),
        (
            "impact",
            "Compute dependent files and affected tests.",
            &["--target", "--files", "--json"],
        ),
        (
            "matrix",
            "Generate deterministic IPOG t-way combinatorial covering array.",
            &["--spec", "--file", "--strength", "--seed", "--json"],
        ),
        (
            "receipt",
            "Inspect or reset Proof-of-Use telemetry receipt.",
            &["--target", "--reset", "--json"],
        ),
        (
            "distill",
            "Distill receipt telemetry into recommendations.",
            &["--target", "--json"],
        ),
        (
            "tasks",
            "Manage atomic PID-leased task queue.",
            &[
                "--target",
                "--id",
                "--title",
                "--owner",
                "--pid",
                "--files",
                "--depends-on",
                "--json",
            ],
        ),
        (
            "mcp",
            "Serve read-only MCP JSON-RPC 2.0 server over stdio or Streamable HTTP.",
            &[
                "--target",
                "--http",
                "--endpoint",
                "--auth-token",
                "--allow-origin",
                "--no-auth",
                "--max-requests",
            ],
        ),
        (
            "scan-skills",
            "Scan skills and rules for prompt injection, BiDi Unicode, and exfil threats.",
            &["--target", "--json"],
        ),
        (
            "install-hooks",
            "Install or uninstall per-repository native lifecycle hooks across 9 runtimes (8 agent CLIs + Git).",
            &["--target", "--agent", "--dry-run", "--uninstall", "--json"],
        ),
        (
            "validate-pack",
            "Validate a stack or domain pack.json manifest and frontmatter.",
            &["--pack", "--kit-root", "--json"],
        ),
        (
            "validate-kit",
            "Validate full interlinked kit repository parity, packs, links, and security.",
            &["--target", "--json"],
        ),
        (
            "eval",
            "Validate empirical 3-arm eval suite, check fixtures, or export matrix.",
            &[
                "--validate",
                "--check-fixtures",
                "--export-matrix",
                "--tasks",
                "--format",
                "--trials",
                "--out",
                "--json",
            ],
        ),
        (
            "run",
            "Execute command under context-efficient backpressure and stuck-loop circuit breaker.",
            &[
                "--target",
                "--max-lines",
                "--label",
                "--timeout",
                "--reset-loop",
                "--json",
            ],
        ),
        (
            "guard",
            "Guard staged files, paths, and commit messages against secrets and AI attribution trailers.",
            &[
                "--target",
                "--staged",
                "--commit-msg",
                "--scan-paths",
                "--allow-ai-trailers",
                "--json",
            ],
        ),
        (
            "pr-check",
            "Check PR non-lockfile LOC budget and governance scope isolation.",
            &["--target", "--base", "--max-loc", "--strict", "--json"],
        ),
        (
            "fragment",
            "Manage conflict-free Markdown changelog fragments.",
            &[
                "--target",
                "--dir",
                "--title",
                "--kind",
                "--id",
                "--body",
                "--into",
                "--heading",
                "--keep",
                "--dry-run",
                "--json",
            ],
        ),
        (
            "orchestrate",
            "Plan disjoint multi-agent shards, check status, or verify fan-in.",
            &[
                "--target",
                "--goal",
                "--files",
                "--workers",
                "--write-tasks",
                "--json",
            ],
        ),
        (
            "schema",
            "Emit JSON Schema Draft 2020-12 for CLI commands.",
            &["--command"],
        ),
    ];

    let mut defs = BTreeMap::new();
    for &(name, desc, flags) in all_commands {
        if let Some(target_cmd) = filter
            && target_cmd != name
        {
            continue;
        }
        let mut cmd_obj = BTreeMap::new();
        cmd_obj.insert("type".to_string(), JsonValue::Str("object".to_string()));
        cmd_obj.insert("description".to_string(), JsonValue::Str(desc.to_string()));
        cmd_obj.insert(
            "options".to_string(),
            JsonValue::Array(
                flags
                    .iter()
                    .map(|f| JsonValue::Str((*f).to_string()))
                    .collect(),
            ),
        );
        defs.insert(name.to_string(), JsonValue::Object(cmd_obj));
    }

    if filter.is_some() && defs.is_empty() {
        return None;
    }

    let mut root = BTreeMap::new();
    root.insert(
        "$schema".to_string(),
        JsonValue::Str("https://json-schema.org/draft/2020-12/schema".to_string()),
    );
    root.insert(
        "title".to_string(),
        JsonValue::Str(match filter {
            Some(c) => format!("interlinked {c}"),
            None => "interlinked CLI".to_string(),
        }),
    );
    root.insert(
        "version".to_string(),
        JsonValue::Str(interlinked_core::VERSION.to_string()),
    );
    root.insert("type".to_string(), JsonValue::Str("object".to_string()));
    root.insert("commands".to_string(), JsonValue::Object(defs));
    Some(JsonValue::Object(root))
}

fn parse_target_json(args: &[String], cmd: &str) -> Result<(Option<String>, bool), String> {
    let mut target = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                let v = next_flag_val(args, &mut i, "--target")?;
                target = Some(v.to_string());
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown option '{other}' for {cmd}")),
        }
        i += 1;
    }
    Ok((target, as_json))
}
