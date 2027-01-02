//! Onboarding, catalog management, policy autonomy, and sandboxed execution subcommands.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::config::{AutonomyLevel, LOCK_REL_PATH, RepoConfig, SandboxMode};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::registry::Registry;
use interlinked_policy::Decision;
use interlinked_sandbox::{ExecRequest, run_sandboxed};

use super::{fail_err, fail_usage, next_flag_val, parse_csv, parse_target_json, resolve_target};
use crate::catalog::{ApplyOptions, run_apply, run_budget, run_inspect, run_upgrade};
use crate::init::{
    InitOptions, detect_packs, gate_status_label, parse_posture_flag, parse_shims_flag, run_init,
};

pub(crate) fn cmd_init(args: &[String]) -> i32 {
    cmd_init_with_home(args, None)
}

pub(crate) fn cmd_init_with_home(args: &[String], home_override: Option<PathBuf>) -> i32 {
    let mut target: Option<String> = None;
    let mut opts = InitOptions {
        packs: None,
        domains: Vec::new(),
        shims: None,
        level: None,
        sandbox: None,
        compile_gates: false,
        force: false,
        stealth: false,
        posture: None,
        emit_agents: None,
        emit_commands: None,
        off_root: false,
        home_override,
    };
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        if let Err(msg) = apply_init_flag(args, &mut i, &mut target, &mut opts, &mut as_json) {
            return fail_usage(&msg);
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    match run_init(&root, &opts) {
        Ok(report) => {
            if as_json {
                println!("{}", report.to_json().to_pretty_string().trim_end());
            } else {
                println!(
                    "Initialized interlinked v{} in {} (level=L{}, packs=[{}], domains=[{}], AGENTS.md={}, store={} -> {})",
                    report.config.version,
                    root.display(),
                    report.config.level.as_u8(),
                    report.config.packs.join(", "),
                    report.config.domains.join(", "),
                    report.agents_status,
                    report.store_mode,
                    report.store_path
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

fn apply_init_flag(
    args: &[String],
    i: &mut usize,
    target: &mut Option<String>,
    opts: &mut InitOptions,
    as_json: &mut bool,
) -> Result<(), String> {
    match args[*i].as_str() {
        "--target" => *target = Some(next_flag_val(args, i, "--target")?.to_string()),
        "--packs" => opts.packs = Some(parse_csv(next_flag_val(args, i, "--packs")?)),
        "--domains" => opts.domains = parse_csv(next_flag_val(args, i, "--domains")?),
        "--shims" => opts.shims = Some(parse_shims_flag(next_flag_val(args, i, "--shims")?)),
        "--level" => {
            let v = next_flag_val(args, i, "--level")?;
            opts.level = Some(
                AutonomyLevel::from_name(v)
                    .ok_or_else(|| format!("invalid autonomy level '{v}'"))?,
            );
        }
        "--sandbox" => {
            let v = next_flag_val(args, i, "--sandbox")?;
            opts.sandbox = Some(
                SandboxMode::from_name(v).ok_or_else(|| format!("invalid sandbox mode '{v}'"))?,
            );
        }
        "--compile-gates" => opts.compile_gates = true,
        "--force" => opts.force = true,
        "--stealth" => opts.stealth = true,
        "--posture" => {
            let p = parse_posture_flag(next_flag_val(args, i, "--posture")?)?;
            if p == "stealth" {
                opts.stealth = true;
            }
            opts.posture = Some(p);
        }
        "--emit-agents" => opts.emit_agents = Some(true),
        "--emit-commands" => opts.emit_commands = Some(true),
        "--off-root" => opts.off_root = true,
        "-y" | "--yes" => {}
        "--json" => *as_json = true,
        other => return Err(format!("unknown option '{other}' for init")),
    }
    Ok(())
}

pub(crate) fn cmd_inspect(args: &[String]) -> i32 {
    let (target, _) = match parse_target_json(args, "inspect") {
        Ok(v) => v,
        Err(e) => return fail_usage(&e),
    };
    let root = resolve_target(target.as_deref());
    match run_inspect(&root) {
        Ok(report) => {
            println!("{}", report.to_pretty_string().trim_end());
            0
        }
        Err(err) => fail_err(&err.to_string()),
    }
}

pub(crate) fn cmd_apply(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut opts = ApplyOptions {
        packs: None,
        domains: Vec::new(),
        preset: None,
        shims: None,
        force: false,
        stealth: false,
        posture: None,
        emit_agents: None,
        emit_commands: None,
    };
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        if let Err(msg) = apply_catalog_flag(args, &mut i, &mut target, &mut opts, &mut as_json) {
            return fail_usage(&msg);
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    match run_apply(&root, &opts) {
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

fn apply_catalog_flag(
    args: &[String],
    i: &mut usize,
    target: &mut Option<String>,
    opts: &mut ApplyOptions,
    as_json: &mut bool,
) -> Result<(), String> {
    match args[*i].as_str() {
        "--target" => *target = Some(next_flag_val(args, i, "--target")?.to_string()),
        "--packs" => opts.packs = Some(parse_csv(next_flag_val(args, i, "--packs")?)),
        "--domains" => opts.domains = parse_csv(next_flag_val(args, i, "--domains")?),
        "--preset" => opts.preset = Some(next_flag_val(args, i, "--preset")?.to_string()),
        "--shims" => opts.shims = Some(parse_shims_flag(next_flag_val(args, i, "--shims")?)),
        "--force" => opts.force = true,
        "--stealth" => opts.stealth = true,
        "--posture" => {
            let p = parse_posture_flag(next_flag_val(args, i, "--posture")?)?;
            if p == "stealth" {
                opts.stealth = true;
            }
            opts.posture = Some(p);
        }
        "--emit-agents" => opts.emit_agents = Some(true),
        "--emit-commands" => opts.emit_commands = Some(true),
        "-y" | "--yes" => {}
        "--json" => *as_json = true,
        other => return Err(format!("unknown option '{other}' for apply")),
    }
    Ok(())
}

pub(crate) fn cmd_upgrade(args: &[String]) -> i32 {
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
    match run_upgrade(&root, dry_run) {
        Ok(report) => {
            println!("{}", report.to_pretty_string().trim_end());
            0
        }
        Err(err) => fail_err(&err.to_string()),
    }
}

pub(crate) fn cmd_check_update(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut kit_root: Option<String> = None;
    let mut strict = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--kit-root" => match next_flag_val(args, &mut i, "--kit-root") {
                Ok(v) => kit_root = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--strict" => strict = true,
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for check-update")),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    let available = match read_available_kit_version(kit_root.as_deref()) {
        Ok(v) => v,
        Err(msg) => return fail_err(&msg),
    };
    let installed = match read_installed_repo_version(&root) {
        Ok(v) => v,
        Err(msg) => return fail_err(&msg),
    };

    let (status, update_available) = match installed.as_deref() {
        Some(inst) if !is_version_behind(inst, &available) => ("UP_TO_DATE", false),
        Some(_) => ("UPDATE_AVAILABLE", true),
        None => ("UNCONFIGURED", true),
    };
    let ok = !strict || status == "UP_TO_DATE";

    if as_json {
        let out = j_map([
            ("ok", JsonValue::Bool(ok)),
            ("status", JsonValue::Str(status.to_string())),
            ("updateAvailable", JsonValue::Bool(update_available)),
            (
                "installedVersion",
                installed.map_or(JsonValue::Null, JsonValue::Str),
            ),
            ("availableVersion", JsonValue::Str(available)),
            (
                "target",
                JsonValue::Str(root.to_string_lossy().replace('\\', "/")),
            ),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
    } else {
        let inst = installed.as_deref().unwrap_or("none");
        println!("interlinked check-update: {status} (installed={inst}, available={available})");
    }

    if ok { 0 } else { 1 }
}

fn read_available_kit_version(kit_root: Option<&str>) -> Result<String, String> {
    if let Some(kr) = kit_root {
        let manifest_path = Path::new(kr).join("manifest.json");
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("failed reading {}: {e}", manifest_path.display()))?;
        let parsed = parse_json(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", manifest_path.display()))?;
        return parsed
            .get("version")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .ok_or_else(|| format!("missing 'version' in {}", manifest_path.display()));
    }
    Ok(Registry::open_default().manifest_version())
}

fn read_installed_repo_version(root: &Path) -> Result<Option<String>, String> {
    let lock_path = root.join(LOCK_REL_PATH);
    if lock_path.is_file() {
        let raw = fs::read_to_string(&lock_path)
            .map_err(|e| format!("failed reading {}: {e}", lock_path.display()))?;
        let lock = parse_json(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", lock_path.display()))?;
        if let Some(ver) = lock
            .get("interlinkedVersion")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return Ok(Some(ver.to_string()));
        }
    }
    match RepoConfig::load_opt(root) {
        Ok(Some(cfg)) => Ok(Some(cfg.version)),
        Ok(None) => Ok(None),
        Err(err) => Err(err.to_string()),
    }
}

fn is_version_behind(installed: &str, available: &str) -> bool {
    match (
        parse_semver_triple(installed),
        parse_semver_triple(available),
    ) {
        (Some(inst), Some(avail)) => inst < avail,
        _ => installed.trim() != available.trim(),
    }
}

fn parse_semver_triple(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw.trim().trim_start_matches('v');
    let core = clean.split(['-', '+']).next().unwrap_or(clean);
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub(crate) fn cmd_budget(args: &[String]) -> i32 {
    let (target, _) = match parse_target_json(args, "budget") {
        Ok(v) => v,
        Err(e) => return fail_usage(&e),
    };
    let root = resolve_target(target.as_deref());
    let report = run_budget(&root, 6000, 160);
    println!("{}", report.to_pretty_string().trim_end());
    if report.get("ok").and_then(JsonValue::as_bool) == Some(true) {
        0
    } else {
        1
    }
}

pub(crate) fn cmd_compile_gates(args: &[String]) -> i32 {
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
    let mut cfg = match RepoConfig::load_or_default(&root) {
        Ok(c) => c,
        Err(err) => return fail_err(&err.to_string()),
    };
    if cfg.packs.is_empty() {
        cfg.packs = detect_packs(&root);
    }

    match interlinked_gates::compile_gates(&root, &cfg, dry_run, force) {
        Ok(gates) => {
            if as_json {
                let items: Vec<JsonValue> = gates
                    .iter()
                    .map(|g| {
                        j_map([
                            ("path", JsonValue::Str(g.rel_path.clone())),
                            ("kind", JsonValue::Str(g.kind.as_str().to_string())),
                            (
                                "status",
                                JsonValue::Str(gate_status_label(g.status).to_string()),
                            ),
                        ])
                    })
                    .collect();
                let out = j_map([
                    ("ok", JsonValue::Bool(true)),
                    ("dryRun", JsonValue::Bool(dry_run)),
                    ("gates", JsonValue::Array(items)),
                ]);
                println!("{}", out.to_pretty_string().trim_end());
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

pub(crate) fn cmd_autonomy(args: &[String]) -> i32 {
    let Some((action, rest)) = args.split_first() else {
        return fail_usage(
            "autonomy requires subcommand: show|set|allow|deny|remove|simulate|repair",
        );
    };

    let mut target: Option<String> = None;
    let mut as_json = false;
    let mut session = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--target" => match next_flag_val(rest, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--json" => as_json = true,
            "--session" => session = true,
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    dispatch_autonomy_action(action, &root, &positional, as_json, session)
}

fn dispatch_autonomy_action(
    action: &str,
    root: &Path,
    positional: &[String],
    as_json: bool,
    session: bool,
) -> i32 {
    match action {
        "show" => autonomy_show(root, as_json),
        "set" => {
            let Some(raw) = positional.first() else {
                return fail_usage("autonomy set requires <0..4|name>");
            };
            let Some(lvl) = AutonomyLevel::from_name(raw) else {
                return fail_usage(&format!("invalid autonomy level '{raw}'"));
            };
            autonomy_mutate(root, as_json, |cfg| cfg.level = lvl)
        }
        "allow" => {
            let fam = positional.join(" ");
            if fam.trim().is_empty() {
                return fail_usage("autonomy allow requires <family>");
            }
            if session {
                return match RepoConfig::add_session_allow(root, fam.trim()) {
                    Ok(allow) => {
                        if as_json {
                            let mut m = BTreeMap::new();
                            m.insert(
                                "allow".to_string(),
                                JsonValue::Array(allow.into_iter().map(JsonValue::Str).collect()),
                            );
                            println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
                        } else {
                            println!("Updated session autonomy allow: [{}]", allow.join(", "));
                        }
                        0
                    }
                    Err(err) => fail_err(&err.to_string()),
                };
            }
            autonomy_mutate(root, as_json, |cfg| {
                cfg.deny.retain(|x| !x.eq_ignore_ascii_case(&fam));
                if !cfg.allow.iter().any(|x| x.eq_ignore_ascii_case(&fam)) {
                    cfg.allow.push(fam);
                }
            })
        }
        "repair" => match RepoConfig::repair(root) {
            Ok(cfg) => {
                if as_json {
                    println!("{}", autonomy_json(&cfg).to_pretty_string().trim_end());
                } else {
                    println!(
                        "Repaired autonomy config: L{} ({}) | allow=[{}] | deny=[{}]",
                        cfg.level.as_u8(),
                        cfg.level.profile_name(),
                        cfg.allow.join(", "),
                        cfg.deny.join(", ")
                    );
                }
                0
            }
            Err(err) => fail_err(&err.to_string()),
        },
        "deny" => {
            let fam = positional.join(" ");
            if fam.trim().is_empty() {
                return fail_usage("autonomy deny requires <family>");
            }
            autonomy_mutate(root, as_json, |cfg| {
                cfg.allow.retain(|x| !x.eq_ignore_ascii_case(&fam));
                if !cfg.deny.iter().any(|x| x.eq_ignore_ascii_case(&fam)) {
                    cfg.deny.push(fam);
                }
            })
        }
        "remove" => {
            let fam = positional.join(" ");
            if fam.trim().is_empty() {
                return fail_usage("autonomy remove requires <family>");
            }
            autonomy_mutate(root, as_json, |cfg| {
                cfg.allow.retain(|x| !x.eq_ignore_ascii_case(&fam));
                cfg.deny.retain(|x| !x.eq_ignore_ascii_case(&fam));
            })
        }
        "simulate" => {
            let cmd = positional.join(" ");
            if cmd.trim().is_empty() {
                return fail_usage("autonomy simulate requires <command>");
            }
            autonomy_simulate(root, &cmd, as_json)
        }
        other => fail_usage(&format!("unknown autonomy subcommand '{other}'")),
    }
}

fn j_map<const N: usize>(entries: [(&str, JsonValue); N]) -> JsonValue {
    let mut m = BTreeMap::new();
    for (k, v) in entries {
        m.insert(k.to_string(), v);
    }
    JsonValue::Object(m)
}

fn str_arr(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().cloned().map(JsonValue::Str).collect())
}

fn autonomy_json(cfg: &RepoConfig) -> JsonValue {
    j_map([
        ("level", JsonValue::Int(i64::from(cfg.level.as_u8()))),
        (
            "profile",
            JsonValue::Str(cfg.level.profile_name().to_string()),
        ),
        (
            "stopGate",
            JsonValue::Str(cfg.stop_gate.as_str().to_string()),
        ),
        ("allow", str_arr(&cfg.allow)),
        ("deny", str_arr(&cfg.deny)),
    ])
}

fn autonomy_show(root: &Path, as_json: bool) -> i32 {
    let cfg = match RepoConfig::load_opt(root) {
        Ok(Some(c)) => c,
        Ok(None) => RepoConfig::default(),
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
    let mut cfg = match RepoConfig::load_opt(root) {
        Ok(Some(c)) => c,
        Ok(None) => RepoConfig::default(),
        Err(err) => return fail_err(&err.to_string()),
    };
    if cfg.packs.is_empty() {
        cfg.packs = detect_packs(root);
    }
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
        println!("{}", eval.to_json(cmd).to_pretty_string().trim_end());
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

#[derive(Default)]
struct ExecCliArgs {
    target: Option<String>,
    sandbox_override: Option<SandboxMode>,
    timeout_override: Option<u64>,
    no_scrub: bool,
    allow_ask: bool,
    cmd_parts: Vec<String>,
}

pub(crate) fn cmd_exec(args: &[String]) -> i32 {
    let parsed = match parse_exec_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let Some((program, prog_args)) = parsed.cmd_parts.split_first() else {
        return fail_usage("exec requires -- <program> [args...]");
    };

    let root: PathBuf = resolve_target(parsed.target.as_deref());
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
        Decision::Ask if !parsed.allow_ask => {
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
        sandbox: parsed.sandbox_override.unwrap_or(cfg.sandbox),
        timeout_secs: parsed.timeout_override.unwrap_or(cfg.timeout_secs),
        scrub_secrets: !parsed.no_scrub,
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

fn parse_exec_args(args: &[String]) -> Result<ExecCliArgs, String> {
    let mut out = ExecCliArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                out.cmd_parts.extend(args[i + 1..].iter().cloned());
                break;
            }
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--sandbox" => {
                let v = next_flag_val(args, &mut i, "--sandbox")?;
                out.sandbox_override = Some(
                    SandboxMode::from_name(v)
                        .ok_or_else(|| format!("invalid sandbox mode '{v}'"))?,
                );
            }
            "--timeout" => {
                let v = next_flag_val(args, &mut i, "--timeout")?;
                out.timeout_override = Some(
                    v.parse::<u64>()
                        .map_err(|_| format!("invalid timeout seconds '{v}'"))?,
                );
            }
            "--no-scrub" => out.no_scrub = true,
            "--allow-ask" => out.allow_ask = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for exec"));
            }
            _ => {
                out.cmd_parts.extend(args[i..].iter().cloned());
                break;
            }
        }
        i += 1;
    }
    Ok(out)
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
    let needs_quotes = token.is_empty()
        || token.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    ';' | '&' | '|' | '<' | '>' | '(' | ')' | '$' | '`' | '"' | '\'' | '\\'
                )
        });
    if !needs_quotes {
        return token.to_string();
    }
    let mut out = String::with_capacity(token.len() + 2);
    out.push('"');
    for ch in token.chars() {
        if matches!(ch, '"' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}
