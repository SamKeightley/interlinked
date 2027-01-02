//! Zero-dependency CLI argument parser and command dispatcher for `interlinked`.

mod acp_proxy;
mod analysis;
mod bridge_cmd;
mod collab_cmd;
mod collab_live;
mod creative_cmd;
mod daemon_server;
pub(crate) mod drongo_cmd;
mod drongo_store;
mod gui_cmd;
mod gui_view;
pub(crate) mod learn_cmd;
pub(crate) mod learn_pm;
pub(crate) mod onboarding;
mod ops;
mod plan_cmd;
mod protocol_ops;
pub(crate) mod protocol_spine;
pub(crate) mod schema;
mod share_cmd;
mod skills_cmd;
mod sync_self;
pub(crate) mod v22_cmds;
mod web_mirror_cmd;

use std::collections::BTreeMap;
use std::env;
use std::io::{self, Read};
use std::path::PathBuf;

use interlinked_core::json::JsonValue;
use interlinked_core::registry::Registry;
use interlinked_core::util::home_dir;
use interlinked_sandbox::platform_capabilities;

use crate::hooks::{HookEvent, RuntimeKind, run_hook};
use crate::setup_global::{run_install_hooks, run_setup_global};

pub(crate) fn dispatch(args: &[String]) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        print_help();
        return 0;
    };

    if rest
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "--help" || a == "-h")
    {
        return print_command_help(cmd);
    }

    match cmd.as_str() {
        "--help" | "-h" => {
            print_help();
            0
        }
        "help" => match rest.first().map(String::as_str) {
            Some("--help" | "-h") | None => {
                print_help();
                0
            }
            Some(sub) => print_command_help(sub),
        },
        "--version" | "-V" | "version" => cmd_version(rest),
        "init" => onboarding::cmd_init(rest),
        "inspect" => onboarding::cmd_inspect(rest),
        "apply" => onboarding::cmd_apply(rest),
        "upgrade" => onboarding::cmd_upgrade(rest),
        "check-update" => onboarding::cmd_check_update(rest),
        "budget" => onboarding::cmd_budget(rest),
        "autonomy" => onboarding::cmd_autonomy(rest),
        "compile-gates" => onboarding::cmd_compile_gates(rest),
        "exec" => onboarding::cmd_exec(rest),
        "setup-global" => cmd_setup_global(rest),
        "install-hooks" => cmd_install_hooks(rest),
        "sync" => cmd_sync(rest),
        "hook" => cmd_hook(rest),
        "mcp" => cmd_mcp(rest),
        "schema" => cmd_schema(rest),
        _ => dispatch_analysis_or_ops(cmd, rest),
    }
}

fn dispatch_analysis_or_ops(cmd: &str, rest: &[String]) -> i32 {
    match cmd {
        "verify" | "check" => analysis::cmd_verify(rest),
        "doctor" => analysis::cmd_doctor(rest),
        "map" => analysis::cmd_map(rest),
        "impact" => analysis::cmd_impact(rest),
        "matrix" => analysis::cmd_matrix(rest),
        "receipt" => analysis::cmd_receipt(rest),
        "distill" => analysis::cmd_distill(rest),
        "tasks" => analysis::cmd_tasks(rest),
        "scan-skills" => ops::cmd_scan_skills(rest),
        "validate-pack" => ops::cmd_validate_pack(rest),
        "validate-kit" => ops::cmd_validate_kit(rest),
        "eval" => ops::cmd_eval(rest),
        "run" => ops::cmd_run(rest),
        "guard" => ops::cmd_guard(rest),
        "pr-check" => ops::cmd_pr_check(rest),
        "fragment" => ops::cmd_fragment(rest),
        "orchestrate" => ops::cmd_orchestrate(rest),
        "hotspots" => v22_cmds::cmd_hotspots(rest),
        "quotient" => v22_cmds::cmd_quotient(rest),
        "cortex" => v22_cmds::cmd_cortex(rest),
        "cbom" => v22_cmds::cmd_cbom(rest),
        "drongo" => drongo_cmd::cmd_drongo(rest),
        "lsp" => protocol_spine::cmd_lsp(rest),
        "acp-proxy" => protocol_spine::cmd_acp_proxy(rest),
        "daemon" => protocol_spine::cmd_daemon(rest),
        "bridge" => protocol_spine::cmd_bridge(rest),
        "gui" => protocol_spine::cmd_gui(rest),
        "agent" => crate::agent_tui::cmd_agent(rest),
        "learn" => learn_pm::cmd_learn(rest),
        "pm" => learn_pm::cmd_pm(rest),
        "share" => share_cmd::cmd_share(rest),
        "skills" => skills_cmd::cmd_skills(rest),
        "collab" => collab_cmd::cmd_collab(rest),
        "web-mirror" => web_mirror_cmd::cmd_web_mirror(rest),
        "plan" => plan_cmd::cmd_plan(rest),
        "creative" => creative_cmd::cmd_creative(rest),
        other => {
            eprintln!("error: unknown command '{other}' (run `interlinked --help`)");
            2
        }
    }
}

fn print_command_help(cmd: &str) -> i32 {
    if matches!(cmd, "--help" | "-h" | "help") {
        print_help();
        return 0;
    }
    let Some(spec) = schema::command_spec(cmd) else {
        eprintln!("error: unknown command '{cmd}' (run `interlinked --help`)");
        return 2;
    };
    println!("interlinked {cmd} — {}", spec.description);
    println!();
    println!("USAGE:");
    println!("  interlinked {cmd} [options]");
    if !spec.flags.is_empty() {
        println!();
        println!("OPTIONS:");
        for flag in spec.flags {
            println!("  {flag}");
        }
    }
    println!();
    println!("Run `interlinked --help` for the full command list.");
    0
}

fn print_help() {
    println!(
        "\
interlinked v{version} — Thin, zero-dependency Rust agent harness

USAGE:
  interlinked <command> [options]

COMMANDS:
  version         Show binary version and OS sandbox backend (--json)
  init            Bootstrap .agents/interlinked.toml and AGENTS.md (--target, --packs, --domains, --shims, --level, --sandbox, --compile-gates, --stealth, --posture, --emit-agents, --emit-commands, --off-root, --force, --json)
  inspect         Detect stacks, domains, and preset for a repository (--target, --json)
  apply           Install or refresh the hub + catalog from detected or explicit packs (--target, --packs, --domains, --preset, --shims, --stealth, --posture, --emit-agents, --emit-commands, --force, --json)
  upgrade         Refresh unmodified catalog files from the lockfile (--target, --dry-run, --json)
  check-update    Compare repository lockfile/config version against the kit manifest (--target, --kit-root, --strict, --json)
  budget          Measure always-loaded context token rent (--target, --json)
  setup-global    Register global hooks & MCP once across supported runtimes (--home, --dry-run, --json)
  install-hooks   Install or remove repo-local lifecycle hooks across 9 runtimes (--target, --agent, --dry-run, --uninstall, --json)
  sync            Sync local kit templates into INTERLINKED_HOME registry or dogfood .agents (--from, --target, --self, --check, --json)
  hook            Run lifecycle hook (--runtime <rt> --event <ev> [--target <dir>])
  autonomy        Manage autonomy policy (show | set <lvl> | allow <fam> | deny <fam> | remove <fam> | simulate <cmd> | repair) [--session]
  compile-gates   Compile deterministic quality-gate files (--target, --dry-run, --force, --json)
  exec            Evaluate policy and execute a command inside OS sandbox (--target, --sandbox, --timeout, --no-scrub, --allow-ask -- <cmd> [args...])
  verify / check  Verify AGENTS.md budget, placeholders, links, and fitness rules (--target, --changed, --base, --json)
  doctor          Score repository harness health 0-100 / A-F (--target, --json)
  map             Generate PageRank polyglot symbol map (--target, --max-files, --max-tokens, --changed, --base, --focus, --json)
  impact          Compute dependent files and affected tests (--target, --files <csv>, --json)
  matrix          Generate IPOG t-way combinatorial covering array (--spec, --file, --strength, --seed, --json)
  receipt         Inspect or reset Proof-of-Use telemetry receipt (--target, --reset, --json)
  distill         Distill receipt telemetry into recommendations (--target, --json)
  tasks           Manage PID-leased task queue (list | ready | add | claim | done)
  run             Execute command under context-efficient backpressure & stuck-loop guard (--target, --max-lines, --label, --timeout, --reset-loop, --json -- <cmd>)
  guard           Guard staged files, paths, leases, migrations, and commit messages (--target, --staged, --commit-msg, --scan-paths, --allow-ai-trailers, --allow-main, --allow-constitution-edit, --allow-migration-edit, --owner, --json)
  pr-check        Check PR non-lockfile LOC budget and governance scope isolation (--target, --base, --max-loc, --strict, --json)
  fragment        Manage conflict-free Markdown changelog fragments (new | list | preview | rollup)
  orchestrate     Plan disjoint worker shards, check status, or verify fan-in (plan | status | verify)
  scan-skills     Scan skills and rules for prompt injection, BiDi Unicode, and exfil threats (--target, --json)
  validate-pack   Validate a stack or domain pack.json manifest and frontmatter (--pack, --kit-root, --json)
  validate-kit    Validate full interlinked kit repository parity, packs, links, and security (--target, --json)
  eval            Validate empirical 3-arm eval suite, check fixtures, or export matrix (--validate, --check-fixtures, --export-matrix, --tasks, --format, --json)
  mcp             Start MCP JSON-RPC 2.0 server over stdio or Streamable HTTP (--target, --compact, --http, --endpoint, --auth-token, --allow-origin, --no-auth, --max-requests)
  hotspots        Rank repository files by CodeScene churn, bugfix density, and branch complexity (--target, --days, --limit, --json)
  quotient        Audit catalog primitives/specializations coverage or ingest external SKILL.md (--target, --audit, --ingest, --json)
  cortex          Inspect ILCX cortex.bin status, replay topological commits, run dream consolidation, or sync peer deltas (status | replay | dream | sync)
  cbom            Emit CycloneDX 1.6 Cryptographic Bill of Materials (--target, --json)
  drongo          Manage Drongo CST/CAS workspace, DAW layers, SCC unbraiding, and green OpLog (init | status | layer | unbraid | rewind | test | shadows | save | sync | detach-git | attach-git)
  lsp             Serve Content-Length framed stdio JSON-RPC 2.0 Language Server (--target, --once)
  acp-proxy       Intercept Agent Client Protocol JSON-RPC 2.0 stdio frames inside OS sandbox (--target, --dry-run, --json -- <agent-cmd>)
  daemon          Manage workspace-multiplexed daemon state and TCP IPC router (status | ping | run-once | serve | call) (--target, --addr, --ipc, --max-requests, --json)
  bridge          Inspect, pin, or serve cloud-to-machine /mcp OAuth 2.0 PKCE and E2EE delta bridge (status | pin-info | authorize | serve) (--target, --addr, --port, --redirect-uri, --pin, --auth-token, --allow-unauthenticated-loopback, --max-requests, --json)
  gui             Launch tabbed Mia workstation GUI (code | drongo | agent | terminal | command | studio), export BMP/TUI/HTML view, or render headless golden frame (--target, --tab, --headless-frame, --screenshot, --max-frames, --width, --height, --off-root, --view-tui, --view-html, --json)
  agent           Render DEC Mode 2026 synchronized output TUI status frame (--target, --render-frame, --json)
  learn           Build or persist RepoKnowledgeGraph, ingest git/notes, run hybrid retrieval, and distill condensed skills (--target, --query, --max-tokens, --min-occurrences, --distill-skills, --out, --max-skill-tokens, --from-git, --max-commits, --from-note, --note-path, --write, --off-root, --json)
  pm              Inspect or mutate persistent ProjectWorkspace (status | demo | idea | promote | focus | done) (--target, --title, --summary, --tags, --id, --off-root, --json)
  share           Run live URSDP dual-place sharing over post-quantum XQF3 UDP or mint WAN relay tickets (loopback-demo | host | join | wan-ticket) (--bind, --host, --max-frames, --relay-hop, --node-id, --relay, --alpn, --json)
  skills          Provision on-demand ranked skills and active repo facts within a BPE token budget (provision --query <q> [--paths <a,b>] [--target <dir>] [--off-root] [--max-tokens <n>] [--max-skills <n>] [--json])
  collab          Run live PQ XQF3 UDP collaborative chat and BLAKE3 chunked file transfer with Esc kill-switch (loopback-demo | host | send) (--bind, --out-dir, --max-events, --host, --message, --file, --channel, --json)
  web-mirror      Serve loopback-only live HTTP/1.1 + SSE mirror of Mia workstation with RemotePeer DispatchRouter (--target, --off-root, --bind, --tab, --max-requests, --json)
  plan            Build deterministic Tier-1/2/3 harness task plan with verification gates and token-budgeted skills (--task, --paths, --target, --off-root, --max-tokens, --max-skills, --json)
  creative        Run deterministic vector SVG flattening or clean-room IDML package manifest demos (svg-demo | indd-demo) (--json)
  schema          Emit JSON Schema Draft 2020-12 for CLI commands (--command <name>)
  help            Show this usage guide",
        version = interlinked_core::VERSION
    );
}

pub(crate) fn resolve_target(opt: Option<&str>) -> PathBuf {
    match opt {
        Some(p) if !p.trim().is_empty() => PathBuf::from(p),
        _ => env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    }
}

pub(super) fn parse_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub(crate) fn next_flag_val<'a>(
    args: &'a [String],
    i: &mut usize,
    flag: &str,
) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

pub(crate) fn fail_err(msg: &str) -> i32 {
    eprintln!("error: {msg}");
    1
}

pub(crate) fn fail_usage(msg: &str) -> i32 {
    eprintln!("error: {msg}");
    2
}

pub(super) fn parse_target_json(
    args: &[String],
    cmd: &str,
) -> Result<(Option<String>, bool), String> {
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

fn cmd_sync(args: &[String]) -> i32 {
    let mut from_dir: Option<String> = None;
    let mut target_dir: Option<String> = None;
    let mut self_mode = false;
    let mut check_only = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" => match next_flag_val(args, &mut i, "--from") {
                Ok(v) => from_dir = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target_dir = Some(v.to_string()),
                Err(e) => return fail_usage(&e),
            },
            "--self" => self_mode = true,
            "--check" => check_only = true,
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for sync")),
        }
        i += 1;
    }

    let kit_root = resolve_target(target_dir.as_deref().or(from_dir.as_deref()));
    if check_only {
        return sync_self::run_self_sync_check(&kit_root, as_json);
    }
    if self_mode {
        return sync_self::run_self_sync_apply(&kit_root, as_json);
    }
    sync_kit_to_registry(&kit_root, as_json)
}

fn sync_kit_to_registry(kit_root: &std::path::Path, as_json: bool) -> i32 {
    let reg = Registry::open_default();
    match reg.sync_from_local_kit(kit_root) {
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
            "--runtime" | "--agent" => {
                let flag = args[i].as_str();
                match next_flag_val(args, &mut i, flag) {
                    Ok(v) => runtime_str = Some(v.to_string()),
                    Err(e) => return fail_usage(&e),
                }
            }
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

#[derive(Default)]
struct McpCliArgs {
    target: Option<String>,
    compact: bool,
    http_bind: Option<String>,
    endpoint: String,
    auth_token: Option<String>,
    allowed_origins: Vec<String>,
    allow_unauthenticated_loopback: bool,
    max_requests: Option<usize>,
}

fn cmd_mcp(args: &[String]) -> i32 {
    let parsed = match parse_mcp_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };

    let root = resolve_target(parsed.target.as_deref());
    let reg = Registry::open_default();

    if let Some(bind_addr) = parsed.http_bind {
        let resolved_token = parsed.auth_token.or_else(|| {
            env::var("INTERLINKED_MCP_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
        let cfg = interlinked_mcp::http::HttpMcpConfig {
            bind_addr,
            endpoint: parsed.endpoint,
            auth_token: resolved_token,
            allow_unauthenticated_loopback: parsed.allow_unauthenticated_loopback,
            allowed_origins: parsed.allowed_origins,
            max_requests: parsed.max_requests,
        };
        match interlinked_mcp::http::serve_http(&cfg, &root, &reg) {
            Ok(()) => 0,
            Err(err) => fail_err(&err.to_string()),
        }
    } else {
        let res = if parsed.compact {
            interlinked_mcp::server::serve_stdio_compact(&root, &reg)
        } else {
            interlinked_mcp::server::serve_stdio(&root, &reg)
        };
        match res {
            Ok(()) => 0,
            Err(err) => fail_err(&err.to_string()),
        }
    }
}

fn parse_mcp_args(args: &[String]) -> Result<McpCliArgs, String> {
    let mut out = McpCliArgs {
        endpoint: "/mcp".to_string(),
        ..McpCliArgs::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--compact" => out.compact = true,
            "--http" => out.http_bind = Some(next_flag_val(args, &mut i, "--http")?.to_string()),
            "--endpoint" => out.endpoint = next_flag_val(args, &mut i, "--endpoint")?.to_string(),
            "--auth-token" => {
                let v = next_flag_val(args, &mut i, "--auth-token")?;
                if !v.trim().is_empty() {
                    out.auth_token = Some(v.to_string());
                }
            }
            "--allow-origin" => out.allowed_origins.extend(parse_csv(next_flag_val(
                args,
                &mut i,
                "--allow-origin",
            )?)),
            "--no-auth" | "--allow-unauthenticated-loopback" => {
                out.allow_unauthenticated_loopback = true;
            }
            "--max-requests" => {
                let v = next_flag_val(args, &mut i, "--max-requests")?;
                out.max_requests = Some(
                    v.parse::<usize>()
                        .map_err(|_| format!("invalid --max-requests '{v}'"))?,
                );
            }
            other => return Err(format!("unknown option '{other}' for mcp")),
        }
        i += 1;
    }
    Ok(out)
}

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

    match schema::build_cli_schema(filter_cmd.as_deref()) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::{Command, Stdio};

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn unique_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!(
            "interlinked-cli-dispatch-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn command_specs_register_all_v22_subcommands_and_posture_flag() {
        for cmd in [
            "hotspots",
            "quotient",
            "cortex",
            "cbom",
            "drongo",
            "lsp",
            "acp-proxy",
            "daemon",
            "bridge",
            "gui",
            "agent",
        ] {
            assert!(
                schema::subcommand_flags(cmd).is_some(),
                "missing COMMAND_SPECS entry for {cmd}"
            );
            assert_eq!(dispatch(&s(&["schema", "--command", cmd])), 0);
        }
        assert!(
            schema::subcommand_flags("init")
                .unwrap()
                .contains(&"--posture")
        );
        assert!(
            schema::subcommand_flags("apply")
                .unwrap()
                .contains(&"--posture")
        );
    }

    #[test]
    fn command_specs_register_sync_daemon_bridge_and_gui_flags() {
        let expected: &[(&str, &[&str])] = &[
            ("sync", &["--self", "--check", "--target"]),
            ("daemon", &["--addr", "--max-requests"]),
            (
                "bridge",
                &[
                    "--addr",
                    "--auth-token",
                    "--allow-unauthenticated-loopback",
                    "--max-requests",
                ],
            ),
            (
                "gui",
                &[
                    "--target",
                    "--tab",
                    "--headless-frame",
                    "--screenshot",
                    "--max-frames",
                    "--width",
                    "--height",
                    "--off-root",
                    "--view-tui",
                    "--view-html",
                    "--json",
                ],
            ),
            (
                "learn",
                &[
                    "--from-git",
                    "--max-commits",
                    "--from-note",
                    "--note-path",
                    "--off-root",
                    "--write",
                    "--json",
                ],
            ),
            (
                "collab",
                &[
                    "--bind",
                    "--out-dir",
                    "--max-events",
                    "--host",
                    "--message",
                    "--file",
                    "--channel",
                    "--json",
                ],
            ),
        ];
        for &(cmd, flags) in expected {
            let registered = schema::subcommand_flags(cmd).unwrap();
            for flag in flags {
                assert!(registered.contains(flag), "missing {flag} on {cmd}");
            }
        }
    }

    #[test]
    fn init_and_apply_posture_stealth_enforce_sys03_zero_tracked_files() {
        let dir = unique_dir("posture-stealth");
        let git_ok = Command::new("git")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|st| st.success());

        if git_ok {
            let _ = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(["init", "-q"])
                .output();
        } else {
            fs::create_dir_all(dir.join(".git/objects")).unwrap();
            fs::create_dir_all(dir.join(".git/refs/heads")).unwrap();
            fs::write(dir.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
        }

        let target = dir.to_string_lossy().to_string();
        assert_eq!(
            dispatch(&s(&["init", "--target", &target, "--posture", "bogus"])),
            2
        );
        assert_eq!(
            dispatch(&s(&[
                "init",
                "--target",
                &target,
                "--posture",
                "stealth",
                "--json",
            ])),
            0
        );

        let exclude = fs::read_to_string(dir.join(".git/info/exclude")).unwrap();
        assert!(exclude.contains("AGENTS.md"));
        assert!(exclude.contains(".agents/"));
        assert!(!dir.join(".gitignore").exists());

        if git_ok {
            let status_out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(["status", "--porcelain"])
                .output()
                .unwrap();
            let porcelain = String::from_utf8_lossy(&status_out.stdout);
            assert!(
                porcelain.trim().is_empty(),
                "SYS-03 expected 0 git-visible files, got: {porcelain}"
            );
        }

        assert_eq!(
            dispatch(&s(&[
                "apply",
                "--target",
                &target,
                "--posture",
                "foundry",
                "--json",
            ])),
            0
        );
        let lock_raw = fs::read_to_string(dir.join(".agents/interlinked.lock.json")).unwrap();
        assert!(lock_raw.contains("\"posture\": \"foundry\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dispatch_executes_v22_subcommands_end_to_end() {
        let dir = unique_dir("v22-e2e");
        fs::create_dir_all(dir.join(".git/objects")).unwrap();
        fs::create_dir_all(dir.join(".git/refs/heads")).unwrap();
        fs::write(dir.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(
            dir.join(".git/config"),
            b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "pub fn entry() -> u32 { leaf() }\npub fn leaf() -> u32 { 1 }\n",
        )
        .unwrap();

        let t = dir.to_string_lossy().to_string();
        assert_eq!(
            dispatch(&s(&["drongo", "status", "--target", &t, "--json"])),
            0
        );
        assert_eq!(
            dispatch(&s(&["drongo", "unbraid", "--target", &t, "--json"])),
            0
        );
        assert_eq!(
            dispatch(&s(&["cortex", "status", "--target", &t, "--json"])),
            0
        );
        assert_eq!(dispatch(&s(&["cbom", "--target", &t, "--json"])), 0);
        assert_eq!(
            dispatch(&s(&["acp-proxy", "--target", &t, "--dry-run", "--json"])),
            0
        );
        assert_eq!(
            dispatch(&s(&["daemon", "status", "--target", &t, "--json"])),
            0
        );
        assert_eq!(
            dispatch(&s(&["daemon", "ping", "--target", &t, "--json"])),
            0
        );
        assert_eq!(
            dispatch(&s(&["bridge", "status", "--target", &t, "--json"])),
            0
        );
        assert_eq!(
            dispatch(&s(&["bridge", "pin-info", "--target", &t, "--json"])),
            0
        );
        assert_eq!(dispatch(&s(&["drongo", "--help"])), 0);
        assert_eq!(dispatch(&s(&["gui", "--help"])), 0);
        assert_eq!(dispatch(&s(&["quotient", "--help"])), 0);
        assert_eq!(dispatch(&s(&["help", "drongo"])), 0);
        assert_eq!(
            dispatch(&s(&["gui", "--target", &t, "--headless-frame", "--json"])),
            0
        );
        assert_eq!(
            dispatch(&s(&["agent", "--target", &t, "--render-frame", "--json"])),
            0
        );
        assert_eq!(
            dispatch(&s(&["learn", "--target", &t, "--query", "entry", "--json"])),
            0
        );
        assert_eq!(dispatch(&s(&["pm", "status", "--target", &t, "--json"])), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_mcp_args_handles_compact_flag_and_schema_registers_learn_pm() -> Result<(), String> {
        let compact_parsed = parse_mcp_args(&s(&["--compact"]))?;
        assert!(compact_parsed.compact);
        assert!(compact_parsed.http_bind.is_none());

        let default_parsed = parse_mcp_args(&[])?;
        assert!(!default_parsed.compact);

        let mcp_flags = schema::subcommand_flags("mcp").ok_or("missing mcp spec")?;
        assert!(mcp_flags.contains(&"--compact"));

        let learn_flags = schema::subcommand_flags("learn").ok_or("missing learn spec")?;
        for flag in [
            "--target",
            "--query",
            "--max-tokens",
            "--min-occurrences",
            "--distill-skills",
            "--out",
            "--max-skill-tokens",
            "--write",
            "--json",
        ] {
            assert!(learn_flags.contains(&flag), "missing {flag} on learn");
        }

        let pm_flags = schema::subcommand_flags("pm").ok_or("missing pm spec")?;
        for flag in [
            "--target",
            "--title",
            "--summary",
            "--tags",
            "--id",
            "--json",
        ] {
            assert!(pm_flags.contains(&flag), "missing {flag} on pm");
        }

        let share_flags = schema::subcommand_flags("share").ok_or("missing share spec")?;
        for flag in [
            "--bind",
            "--host",
            "--max-frames",
            "--relay-hop",
            "--node-id",
            "--relay",
            "--alpn",
            "--json",
        ] {
            assert!(share_flags.contains(&flag), "missing {flag} on share");
        }
        assert_eq!(dispatch(&s(&["schema", "--command", "share"])), 0);

        assert!(
            schema::subcommand_flags("init")
                .ok_or("missing init spec")?
                .contains(&"--off-root")
        );
        assert!(learn_flags.contains(&"--off-root"));
        assert!(pm_flags.contains(&"--off-root"));

        let skills_flags = schema::subcommand_flags("skills").ok_or("missing skills spec")?;
        for flag in [
            "--query",
            "--paths",
            "--target",
            "--off-root",
            "--max-tokens",
            "--max-skills",
            "--json",
        ] {
            assert!(skills_flags.contains(&flag), "missing {flag} on skills");
        }
        assert_eq!(dispatch(&s(&["schema", "--command", "skills"])), 0);

        let collab_flags = schema::subcommand_flags("collab").ok_or("missing collab spec")?;
        assert!(collab_flags.contains(&"--json"));
        assert_eq!(dispatch(&s(&["schema", "--command", "collab"])), 0);
        Ok(())
    }

    #[test]
    fn command_specs_register_web_mirror_plan_and_creative() -> Result<(), String> {
        let web_mirror_flags =
            schema::subcommand_flags("web-mirror").ok_or("missing web-mirror spec")?;
        for flag in [
            "--target",
            "--off-root",
            "--bind",
            "--tab",
            "--max-requests",
            "--json",
        ] {
            assert!(
                web_mirror_flags.contains(&flag),
                "missing {flag} on web-mirror"
            );
        }
        assert_eq!(dispatch(&s(&["schema", "--command", "web-mirror"])), 0);

        let plan_flags = schema::subcommand_flags("plan").ok_or("missing plan spec")?;
        for flag in [
            "--task",
            "--paths",
            "--target",
            "--off-root",
            "--max-tokens",
            "--max-skills",
            "--json",
        ] {
            assert!(plan_flags.contains(&flag), "missing {flag} on plan");
        }
        assert_eq!(dispatch(&s(&["schema", "--command", "plan"])), 0);

        let creative_flags = schema::subcommand_flags("creative").ok_or("missing creative spec")?;
        assert!(creative_flags.contains(&"--json"));
        assert_eq!(dispatch(&s(&["schema", "--command", "creative"])), 0);
        assert_eq!(dispatch(&s(&["creative", "svg-demo", "--json"])), 0);
        assert_eq!(dispatch(&s(&["creative", "indd-demo", "--json"])), 0);
        Ok(())
    }
}
