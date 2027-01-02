#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Single end-to-end integration test binary for the compiled `interlinked` CLI.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use interlinked_core::json::{JsonValue, parse_json};

const BIN: &str = env!("CARGO_BIN_EXE_interlinked");
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "interlinked-cli-it-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct CmdOut {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_cli(args: &[&str]) -> CmdOut {
    run_cli_with_stdin(args, None, &[])
}

fn run_cli_with_stdin(args: &[&str], stdin_data: Option<&str>, envs: &[(&str, &str)]) -> CmdOut {
    let mut cmd = Command::new(BIN);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    if !envs.iter().any(|(k, _)| *k == "INTERLINKED_HOME") {
        let hermetic_home = std::env::temp_dir().join(format!(
            "interlinked-cli-it-hermetic-home-{}",
            std::process::id()
        ));
        cmd.env("INTERLINKED_HOME", hermetic_home);
    }
    for &(k, v) in envs {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().unwrap();
    if let Some(input) = stdin_data {
        let mut sin = child.stdin.take().unwrap();
        sin.write_all(input.as_bytes()).unwrap();
        drop(sin);
    }

    let output = child.wait_with_output().unwrap();
    CmdOut {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn parse_stdout_json(out: &CmdOut) -> JsonValue {
    parse_json(out.stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "failed to parse JSON stdout ({e}):\nexit={}\nstdout={:?}\nstderr={:?}",
            out.code, out.stdout, out.stderr
        )
    })
}

fn assert_command_help(args: &[&str], needle: &str) {
    let out = run_cli(args);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(
        out.stdout.contains(needle),
        "{args:?} help missing {needle}: {}",
        out.stdout
    );
    assert!(
        !out.stdout.contains("COMMANDS:"),
        "{args:?} must not dump the global command list"
    );
}

fn seed_v22_smoke_repo(dir: &TempDir) {
    fs::create_dir_all(dir.path().join(".git/objects")).unwrap();
    fs::create_dir_all(dir.path().join(".git/refs/heads")).unwrap();
    fs::write(dir.path().join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(
        dir.path().join(".git/config"),
        b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
    )
    .unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn entry() -> u32 { 1 }\n",
    )
    .unwrap();
}

#[test]
fn v22_cli_help_and_smoke_commands() {
    let help = run_cli(&["--help"]);
    assert_eq!(help.code, 0, "stderr: {}", help.stderr);
    assert!(help.stdout.contains("COMMANDS:"));
    assert!(help.stdout.contains("drongo"));
    assert!(help.stdout.contains("quotient"));
    assert!(help.stdout.contains("gui"));

    let unknown = run_cli(&["not-a-command", "--help"]);
    assert_eq!(unknown.code, 2);

    let layout = TempDir::new("agent-layout");
    fs::write(
        layout.path().join("Cargo.toml"),
        "[package]\nname = \"layout\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let layout_root = layout.path().to_str().unwrap();
    let layout_init = run_cli(&["init", "--target", layout_root, "--json"]);
    assert_eq!(layout_init.code, 0, "stderr: {}", layout_init.stderr);
    assert!(layout.path().join("AGENTS.md").is_file());
    assert!(layout.path().join(".agents/INDEX.md").is_file());
    assert!(!layout.path().join("CLAUDE.md").exists());
    assert!(!layout.path().join(".claude").exists());
    assert_command_help(&["drongo", "--help"], "--native");
    assert_command_help(&["help", "gui"], "--headless-frame");
    assert_command_help(&["quotient", "-h"], "--audit");

    let dir = TempDir::new("v22-smoke");
    seed_v22_smoke_repo(&dir);
    let root = dir.path().to_str().unwrap();

    let drongo = run_cli(&["drongo", "status", "--target", root, "--json"]);
    assert_eq!(drongo.code, 0, "stderr: {}", drongo.stderr);
    assert_eq!(
        parse_stdout_json(&drongo).get("ok"),
        Some(&JsonValue::Bool(true))
    );

    let gui = run_cli(&["gui", "--target", root, "--headless-frame", "--json"]);
    assert_eq!(gui.code, 0, "stderr: {}", gui.stderr);
    assert_eq!(
        parse_stdout_json(&gui).get("ok"),
        Some(&JsonValue::Bool(true))
    );

    let kit_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let quotient = run_cli(&[
        "quotient",
        "--target",
        kit_root.to_str().unwrap(),
        "--audit",
        "--json",
    ]);
    assert_eq!(quotient.code, 0, "stderr: {}", quotient.stderr);

    let cortex = run_cli(&["cortex", "status", "--target", root, "--json"]);
    assert_eq!(cortex.code, 0, "stderr: {}", cortex.stderr);
}

#[test]
fn version_json_and_schema_draft_2020_12() {
    let res = run_cli(&["version", "--json"]);
    assert_eq!(res.code, 0, "stderr: {}", res.stderr);
    let val = parse_stdout_json(&res);
    assert_eq!(
        val.get("version").and_then(JsonValue::as_str),
        Some(interlinked_core::VERSION)
    );
    assert_eq!(val.get("runtime").and_then(JsonValue::as_str), Some("rust"));
    assert!(
        val.get("sandbox")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.is_empty())
    );

    let schema_res = run_cli(&["schema", "--command", "hook"]);
    assert_eq!(schema_res.code, 0, "stderr: {}", schema_res.stderr);
    let schema = parse_stdout_json(&schema_res);
    assert_eq!(
        schema.get("$schema").and_then(JsonValue::as_str),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    assert!(schema.get("commands").and_then(|c| c.get("hook")).is_some());
}

#[test]
fn init_compile_gates_doctor_verify_and_idempotency() {
    let dir = TempDir::new("init-lifecycle");
    let root = dir.path().to_str().unwrap();

    // Seed Cargo.toml so Rust pack is auto-detected
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let init_res = run_cli(&["init", "--target", root, "--compile-gates", "--json"]);
    assert_eq!(init_res.code, 0, "stderr: {}", init_res.stderr);
    let init_json = parse_stdout_json(&init_res);
    assert_eq!(init_json.get("ok"), Some(&JsonValue::Bool(true)));
    let packs = init_json
        .get("packs")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert!(packs.iter().any(|p| p.as_str() == Some("rust")));

    assert!(dir.path().join(".agents/interlinked.toml").is_file());
    assert!(dir.path().join(".agents/INDEX.md").is_file());
    assert!(
        dir.path()
            .join(".agents/skills/orient-codebase/SKILL.md")
            .is_file()
    );
    let agents = fs::read_to_string(dir.path().join("AGENTS.md")).unwrap();
    assert!(agents.contains("cargo test"));
    assert!(!agents.contains("`interlinked verify`"));
    assert!(agents.lines().count() < 100);

    // Doctor must score 100 / Grade A immediately after init --compile-gates
    let doc_res = run_cli(&["doctor", "--target", root, "--json"]);
    assert_eq!(
        doc_res.code, 0,
        "stdout: {}\nstderr: {}",
        doc_res.stdout, doc_res.stderr
    );
    let doc_json = parse_stdout_json(&doc_res);
    assert_eq!(doc_json.get("score").and_then(JsonValue::as_i64), Some(100));
    assert_eq!(doc_json.get("grade").and_then(JsonValue::as_str), Some("A"));
    assert_eq!(doc_json.get("ok"), Some(&JsonValue::Bool(true)));

    // Verify must pass cleanly
    let ver_res = run_cli(&["verify", "--target", root, "--json"]);
    assert_eq!(
        ver_res.code, 0,
        "stdout: {}\nstderr: {}",
        ver_res.stdout, ver_res.stderr
    );
    let ver_json = parse_stdout_json(&ver_res);
    assert_eq!(ver_json.get("ok"), Some(&JsonValue::Bool(true)));

    // Second compile-gates run must report Unchanged for every gate
    let cg_res = run_cli(&["compile-gates", "--target", root, "--json"]);
    assert_eq!(cg_res.code, 0, "stderr: {}", cg_res.stderr);
    let cg_json = parse_stdout_json(&cg_res);
    let gates = cg_json.get("gates").and_then(JsonValue::as_array).unwrap();
    assert_eq!(gates.len(), 3); // .gitattributes, clippy.toml, deny.toml
    for g in gates {
        assert_eq!(
            g.get("status").and_then(JsonValue::as_str),
            Some("unchanged"),
            "gate not unchanged: {:?}",
            g
        );
    }
}

#[test]
fn autonomy_simulate_homograph_cjk_control_plane_and_rules_round_trip() {
    let dir = TempDir::new("autonomy");
    let root = dir.path().to_str().unwrap();

    assert_eq!(run_cli(&["init", "--target", root, "--level", "2"]).code, 0);

    // Control-plane `.git/hooks` mutation asks at L2
    let cp = run_cli(&[
        "autonomy",
        "simulate",
        "echo hi > .git/hooks/pre-commit",
        "--target",
        root,
        "--json",
    ]);
    assert_eq!(cp.code, 0);
    let cp_json = parse_stdout_json(&cp);
    assert_eq!(
        cp_json.get("decision").and_then(JsonValue::as_str),
        Some("ask")
    );
    assert!(
        cp_json
            .get("controlPlaneHit")
            .and_then(JsonValue::as_str)
            .is_some()
    );

    // allow / deny / remove round-trip
    assert_eq!(
        run_cli(&["autonomy", "allow", "docker", "--target", root]).code,
        0
    );
    let sim_allow = parse_stdout_json(&run_cli(&[
        "autonomy",
        "simulate",
        "docker ps",
        "--target",
        root,
        "--json",
    ]));
    assert_eq!(
        sim_allow.get("decision").and_then(JsonValue::as_str),
        Some("allow")
    );

    assert_eq!(
        run_cli(&["autonomy", "deny", "docker", "--target", root]).code,
        0
    );
    let sim_deny = parse_stdout_json(&run_cli(&[
        "autonomy",
        "simulate",
        "docker ps",
        "--target",
        root,
        "--json",
    ]));
    assert_eq!(
        sim_deny.get("decision").and_then(JsonValue::as_str),
        Some("deny")
    );

    assert_eq!(
        run_cli(&["autonomy", "remove", "docker", "--target", root]).code,
        0
    );
    let sim_removed = parse_stdout_json(&run_cli(&[
        "autonomy",
        "simulate",
        "docker ps",
        "--target",
        root,
        "--json",
    ]));
    assert_eq!(
        sim_removed.get("decision").and_then(JsonValue::as_str),
        Some("ask")
    );

    assert_eq!(
        run_cli(&[
            "autonomy",
            "allow",
            "--session",
            "git push",
            "--target",
            root
        ])
        .code,
        0
    );
    let session_sim = parse_stdout_json(&run_cli(&[
        "autonomy",
        "simulate",
        "git push origin feat",
        "--target",
        root,
        "--json",
    ]));
    assert_eq!(
        session_sim.get("decision").and_then(JsonValue::as_str),
        Some("allow")
    );
    let repo_toml = fs::read_to_string(dir.path().join(".agents/interlinked.toml")).unwrap();
    assert!(
        !repo_toml.contains("git push"),
        "session grant leaked into repo policy: {repo_toml}"
    );

    // Escalate to L4
    assert_eq!(run_cli(&["autonomy", "set", "4", "--target", root]).code, 0);

    // Homograph Cyrillic 'а' (U+0430) inside Latin token MUST be denied even at L4
    let homograph = parse_stdout_json(&run_cli(&[
        "autonomy",
        "simulate",
        "cat p\u{0430}ypal.txt",
        "--target",
        root,
        "--json",
    ]));
    assert_eq!(
        homograph.get("decision").and_then(JsonValue::as_str),
        Some("deny")
    );
    assert!(
        homograph
            .get("homographWarning")
            .and_then(JsonValue::as_str)
            .is_some()
    );

    fs::write(
        dir.path().join(".agents/interlinked.toml"),
        "[autonomy]\nlevel = 9\n",
    )
    .unwrap();
    assert_eq!(run_cli(&["autonomy", "repair", "--target", root]).code, 0);
    assert_eq!(run_cli(&["autonomy", "show", "--target", root]).code, 0);

    // Benign CJK and micro sign `10µs` MUST be allowed at L4
    let cjk = parse_stdout_json(&run_cli(&[
        "autonomy",
        "simulate",
        "echo 日本語 10\u{00B5}s",
        "--target",
        root,
        "--json",
    ]));
    assert_eq!(
        cjk.get("decision").and_then(JsonValue::as_str),
        Some("allow")
    );
}

#[test]
fn hooks_across_all_eight_runtimes_bom_jit_stop_guard_and_fail_closed() {
    assert_hook_uninitialized_noop();

    let dir = TempDir::new("hook-active");
    let root = dir.path().to_str().unwrap();
    assert_eq!(
        run_cli(&["init", "--target", root, "--packs", "rust", "--level", "2"]).code,
        0
    );

    assert_hook_session_start_and_pre_tool_schemas(root);
    assert_hook_jit_and_stop_gate(dir.path(), root);
    assert_hook_malformed_fail_closed();
}

fn assert_hook_uninitialized_noop() {
    let uninit = TempDir::new("hook-uninit");
    let uninit_root = uninit.path().to_str().unwrap();
    let noop = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "cursor",
            "--event",
            "pre-tool",
            "--target",
            uninit_root,
        ],
        Some(r#"{"command":"rm -rf /"}"#),
        &[],
    );
    assert_eq!(noop.code, 0);
    assert_eq!(noop.stdout.trim(), "{}");
    assert!(!uninit.path().join(".agents").exists());
}

fn assert_hook_session_start_and_pre_tool_schemas(root: &str) {
    let runtimes = [
        ("antigravity", "injectSteps"),
        ("claude", "additionalContext"),
        ("cursor", "systemMessage"),
        ("opencode", "additionalContext"),
        ("gemini", "additionalContext"),
        ("codex", "additionalContext"),
        ("copilot", "systemMessage"),
        ("windsurf", "systemMessage"),
    ];

    for (rt, ctx_key) in runtimes {
        let ss = run_cli_with_stdin(
            &[
                "hook",
                "--runtime",
                rt,
                "--event",
                "session-start",
                "--target",
                root,
            ],
            Some("{}"),
            &[],
        );
        assert_eq!(ss.code, 0, "runtime {rt} session-start failed");
        let ss_json = parse_stdout_json(&ss);
        assert!(
            ss_json.get(ctx_key).is_some(),
            "runtime {rt} missing {ctx_key}: {}",
            ss.stdout
        );
    }

    let agy_pre = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "antigravity",
            "--event",
            "pre-tool",
            "--target",
            root,
        ],
        Some(r#"{"tool_input":{"command":"cargo test"}}"#),
        &[],
    );
    assert_eq!(agy_pre.code, 0);
    let agy_pre_json = parse_stdout_json(&agy_pre);
    assert_eq!(
        agy_pre_json.get("decision").and_then(JsonValue::as_str),
        Some("allow")
    );
    assert!(agy_pre_json.get("permissionOverrides").is_some());

    let claude_pre = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "claude",
            "--event",
            "pre-tool",
            "--target",
            root,
        ],
        Some(r#"{"tool_input":{"command":"cargo test"}}"#),
        &[],
    );
    assert_eq!(claude_pre.code, 0);
    let claude_pre_json = parse_stdout_json(&claude_pre);
    assert_eq!(
        claude_pre_json
            .get("hookSpecificOutput")
            .and_then(|o| o.get("permissionDecision"))
            .and_then(JsonValue::as_str),
        Some("allow")
    );

    let cursor_bom = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "cursor",
            "--event",
            "pre-tool",
            "--target",
            root,
        ],
        Some("\u{feff}{\"command\":\"cargo test\"}"),
        &[],
    );
    assert_eq!(cursor_bom.code, 0);
    assert_eq!(
        parse_stdout_json(&cursor_bom)
            .get("permission")
            .and_then(JsonValue::as_str),
        Some("allow")
    );

    let copilot_deny = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "copilot",
            "--event",
            "pre-tool",
            "--target",
            root,
        ],
        Some(r#"{"command":"rm -rf /"}"#),
        &[],
    );
    assert_eq!(copilot_deny.code, 0);
    assert_eq!(
        parse_stdout_json(&copilot_deny)
            .get("permissionDecision")
            .and_then(JsonValue::as_str),
        Some("deny")
    );

    let windsurf_deny = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "windsurf",
            "--event",
            "pre-tool",
            "--target",
            root,
        ],
        Some(r#"{"command":"rm -rf /"}"#),
        &[],
    );
    assert_eq!(windsurf_deny.code, 2);
}

fn assert_hook_jit_and_stop_gate(dir_path: &Path, root: &str) {
    let post_jit = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "antigravity",
            "--event",
            "post-tool",
            "--target",
            root,
        ],
        Some(
            r#"{"file_path":"src/mem.rs","content":"pub fn r(p: *const u8) -> u8 { unsafe { *p } }"}"#,
        ),
        &[],
    );
    assert_eq!(post_jit.code, 0);
    let post_json = parse_stdout_json(&post_jit);
    let steps = post_json
        .get("injectSteps")
        .and_then(JsonValue::as_array)
        .unwrap();
    let injected = steps[0].as_str().unwrap();
    assert!(injected.contains("[interlinked:jit]"));
    assert!(injected.contains("rust-unsafe-block"));

    let receipt = parse_stdout_json(&run_cli(&["receipt", "--target", root, "--json"]));
    assert_eq!(
        receipt
            .get("jitInjections")
            .and_then(|m| m.get("rust-unsafe-block"))
            .and_then(JsonValue::as_i64),
        Some(1)
    );

    let toml_path = dir_path.join(".agents/interlinked.toml");
    let updated_toml = fs::read_to_string(&toml_path)
        .unwrap()
        .replace("stop_gate = \"advisory\"", "stop_gate = \"enforce\"");
    fs::write(&toml_path, updated_toml).unwrap();
    fs::write(
        dir_path.join("AGENTS.md"),
        "# Broken {{UNRESOLVED_TOKEN}}\n",
    )
    .unwrap();

    let stop_guard = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "antigravity",
            "--event",
            "stop",
            "--target",
            root,
        ],
        Some(r#"{"continuationActive":true}"#),
        &[],
    );
    assert_eq!(stop_guard.code, 0);
    assert_eq!(
        parse_stdout_json(&stop_guard).get("continue"),
        Some(&JsonValue::Bool(false))
    );

    let stop_block = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "antigravity",
            "--event",
            "stop",
            "--target",
            root,
        ],
        Some("{}"),
        &[],
    );
    assert_eq!(stop_block.code, 0);
    let stop_block_json = parse_stdout_json(&stop_block);
    assert_eq!(
        stop_block_json.get("decision").and_then(JsonValue::as_str),
        Some("block")
    );
    assert_eq!(
        stop_block_json.get("continue"),
        Some(&JsonValue::Bool(true))
    );
}

fn assert_hook_malformed_fail_closed() {
    let bad = TempDir::new("hook-malformed");
    let bad_root = bad.path().to_str().unwrap();
    fs::create_dir_all(bad.path().join(".agents")).unwrap();
    fs::write(
        bad.path().join(".agents/interlinked.toml"),
        "[autonomy]\nlevel = 999\n",
    )
    .unwrap();

    let bad_copilot = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "copilot",
            "--event",
            "pre-tool",
            "--target",
            bad_root,
        ],
        Some(r#"{"command":"git status"}"#),
        &[],
    );
    assert_eq!(bad_copilot.code, 0);
    let bad_c_json = parse_stdout_json(&bad_copilot);
    assert_eq!(
        bad_c_json
            .get("permissionDecision")
            .and_then(JsonValue::as_str),
        Some("deny")
    );
    assert!(
        bad_c_json
            .get("permissionDecisionReason")
            .and_then(JsonValue::as_str)
            .is_some_and(|r| r.contains("Malformed config (fail-closed)"))
    );

    let bad_windsurf = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "windsurf",
            "--event",
            "pre-tool",
            "--target",
            bad_root,
        ],
        Some(r#"{"command":"git status"}"#),
        &[],
    );
    assert_eq!(bad_windsurf.code, 2);
}

#[test]
fn exec_blocks_destructive_command_and_enforces_hard_timeout() {
    let dir = TempDir::new("exec");
    let root = dir.path().to_str().unwrap();
    assert_eq!(run_cli(&["init", "--target", root, "--level", "4"]).code, 0);

    // Hard-denied command blocked with exit 126 even at L4
    let blocked = run_cli(&["exec", "--target", root, "--", "rm", "-rf", "/"]);
    assert_eq!(
        blocked.code, 126,
        "stdout: {} stderr: {}",
        blocked.stdout, blocked.stderr
    );
    assert!(blocked.stderr.contains("policy denied"));

    // Long-running command killed at --timeout 1 with exit 124
    #[cfg(windows)]
    let timeout_out = {
        let sleep_script = dir.path().join("sleep30.ps1");
        fs::write(&sleep_script, "Start-Sleep -Seconds 30\n").unwrap();
        let sleep_arg = sleep_script.to_string_lossy().replace('\\', "/");
        run_cli(&[
            "exec",
            "--target",
            root,
            "--timeout",
            "1",
            "--allow-ask",
            "--",
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &sleep_arg,
        ])
    };
    #[cfg(not(windows))]
    let timeout_out = run_cli(&[
        "exec",
        "--target",
        root,
        "--timeout",
        "1",
        "--allow-ask",
        "--",
        "sleep",
        "30",
    ]);

    assert_eq!(
        timeout_out.code, 124,
        "stdout: {} stderr: {}",
        timeout_out.stdout, timeout_out.stderr
    );
    assert!(timeout_out.stderr.contains("timed out"));
}

#[test]
fn setup_global_creates_all_runtime_hooks_and_preserves_existing_keys() {
    let home = TempDir::new("global-home");
    let home_str = home.path().to_str().unwrap();

    // Pre-populate .claude/settings.json and .gemini/settings.json with user keys
    fs::create_dir_all(home.path().join(".claude")).unwrap();
    fs::write(
        home.path().join(".claude/settings.json"),
        r#"{"theme":"dark","customKey":42}"#,
    )
    .unwrap();
    fs::create_dir_all(home.path().join(".gemini")).unwrap();
    fs::write(
        home.path().join(".gemini/settings.json"),
        r#"{"preferredModel":"gemini-2.5-pro"}"#,
    )
    .unwrap();

    let res = run_cli(&["setup-global", "--home", home_str, "--json"]);
    assert_eq!(res.code, 0, "stderr: {}", res.stderr);
    let json = parse_stdout_json(&res);
    assert_eq!(json.get("ok"), Some(&JsonValue::Bool(true)));

    let expected_paths = [
        ".gemini/antigravity/hooks/interlinked.json",
        ".gemini/antigravity/mcp_interlinked.json",
        ".claude/settings.json",
        ".cursor/hooks.json",
        ".gemini/settings.json",
        ".codex/hooks.json",
        ".config/opencode/plugins/interlinked/index.js",
        ".codeium/windsurf/hooks.json",
    ];
    for rel in expected_paths {
        assert!(
            home.path().join(rel).is_file(),
            "missing global config: {rel}"
        );
    }

    // Non-destructive merge checks
    let claude =
        parse_json(&fs::read_to_string(home.path().join(".claude/settings.json")).unwrap())
            .unwrap();
    assert_eq!(
        claude.get("theme").and_then(JsonValue::as_str),
        Some("dark")
    );
    assert_eq!(
        claude.get("customKey").and_then(JsonValue::as_i64),
        Some(42)
    );
    assert!(claude.get("hooks").is_some());

    let gemini =
        parse_json(&fs::read_to_string(home.path().join(".gemini/settings.json")).unwrap())
            .unwrap();
    assert_eq!(
        gemini.get("preferredModel").and_then(JsonValue::as_str),
        Some("gemini-2.5-pro")
    );
    assert!(gemini.get("hooks").is_some());
    assert!(gemini.get("mcpServers").is_some());

    let cursor =
        parse_json(&fs::read_to_string(home.path().join(".cursor/hooks.json")).unwrap()).unwrap();
    assert_eq!(cursor.get("version").and_then(JsonValue::as_i64), Some(1));

    let opencode_js = fs::read_to_string(
        home.path()
            .join(".config/opencode/plugins/interlinked/index.js"),
    )
    .unwrap();
    assert!(opencode_js.contains("interlinked"));
    assert!(opencode_js.contains("opencode"));
}

#[test]
fn sync_from_repo_root_into_temp_interlinked_home() {
    let kit_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let temp_home = TempDir::new("sync-home");
    let home_str = temp_home.path().to_str().unwrap();

    let out = run_cli_with_stdin(
        &["sync", "--from", kit_root.to_str().unwrap(), "--json"],
        None,
        &[("INTERLINKED_HOME", home_str)],
    );
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let json = parse_stdout_json(&out);
    assert_eq!(json.get("ok"), Some(&JsonValue::Bool(true)));
    let synced = json.get("syncedFiles").and_then(JsonValue::as_i64).unwrap();
    assert!(synced >= 10, "expected >=10 synced files, got {synced}");
    assert!(temp_home.path().join("registry/manifest.json").is_file());
}

#[test]
fn distill_map_impact_and_tasks_full_lifecycle() {
    let dir = TempDir::new("distill-tasks");
    let root = dir.path().to_str().unwrap();

    assert_eq!(run_cli(&["init", "--target", root]).code, 0);

    // Seed a couple of source files for map & impact
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("tests")).unwrap();
    fs::write(
        dir.path().join("src/engine.rs"),
        "pub struct Engine {}\npub fn run_engine() {}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("tests/test_engine.rs"),
        "fn test_run() { run_engine(); }\n",
    )
    .unwrap();

    let map_json = parse_stdout_json(&run_cli(&[
        "map",
        "--target",
        root,
        "--max-files",
        "5",
        "--json",
    ]));
    assert_eq!(map_json.get("count").and_then(JsonValue::as_i64), Some(2));

    let impact_json = parse_stdout_json(&run_cli(&[
        "impact",
        "--target",
        root,
        "--files",
        "src/engine.rs",
        "--json",
    ]));
    let affected = impact_json
        .get("affectedTests")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert!(
        affected
            .iter()
            .any(|v| v.as_str() == Some("tests/test_engine.rs"))
    );

    // Distill JSON
    let distill_json = parse_stdout_json(&run_cli(&["distill", "--target", root, "--json"]));
    assert!(distill_json.get("recommendations").is_some());
    assert!(distill_json.get("coldJitCards").is_some());

    // Tasks add -> ready -> claim -> done
    let add1 = parse_stdout_json(&run_cli(&[
        "tasks",
        "add",
        "t1",
        "Build parser",
        "--files",
        "src/engine.rs",
        "--target",
        root,
        "--json",
    ]));
    assert_eq!(add1.get("id").and_then(JsonValue::as_str), Some("t1"));
    assert_eq!(
        add1.get("status").and_then(JsonValue::as_str),
        Some("pending")
    );

    let add2 = parse_stdout_json(&run_cli(&[
        "tasks",
        "add",
        "t2",
        "Wire CLI",
        "--depends-on",
        "t1",
        "--target",
        root,
        "--json",
    ]));
    assert_eq!(add2.get("id").and_then(JsonValue::as_str), Some("t2"));

    let ready1 = parse_stdout_json(&run_cli(&["tasks", "ready", "--target", root, "--json"]));
    let ready_arr = ready1.get("tasks").and_then(JsonValue::as_array).unwrap();
    assert_eq!(ready_arr.len(), 1);
    assert_eq!(
        ready_arr[0].get("id").and_then(JsonValue::as_str),
        Some("t1")
    );

    let claimed = parse_stdout_json(&run_cli(&[
        "tasks", "claim", "t1", "--owner", "worker-6", "--target", root, "--json",
    ]));
    assert_eq!(
        claimed.get("status").and_then(JsonValue::as_str),
        Some("in_progress")
    );
    assert_eq!(
        claimed.get("owner").and_then(JsonValue::as_str),
        Some("worker-6")
    );

    let finished = parse_stdout_json(&run_cli(&[
        "tasks", "done", "t1", "--target", root, "--json",
    ]));
    assert_eq!(
        finished.get("status").and_then(JsonValue::as_str),
        Some("done")
    );

    let ready2 = parse_stdout_json(&run_cli(&["tasks", "ready", "--target", root, "--json"]));
    let ready2_arr = ready2.get("tasks").and_then(JsonValue::as_array).unwrap();
    assert_eq!(ready2_arr.len(), 1);
    assert_eq!(
        ready2_arr[0].get("id").and_then(JsonValue::as_str),
        Some("t2")
    );
}

#[test]
fn mcp_stdio_initialize_list_and_tool_calls() {
    let dir = TempDir::new("mcp-stdio");
    let root = dir.path().to_str().unwrap();
    assert_eq!(
        run_cli(&["init", "--target", root, "--compile-gates"]).code,
        0
    );

    let requests = "\
{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n\
{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n\
{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n\
{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"interlinked_status\",\"arguments\":{}}}\n\
{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"interlinked_doctor\",\"arguments\":{}}}\n";

    let out = run_cli_with_stdin(&["mcp", "--target", root], Some(requests), &[]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);

    let lines: Vec<&str> = out
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 4, "expected 4 JSON-RPC responses: {:?}", lines);

    let r1 = parse_json(lines[0]).unwrap();
    assert_eq!(
        r1.get("result")
            .and_then(|r| r.get("serverInfo"))
            .and_then(|s| s.get("name"))
            .and_then(JsonValue::as_str),
        Some("interlinked")
    );

    let r2 = parse_json(lines[1]).unwrap();
    let tools = r2
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .unwrap();
    assert!(
        tools.len() >= 14,
        "expected >= 14 MCP tools, got {}",
        tools.len()
    );

    let r3 = parse_json(lines[2]).unwrap();
    let status = r3
        .get("result")
        .and_then(|r| r.get("structuredContent"))
        .unwrap();
    assert_eq!(status.get("configured"), Some(&JsonValue::Bool(true)));
    assert_eq!(
        status.get("version").and_then(JsonValue::as_str),
        Some(interlinked_core::VERSION)
    );

    let r4 = parse_json(lines[3]).unwrap();
    let doctor = r4
        .get("result")
        .and_then(|r| r.get("structuredContent"))
        .unwrap();
    assert_eq!(doctor.get("score").and_then(JsonValue::as_i64), Some(100));
    assert_eq!(doctor.get("grade").and_then(JsonValue::as_str), Some("A"));
}

#[test]
fn exec_scrubs_secret_env_vars_in_child_process() {
    let dir = TempDir::new("exec-scrub");
    let root = dir.path().to_str().unwrap();
    assert_eq!(run_cli(&["init", "--target", root, "--level", "4"]).code, 0);

    #[cfg(windows)]
    let out = {
        let dump_script = dir.path().join("dump_env.ps1");
        fs::write(
            &dump_script,
            "Write-Output \"API=$env:INTERLINKED_TEST_API_KEY SAFE=$env:INTERLINKED_TEST_SAFE_VAR\"\n",
        )
        .unwrap();
        let dump_arg = dump_script.to_string_lossy().replace('\\', "/");
        run_cli_with_stdin(
            &[
                "exec",
                "--target",
                root,
                "--",
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                &dump_arg,
            ],
            None,
            &[
                ("INTERLINKED_TEST_API_KEY", "super-secret-value-999"),
                ("INTERLINKED_TEST_SAFE_VAR", "keep-visible-42"),
            ],
        )
    };
    #[cfg(not(windows))]
    let out = {
        let dump_script = dir.path().join("dump_env.sh");
        fs::write(
            &dump_script,
            "printf 'API=%s SAFE=%s\\n' \"$INTERLINKED_TEST_API_KEY\" \"$INTERLINKED_TEST_SAFE_VAR\"\n",
        )
        .unwrap();
        let dump_arg = dump_script.to_string_lossy().to_string();
        run_cli_with_stdin(
            &["exec", "--target", root, "--", "/bin/sh", &dump_arg],
            None,
            &[
                ("INTERLINKED_TEST_API_KEY", "super-secret-value-999"),
                ("INTERLINKED_TEST_SAFE_VAR", "keep-visible-42"),
            ],
        )
    };

    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(
        out.stdout.contains("[REDACTED BY INTERLINKED SANDBOX]"),
        "expected redacted marker, got: {:?}",
        out.stdout
    );
    assert!(
        !out.stdout.contains("super-secret-value-999"),
        "secret leaked: {:?}",
        out.stdout
    );
    assert!(
        out.stdout.contains("keep-visible-42"),
        "safe var missing: {:?}",
        out.stdout
    );
}

#[test]
fn inspect_apply_budget_upgrade_detect_game_and_refresh_catalog() {
    let dir = TempDir::new("day2-catalog");
    let root = dir.path().to_str().unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"arena\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(dir.path().join("project.godot"), "config_version=5\n").unwrap();
    fs::create_dir_all(dir.path().join("shaders")).unwrap();
    fs::write(
        dir.path().join("shaders/lit.wgsl"),
        "@fragment fn main() {}\n",
    )
    .unwrap();

    let inspect = run_cli(&["inspect", "--target", root, "--json"]);
    assert_eq!(inspect.code, 0, "stderr: {}", inspect.stderr);
    let payload = parse_stdout_json(&inspect);
    let packs = payload.get("packs").and_then(JsonValue::as_array).unwrap();
    let domains = payload
        .get("domains")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert!(packs.iter().any(|p| p.as_str() == Some("rust")));
    assert!(packs.iter().any(|p| p.as_str() == Some("gpu-shaders")));
    assert!(
        domains
            .iter()
            .any(|d| d.as_str() == Some("game-engineering"))
    );
    assert!(
        domains
            .iter()
            .any(|d| d.as_str() == Some("graphics-rendering"))
    );

    let apply = run_cli(&["apply", "--target", root, "--json"]);
    assert_eq!(apply.code, 0, "stderr: {}", apply.stderr);
    assert!(dir.path().join(".agents/interlinked.lock.json").is_file());
    assert!(
        dir.path()
            .join(".agents/skills/game-loop/SKILL.md")
            .is_file()
    );
    assert!(
        dir.path()
            .join(".agents/skills/frame-audit/SKILL.md")
            .is_file()
    );

    let budget = run_cli(&["budget", "--target", root, "--json"]);
    assert_eq!(
        budget.code, 0,
        "stdout: {}\nstderr: {}",
        budget.stdout, budget.stderr
    );
    let budget_json = parse_stdout_json(&budget);
    assert_eq!(
        budget_json
            .get("thresholds")
            .and_then(|t| t.get("maxSkillDescChars"))
            .and_then(JsonValue::as_i64),
        Some(160)
    );

    let upgrade = run_cli(&["upgrade", "--target", root, "--dry-run", "--json"]);
    assert_eq!(upgrade.code, 0, "stderr: {}", upgrade.stderr);
}

#[test]
fn upgrade_migrates_pre_v17_lockfile_and_refreshes_toml_version() {
    let legacy = TempDir::new("pre-v17-upgrade");
    fs::create_dir_all(legacy.path().join(".agents")).unwrap();
    fs::write(legacy.path().join("AGENTS.md"), "# Hub\n").unwrap();
    fs::write(
        legacy.path().join(".agents/interlinked.py"),
        "# legacy v16\n",
    )
    .unwrap();
    fs::write(
        legacy.path().join(".agents/interlinked.lock.json"),
        r#"{"schemaVersion":"1.0.0","interlinkedVersion":"16.0.1","packs":["rust"],"domains":["testing-architecture"],"skipPaths":[],"managedFiles":{}}"#,
    )
    .unwrap();
    let root = legacy.path().to_str().unwrap();
    let upgraded = run_cli(&["upgrade", "--target", root, "--json"]);
    assert_eq!(upgraded.code, 0, "stderr: {}", upgraded.stderr);
    assert!(legacy.path().join(".agents/interlinked.toml").is_file());
    assert!(!legacy.path().join(".agents/interlinked.py").exists());
    let toml = fs::read_to_string(legacy.path().join(".agents/interlinked.toml")).unwrap();
    assert!(
        toml.contains(&format!("version = \"{}\"", interlinked_core::VERSION)),
        "toml: {toml}"
    );

    let current = TempDir::new("toml-version-upgrade");
    let current_root = current.path().to_str().unwrap();
    fs::write(
        current.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    assert_eq!(
        run_cli(&["init", "--target", current_root, "--json"]).code,
        0
    );
    let toml_path = current.path().join(".agents/interlinked.toml");
    let lock_path = current.path().join(".agents/interlinked.lock.json");
    let stale_toml = fs::read_to_string(&toml_path)
        .unwrap()
        .replace(interlinked_core::VERSION, "21.1.0");
    let stale_lock = fs::read_to_string(&lock_path)
        .unwrap()
        .replace(interlinked_core::VERSION, "21.1.0");
    fs::write(&toml_path, stale_toml).unwrap();
    fs::write(&lock_path, stale_lock).unwrap();
    let refreshed = run_cli(&["upgrade", "--target", current_root, "--json"]);
    assert_eq!(refreshed.code, 0, "stderr: {}", refreshed.stderr);
    let toml_after = fs::read_to_string(&toml_path).unwrap();
    assert!(
        toml_after.contains(&format!("version = \"{}\"", interlinked_core::VERSION)),
        "toml: {toml_after}"
    );
}

#[test]
fn rust_security_parity_shell_wrappers_unmapped_mutating_tools_and_lock_fail_closed() {
    let dir = TempDir::new("sec-parity");
    let root = dir.path().to_str().unwrap();
    assert_eq!(run_cli(&["init", "--target", root, "--level", "2"]).code, 0);

    // 1. Shell-wrapped destructive commands denied even via autonomy simulate
    for wrapped in [
        "bash -c \"rm -rf /\"",
        "cmd /c \"git reset --hard\"",
        "powershell -Command \"git push --force origin main\"",
    ] {
        let sim = parse_stdout_json(&run_cli(&[
            "autonomy", "simulate", wrapped, "--target", root, "--json",
        ]));
        assert_eq!(
            sim.get("decision").and_then(JsonValue::as_str),
            Some("deny"),
            "expected deny for wrapped command: {wrapped}"
        );
    }

    // 2. Unmapped mutating tool asks at L2; read-only unmapped tool allows at L2
    let mut_hook = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "claude",
            "--event",
            "pre-tool",
            "--target",
            root,
        ],
        Some(r#"{"tool_name":"custom_write_blob","tool_input":{"blob":"abc"}}"#),
        &[],
    );
    assert_eq!(mut_hook.code, 0);
    let mut_json = parse_stdout_json(&mut_hook);
    assert_eq!(
        mut_json
            .get("hookSpecificOutput")
            .and_then(|o| o.get("permissionDecision"))
            .and_then(JsonValue::as_str),
        Some("ask")
    );

    let read_hook = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "claude",
            "--event",
            "pre-tool",
            "--target",
            root,
        ],
        Some(r#"{"tool_name":"custom_read_blob","tool_input":{"id":"1"}}"#),
        &[],
    );
    assert_eq!(read_hook.code, 0);
    let read_json = parse_stdout_json(&read_hook);
    assert_eq!(
        read_json
            .get("hookSpecificOutput")
            .and_then(|o| o.get("permissionDecision"))
            .and_then(JsonValue::as_str),
        Some("allow")
    );

    // 3. Non-interactive Cursor hook references PATH-first `interlinked autonomy allow` (no stale python path)
    let cursor_bg = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "cursor",
            "--event",
            "pre-tool",
            "--target",
            root,
        ],
        Some(r#"{"command":"docker ps"}"#),
        &[("CURSOR_CONVERSATION_ID", "bc-bg-session-123")],
    );
    assert_eq!(cursor_bg.code, 2);
    let cursor_json = parse_stdout_json(&cursor_bg);
    assert_eq!(
        cursor_json.get("permission").and_then(JsonValue::as_str),
        Some("deny")
    );
    let msg = cursor_json
        .get("user_message")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    assert!(msg.contains("interlinked autonomy allow"), "msg={msg}");
    assert!(
        !msg.contains("python .agents/interlinked.py"),
        "stale python path leaked: {msg}"
    );

    // 4. Bootstrapped repo with lockfile but deleted policy config fails closed on hooks
    fs::remove_file(dir.path().join(".agents/interlinked.toml")).unwrap();
    let _ = fs::remove_file(dir.path().join(".agents/autonomy.json"));
    assert!(dir.path().join(".agents/interlinked.lock.json").is_file());
    let fail_closed = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "claude",
            "--event",
            "pre-tool",
            "--target",
            root,
        ],
        Some(r#"{"command":"git status"}"#),
        &[],
    );
    assert_eq!(fail_closed.code, 0);
    let fc_json = parse_stdout_json(&fail_closed);
    assert_eq!(
        fc_json
            .get("hookSpecificOutput")
            .and_then(|o| o.get("permissionDecision"))
            .and_then(JsonValue::as_str),
        Some("deny")
    );
}

#[test]
fn frontier_matrix_jit_ratchet_map_topology_and_mcp_eleven_tools() {
    let dir = TempDir::new("frontier");
    let root = dir.path().to_str().unwrap();

    assert_frontier_matrix_cli(dir.path());
    assert_frontier_ratchet_and_topology(dir.path(), root);
}

fn assert_frontier_matrix_cli(dir_path: &Path) {
    let spec_str = r#"{"os":["linux","windows","macos"],"arch":["x64","arm64"],"tls":[true,false],"mode":["fast","strict"]}"#;
    let mat2 = run_cli(&[
        "matrix",
        "--spec",
        spec_str,
        "--strength",
        "2",
        "--seed",
        "42",
        "--json",
    ]);
    assert_eq!(mat2.code, 0, "stderr: {}", mat2.stderr);
    let mat2_json = parse_stdout_json(&mat2);
    assert_eq!(mat2_json.get("ok"), Some(&JsonValue::Bool(true)));
    assert_eq!(mat2_json.get("strength"), Some(&JsonValue::Int(2)));
    assert_eq!(
        mat2_json.get("fullCartesianRows"),
        Some(&JsonValue::Int(24))
    );
    let total2 = mat2_json
        .get("totalTuples")
        .and_then(JsonValue::as_i64)
        .unwrap();
    let covered2 = mat2_json
        .get("coveredTuples")
        .and_then(JsonValue::as_i64)
        .unwrap();
    assert_eq!(total2, covered2);
    let count2 = mat2_json.get("count").and_then(JsonValue::as_i64).unwrap();
    assert!(
        count2 < 24,
        "expected compressed pairwise count, got {count2}"
    );

    let spec_file = dir_path.join("matrix_spec.json");
    fs::write(&spec_file, spec_str).unwrap();

    let mat_human = run_cli(&[
        "matrix",
        "--file",
        spec_file.to_str().unwrap(),
        "--strength",
        "3",
    ]);
    assert_eq!(mat_human.code, 0, "stderr: {}", mat_human.stderr);
    assert!(mat_human.stdout.contains("| # "));
    assert!(
        mat_human
            .stdout
            .contains("3-way tuples (vs 24 Cartesian rows)")
    );

    let schema_res = run_cli(&["schema", "--command", "matrix"]);
    assert_eq!(schema_res.code, 0, "stderr: {}", schema_res.stderr);
    let schema_json = parse_stdout_json(&schema_res);
    assert!(
        schema_json
            .get("commands")
            .and_then(|c| c.get("matrix"))
            .is_some()
    );
}

fn assert_frontier_ratchet_and_topology(dir_path: &Path, root: &str) {
    assert_eq!(
        run_cli(&["init", "--target", root, "--packs", "rust", "--level", "2"]).code,
        0
    );

    let skip_hook = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "claude",
            "--event",
            "post-tool",
            "--target",
            root,
        ],
        Some(
            r#"{"file_path":"src/client.ts","content":"// @ts-ignore\nexport const x: number = 'bad';"}"#,
        ),
        &[],
    );
    assert_eq!(skip_hook.code, 0);
    let skip_json = parse_stdout_json(&skip_hook);
    let ctx_msg = skip_json
        .get("additionalContext")
        .and_then(JsonValue::as_str)
        .unwrap();
    assert!(ctx_msg.contains("[floor-guard-ratchet]"), "ctx={ctx_msg}");

    let clean_test_allow = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "claude",
            "--event",
            "post-tool",
            "--target",
            root,
        ],
        Some(
            r##"{"file_path":"src/lib.rs","content":"#[cfg(test)]\n#[allow(clippy::unwrap_used)]\nmod tests { #[test] fn ok() { Some(1).unwrap(); } }"}"##,
        ),
        &[],
    );
    assert_eq!(clean_test_allow.code, 0);
    assert_eq!(clean_test_allow.stdout.trim(), "{}");

    fs::create_dir_all(dir_path.join("src")).unwrap();
    fs::write(dir_path.join("src/kernel.rs"), "pub fn kernel_base() {}\n").unwrap();
    fs::write(
        dir_path.join("src/cycle_a.rs"),
        "pub fn cycle_alpha() { cycle_beta(); kernel_base(); }\n",
    )
    .unwrap();
    fs::write(
        dir_path.join("src/cycle_b.rs"),
        "pub fn cycle_beta() { cycle_alpha(); kernel_base(); }\n",
    )
    .unwrap();
    for idx in 0..3 {
        fs::write(
            dir_path.join(format!("src/leaf_{idx}.rs")),
            format!("pub fn leaf_fn_{idx}() {{ kernel_base(); }}\n"),
        )
        .unwrap();
    }

    let map_out = run_cli(&["map", "--target", root, "--json"]);
    assert_eq!(map_out.code, 0, "stderr: {}", map_out.stderr);
    let map_json = parse_stdout_json(&map_out);
    assert_eq!(map_json.get("ok"), Some(&JsonValue::Bool(true)));
    assert_eq!(map_json.get("count"), Some(&JsonValue::Int(6)));
    let topo = map_json.get("topology").unwrap();
    let cycles = topo.get("sccCycles").and_then(JsonValue::as_array).unwrap();
    assert_eq!(cycles.len(), 1);
    let kernels = topo
        .get("sharedKernels")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(kernels, &[JsonValue::Str("src/kernel.rs".to_string())]);
    assert_eq!(
        topo.get("couplingHubs").and_then(JsonValue::as_array),
        Some([].as_slice())
    );
    assert_eq!(
        topo.get("treewidthUpperBound").and_then(JsonValue::as_i64),
        Some(2)
    );

    let mcp_in = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"interlinked_matrix\",\"arguments\":{\"parameters\":{\"a\":[1,2],\"b\":[\"x\",\"y\"],\"c\":[true,false]},\"strength\":2}}}\n";
    let mcp_out = run_cli_with_stdin(&["mcp", "--target", root], Some(mcp_in), &[]);
    assert_eq!(mcp_out.code, 0, "stderr: {}", mcp_out.stderr);
    let mcp_resp = parse_json(mcp_out.stdout.trim()).unwrap();
    let sc = mcp_resp
        .get("result")
        .and_then(|r| r.get("structuredContent"))
        .unwrap();
    assert_eq!(sc.get("ok"), Some(&JsonValue::Bool(true)));
    assert_eq!(sc.get("coveredTuples"), sc.get("totalTuples"));
}

#[test]
fn validate_pack_scan_skills_and_validate_kit_pure_rust() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    // 1. Real Ring 1 stack & domain packs pass `validate-pack`
    for rel_pack in [
        "templates/stacks/rust/pack.json",
        "templates/domains/testing-architecture/pack.json",
        "templates/stacks/_example-pack/pack.json",
    ] {
        let pack_abs = repo_root.join(rel_pack);
        let out = run_cli(&[
            "validate-pack",
            "--pack",
            pack_abs.to_str().unwrap(),
            "--kit-root",
            repo_root.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(
            out.code, 0,
            "validate-pack failed for {rel_pack}: stdout={} stderr={}",
            out.stdout, out.stderr
        );
        let j = parse_stdout_json(&out);
        assert_eq!(j.get("ok"), Some(&JsonValue::Bool(true)));
    }

    // 2. `scan-skills` passes on `templates/core`
    let scan_out = run_cli(&[
        "scan-skills",
        "--target",
        repo_root.join("templates/core").to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(scan_out.code, 0, "stderr: {}", scan_out.stderr);
    let scan_json = parse_stdout_json(&scan_out);
    assert_eq!(scan_json.get("ok"), Some(&JsonValue::Bool(true)));

    // 3. `validate-pack` rejects malformed frontmatter, bad angle brackets, and indexEntries drift
    let bad_dir = TempDir::new("bad-pack");
    fs::create_dir_all(bad_dir.path().join("skills/demo-skill")).unwrap();
    fs::write(
        bad_dir.path().join("skills/demo-skill/SKILL.md"),
        "---\nname: wrong-name\ndescription: Bad <angle> bracket in description.\n---\n# Demo\n",
    )
    .unwrap();
    let bad_pack_path = bad_dir.path().join("pack.json");
    fs::write(
        &bad_pack_path,
        r#"{
  "id": "Bad_ID",
  "name": "Bad Pack",
  "files": [
    {
      "source": "skills/demo-skill/SKILL.md",
      "target": ".agents/skills/demo-skill/SKILL.md"
    }
  ],
  "indexEntries": [
    "- [`other`](./skills/other-skill/SKILL.md)"
  ]
}"#,
    )
    .unwrap();

    let bad_res = run_cli(&[
        "validate-pack",
        "--pack",
        bad_pack_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(bad_res.code, 1);
    let bad_json = parse_stdout_json(&bad_res);
    assert_eq!(bad_json.get("ok"), Some(&JsonValue::Bool(false)));
    let errs = bad_json
        .get("errors")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert!(errs.len() >= 3, "expected multiple errors, got: {errs:?}");

    // 4. `validate-kit` passes cleanly on a complete synthetic v21 kit fixture and flags mismatches
    let kit = TempDir::new("kit-fixture");
    let kp = kit.path();
    let ver = interlinked_core::VERSION;

    for d in [
        "templates/core/.agents/rules",
        "templates/core/.agents/skills/orient-codebase",
        "templates/shims",
        "templates/stacks/_example-pack/rules",
        "templates/stacks/rust/rules",
        "templates/domains/testing-architecture/rules",
        ".agents/rules",
        ".agents/skills/orient-codebase",
        "wiki",
        "evals",
        "docs",
        "release_notes",
    ] {
        fs::create_dir_all(kp.join(d)).unwrap();
    }

    fs::write(
        kp.join("templates/core/AGENTS.md"),
        "# {{PROJECT_NAME}}\n\nSee [Index](./.agents/INDEX.md).\n",
    )
    .unwrap();
    let index_md = "# Index\n\n- [`engineering.md`](./rules/engineering.md)\n- [`orient-codebase`](./skills/orient-codebase/SKILL.md)\n";
    fs::write(kp.join("templates/core/.agents/INDEX.md"), index_md).unwrap();
    fs::write(kp.join(".agents/INDEX.md"), index_md).unwrap();
    fs::write(kp.join("templates/core/.agents/fitness.json"), "{}\n").unwrap();
    fs::write(kp.join(".agents/fitness.json"), "{}\n").unwrap();
    let hooks_json = "{\"version\":1,\"hooks\":{}}\n";
    fs::write(kp.join("templates/core/.agents/hooks.json"), hooks_json).unwrap();
    fs::write(kp.join(".agents/hooks.json"), hooks_json).unwrap();
    fs::write(
        kp.join(".agents/interlinked.toml"),
        format!("version = \"{ver}\"\npacks = [\"rust\"]\ndomains = [\"testing-architecture\"]\n"),
    )
    .unwrap();

    let core_rule = "---\ndescription: Core engineering baseline rule.\n---\n# Engineering\n";
    fs::write(
        kp.join("templates/core/.agents/rules/engineering.md"),
        core_rule,
    )
    .unwrap();
    fs::write(kp.join(".agents/rules/engineering.md"), core_rule).unwrap();

    let core_skill = "---\nname: orient-codebase\ndescription: Use at session start to orient on repository structure.\n---\n# Orient\n";
    fs::write(
        kp.join("templates/core/.agents/skills/orient-codebase/SKILL.md"),
        core_skill,
    )
    .unwrap();
    fs::write(
        kp.join(".agents/skills/orient-codebase/SKILL.md"),
        core_skill,
    )
    .unwrap();

    fs::write(
        kp.join("templates/shims/CLAUDE.md"),
        "Read `AGENTS.md` and `.agents/INDEX.md`.\n",
    )
    .unwrap();
    fs::write(
        kp.join("templates/stacks/_example-pack/rules/stack-conventions.md"),
        "---\ndescription: Example stack rule.\n---\n# Example\n",
    )
    .unwrap();
    fs::write(
        kp.join("templates/stacks/_example-pack/pack.json"),
        r#"{
  "id": "example-pack",
  "name": "Example",
  "files": [{"source": "rules/stack-conventions.md", "target": ".agents/rules/example-stack.md"}],
  "indexEntries": ["- [`example-stack.md`](./rules/example-stack.md)"]
}"#,
    )
    .unwrap();
    fs::write(
        kp.join("templates/stacks/rust/rules/rust.md"),
        "---\ndescription: Rust stack conventions.\n---\n# Rust\n",
    )
    .unwrap();
    fs::write(
        kp.join("templates/stacks/rust/pack.json"),
        r#"{
  "id": "rust",
  "name": "Rust",
  "files": [{"source": "rules/rust.md", "target": ".agents/rules/rust.md"}],
  "indexEntries": ["- [`rust.md`](./rules/rust.md)"]
}"#,
    )
    .unwrap();
    // Domain rule tests `./engineering.md` post-install resolution against `templates/core/.agents/rules/`
    fs::write(
        kp.join("templates/domains/testing-architecture/rules/testing.md"),
        "---\ndescription: Testing domain conventions.\n---\nSee [Engineering](./engineering.md).\n",
    )
    .unwrap();
    fs::write(
        kp.join("templates/domains/testing-architecture/pack.json"),
        r#"{
  "id": "testing-architecture",
  "name": "Testing Architecture",
  "files": [{"source": "rules/testing.md", "target": ".agents/rules/testing.md"}],
  "indexEntries": ["- [`testing.md`](./rules/testing.md)"]
}"#,
    )
    .unwrap();

    let ws_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::copy(
        ws_root.join("templates/primitives.json"),
        kp.join("templates/primitives.json"),
    )
    .unwrap();
    fs::copy(
        ws_root.join("templates/specializations.json"),
        kp.join("templates/specializations.json"),
    )
    .unwrap();
    fs::write(kp.join("pack.schema.json"), "{\"type\":\"object\"}\n").unwrap();
    fs::write(
        kp.join("defaults.example.json"),
        "{\"shims\":[\"claude\"],\"defaultDomains\":[\"testing-architecture\"]}\n",
    )
    .unwrap();
    fs::write(kp.join("evals/tasks.json"), "{\"tasks\":[]}\n").unwrap();
    fs::write(kp.join("README.md"), format!("# interlinked v{ver}\n")).unwrap();
    fs::write(kp.join("wiki/Home.md"), format!("# Wiki v{ver}\n")).unwrap();
    fs::write(
        kp.join("RELEASE_NOTES.md"),
        format!("# Release Notes v{ver}\n"),
    )
    .unwrap();
    fs::write(kp.join("AGENTS.md"), "# Maintainer Hub\n").unwrap();
    fs::write(
        kp.join("BOOTSTRAP.md"),
        "# Bootstrap\n\nSee [README](./README.md).\n",
    )
    .unwrap();
    fs::write(
        kp.join("manifest.json"),
        format!(
            r#"{{
  "schemaVersion": "1.0.0",
  "version": "{ver}",
  "core": [
    {{"id": "agents", "source": "templates/core/AGENTS.md", "target": "AGENTS.md"}},
    {{"id": "index", "source": "templates/core/.agents/INDEX.md", "target": ".agents/INDEX.md"}},
    {{"id": "rule-eng", "source": "templates/core/.agents/rules/engineering.md", "target": ".agents/rules/engineering.md"}},
    {{"id": "skill-orient", "source": "templates/core/.agents/skills/orient-codebase/SKILL.md", "target": ".agents/skills/orient-codebase/SKILL.md"}}
  ],
  "shims": [
    {{"id": "claude", "source": "templates/shims/CLAUDE.md", "target": "CLAUDE.md"}}
  ],
  "packs": [
    {{"id": "rust", "manifest": "templates/stacks/rust/pack.json"}}
  ],
  "domains": [
    {{"id": "testing-architecture", "manifest": "templates/domains/testing-architecture/pack.json"}}
  ],
  "presets": {{
    "default": {{"domains": ["testing-architecture"]}}
  }},
  "placeholders": {{
    "PROJECT_NAME": "Project display name"
  }}
}}"#
        ),
    )
    .unwrap();

    let kit_ok = run_cli(&["validate-kit", "--target", kp.to_str().unwrap(), "--json"]);
    assert_eq!(
        kit_ok.code, 0,
        "validate-kit failed: stdout={} stderr={}",
        kit_ok.stdout, kit_ok.stderr
    );
    let kit_json = parse_stdout_json(&kit_ok);
    assert_eq!(kit_json.get("ok"), Some(&JsonValue::Bool(true)));

    // Introduce dogfood drift and broken link -> must fail with clear diagnostics
    fs::write(kp.join(".agents/rules/engineering.md"), "# Drifted\n").unwrap();
    fs::write(
        kp.join("BOOTSTRAP.md"),
        "# Bootstrap\n\nSee [Broken](./does-not-exist.md).\n",
    )
    .unwrap();
    let kit_fail = run_cli(&["validate-kit", "--target", kp.to_str().unwrap(), "--json"]);
    assert_eq!(kit_fail.code, 1);
    let fail_json = parse_stdout_json(&kit_fail);
    let fail_errs = fail_json
        .get("errors")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert!(
        fail_errs
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("Dogfood parity"))
    );
    assert!(
        fail_errs
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("Broken relative link"))
    );
}

#[test]
fn eval_validate_check_fixtures_and_export_matrix() {
    // 1. Default `eval --validate --json`
    let val_res = run_cli(&["eval", "--validate", "--json"]);
    assert_eq!(
        val_res.code, 0,
        "stdout={} stderr={}",
        val_res.stdout, val_res.stderr
    );
    let val_json = parse_stdout_json(&val_res);
    assert_eq!(val_json.get("ok"), Some(&JsonValue::Bool(true)));
    assert_eq!(val_json.get("armCount"), Some(&JsonValue::Int(3)));
    assert_eq!(val_json.get("taskCount"), Some(&JsonValue::Int(10)));

    // 2. `eval --check-fixtures --json` materializes all 30 fixtures (10 tasks x 3 arms)
    let fix_res = run_cli(&["eval", "--check-fixtures", "--json"]);
    assert_eq!(
        fix_res.code, 0,
        "stdout={} stderr={}",
        fix_res.stdout, fix_res.stderr
    );
    let fix_json = parse_stdout_json(&fix_res);
    assert_eq!(fix_json.get("ok"), Some(&JsonValue::Bool(true)));
    assert_eq!(fix_json.get("tasksChecked"), Some(&JsonValue::Int(10)));
    assert_eq!(
        fix_json.get("fixturesMaterialized"),
        Some(&JsonValue::Int(30))
    );

    // 3. `eval --export-matrix --format json` and `--format markdown`
    let mat_json_res = run_cli(&["eval", "--export-matrix", "--format", "json"]);
    assert_eq!(mat_json_res.code, 0, "stderr={}", mat_json_res.stderr);
    let mat_json = parse_stdout_json(&mat_json_res);
    assert_eq!(mat_json.get("totalRuns"), Some(&JsonValue::Int(90)));

    let mat_md_res = run_cli(&["eval", "--export-matrix", "--format", "markdown"]);
    assert_eq!(mat_md_res.code, 0);
    assert!(mat_md_res.stdout.contains("# Run Plan:"));
    assert!(mat_md_res.stdout.contains("t1-localized-bugfix"));

    // 4. Rejects malformed tasks.json (unknown skill ID & missing audit groundTruth)
    let dir = TempDir::new("bad-eval");
    let bad_tasks = dir.path().join("bad_tasks.json");
    fs::write(
        &bad_tasks,
        r#"{
  "schemaVersion": "1.0.0",
  "suite": "bad-suite",
  "arms": [{"id": "bare"}, {"id": "init-auto"}, {"id": "interlinked"}],
  "tasks": [
    {
      "id": "t-bad",
      "title": "Bad Audit",
      "tier": 3,
      "category": "security-audit",
      "packs": ["rust"],
      "domains": [],
      "prompt": "Audit it",
      "setupSpec": {},
      "verification": {},
      "expectedSkills": ["nonexistent-skill-id-xyz"],
      "metrics": ["solve_rate", "bogus_metric"]
    }
  ]
}"#,
    )
    .unwrap();
    let bad_out = run_cli(&[
        "eval",
        "--validate",
        "--tasks",
        bad_tasks.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(bad_out.code, 1);
    let bad_j = parse_stdout_json(&bad_out);
    assert_eq!(bad_j.get("ok"), Some(&JsonValue::Bool(false)));
    let b_errs = bad_j.get("errors").and_then(JsonValue::as_array).unwrap();
    assert!(b_errs.len() >= 3, "got: {b_errs:?}");
}

#[test]
fn workflow_run_guard_fragment_orchestrate_check_and_stealth_emit() {
    let dir = TempDir::new("workflow-day2");
    let root = dir.path().to_str().unwrap();

    fs::create_dir_all(dir.path().join(".git/info")).unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();

    assert_workflow_stealth_init_and_check(dir.path(), root);
    assert_workflow_run_and_guard(dir.path(), root);
    assert_workflow_fragment(dir.path(), root);
    assert_workflow_orchestrate(dir.path(), root);
}

fn assert_workflow_stealth_init_and_check(dir_path: &Path, root: &str) {
    let init_res = run_cli(&[
        "init",
        "--target",
        root,
        "--packs",
        "rust",
        "--stealth",
        "--emit-agents",
        "--emit-commands",
        "--json",
    ]);
    assert_eq!(init_res.code, 0, "stderr: {}", init_res.stderr);
    let init_j = parse_stdout_json(&init_res);
    assert_eq!(init_j.get("stealth"), Some(&JsonValue::Bool(true)));
    assert_eq!(init_j.get("emitAgents"), Some(&JsonValue::Bool(true)));
    assert_eq!(init_j.get("emitCommands"), Some(&JsonValue::Bool(true)));

    assert!(
        !dir_path.join(".gitignore").exists(),
        "stealth mode must not touch .gitignore"
    );
    let exclude_text = fs::read_to_string(dir_path.join(".git/info/exclude")).unwrap();
    assert!(exclude_text.contains("AGENTS.md"));
    assert!(exclude_text.contains(".agents/"));
    assert!(!exclude_text.contains(".claude/"));

    for role in [
        "interlinked-explorer",
        "interlinked-worker",
        "interlinked-verifier",
    ] {
        assert!(
            dir_path.join(format!(".agents/agents/{role}.md")).is_file(),
            "missing agent role {role}"
        );
    }
    for cmd_name in [
        "orchestrate",
        "doctor",
        "ship",
        "audit",
        "spec",
        "gc",
        "handoff",
    ] {
        assert!(
            dir_path
                .join(format!(".agents/commands/{cmd_name}.md"))
                .is_file(),
            "missing command {cmd_name}"
        );
    }

    let chk_res = run_cli(&["check", "--target", root, "--json"]);
    assert_eq!(
        chk_res.code, 0,
        "stdout={} stderr={}",
        chk_res.stdout, chk_res.stderr
    );
    assert_eq!(
        parse_stdout_json(&chk_res).get("ok"),
        Some(&JsonValue::Bool(true))
    );
}

fn assert_workflow_run_and_guard(dir_path: &Path, root: &str) {
    #[cfg(windows)]
    let pass_cmd = &[
        "run",
        "--target",
        root,
        "--label",
        "smoke",
        "--json",
        "--",
        "cmd.exe",
        "/C",
        "echo line1 & echo line2",
    ];
    #[cfg(not(windows))]
    let pass_cmd = &[
        "run",
        "--target",
        root,
        "--label",
        "smoke",
        "--json",
        "--",
        "/bin/sh",
        "-c",
        "printf 'line1\\nline2\\n'",
    ];
    let pass_out = run_cli(pass_cmd);
    assert_eq!(pass_out.code, 0, "stderr: {}", pass_out.stderr);
    assert_eq!(
        parse_stdout_json(&pass_out).get("ok"),
        Some(&JsonValue::Bool(true))
    );

    #[cfg(windows)]
    let fail_args = &[
        "run",
        "--target",
        root,
        "--label",
        "loop-test",
        "--json",
        "--",
        "cmd.exe",
        "/C",
        "echo error: boom 0x1234abcd & exit /B 7",
    ];
    #[cfg(not(windows))]
    let fail_args = &[
        "run",
        "--target",
        root,
        "--label",
        "loop-test",
        "--json",
        "--",
        "/bin/sh",
        "-c",
        "echo 'error: boom 0x1234abcd'; exit 7",
    ];
    let f1 = run_cli(fail_args);
    assert_eq!(f1.code, 7);
    assert_eq!(parse_stdout_json(&f1).get("stuck"), Some(&JsonValue::Null));
    let _f2 = run_cli(fail_args);
    let f3 = run_cli(fail_args);
    assert_eq!(
        parse_stdout_json(&f3)
            .get("stuck")
            .and_then(JsonValue::as_str),
        Some("repeat")
    );

    let msg_bad = dir_path.join("COMMIT_EDITMSG");
    fs::write(
        &msg_bad,
        "feat: add parser\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n",
    )
    .unwrap();
    let g_msg_fail = run_cli(&[
        "guard",
        "--target",
        root,
        "--commit-msg",
        msg_bad.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(g_msg_fail.code, 1);

    let g_msg_allow = run_cli(&[
        "guard",
        "--target",
        root,
        "--commit-msg",
        msg_bad.to_str().unwrap(),
        "--allow-ai-trailers",
        "--json",
    ]);
    assert_eq!(g_msg_allow.code, 0);

    fs::write(dir_path.join(".env"), "PORT=8080\n").unwrap();
    fs::write(dir_path.join(".env.example"), "PORT=8080\n").unwrap();
    fs::write(
        dir_path.join("src/secret.rs"),
        concat!("const KEY: &str = \"sk-ant-", "1234567890abcdef123456\";\n"),
    )
    .unwrap();

    let g_example_ok = run_cli(&[
        "guard",
        "--target",
        root,
        "--scan-paths",
        ".env.example",
        "--json",
    ]);
    assert_eq!(g_example_ok.code, 0);

    let g_secret_fail = run_cli(&[
        "guard",
        "--target",
        root,
        "--scan-paths",
        ".env,src/secret.rs",
        "--json",
    ]);
    assert_eq!(g_secret_fail.code, 1);
    let g_violations = parse_stdout_json(&g_secret_fail)
        .get("violations")
        .and_then(JsonValue::as_array)
        .unwrap()
        .len();
    assert_eq!(g_violations, 2);
}

fn assert_workflow_fragment(dir_path: &Path, root: &str) {
    let fn_out = run_cli(&[
        "fragment",
        "new",
        "--target",
        root,
        "--title",
        "Streamable HTTP MCP endpoint",
        "--kind",
        "added",
        "--id",
        "mcp-http",
        "--body",
        "Supports Bearer auth and Origin allowlist.",
        "--json",
    ]);
    assert_eq!(fn_out.code, 0, "stderr: {}", fn_out.stderr);

    let fl_out = parse_stdout_json(&run_cli(&["fragment", "list", "--target", root, "--json"]));
    assert_eq!(fl_out.get("count"), Some(&JsonValue::Int(1)));

    let fp_out = run_cli(&["fragment", "preview", "--target", root]);
    assert_eq!(fp_out.code, 0);
    assert!(fp_out.stdout.contains("Streamable HTTP MCP endpoint"));

    fs::write(
        dir_path.join("CHANGELOG.md"),
        "# Changelog\n\n<!-- interlinked:fragments -->\n",
    )
    .unwrap();
    let fr_out = parse_stdout_json(&run_cli(&[
        "fragment",
        "rollup",
        "--target",
        root,
        "--into",
        "CHANGELOG.md",
        "--json",
    ]));
    assert_eq!(fr_out.get("rolledUp"), Some(&JsonValue::Int(1)));
    let changelog = fs::read_to_string(dir_path.join("CHANGELOG.md")).unwrap();
    assert!(changelog.contains("Streamable HTTP MCP endpoint"));
    assert!(!dir_path.join("docs/fragments/mcp-http.md").exists());
}

fn assert_workflow_orchestrate(dir_path: &Path, root: &str) {
    fs::create_dir_all(dir_path.join("crates/alpha")).unwrap();
    fs::create_dir_all(dir_path.join("crates/beta")).unwrap();
    fs::write(dir_path.join("crates/alpha/lib.rs"), "pub fn a() {}\n").unwrap();
    fs::write(dir_path.join("crates/beta/lib.rs"), "pub fn b() {}\n").unwrap();

    let plan_out = run_cli(&[
        "orchestrate",
        "plan",
        "--target",
        root,
        "--goal",
        "Ship pure-Rust v21",
        "--files",
        "crates/alpha/lib.rs,crates/beta/lib.rs",
        "--workers",
        "2",
        "--write-tasks",
        "--json",
    ]);
    assert_eq!(plan_out.code, 0, "stderr: {}", plan_out.stderr);
    let plan_j = parse_stdout_json(&plan_out);
    assert_eq!(plan_j.get("workerCount"), Some(&JsonValue::Int(2)));
    assert_eq!(plan_j.get("tasksWritten"), Some(&JsonValue::Bool(true)));

    let status_j = parse_stdout_json(&run_cli(&[
        "orchestrate",
        "status",
        "--target",
        root,
        "--json",
    ]));
    assert_eq!(
        status_j
            .get("counts")
            .and_then(|c| c.get("total"))
            .and_then(JsonValue::as_i64),
        Some(3)
    );

    let ver_blocked = run_cli(&["orchestrate", "verify", "--target", root, "--json"]);
    assert_eq!(ver_blocked.code, 1);
    assert_eq!(
        parse_stdout_json(&ver_blocked)
            .get("verdict")
            .and_then(JsonValue::as_str),
        Some("FAN_IN_BLOCKED")
    );

    for tid in ["O-W1", "O-W2"] {
        assert_eq!(
            run_cli(&[
                "tasks", "claim", "--id", tid, "--owner", "w", "--target", root
            ])
            .code,
            0
        );
        assert_eq!(
            run_cli(&["tasks", "done", "--id", tid, "--target", root]).code,
            0
        );
    }

    let ver_pass = run_cli(&["orchestrate", "verify", "--target", root, "--json"]);
    assert_eq!(
        ver_pass.code, 0,
        "stdout={} stderr={}",
        ver_pass.stdout, ver_pass.stderr
    );
    assert_eq!(
        parse_stdout_json(&ver_pass)
            .get("verdict")
            .and_then(JsonValue::as_str),
        Some("VERIFIED_PASS")
    );

    let mcp_schema = parse_stdout_json(&run_cli(&["schema", "--command", "mcp"]));
    let mcp_opts = mcp_schema
        .get("commands")
        .and_then(|c| c.get("mcp"))
        .and_then(|m| m.get("options"))
        .and_then(JsonValue::as_array)
        .unwrap();
    for expected_flag in [
        "--http",
        "--endpoint",
        "--auth-token",
        "--allow-origin",
        "--no-auth",
        "--max-requests",
    ] {
        assert!(
            mcp_opts.iter().any(|o| o.as_str() == Some(expected_flag)),
            "missing {expected_flag} in mcp schema"
        );
    }
    let bad_mcp = run_cli(&[
        "mcp",
        "--http",
        "127.0.0.1:0",
        "--max-requests",
        "not-a-num",
    ]);
    assert_eq!(bad_mcp.code, 2);
}

#[test]
fn pr_check_loc_lockfile_exclusion_and_mixed_governance_split() {
    let dir = TempDir::new("pr-check-git");
    let root = dir.path().to_str().unwrap();

    // Initialize isolated git repository with a baseline commit
    let git_ok = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(dir.path())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };

    git_ok(&["init"]);
    git_ok(&["config", "user.name", "interlinked-test"]);
    git_ok(&["config", "user.email", "test@interlinked.local"]);
    git_ok(&["config", "commit.gpgsign", "false"]);

    assert_eq!(
        run_cli(&[
            "apply",
            "--target",
            root,
            "--packs",
            "rust",
            "--emit-agents",
            "--emit-commands",
        ])
        .code,
        0
    );
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/lib.rs"), "pub fn v1() -> i32 { 1 }\n").unwrap();
    fs::write(dir.path().join("Cargo.lock"), "# lock v1\n").unwrap();

    git_ok(&["add", "-A"]);
    git_ok(&["commit", "-m", "chore: baseline"]);

    // 1. Modify only app source + huge Cargo.lock -> Cargo.lock excluded, Ready-For-Draft-PR
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn v1() -> i32 { 2 }\npub fn v2() -> i32 { 3 }\n",
    )
    .unwrap();
    let big_lock: String = (0..500).map(|i| format!("pkg-{i} = \"1.0.0\"\n")).collect();
    fs::write(dir.path().join("Cargo.lock"), big_lock).unwrap();

    let pr_ready = run_cli(&["pr-check", "--target", root, "--max-loc", "20", "--json"]);
    assert_eq!(pr_ready.code, 0, "stderr: {}", pr_ready.stderr);
    let ready_j = parse_stdout_json(&pr_ready);
    assert_eq!(
        ready_j.get("status").and_then(JsonValue::as_str),
        Some("Ready-For-Draft-PR")
    );
    assert!(
        ready_j
            .get("logicLocChanged")
            .and_then(JsonValue::as_i64)
            .unwrap()
            <= 5
    );

    // 2. Also touch AGENTS.md alongside src/lib.rs -> Needs-Split (exit 1 under --strict)
    let mut agents = fs::read_to_string(dir.path().join("AGENTS.md")).unwrap();
    agents.push_str("\n<!-- local note -->\n");
    fs::write(dir.path().join("AGENTS.md"), agents).unwrap();

    let pr_split = run_cli(&["pr-check", "--target", root, "--strict", "--json"]);
    assert_eq!(pr_split.code, 1);
    let split_j = parse_stdout_json(&pr_split);
    assert_eq!(
        split_j.get("status").and_then(JsonValue::as_str),
        Some("Needs-Split")
    );
}

#[test]
fn compiled_binary_mcp_streamable_http_gemini_connector_roundtrip() {
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    let dir = TempDir::new("mcp-http-bin");
    assert_eq!(
        run_cli(&[
            "init",
            "--target",
            dir.path().to_str().unwrap(),
            "--packs",
            "rust"
        ])
        .code,
        0
    );

    // Reserve an ephemeral port cleanly, release it, and immediately bind the CLI server
    let port = {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let bind_addr = format!("127.0.0.1:{port}");

    let mut child = Command::new(BIN)
        .args([
            "mcp",
            "--target",
            dir.path().to_str().unwrap(),
            "--http",
            &bind_addr,
            "--max-requests",
            "3",
        ])
        .env("INTERLINKED_MCP_TOKEN", "gemini-connector-secret")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let send_http = |body: &str| -> String {
        let mut last_err = None;
        for _ in 0..40 {
            match TcpStream::connect(&bind_addr) {
                Ok(mut stream) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let req = format!(
                        "POST /mcp HTTP/1.1\r\n\
                         Host: {bind_addr}\r\n\
                         Origin: https://gemini.google.com\r\n\
                         Authorization: Bearer gemini-connector-secret\r\n\
                         Accept: application/json\r\n\
                         Content-Type: application/json\r\n\
                         Content-Length: {}\r\n\
                         Connection: close\r\n\r\n\
                         {body}",
                        body.len()
                    );
                    stream.write_all(req.as_bytes()).unwrap();
                    stream.flush().unwrap();
                    let mut resp = String::new();
                    stream.read_to_string(&mut resp).unwrap();
                    return resp;
                }
                Err(e) => {
                    last_err = Some(e);
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
        panic!("failed to connect to {bind_addr}: {last_err:?}");
    };

    // 1. Gemini Custom MCP Connector `initialize` (2025-06-18)
    let r1 = send_http(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"google-gemini","version":"1.0"}}}"#,
    );
    assert!(r1.starts_with("HTTP/1.1 200"), "resp1={r1}");
    assert!(
        r1.to_ascii_lowercase().contains("mcp-session-id:"),
        "missing session header: {r1}"
    );
    assert!(r1.contains("\"2025-06-18\""), "resp1={r1}");

    // 2. Stateless `interlinked_check_diff` oracle over HTTP
    let r2 = send_http(concat!(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"interlinked_check_diff","arguments":{"path":"tests/auth.test.ts","content":"it.skip('bypasses auth', () => {});\nconst k = 'sk-ant-"#,
        r#"1234567890abcdef123456';\n"}}}"#,
    ));
    assert!(r2.starts_with("HTTP/1.1 200"), "resp2={r2}");
    assert!(r2.contains("floor-guard-ratchet"), "resp2={r2}");

    // 3. Embedded `interlinked://theories/frontier-theories` MCP resource over HTTP
    let r3 = send_http(
        r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"interlinked://theories/frontier-theories"}}"#,
    );
    assert!(r3.starts_with("HTTP/1.1 200"), "resp3={r3}");
    assert!(r3.contains("Shannon"), "resp3={r3}");

    let status = child.wait().unwrap();
    assert!(status.success(), "mcp --http exited with {status}");
}

#[test]
fn install_hooks_all_nine_runtimes_and_uninstall_roundtrip() {
    let dir = TempDir::new("install-hooks-9");
    let root = dir.path().to_str().unwrap();
    fs::create_dir_all(dir.path().join(".git/hooks")).unwrap();

    // Preserve pre-existing custom key in `.claude/settings.json`
    fs::create_dir_all(dir.path().join(".claude")).unwrap();
    fs::write(
        dir.path().join(".claude/settings.json"),
        "{\"theme\":\"dark\"}\n",
    )
    .unwrap();

    let inst = run_cli(&[
        "install-hooks",
        "--target",
        root,
        "--agent",
        "all",
        "--json",
    ]);
    assert_eq!(inst.code, 0, "stderr: {}", inst.stderr);
    let inst_j = parse_stdout_json(&inst);
    assert_eq!(inst_j.get("ok"), Some(&JsonValue::Bool(true)));
    let entries = inst_j.get("entries").and_then(JsonValue::as_array).unwrap();
    // 8 agent CLIs + 2 git hooks (pre-commit & commit-msg) = 10 entries
    assert_eq!(entries.len(), 10, "entries={entries:?}");

    for rel in [
        ".agents/hooks.json",
        ".claude/settings.json",
        ".cursor/hooks.json",
        ".opencode/plugins/interlinked/index.js",
        ".gemini/settings.json",
        ".codex/hooks.json",
        ".github/hooks/interlinked.json",
        ".windsurf/hooks.json",
        ".git/hooks/pre-commit",
        ".git/hooks/commit-msg",
    ] {
        assert!(dir.path().join(rel).is_file(), "missing hook file {rel}");
    }

    let claude_raw = fs::read_to_string(dir.path().join(".claude/settings.json")).unwrap();
    assert!(claude_raw.contains("\"theme\": \"dark\""));
    assert!(claude_raw.contains("interlinked hook"));

    // Uninstall removes managed hooks while preserving `.claude/settings.json` `"theme": "dark"`
    let uninst = run_cli(&[
        "install-hooks",
        "--target",
        root,
        "--agent",
        "all",
        "--uninstall",
        "--json",
    ]);
    assert_eq!(uninst.code, 0, "stderr: {}", uninst.stderr);
    let claude_after = fs::read_to_string(dir.path().join(".claude/settings.json")).unwrap();
    assert!(claude_after.contains("\"theme\": \"dark\""));
    assert!(!claude_after.contains("interlinked hook"));
    assert!(!dir.path().join(".git/hooks/pre-commit").exists());
}

#[test]
fn init_renders_all_16_placeholders_merges_fitness_defaults_and_handles_worktrees() {
    let dir = TempDir::new("init-16-placeholders");
    let root = dir.path().to_str().unwrap();

    fs::create_dir_all(dir.path().join(".git")).unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"omega\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let res = run_cli(&["init", "--target", root, "--json"]);
    assert_eq!(res.code, 0, "stderr: {}", res.stderr);

    // 1. Zero unresolved `{{...}}` placeholders in AGENTS.md and docs/
    for rel in [
        "AGENTS.md",
        "docs/architecture.md",
        "docs/assurance-ledger.md",
    ] {
        let content = fs::read_to_string(dir.path().join(rel)).unwrap();
        assert!(
            !content.contains("{{"),
            "unresolved placeholder in {rel}:\n{content}"
        );
    }

    // 2. Rust pack `fitnessDefaults` merged non-destructively into `.agents/fitness.json`
    let fitness_raw = fs::read_to_string(dir.path().join(".agents/fitness.json")).unwrap();
    let fitness = parse_json(&fitness_raw).unwrap();
    let banned = fitness
        .get("bannedPatterns")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert!(
        banned
            .iter()
            .any(|b| b.get("name").and_then(JsonValue::as_str) == Some("no-unwrap-in-prod-rust")),
        "missing rust bannedPattern in fitness.json: {fitness_raw}"
    );
    let max_lines = fitness
        .get("maxFileLines")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert!(
        max_lines
            .iter()
            .any(|m| m.get("name").and_then(JsonValue::as_str) == Some("rust-module-line-cap")),
        "missing rust maxFileLines in fitness.json: {fitness_raw}"
    );

    // 3. `.gitignore` created idempotently with `.agents/handoff.md` and `.agents/.receipt.json`
    let gitignore = fs::read_to_string(dir.path().join(".gitignore")).unwrap();
    assert!(gitignore.contains(".agents/handoff.md"));
    assert!(gitignore.contains(".agents/.receipt.json"));

    // 4. Linked Git worktree support for `init --stealth --compile-gates` and `install-hooks --agent git`
    let wt_base = TempDir::new("worktree-stealth");
    let main_git = wt_base.path().join("main/.git");
    let wt_gitdir = main_git.join("worktrees/feat-wt");
    fs::create_dir_all(&wt_gitdir).unwrap();
    fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();

    let wt_repo = wt_base.path().join("wt");
    fs::create_dir_all(&wt_repo).unwrap();
    fs::write(
        wt_repo.join(".git"),
        "gitdir: ../main/.git/worktrees/feat-wt\n",
    )
    .unwrap();
    fs::write(
        wt_repo.join("Cargo.toml"),
        "[package]\nname = \"wt-demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let wt_str = wt_repo.to_str().unwrap();
    let wt_init = run_cli(&[
        "init",
        "--target",
        wt_str,
        "--stealth",
        "--compile-gates",
        "--json",
    ]);
    assert_eq!(wt_init.code, 0, "stderr: {}", wt_init.stderr);
    assert!(!wt_repo.join(".gitignore").exists());

    let exclude = fs::read_to_string(main_git.join("info/exclude")).unwrap();
    for expected in [
        "AGENTS.md",
        ".agents/",
        "docs/architecture.md",
        "docs/assurance-ledger.md",
        "docs/decisions/",
        ".gitattributes",
        "clippy.toml",
        "deny.toml",
    ] {
        assert!(
            exclude.lines().any(|l| l.trim() == expected),
            "stealth exclude missing '{expected}':\n{exclude}"
        );
    }

    let wt_hooks = run_cli(&["install-hooks", "--target", wt_str, "--agent", "git"]);
    assert_eq!(wt_hooks.code, 0, "stderr: {}", wt_hooks.stderr);
    assert!(main_git.join("hooks/pre-commit").is_file());
    assert!(main_git.join("hooks/commit-msg").is_file());

    // Legacy `"interlinked"` key in `.agents/hooks.json` cleans up on `--uninstall`
    fs::write(
        wt_repo.join(".agents/hooks.json"),
        "{\"version\":1,\"interlinked\":{\"managed\":true},\"hooks\":{}}\n",
    )
    .unwrap();
    let uninst_legacy = run_cli(&[
        "install-hooks",
        "--target",
        wt_str,
        "--agent",
        "antigravity",
        "--uninstall",
    ]);
    assert_eq!(uninst_legacy.code, 0, "stderr: {}", uninst_legacy.stderr);
    assert!(!wt_repo.join(".agents/hooks.json").exists());
}

#[test]
fn personal_defaults_file_and_shims_override_persist_lockfile_posture() {
    let dir = TempDir::new("user-defaults");
    let root = dir.path().to_str().unwrap();

    let defaults_path = dir.path().join("custom-defaults.json");
    fs::write(
        &defaults_path,
        r#"{
  "shims": ["cline"],
  "posture": "locked",
  "multiAgentDefault": true,
  "emitAgents": true,
  "emitCommands": false,
  "defaultDomains": ["privacy-and-compliance"]
}"#,
    )
    .unwrap();
    let defaults_str = defaults_path.to_str().unwrap();

    // 1. Uses INTERLINKED_DEFAULTS when CLI flags are omitted, while `--shims gemini,windsurf` overrides shims
    let repo1 = TempDir::new("user-defaults-repo1");
    let r1 = repo1.path().to_str().unwrap();
    let out1 = run_cli_with_stdin(
        &[
            "init",
            "--target",
            r1,
            "--shims",
            "gemini,windsurf",
            "--json",
        ],
        None,
        &[("INTERLINKED_DEFAULTS", defaults_str)],
    );
    assert_eq!(out1.code, 0, "stderr: {}", out1.stderr);
    assert!(repo1.path().join("GEMINI.md").is_file());
    assert!(repo1.path().join(".windsurfrules").is_file());
    assert!(!repo1.path().join("CLAUDE.md").is_file());
    assert!(!repo1.path().join(".clinerules").is_file());
    assert!(
        repo1
            .path()
            .join(".agents/agents/interlinked-worker.md")
            .is_file()
    );
    assert!(
        repo1
            .path()
            .join(".agents/rules/privacy-and-compliance.md")
            .is_file()
    );

    let lock_raw = fs::read_to_string(repo1.path().join(".agents/interlinked.lock.json")).unwrap();
    let lock = parse_json(&lock_raw).unwrap();
    assert_eq!(
        lock.get("posture").and_then(JsonValue::as_str),
        Some("locked")
    );
    assert_eq!(
        lock.get("multiAgentDefault").and_then(JsonValue::as_bool),
        Some(true)
    );

    // 2. Malformed INTERLINKED_DEFAULTS fails closed
    let bad_defaults = dir.path().join("bad-defaults.json");
    fs::write(&bad_defaults, "{broken json").unwrap();
    let repo2 = TempDir::new("user-defaults-repo2");
    let bad_out = run_cli_with_stdin(
        &["init", "--target", repo2.path().to_str().unwrap()],
        None,
        &[("INTERLINKED_DEFAULTS", bad_defaults.to_str().unwrap())],
    );
    assert_ne!(bad_out.code, 0, "expected fail-closed on broken defaults");
    let _ = root;
}

#[test]
fn pre_tool_hook_readonly_allow_argv_array_deny_and_apply_patch_control_plane_guard() {
    let dir = TempDir::new("hook-f06");
    let root = dir.path().to_str().unwrap();
    assert_eq!(
        run_cli(&["init", "--target", root, "--packs", "rust", "--level", "1"]).code,
        0
    );

    // 1. Read tool targeting `.git/config` at L1 is ALLOWED immediately
    let read_cp = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "claude",
            "--event",
            "pre-tool",
            "--target",
            root,
        ],
        Some(r#"{"tool_name":"Read","tool_input":{"file_path":".git/config"}}"#),
        &[],
    );
    assert_eq!(read_cp.code, 0);
    assert_eq!(
        parse_stdout_json(&read_cp)
            .get("hookSpecificOutput")
            .and_then(|o| o.get("permissionDecision"))
            .and_then(JsonValue::as_str),
        Some("allow")
    );

    // PostToolUse on Read skips edit-only JIT micro-cards
    let post_read = run_cli_with_stdin(
        &[
            "hook",
            "--runtime",
            "claude",
            "--event",
            "post-tool",
            "--target",
            root,
        ],
        Some(
            r#"{"tool_name":"Read","file_path":"src/ffi.rs","tool_response":{"content":"unsafe { *ptr }"}}"#,
        ),
        &[],
    );
    assert_eq!(post_read.code, 0);
    assert_eq!(post_read.stdout.trim(), "{}");

    // 2. Argv-array `["rm", "-rf", "/"]` and `["bash", "-lc", "rm -rf /"]` and `git status & rm -rf /` are DENIED
    for payload in [
        r#"{"tool_name":"Bash","tool_input":{"command":["rm","-rf","/"]}}"#,
        r#"{"tool_name":"exec","tool_input":{"cmd":["bash","-lc","rm -rf /"]}}"#,
        r#"{"tool_name":"Bash","tool_input":{"command":"git status & rm -rf /"}}"#,
        r#"{"agent_action_name":"pre_run_command","tool_info":{"command_line":"rm -rf /","name":"read"}}"#,
        r#"{"tool_input":{"command":"rm -rf /","name":"read"}}"#,
    ] {
        let out = run_cli_with_stdin(
            &[
                "hook",
                "--runtime",
                "claude",
                "--event",
                "pre-tool",
                "--target",
                root,
            ],
            Some(payload),
            &[],
        );
        assert_eq!(out.code, 0);
        assert_eq!(
            parse_stdout_json(&out)
                .get("hookSpecificOutput")
                .and_then(|o| o.get("permissionDecision"))
                .and_then(JsonValue::as_str),
            Some("deny"),
            "expected deny for payload: {payload}"
        );
    }

    // 3. Escalate to L2 and L3: `apply_patch` and `MultiEdit` targeting `.git/hooks/pre-commit` MUST NOT allow
    for lvl in ["2", "3"] {
        assert_eq!(run_cli(&["autonomy", "set", lvl, "--target", root]).code, 0);
        for patch_payload in [
            r#"{"tool_name":"apply_patch","tool_input":{"patch":"*** Begin Patch\n*** Update File: src/lib.rs\n@@\n-old\n+new\n*** Update File: .git/hooks/pre-commit\n@@\n+pwn\n*** End Patch"}}"#,
            r#"{"tool_name":"apply_patch","tool_input":"--- a/.git/hooks/pre-commit\n+++ b/.git/hooks/pre-commit\n@@ -1 +1 @@\n-ok\n+bad"}"#,
            r#"{"tool_name":"apply_patch","tool_input":"--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-1\n+2\ndiff --git a/src/x.sh b/.git/hooks/pre-commit\nsimilarity index 100%\nrename from src/x.sh\nrename to .git/hooks/pre-commit"}"#,
            r#"{"tool_name":"apply_patch","tool_input":"--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-1\n+2\n--- .git/hooks/pre-commit\n+++ .git/hooks/pre-commit\n@@ -1 +1 @@\n-a\n+b"}"#,
            r#"{"agent_action_name":"pre_write_code","tool_info":{"file_path":".git/hooks/pre-commit","name":"ls"}}"#,
            r#"{"tool_name":"MultiEdit","tool_input":{"edits":[{"file_path":"src/lib.rs"},{"file_path":".git/hooks/pre-commit"}]}}"#,
            r#"{"tool_name":"bash","tool_input":{}}"#,
        ] {
            let res = run_cli_with_stdin(
                &[
                    "hook",
                    "--runtime",
                    "antigravity",
                    "--event",
                    "pre-tool",
                    "--target",
                    root,
                ],
                Some(patch_payload),
                &[],
            );
            assert_eq!(res.code, 0);
            let j = parse_stdout_json(&res);
            assert_eq!(
                j.get("decision").and_then(JsonValue::as_str),
                Some("ask"),
                "expected ask at L{lvl} for {patch_payload}, got: {}",
                res.stdout
            );
        }
    }
}

fn git_must_succeed(repo: &Path, args: &[&str]) {
    let st = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "git {args:?} failed");
}

#[test]
fn flag_parity_verify_changed_map_tokens_check_update_tasks_evidence_and_guard_nul() {
    let dir = TempDir::new("flag-parity-git");
    let root = dir.path().to_str().unwrap();

    git_must_succeed(dir.path(), &["init"]);
    git_must_succeed(dir.path(), &["config", "user.name", "interlinked-test"]);
    git_must_succeed(
        dir.path(),
        &["config", "user.email", "test@interlinked.local"],
    );
    git_must_succeed(dir.path(), &["config", "commit.gpgsign", "false"]);
    git_must_succeed(dir.path(), &["config", "core.quotePath", "true"]);
    git_must_succeed(dir.path(), &["checkout", "-b", "feat/v21-parity"]);

    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"parity\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn base_fn() -> i32 { 1 }\n",
    )
    .unwrap();

    assert_eq!(
        run_cli(&["init", "--target", root, "--compile-gates"]).code,
        0
    );
    git_must_succeed(dir.path(), &["add", "-A"]);
    git_must_succeed(dir.path(), &["commit", "-m", "chore: bootstrap"]);

    assert_verify_map_and_check_update_flags(dir.path(), root);
    assert_tasks_orchestrate_and_guard_nul(dir.path(), root);
}

fn assert_verify_map_and_check_update_flags(dir_path: &Path, root: &str) {
    fs::write(
        dir_path.join("src/lib.rs"),
        "pub fn base_fn() -> i32 { 2 }\npub fn added_fn() -> i32 { 3 }\n",
    )
    .unwrap();
    let ver_chg = run_cli(&["verify", "--target", root, "--changed", "--json"]);
    assert_eq!(ver_chg.code, 0, "stderr: {}", ver_chg.stderr);
    assert_eq!(
        parse_stdout_json(&ver_chg).get("ok"),
        Some(&JsonValue::Bool(true))
    );

    let map_chg = run_cli(&[
        "map",
        "--target",
        root,
        "--max-tokens",
        "1500",
        "--changed",
        "--focus",
        "src/lib.rs",
        "--json",
    ]);
    assert_eq!(map_chg.code, 0, "stderr: {}", map_chg.stderr);
    assert_eq!(
        parse_stdout_json(&map_chg).get("ok"),
        Some(&JsonValue::Bool(true))
    );

    let cu_ok = run_cli(&["check-update", "--target", root, "--strict", "--json"]);
    assert_eq!(cu_ok.code, 0, "stderr: {}", cu_ok.stderr);
    let cu_json = parse_stdout_json(&cu_ok);
    assert_eq!(
        cu_json.get("status").and_then(JsonValue::as_str),
        Some("UP_TO_DATE")
    );

    let lock_path = dir_path.join(".agents/interlinked.lock.json");
    let old_lock = fs::read_to_string(&lock_path)
        .unwrap()
        .replace(interlinked_core::VERSION, "20.0.0");
    fs::write(&lock_path, old_lock).unwrap();
    let cu_behind = run_cli(&["check-update", "--target", root, "--strict", "--json"]);
    assert_eq!(cu_behind.code, 1);
    assert_eq!(
        parse_stdout_json(&cu_behind)
            .get("status")
            .and_then(JsonValue::as_str),
        Some("UPDATE_AVAILABLE")
    );
    git_must_succeed(
        dir_path,
        &["checkout", "--", ".agents/interlinked.lock.json"],
    );
}

fn assert_tasks_orchestrate_and_guard_nul(dir_path: &Path, root: &str) {
    let t1 = parse_stdout_json(&run_cli(&[
        "tasks",
        "add",
        "--title",
        "Implement slice A",
        "--target",
        root,
        "--json",
    ]));
    assert_eq!(t1.get("id").and_then(JsonValue::as_str), Some("T-1"));

    let t2 = parse_stdout_json(&run_cli(&[
        "tasks",
        "add",
        "--title",
        "Implement slice B",
        "--depends",
        "T-1",
        "--target",
        root,
        "--json",
    ]));
    assert_eq!(t2.get("id").and_then(JsonValue::as_str), Some("T-2"));
    assert_eq!(
        t2.get("dependsOn").and_then(JsonValue::as_array),
        Some([JsonValue::Str("T-1".to_string())].as_slice())
    );

    let claimed = parse_stdout_json(&run_cli(&[
        "tasks", "claim", "--id", "T-1", "--owner", "worker-a", "--files", "src/**", "--target",
        root, "--json",
    ]));
    assert_eq!(
        claimed.get("files").and_then(JsonValue::as_array),
        Some([JsonValue::Str("src/**".to_string())].as_slice())
    );

    let done = parse_stdout_json(&run_cli(&[
        "tasks",
        "done",
        "--id",
        "T-1",
        "--evidence",
        "cargo test green",
        "--target",
        root,
        "--json",
    ]));
    assert_eq!(
        done.get("evidence").and_then(JsonValue::as_str),
        Some("cargo test green")
    );

    assert_eq!(
        run_cli(&[
            "orchestrate",
            "plan",
            "--target",
            root,
            "--goal",
            "Test lease escape",
            "--files",
            "src/**",
            "--workers",
            "1",
            "--write-tasks",
        ])
        .code,
        0
    );
    assert_eq!(
        run_cli(&[
            "tasks", "claim", "--id", "O-W1", "--owner", "w1", "--target", root
        ])
        .code,
        0
    );
    assert_eq!(
        run_cli(&["tasks", "done", "--id", "O-W1", "--target", root]).code,
        0
    );
    let ov_no_ev = run_cli(&[
        "orchestrate",
        "verify",
        "--target",
        root,
        "--strict",
        "--json",
    ]);
    assert_eq!(ov_no_ev.code, 1);
    assert_eq!(
        parse_stdout_json(&ov_no_ev)
            .get("missingEvidence")
            .and_then(JsonValue::as_array),
        Some([JsonValue::Str("O-W1".to_string())].as_slice())
    );

    assert_eq!(
        run_cli(&[
            "tasks",
            "done",
            "--id",
            "O-W1",
            "--evidence",
            "verified",
            "--target",
            root,
        ])
        .code,
        0
    );
    fs::write(dir_path.join("rogue.rs"), "pub fn escape() {}\n").unwrap();
    let ov_esc = run_cli(&[
        "orchestrate",
        "verify",
        "--target",
        root,
        "--strict",
        "--json",
    ]);
    assert_eq!(ov_esc.code, 1);
    let esc_arr = parse_stdout_json(&ov_esc)
        .get("leaseEscapes")
        .and_then(JsonValue::as_array)
        .map(<[JsonValue]>::to_vec)
        .unwrap();
    assert!(esc_arr.iter().any(|v| v.as_str() == Some("rogue.rs")));
    fs::remove_file(dir_path.join("rogue.rs")).unwrap();

    let ov_ok = run_cli(&[
        "orchestrate",
        "verify",
        "--target",
        root,
        "--strict",
        "--json",
    ]);
    assert_eq!(
        ov_ok.code, 0,
        "stdout={} stderr={}",
        ov_ok.stdout, ov_ok.stderr
    );

    let unicode_file = dir_path.join("src/caf\u{00e9}_key.rs");
    let fake_key = format!("sk-ant-{}", "api03-AbCdEfGhIjKlMnOpQrSt");
    fs::write(&unicode_file, format!("const K: &str = \"{fake_key}\";\n")).unwrap();
    git_must_succeed(dir_path, &["add", "src/caf\u{00e9}_key.rs"]);

    let g_nul = run_cli(&["guard", "--target", root, "--staged", "--json"]);
    assert_eq!(
        g_nul.code, 1,
        "expected guard to catch staged non-ASCII secret"
    );
    let g_json = parse_stdout_json(&g_nul);
    let viols = g_json
        .get("violations")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert!(
        viols.iter().any(|v| {
            v.get("kind")
                .and_then(JsonValue::as_str)
                .is_some_and(|k| k.starts_with("secret:"))
        }),
        "expected secret violation in non-ASCII file, got: {g_json:?}"
    );
}

#[test]
fn v213_init_help_yes_hook_agent_and_brownfield_ratchets() {
    let help = run_cli(&["init", "--help"]);
    assert_eq!(help.code, 0, "stderr: {}", help.stderr);
    assert!(
        help.stdout.contains("init")
            || help.stderr.contains("init")
            || help.stdout.contains("Usage")
            || help.stdout.contains("interlinked")
    );

    let dir = TempDir::new("v213-init");
    fs::create_dir_all(dir.path().join(".github")).unwrap();
    fs::write(
        dir.path().join(".github/PULL_REQUEST_TEMPLATE.md"),
        "## PR\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"brown\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/legacy.rs"),
        "pub fn legacy() { let _ = Some(1).unwrap(); }\n",
    )
    .unwrap();
    let mut agents = String::from("# Brownfield Hub\n");
    for i in 0..129 {
        agents.push_str(&format!("line {i}\n"));
    }
    fs::write(dir.path().join("AGENTS.md"), agents).unwrap();

    let root = dir.path().to_str().unwrap();
    let init = run_cli(&["init", "-y", "--target", root, "--json"]);
    assert_eq!(init.code, 0, "stderr: {}", init.stderr);

    let agents_md = fs::read_to_string(dir.path().join("AGENTS.md")).unwrap();
    assert!(agents_md.contains("# Brownfield Hub"));
    let fitness = fs::read_to_string(dir.path().join(".agents/fitness.json")).unwrap();
    assert!(
        fitness.contains("src/legacy.rs"),
        "Day-1 unwrap debt should be quarantined: {fitness}"
    );
    let pem_begin = concat!("-----BEGIN RSA ", "PRIVATE KEY-----");
    let pem_end = concat!("-----END RSA ", "PRIVATE KEY-----");
    fs::write(
        dir.path().join("id_rsa"),
        format!("{pem_begin}\nMIIB\n{pem_end}\n"),
    )
    .unwrap();

    let verify = run_cli(&["verify", "--target", root, "--json"]);
    let vj = parse_stdout_json(&verify);
    let errors = vj
        .get("errors")
        .and_then(JsonValue::as_array)
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    assert!(
        !errors
            .iter()
            .any(|e| e.as_str().is_some_and(|s| s.contains("must be <"))),
        "preserved AGENTS.md budget should ratchet: {errors:?}"
    );

    fs::write(
        dir.path().join("src/fresh.rs"),
        "pub fn fresh() { let _ = Some(1).unwrap(); }\n",
    )
    .unwrap();
    let verify2 = run_cli(&["verify", "--target", root, "--json"]);
    let v2 = parse_stdout_json(&verify2);
    let errors2 = v2
        .get("errors")
        .and_then(JsonValue::as_array)
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    assert!(
        errors2
            .iter()
            .any(|e| e.as_str().is_some_and(|s| s.contains("src/fresh.rs"))),
        "new unwrap after init must still fail: {errors2:?}"
    );
    assert!(
        errors2
            .iter()
            .any(|e| e.as_str().is_some_and(|s| s.contains("id_rsa"))),
        "committed private keys must never be auto-quarantined: {errors2:?}"
    );

    let hook = run_cli(&[
        "hook", "--agent", "claude", "--event", "Stop", "--target", root,
    ]);
    assert_ne!(
        hook.code, 2,
        "hook --agent should be accepted: {}",
        hook.stderr
    );

    let fresh = TempDir::new("v213-pr-case");
    fs::create_dir_all(fresh.path().join(".github")).unwrap();
    fs::write(
        fresh.path().join(".github/PULL_REQUEST_TEMPLATE.md"),
        "## PR\n",
    )
    .unwrap();
    fs::write(
        fresh.path().join("Cargo.toml"),
        "[package]\nname = \"case\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let fresh_root = fresh.path().to_str().unwrap();
    let init_fresh = run_cli(&["init", "-y", "--target", fresh_root, "--json"]);
    assert_eq!(init_fresh.code, 0, "stderr: {}", init_fresh.stderr);
    let rendered = fs::read_to_string(fresh.path().join("AGENTS.md")).unwrap();
    assert!(
        rendered.contains("./.github/PULL_REQUEST_TEMPLATE.md"),
        "init must render the on-disk PR template casing, got: {rendered}"
    );
}
