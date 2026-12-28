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

#[test]
fn version_json_and_schema_draft_2020_12() {
    let res = run_cli(&["version", "--json"]);
    assert_eq!(res.code, 0, "stderr: {}", res.stderr);
    let val = parse_stdout_json(&res);
    assert_eq!(
        val.get("version").and_then(JsonValue::as_str),
        Some("20.0.0")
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
    // 1. Non-interlinked directory: zero-touch no-op writing NO files/receipts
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

    // 2. Initialized repo across all 8 runtimes
    let dir = TempDir::new("hook-active");
    let root = dir.path().to_str().unwrap();
    assert_eq!(
        run_cli(&["init", "--target", root, "--packs", "rust", "--level", "2"]).code,
        0
    );

    // Verify all 8 runtimes SessionStart & PreTool native schemas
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

    // Antigravity PreToolUse -> decision + permissionOverrides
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

    // Claude PreToolUse -> hookSpecificOutput.permissionDecision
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

    // BOM-prefixed Cursor JSON payload -> permission == "allow"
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
    let cursor_json = parse_stdout_json(&cursor_bom);
    assert_eq!(
        cursor_json.get("permission").and_then(JsonValue::as_str),
        Some("allow")
    );

    // Copilot hard-deny -> permissionDecision == "deny" with exit 0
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
    let copilot_json = parse_stdout_json(&copilot_deny);
    assert_eq!(
        copilot_json
            .get("permissionDecision")
            .and_then(JsonValue::as_str),
        Some("deny")
    );

    // Windsurf hard-deny -> exit 2 (blocking)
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

    // PostToolUse JIT `unsafe {` micro-card injection + receipt counter increment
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

    // Stop hook: enable stop_gate = "enforce" and break AGENTS.md to test continuationActive guard
    let toml_path = dir.path().join(".agents/interlinked.toml");
    let updated_toml = fs::read_to_string(&toml_path)
        .unwrap()
        .replace("stop_gate = \"advisory\"", "stop_gate = \"enforce\"");
    fs::write(&toml_path, updated_toml).unwrap();
    fs::write(
        dir.path().join("AGENTS.md"),
        "# Broken {{UNRESOLVED_TOKEN}}\n",
    )
    .unwrap();

    // With continuationActive == true: MUST return {"continue":false} immediately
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

    // Without continuationActive: stop_gate=enforce reports verification error cleanly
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

    // 3. Malformed .agents/interlinked.toml -> fail-closed Deny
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
    let timeout_out = run_cli(&[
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
        "-Command",
        "Start-Sleep -Seconds 30",
    ]);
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
    assert_eq!(tools.len(), 11);

    let r3 = parse_json(lines[2]).unwrap();
    let status = r3
        .get("result")
        .and_then(|r| r.get("structuredContent"))
        .unwrap();
    assert_eq!(status.get("configured"), Some(&JsonValue::Bool(true)));
    assert_eq!(
        status.get("version").and_then(JsonValue::as_str),
        Some("20.0.0")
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
    let out = run_cli_with_stdin(
        &[
            "exec",
            "--target",
            root,
            "--",
            "cmd.exe",
            "/C",
            "echo API=%INTERLINKED_TEST_API_KEY% SAFE=%INTERLINKED_TEST_SAFE_VAR%",
        ],
        None,
        &[
            ("INTERLINKED_TEST_API_KEY", "super-secret-value-999"),
            ("INTERLINKED_TEST_SAFE_VAR", "keep-visible-42"),
        ],
    );
    #[cfg(not(windows))]
    let out = run_cli_with_stdin(
        &[
            "exec",
            "--target",
            root,
            "--",
            "/bin/sh",
            "-c",
            "printf 'API=%s SAFE=%s\\n' \"$INTERLINKED_TEST_API_KEY\" \"$INTERLINKED_TEST_SAFE_VAR\"",
        ],
        None,
        &[
            ("INTERLINKED_TEST_API_KEY", "super-secret-value-999"),
            ("INTERLINKED_TEST_SAFE_VAR", "keep-visible-42"),
        ],
    );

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
    // 1. CLI `interlinked matrix` (--spec, --file, --strength 2 & 3, --seed, --json, human table, schema)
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

    let dir = TempDir::new("frontier");
    let root = dir.path().to_str().unwrap();
    let spec_file = dir.path().join("matrix_spec.json");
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

    // 2. Card 13 `floor-guard-ratchet` via post-tool hook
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

    // #[cfg(test)] #[allow(clippy::unwrap_used)] MUST NOT trigger floor-guard-ratchet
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

    // 3. `interlinked map --json` topology fields (sccCycles, sharedKernels, couplingHubs, treewidthUpperBound)
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/kernel.rs"),
        "pub fn kernel_base() {}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/cycle_a.rs"),
        "pub fn cycle_alpha() { cycle_beta(); kernel_base(); }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/cycle_b.rs"),
        "pub fn cycle_beta() { cycle_alpha(); kernel_base(); }\n",
    )
    .unwrap();
    for idx in 0..3 {
        fs::write(
            dir.path().join(format!("src/leaf_{idx}.rs")),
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

    // 4. MCP `interlinked_matrix` tool call via `interlinked mcp`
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
