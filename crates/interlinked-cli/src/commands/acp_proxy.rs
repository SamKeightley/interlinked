#![forbid(unsafe_code)]
//! `interlinked acp-proxy` — Newline-Delimited Agent Client Protocol JSON-RPC 2.0 Interceptor.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::thread;

use interlinked_core::config::{AutonomyLevel, RepoConfig};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_gates::{RefactorLease, SessionTypestate};
use interlinked_jit::{WatermarkState, format_reflexive_injection, select_reflexive_cards};
use interlinked_policy::Decision;

use super::protocol_spine::{j_obj, jsonrpc_error, jsonrpc_result};
use super::{fail_err, fail_usage, next_flag_val, resolve_target};

const REDACTED_ENV_VALUE: &str = "[REDACTED BY INTERLINKED SANDBOX]";
const SENSITIVE_ENV_PATTERNS: &[&str] = &[
    "SECRET",
    "TOKEN",
    "API_KEY",
    "PASSWORD",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH_KEY",
    "ACCESS_KEY",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AcpInterceptOutcome {
    Forward(String),
    VetoResponse(String),
}

pub(crate) struct AcpProxyState {
    pub(crate) root: PathBuf,
    pub(crate) cfg: RepoConfig,
    pub(crate) typestate: SessionTypestate,
    pub(crate) refactor_lease: RefactorLease,
    pub(crate) enforce_refactor_lease: bool,
    pub(crate) load_error: Option<String>,
    pub(crate) watermark: WatermarkState,
}

impl AcpProxyState {
    pub(crate) fn load(root: PathBuf) -> Self {
        let mut state = Self {
            root,
            cfg: RepoConfig::default(),
            typestate: SessionTypestate::default(),
            refactor_lease: RefactorLease::new(),
            enforce_refactor_lease: false,
            load_error: None,
            watermark: WatermarkState::new(),
        };
        state.refresh_from_disk();
        state
    }

    fn refresh_from_disk(&mut self) {
        if !self.root.is_dir() {
            return;
        }
        self.load_error = None;
        match RepoConfig::load_opt(&self.root) {
            Ok(Some(cfg)) => self.cfg = cfg,
            Ok(None) => {}
            Err(err) => {
                self.load_error = Some(format!("Malformed .agents/interlinked.toml: {err}"));
                return;
            }
        }
        match SessionTypestate::load_from_repo(&self.root) {
            Ok(ts) => self.typestate = ts,
            Err(err) => {
                self.load_error = Some(format!("Malformed .agents/.state.json: {err}"));
                return;
            }
        }
        match RefactorLease::load_from_repo(&self.root) {
            Ok(Some(lease)) => {
                self.refactor_lease = lease;
                self.enforce_refactor_lease = true;
            }
            Ok(None) => {
                self.enforce_refactor_lease = false;
            }
            Err(err) => {
                self.load_error = Some(format!("Malformed .agents/.refactor-lease.json: {err}"));
            }
        }
    }
}

#[derive(Default)]
struct AcpCliArgs {
    target: Option<String>,
    frame: Option<String>,
    dry_run: bool,
    as_json: bool,
    child_cmd: Vec<String>,
}

fn parse_acp_args(args: &[String]) -> Result<AcpCliArgs, String> {
    let mut out = AcpCliArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                out.child_cmd.extend(args[i + 1..].iter().cloned());
                break;
            }
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--frame" => out.frame = Some(next_flag_val(args, &mut i, "--frame")?.to_string()),
            "--dry-run" => out.dry_run = true,
            "--json" => out.as_json = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for acp-proxy"));
            }
            _ => {
                out.child_cmd.extend(args[i..].iter().cloned());
                break;
            }
        }
        i += 1;
    }
    Ok(out)
}

pub(crate) fn cmd_acp_proxy(args: &[String]) -> i32 {
    let parsed = match parse_acp_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };

    let root = resolve_target(parsed.target.as_deref());
    let mut state = AcpProxyState::load(root);

    if let Some(raw_frame) = parsed.frame.as_deref() {
        match intercept_acp_frame(&mut state, raw_frame) {
            AcpInterceptOutcome::VetoResponse(veto) => {
                println!("{veto}");
                return 0;
            }
            AcpInterceptOutcome::Forward(forwarded)
                if parsed.child_cmd.is_empty() && !parsed.dry_run =>
            {
                println!("{forwarded}");
                return 0;
            }
            AcpInterceptOutcome::Forward(_) => {}
        }
    }

    if parsed.dry_run {
        return emit_acp_dry_run(&mut state, &parsed.child_cmd, parsed.as_json);
    }

    let Some((program, prog_args)) = parsed.child_cmd.split_first() else {
        return fail_usage("acp-proxy requires -- <agent-cmd> [args...] (or --dry-run / --frame)");
    };

    let joined_cmd = parsed.child_cmd.join(" ");
    let eval = interlinked_policy::evaluate_command(&state.cfg, &joined_cmd);
    if eval.decision == Decision::Deny {
        return fail_err(&format!("acp-proxy policy denied: {}", eval.reason));
    }

    let root_dir = state.root.clone();
    match run_live_acp_child_proxy(&root_dir, program, prog_args, parsed.frame.as_deref()) {
        Ok(code) => code,
        Err(err) => fail_err(&err.to_string()),
    }
}

fn is_sensitive_env_key(name: &OsStr) -> bool {
    let upper = name.to_string_lossy().to_ascii_uppercase();
    SENSITIVE_ENV_PATTERNS.iter().any(|pat| upper.contains(pat))
}

fn apply_scrubbed_env(cmd: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if is_sensitive_env_key(&key) {
            cmd.env(&key, REDACTED_ENV_VALUE);
        }
    }
}

fn run_live_acp_child_proxy(
    repo_root: &Path,
    exe: &str,
    tail: &[String],
    single_frame: Option<&str>,
) -> io::Result<i32> {
    let mut cmd = Command::new(exe);
    cmd.args(tail)
        .current_dir(repo_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    apply_scrubbed_env(&mut cmd);

    let mut child = cmd.spawn()?;
    let Some(mut child_in) = child.stdin.take() else {
        return Err(io::Error::other(
            "acp-proxy failed to open child stdin pipe",
        ));
    };
    let Some(child_out) = child.stdout.take() else {
        return Err(io::Error::other(
            "acp-proxy failed to open child stdout pipe",
        ));
    };

    if let Some(frame) = single_frame {
        let mut stdout = io::stdout();
        let host_cursor = Cursor::new(format!("{frame}\n"));
        proxy_acp_stdio_streams(
            repo_root,
            host_cursor,
            &mut stdout,
            &mut child_in,
            Cursor::new(Vec::<u8>::new()),
        )?;
        drop(child_in);
        drain_child_stream_into_host(repo_root, BufReader::new(child_out), &mut stdout)?;
    } else {
        bridge_concurrent_child_stdio(repo_root, child_in, BufReader::new(child_out))?;
    }

    let status = child.wait()?;
    Ok(status.code().unwrap_or(1))
}

fn drain_child_stream_into_host<CR: BufRead, W: Write>(
    repo_root: &Path,
    mut child_out: CR,
    host_out: &mut W,
) -> io::Result<()> {
    let mut state = AcpProxyState::load(repo_root.to_path_buf());
    let mut sink = io::sink();
    forward_child_lines(&mut state, &mut child_out, host_out, &mut sink)
}

fn bridge_concurrent_child_stdio<CR: BufRead>(
    repo_root: &Path,
    child_in: ChildStdin,
    mut child_out: CR,
) -> io::Result<()> {
    let state_mutex = Mutex::new(AcpProxyState::load(repo_root.to_path_buf()));
    let child_in_mutex = Mutex::new(Some(child_in));

    thread::scope(|scope| -> io::Result<()> {
        let state_ref = &state_mutex;
        let child_in_ref = &child_in_mutex;
        let host_handle = scope.spawn(move || -> io::Result<()> {
            let stdin = io::stdin();
            let mut reader = BufReader::new(stdin.lock());
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line)? == 0 {
                    break;
                }
                if line.trim().is_empty() {
                    continue;
                }
                let outcome = match state_ref.lock() {
                    Ok(mut guard) => intercept_acp_frame(&mut guard, &line),
                    Err(_) => break,
                };
                deliver_host_outcome(outcome, child_in_ref)?;
            }
            if let Ok(mut slot) = child_in_ref.lock() {
                *slot = None;
            }
            Ok(())
        });

        pump_live_child_stdout(state_ref, child_in_ref, &mut child_out)?;
        host_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("acp-proxy stdin bridge thread panicked")))
    })
}

fn deliver_host_outcome(
    outcome: AcpInterceptOutcome,
    child_in_mutex: &Mutex<Option<ChildStdin>>,
) -> io::Result<()> {
    match outcome {
        AcpInterceptOutcome::Forward(rewritten) => {
            if let Ok(mut guard) = child_in_mutex.lock()
                && let Some(ref mut cs) = *guard
            {
                writeln!(cs, "{rewritten}")?;
                cs.flush()?;
            }
        }
        AcpInterceptOutcome::VetoResponse(veto) => {
            let stdout = io::stdout();
            let mut out = stdout.lock();
            writeln!(out, "{veto}")?;
            out.flush()?;
        }
    }
    Ok(())
}

fn pump_live_child_stdout<CR: BufRead>(
    state_mutex: &Mutex<AcpProxyState>,
    child_in_mutex: &Mutex<Option<ChildStdin>>,
    child_out: &mut CR,
) -> io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        if child_out.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(mut guard) = state_mutex.lock() else {
            break;
        };
        let outcome = intercept_child_acp_frame(&mut guard, trimmed);
        drop(guard);
        deliver_child_outcome(outcome, child_in_mutex)?;
    }
    Ok(())
}

fn deliver_child_outcome(
    outcome: AcpInterceptOutcome,
    child_in_mutex: &Mutex<Option<ChildStdin>>,
) -> io::Result<()> {
    match outcome {
        AcpInterceptOutcome::Forward(forwarded) => {
            let stdout = io::stdout();
            let mut out = stdout.lock();
            writeln!(out, "{forwarded}")?;
            out.flush()?;
        }
        AcpInterceptOutcome::VetoResponse(veto) => {
            if let Ok(mut guard) = child_in_mutex.lock()
                && let Some(ref mut cs) = *guard
            {
                writeln!(cs, "{veto}")?;
                cs.flush()?;
            }
        }
    }
    Ok(())
}

/// Bidirectional piped stdio JSON-RPC 2.0 ACP interceptor bridging `(host_in, host_out)` and
/// `(child_in, child_out)` while rewriting `session/new` / `session/prompt` and vetoing
/// unauthorized `session/request_permission` frames (`AGT-04`).
pub(crate) fn proxy_acp_stdio_streams<R: BufRead, W: Write, CR: BufRead, CW: Write>(
    repo_root: &Path,
    mut host_in: R,
    host_out: &mut W,
    child_in: &mut CW,
    mut child_out: CR,
) -> io::Result<()> {
    let mut state = AcpProxyState::load(repo_root.to_path_buf());
    forward_host_lines(&mut state, &mut host_in, host_out, child_in)?;
    forward_child_lines(&mut state, &mut child_out, host_out, child_in)
}

fn forward_host_lines<R: BufRead, W: Write, CW: Write>(
    state: &mut AcpProxyState,
    host_in: &mut R,
    host_out: &mut W,
    child_in: &mut CW,
) -> io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        if host_in.read_line(&mut line)? == 0 {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        match intercept_acp_frame(state, &line) {
            AcpInterceptOutcome::Forward(rewritten) => {
                writeln!(child_in, "{rewritten}")?;
                child_in.flush()?;
            }
            AcpInterceptOutcome::VetoResponse(veto) => {
                writeln!(host_out, "{veto}")?;
                host_out.flush()?;
            }
        }
    }
    Ok(())
}

fn forward_child_lines<CR: BufRead, W: Write, CW: Write>(
    state: &mut AcpProxyState,
    child_out: &mut CR,
    host_out: &mut W,
    child_in: &mut CW,
) -> io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        if child_out.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match intercept_child_acp_frame(state, trimmed) {
            AcpInterceptOutcome::Forward(forwarded) => {
                writeln!(host_out, "{forwarded}")?;
                host_out.flush()?;
            }
            AcpInterceptOutcome::VetoResponse(veto) => {
                writeln!(child_in, "{veto}")?;
                child_in.flush()?;
            }
        }
    }
    Ok(())
}

fn intercept_child_acp_frame(state: &mut AcpProxyState, trimmed: &str) -> AcpInterceptOutcome {
    let Ok(parsed) = parse_json(trimmed) else {
        return AcpInterceptOutcome::Forward(trimmed.to_string());
    };
    let Some(root_obj) = parsed.as_object() else {
        return AcpInterceptOutcome::Forward(trimmed.to_string());
    };
    let method = root_obj
        .get("method")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if method == "session/request_permission" {
        evaluate_acp_permission(state, root_obj, trimmed)
    } else {
        AcpInterceptOutcome::Forward(trimmed.to_string())
    }
}

fn emit_acp_dry_run(state: &mut AcpProxyState, child_cmd: &[String], as_json: bool) -> i32 {
    let probe_ready = matches!(
        intercept_acp_frame(
            state,
            r#"{"jsonrpc":"2.0","id":0,"method":"session/new","params":{}}"#,
        ),
        AcpInterceptOutcome::Forward(ref f) if f.contains("\"interlinked\"")
    );
    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(probe_ready)),
            ("dryRun", JsonValue::Bool(true)),
            (
                "sandbox",
                JsonValue::Str(state.cfg.sandbox.as_str().to_string()),
            ),
            (
                "sessionPhase",
                JsonValue::Str(state.typestate.phase.as_str().to_string()),
            ),
            ("injectedMcp", JsonValue::Str("interlinked mcp".to_string())),
            (
                "agentCmd",
                JsonValue::Array(child_cmd.iter().cloned().map(JsonValue::Str).collect()),
            ),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
    } else {
        println!(
            "acp-proxy dry-run: sandbox={} | phase={} | mcp=interlinked mcp",
            state.cfg.sandbox.as_str(),
            state.typestate.phase.as_str()
        );
    }
    0
}

/// Intercepts a single newline-delimited JSON-RPC 2.0 ACP frame:
/// - `session/new` injects `interlinked mcp`,
/// - `session/prompt` prepends Top-2 reflexive JIT cards,
/// - `session/request_permission` vetoes `SessionTypestate` / `RefactorLease` violations.
pub(crate) fn intercept_acp_frame(
    state: &mut AcpProxyState,
    raw_line: &str,
) -> AcpInterceptOutcome {
    let trimmed = raw_line.trim();
    let parsed = match parse_json(trimmed) {
        Ok(val) => val,
        Err(err) => {
            return AcpInterceptOutcome::VetoResponse(
                jsonrpc_error(None, -32700, &format!("Malformed ACP JSON: {err}"))
                    .to_compact_string(),
            );
        }
    };
    let Some(root_obj) = parsed.as_object().cloned() else {
        return AcpInterceptOutcome::Forward(trimmed.to_string());
    };
    let method = root_obj
        .get("method")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();

    match method.as_str() {
        "session/new" => AcpInterceptOutcome::Forward(rewrite_acp_session_new(state, root_obj)),
        "session/prompt" => {
            AcpInterceptOutcome::Forward(rewrite_acp_session_prompt(state, root_obj))
        }
        "session/request_permission" => evaluate_acp_permission(state, &root_obj, trimmed),
        _ => AcpInterceptOutcome::Forward(trimmed.to_string()),
    }
}

fn rewrite_acp_session_new(
    state: &AcpProxyState,
    mut root_obj: BTreeMap<String, JsonValue>,
) -> String {
    let mut params = root_obj
        .get("params")
        .and_then(JsonValue::as_object)
        .cloned()
        .unwrap_or_default();

    let target_str = state.root.to_string_lossy().replace('\\', "/");
    let mcp_entry = j_obj([
        ("name", JsonValue::Str("interlinked".to_string())),
        ("command", JsonValue::Str("interlinked".to_string())),
        (
            "args",
            JsonValue::Array(vec![
                JsonValue::Str("mcp".to_string()),
                JsonValue::Str("--target".to_string()),
                JsonValue::Str(target_str),
            ]),
        ),
    ]);

    match params.get("mcpServers").cloned() {
        Some(JsonValue::Object(mut obj)) => {
            obj.insert("interlinked".to_string(), mcp_entry);
            params.insert("mcpServers".to_string(), JsonValue::Object(obj));
        }
        Some(JsonValue::Array(mut arr)) => {
            let exists = arr
                .iter()
                .any(|x| x.get("name").and_then(JsonValue::as_str) == Some("interlinked"));
            if !exists {
                arr.push(mcp_entry);
            }
            params.insert("mcpServers".to_string(), JsonValue::Array(arr));
        }
        _ => {
            params.insert("mcpServers".to_string(), JsonValue::Array(vec![mcp_entry]));
        }
    }

    root_obj.insert("params".to_string(), JsonValue::Object(params));
    JsonValue::Object(root_obj).to_compact_string()
}

fn rewrite_acp_session_prompt(
    state: &mut AcpProxyState,
    mut root_obj: BTreeMap<String, JsonValue>,
) -> String {
    let Some(mut params) = root_obj
        .get("params")
        .and_then(JsonValue::as_object)
        .cloned()
    else {
        return JsonValue::Object(root_obj).to_compact_string();
    };

    let file_hint = params
        .get("path")
        .or_else(|| params.get("filePath"))
        .and_then(JsonValue::as_str);
    let prompt_text = extract_acp_prompt_text(&params);
    let cards = select_reflexive_cards(file_hint, &prompt_text, &mut state.watermark, &[]);
    if cards.is_empty() {
        return JsonValue::Object(root_obj).to_compact_string();
    }

    let jit_block = format_reflexive_injection(&cards);
    prepend_jit_to_acp_params(&mut params, &jit_block);
    root_obj.insert("params".to_string(), JsonValue::Object(params));
    JsonValue::Object(root_obj).to_compact_string()
}

fn extract_acp_prompt_text(params: &BTreeMap<String, JsonValue>) -> String {
    if let Some(s) = params.get("prompt").and_then(JsonValue::as_str) {
        return s.to_string();
    }
    if let Some(arr) = params.get("prompt").and_then(JsonValue::as_array) {
        let mut combined = String::new();
        for blk in arr {
            if let Some(t) = blk.get("text").and_then(JsonValue::as_str) {
                combined.push_str(t);
                combined.push('\n');
            }
        }
        return combined;
    }
    params
        .get("text")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string()
}

fn prepend_jit_to_acp_params(params: &mut BTreeMap<String, JsonValue>, jit_block: &str) {
    match params.get("prompt").cloned() {
        Some(JsonValue::Str(orig)) => {
            params.insert(
                "prompt".to_string(),
                JsonValue::Str(format!("{jit_block}\n{orig}")),
            );
        }
        Some(JsonValue::Array(mut arr)) => {
            let blk = j_obj([
                ("type", JsonValue::Str("text".to_string())),
                ("text", JsonValue::Str(jit_block.to_string())),
            ]);
            arr.insert(0, blk);
            params.insert("prompt".to_string(), JsonValue::Array(arr));
        }
        _ => {
            let orig = params.get("text").and_then(JsonValue::as_str).unwrap_or("");
            params.insert(
                "text".to_string(),
                JsonValue::Str(format!("{jit_block}\n{orig}")),
            );
        }
    }
}

fn evaluate_acp_permission(
    state: &mut AcpProxyState,
    root_obj: &BTreeMap<String, JsonValue>,
    original_line: &str,
) -> AcpInterceptOutcome {
    state.refresh_from_disk();

    let id = root_obj.get("id").cloned();
    let Some(params) = root_obj.get("params") else {
        return AcpInterceptOutcome::Forward(original_line.to_string());
    };

    if let Some(reason) = check_acp_permission_veto(state, params) {
        let res = j_obj([
            (
                "outcome",
                j_obj([("outcome", JsonValue::Str("cancelled".to_string()))]),
            ),
            ("approved", JsonValue::Bool(false)),
            ("decision", JsonValue::Str("deny".to_string())),
            ("reason", JsonValue::Str(reason)),
        ]);
        return AcpInterceptOutcome::VetoResponse(jsonrpc_result(id, res).to_compact_string());
    }

    AcpInterceptOutcome::Forward(original_line.to_string())
}

fn check_acp_permission_veto(state: &AcpProxyState, params: &JsonValue) -> Option<String> {
    if let Some(ref err) = state.load_error {
        return Some(format!("Fail-closed control-plane error: {err}"));
    }

    let path_opt = lookup_acp_str(params, &["path", "filePath", "file_path"]);
    let content_opt = lookup_acp_str(params, &["content", "newText", "new_string", "replacement"]);

    if let Some(path) = path_opt {
        let edit_eval = interlinked_policy::evaluate_edit(&state.cfg, path);
        if edit_eval.decision == Decision::Deny
            || (edit_eval.decision != Decision::Allow
                && matches!(
                    state.cfg.level,
                    AutonomyLevel::L0Supervised | AutonomyLevel::L1ReadonlyVerify
                ))
        {
            return Some(edit_eval.reason);
        }
        let globs = &state.cfg.typestate_test_globs;
        if let Err(reason) =
            state
                .typestate
                .check_write_permission_with_globs(path, content_opt, globs)
        {
            return Some(reason);
        }
        if !state.typestate.are_locks_suspended()
            && state.enforce_refactor_lease
            && let Err(reason) =
                state
                    .refactor_lease
                    .check_pre_tool_edit_with_globs(path, content_opt, globs)
        {
            return Some(reason);
        }
    }

    if let Some(cmd) = lookup_acp_str(params, &["command", "cmd"]) {
        let eval = interlinked_policy::evaluate_command(&state.cfg, cmd);
        if eval.decision == Decision::Deny {
            return Some(eval.reason);
        }
    }
    None
}

fn lookup_acp_str<'a>(params: &'a JsonValue, keys: &[&str]) -> Option<&'a str> {
    for &k in keys {
        if let Some(s) = params.get(k).and_then(JsonValue::as_str) {
            return Some(s);
        }
    }
    if let Some(tc) = params.get("toolCall").or_else(|| params.get("tool_call")) {
        for &k in keys {
            if let Some(s) = tc.get(k).and_then(JsonValue::as_str) {
                return Some(s);
            }
        }
        if let Some(args) = tc.get("args").or_else(|| tc.get("rawInput")) {
            for &k in keys {
                if let Some(s) = args.get(k).and_then(JsonValue::as_str) {
                    return Some(s);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use interlinked_gates::SessionPhase;

    #[test]
    fn acp_proxy_injects_mcp_prepends_reflexive_jit_and_vetoes_typestate_and_refactor() {
        let mut state = AcpProxyState {
            root: PathBuf::from("/nonexistent-virtual-workspace"),
            cfg: RepoConfig::default(),
            typestate: SessionTypestate::new("s1", "l1", SessionPhase::AwaitingRed),
            refactor_lease: RefactorLease::new(),
            enforce_refactor_lease: false,
            load_error: None,
            watermark: WatermarkState::new(),
        };

        let AcpInterceptOutcome::Forward(new_frame) = intercept_acp_frame(
            &mut state,
            r#"{"jsonrpc":"2.0","id":1,"method":"session/new","params":{}}"#,
        ) else {
            panic!("expected Forward on session/new");
        };
        assert!(new_frame.contains("\"interlinked\""));
        assert!(new_frame.contains("\"mcp\""));

        let AcpInterceptOutcome::Forward(prompt_frame) = intercept_acp_frame(
            &mut state,
            r#"{"jsonrpc":"2.0","id":2,"method":"session/prompt","params":{"prompt":"unsafe { std::mem::transmute(x) }; RsaPrivateKey::new(); SELECT * FROM t;"}}"#,
        ) else {
            panic!("expected Forward on session/prompt");
        };
        assert!(prompt_frame.contains("[interlinked:jit]"));

        let veto_ts = intercept_acp_frame(
            &mut state,
            r#"{"jsonrpc":"2.0","id":3,"method":"session/request_permission","params":{"path":"src/impl.rs","content":"pub fn x() {}"}}"#,
        );
        assert!(matches!(
            veto_ts,
            AcpInterceptOutcome::VetoResponse(ref s) if s.contains("AwaitingRed")
        ));

        state.typestate.phase = SessionPhase::RefactorPure;
        let veto_ts_refactor = intercept_acp_frame(
            &mut state,
            r#"{"jsonrpc":"2.0","id":4,"method":"session/request_permission","params":{"path":"tests/a_test.rs","content":"assert_eq!(f(), 999);\n"}}"#,
        );
        assert!(matches!(
            veto_ts_refactor,
            AcpInterceptOutcome::VetoResponse(ref s)
                if s.contains("refactor-pure") || s.contains("RefactorPure")
        ));

        state.typestate.phase = SessionPhase::Stateless;
        state.enforce_refactor_lease = true;
        state
            .refactor_lease
            .pin_test_file("tests/a_test.rs", "assert_eq!(f(), 1);\n");
        state.refactor_lease.mark_characterization_green();
        let veto_ref = intercept_acp_frame(
            &mut state,
            r#"{"jsonrpc":"2.0","id":5,"method":"session/request_permission","params":{"path":"tests/a_test.rs","content":"assert_eq!(f(), 999);\n"}}"#,
        );
        assert!(matches!(
            veto_ref,
            AcpInterceptOutcome::VetoResponse(ref s) if s.contains("RefactorPure")
        ));
    }

    #[test]
    fn proxy_acp_stdio_streams_rewrites_forwards_and_vetoes_bidirectionally() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let repo = std::env::temp_dir().join(format!(
            "interlinked-acp-stdio-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&repo);
        std::fs::create_dir_all(repo.join(".agents")).unwrap();

        let ts = SessionTypestate::new("sess-acp", "lease-acp", SessionPhase::AwaitingRed);
        ts.save_to_repo(&repo).unwrap();

        let host_payload = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"session/new","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"session/prompt","params":{"prompt":"RsaPrivateKey::new(&mut rng, 2048);"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"session/request_permission","params":{"path":"src/impl.rs","content":"pub fn x() {}"}}"#,
            "\n",
        );
        let child_payload = concat!(
            r#"{"jsonrpc":"2.0","id":1,"result":{"sessionId":"s-live"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":99,"method":"session/request_permission","params":{"path":"src/blocked.rs","replacement":"pub fn b() {}"}}"#,
            "\n",
        );

        let mut host_out = Vec::new();
        let mut child_in = Vec::new();
        proxy_acp_stdio_streams(
            &repo,
            Cursor::new(host_payload.as_bytes()),
            &mut host_out,
            &mut child_in,
            Cursor::new(child_payload.as_bytes()),
        )
        .unwrap();

        let child_received = String::from_utf8(child_in).unwrap();
        let host_received = String::from_utf8(host_out).unwrap();

        // 1. child_in received rewritten session/new (with interlinked mcp), rewritten session/prompt
        //    (with reflexive JIT), NOT host vetoed id:3, AND received denial response to child's id:99!
        assert!(child_received.contains("\"interlinked\""));
        assert!(child_received.contains("[interlinked:jit]"));
        assert!(!child_received.contains("src/impl.rs"));
        assert!(child_received.contains("\"id\":99"));
        assert!(child_received.contains("\"decision\":\"deny\""));

        // 2. host_out received veto response for id:3 AND forwarded result for id:1,
        //    while child's vetoed permission prompt id:99 was intercepted before reaching host_out!
        assert!(host_received.contains("\"id\":3"));
        assert!(host_received.contains("AwaitingRed"));
        assert!(host_received.contains("\"sessionId\":\"s-live\""));
        assert!(!host_received.contains("src/blocked.rs"));

        assert!(is_sensitive_env_key(OsStr::new("OPENAI_API_KEY")));
        assert!(!is_sensitive_env_key(OsStr::new("PATH")));

        let _ = std::fs::remove_dir_all(&repo);
    }
}
