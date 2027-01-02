//! Ultra-fast 8-runtime lifecycle hook engine for `interlinked`.

use std::collections::BTreeMap;
use std::env;
use std::path::Path;

use interlinked_core::config::{AutonomyLevel, RepoConfig, SandboxMode, StopGateMode};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::receipt::Receipt;
use interlinked_core::util::{acquire_advisory_lock, atomic_write_lf, ensure_git_exclude};
use interlinked_cortex::analyze_live_edit;
use interlinked_gates::{STATE_REL_PATH, SessionPhase, SessionTypestate};
use interlinked_jit::{
    JitInput, WatermarkState, format_reflexive_injection, select_reflexive_cards,
};
use interlinked_policy::{Decision, PolicyEval};

const RECEIPT_LOCK_REL: &str = ".agents/.receipt.lock";
const JIT_WATERMARK_REL: &str = ".agents/.jit-watermark.json";

const STOP_GATE_CORE_DOCS: &[&str] = &[
    "AGENTS.md",
    ".agents/INDEX.md",
    ".agents/fitness.json",
    "docs/decisions/TOMBSTONES.md",
];

const PAYLOAD_CONTAINERS: &[&str] = &[
    "toolCall",
    "args",
    "tool_input",
    "toolInput",
    "input",
    "tool_info",
    "tool_response",
    "toolResponse",
    "result",
];

const CMD_KEYS: &[&str] = &["command", "cmd", "CommandLine", "command_line"];

const PATH_KEYS: &[&str] = &[
    "file_path",
    "filePath",
    "path",
    "Path",
    "target_file",
    "targetFile",
    "TargetFile",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimeKind {
    Antigravity,
    Claude,
    Cursor,
    Opencode,
    Gemini,
    Codex,
    Copilot,
    Windsurf,
}

impl RuntimeKind {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "antigravity" | "agy" => Some(Self::Antigravity),
            "claude" | "claude-code" => Some(Self::Claude),
            "cursor" => Some(Self::Cursor),
            "opencode" => Some(Self::Opencode),
            "gemini" | "gemini-cli" => Some(Self::Gemini),
            "codex" | "codex-cli" => Some(Self::Codex),
            "copilot" | "github-copilot" => Some(Self::Copilot),
            "windsurf" => Some(Self::Windsurf),
            _ => None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::Opencode => "opencode",
            Self::Gemini => "gemini",
            Self::Codex => "codex",
            Self::Copilot => "copilot",
            Self::Windsurf => "windsurf",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HookEvent {
    SessionStart,
    PreTool,
    PostTool,
    Stop,
}

impl HookEvent {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "session-start" | "sessionstart" | "session_start" => Some(Self::SessionStart),
            "pre-tool"
            | "pretool"
            | "pre_tool"
            | "pre-tool-use"
            | "pretooluse"
            | "before-tool"
            | "beforetool"
            | "before-shell-execution"
            | "beforeshellexecution"
            | "pre_run_command"
            | "pre_write_code" => Some(Self::PreTool),
            "post-tool" | "posttool" | "post_tool" | "post-tool-use" | "posttooluse"
            | "after-tool" | "aftertool" | "after-file-edit" | "afterfileedit"
            | "post_write_code" | "post_run_command" => Some(Self::PostTool),
            "stop" | "session-end" | "sessionend" | "session_end" | "post_agent_response" => {
                Some(Self::Stop)
            }
            _ => None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::SessionStart => "session-start",
            Self::PreTool => "pre-tool",
            Self::PostTool => "post-tool",
            Self::Stop => "stop",
        }
    }
}

/// Runs a lifecycle hook for `runtime` and `event` against `target`, returning `(exit_code, json_stdout)`.
pub(crate) fn run_hook(
    target: &Path,
    runtime: RuntimeKind,
    event: HookEvent,
    stdin_text: &str,
) -> (i32, String) {
    let cleaned_stdin = stdin_text
        .strip_prefix('\u{feff}')
        .unwrap_or(stdin_text)
        .trim();

    let cfg = match RepoConfig::load_opt_with_session(target) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return (0, "{}".to_string());
        }
        Err(err) => {
            let reason = format!("Malformed config (fail-closed): {err}");
            return handle_malformed_config(runtime, event, cleaned_stdin, &reason);
        }
    };

    let payload = if cleaned_stdin.is_empty() {
        Ok(JsonValue::object())
    } else {
        parse_json(cleaned_stdin)
    };

    match event {
        HookEvent::SessionStart => handle_session_start(target, runtime, &cfg),
        HookEvent::PreTool => match payload {
            Ok(val) => handle_pre_tool(target, runtime, &cfg, &val),
            Err(err) => {
                let reason = format!("Malformed hook payload JSON (fail-closed): {err}");
                format_pre_tool_response(
                    runtime,
                    Decision::Deny,
                    cfg.level,
                    "malformed-payload",
                    &reason,
                )
            }
        },
        HookEvent::PostTool => match payload {
            Ok(val) => handle_post_tool(target, runtime, &cfg, &val),
            Err(_) => (0, "{}".to_string()),
        },
        HookEvent::Stop => {
            let val = payload.unwrap_or_else(|_| JsonValue::object());
            handle_stop(target, runtime, &cfg, &val)
        }
    }
}

fn record_receipt_locked(
    repo_root: &Path,
    runtime: RuntimeKind,
    event: HookEvent,
    decision: &str,
    detail: &str,
    matched_rule: Option<&str>,
    jit_cards: &[String],
) {
    let lock_path = repo_root.join(RECEIPT_LOCK_REL);
    let Ok(_guard) = acquire_advisory_lock(&lock_path) else {
        return;
    };
    let Ok(mut receipt) = Receipt::try_load(repo_root) else {
        return;
    };
    receipt.record_event(
        runtime.as_str(),
        event.as_str(),
        decision,
        detail,
        jit_cards,
    );
    if let Some(rule) = matched_rule {
        receipt.record_rule_hit(rule);
    }
    let _ = receipt.save(repo_root);
}

fn handle_malformed_config(
    runtime: RuntimeKind,
    event: HookEvent,
    cleaned_stdin: &str,
    reason: &str,
) -> (i32, String) {
    match event {
        HookEvent::PreTool => {
            if malformed_config_recovery_allowed(cleaned_stdin) {
                return format_pre_tool_response(
                    runtime,
                    Decision::Allow,
                    AutonomyLevel::L0Supervised,
                    "malformed-config-repair",
                    "Policy config is malformed; recovery command or policy-file repair is allowed.",
                );
            }
            let recovery = format!(
                "{reason} Recovery: run `interlinked autonomy repair --target .` or edit `.agents/interlinked.toml` / `.agents/autonomy.json`."
            );
            format_pre_tool_response(
                runtime,
                Decision::Deny,
                AutonomyLevel::L0Supervised,
                "malformed-config",
                &recovery,
            )
        }
        HookEvent::SessionStart => (0, format_context_json(runtime, reason)),
        HookEvent::PostTool => (0, "{}".to_string()),
        HookEvent::Stop => {
            let _ = parse_json(cleaned_stdin);
            (0, stop_continue_false())
        }
    }
}

fn malformed_config_recovery_allowed(cleaned_stdin: &str) -> bool {
    let Ok(payload) = parse_json(cleaned_stdin) else {
        return false;
    };
    if let CommandExtraction::Command(command) = extract_command_value(&payload) {
        let family = interlinked_policy::normalize_command_family(&command);
        return family == "interlinked autonomy repair"
            || family == "interlinked autonomy show"
            || command
                .trim()
                .to_ascii_lowercase()
                .starts_with("interlinked autonomy repair");
    }
    collect_edit_paths(&payload).iter().any(|path| {
        let normalized = path.replace('\\', "/");
        normalized.ends_with(".agents/interlinked.toml")
            || normalized.ends_with(".agents/autonomy.json")
            || normalized.ends_with(".agents/.autonomy-session.json")
    })
}

fn handle_session_start(target: &Path, runtime: RuntimeKind, cfg: &RepoConfig) -> (i32, String) {
    let packs = if cfg.packs.is_empty() {
        "none".to_string()
    } else {
        cfg.packs.join(",")
    };
    let sandbox_name = sandbox_label(cfg.sandbox);
    let jit_state = if cfg.jit_enabled { "on" } else { "off" };
    let header = format!(
        "[interlinked v{}] autonomy=L{} ({}) | sandbox={} | packs={} | jit={} | mcp=ready",
        interlinked_core::VERSION,
        cfg.level.as_u8(),
        cfg.level.profile_name(),
        sandbox_name,
        packs,
        jit_state
    );

    record_receipt_locked(
        target,
        runtime,
        HookEvent::SessionStart,
        "allow",
        &header,
        None,
        &[],
    );

    (0, format_context_json(runtime, &header))
}

fn sandbox_label(mode: SandboxMode) -> &'static str {
    match mode {
        SandboxMode::Off => "off",
        SandboxMode::JobOnly => "job-only",
        SandboxMode::WorkspaceRw => "workspace-rw",
        SandboxMode::StrictNoNet => "strict-no-net",
    }
}

struct PreToolOutcome {
    decision: Decision,
    level: AutonomyLevel,
    matched_rule: String,
    reason: String,
    detail: String,
}

fn handle_pre_tool(
    target: &Path,
    runtime: RuntimeKind,
    cfg: &RepoConfig,
    payload: &JsonValue,
) -> (i32, String) {
    let mut outcome = evaluate_pre_tool_payload(cfg, payload);
    if outcome.decision != Decision::Deny
        && let Some(veto) =
            check_live_session_typestate(target, cfg.level, &cfg.typestate_test_globs, payload)
    {
        outcome = veto;
    }
    if outcome.decision != Decision::Deny {
        let edit_paths = collect_edit_paths(payload);
        let candidate_code = extract_proposed_content(payload);
        if let Some(v22_veto) = crate::hooks_v22::evaluate_pre_tool_v22_gates(
            target,
            cfg.level,
            cfg.stop_gate,
            &edit_paths,
            candidate_code,
        ) {
            outcome = PreToolOutcome {
                decision: v22_veto.decision,
                level: v22_veto.level,
                matched_rule: v22_veto.matched_rule,
                reason: v22_veto.reason,
                detail: v22_veto.detail,
            };
        }
    }

    record_receipt_locked(
        target,
        runtime,
        HookEvent::PreTool,
        outcome.decision.as_str(),
        &outcome.detail,
        Some(&outcome.matched_rule),
        &[],
    );

    format_pre_tool_response(
        runtime,
        outcome.decision,
        outcome.level,
        &outcome.matched_rule,
        &outcome.reason,
    )
}

fn extract_proposed_content(payload: &JsonValue) -> Option<&str> {
    find_string_field(
        payload,
        &[
            "content",
            "new_string",
            "newString",
            "replacement",
            "Replacement",
            "code",
            "newText",
        ],
    )
}

enum LoadedLeaseOutcome {
    Absent,
    Active(interlinked_gates::refactor_bisimulation::RefactorLease),
    Malformed(String),
}

trait IntoLoadedLeaseOutcome {
    fn into_loaded_lease(self, repo_root: &Path) -> LoadedLeaseOutcome;
}

impl<E: std::fmt::Display> IntoLoadedLeaseOutcome
    for Result<Option<interlinked_gates::refactor_bisimulation::RefactorLease>, E>
{
    fn into_loaded_lease(self, _repo_root: &Path) -> LoadedLeaseOutcome {
        match self {
            Ok(Some(lease)) => LoadedLeaseOutcome::Active(lease),
            Ok(None) => LoadedLeaseOutcome::Absent,
            Err(err) => LoadedLeaseOutcome::Malformed(err.to_string()),
        }
    }
}

impl<E: std::fmt::Display> IntoLoadedLeaseOutcome
    for Result<interlinked_gates::refactor_bisimulation::RefactorLease, E>
{
    fn into_loaded_lease(self, repo_root: &Path) -> LoadedLeaseOutcome {
        match self {
            Ok(lease) => {
                let on_disk = [
                    ".agents/.refactor-lease.json",
                    ".agents/.refactor_lease.json",
                    ".agents/refactor-lease.json",
                ]
                .iter()
                .any(|rel| repo_root.join(rel).is_file());
                let populated = lease.characterization_green
                    || !lease.pinned_assertion_hashes.is_empty()
                    || !lease.pinned_sha256_digests.is_empty()
                    || !lease.pinned_assertion_sha256.is_empty()
                    || !lease.pinned_assertion_counts.is_empty();
                if on_disk || populated {
                    LoadedLeaseOutcome::Active(lease)
                } else {
                    LoadedLeaseOutcome::Absent
                }
            }
            Err(err) => LoadedLeaseOutcome::Malformed(err.to_string()),
        }
    }
}

impl IntoLoadedLeaseOutcome for Option<interlinked_gates::refactor_bisimulation::RefactorLease> {
    fn into_loaded_lease(self, _repo_root: &Path) -> LoadedLeaseOutcome {
        match self {
            Some(lease) => LoadedLeaseOutcome::Active(lease),
            None => LoadedLeaseOutcome::Absent,
        }
    }
}

fn check_refactor_lease_edits(
    level: AutonomyLevel,
    lease: &interlinked_gates::refactor_bisimulation::RefactorLease,
    edit_paths: &[String],
    content: Option<&str>,
    test_globs: &[String],
) -> Option<PreToolOutcome> {
    for rel in edit_paths {
        if let Err(reason) = lease.check_pre_tool_edit_with_globs(rel, content, test_globs) {
            return Some(PreToolOutcome {
                decision: Decision::Deny,
                level,
                matched_rule: "typestate:refactor-pure".to_string(),
                reason,
                detail: format!("refactor-lease:{rel}"),
            });
        }
    }
    None
}

fn check_persisted_typestate(
    repo_root: &Path,
    level: AutonomyLevel,
    edit_paths: &[String],
    content: Option<&str>,
    test_globs: &[String],
) -> Result<bool, PreToolOutcome> {
    if !repo_root.join(STATE_REL_PATH).is_file() {
        return Ok(false);
    }
    let ts = SessionTypestate::load_from_repo(repo_root).map_err(|err| PreToolOutcome {
        decision: Decision::Deny,
        level,
        matched_rule: "malformed-session-typestate".to_string(),
        reason: format!("Malformed {STATE_REL_PATH} (fail-closed): {err}"),
        detail: format!("typestate:malformed:{}", edit_paths.join(",")),
    })?;
    if ts.phase != SessionPhase::Stateless {
        for rel in edit_paths {
            if let Err(reason) = ts.check_write_permission_with_globs(rel, content, test_globs) {
                return Err(PreToolOutcome {
                    decision: Decision::Deny,
                    level,
                    matched_rule: format!("typestate:{}", ts.phase.as_str()),
                    reason,
                    detail: format!("typestate:{}:{rel}", ts.phase.as_str()),
                });
            }
        }
    }
    Ok(ts.are_locks_suspended())
}

fn check_live_session_typestate(
    repo_root: &Path,
    level: AutonomyLevel,
    test_globs: &[String],
    payload: &JsonValue,
) -> Option<PreToolOutcome> {
    let edit_paths = collect_edit_paths(payload);
    if edit_paths.is_empty() {
        return None;
    }
    let content = extract_proposed_content(payload);
    let locks_suspended =
        match check_persisted_typestate(repo_root, level, &edit_paths, content, test_globs) {
            Ok(suspended) => suspended,
            Err(veto) => return Some(veto),
        };
    if locks_suspended {
        return None;
    }

    match interlinked_gates::refactor_bisimulation::RefactorLease::load_from_repo(repo_root)
        .into_loaded_lease(repo_root)
    {
        LoadedLeaseOutcome::Absent => None,
        LoadedLeaseOutcome::Malformed(err) => Some(PreToolOutcome {
            decision: Decision::Deny,
            level,
            matched_rule: "malformed-refactor-lease".to_string(),
            reason: format!("Malformed RefactorLease (fail-closed): {err}"),
            detail: format!("refactor-lease:malformed:{}", edit_paths.join(",")),
        }),
        LoadedLeaseOutcome::Active(lease) => {
            check_refactor_lease_edits(level, &lease, &edit_paths, content, test_globs)
        }
    }
}

fn extract_envelope_tool_name(payload: &JsonValue) -> Option<&str> {
    for key in [
        "tool_name",
        "toolName",
        "tool",
        "name",
        "agent_action_name",
        "agentActionName",
    ] {
        if let Some(val) = payload.get(key).and_then(JsonValue::as_str)
            && !val.trim().is_empty()
        {
            return Some(val);
        }
    }
    if let Some(tc) = payload.get("toolCall").or_else(|| payload.get("tool_call")) {
        for key in ["tool_name", "toolName", "tool", "name"] {
            if let Some(val) = tc.get(key).and_then(JsonValue::as_str)
                && !val.trim().is_empty()
            {
                return Some(val);
            }
        }
    }
    None
}

fn evaluate_pre_tool_payload(cfg: &RepoConfig, payload: &JsonValue) -> PreToolOutcome {
    let tool_name = extract_envelope_tool_name(payload);

    // 1. Shell command string or argv-array evaluation MUST run BEFORE read-only tool short-circuit
    // so an inner `"name": "read"` argument can never shadow a command payload.
    match extract_command_value(payload) {
        CommandExtraction::Command(command) => {
            let eval = interlinked_policy::evaluate_command(cfg, &command);
            return PreToolOutcome {
                decision: eval.decision,
                level: eval.level,
                matched_rule: eval.matched_rule,
                reason: eval.reason,
                detail: command,
            };
        }
        CommandExtraction::Malformed(msg) => {
            let decision = if cfg.level.as_u8() <= 3 {
                Decision::Ask
            } else {
                Decision::Allow
            };
            return PreToolOutcome {
                decision,
                level: cfg.level,
                matched_rule: "unparsed-shell-command".to_string(),
                reason: msg,
                detail: "shell:unparsed".to_string(),
            };
        }
        CommandExtraction::Absent => {}
    }

    // 2. Pure read-only / search envelope tools short-circuit to Allow without evaluate_edit.
    if let Some(tname) = tool_name
        && is_readonly_tool(tname)
    {
        return PreToolOutcome {
            decision: Decision::Allow,
            level: cfg.level,
            matched_rule: "readonly-tool".to_string(),
            reason: format!("Read-only inspection tool '{tname}' allowed."),
            detail: format!("read:{tname}"),
        };
    }

    if let Some(tname) = tool_name
        && is_shell_tool(tname)
    {
        let decision = if cfg.level.as_u8() <= 3 {
            Decision::Ask
        } else {
            Decision::Allow
        };
        return PreToolOutcome {
            decision,
            level: cfg.level,
            matched_rule: "unparsed-shell-tool".to_string(),
            reason: format!(
                "[interlinked:autonomy L{}] Shell tool '{tname}' missing string or argv command requires approval.",
                cfg.level.as_u8()
            ),
            detail: format!("shell:{tname}"),
        };
    }

    // 3. File edit / MultiEdit / apply_patch evaluation across ALL touched paths.
    let edit_paths = collect_edit_paths(payload);
    if !edit_paths.is_empty() {
        return evaluate_all_edit_paths(cfg, &edit_paths);
    }

    // 4. Unmapped mutating tools without extracted paths fail closed to Ask at L0-L3.
    if let Some(tname) = tool_name
        && cfg.level.as_u8() <= 3
        && is_unmapped_mutating_tool(tname)
    {
        return PreToolOutcome {
            decision: Decision::Ask,
            level: cfg.level,
            matched_rule: "unmapped-mutating-tool".to_string(),
            reason: format!(
                "[interlinked:autonomy L{}] Unmapped mutating tool '{tname}' requires approval.",
                cfg.level.as_u8()
            ),
            detail: format!("tool:{tname}"),
        };
    }

    PreToolOutcome {
        decision: Decision::Allow,
        level: cfg.level,
        matched_rule: "non-command-tool".to_string(),
        reason: "Non-command/non-edit tool call allowed.".to_string(),
        detail: "tool".to_string(),
    }
}

fn decision_rank(decision: Decision) -> u8 {
    match decision {
        Decision::Allow => 0,
        Decision::Ask => 1,
        Decision::Deny => 2,
    }
}

fn evaluate_all_edit_paths(cfg: &RepoConfig, paths: &[String]) -> PreToolOutcome {
    let mut strictest: Option<PolicyEval> = None;
    for path in paths {
        let eval = interlinked_policy::evaluate_edit(cfg, path);
        let replace = match &strictest {
            None => true,
            Some(cur) => decision_rank(eval.decision) > decision_rank(cur.decision),
        };
        if replace {
            let is_deny = eval.decision == Decision::Deny;
            strictest = Some(eval);
            if is_deny {
                break;
            }
        }
    }
    let chosen = strictest.unwrap_or_else(|| interlinked_policy::evaluate_edit(cfg, ""));
    PreToolOutcome {
        decision: chosen.decision,
        level: chosen.level,
        matched_rule: chosen.matched_rule,
        reason: chosen.reason,
        detail: format!("edit:{}", paths.join(",")),
    }
}

enum CommandExtraction {
    Absent,
    Command(String),
    Malformed(String),
}

fn extract_command_value(payload: &JsonValue) -> CommandExtraction {
    let Some(val) = find_value_field(payload, CMD_KEYS) else {
        return CommandExtraction::Absent;
    };
    match val {
        JsonValue::Null => CommandExtraction::Absent,
        JsonValue::Str(s) => {
            if s.trim().is_empty() {
                CommandExtraction::Absent
            } else {
                CommandExtraction::Command(s.clone())
            }
        }
        JsonValue::Array(arr) => {
            if arr.is_empty() {
                return CommandExtraction::Absent;
            }
            let mut quoted = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(tok) = item.as_str() else {
                    return CommandExtraction::Malformed(
                        "Command argv array contains non-string element (fail-closed).".to_string(),
                    );
                };
                quoted.push(shell_quote_argv_token(tok));
            }
            let joined = quoted.join(" ");
            if joined.trim().is_empty() {
                CommandExtraction::Absent
            } else {
                CommandExtraction::Command(joined)
            }
        }
        _ => CommandExtraction::Malformed(
            "Command field is neither a string nor a string argv array (fail-closed).".to_string(),
        ),
    }
}

fn shell_quote_argv_token(tok: &str) -> String {
    let needs_quotes = tok.is_empty()
        || tok.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    ';' | '&' | '|' | '<' | '>' | '(' | ')' | '$' | '`' | '"' | '\'' | '\\'
                )
        });
    if !needs_quotes {
        return tok.to_string();
    }
    let mut out = String::with_capacity(tok.len() + 2);
    out.push('"');
    for ch in tok.chars() {
        if matches!(ch, '"' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn collect_edit_paths(payload: &JsonValue) -> Vec<String> {
    let mut out = Vec::new();

    if let Some(single) = find_string_field(payload, PATH_KEYS) {
        push_edit_path(&mut out, single);
    }

    for arr_key in ["edits", "files", "changes", "fileChanges", "operations"] {
        if let Some(val) = find_value_field(payload, &[arr_key])
            && let Some(arr) = val.as_array()
        {
            collect_paths_from_edit_array(arr, &mut out);
        }
    }

    for patch_key in [
        "patch",
        "diff",
        "input",
        "raw_patch",
        "patchText",
        "patch_text",
    ] {
        if let Some(patch_str) = find_string_field(payload, &[patch_key]) {
            extract_paths_from_patch_text(patch_str, &mut out);
        }
    }

    for direct_key in ["tool_input", "toolInput"] {
        if let Some(raw_patch) = payload.get(direct_key).and_then(JsonValue::as_str) {
            extract_paths_from_patch_text(raw_patch, &mut out);
        }
    }

    out
}

fn collect_paths_from_edit_array(arr: &[JsonValue], out: &mut Vec<String>) {
    for item in arr {
        if let Some(s) = item.as_str() {
            push_edit_path(out, s);
            continue;
        }
        for key in [
            "file_path",
            "filePath",
            "path",
            "Path",
            "target_file",
            "targetFile",
            "old_path",
            "new_path",
        ] {
            if let Some(p) = item.get(key).and_then(JsonValue::as_str) {
                push_edit_path(out, p);
            }
        }
    }
}

fn extract_paths_from_patch_text(text: &str, out: &mut Vec<String>) {
    let mut hunk_rem: Option<(usize, usize)> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(counts) = parse_unified_hunk_counts(line) {
            hunk_rem = Some(counts);
            continue;
        }
        if line == "@@" {
            // V4A `apply_patch` hunk marker (delimited by `*** ` headers)
            hunk_rem = None;
            continue;
        }
        if line.starts_with("diff ") || line.starts_with("*** ") {
            hunk_rem = None;
        }
        let in_counted_hunk = match &mut hunk_rem {
            Some((old_rem, new_rem)) if *old_rem > 0 || *new_rem > 0 => {
                step_hunk_line(line, old_rem, new_rem);
                true
            }
            _ => {
                hunk_rem = None;
                false
            }
        };
        extract_patch_header_line(line, in_counted_hunk, out);
    }
}

fn parse_unified_hunk_counts(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (header, _) = rest.split_once(" @@")?;
    let (old_spec, new_part) = header.split_once(' ')?;
    let new_spec = new_part.strip_prefix('+')?;
    let old_count = match old_spec.split_once(',') {
        Some((_, c)) => c.parse::<usize>().ok()?,
        None => 1,
    };
    let new_count = match new_spec.split_once(',') {
        Some((_, c)) => c.parse::<usize>().ok()?,
        None => 1,
    };
    Some((old_count, new_count))
}

fn step_hunk_line(line: &str, old_rem: &mut usize, new_rem: &mut usize) {
    match line.as_bytes().first().copied() {
        Some(b' ') => {
            *old_rem = old_rem.saturating_sub(1);
            *new_rem = new_rem.saturating_sub(1);
        }
        Some(b'-') => *old_rem = old_rem.saturating_sub(1),
        Some(b'+') => *new_rem = new_rem.saturating_sub(1),
        Some(b'\\') => {}
        _ => {
            *old_rem = 0;
            *new_rem = 0;
        }
    }
}

fn extract_patch_header_line(line: &str, in_hunk: bool, out: &mut Vec<String>) {
    for prefix in [
        "*** Update File: ",
        "*** Add File: ",
        "*** Delete File: ",
        "*** Move to: ",
        "rename from ",
        "rename to ",
        "copy from ",
        "copy to ",
    ] {
        if let Some(rest) = line.strip_prefix(prefix) {
            push_clean_diff_path(out, rest, false);
            return;
        }
    }
    if let Some(rest) = line.strip_prefix("diff --git ") {
        for tok in rest.split_whitespace() {
            push_clean_diff_path(out, tok, true);
        }
        return;
    }
    if !in_hunk
        && let Some(rest) = line
            .strip_prefix("+++ ")
            .or_else(|| line.strip_prefix("--- "))
    {
        push_clean_diff_path(out, rest, true);
    }
}

fn push_clean_diff_path(out: &mut Vec<String>, raw: &str, strip_ab: bool) {
    let tab_free = raw.split('\t').next().unwrap_or(raw).trim();
    let unquoted = tab_free.trim_matches('"');
    if unquoted == "/dev/null" || unquoted == "dev/null" {
        return;
    }
    let cleaned = if strip_ab {
        unquoted
            .strip_prefix("a/")
            .or_else(|| unquoted.strip_prefix("b/"))
            .unwrap_or(unquoted)
    } else {
        unquoted
    };
    push_edit_path(out, cleaned);
}

fn push_edit_path(out: &mut Vec<String>, raw: &str) {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
        out.push(trimmed.to_string());
    }
}

fn handle_post_tool(
    target: &Path,
    runtime: RuntimeKind,
    cfg: &RepoConfig,
    payload: &JsonValue,
) -> (i32, String) {
    let tool_name = extract_envelope_tool_name(payload);
    let is_ro = tool_name.is_some_and(is_readonly_tool);

    let extracted_paths = if is_ro {
        Vec::new()
    } else {
        collect_edit_paths(payload)
    };
    if !extracted_paths.is_empty() {
        let _ = crate::hooks_v22::mark_repo_knowledge_drifted_if_present(target, &extracted_paths);
    }
    if !cfg.jit_enabled {
        return (0, "{}".to_string());
    }
    let file_path = extracted_paths.first().map(String::as_str);
    let content_or_diff = if is_ro {
        None
    } else {
        find_string_field(
            payload,
            &[
                "content",
                "diff",
                "patch",
                "new_string",
                "newString",
                "replacement",
                "Replacement",
                "code",
                "input",
            ],
        )
    };
    let cmd_extracted = if is_ro {
        None
    } else {
        match extract_command_value(payload) {
            CommandExtraction::Command(c) => Some(c),
            CommandExtraction::Absent | CommandExtraction::Malformed(_) => None,
        }
    };
    let stderr = find_string_field(payload, &["stderr", "error"]);
    let consecutive_failures =
        find_u32_field(payload, &["consecutive_failures", "consecutiveFailures"]).unwrap_or(0);

    let input = JitInput {
        file_path,
        content_or_diff,
        command: cmd_extracted.as_deref(),
        stderr,
        consecutive_failures,
    };

    let cards = interlinked_jit::match_cards(&input, &cfg.packs, &cfg.domains);
    let mut rendered = interlinked_jit::format_injection(&cards);
    let mut card_ids: Vec<String> = cards.iter().map(|c| c.id.to_string()).collect();

    if card_ids.len() < 2
        && let Some(code) = content_or_diff
    {
        append_reflexive_and_sec_post_tool(target, file_path, code, &mut rendered, &mut card_ids);
        crate::hooks_v22::append_domain_epoch_cards(file_path, code, &mut rendered, &mut card_ids);
    }

    let exit_code =
        find_value_field(payload, &["exit_code", "exitCode", "status"]).and_then(JsonValue::as_i64);
    if let Some(ts_note) = crate::hooks_v22::update_typestate_after_command(
        target,
        cmd_extracted.as_deref(),
        stderr,
        exit_code,
    ) {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push_str(&ts_note);
        card_ids.push("typestate-transition".to_string());
    }

    if card_ids.is_empty() && rendered.is_empty() {
        return (0, "{}".to_string());
    }

    record_receipt_locked(
        target,
        runtime,
        HookEvent::PostTool,
        "allow",
        &card_ids.join(","),
        None,
        &card_ids,
    );

    (0, format_context_json(runtime, &rendered))
}

fn append_reflexive_and_sec_post_tool(
    target: &Path,
    file_path: Option<&str>,
    code: &str,
    rendered: &mut String,
    card_ids: &mut Vec<String>,
) {
    let wm_path = target.join(JIT_WATERMARK_REL);
    let mut wm = std::fs::read_to_string(&wm_path)
        .ok()
        .and_then(|raw| WatermarkState::from_json_str(&raw).ok())
        .unwrap_or_default();

    let selected = select_reflexive_cards(file_path, code, &mut wm, &[]);
    let remaining = 2usize.saturating_sub(card_ids.len());
    let capped: Vec<_> = selected.into_iter().take(remaining).collect();

    if !capped.is_empty() {
        if target.join(".agents").is_dir() {
            ensure_git_exclude(target, JIT_WATERMARK_REL);
            let _ = atomic_write_lf(&wm_path, &wm.to_json().to_compact_string());
        }
        let block = format_reflexive_injection(&capped);
        if rendered.is_empty() {
            *rendered = block;
        } else {
            let tail = block.strip_prefix("[interlinked:jit]\n").unwrap_or(&block);
            rendered.push_str(tail);
        }
        for c in capped {
            card_ids.push(c.tag.to_string());
        }
    }

    let diags = analyze_live_edit(file_path.unwrap_or(""), code);
    if let Some(first) = diags.first() {
        if rendered.is_empty() {
            rendered.push_str("[interlinked:jit]\n");
        }
        rendered.push_str(&format!(
            "[H1:{} {}] line {}: {}\n",
            first.primitive, first.rule_id, first.line, first.message
        ));
        card_ids.push(format!("H1:{}", first.rule_id));
    }
}

fn handle_stop(
    target: &Path,
    runtime: RuntimeKind,
    cfg: &RepoConfig,
    payload: &JsonValue,
) -> (i32, String) {
    if is_continuation_active(payload) {
        return (0, stop_continue_false());
    }

    match cfg.stop_gate {
        StopGateMode::Off => {
            record_receipt_locked(
                target,
                runtime,
                HookEvent::Stop,
                "allow",
                "stop-gate:off",
                None,
                &[],
            );
            (0, stop_continue_false())
        }
        StopGateMode::Advisory => {
            record_receipt_locked(
                target,
                runtime,
                HookEvent::Stop,
                "allow",
                "stop-gate:advisory",
                None,
                &[],
            );
            (0, stop_with_receipt(runtime, target))
        }
        StopGateMode::Enforce => handle_enforced_stop(target, runtime, cfg),
    }
}

fn handle_enforced_stop(target: &Path, runtime: RuntimeKind, cfg: &RepoConfig) -> (i32, String) {
    let dirty_opt = interlinked_core::fs_walk::git_dirty_rel_paths(target);
    let mut report = match dirty_opt.clone() {
        Some(mut dirty) => {
            for &doc in STOP_GATE_CORE_DOCS {
                dirty.push(doc.to_string());
            }
            interlinked_mcp::verify::run_verify_filtered(target, cfg, Some(&dirty))
        }
        None => interlinked_mcp::verify::run_verify(target, cfg),
    };
    if let Some(ref dirty_paths) = dirty_opt {
        let h2_errs = crate::hooks_v22::collect_horizon2_stop_violations(target, dirty_paths);
        if !h2_errs.is_empty() {
            report.ok = false;
            report.errors.extend(h2_errs);
        }
    }
    if report.ok {
        record_receipt_locked(
            target,
            runtime,
            HookEvent::Stop,
            "allow",
            "stop-gate:enforce:ok",
            None,
            &[],
        );
        return (0, stop_continue_false());
    }

    let summary = report.errors.join("; ");
    record_receipt_locked(
        target,
        runtime,
        HookEvent::Stop,
        "deny",
        &summary,
        None,
        &[],
    );

    let mut root = BTreeMap::new();
    root.insert("continue".to_string(), JsonValue::Bool(true));
    root.insert("decision".to_string(), JsonValue::Str("block".to_string()));
    root.insert("reason".to_string(), JsonValue::Str(summary));
    root.insert(
        "errors".to_string(),
        JsonValue::Array(report.errors.into_iter().map(JsonValue::Str).collect()),
    );
    let exit_code = match runtime {
        RuntimeKind::Windsurf => 2,
        RuntimeKind::Antigravity
        | RuntimeKind::Claude
        | RuntimeKind::Cursor
        | RuntimeKind::Opencode
        | RuntimeKind::Gemini
        | RuntimeKind::Codex
        | RuntimeKind::Copilot => 0,
    };
    (exit_code, JsonValue::Object(root).to_compact_string())
}

fn format_context_json(runtime: RuntimeKind, text: &str) -> String {
    let mut root = BTreeMap::new();
    match runtime {
        RuntimeKind::Antigravity => {
            root.insert(
                "injectSteps".to_string(),
                JsonValue::Array(vec![JsonValue::Str(text.to_string())]),
            );
        }
        RuntimeKind::Claude | RuntimeKind::Gemini | RuntimeKind::Codex | RuntimeKind::Opencode => {
            root.insert(
                "additionalContext".to_string(),
                JsonValue::Str(text.to_string()),
            );
        }
        RuntimeKind::Cursor | RuntimeKind::Copilot | RuntimeKind::Windsurf => {
            root.insert(
                "systemMessage".to_string(),
                JsonValue::Str(text.to_string()),
            );
        }
    }
    JsonValue::Object(root).to_compact_string()
}

fn cursor_host_can_prompt_for_approval() -> bool {
    let conv = env::var("CURSOR_CONVERSATION_ID")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if conv.starts_with("bc-") {
        return false;
    }
    if env::var_os("CURSOR_AGENT_WORKER_ID").is_some()
        || env::var_os("CURSOR_WORKER_POOL_NAME").is_some()
    {
        return false;
    }
    true
}

fn cursor_hook_permission(decision: Decision, reason: &str) -> (&'static str, String) {
    if decision != Decision::Ask || cursor_host_can_prompt_for_approval() {
        return (decision_label(decision), reason.to_string());
    }
    let mut mapped = if reason.trim().is_empty() {
        "Command requires approval.".to_string()
    } else {
        reason.trim_end().to_string()
    };
    mapped.push_str(
        " This Cursor host cannot present an approval prompt, so the command was denied. Recovery: ask the user in chat, then run `interlinked autonomy allow --session \"<family>\"` for this checkout or `interlinked autonomy allow \"<family>\"` to persist repo policy.",
    );
    ("deny", mapped)
}

fn format_pre_tool_response(
    runtime: RuntimeKind,
    decision: Decision,
    level: AutonomyLevel,
    matched_rule: &str,
    reason: &str,
) -> (i32, String) {
    let dec_str = decision_label(decision);
    let mut root = BTreeMap::new();

    let exit_code = match runtime {
        RuntimeKind::Antigravity => {
            let mut overrides = BTreeMap::new();
            overrides.insert("decision".to_string(), JsonValue::Str(dec_str.to_string()));
            overrides.insert(
                "autonomyLevel".to_string(),
                JsonValue::Int(i64::from(level.as_u8())),
            );
            overrides.insert(
                "matchedRule".to_string(),
                JsonValue::Str(matched_rule.to_string()),
            );
            root.insert("decision".to_string(), JsonValue::Str(dec_str.to_string()));
            root.insert("reason".to_string(), JsonValue::Str(reason.to_string()));
            root.insert(
                "permissionOverrides".to_string(),
                JsonValue::Object(overrides),
            );
            0
        }
        RuntimeKind::Claude => {
            let mut hook_out = BTreeMap::new();
            hook_out.insert(
                "hookEventName".to_string(),
                JsonValue::Str("PreToolUse".to_string()),
            );
            hook_out.insert(
                "permissionDecision".to_string(),
                JsonValue::Str(dec_str.to_string()),
            );
            hook_out.insert(
                "permissionDecisionReason".to_string(),
                JsonValue::Str(reason.to_string()),
            );
            root.insert(
                "hookSpecificOutput".to_string(),
                JsonValue::Object(hook_out),
            );
            0
        }
        RuntimeKind::Cursor => {
            let (cursor_dec, cursor_reason) = cursor_hook_permission(decision, reason);
            root.insert(
                "permission".to_string(),
                JsonValue::Str(cursor_dec.to_string()),
            );
            root.insert(
                "user_message".to_string(),
                JsonValue::Str(cursor_reason.clone()),
            );
            root.insert("agent_message".to_string(), JsonValue::Str(cursor_reason));
            if cursor_dec == "deny" { 2 } else { 0 }
        }
        RuntimeKind::Copilot => {
            root.insert(
                "permissionDecision".to_string(),
                JsonValue::Str(dec_str.to_string()),
            );
            root.insert(
                "permissionDecisionReason".to_string(),
                JsonValue::Str(reason.to_string()),
            );
            0
        }
        RuntimeKind::Gemini | RuntimeKind::Codex | RuntimeKind::Opencode => {
            root.insert("decision".to_string(), JsonValue::Str(dec_str.to_string()));
            root.insert("reason".to_string(), JsonValue::Str(reason.to_string()));
            0
        }
        RuntimeKind::Windsurf => {
            root.insert("decision".to_string(), JsonValue::Str(dec_str.to_string()));
            root.insert("reason".to_string(), JsonValue::Str(reason.to_string()));
            match decision {
                Decision::Deny => 2,
                Decision::Allow | Decision::Ask => 0,
            }
        }
    };

    (exit_code, JsonValue::Object(root).to_compact_string())
}

fn decision_label(decision: Decision) -> &'static str {
    match decision {
        Decision::Allow => "allow",
        Decision::Ask => "ask",
        Decision::Deny => "deny",
    }
}

fn stop_continue_false() -> String {
    let mut root = BTreeMap::new();
    root.insert("continue".to_string(), JsonValue::Bool(false));
    JsonValue::Object(root).to_compact_string()
}

fn stop_with_receipt(runtime: RuntimeKind, target: &Path) -> String {
    let receipt = Receipt::load(target);
    let line = format!(
        "interlinked v{} · allow={} · ask={} · deny={} · checks={}",
        env!("CARGO_PKG_VERSION"),
        receipt.allow_count,
        receipt.ask_count,
        receipt.deny_count,
        receipt.tool_checks
    );
    let mut root = BTreeMap::new();
    root.insert("continue".to_string(), JsonValue::Bool(false));
    match runtime {
        RuntimeKind::Cursor | RuntimeKind::Copilot | RuntimeKind::Windsurf => {
            root.insert("systemMessage".to_string(), JsonValue::Str(line));
        }
        RuntimeKind::Claude | RuntimeKind::Gemini | RuntimeKind::Codex | RuntimeKind::Opencode => {
            root.insert("additionalContext".to_string(), JsonValue::Str(line));
        }
        RuntimeKind::Antigravity => {
            root.insert(
                "injectSteps".to_string(),
                JsonValue::Array(vec![JsonValue::Str(line)]),
            );
        }
    }
    JsonValue::Object(root).to_compact_string()
}

fn is_continuation_active(payload: &JsonValue) -> bool {
    for key in [
        "continuationActive",
        "continuation_active",
        "stop_hook_active",
    ] {
        if payload.get(key).and_then(JsonValue::as_bool) == Some(true) {
            return true;
        }
    }
    false
}

fn is_readonly_tool(tool_name: &str) -> bool {
    let lower = tool_name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "read"
            | "read_file"
            | "view_file"
            | "view_file_outline"
            | "view_code_item"
            | "glob"
            | "grep"
            | "grep_search"
            | "find_by_name"
            | "ls"
            | "list_dir"
            | "list_files"
            | "list_directory"
            | "search_files"
    )
}

fn is_shell_tool(tool_name: &str) -> bool {
    let lower = tool_name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "bash"
            | "sh"
            | "zsh"
            | "pwsh"
            | "powershell"
            | "cmd"
            | "shell"
            | "exec"
            | "execute"
            | "execute_command"
            | "terminal"
            | "run_command"
            | "run_terminal_cmd"
            | "run_in_terminal"
    )
}

fn is_unmapped_mutating_tool(tool_name: &str) -> bool {
    let lower = tool_name.to_ascii_lowercase();
    [
        "write", "edit", "delete", "remove", "apply", "patch", "create", "move",
    ]
    .iter()
    .any(|tok| lower.contains(tok))
}

fn find_value_field<'a>(payload: &'a JsonValue, keys: &[&str]) -> Option<&'a JsonValue> {
    for &key in keys {
        if let Some(v) = payload.get(key) {
            return Some(v);
        }
    }
    for &container in PAYLOAD_CONTAINERS {
        if let Some(sub) = payload.get(container) {
            for &key in keys {
                if let Some(v) = sub.get(key) {
                    return Some(v);
                }
            }
            if let Some(nested) = sub.get("args") {
                for &key in keys {
                    if let Some(v) = nested.get(key) {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

fn find_string_field<'a>(payload: &'a JsonValue, keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(s) = payload.get(key).and_then(JsonValue::as_str) {
            return Some(s);
        }
    }
    for &container in PAYLOAD_CONTAINERS {
        if let Some(sub) = payload.get(container) {
            for &key in keys {
                if let Some(s) = sub.get(key).and_then(JsonValue::as_str) {
                    return Some(s);
                }
            }
            if let Some(nested) = sub.get("args") {
                for &key in keys {
                    if let Some(s) = nested.get(key).and_then(JsonValue::as_str) {
                        return Some(s);
                    }
                }
            }
        }
    }
    None
}

fn find_u32_field(payload: &JsonValue, keys: &[&str]) -> Option<u32> {
    for &key in keys {
        if let Some(n) = payload
            .get(key)
            .and_then(JsonValue::as_i64)
            .and_then(|v| u32::try_from(v).ok())
        {
            return Some(n);
        }
    }
    for container in [
        "tool_input",
        "toolInput",
        "input",
        "tool_response",
        "result",
    ] {
        if let Some(sub) = payload.get(container) {
            for &key in keys {
                if let Some(n) = sub
                    .get(key)
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| u32::try_from(v).ok())
                {
                    return Some(n);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> Result<PathBuf, std::io::Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!(
            "interlinked_hooks_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn write_minimal_enforced_repo(root: &Path) -> Result<(), std::io::Error> {
        fs::create_dir_all(root.join(".agents"))?;
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join("AGENTS.md"), "# AGENTS\n\nLean hub.\n")?;
        fs::write(root.join(".agents/INDEX.md"), "# INDEX\n")?;
        fs::write(
            root.join(".agents/interlinked.toml"),
            "version = \"21.2.0\"\n\n[autonomy]\nlevel = 2\nstop_gate = \"enforce\"\n",
        )?;
        fs::write(
            root.join(".agents/fitness.json"),
            r#"{"schemaVersion":"1.0.0","bannedPatterns":[{"name":"no-marker","glob":"src/**/*.rs","pattern":"STOP_GATE_BAD_TOKEN"}]}"#,
        )?;
        Ok(())
    }

    #[test]
    fn enforced_stop_falls_back_to_full_verify_outside_git()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_temp_dir("non_git_stop")?;
        write_minimal_enforced_repo(&root)?;
        fs::write(root.join("src/lib.rs"), "pub fn STOP_GATE_BAD_TOKEN() {}\n")?;

        let (code, out) = run_hook(&root, RuntimeKind::Claude, HookEvent::Stop, "{}");
        let _ = fs::remove_dir_all(&root);
        assert_eq!(code, 0);
        assert!(out.contains("\"decision\":\"block\""), "out={out}");
        assert!(out.contains("no-marker"), "out={out}");
        Ok(())
    }

    #[test]
    fn enforced_stop_scopes_to_git_dirty_paths_in_worktree()
    -> Result<(), Box<dyn std::error::Error>> {
        let git_ok = Command::new("git")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !git_ok {
            return Ok(());
        }

        let root = unique_temp_dir("git_dirty_stop")?;
        write_minimal_enforced_repo(&root)?;
        fs::write(
            root.join("src/committed.rs"),
            "pub fn STOP_GATE_BAD_TOKEN() {}\n",
        )?;

        let run_git = |args: &[&str]| -> bool {
            Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };

        if !run_git(&["init", "-q"])
            || !run_git(&["config", "user.email", "test@example.com"])
            || !run_git(&["config", "user.name", "Test"])
            || !run_git(&["add", "."])
            || !run_git(&["commit", "-q", "-m", "init"])
        {
            let _ = fs::remove_dir_all(&root);
            return Ok(());
        }

        // Clean worktree: committed legacy file is skipped, governance docs pass.
        let (clean_code, clean_out) = run_hook(&root, RuntimeKind::Claude, HookEvent::Stop, "{}");
        assert_eq!(clean_code, 0);
        assert_eq!(clean_out, "{\"continue\":false}");

        // Dirty file with violation is caught immediately by diff-scoped stop gate.
        fs::write(
            root.join("src/dirty.rs"),
            "pub fn STOP_GATE_BAD_TOKEN() {}\n",
        )?;
        let (dirty_code, dirty_out) = run_hook(&root, RuntimeKind::Claude, HookEvent::Stop, "{}");
        let _ = fs::remove_dir_all(&root);
        assert_eq!(dirty_code, 0);
        assert!(
            dirty_out.contains("\"decision\":\"block\""),
            "out={dirty_out}"
        );
        assert!(dirty_out.contains("src/dirty.rs"), "out={dirty_out}");
        Ok(())
    }

    #[test]
    fn live_session_typestate_pre_tool_veto_and_post_tool_reflexive_sec_wiring()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_temp_dir("live_typestate_hook")?;
        write_minimal_enforced_repo(&root)?;

        let ts = SessionTypestate::new("sess-1", "lease-1", SessionPhase::AwaitingRed);
        ts.save_to_repo(&root)?;

        // PreTool: writing implementation file during AwaitingRed is vetoed
        let pre_impl = r#"{"tool_name":"Write","tool_input":{"file_path":"src/impl.rs","content":"pub fn x() {}"}}"#;
        let (_, impl_out) = run_hook(&root, RuntimeKind::Claude, HookEvent::PreTool, pre_impl);
        assert!(
            impl_out.contains("\"permissionDecision\":\"deny\""),
            "{impl_out}"
        );
        assert!(impl_out.contains("AwaitingRed"), "{impl_out}");

        // PreTool: writing test file during AwaitingRed is permitted
        let pre_test = r##"{"tool_name":"Write","tool_input":{"file_path":"tests/red_test.rs","content":"#[test] fn red() { assert_eq!(1, 2); }"}}"##;
        let (_, test_out) = run_hook(&root, RuntimeKind::Claude, HookEvent::PreTool, pre_test);
        assert!(
            test_out.contains("\"permissionDecision\":\"allow\""),
            "{test_out}"
        );

        // PostTool: Horizon-1 PQC diagnostic + reflexive JIT card injected
        let post_pqc = r#"{"tool_name":"Write","tool_input":{"file_path":"src/k.rs","content":"pub fn k() { let _ = RsaPrivateKey::new(&mut rng, 2048); }"}}"#;
        let (_, post_out) = run_hook(&root, RuntimeKind::Claude, HookEvent::PostTool, post_pqc);
        assert!(post_out.contains("JIT:PQC-CRYPTO"), "{post_out}");
        assert!(post_out.contains("pqc-classical-only-keygen"), "{post_out}");

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn extract_proposed_content_reads_replacement_and_refactor_lease_vetoes_violations()
    -> Result<(), Box<dyn std::error::Error>> {
        let rep_payload = parse_json(
            r#"{"tool_name":"Edit","tool_input":{"file_path":"fixtures/snap.txt","replacement":"expected=99\n"}}"#,
        )?;
        assert_eq!(
            extract_proposed_content(&rep_payload),
            Some("expected=99\n")
        );

        let root = unique_temp_dir("cyb02_refactor_lease")?;
        write_minimal_enforced_repo(&root)?;
        let mut ts = SessionTypestate::new("sess-2", "lease-2", SessionPhase::AwaitingGreen);
        ts.pin_test_digest("fixtures/snap.txt", "expected=7\n");
        ts.save_to_repo(&root)?;

        // Mutating pinned digest via `replacement` field is vetoed by PreTool hook
        let (_, denied) = run_hook(
            &root,
            RuntimeKind::Claude,
            HookEvent::PreTool,
            &rep_payload.to_compact_string(),
        );
        assert!(
            denied.contains("\"permissionDecision\":\"deny\""),
            "{denied}"
        );

        // Matching pinned digest via `replacement` field is permitted
        let ok_rep = r#"{"tool_name":"Edit","tool_input":{"file_path":"fixtures/snap.txt","replacement":"expected=7\n"}}"#;
        let (_, allowed) = run_hook(&root, RuntimeKind::Claude, HookEvent::PreTool, ok_rep);
        assert!(
            allowed.contains("\"permissionDecision\":\"allow\""),
            "{allowed}"
        );

        // RefactorLease guard vetoes non-test edit before characterization_green and mutated assertions
        let mut lease = interlinked_gates::refactor_bisimulation::RefactorLease::new();
        assert!(
            check_refactor_lease_edits(
                AutonomyLevel::L2Standard,
                &lease,
                &["src/lib.rs".to_string()],
                Some("pub fn f() {}"),
                &[],
            )
            .is_some()
        );
        lease.pin_test_file("tests/char_test.rs", "assert_eq!(f(), 1);\n");
        lease.mark_characterization_green();
        assert!(
            check_refactor_lease_edits(
                AutonomyLevel::L2Standard,
                &lease,
                &["tests/char_test.rs".to_string()],
                Some("assert_eq!(f(), 2);\n"),
                &[],
            )
            .is_some()
        );
        assert!(
            check_refactor_lease_edits(
                AutonomyLevel::L2Standard,
                &lease,
                &["tests/char_test.rs".to_string()],
                Some("assert_eq!(f(), 1);\nassert_eq!(f(), 1);\n"),
                &[],
            )
            .is_none()
        );

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
