//! Ultra-fast 8-runtime lifecycle hook engine for `interlinked` v20.

use std::collections::BTreeMap;
use std::env;
use std::path::Path;

use interlinked_core::config::{AutonomyLevel, RepoConfig, SandboxMode, StopGateMode};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::receipt::Receipt;
use interlinked_jit::JitInput;
use interlinked_policy::Decision;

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

    let cfg = match RepoConfig::load_opt(target) {
        Ok(Some(c)) => c,
        Ok(None) => {
            // Non-interlinked repository: zero-touch no-op, write NO files or receipts.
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

fn handle_malformed_config(
    runtime: RuntimeKind,
    event: HookEvent,
    cleaned_stdin: &str,
    reason: &str,
) -> (i32, String) {
    match event {
        HookEvent::PreTool => format_pre_tool_response(
            runtime,
            Decision::Deny,
            AutonomyLevel::L0Supervised,
            "malformed-config",
            reason,
        ),
        HookEvent::SessionStart => (0, format_context_json(runtime, reason)),
        HookEvent::PostTool => (0, "{}".to_string()),
        HookEvent::Stop => {
            if let Ok(val) = parse_json(cleaned_stdin)
                && is_continuation_active(&val)
            {
                return (0, stop_continue_false());
            }
            (0, stop_continue_false())
        }
    }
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

    let mut receipt = Receipt::load(target);
    receipt.record_event(
        runtime.as_str(),
        HookEvent::SessionStart.as_str(),
        "allow",
        &header,
        &[],
    );
    let _ = receipt.save(target);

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

fn handle_pre_tool(
    target: &Path,
    runtime: RuntimeKind,
    cfg: &RepoConfig,
    payload: &JsonValue,
) -> (i32, String) {
    let cmd = find_string_field(payload, &["command", "cmd", "CommandLine", "command_line"]);
    let file_path = find_string_field(
        payload,
        &[
            "file_path",
            "filePath",
            "path",
            "Path",
            "target_file",
            "targetFile",
            "TargetFile",
        ],
    );
    let tool_name = find_string_field(payload, &["tool_name", "toolName", "tool", "name"]);

    let (decision, level, matched_rule, reason, detail) = if let Some(command) = cmd
        && !command.trim().is_empty()
    {
        let eval = interlinked_policy::evaluate_command(cfg, command);
        (
            eval.decision,
            eval.level,
            eval.matched_rule,
            eval.reason,
            command.to_string(),
        )
    } else if let Some(path) = file_path
        && !path.trim().is_empty()
    {
        let eval = interlinked_policy::evaluate_edit(cfg, path);
        (
            eval.decision,
            eval.level,
            eval.matched_rule,
            eval.reason,
            format!("edit:{path}"),
        )
    } else if let Some(tname) = tool_name
        && cfg.level.as_u8() <= 2
        && is_unmapped_mutating_tool(tname)
    {
        (
            Decision::Ask,
            cfg.level,
            "unmapped-mutating-tool".to_string(),
            format!(
                "[interlinked:autonomy L{}] Unmapped mutating tool '{tname}' requires approval.",
                cfg.level.as_u8()
            ),
            format!("tool:{tname}"),
        )
    } else {
        (
            Decision::Allow,
            cfg.level,
            "non-command-tool".to_string(),
            "Non-command/non-edit tool call allowed.".to_string(),
            "tool".to_string(),
        )
    };

    let mut receipt = Receipt::load(target);
    receipt.record_event(
        runtime.as_str(),
        HookEvent::PreTool.as_str(),
        decision.as_str(),
        &detail,
        &[],
    );
    let hit = receipt.rule_hits.entry(matched_rule.clone()).or_insert(0);
    *hit = hit.saturating_add(1);
    let _ = receipt.save(target);

    format_pre_tool_response(runtime, decision, level, &matched_rule, &reason)
}

fn handle_post_tool(
    target: &Path,
    runtime: RuntimeKind,
    cfg: &RepoConfig,
    payload: &JsonValue,
) -> (i32, String) {
    if !cfg.jit_enabled {
        return (0, "{}".to_string());
    }

    let file_path = find_string_field(
        payload,
        &["file_path", "filePath", "path", "target_file", "targetFile"],
    );
    let content_or_diff = find_string_field(
        payload,
        &[
            "content",
            "diff",
            "patch",
            "new_string",
            "newString",
            "code",
        ],
    );
    let command = find_string_field(payload, &["command", "cmd"]);
    let stderr = find_string_field(payload, &["stderr", "error"]);
    let consecutive_failures =
        find_u32_field(payload, &["consecutive_failures", "consecutiveFailures"]).unwrap_or(0);

    let input = JitInput {
        file_path,
        content_or_diff,
        command,
        stderr,
        consecutive_failures,
    };

    let cards = interlinked_jit::match_cards(&input, &cfg.packs, &cfg.domains);
    if cards.is_empty() {
        return (0, "{}".to_string());
    }

    let rendered = interlinked_jit::format_injection(&cards);
    let card_ids: Vec<String> = cards.iter().map(|c| c.id.to_string()).collect();

    let mut receipt = Receipt::load(target);
    receipt.record_event(
        runtime.as_str(),
        HookEvent::PostTool.as_str(),
        "allow",
        &card_ids.join(","),
        &card_ids,
    );
    let _ = receipt.save(target);

    (0, format_context_json(runtime, &rendered))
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

    let mut receipt = Receipt::load(target);
    match cfg.stop_gate {
        StopGateMode::Off => {
            receipt.record_event(
                runtime.as_str(),
                HookEvent::Stop.as_str(),
                "allow",
                "stop-gate:off",
                &[],
            );
            let _ = receipt.save(target);
            (0, stop_continue_false())
        }
        StopGateMode::Advisory => {
            receipt.record_event(
                runtime.as_str(),
                HookEvent::Stop.as_str(),
                "allow",
                "stop-gate:advisory",
                &[],
            );
            let _ = receipt.save(target);
            (0, stop_continue_false())
        }
        StopGateMode::Enforce => {
            let report = interlinked_mcp::verify::run_verify(target, cfg);
            if report.ok {
                receipt.record_event(
                    runtime.as_str(),
                    HookEvent::Stop.as_str(),
                    "allow",
                    "stop-gate:enforce:ok",
                    &[],
                );
                let _ = receipt.save(target);
                (0, stop_continue_false())
            } else {
                let summary = report.errors.join("; ");
                receipt.record_event(
                    runtime.as_str(),
                    HookEvent::Stop.as_str(),
                    "deny",
                    &summary,
                    &[],
                );
                let _ = receipt.save(target);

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
        }
    }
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
        " This Cursor host cannot present an approval prompt, so the command was denied. Allow the command family with `interlinked autonomy allow \"<family>\"` if it should run unattended.",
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

fn is_unmapped_mutating_tool(tool_name: &str) -> bool {
    let lower = tool_name.to_ascii_lowercase();
    [
        "write", "edit", "delete", "remove", "apply", "patch", "create", "move",
    ]
    .iter()
    .any(|tok| lower.contains(tok))
}

fn find_string_field<'a>(payload: &'a JsonValue, keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(s) = payload.get(key).and_then(JsonValue::as_str) {
            return Some(s);
        }
    }
    for container in [
        "toolCall",
        "args",
        "tool_input",
        "toolInput",
        "input",
        "tool_info",
        "tool_response",
        "toolResponse",
        "result",
    ] {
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
