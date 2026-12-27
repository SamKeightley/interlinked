//! 1-time global machine hook & MCP registration (`interlinked setup-global`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::CoreError;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::util::atomic_write_lf;

#[derive(Debug, Clone)]
pub(crate) struct SetupEntry {
    pub(crate) runtime: &'static str,
    pub(crate) path: PathBuf,
    pub(crate) status: &'static str,
}

impl SetupEntry {
    pub(crate) fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "runtime".to_string(),
            JsonValue::Str(self.runtime.to_string()),
        );
        m.insert(
            "path".to_string(),
            JsonValue::Str(self.path.to_string_lossy().replace('\\', "/")),
        );
        m.insert(
            "status".to_string(),
            JsonValue::Str(self.status.to_string()),
        );
        JsonValue::Object(m)
    }
}

pub(crate) fn run_setup_global(home: &Path, dry_run: bool) -> Result<Vec<SetupEntry>, CoreError> {
    let mut entries = Vec::new();

    // 1. Antigravity hooks + MCP
    let agy_hooks_path = home.join(".gemini/antigravity/hooks/interlinked.json");
    let agy_hooks = build_antigravity_hooks();
    entries.push(write_or_merge_json(
        "antigravity-hooks",
        &agy_hooks_path,
        agy_hooks,
        dry_run,
    )?);

    let agy_mcp_path = home.join(".gemini/antigravity/mcp_interlinked.json");
    let agy_mcp = build_mcp_config();
    entries.push(write_or_merge_json(
        "antigravity-mcp",
        &agy_mcp_path,
        agy_mcp,
        dry_run,
    )?);

    // 2. Claude Code (.claude/settings.json - non-destructive merge)
    let claude_path = home.join(".claude/settings.json");
    let claude_merged = merge_claude_settings(&claude_path)?;
    entries.push(write_or_merge_json(
        "claude",
        &claude_path,
        claude_merged,
        dry_run,
    )?);

    // 3. Cursor (.cursor/hooks.json with version: 1)
    let cursor_path = home.join(".cursor/hooks.json");
    let cursor_merged = merge_cursor_hooks(&cursor_path)?;
    entries.push(write_or_merge_json(
        "cursor",
        &cursor_path,
        cursor_merged,
        dry_run,
    )?);

    // 4. Gemini CLI (.gemini/settings.json - non-destructive merge)
    let gemini_path = home.join(".gemini/settings.json");
    let gemini_merged = merge_gemini_settings(&gemini_path)?;
    entries.push(write_or_merge_json(
        "gemini",
        &gemini_path,
        gemini_merged,
        dry_run,
    )?);

    // 5. Codex CLI (.codex/hooks.json)
    let codex_path = home.join(".codex/hooks.json");
    let codex_merged = merge_simple_hooks(
        &codex_path,
        "codex",
        &[
            ("SessionStart", "session-start"),
            ("PreToolUse", "pre-tool"),
            ("PostToolUse", "post-tool"),
            ("Stop", "stop"),
        ],
    )?;
    entries.push(write_or_merge_json(
        "codex",
        &codex_path,
        codex_merged,
        dry_run,
    )?);

    // 6. OpenCode (.config/opencode/plugins/interlinked/index.js)
    let opencode_path = home.join(".config/opencode/plugins/interlinked/index.js");
    let opencode_js = render_opencode_plugin();
    entries.push(write_text_file(
        "opencode",
        &opencode_path,
        &opencode_js,
        dry_run,
    )?);

    // 7. Windsurf (.codeium/windsurf/hooks.json)
    let windsurf_path = home.join(".codeium/windsurf/hooks.json");
    let windsurf_merged = merge_simple_hooks(
        &windsurf_path,
        "windsurf",
        &[
            ("pre_run_command", "pre-tool"),
            ("pre_write_code", "pre-tool"),
            ("post_write_code", "post-tool"),
            ("post_agent_response", "stop"),
        ],
    )?;
    entries.push(write_or_merge_json(
        "windsurf",
        &windsurf_path,
        windsurf_merged,
        dry_run,
    )?);

    Ok(entries)
}

fn load_existing_object(path: &Path) -> Result<BTreeMap<String, JsonValue>, CoreError> {
    if !path.is_file() {
        return Ok(BTreeMap::new());
    }
    let raw = fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let parsed = parse_json(&raw)?;
    match parsed {
        JsonValue::Object(map) => Ok(map),
        _ => Err(CoreError::MalformedConfig(format!(
            "existing global config {} is not a JSON object",
            path.display()
        ))),
    }
}

fn write_or_merge_json(
    runtime: &'static str,
    path: &Path,
    value: JsonValue,
    dry_run: bool,
) -> Result<SetupEntry, CoreError> {
    let text = value.to_pretty_string();
    write_text_file(runtime, path, &text, dry_run)
}

fn write_text_file(
    runtime: &'static str,
    path: &Path,
    content: &str,
    dry_run: bool,
) -> Result<SetupEntry, CoreError> {
    let normalized = content.replace("\r\n", "\n");
    let status = if path.is_file() {
        let same = fs::read_to_string(path)
            .ok()
            .is_some_and(|existing| existing.replace("\r\n", "\n") == normalized);
        if same {
            "unchanged"
        } else if dry_run {
            "dry-run-update"
        } else {
            atomic_write_lf(path, &normalized)?;
            "updated"
        }
    } else if dry_run {
        "dry-run-create"
    } else {
        atomic_write_lf(path, &normalized)?;
        "created"
    };

    Ok(SetupEntry {
        runtime,
        path: path.to_path_buf(),
        status,
    })
}

fn hook_command(runtime: &str, event: &str) -> String {
    format!("interlinked hook --runtime {runtime} --event {event}")
}

fn build_antigravity_hooks() -> JsonValue {
    let mut hooks = BTreeMap::new();
    for (name, ev) in [
        ("SessionStart", "session-start"),
        ("PreToolUse", "pre-tool"),
        ("PostToolUse", "post-tool"),
        ("Stop", "stop"),
    ] {
        let mut entry = BTreeMap::new();
        entry.insert(
            "command".to_string(),
            JsonValue::Str(hook_command("antigravity", ev)),
        );
        hooks.insert(
            name.to_string(),
            JsonValue::Array(vec![JsonValue::Object(entry)]),
        );
    }

    let mut root = BTreeMap::new();
    root.insert("version".to_string(), JsonValue::Int(1));
    root.insert("hooks".to_string(), JsonValue::Object(hooks));
    JsonValue::Object(root)
}

fn build_mcp_config() -> JsonValue {
    let mut server = BTreeMap::new();
    server.insert(
        "command".to_string(),
        JsonValue::Str("interlinked".to_string()),
    );
    server.insert(
        "args".to_string(),
        JsonValue::Array(vec![JsonValue::Str("mcp".to_string())]),
    );

    let mut servers = BTreeMap::new();
    servers.insert("interlinked".to_string(), JsonValue::Object(server));

    let mut root = BTreeMap::new();
    root.insert("mcpServers".to_string(), JsonValue::Object(servers));
    JsonValue::Object(root)
}

fn merge_claude_settings(path: &Path) -> Result<JsonValue, CoreError> {
    let mut root = load_existing_object(path)?;
    let mut hooks = root
        .get("hooks")
        .and_then(JsonValue::as_object)
        .cloned()
        .unwrap_or_default();

    for (event_key, ev) in [
        ("SessionStart", "session-start"),
        ("PreToolUse", "pre-tool"),
        ("PostToolUse", "post-tool"),
        ("Stop", "stop"),
    ] {
        let cmd = hook_command("claude", ev);
        let mut hook_item = BTreeMap::new();
        hook_item.insert("type".to_string(), JsonValue::Str("command".to_string()));
        hook_item.insert("command".to_string(), JsonValue::Str(cmd));

        let mut wrapper = BTreeMap::new();
        wrapper.insert("matcher".to_string(), JsonValue::Str("*".to_string()));
        wrapper.insert(
            "hooks".to_string(),
            JsonValue::Array(vec![JsonValue::Object(hook_item)]),
        );

        let existing = hooks
            .get(event_key)
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default();
        let merged = upsert_interlinked_entry(existing, JsonValue::Object(wrapper));
        hooks.insert(event_key.to_string(), JsonValue::Array(merged));
    }

    root.insert("hooks".to_string(), JsonValue::Object(hooks));
    Ok(JsonValue::Object(root))
}

fn merge_cursor_hooks(path: &Path) -> Result<JsonValue, CoreError> {
    let mut root = load_existing_object(path)?;
    root.insert("version".to_string(), JsonValue::Int(1));

    let mut hooks = root
        .get("hooks")
        .and_then(JsonValue::as_object)
        .cloned()
        .unwrap_or_default();

    for (event_key, ev) in [
        ("sessionStart", "session-start"),
        ("beforeShellExecution", "pre-tool"),
        ("afterFileEdit", "post-tool"),
        ("stop", "stop"),
    ] {
        let mut entry = BTreeMap::new();
        entry.insert(
            "command".to_string(),
            JsonValue::Str(hook_command("cursor", ev)),
        );
        let existing = hooks
            .get(event_key)
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default();
        let merged = upsert_interlinked_entry(existing, JsonValue::Object(entry));
        hooks.insert(event_key.to_string(), JsonValue::Array(merged));
    }

    root.insert("hooks".to_string(), JsonValue::Object(hooks));
    Ok(JsonValue::Object(root))
}

fn merge_gemini_settings(path: &Path) -> Result<JsonValue, CoreError> {
    let mut root = load_existing_object(path)?;

    let mut hooks = root
        .get("hooks")
        .and_then(JsonValue::as_object)
        .cloned()
        .unwrap_or_default();

    for (event_key, ev) in [
        ("SessionStart", "session-start"),
        ("BeforeTool", "pre-tool"),
        ("AfterTool", "post-tool"),
        ("SessionEnd", "stop"),
    ] {
        let mut entry = BTreeMap::new();
        entry.insert(
            "command".to_string(),
            JsonValue::Str(hook_command("gemini", ev)),
        );
        let existing = hooks
            .get(event_key)
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default();
        let merged = upsert_interlinked_entry(existing, JsonValue::Object(entry));
        hooks.insert(event_key.to_string(), JsonValue::Array(merged));
    }
    root.insert("hooks".to_string(), JsonValue::Object(hooks));

    let mut mcp_servers = root
        .get("mcpServers")
        .and_then(JsonValue::as_object)
        .cloned()
        .unwrap_or_default();
    let mut server = BTreeMap::new();
    server.insert(
        "command".to_string(),
        JsonValue::Str("interlinked".to_string()),
    );
    server.insert(
        "args".to_string(),
        JsonValue::Array(vec![JsonValue::Str("mcp".to_string())]),
    );
    mcp_servers.insert("interlinked".to_string(), JsonValue::Object(server));
    root.insert("mcpServers".to_string(), JsonValue::Object(mcp_servers));

    Ok(JsonValue::Object(root))
}

fn merge_simple_hooks(
    path: &Path,
    runtime: &str,
    events: &[(&str, &str)],
) -> Result<JsonValue, CoreError> {
    let mut root = load_existing_object(path)?;
    let mut hooks = root
        .get("hooks")
        .and_then(JsonValue::as_object)
        .cloned()
        .unwrap_or_default();

    for &(event_key, ev) in events {
        let mut entry = BTreeMap::new();
        entry.insert(
            "command".to_string(),
            JsonValue::Str(hook_command(runtime, ev)),
        );
        let existing = hooks
            .get(event_key)
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default();
        let merged = upsert_interlinked_entry(existing, JsonValue::Object(entry));
        hooks.insert(event_key.to_string(), JsonValue::Array(merged));
    }

    root.insert("hooks".to_string(), JsonValue::Object(hooks));
    Ok(JsonValue::Object(root))
}

fn upsert_interlinked_entry(existing: Vec<JsonValue>, replacement: JsonValue) -> Vec<JsonValue> {
    let mut out: Vec<JsonValue> = existing
        .into_iter()
        .filter(|item| !item.to_compact_string().contains("interlinked hook"))
        .collect();
    out.push(replacement);
    out
}

fn render_opencode_plugin() -> String {
    "\
// Generated by interlinked setup-global — OpenCode lifecycle hook bridge
import { execFileSync } from \"node:child_process\";

function invokeInterlinked(event, payload) {
  try {
    const raw = execFileSync(
      \"interlinked\",
      [\"hook\", \"--runtime\", \"opencode\", \"--event\", event],
      {
        input: JSON.stringify(payload ?? {}),
        encoding: \"utf8\",
        stdio: [\"pipe\", \"pipe\", \"ignore\"],
      },
    );
    return raw.trim() ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

export default function interlinkedPlugin() {
  return {
    name: \"interlinked\",
    \"session.created\": (payload) => invokeInterlinked(\"session-start\", payload),
    \"tool.execute.before\": (payload) => invokeInterlinked(\"pre-tool\", payload),
    \"tool.execute.after\": (payload) => invokeInterlinked(\"post-tool\", payload),
    \"session.idle\": (payload) => invokeInterlinked(\"stop\", payload),
  };
}
"
    .to_string()
}
