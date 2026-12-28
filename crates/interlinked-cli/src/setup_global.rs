//! 1-time global machine hook & MCP registration (`interlinked setup-global`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::CoreError;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::util::{atomic_write_lf, canonicalize_confined, resolve_git_common_dir};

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
        .filter(|item| {
            let s = item.to_compact_string();
            !s.contains("interlinked hook")
                && !s.contains("interlinked.py")
                && !s.contains("interlinked-managed-hook")
        })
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

// ---------------------------------------------------------------------------
// Per-repository 9-runtime hook installer (`interlinked install-hooks`)
// ---------------------------------------------------------------------------

const ALL_REPO_AGENTS: &[&str] = &[
    "antigravity",
    "claude",
    "cursor",
    "opencode",
    "gemini",
    "codex",
    "copilot",
    "windsurf",
    "git",
];

pub(crate) fn expand_repo_agents(spec: &str) -> Result<Vec<&'static str>, String> {
    let mut out: Vec<&'static str> = Vec::new();
    for raw in spec.split(',') {
        let tok = raw.trim().to_ascii_lowercase();
        if tok.is_empty() {
            continue;
        }
        match tok.as_str() {
            "all" => {
                for &rt in ALL_REPO_AGENTS {
                    if !out.contains(&rt) {
                        out.push(rt);
                    }
                }
            }
            "agents" => {
                for &rt in ALL_REPO_AGENTS {
                    if rt != "git" && !out.contains(&rt) {
                        out.push(rt);
                    }
                }
            }
            "antigravity" => push_unique(&mut out, "antigravity"),
            "claude" => push_unique(&mut out, "claude"),
            "cursor" => push_unique(&mut out, "cursor"),
            "opencode" => push_unique(&mut out, "opencode"),
            "gemini" => push_unique(&mut out, "gemini"),
            "codex" => push_unique(&mut out, "codex"),
            "copilot" => push_unique(&mut out, "copilot"),
            "windsurf" => push_unique(&mut out, "windsurf"),
            "git" => push_unique(&mut out, "git"),
            other => {
                return Err(format!(
                    "unknown --agent '{other}' (expected antigravity|claude|cursor|opencode|gemini|codex|copilot|windsurf|git|agents|all or CSV)"
                ));
            }
        }
    }
    if out.is_empty() {
        return Err("missing --agent runtime selection".to_string());
    }
    Ok(out)
}

fn push_unique(vec: &mut Vec<&'static str>, val: &'static str) {
    if !vec.contains(&val) {
        vec.push(val);
    }
}

pub(crate) fn run_install_hooks(
    repo_root: &Path,
    agent_spec: &str,
    dry_run: bool,
    uninstall: bool,
) -> Result<Vec<SetupEntry>, CoreError> {
    let selected = expand_repo_agents(agent_spec).map_err(CoreError::MalformedConfig)?;
    let mut entries = Vec::new();

    for rt in selected {
        match rt {
            "antigravity" => {
                let p = canonicalize_confined(repo_root, Path::new(".agents/hooks.json"))?;
                if uninstall {
                    entries.push(uninstall_json_hooks("antigravity", &p, dry_run)?);
                } else {
                    entries.push(write_or_merge_json(
                        "antigravity",
                        &p,
                        build_antigravity_hooks(),
                        dry_run,
                    )?);
                }
            }
            "claude" => {
                let p = canonicalize_confined(repo_root, Path::new(".claude/settings.json"))?;
                if uninstall {
                    entries.push(uninstall_json_hooks("claude", &p, dry_run)?);
                } else {
                    let merged = merge_claude_settings(&p)?;
                    entries.push(write_or_merge_json("claude", &p, merged, dry_run)?);
                }
            }
            "cursor" => {
                let p = canonicalize_confined(repo_root, Path::new(".cursor/hooks.json"))?;
                if uninstall {
                    entries.push(uninstall_json_hooks("cursor", &p, dry_run)?);
                } else {
                    let merged = merge_cursor_hooks(&p)?;
                    entries.push(write_or_merge_json("cursor", &p, merged, dry_run)?);
                }
            }
            "opencode" => {
                let p = canonicalize_confined(
                    repo_root,
                    Path::new(".opencode/plugins/interlinked/index.js"),
                )?;
                if uninstall {
                    entries.push(remove_managed_file(
                        "opencode",
                        &p,
                        "interlinkedPlugin",
                        dry_run,
                    )?);
                } else {
                    entries.push(write_text_file(
                        "opencode",
                        &p,
                        &render_opencode_plugin(),
                        dry_run,
                    )?);
                }
            }
            "gemini" => {
                let p = canonicalize_confined(repo_root, Path::new(".gemini/settings.json"))?;
                if uninstall {
                    entries.push(uninstall_json_hooks("gemini", &p, dry_run)?);
                } else {
                    let merged = merge_gemini_settings(&p)?;
                    entries.push(write_or_merge_json("gemini", &p, merged, dry_run)?);
                }
            }
            "codex" => {
                let p = canonicalize_confined(repo_root, Path::new(".codex/hooks.json"))?;
                if uninstall {
                    entries.push(uninstall_json_hooks("codex", &p, dry_run)?);
                } else {
                    let merged = merge_simple_hooks(
                        &p,
                        "codex",
                        &[
                            ("SessionStart", "session-start"),
                            ("PreToolUse", "pre-tool"),
                            ("PostToolUse", "post-tool"),
                            ("Stop", "stop"),
                        ],
                    )?;
                    entries.push(write_or_merge_json("codex", &p, merged, dry_run)?);
                }
            }
            "copilot" => {
                let p =
                    canonicalize_confined(repo_root, Path::new(".github/hooks/interlinked.json"))?;
                if uninstall {
                    entries.push(uninstall_json_hooks("copilot", &p, dry_run)?);
                } else {
                    let merged = merge_simple_hooks(
                        &p,
                        "copilot",
                        &[
                            ("sessionStart", "session-start"),
                            ("preToolUse", "pre-tool"),
                            ("postToolUse", "post-tool"),
                            ("sessionEnd", "stop"),
                        ],
                    )?;
                    entries.push(write_or_merge_json("copilot", &p, merged, dry_run)?);
                }
            }
            "windsurf" => {
                let p = canonicalize_confined(repo_root, Path::new(".windsurf/hooks.json"))?;
                if uninstall {
                    entries.push(uninstall_json_hooks("windsurf", &p, dry_run)?);
                } else {
                    let merged = merge_simple_hooks(
                        &p,
                        "windsurf",
                        &[
                            ("pre_run_command", "pre-tool"),
                            ("pre_write_code", "pre-tool"),
                            ("post_write_code", "post-tool"),
                            ("post_agent_response", "stop"),
                        ],
                    )?;
                    entries.push(write_or_merge_json("windsurf", &p, merged, dry_run)?);
                }
            }
            "git" => {
                install_or_remove_git_hooks(repo_root, dry_run, uninstall, &mut entries)?;
            }
            _ => {}
        }
    }

    Ok(entries)
}

fn uninstall_json_hooks(
    runtime: &'static str,
    path: &Path,
    dry_run: bool,
) -> Result<SetupEntry, CoreError> {
    if !path.is_file() {
        return Ok(SetupEntry {
            runtime,
            path: path.to_path_buf(),
            status: "absent",
        });
    }
    let mut root = load_existing_object(path)?;
    let mut changed = root.remove("interlinked").is_some();
    if let Some(hooks_obj) = root.get("hooks").and_then(JsonValue::as_object) {
        let mut cleaned_hooks = BTreeMap::new();
        for (ev_key, val) in hooks_obj {
            if let Some(arr) = val.as_array() {
                let kept: Vec<JsonValue> = arr
                    .iter()
                    .filter(|item| {
                        let compact = item.to_compact_string();
                        !compact.contains("interlinked hook") && !compact.contains("interlinked.py")
                    })
                    .cloned()
                    .collect();
                if kept.len() != arr.len() {
                    changed = true;
                }
                if !kept.is_empty() {
                    cleaned_hooks.insert(ev_key.clone(), JsonValue::Array(kept));
                }
            } else {
                cleaned_hooks.insert(ev_key.clone(), val.clone());
            }
        }
        if cleaned_hooks.is_empty() {
            root.remove("hooks");
        } else {
            root.insert("hooks".to_string(), JsonValue::Object(cleaned_hooks));
        }
    }
    if !changed {
        return Ok(SetupEntry {
            runtime,
            path: path.to_path_buf(),
            status: "unchanged",
        });
    }
    let only_meta = root
        .keys()
        .all(|k| matches!(k.as_str(), "version" | "$schema"));
    if root.is_empty() || only_meta {
        if !dry_run {
            let _ = fs::remove_file(path);
        }
        return Ok(SetupEntry {
            runtime,
            path: path.to_path_buf(),
            status: if dry_run { "dry-run-remove" } else { "removed" },
        });
    }
    write_or_merge_json(runtime, path, JsonValue::Object(root), dry_run)
}

fn remove_managed_file(
    runtime: &'static str,
    path: &Path,
    marker: &str,
    dry_run: bool,
) -> Result<SetupEntry, CoreError> {
    if !path.is_file() {
        return Ok(SetupEntry {
            runtime,
            path: path.to_path_buf(),
            status: "absent",
        });
    }
    let content = fs::read_to_string(path).unwrap_or_default();
    if !content.contains(marker) {
        return Ok(SetupEntry {
            runtime,
            path: path.to_path_buf(),
            status: "skipped-custom",
        });
    }
    if !dry_run {
        let _ = fs::remove_file(path);
    }
    Ok(SetupEntry {
        runtime,
        path: path.to_path_buf(),
        status: if dry_run { "dry-run-remove" } else { "removed" },
    })
}

fn install_or_remove_git_hooks(
    repo_root: &Path,
    dry_run: bool,
    uninstall: bool,
    entries: &mut Vec<SetupEntry>,
) -> Result<(), CoreError> {
    let Some(common_git_dir) = resolve_git_common_dir(repo_root) else {
        entries.push(SetupEntry {
            runtime: "git",
            path: repo_root.join(".git/hooks"),
            status: "skipped-no-git",
        });
        return Ok(());
    };

    let git_hooks_dir = common_git_dir.join("hooks");
    if !dry_run && !uninstall {
        fs::create_dir_all(&git_hooks_dir)?;
    }

    let pre_commit_path = git_hooks_dir.join("pre-commit");
    let commit_msg_path = git_hooks_dir.join("commit-msg");

    let pre_commit_script = "\
#!/bin/sh
# interlinked:managed-git-hook
set -e
if command -v interlinked >/dev/null 2>&1; then
  interlinked guard --target . --staged
fi
";
    let commit_msg_script = "\
#!/bin/sh
# interlinked:managed-git-hook
set -e
if command -v interlinked >/dev/null 2>&1; then
  interlinked guard --target . --commit-msg \"$1\"
fi
";

    for (label, path, script) in [
        ("git-pre-commit", &pre_commit_path, pre_commit_script),
        ("git-commit-msg", &commit_msg_path, commit_msg_script),
    ] {
        if uninstall {
            entries.push(remove_managed_file(
                label,
                path,
                "interlinked:managed-git-hook",
                dry_run,
            )?);
        } else {
            let entry = write_text_file(label, path, script, dry_run)?;
            #[cfg(unix)]
            if !dry_run && path.is_file() {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = fs::metadata(path) {
                    let mut perms = meta.permissions();
                    perms.set_mode(0o755);
                    let _ = fs::set_permissions(path, perms);
                }
            }
            entries.push(entry);
        }
    }
    Ok(())
}
