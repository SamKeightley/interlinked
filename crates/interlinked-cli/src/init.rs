//! Repository bootstrap (`interlinked init`): hub + catalog contract, native policy TOML.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::config::{AutonomyLevel, RepoConfig, SandboxMode};
use interlinked_core::json::JsonValue;
use interlinked_core::registry::Registry;
use interlinked_core::util::{atomic_write_lf, canonicalize_confined};
use interlinked_gates::{GateWriteStatus, GeneratedGate, compile_gates};

#[derive(Debug, Clone)]
pub(crate) struct InitOptions {
    pub(crate) packs: Option<Vec<String>>,
    pub(crate) domains: Vec<String>,
    pub(crate) level: Option<AutonomyLevel>,
    pub(crate) sandbox: Option<SandboxMode>,
    pub(crate) compile_gates: bool,
    pub(crate) force: bool,
    pub(crate) stealth: bool,
    pub(crate) emit_agents: bool,
    pub(crate) emit_commands: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct InitReport {
    pub(crate) config: RepoConfig,
    pub(crate) detected_packs: Vec<String>,
    pub(crate) agents_status: &'static str,
    pub(crate) gates: Vec<GeneratedGate>,
    pub(crate) stealth: bool,
    pub(crate) emit_agents: bool,
    pub(crate) emit_commands: bool,
}

impl InitReport {
    pub(crate) fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(true));
        root.insert(
            "version".to_string(),
            JsonValue::Str(self.config.version.clone()),
        );
        root.insert(
            "packs".to_string(),
            JsonValue::Array(
                self.config
                    .packs
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        root.insert(
            "detectedPacks".to_string(),
            JsonValue::Array(
                self.detected_packs
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        root.insert(
            "domains".to_string(),
            JsonValue::Array(
                self.config
                    .domains
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        root.insert(
            "level".to_string(),
            JsonValue::Int(i64::from(self.config.level.as_u8())),
        );
        root.insert(
            "profile".to_string(),
            JsonValue::Str(self.config.level.profile_name().to_string()),
        );
        root.insert(
            "sandbox".to_string(),
            JsonValue::Str(self.config.sandbox.as_str().to_string()),
        );
        root.insert(
            "agentsMd".to_string(),
            JsonValue::Str(self.agents_status.to_string()),
        );
        root.insert("stealth".to_string(), JsonValue::Bool(self.stealth));
        root.insert("emitAgents".to_string(), JsonValue::Bool(self.emit_agents));
        root.insert(
            "emitCommands".to_string(),
            JsonValue::Bool(self.emit_commands),
        );
        let gates_json: Vec<JsonValue> = self
            .gates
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
        root.insert("gates".to_string(), JsonValue::Array(gates_json));
        JsonValue::Object(root)
    }
}

pub(crate) fn gate_status_label(status: GateWriteStatus) -> &'static str {
    match status {
        GateWriteStatus::Created => "created",
        GateWriteStatus::Unchanged => "unchanged",
        GateWriteStatus::SkippedExists => "skipped-exists",
        GateWriteStatus::Overwritten => "overwritten",
        GateWriteStatus::DryRunCreate => "dry-run-create",
        GateWriteStatus::DryRunOverwrite => "dry-run-overwrite",
    }
}

pub(crate) fn detect_packs(repo_root: &Path) -> Vec<String> {
    match crate::detect::load_manifest() {
        Ok(manifest) => crate::detect::detect_packs(repo_root, &manifest),
        Err(_) => Vec::new(),
    }
}

pub(crate) fn run_init(repo_root: &Path, opts: &InitOptions) -> Result<InitReport, CoreError> {
    let detected_packs = detect_packs(repo_root);
    let existing = RepoConfig::load_opt(repo_root).ok().flatten();
    let mut cfg = existing.unwrap_or_default();

    cfg.version = interlinked_core::VERSION.to_string();
    cfg.packs = match &opts.packs {
        Some(explicit) => explicit.clone(),
        None if !detected_packs.is_empty() => detected_packs.clone(),
        None => cfg.packs,
    };
    if !opts.domains.is_empty() {
        cfg.domains = opts.domains.clone();
    } else if cfg.domains.is_empty()
        && let Ok(manifest) = crate::detect::load_manifest()
    {
        let scan = crate::detect::scan_repo(repo_root);
        cfg.domains = crate::detect::detect_domains(&manifest, &scan, &cfg.packs);
    }
    if let Some(level) = opts.level {
        cfg.level = level;
    }
    if let Some(sandbox) = opts.sandbox {
        cfg.sandbox = sandbox;
    }

    cfg.save(repo_root)?;

    let agents_path = canonicalize_confined(repo_root, Path::new("AGENTS.md"))?;
    let existed_before = agents_path.is_file();
    let agents_status = if existed_before && !opts.force {
        "preserved"
    } else {
        let project_name = repo_root
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("project");
        let content = render_agents_md(project_name, &cfg);
        atomic_write_lf(&agents_path, &content)?;
        if existed_before { "written" } else { "created" }
    };

    install_catalog(repo_root, &cfg, opts.force)?;
    if opts.emit_agents {
        emit_claude_agents(repo_root, opts.force)?;
    }
    if opts.emit_commands {
        emit_claude_commands(repo_root, opts.force)?;
    }
    if opts.stealth {
        apply_stealth_git_exclude(repo_root)?;
    }
    crate::catalog::write_lockfile(repo_root, &cfg.packs, &cfg.domains, None)?;

    let gates = if opts.compile_gates {
        compile_gates(repo_root, &cfg, false, opts.force)?
    } else {
        Vec::new()
    };

    Ok(InitReport {
        config: cfg,
        detected_packs,
        agents_status,
        gates,
        stealth: opts.stealth,
        emit_agents: opts.emit_agents,
        emit_commands: opts.emit_commands,
    })
}

fn apply_stealth_git_exclude(repo_root: &Path) -> Result<(), CoreError> {
    let dot_git = repo_root.join(".git");
    let git_dir = if dot_git.is_file() {
        let raw = fs::read_to_string(&dot_git).unwrap_or_default();
        if let Some(rest) = raw.trim().strip_prefix("gitdir:") {
            let p = Path::new(rest.trim());
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                repo_root.join(p)
            }
        } else {
            dot_git
        }
    } else {
        dot_git
    };

    let info_dir = git_dir.join("info");
    if !info_dir.is_dir() {
        return Ok(());
    }

    let exclude_path = info_dir.join("exclude");
    let current = fs::read_to_string(&exclude_path).unwrap_or_default();
    let mut updated = current.replace("\r\n", "\n").replace('\r', "\n");
    let mut changed = false;

    for entry in ["AGENTS.md", ".agents/", ".claude/"] {
        if !updated.lines().any(|line| line.trim() == entry) {
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str(entry);
            updated.push('\n');
            changed = true;
        }
    }

    if changed {
        atomic_write_lf(&exclude_path, &updated)?;
    }
    Ok(())
}

fn emit_claude_agents(repo_root: &Path, force: bool) -> Result<(), CoreError> {
    let roles: &[(&str, &str)] = &[
        (
            ".claude/agents/interlinked-explorer.md",
            "---\n\
             name: interlinked-explorer\n\
             description: Read-only blast-radius and codebase scout mapping structure and impact before edits.\n\
             tools: Read, Grep, Glob, Bash\n\
             ---\n\n\
             Operate strictly read-only; never create, edit, or delete files.\n\
             Follow `AGENTS.md` and `.agents/skills/orient-codebase/SKILL.md`.\n\
             Run `interlinked map --target .` and `interlinked impact --target . --files <csv>`.\n\
             Return affected files, public contracts, and targeted tests concisely.\n",
        ),
        (
            ".claude/agents/interlinked-worker.md",
            "---\n\
             name: interlinked-worker\n\
             description: Disjoint file-lease implementation worker executing scoped slices under backpressure.\n\
             tools: Read, Edit, Write, MultiEdit, Grep, Glob, Bash\n\
             ---\n\n\
             Edit strictly inside your assigned file-lease globs; never touch `AGENTS.md`, `.agents/`, or sibling shards.\n\
             Follow `AGENTS.md`, `.agents/INDEX.md`, and `.agents/skills/agent-orchestration/SKILL.md`.\n\
             Run targeted tests via `interlinked run --target . -- <test_cmd>`.\n\
             Record completion via `interlinked tasks done --id <id> --target .` and report modified files and evidence.\n",
        ),
        (
            ".claude/agents/interlinked-verifier.md",
            "---\n\
             name: interlinked-verifier\n\
             description: Fresh-context Two-Stage Gatekeeper verifier auditing spec compliance and quality read-only.\n\
             tools: Read, Grep, Glob, Bash\n\
             ---\n\n\
             Never edit source files; audit with zero builder confirmation bias.\n\
             Follow `.agents/skills/agent-orchestration/SKILL.md` and `.agents/skills/convergent-audit/SKILL.md`.\n\
             Stage 1: verify each requirement binary PASS/FAIL against diff and tests.\n\
             Stage 2: audit security/architecture and run `interlinked orchestrate verify --target .`.\n",
        ),
    ];

    for &(rel, body) in roles {
        let dest = canonicalize_confined(repo_root, Path::new(rel))?;
        if !dest.is_file() || force {
            atomic_write_lf(&dest, body)?;
        }
    }
    Ok(())
}

fn emit_claude_commands(repo_root: &Path, force: bool) -> Result<(), CoreError> {
    let specs: &[(&str, &str, &str, &str)] = &[
        (
            "orchestrate",
            "agent-orchestration",
            "orchestrate plan --target . --goal \"<goal>\" --write-tasks",
            "Plan disjoint multi-agent worker shards, task leases, and blind verifier gate.",
        ),
        (
            "doctor",
            "audit-context",
            "doctor --target .",
            "Run unified 0-100 harness health dashboard and prioritized remediations.",
        ),
        (
            "ship",
            "git-pr-workflow",
            "pr-check --target .",
            "Evaluate PR scope isolation, LOC budget, and Draft PR readiness.",
        ),
        (
            "audit",
            "convergent-audit",
            "verify --target .",
            "Run bounded convergent security, architecture, and fitness audit.",
        ),
        (
            "spec",
            "spec-feature",
            "impact --target . --files <csv>",
            "Author lean Given/When/Then acceptance spec and map blast radius.",
        ),
        (
            "gc",
            "garbage-collect",
            "doctor --target .",
            "Sweep stale assurance SHAs, expired retire-when tags, and context entropy.",
        ),
        (
            "handoff",
            "session-handoff",
            "tasks list --target .",
            "Write concise gitignored .agents/handoff.md before switching sessions or agents.",
        ),
    ];

    for &(cmd_name, skill_name, cli_args, desc) in specs {
        let rel = format!(".claude/commands/{cmd_name}.md");
        let dest = canonicalize_confined(repo_root, Path::new(&rel))?;
        if !dest.is_file() || force {
            let body = format!(
                "---\ndescription: {desc}\n---\n\n\
                 Read and follow `.agents/skills/{skill_name}/SKILL.md` for `$ARGUMENTS`.\n\
                 Run `interlinked {cli_args}` for deterministic checks.\n\
                 Do not duplicate rules here; `AGENTS.md` and `.agents/` are authoritative.\n"
            );
            atomic_write_lf(&dest, &body)?;
        }
    }
    Ok(())
}

const TBD_CMD: &str = "TBD — populate after first module/test is added";

fn infer_commands(packs: &[String]) -> (&'static str, &'static str, &'static str, &'static str) {
    let primary = packs.first().map(String::as_str).unwrap_or("");
    match primary {
        "rust" => (
            "cargo fetch",
            "cargo test -- <test_name>",
            "cargo test --workspace",
            "cargo clippy --workspace --all-targets -- -D warnings",
        ),
        "python" => (
            "python -m pip install -e .",
            "pytest -q <path/to/test_file.py>",
            "pytest",
            "ruff check .",
        ),
        "typescript-node" => (
            "npm ci",
            "npm test -- <test_file>",
            "npm test",
            "npm run lint",
        ),
        "go" => (
            "go mod download",
            "go test -run <TestName> ./...",
            "go test ./...",
            "go vet ./...",
        ),
        "c-cpp" => (
            "cmake -S . -B build",
            "ctest --test-dir build -R <test_name>",
            "ctest --test-dir build --output-on-failure",
            "cmake --build build",
        ),
        _ => (TBD_CMD, TBD_CMD, TBD_CMD, TBD_CMD),
    }
}

fn render_agents_md(project_name: &str, cfg: &RepoConfig) -> String {
    let registry = Registry::open_default();
    let template = registry
        .get_file("templates/core/AGENTS.md")
        .unwrap_or_else(|| "# {{PROJECT_NAME}}\n\n> {{PROJECT_SUMMARY}}\n".to_string());
    let (install, single_test, full_test, lint_cmd) = infer_commands(&cfg.packs);
    let stack = if cfg.packs.is_empty() {
        "General / Polyglot".to_string()
    } else {
        cfg.packs.join(", ")
    };
    let landmines = if cfg.packs.is_empty() {
        "- Project test/lint commands are TBD; populate `AGENTS.md` Commands after the first module lands."
    } else {
        "- None recorded yet."
    };
    let replacements = [
        ("{{PROJECT_NAME}}", project_name.to_string()),
        (
            "{{PROJECT_SUMMARY}}",
            "Repository governed by interlinked engineering baseline.".to_string(),
        ),
        ("{{TECH_STACK}}", stack),
        ("{{CMD_INSTALL}}", install.to_string()),
        ("{{CMD_DEV}}", TBD_CMD.to_string()),
        ("{{CMD_TEST_SINGLE}}", single_test.to_string()),
        ("{{CMD_TEST_AFFECTED}}", full_test.to_string()),
        ("{{CMD_TEST}}", full_test.to_string()),
        ("{{CMD_LINT}}", lint_cmd.to_string()),
        ("{{CMD_TYPECHECK}}", TBD_CMD.to_string()),
        ("{{CMD_BUILD}}", TBD_CMD.to_string()),
        (
            "{{CANONICAL_EXAMPLE_ROWS}}",
            "| Core Module | `src/` (populate as first module lands) |".to_string(),
        ),
        (
            "{{LEGACY_QUARANTINE}}",
            "None (greenfield / no quarantined legacy directories).".to_string(),
        ),
        ("{{KNOWN_LANDMINES}}", landmines.to_string()),
    ];
    let mut out = template;
    for (token, value) in replacements {
        out = out.replace(token, &value);
    }
    out
}

fn copy_registry_file(
    registry: &Registry,
    repo_root: &Path,
    source: &str,
    target_rel: &str,
    force: bool,
) -> Result<(), CoreError> {
    let dest = canonicalize_confined(repo_root, Path::new(target_rel))?;
    if dest.is_file() && !force {
        return Ok(());
    }
    let Some(content) = registry.get_file(source) else {
        return Err(CoreError::NotFound(source.to_string()));
    };
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    atomic_write_lf(&dest, &content)?;
    Ok(())
}

pub(crate) fn install_catalog(
    repo_root: &Path,
    cfg: &RepoConfig,
    force: bool,
) -> Result<(), CoreError> {
    let registry = Registry::open_default();
    let manifest = registry.manifest_json()?;
    if let Some(core) = manifest.get("core").and_then(JsonValue::as_array) {
        for item in core {
            let source = item.get("source").and_then(JsonValue::as_str).unwrap_or("");
            let target = item.get("target").and_then(JsonValue::as_str).unwrap_or("");
            if source.is_empty() || target.is_empty() || target == "AGENTS.md" {
                continue;
            }
            copy_registry_file(&registry, repo_root, source, target, force)?;
        }
    }

    let mut index_extra = String::new();
    for (section, ids) in [("packs", &cfg.packs), ("domains", &cfg.domains)] {
        let Some(entries) = manifest.get(section).and_then(JsonValue::as_array) else {
            continue;
        };
        for id in ids {
            let Some(entry) = entries
                .iter()
                .find(|e| e.get("id").and_then(JsonValue::as_str) == Some(id.as_str()))
            else {
                continue;
            };
            let Some(pack_manifest) = entry.get("manifest").and_then(JsonValue::as_str) else {
                continue;
            };
            let Some(pack_raw) = registry.get_file(pack_manifest) else {
                continue;
            };
            let pack = interlinked_core::json::parse_json(&pack_raw)?;
            if let Some(files) = pack.get("files").and_then(JsonValue::as_array) {
                for file in files {
                    let source = file.get("source").and_then(JsonValue::as_str).unwrap_or("");
                    let target = file.get("target").and_then(JsonValue::as_str).unwrap_or("");
                    if source.is_empty() || target.is_empty() {
                        continue;
                    }
                    let source_path = if registry.get_file(source).is_some() {
                        source.to_string()
                    } else {
                        let parent = Path::new(pack_manifest)
                            .parent()
                            .map(|p| p.to_string_lossy().replace('\\', "/"))
                            .unwrap_or_default();
                        format!("{parent}/{source}")
                    };
                    copy_registry_file(&registry, repo_root, &source_path, target, force)?;
                }
            }
            if let Some(lines) = pack.get("indexEntries").and_then(JsonValue::as_array) {
                for line in lines {
                    if let Some(text) = line.as_str() {
                        index_extra.push_str(text);
                        index_extra.push('\n');
                    }
                }
            }
        }
    }

    if !index_extra.is_empty() {
        let index_path = repo_root.join(".agents/INDEX.md");
        if let Ok(mut index) = fs::read_to_string(&index_path)
            && !index.contains(&index_extra)
        {
            if !index.ends_with('\n') {
                index.push('\n');
            }
            index.push_str(&index_extra);
            atomic_write_lf(&index_path, &index)?;
        }
    }

    for shim_id in ["claude", "cursor", "copilot"] {
        let Some(shims) = manifest.get("shims").and_then(JsonValue::as_array) else {
            break;
        };
        if let Some(shim) = shims
            .iter()
            .find(|s| s.get("id").and_then(JsonValue::as_str) == Some(shim_id))
        {
            let source = shim.get("source").and_then(JsonValue::as_str).unwrap_or("");
            let target = shim.get("target").and_then(JsonValue::as_str).unwrap_or("");
            if !source.is_empty() && !target.is_empty() {
                copy_registry_file(&registry, repo_root, source, target, force)?;
            }
        }
    }
    Ok(())
}
