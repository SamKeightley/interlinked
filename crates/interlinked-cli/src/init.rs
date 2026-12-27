//! Repository bootstrap (`interlinked init`): hub + catalog contract, native policy TOML.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::config::{AutonomyLevel, RepoConfig, SandboxMode};
use interlinked_core::json::JsonValue;
use interlinked_core::registry::Registry;
use interlinked_core::util::atomic_write_lf;
use interlinked_gates::{GateWriteStatus, GeneratedGate, compile_gates};

#[derive(Debug, Clone)]
pub(crate) struct InitOptions {
    pub(crate) packs: Option<Vec<String>>,
    pub(crate) domains: Vec<String>,
    pub(crate) level: Option<AutonomyLevel>,
    pub(crate) sandbox: Option<SandboxMode>,
    pub(crate) compile_gates: bool,
    pub(crate) force: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct InitReport {
    pub(crate) config: RepoConfig,
    pub(crate) detected_packs: Vec<String>,
    pub(crate) agents_status: &'static str,
    pub(crate) gates: Vec<GeneratedGate>,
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
    let mut packs = Vec::new();
    if repo_root.join("Cargo.toml").is_file() {
        packs.push("rust".to_string());
    }
    if repo_root.join("pyproject.toml").is_file() || repo_root.join("requirements.txt").is_file() {
        packs.push("python".to_string());
    }
    if repo_root.join("package.json").is_file() || repo_root.join("tsconfig.json").is_file() {
        packs.push("typescript-node".to_string());
    }
    if repo_root.join("go.mod").is_file() {
        packs.push("go".to_string());
    }
    if repo_root.join("CMakeLists.txt").is_file() {
        packs.push("c-cpp".to_string());
    }
    packs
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
    }
    if let Some(level) = opts.level {
        cfg.level = level;
    }
    if let Some(sandbox) = opts.sandbox {
        cfg.sandbox = sandbox;
    }

    cfg.save(repo_root)?;

    let agents_path = repo_root.join("AGENTS.md");
    let agents_status = if agents_path.is_file() && !opts.force {
        "preserved"
    } else {
        let project_name = repo_root
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("project");
        let content = render_agents_md(project_name, &cfg);
        atomic_write_lf(&agents_path, &content)?;
        if agents_path.is_file() && opts.force {
            "written"
        } else {
            "created"
        }
    };

    install_catalog(repo_root, &cfg, opts.force)?;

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
    })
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
    let dest = repo_root.join(target_rel);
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

fn install_catalog(repo_root: &Path, cfg: &RepoConfig, force: bool) -> Result<(), CoreError> {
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
