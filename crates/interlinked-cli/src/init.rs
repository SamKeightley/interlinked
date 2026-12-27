//! Thin 2-file repository bootstrap (`interlinked init`, < 5 KB total).

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::config::{AutonomyLevel, RepoConfig, SandboxMode};
use interlinked_core::json::JsonValue;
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

fn infer_commands(packs: &[String]) -> (&'static str, &'static str, &'static str) {
    let primary = packs.first().map(String::as_str).unwrap_or("");
    match primary {
        "rust" => (
            "cargo test -- <test_name>",
            "cargo test --workspace",
            "cargo clippy --workspace --all-targets -- -D warnings",
        ),
        "python" => ("pytest -q <path/to/test_file.py>", "pytest", "ruff check ."),
        "typescript-node" => ("npm test -- <test_file>", "npm test", "npm run lint"),
        "go" => (
            "go test -run <TestName> ./...",
            "go test ./...",
            "go vet ./...",
        ),
        "c-cpp" => (
            "ctest --test-dir build -R <test_name>",
            "ctest --test-dir build --output-on-failure",
            "cmake --build build",
        ),
        _ => (
            "interlinked verify",
            "interlinked doctor",
            "interlinked verify",
        ),
    }
}

fn render_agents_md(project_name: &str, cfg: &RepoConfig) -> String {
    let (single_test, full_test, lint_cmd) = infer_commands(&cfg.packs);
    let packs_line = if cfg.packs.is_empty() {
        "general".to_string()
    } else {
        cfg.packs.join(", ")
    };
    let domains_line = if cfg.domains.is_empty() {
        "none".to_string()
    } else {
        cfg.domains.join(", ")
    };

    format!(
        "\
# AGENTS.md ({project_name})

Repository harness managed by `interlinked` v{version}.
Configuration lives in [.agents/interlinked.toml](./.agents/interlinked.toml).

## Project Snapshot
- **Stack packs:** {packs_line}
- **Domain packs:** {domains_line}
- **Autonomy:** L{level} (`{profile}`) | **Sandbox:** `{sandbox}`

## Verification Commands
- **Single test:** `{single_test}`
- **Full suite:** `{full_test}`
- **Lint / check:** `{lint_cmd}`
- **Harness check:** `interlinked doctor` and `interlinked verify`

## Working Agreements
1. **Scale rigor to risk:** Make minimal, surgical edits for small fixes; write a concise plan before multi-file refactors.
2. **Verify before reporting done:** Run the narrowest relevant test first, then the full suite and linter when code changes.
3. **Respect autonomy & safety boundaries:** Never bypass hooks (`--no-verify`), never run destructive commands, and treat control-plane files (`.agents/`, `.git/hooks/`) as protected.
4. **Stay lean:** Keep this `AGENTS.md` strictly under {max_lines} lines. Fetch detailed stack/domain rules on demand via `interlinked mcp` (`interlinked_get_rule`).
5. **Track complex work:** Use `interlinked map`, `interlinked impact`, and `interlinked tasks` for multi-file discovery and coordinated changes.
",
        version = cfg.version,
        level = cfg.level.as_u8(),
        profile = cfg.level.profile_name(),
        sandbox = cfg.sandbox.as_str(),
        max_lines = cfg.max_agent_lines,
    )
}
