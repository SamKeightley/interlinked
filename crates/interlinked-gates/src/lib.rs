#![forbid(unsafe_code)]
//! Native gate compiler, Curry-Howard `SessionTypestate`, `RefactorPure` bisimulation,
//! Stage-3 `.ast` gate VM, and PQC / Audio-Haptic hazard gates for `interlinked`.
//!
//! Compiles deterministic repository quality-gate configuration files
//! (`.gitattributes`, `clippy.toml`, `deny.toml`, `pyproject.toml`, `.editorconfig`)
//! from a [`RepoConfig`] without clobbering user-customized files unless forced, and
//! executes zero-token deterministic typestate and AST hazard enforcement.

pub mod ast_vm;
pub mod audio_haptics;
pub mod crypto_pqc;
pub mod refactor_bisimulation;
pub mod typestate;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::config::RepoConfig;
use interlinked_core::json::JsonValue;
use interlinked_core::util::{atomic_write_lf, canonicalize_confined};

pub use ast_vm::{AstGateOutcome, AstGateRule, AstPredicate, MAX_PREDICATES, evaluate_ast_gate};
pub use audio_haptics::scan_multisensory_hazards;
pub use crypto_pqc::scan_pqc_hazards;
pub use refactor_bisimulation::{
    FOUR_SLICE_ADVISORY_CHAIN, RefactorLease, STACKED_SLICE_LOC_CEILING, STACKED_SLICE_MIN_MODULES,
    hash_assertion_lines, verify_stop_gate,
};
pub use typestate::{
    AntiVibeMatrix, DEFAULT_DOOM_STRIKE_LIMIT, DEFAULT_MIN_DIVERGE_CANDIDATES,
    MIN_BISECTION_HYPOTHESIS_LINES, STATE_REL_PATH, SessionPhase, SessionTypestate,
    is_doc_or_agents_path, is_test_path, matches_test_path_or_globs, normalize_rel_path,
};

/// Severity tier for deterministic static gate findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GateSeverity {
    Medium,
    High,
    Critical,
}

impl GateSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Structured diagnostic finding emitted by PQC and multisensory static gates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateFinding {
    pub rule_id: String,
    pub primitive_code: u16,
    pub severity: GateSeverity,
    pub file: String,
    pub line: usize,
    pub message: String,
}

impl GateFinding {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("ruleId".to_string(), JsonValue::Str(self.rule_id.clone()));
        map.insert(
            "primitiveCode".to_string(),
            JsonValue::Str(format!("0x{:04x}", self.primitive_code)),
        );
        map.insert(
            "severity".to_string(),
            JsonValue::Str(self.severity.as_str().to_string()),
        );
        map.insert("file".to_string(), JsonValue::Str(self.file.clone()));
        map.insert(
            "line".to_string(),
            JsonValue::Int(i64::try_from(self.line).unwrap_or(0)),
        );
        map.insert("message".to_string(), JsonValue::Str(self.message.clone()));
        JsonValue::Object(map)
    }
}

const DETERMINISTIC_DOMAINS: &[&str] = &["crypto-and-protocols", "parsers-compilers-and-provers"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateKind {
    GitAttributes,
    RustClippyToml,
    RustDenyToml,
    PythonPyproject,
    TsEslintNotes,
}

impl GateKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GitAttributes => "gitattributes",
            Self::RustClippyToml => "rust-clippy-toml",
            Self::RustDenyToml => "rust-deny-toml",
            Self::PythonPyproject => "python-pyproject",
            Self::TsEslintNotes => "ts-eslint-notes",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateWriteStatus {
    Created,
    Unchanged,
    SkippedExists,
    Overwritten,
    DryRunCreate,
    DryRunOverwrite,
}

impl GateWriteStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Unchanged => "unchanged",
            Self::SkippedExists => "skipped-exists",
            Self::Overwritten => "overwritten",
            Self::DryRunCreate => "dry-run-create",
            Self::DryRunOverwrite => "dry-run-overwrite",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedGate {
    pub kind: GateKind,
    pub rel_path: String,
    pub content: String,
    pub status: GateWriteStatus,
}

/// Plans all quality-gate files to emit for `cfg` as `(kind, rel_path, content)` tuples.
pub fn plan_gates(cfg: &RepoConfig) -> Vec<(GateKind, String, String)> {
    let mut gates = Vec::new();

    gates.push((
        GateKind::GitAttributes,
        ".gitattributes".to_string(),
        render_gitattributes(),
    ));

    if has_pack(cfg, "rust") {
        let deterministic = has_any_domain(cfg, DETERMINISTIC_DOMAINS);
        gates.push((
            GateKind::RustClippyToml,
            "clippy.toml".to_string(),
            render_rust_clippy_toml(deterministic),
        ));
        gates.push((
            GateKind::RustDenyToml,
            "deny.toml".to_string(),
            render_rust_deny_toml(),
        ));
    }

    if has_pack(cfg, "python") {
        gates.push((
            GateKind::PythonPyproject,
            "pyproject.toml".to_string(),
            render_python_pyproject(),
        ));
    }

    if has_pack(cfg, "typescript-node") {
        gates.push((
            GateKind::TsEslintNotes,
            ".editorconfig".to_string(),
            render_ts_editorconfig(),
        ));
    }

    gates
}

/// Compiles and writes (or dry-runs) all planned quality-gate files inside `repo_root`.
///
/// - Confines every target path to `repo_root` via [`canonicalize_confined`].
/// - Writes atomically with LF line endings via [`atomic_write_lf`].
/// - Reports [`GateWriteStatus::Unchanged`] when an existing file already matches
///   LF-normalized content.
/// - Preserves user-modified files ([`GateWriteStatus::SkippedExists`]) unless
///   `force` is `true`.
pub fn compile_gates(
    repo_root: &Path,
    cfg: &RepoConfig,
    dry_run: bool,
    force: bool,
) -> Result<Vec<GeneratedGate>, CoreError> {
    let planned = plan_gates(cfg);
    let mut results = Vec::with_capacity(planned.len());

    for (kind, rel_path, content) in planned {
        let dest = canonicalize_confined(repo_root, Path::new(&rel_path))?;
        let normalized_new = normalize_lf(&content);

        let status = if dest.exists() {
            let existing_bytes = fs::read(&dest)?;
            let is_identical = String::from_utf8(existing_bytes)
                .ok()
                .is_some_and(|existing| normalize_lf(&existing) == normalized_new);

            if is_identical {
                GateWriteStatus::Unchanged
            } else if !force {
                GateWriteStatus::SkippedExists
            } else if dry_run {
                GateWriteStatus::DryRunOverwrite
            } else {
                atomic_write_lf(&dest, &normalized_new)?;
                GateWriteStatus::Overwritten
            }
        } else if dry_run {
            GateWriteStatus::DryRunCreate
        } else {
            atomic_write_lf(&dest, &normalized_new)?;
            GateWriteStatus::Created
        };

        results.push(GeneratedGate {
            kind,
            rel_path,
            content: normalized_new,
            status,
        });
    }

    Ok(results)
}

fn has_pack(cfg: &RepoConfig, target: &str) -> bool {
    cfg.packs
        .iter()
        .any(|pack| pack.trim().eq_ignore_ascii_case(target))
}

fn has_any_domain(cfg: &RepoConfig, targets: &[&str]) -> bool {
    cfg.domains.iter().any(|domain| {
        let trimmed = domain.trim();
        targets.iter().any(|t| trimmed.eq_ignore_ascii_case(t))
    })
}

fn normalize_lf(input: &str) -> String {
    input.replace("\r\n", "\n").replace('\r', "")
}

fn render_gitattributes() -> String {
    "\
# Generated by interlinked-gates — enforce LF endings and protect binary assets
* text=auto eol=lf

*.png binary
*.jpg binary
*.jpeg binary
*.webp binary
*.ico binary
*.wasm binary
*.pdf binary
*.ttf binary
*.woff2 binary
"
    .to_string()
}

fn render_rust_clippy_toml(deterministic_collections: bool) -> String {
    let mut out = String::from(
        "\
# Generated by interlinked-gates — Rust Clippy guardrails
allow-unwrap-in-tests = true
allow-expect-in-tests = true
allow-panic-in-tests = true
cognitive-complexity-threshold = 20
",
    );

    if deterministic_collections {
        out.push_str(
            "\n\
# Deterministic iteration enforced for crypto/protocol/parser/compiler domains
disallowed-types = [
    { path = \"std::collections::HashMap\", reason = \"Non-deterministic iteration order; use BTreeMap for deterministic behavior\", replacement = \"std::collections::BTreeMap\" },
    { path = \"std::collections::HashSet\", reason = \"Non-deterministic iteration order; use BTreeSet for deterministic behavior\", replacement = \"std::collections::BTreeSet\" },
]
",
        );
    }

    out
}

fn render_rust_deny_toml() -> String {
    "\
# Generated by interlinked-gates — cargo-deny license & supply-chain policy
# Only permissive SPDX licenses are allowed; copyleft licenses are implicitly denied.

[advisories]
version = 2
ignore = []

[licenses]
version = 2
allow = [
    \"Apache-2.0\",
    \"MIT\",
    \"BSD-2-Clause\",
    \"BSD-3-Clause\",
    \"ISC\",
    \"Unicode-3.0\",
    \"Zlib\",
]
confidence-threshold = 0.8

[bans]
multiple-versions = \"warn\"
wildcards = \"deny\"
allow-wildcard-paths = true
highlight = \"all\"

[sources]
unknown-registry = \"deny\"
unknown-git = \"deny\"
allow-registry = [\"https://github.com/rust-lang/crates.io-index\"]
allow-git = []
"
    .to_string()
}

fn render_python_pyproject() -> String {
    "\
# Generated by interlinked-gates — Python Ruff & Mypy quality gates

[tool.ruff]
target-version = \"py310\"
line-length = 120

[tool.ruff.lint]
select = [\"E\", \"F\", \"W\", \"S\", \"B\", \"UP\", \"C90\"]

[tool.ruff.lint.mccabe]
max-complexity = 15

[tool.ruff.lint.per-file-ignores]
\"tests/**/*.py\" = [\"S101\"]
\"test_*.py\" = [\"S101\"]
\"*_test.py\" = [\"S101\"]

[tool.mypy]
strict = true
warn_unused_ignores = true
"
    .to_string()
}

fn render_ts_editorconfig() -> String {
    "\
# Generated by interlinked-gates — TypeScript/Node formatting baseline
root = true

[*]
charset = utf-8
end_of_line = lf
insert_final_newline = true
trim_trailing_whitespace = true

[*.{ts,tsx,mts,cts,js,jsx,mjs,cjs,json,jsonc,yml,yaml}]
indent_style = space
indent_size = 2
"
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-gates-test-{label}-{}-{id}",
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

    #[test]
    fn enum_as_str_values_are_stable() {
        assert_eq!(GateKind::GitAttributes.as_str(), "gitattributes");
        assert_eq!(GateKind::RustClippyToml.as_str(), "rust-clippy-toml");
        assert_eq!(GateKind::RustDenyToml.as_str(), "rust-deny-toml");
        assert_eq!(GateKind::PythonPyproject.as_str(), "python-pyproject");
        assert_eq!(GateKind::TsEslintNotes.as_str(), "ts-eslint-notes");

        assert_eq!(GateWriteStatus::Created.as_str(), "created");
        assert_eq!(GateWriteStatus::Unchanged.as_str(), "unchanged");
        assert_eq!(GateWriteStatus::SkippedExists.as_str(), "skipped-exists");
        assert_eq!(GateWriteStatus::Overwritten.as_str(), "overwritten");
        assert_eq!(GateWriteStatus::DryRunCreate.as_str(), "dry-run-create");
        assert_eq!(
            GateWriteStatus::DryRunOverwrite.as_str(),
            "dry-run-overwrite"
        );
    }

    #[test]
    fn default_config_plans_only_gitattributes() {
        let cfg = RepoConfig::default();
        let planned = plan_gates(&cfg);
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].0, GateKind::GitAttributes);
        assert_eq!(planned[0].1, ".gitattributes");

        let body = &planned[0].2;
        assert!(body.contains("* text=auto eol=lf"));
        for ext in [
            "*.png binary",
            "*.jpg binary",
            "*.jpeg binary",
            "*.webp binary",
            "*.ico binary",
            "*.wasm binary",
            "*.pdf binary",
            "*.ttf binary",
            "*.woff2 binary",
        ] {
            assert!(body.contains(ext), "missing binary rule: {ext}");
        }
    }

    #[test]
    fn rust_pack_without_deterministic_domain_omits_disallowed_types() {
        let cfg = RepoConfig {
            packs: vec!["rust".to_string()],
            ..RepoConfig::default()
        };
        let planned = plan_gates(&cfg);
        assert_eq!(planned.len(), 3);

        let clippy = planned
            .iter()
            .find(|(k, _, _)| *k == GateKind::RustClippyToml)
            .unwrap();
        assert_eq!(clippy.1, "clippy.toml");
        assert!(clippy.2.contains("allow-unwrap-in-tests = true"));
        assert!(clippy.2.contains("allow-expect-in-tests = true"));
        assert!(clippy.2.contains("allow-panic-in-tests = true"));
        assert!(clippy.2.contains("cognitive-complexity-threshold = 20"));
        assert!(!clippy.2.contains("disallowed-types"));
        assert!(!clippy.2.contains("HashMap"));

        let deny = planned
            .iter()
            .find(|(k, _, _)| *k == GateKind::RustDenyToml)
            .unwrap();
        assert_eq!(deny.1, "deny.toml");
        for lic in [
            "Apache-2.0",
            "MIT",
            "BSD-2-Clause",
            "BSD-3-Clause",
            "ISC",
            "Unicode-3.0",
            "Zlib",
        ] {
            assert!(deny.2.contains(lic), "missing SPDX license: {lic}");
        }
        assert!(deny.2.contains("multiple-versions = \"warn\""));
        assert!(deny.2.contains("wildcards = \"deny\""));
        assert!(deny.2.contains("allow-wildcard-paths = true"));
        assert!(deny.2.contains("unknown-registry = \"deny\""));
        assert!(deny.2.contains("unknown-git = \"deny\""));
        assert!(!deny.2.contains("\"GPL"));
        assert!(!deny.2.contains("\"AGPL"));
    }

    #[test]
    fn rust_crypto_and_parser_domains_ban_hashmap_and_hashset() {
        for domain in ["crypto-and-protocols", "parsers-compilers-and-provers"] {
            let cfg = RepoConfig {
                packs: vec!["rust".to_string()],
                domains: vec![domain.to_string()],
                ..RepoConfig::default()
            };
            let planned = plan_gates(&cfg);
            let clippy = planned
                .iter()
                .find(|(k, _, _)| *k == GateKind::RustClippyToml)
                .unwrap();

            assert!(clippy.2.contains("disallowed-types"), "domain {domain}");
            assert!(clippy.2.contains("std::collections::HashMap"));
            assert!(
                clippy
                    .2
                    .contains("replacement = \"std::collections::BTreeMap\"")
            );
            assert!(clippy.2.contains("std::collections::HashSet"));
            assert!(
                clippy
                    .2
                    .contains("replacement = \"std::collections::BTreeSet\"")
            );
        }
    }

    #[test]
    fn python_pack_generates_ruff_and_mypy_pyproject() {
        let cfg = RepoConfig {
            packs: vec!["python".to_string()],
            ..RepoConfig::default()
        };
        let planned = plan_gates(&cfg);
        assert_eq!(planned.len(), 2);

        let py = planned
            .iter()
            .find(|(k, _, _)| *k == GateKind::PythonPyproject)
            .unwrap();
        assert_eq!(py.1, "pyproject.toml");
        assert!(py.2.contains("[tool.ruff]"));
        assert!(py.2.contains("target-version = \"py310\""));
        assert!(py.2.contains("line-length = 120"));
        assert!(py.2.contains("select = [\"E\", \"F\", \"W\", \"S\", \"B\", \"UP\", \"C90\"]"));
        assert!(py.2.contains("max-complexity = 15"));
        assert!(py.2.contains("per-file-ignores"));
        assert!(py.2.contains("[tool.mypy]"));
        assert!(py.2.contains("strict = true"));
        assert!(py.2.contains("warn_unused_ignores = true"));
    }

    #[test]
    fn typescript_node_pack_generates_editorconfig() {
        let cfg = RepoConfig {
            packs: vec!["typescript-node".to_string()],
            ..RepoConfig::default()
        };
        let planned = plan_gates(&cfg);
        assert_eq!(planned.len(), 2);

        let ts = planned
            .iter()
            .find(|(k, _, _)| *k == GateKind::TsEslintNotes)
            .unwrap();
        assert_eq!(ts.1, ".editorconfig");
        assert!(ts.2.contains("charset = utf-8"));
        assert!(ts.2.contains("end_of_line = lf"));
        assert!(ts.2.contains("indent_style = space"));
        assert!(ts.2.contains("indent_size = 2"));
        assert!(ts.2.contains("ts"));
        assert!(ts.2.contains("js"));
        assert!(ts.2.contains("json"));
        assert!(ts.2.contains("yaml"));
    }

    #[test]
    fn dry_run_writes_nothing_and_reports_dry_run_create() {
        let dir = TempDir::new("dry-run");
        let cfg = RepoConfig {
            packs: vec![
                "rust".to_string(),
                "python".to_string(),
                "typescript-node".to_string(),
            ],
            domains: vec!["crypto-and-protocols".to_string()],
            ..RepoConfig::default()
        };

        let results = compile_gates(dir.path(), &cfg, true, false).unwrap();
        assert_eq!(results.len(), 5);
        for gate in &results {
            assert_eq!(gate.status, GateWriteStatus::DryRunCreate);
            assert!(
                !dir.path().join(&gate.rel_path).exists(),
                "dry run must not create {}",
                gate.rel_path
            );
        }
    }

    #[test]
    fn compile_is_idempotent_including_crlf_normalization() {
        let dir = TempDir::new("idempotent");
        let cfg = RepoConfig {
            packs: vec!["rust".to_string(), "python".to_string()],
            domains: vec!["crypto-and-protocols".to_string()],
            ..RepoConfig::default()
        };

        let first = compile_gates(dir.path(), &cfg, false, false).unwrap();
        assert_eq!(first.len(), 4);
        for gate in &first {
            assert_eq!(gate.status, GateWriteStatus::Created);
            let on_disk = fs::read_to_string(dir.path().join(&gate.rel_path)).unwrap();
            assert_eq!(on_disk, gate.content);
            assert!(!on_disk.contains("\r\n"), "written file must use LF");
        }

        // Convert one file to CRLF and another to stray bare CR — comparison must still be Unchanged
        let gitattr_path = dir.path().join(".gitattributes");
        let crlf_body = first[0].content.replace('\n', "\r\n");
        fs::write(&gitattr_path, crlf_body).unwrap();

        let clippy_path = dir.path().join("clippy.toml");
        let bare_cr_body = format!("\r{}", first[1].content.replace('\n', "\r\r\n"));
        fs::write(&clippy_path, bare_cr_body).unwrap();

        let second = compile_gates(dir.path(), &cfg, false, false).unwrap();
        for gate in &second {
            assert_eq!(gate.status, GateWriteStatus::Unchanged);
        }
    }

    #[test]
    fn preserves_user_files_without_force_and_overwrites_with_force() {
        let dir = TempDir::new("preserve-vs-force");
        let cfg = RepoConfig {
            packs: vec!["rust".to_string()],
            ..RepoConfig::default()
        };

        let custom_clippy = "# Custom user clippy config\ncognitive-complexity-threshold = 42\n";
        let clippy_path = dir.path().join("clippy.toml");
        fs::write(&clippy_path, custom_clippy).unwrap();

        // Without force: never clobbers existing different file
        let pass1 = compile_gates(dir.path(), &cfg, false, false).unwrap();
        let clippy1 = pass1
            .iter()
            .find(|g| g.kind == GateKind::RustClippyToml)
            .unwrap();
        assert_eq!(clippy1.status, GateWriteStatus::SkippedExists);
        assert_eq!(fs::read_to_string(&clippy_path).unwrap(), custom_clippy);

        let deny1 = pass1
            .iter()
            .find(|g| g.kind == GateKind::RustDenyToml)
            .unwrap();
        assert_eq!(deny1.status, GateWriteStatus::Created);

        // With dry_run + force: reports DryRunOverwrite and still leaves user file untouched
        let pass2 = compile_gates(dir.path(), &cfg, true, true).unwrap();
        let clippy2 = pass2
            .iter()
            .find(|g| g.kind == GateKind::RustClippyToml)
            .unwrap();
        assert_eq!(clippy2.status, GateWriteStatus::DryRunOverwrite);
        assert_eq!(fs::read_to_string(&clippy_path).unwrap(), custom_clippy);

        // With force (non-dry-run): overwrites user file
        let pass3 = compile_gates(dir.path(), &cfg, false, true).unwrap();
        let clippy3 = pass3
            .iter()
            .find(|g| g.kind == GateKind::RustClippyToml)
            .unwrap();
        assert_eq!(clippy3.status, GateWriteStatus::Overwritten);
        assert_eq!(fs::read_to_string(&clippy_path).unwrap(), clippy3.content);

        // Existing identical files remain Unchanged even with force = true
        let deny3 = pass3
            .iter()
            .find(|g| g.kind == GateKind::RustDenyToml)
            .unwrap();
        assert_eq!(deny3.status, GateWriteStatus::Unchanged);
    }

    #[test]
    fn handles_non_utf8_existing_file_and_missing_repo_root() {
        let dir = TempDir::new("edge-cases");
        let cfg = RepoConfig::default();

        // Non-UTF-8 existing `.gitattributes` must be treated as different and preserved unless forced
        let gitattr_path = dir.path().join(".gitattributes");
        let raw_bytes: &[u8] = &[0xff, 0xfe, 0x00, 0x01];
        fs::write(&gitattr_path, raw_bytes).unwrap();

        let skipped = compile_gates(dir.path(), &cfg, false, false).unwrap();
        assert_eq!(skipped[0].status, GateWriteStatus::SkippedExists);
        assert_eq!(fs::read(&gitattr_path).unwrap(), raw_bytes);

        let overwritten = compile_gates(dir.path(), &cfg, false, true).unwrap();
        assert_eq!(overwritten[0].status, GateWriteStatus::Overwritten);
        assert_eq!(
            fs::read_to_string(&gitattr_path).unwrap(),
            overwritten[0].content
        );

        // Missing repo root must fail cleanly via canonicalize_confined
        let missing = dir.path().join("does-not-exist");
        assert!(compile_gates(&missing, &cfg, false, false).is_err());
    }

    #[test]
    fn crate_root_reexports_and_gate_finding_json() {
        assert_eq!(GateSeverity::Medium.as_str(), "medium");
        assert_eq!(GateSeverity::High.as_str(), "high");
        assert_eq!(GateSeverity::Critical.as_str(), "critical");

        let pqc_hits = scan_pqc_hazards("src/kem.rs", "pub fn f(x: u32) -> u32 { x % 3329 }\n");
        assert_eq!(pqc_hits.len(), 1);
        let json = pqc_hits[0].to_json();
        assert_eq!(
            json.get("ruleId").and_then(JsonValue::as_str),
            Some("pqc-kyberslash-secret-division")
        );
        assert_eq!(
            json.get("primitiveCode").and_then(JsonValue::as_str),
            Some("0x1902")
        );
        assert_eq!(
            json.get("severity").and_then(JsonValue::as_str),
            Some("critical")
        );

        let audio_hits = scan_multisensory_hazards(
            "src/audio.rs",
            "pub fn process_audio() { println!(\"x\"); }\n",
        );
        assert_eq!(audio_hits.len(), 1);

        let ts = SessionTypestate::new("s", "l", SessionPhase::diverge_default());
        assert!(ts.are_locks_suspended());

        let h = hash_assertion_lines("assert_eq!(1, 1);");
        let mut lease = RefactorLease::new();
        lease.pin_test_file("tests/a_test.rs", "assert_eq!(1, 1);");
        assert_eq!(
            lease.pinned_assertion_hashes.get("tests/a_test.rs"),
            Some(&h)
        );
        assert!(verify_stop_gate("refactor: x", true, 10, 1).is_err());

        let rule = AstGateRule {
            rule_id: AstGateRule::encode_rule_id("GATE-ROOT-01"),
            primitive_code: 0x1200,
            scope_path_glob: "**".to_string(),
            anchor_contracts: Vec::new(),
            predicates: vec![AstPredicate::ForbidSyntaxToken("unsafe".to_string())],
            diagnostic_template: "no unsafe".to_string(),
        };
        assert_eq!(
            evaluate_ast_gate(&rule, "src/lib.rs", "pub fn clean() {}", &BTreeMap::new()),
            AstGateOutcome::Pass
        );
    }
}
