//! Repository health scoring (`doctor`), config mode detection, and sandbox reporting.

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::config::{LEGACY_AUTONOMY_REL_PATH, RepoConfig, TOML_REL_PATH};
use interlinked_core::json::JsonValue;

use crate::verify::run_verify;

const PROJECT_MANIFESTS: &[&str] = &["Cargo.toml", "package.json", "pyproject.toml", "go.mod"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub ok: bool,
    pub score: u8,
    pub grade: &'static str,
    pub findings: Vec<String>,
    pub config_mode: &'static str,
    pub sandbox_backend: &'static str,
}

impl DoctorReport {
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(self.ok));
        root.insert("score".to_string(), JsonValue::Int(i64::from(self.score)));
        root.insert("grade".to_string(), JsonValue::Str(self.grade.to_string()));
        root.insert(
            "findings".to_string(),
            JsonValue::Array(self.findings.iter().cloned().map(JsonValue::Str).collect()),
        );
        root.insert(
            "configMode".to_string(),
            JsonValue::Str(self.config_mode.to_string()),
        );
        root.insert(
            "sandboxBackend".to_string(),
            JsonValue::Str(self.sandbox_backend.to_string()),
        );
        JsonValue::Object(root)
    }
}

/// Evaluates repository harness health, producing a 0–100 score and A–F grade.
pub fn run_doctor(repo_root: &Path) -> DoctorReport {
    let mut score: u8 = 100;
    let mut findings = Vec::new();

    let (cfg, config_mode) = evaluate_config_mode(repo_root, &mut score, &mut findings);

    let verify = run_verify(repo_root, &cfg);
    for err in &verify.errors {
        score = score.saturating_sub(15);
        findings.push(format!("verify error: {err}"));
    }
    for warn in &verify.warnings {
        score = score.saturating_sub(5);
        findings.push(format!("verify warning: {warn}"));
    }

    evaluate_harness_hygiene(repo_root, config_mode, &mut score, &mut findings);

    let sandbox_backend = interlinked_sandbox::platform_capabilities().backend;
    let grade = grade_for_score(score);
    let ok = score >= 80 && verify.ok;

    DoctorReport {
        ok,
        score,
        grade,
        findings,
        config_mode,
        sandbox_backend,
    }
}

fn evaluate_config_mode(
    repo_root: &Path,
    score: &mut u8,
    findings: &mut Vec<String>,
) -> (RepoConfig, &'static str) {
    let has_toml = repo_root.join(TOML_REL_PATH).is_file();
    let has_legacy = repo_root.join(LEGACY_AUTONOMY_REL_PATH).is_file();

    match RepoConfig::load_opt(repo_root) {
        Ok(Some(loaded)) => {
            let mode = if has_toml { "toml" } else { "legacy-json" };
            (loaded, mode)
        }
        Ok(None) => {
            *score = score.saturating_sub(15);
            findings
                .push("Repository is unconfigured (missing .agents/interlinked.toml).".to_string());
            (RepoConfig::default(), "unconfigured")
        }
        Err(err) => {
            *score = score.saturating_sub(40);
            findings.push(format!("Malformed config (fail-closed): {err}"));
            let mode = if has_toml {
                "toml"
            } else if has_legacy {
                "legacy-json"
            } else {
                "malformed"
            };
            (RepoConfig::default(), mode)
        }
    }
}

fn evaluate_harness_hygiene(
    repo_root: &Path,
    config_mode: &'static str,
    score: &mut u8,
    findings: &mut Vec<String>,
) {
    if config_mode == "legacy-json" && has_project_manifest(repo_root) {
        *score = score.saturating_sub(5);
        findings.push(
            "Legacy .agents/autonomy.json detected; migrate to .agents/interlinked.toml."
                .to_string(),
        );
    }

    if let Ok(hooks_raw) = std::fs::read_to_string(repo_root.join(".agents/hooks.json"))
        && hooks_raw.contains("--target ..")
    {
        *score = score.saturating_sub(15);
        findings.push(
            ".agents/hooks.json contains legacy '--target ..'; re-run `interlinked install-hooks`."
                .to_string(),
        );
    }

    if !repo_root.join(".gitattributes").is_file() {
        *score = score.saturating_sub(5);
        findings.push(
            "Missing .gitattributes (run `interlinked compile-gates` to enforce LF line endings)."
                .to_string(),
        );
    }

    if repo_root.join("AGENTS.md").is_file() && !repo_root.join(".agents/INDEX.md").is_file() {
        *score = score.saturating_sub(15);
        findings.push("Missing .agents/INDEX.md catalog.".to_string());
    }

    if repo_root.join(".agents/INDEX.md").is_file() && !has_installed_skills(repo_root) {
        *score = score.saturating_sub(15);
        findings.push("Catalog INDEX exists but no skills are installed.".to_string());
    }

    if let Ok(agents) = std::fs::read_to_string(repo_root.join("AGENTS.md"))
        && (agents.contains("`interlinked verify`") || agents.contains("`interlinked doctor`"))
        && agents.contains("Single test:")
    {
        *score = score.saturating_sub(20);
        findings.push("AGENTS.md uses harness commands as the project test suite.".to_string());
    }
}

fn has_project_manifest(repo_root: &Path) -> bool {
    PROJECT_MANIFESTS
        .iter()
        .any(|name| repo_root.join(name).is_file())
}

fn has_installed_skills(repo_root: &Path) -> bool {
    let skills_dir = repo_root.join(".agents/skills");
    skills_dir.is_dir()
        && std::fs::read_dir(&skills_dir)
            .ok()
            .is_some_and(|mut entries| {
                entries.any(|res| res.is_ok_and(|e| e.path().join("SKILL.md").is_file()))
            })
}

fn grade_for_score(score: u8) -> &'static str {
    match score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::fs;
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
                "interlinked-mcp-doctor-{label}-{}-{id}",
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

    fn seed_clean_harness(root: &Path) {
        fs::write(root.join("AGENTS.md"), "# Clean Repo\n").unwrap();
        fs::write(root.join(".gitattributes"), "* text=auto eol=lf\n").unwrap();
        fs::create_dir_all(root.join(".agents/skills/orient-codebase")).unwrap();
        fs::write(root.join(".agents/INDEX.md"), "# Index\n").unwrap();
        fs::write(
            root.join(".agents/skills/orient-codebase/SKILL.md"),
            "---\nname: orient-codebase\ndescription: Orient.\n---\n",
        )
        .unwrap();
    }

    #[test]
    fn healthy_toml_repo_gets_perfect_grade_a() {
        let dir = TempDir::new("healthy");
        RepoConfig::default().save(dir.path()).unwrap();
        seed_clean_harness(dir.path());

        let report = run_doctor(dir.path());
        assert!(report.ok);
        assert_eq!(report.score, 100);
        assert_eq!(report.grade, "A");
        assert_eq!(report.config_mode, "toml");
        assert!(!report.sandbox_backend.is_empty());
        assert!(report.findings.is_empty());
        assert_eq!(
            report.to_json().get("grade"),
            Some(&JsonValue::Str("A".to_string()))
        );
    }

    #[test]
    fn malformed_config_penalizes_forty_points_fail_closed() {
        let dir = TempDir::new("malformed");
        seed_clean_harness(dir.path());
        fs::write(
            dir.path().join(".agents/interlinked.toml"),
            "[autonomy]\nlevel = 99\n",
        )
        .unwrap();

        let report = run_doctor(dir.path());
        assert!(!report.ok);
        assert_eq!(report.score, 60);
        assert_eq!(report.grade, "D");
        assert_eq!(report.config_mode, "toml");
        assert!(report.findings.iter().any(|f| f.contains("fail-closed")));
    }

    #[test]
    fn detects_unconfigured_legacy_manifest_and_stale_hooks_target() {
        let unconf = TempDir::new("unconf");
        fs::write(unconf.path().join("AGENTS.md"), "# Repo\n").unwrap();
        let rep = run_doctor(unconf.path());
        assert_eq!(rep.config_mode, "unconfigured");
        assert_eq!(rep.score, 65);
        assert!(!rep.ok);

        let legacy = TempDir::new("legacy");
        seed_clean_harness(legacy.path());
        fs::write(
            legacy.path().join(".agents/autonomy.json"),
            r#"{"level": 2, "allow": [], "deny": []}"#,
        )
        .unwrap();
        fs::write(
            legacy.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\n",
        )
        .unwrap();
        fs::write(
            legacy.path().join(".agents/hooks.json"),
            r#"{"hooks":{"PreToolUse":[{"command":"interlinked hook --target .."}]}}"#,
        )
        .unwrap();

        let legacy_rep = run_doctor(legacy.path());
        assert_eq!(legacy_rep.config_mode, "legacy-json");
        assert_eq!(legacy_rep.score, 80); // -5 legacy-json with Cargo.toml, -15 --target ..
        assert_eq!(legacy_rep.grade, "B");
        assert!(
            legacy_rep
                .findings
                .iter()
                .any(|f| f.contains("interlinked.toml"))
        );
        assert!(
            legacy_rep
                .findings
                .iter()
                .any(|f| f.contains("install-hooks"))
        );
    }
}
