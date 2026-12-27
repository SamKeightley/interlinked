//! Repository health scoring (`doctor`), config mode detection, and sandbox reporting.

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::config::{LEGACY_AUTONOMY_REL_PATH, RepoConfig, TOML_REL_PATH};
use interlinked_core::json::JsonValue;

use crate::verify::run_verify;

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

    let has_toml = repo_root.join(TOML_REL_PATH).is_file();
    let has_legacy = repo_root.join(LEGACY_AUTONOMY_REL_PATH).is_file();

    let (cfg, config_mode) = match RepoConfig::load_opt(repo_root) {
        Ok(Some(loaded)) => {
            let mode = if has_toml { "v20-toml" } else { "legacy-json" };
            (loaded, mode)
        }
        Ok(None) => {
            score = score.saturating_sub(15);
            findings
                .push("Repository is unconfigured (missing .agents/interlinked.toml).".to_string());
            (RepoConfig::default(), "unconfigured")
        }
        Err(err) => {
            score = score.saturating_sub(40);
            findings.push(format!("Malformed config (fail-closed): {err}"));
            let mode = if has_toml {
                "v20-toml"
            } else if has_legacy {
                "legacy-json"
            } else {
                "malformed"
            };
            (RepoConfig::default(), mode)
        }
    };

    let verify = run_verify(repo_root, &cfg);
    for err in &verify.errors {
        score = score.saturating_sub(15);
        findings.push(format!("verify error: {err}"));
    }
    for warn in &verify.warnings {
        score = score.saturating_sub(5);
        findings.push(format!("verify warning: {warn}"));
    }

    if !repo_root.join(".gitattributes").is_file() {
        score = score.saturating_sub(5);
        findings.push(
            "Missing .gitattributes (run `interlinked compile-gates` to enforce LF line endings)."
                .to_string(),
        );
    }

    if repo_root.join("AGENTS.md").is_file() && !repo_root.join(".agents/INDEX.md").is_file() {
        score = score.saturating_sub(15);
        findings.push("Missing .agents/INDEX.md catalog.".to_string());
    }
    let skills_dir = repo_root.join(".agents/skills");
    let has_skills = skills_dir.is_dir()
        && std::fs::read_dir(&skills_dir)
            .ok()
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .any(|e| e.path().join("SKILL.md").is_file())
            })
            .unwrap_or(false);
    if repo_root.join(".agents/INDEX.md").is_file() && !has_skills {
        score = score.saturating_sub(15);
        findings.push("Catalog INDEX exists but no skills are installed.".to_string());
    }
    if let Ok(agents) = std::fs::read_to_string(repo_root.join("AGENTS.md"))
        && (agents.contains("`interlinked verify`") || agents.contains("`interlinked doctor`"))
        && agents.contains("Single test:")
    {
        score = score.saturating_sub(20);
        findings.push("AGENTS.md uses harness commands as the project test suite.".to_string());
    }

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

    #[test]
    fn healthy_v20_repo_gets_perfect_grade_a() {
        let dir = TempDir::new("healthy");
        RepoConfig::default().save(dir.path()).unwrap();
        fs::write(dir.path().join("AGENTS.md"), "# Clean Repo\n").unwrap();
        fs::write(dir.path().join(".gitattributes"), "* text=auto eol=lf\n").unwrap();
        fs::create_dir_all(dir.path().join(".agents/skills/orient-codebase")).unwrap();
        fs::write(dir.path().join(".agents/INDEX.md"), "# Index\n").unwrap();
        fs::write(
            dir.path().join(".agents/skills/orient-codebase/SKILL.md"),
            "---\nname: orient-codebase\ndescription: Orient.\n---\n",
        )
        .unwrap();

        let report = run_doctor(dir.path());
        assert!(report.ok);
        assert_eq!(report.score, 100);
        assert_eq!(report.grade, "A");
        assert_eq!(report.config_mode, "v20-toml");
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
        fs::create_dir_all(dir.path().join(".agents")).unwrap();
        fs::write(
            dir.path().join(".agents/interlinked.toml"),
            "[autonomy]\nlevel = 99\n",
        )
        .unwrap();
        fs::write(dir.path().join("AGENTS.md"), "# Repo\n").unwrap();
        fs::write(dir.path().join(".gitattributes"), "* text=auto eol=lf\n").unwrap();
        fs::create_dir_all(dir.path().join(".agents/skills/orient-codebase")).unwrap();
        fs::write(dir.path().join(".agents/INDEX.md"), "# Index\n").unwrap();
        fs::write(
            dir.path().join(".agents/skills/orient-codebase/SKILL.md"),
            "---\nname: orient-codebase\ndescription: Orient.\n---\n",
        )
        .unwrap();

        let report = run_doctor(dir.path());
        assert!(!report.ok);
        assert_eq!(report.score, 60);
        assert_eq!(report.grade, "D");
        assert!(report.findings.iter().any(|f| f.contains("fail-closed")));
    }

    #[test]
    fn unconfigured_and_legacy_modes_are_detected() {
        let unconf = TempDir::new("unconf");
        fs::write(unconf.path().join("AGENTS.md"), "# Repo\n").unwrap();
        let rep = run_doctor(unconf.path());
        assert_eq!(rep.config_mode, "unconfigured");
        assert_eq!(rep.score, 65); // -15 unconfigured, -5 missing .gitattributes, -15 missing INDEX
        assert_eq!(rep.grade, "D");
        assert!(!rep.ok);

        let legacy = TempDir::new("legacy");
        fs::create_dir_all(legacy.path().join(".agents")).unwrap();
        fs::write(
            legacy.path().join(".agents/autonomy.json"),
            r#"{"level": 2, "allow": [], "deny": []}"#,
        )
        .unwrap();
        fs::write(legacy.path().join("AGENTS.md"), "# Legacy\n").unwrap();
        fs::write(legacy.path().join(".gitattributes"), "* text=auto eol=lf\n").unwrap();
        fs::create_dir_all(legacy.path().join(".agents/skills/orient-codebase")).unwrap();
        fs::write(legacy.path().join(".agents/INDEX.md"), "# Index\n").unwrap();
        fs::write(
            legacy
                .path()
                .join(".agents/skills/orient-codebase/SKILL.md"),
            "---\nname: orient-codebase\ndescription: Orient.\n---\n",
        )
        .unwrap();

        let legacy_rep = run_doctor(legacy.path());
        assert_eq!(legacy_rep.config_mode, "legacy-json");
        assert_eq!(legacy_rep.score, 100);
        assert_eq!(legacy_rep.grade, "A");
    }
}
