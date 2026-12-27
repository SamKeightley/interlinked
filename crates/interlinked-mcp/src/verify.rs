//! Repository harness verification (`AGENTS.md` budget, placeholder parity,
//! case-exact relative link validation, and pack-scoped security anti-pattern scans).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use interlinked_core::config::RepoConfig;
use interlinked_core::json::JsonValue;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "dist",
    "build",
    "__pycache__",
    "templates",
];

const MAX_SCAN_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub ok: bool,
    pub agents_lines: usize,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub scanned_files: usize,
}

impl VerifyReport {
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(self.ok));
        root.insert(
            "agentsLines".to_string(),
            JsonValue::Int(i64::try_from(self.agents_lines).unwrap_or(i64::MAX)),
        );
        root.insert(
            "errors".to_string(),
            JsonValue::Array(self.errors.iter().cloned().map(JsonValue::Str).collect()),
        );
        root.insert(
            "warnings".to_string(),
            JsonValue::Array(self.warnings.iter().cloned().map(JsonValue::Str).collect()),
        );
        root.insert(
            "scannedFiles".to_string(),
            JsonValue::Int(i64::try_from(self.scanned_files).unwrap_or(i64::MAX)),
        );
        JsonValue::Object(root)
    }
}

/// Verifies `AGENTS.md` line budget, unresolved placeholders, case-exact relative
/// Markdown links, and pack-scoped security anti-patterns across `repo_root`.
pub fn run_verify(repo_root: &Path, cfg: &RepoConfig) -> VerifyReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut agents_lines = 0usize;

    let agents_path = repo_root.join("AGENTS.md");
    if !agents_path.is_file() {
        errors.push("Root AGENTS.md is missing.".to_string());
    } else {
        match fs::read_to_string(&agents_path) {
            Ok(content) => {
                agents_lines = content.lines().count();
                if agents_lines >= cfg.max_agent_lines {
                    errors.push(format!(
                        "AGENTS.md has {agents_lines} lines (must be < {}).",
                        cfg.max_agent_lines
                    ));
                } else if cfg.max_agent_lines >= 20
                    && agents_lines >= cfg.max_agent_lines.saturating_sub(10)
                {
                    warnings.push(format!(
                        "AGENTS.md has {agents_lines} lines, approaching limit (< {}).",
                        cfg.max_agent_lines
                    ));
                }

                check_placeholders(&content, &mut errors);
                check_relative_links(repo_root, &content, &mut errors);
            }
            Err(err) => {
                errors.push(format!("Failed to read AGENTS.md: {err}"));
            }
        }
    }

    let python_active = cfg
        .packs
        .iter()
        .any(|p| p.trim().eq_ignore_ascii_case("python"));

    let mut scanned_files = 0usize;
    let mut files = Vec::new();
    collect_repo_files(repo_root, repo_root, &mut files);
    files.sort();

    for (rel_posix, full_path) in files {
        scanned_files = scanned_files.saturating_add(1);
        if python_active && rel_posix.ends_with(".py") {
            scan_python_antipatterns(&rel_posix, &full_path, &mut errors);
        }
    }

    VerifyReport {
        ok: errors.is_empty(),
        agents_lines,
        errors,
        warnings,
        scanned_files,
    }
}

fn check_placeholders(markdown: &str, errors: &mut Vec<String>) {
    let stripped = strip_fenced_code_blocks(markdown);
    let mut found = BTreeSet::new();

    for line in stripped.lines() {
        scan_line_placeholders(line, &mut found);
    }

    for token in found {
        errors.push(format!(
            "Unresolved placeholder '{{{{{token}}}}}' found in AGENTS.md."
        ));
    }
}

fn scan_line_placeholders(line: &str, found: &mut BTreeSet<String>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_inline_code = false;

    while i < bytes.len() {
        if bytes[i] == b'`' {
            in_inline_code = !in_inline_code;
            i += 1;
            continue;
        }
        if bytes[i] == b'{'
            && bytes.get(i + 1) == Some(&b'{')
            && let Some((token, next_pos)) = parse_placeholder_at(line, i)
        {
            let is_meta_doc = matches!(token, "UPPER_SNAKE_CASE" | "PLACEHOLDERS" | "PLACEHOLDER");
            if !(in_inline_code && is_meta_doc) {
                found.insert(token.to_string());
            }
            i = next_pos;
            continue;
        }
        i += 1;
    }
}

fn parse_placeholder_at(line: &str, start: usize) -> Option<(&str, usize)> {
    let rest = line.get(start + 2..)?;
    let close_rel = rest.find("}}")?;
    let inner = rest.get(..close_rel)?;
    if inner.is_empty() {
        return None;
    }
    let first = inner.as_bytes().first().copied()?;
    if !first.is_ascii_uppercase() {
        return None;
    }
    if inner
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        Some((inner, start + 2 + close_rel + 2))
    } else {
        None
    }
}

fn check_relative_links(repo_root: &Path, markdown: &str, errors: &mut Vec<String>) {
    let stripped = strip_fenced_code_blocks(markdown);
    let mut seen = BTreeSet::new();

    for line in stripped.lines() {
        let no_inline = strip_inline_code(line);
        for raw_target in extract_markdown_link_targets(&no_inline) {
            let cleaned = clean_link_target(&raw_target);
            if cleaned.is_empty() || is_external_or_anchor(&cleaned) {
                continue;
            }
            if !seen.insert(cleaned.clone()) {
                continue;
            }
            match check_case_exact_relative_path(repo_root, &cleaned) {
                LinkStatus::Valid => {}
                LinkStatus::EscapesRoot => {
                    errors.push(format!(
                        "Relative link '{cleaned}' in AGENTS.md escapes repository root."
                    ));
                }
                LinkStatus::WrongCase { expected, actual } => {
                    errors.push(format!(
                        "Relative link '{cleaned}' in AGENTS.md has wrong filename casing (expected '{expected}', found '{actual}' on disk)."
                    ));
                }
                LinkStatus::Missing => {
                    errors.push(format!("Broken relative link '{cleaned}' in AGENTS.md."));
                }
            }
        }
    }
}

enum LinkStatus {
    Valid,
    EscapesRoot,
    WrongCase { expected: String, actual: String },
    Missing,
}

fn check_case_exact_relative_path(repo_root: &Path, rel_target: &str) -> LinkStatus {
    let normalized_target = rel_target.replace('\\', "/");
    let rel_path = Path::new(&normalized_target);
    if rel_path.is_absolute() {
        return LinkStatus::EscapesRoot;
    }

    let mut components: Vec<String> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                components.push(seg.to_string_lossy().into_owned());
            }
            Component::ParentDir => {
                if components.pop().is_none() {
                    return LinkStatus::EscapesRoot;
                }
            }
            Component::RootDir | Component::Prefix(_) => return LinkStatus::EscapesRoot,
        }
    }

    if components.is_empty() {
        return LinkStatus::Valid;
    }

    let mut cur_dir = repo_root.to_path_buf();
    for comp in &components {
        let Ok(entries) = fs::read_dir(&cur_dir) else {
            return LinkStatus::Missing;
        };

        let mut exact_match = false;
        let mut ci_match: Option<String> = None;

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == *comp {
                exact_match = true;
                break;
            }
            if ci_match.is_none() && name.eq_ignore_ascii_case(comp) {
                ci_match = Some(name);
            }
        }

        if exact_match {
            cur_dir.push(comp);
        } else if let Some(actual) = ci_match {
            return LinkStatus::WrongCase {
                expected: comp.clone(),
                actual,
            };
        } else {
            return LinkStatus::Missing;
        }
    }

    LinkStatus::Valid
}

fn extract_markdown_link_targets(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'[' {
            let Some(close_bracket) = find_byte_from(bytes, b']', i + 1) else {
                break;
            };
            if bytes.get(close_bracket + 1) == Some(&b'(')
                && let Some(close_paren) = find_matching_paren(bytes, close_bracket + 2)
            {
                if let Some(raw) = line.get(close_bracket + 2..close_paren) {
                    out.push(raw.to_string());
                }
                i = close_paren + 1;
                continue;
            }
            i = close_bracket + 1;
        } else {
            i += 1;
        }
    }
    out
}

fn find_byte_from(bytes: &[u8], needle: u8, start: usize) -> Option<usize> {
    bytes
        .get(start..)?
        .iter()
        .position(|&b| b == needle)
        .map(|off| start + off)
}

fn find_matching_paren(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn clean_link_target(raw: &str) -> String {
    let trimmed = raw.trim();
    let unwrapped = if let Some(inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>'))
    {
        inner.trim()
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    let no_frag = unwrapped.split('#').next().unwrap_or("");
    let no_query = no_frag.split('?').next().unwrap_or("");
    no_query.trim().to_string()
}

fn is_external_or_anchor(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
        || lower.starts_with("tel:")
        || lower.starts_with("data:")
        || lower.starts_with("file://")
        || lower.starts_with("javascript:")
        || lower.starts_with('#')
}

fn strip_fenced_code_blocks(markdown: &str) -> String {
    let mut out = String::with_capacity(markdown.len());
    let mut in_fence = false;
    let mut fence_char = b'`';

    for line in markdown.lines() {
        let trimmed = line.trim_start();
        if !in_fence {
            if trimmed.starts_with("```") {
                in_fence = true;
                fence_char = b'`';
                continue;
            }
            if trimmed.starts_with("~~~") {
                in_fence = true;
                fence_char = b'~';
                continue;
            }
            out.push_str(line);
            out.push('\n');
        } else {
            let closes = (fence_char == b'`' && trimmed.starts_with("```"))
                || (fence_char == b'~' && trimmed.starts_with("~~~"));
            if closes {
                in_fence = false;
            }
        }
    }
    out
}

fn strip_inline_code(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_code = false;
    for ch in line.chars() {
        if ch == '`' {
            in_code = !in_code;
        } else if !in_code {
            out.push(ch);
        }
    }
    out
}

fn collect_repo_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if ft.is_dir() {
            if SKIP_DIRS.iter().any(|&skip| skip == name) {
                continue;
            }
            collect_repo_files(root, &path, out);
        } else if ft.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            out.push((rel_posix, path));
        }
    }
}

fn scan_python_antipatterns(rel_posix: &str, full_path: &Path, errors: &mut Vec<String>) {
    let Ok(meta) = fs::metadata(full_path) else {
        return;
    };
    if meta.len() > MAX_SCAN_FILE_BYTES {
        return;
    }
    let Ok(content) = fs::read_to_string(full_path) else {
        return;
    };

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let code_part = trimmed.split('#').next().unwrap_or("");
        if code_part.contains("shell=True") {
            errors.push(format!(
                "Security anti-pattern in {rel_posix}:{}: avoid subprocess with shell=True.",
                idx + 1
            ));
        }
        if code_part.contains("pickle.load(") {
            errors.push(format!(
                "Security anti-pattern in {rel_posix}:{}: avoid unsafe pickle.load() deserialization.",
                idx + 1
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-mcp-verify-{label}-{}-{id}",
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
    fn clean_repo_passes_and_ignores_metadoc_placeholders_and_fences() {
        let dir = TempDir::new("clean");
        fs::create_dir_all(dir.path().join(".agents")).unwrap();
        fs::write(dir.path().join(".agents/INDEX.md"), "# Index\n").unwrap();
        fs::write(
            dir.path().join("AGENTS.md"),
            "# Project\n\
             See [Index](./.agents/INDEX.md) and [External](https://example.com).\n\
             Meta tokens `{{UPPER_SNAKE_CASE}}`, `{{PLACEHOLDERS}}`, `{{PLACEHOLDER}}` are allowed in backticks.\n\
             ```md\n\
             {{FENCED_PLACEHOLDER}}\n\
             [broken](./does-not-exist.md)\n\
             ```\n",
        )
        .unwrap();

        let report = run_verify(dir.path(), &RepoConfig::default());
        assert!(report.ok, "unexpected errors: {:?}", report.errors);
        assert!(report.errors.is_empty());
        assert_eq!(report.agents_lines, 7);
        assert!(report.scanned_files >= 2);
        assert_eq!(report.to_json().get("ok"), Some(&JsonValue::Bool(true)));
    }

    #[test]
    fn detects_line_budget_placeholder_broken_and_wrong_case_links() {
        let dir = TempDir::new("errors");
        fs::create_dir_all(dir.path().join(".agents")).unwrap();
        fs::write(dir.path().join(".agents/INDEX.md"), "# Index\n").unwrap();

        let mut agents = String::from(
            "# Project\n\
             Leftover {{PROJECT_NAME}} here.\n\
             Broken [missing](./missing.md) and wrong-case [index](./.agents/index.md).\n",
        );
        for i in 0..100 {
            agents.push_str(&format!("line {i}\n"));
        }
        fs::write(dir.path().join("AGENTS.md"), agents).unwrap();

        let report = run_verify(dir.path(), &RepoConfig::default());
        assert!(!report.ok);
        assert!(report.errors.iter().any(|e| e.contains("must be < 100")));
        assert!(report.errors.iter().any(|e| e.contains("{{PROJECT_NAME}}")));
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("Broken relative link"))
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("wrong filename casing"))
        );
    }

    #[test]
    fn scans_python_security_antipatterns_only_when_python_pack_active() {
        let dir = TempDir::new("python-sec");
        fs::write(dir.path().join("AGENTS.md"), "# Py App\n").unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/runner.py"),
            "# comment with shell=True\n\
             import subprocess, pickle\n\
             subprocess.run('ls', shell=True)\n\
             data = pickle.load(open('x', 'rb'))\n",
        )
        .unwrap();
        // Skipped directory must not be scanned
        fs::create_dir_all(dir.path().join("templates")).unwrap();
        fs::write(
            dir.path().join("templates/sample.py"),
            "subprocess.run('ls', shell=True)\n",
        )
        .unwrap();

        let without_py = run_verify(dir.path(), &RepoConfig::default());
        assert!(without_py.ok);

        let with_py = run_verify(
            dir.path(),
            &RepoConfig {
                packs: vec!["python".to_string()],
                ..RepoConfig::default()
            },
        );
        assert!(!with_py.ok);
        assert_eq!(with_py.errors.len(), 2);
        assert!(with_py.errors.iter().any(|e| e.contains("shell=True")));
        assert!(with_py.errors.iter().any(|e| e.contains("pickle.load()")));
    }
}
