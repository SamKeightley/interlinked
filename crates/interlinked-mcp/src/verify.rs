//! Repository harness verification (`AGENTS.md` budget, placeholder parity,
//! case-exact relative link validation, `retire-when` expiry, `.agents/fitness.json`
//! Thompson-NFA rules, and pack-scoped security anti-pattern scans).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use interlinked_core::config::RepoConfig;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::markdown::{extract_placeholders, extract_relative_links, strip_code_fences};
use interlinked_core::pattern::{GlobMatcher, NfaRegex};
use interlinked_core::source_scan::scrub_rust_comments_and_strings;
use interlinked_core::util::utc_now_iso;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "dist",
    "build",
    "rustdoc",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".astro",
    ".turbo",
    ".wrangler",
    "coverage",
    "__pycache__",
    "templates",
];

const MAX_SCAN_FILE_BYTES: u64 = 2 * 1024 * 1024;
const BINARY_PROBE_BYTES: usize = 8192;
const FITNESS_REL_PATH: &str = ".agents/fitness.json";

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

struct MaxFileLinesRule {
    label: String,
    glob: GlobMatcher,
    excludes: Vec<GlobMatcher>,
    max_lines: usize,
}

struct BannedPatternRule {
    name: String,
    glob: GlobMatcher,
    excludes: Vec<GlobMatcher>,
    excludes_tests: bool,
    regex: NfaRegex,
}

struct ImportRule {
    label: String,
    from_glob: GlobMatcher,
    excludes: Vec<GlobMatcher>,
    forbid_patterns: Vec<(String, NfaRegex)>,
    reason: Option<String>,
}

#[derive(Default)]
struct FitnessSpec {
    max_agent_lines: Option<usize>,
    max_file_lines: Vec<MaxFileLinesRule>,
    banned_patterns: Vec<BannedPatternRule>,
    import_rules: Vec<ImportRule>,
}

/// Verifies `AGENTS.md` line budget, unresolved placeholders, case-exact relative
/// Markdown links, `.agents/fitness.json` rules, and pack-scoped security anti-patterns.
pub fn run_verify(repo_root: &Path, cfg: &RepoConfig) -> VerifyReport {
    run_verify_filtered(repo_root, cfg, None)
}

/// Verifies repository invariants, optionally scoping file-level fitness scans
/// to `changed_files` (repo-relative POSIX paths) when `Some`.
pub fn run_verify_filtered(
    repo_root: &Path,
    cfg: &RepoConfig,
    changed_files: Option<&[String]>,
) -> VerifyReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let today = utc_now_iso();
    let today_ymd = today.get(..10).unwrap_or("1970-01-01");

    let fitness = load_fitness_spec(repo_root, &mut errors);
    let max_agent_lines = fitness
        .as_ref()
        .and_then(|f| f.max_agent_lines)
        .map_or(cfg.max_agent_lines, |fm| cfg.max_agent_lines.min(fm));

    let mut scanned_set = BTreeSet::new();
    let agents_lines = verify_agents_hub(
        repo_root,
        max_agent_lines,
        today_ymd,
        &mut scanned_set,
        &mut errors,
        &mut warnings,
    );
    verify_index_doc(repo_root, &mut scanned_set, &mut errors);

    let filter_set: Option<BTreeSet<String>> = changed_files.map(|list| {
        list.iter()
            .map(|s| normalize_rel_posix(s))
            .filter(|s| !s.is_empty())
            .collect()
    });

    let python_active = cfg
        .packs
        .iter()
        .any(|p| p.trim().eq_ignore_ascii_case("python"));

    let mut files = Vec::new();
    collect_repo_files(repo_root, repo_root, &mut files);
    files.sort();

    for (rel_posix, full_path) in files {
        if let Some(ref allowed) = filter_set
            && !allowed.contains(&rel_posix)
        {
            continue;
        }
        scanned_set.insert(rel_posix.clone());
        inspect_repo_file(
            repo_root,
            &rel_posix,
            &full_path,
            today_ymd,
            python_active,
            fitness.as_ref(),
            &mut errors,
            &mut warnings,
        );
    }

    VerifyReport {
        ok: errors.is_empty(),
        agents_lines,
        errors,
        warnings,
        scanned_files: scanned_set.len(),
    }
}

fn normalize_rel_posix(raw: &str) -> String {
    let norm = raw.trim().replace('\\', "/");
    norm.trim_start_matches("./").to_string()
}

fn verify_agents_hub(
    repo_root: &Path,
    max_agent_lines: usize,
    today_ymd: &str,
    scanned_set: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> usize {
    let agents_path = repo_root.join("AGENTS.md");
    if !agents_path.is_file() {
        errors.push("Root AGENTS.md is missing.".to_string());
        return 0;
    }
    scanned_set.insert("AGENTS.md".to_string());
    let content = match fs::read_to_string(&agents_path) {
        Ok(text) => text,
        Err(err) => {
            errors.push(format!("Failed to read AGENTS.md: {err}"));
            return 0;
        }
    };

    let agents_lines = content.lines().count();
    if agents_lines >= max_agent_lines {
        errors.push(format!(
            "AGENTS.md has {agents_lines} lines (must be < {max_agent_lines})."
        ));
    } else if max_agent_lines >= 20 && agents_lines >= max_agent_lines.saturating_sub(10) {
        warnings.push(format!(
            "AGENTS.md has {agents_lines} lines, approaching limit (< {max_agent_lines})."
        ));
    }

    validate_markdown_doc(repo_root, "AGENTS.md", &content, errors);
    check_retire_when_tags("AGENTS.md", &content, today_ymd, warnings);
    agents_lines
}

fn verify_index_doc(
    repo_root: &Path,
    scanned_set: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    let index_path = repo_root.join(".agents/INDEX.md");
    if !index_path.is_file() {
        return;
    }
    scanned_set.insert(".agents/INDEX.md".to_string());
    if let Ok(content) = fs::read_to_string(&index_path) {
        validate_markdown_doc(repo_root, ".agents/INDEX.md", &content, errors);
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_repo_file(
    repo_root: &Path,
    rel_posix: &str,
    full_path: &Path,
    today_ymd: &str,
    python_active: bool,
    fitness: Option<&FitnessSpec>,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let Some(content) = read_utf8_file_bounded(full_path) else {
        return;
    };

    if is_checked_markdown_doc(rel_posix) {
        validate_markdown_doc(repo_root, rel_posix, &content, errors);
        if rel_posix.starts_with(".agents/rules/") {
            check_retire_when_tags(rel_posix, &content, today_ymd, warnings);
        }
    }

    if python_active && rel_posix.ends_with(".py") {
        scan_python_antipatterns(rel_posix, &content, errors);
    }

    if let Some(spec) = fitness {
        enforce_fitness_on_file(spec, rel_posix, &content, errors);
    }
}

fn is_checked_markdown_doc(rel_posix: &str) -> bool {
    if !rel_posix.ends_with(".md") || rel_posix == "AGENTS.md" || rel_posix == ".agents/INDEX.md" {
        return false;
    }
    rel_posix.starts_with(".agents/rules/")
        || rel_posix.starts_with(".agents/skills/")
        || rel_posix.starts_with("docs/")
}

fn read_utf8_file_bounded(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SCAN_FILE_BYTES {
        return None;
    }
    let raw = fs::read(path).ok()?;
    let probe_end = raw.len().min(BINARY_PROBE_BYTES);
    if raw.get(..probe_end).is_some_and(|s| s.contains(&0)) {
        return None;
    }
    std::str::from_utf8(&raw).ok().map(str::to_string)
}

// ---------------------------------------------------------------------------
// Markdown placeholders, case-exact relative links & `[retire-when: YYYY-MM-DD]`
// ---------------------------------------------------------------------------

fn validate_markdown_doc(
    repo_root: &Path,
    doc_rel_posix: &str,
    markdown: &str,
    errors: &mut Vec<String>,
) {
    for token in extract_placeholders(markdown, true) {
        errors.push(format!(
            "Unresolved placeholder '{{{{{token}}}}}' found in {doc_rel_posix}."
        ));
    }

    let doc_parent = Path::new(doc_rel_posix)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("");
    let in_rules_dir = doc_rel_posix.starts_with(".agents/rules/");
    let mut seen_targets = BTreeSet::new();

    let safe_md = mask_non_ascii_for_link_scan(markdown);
    for (_, target) in extract_relative_links(&safe_md) {
        if !seen_targets.insert(target.clone()) {
            continue;
        }
        let mut status = check_case_exact_relative_path(repo_root, doc_parent, &target);
        if matches!(status, LinkStatus::Missing)
            && in_rules_dir
            && let Some(rule_file) = single_rule_filename(&target)
        {
            let fallback = check_case_exact_relative_path(repo_root, ".agents/rules", rule_file);
            if !matches!(fallback, LinkStatus::Missing) {
                status = fallback;
            }
        }

        match status {
            LinkStatus::Valid => {}
            LinkStatus::EscapesRoot => {
                errors.push(format!(
                    "Relative link '{target}' in {doc_rel_posix} escapes repository root."
                ));
            }
            LinkStatus::WrongCase { expected, actual } => {
                errors.push(format!(
                    "Relative link '{target}' in {doc_rel_posix} has wrong filename casing (expected '{expected}', found '{actual}' on disk)."
                ));
            }
            LinkStatus::Missing => {
                errors.push(format!(
                    "Broken relative link '{target}' in {doc_rel_posix}."
                ));
            }
        }
    }
}

fn single_rule_filename(target: &str) -> Option<&str> {
    let clean = target.strip_prefix("./").unwrap_or(target);
    (!clean.contains('/') && !clean.contains('\\') && clean.ends_with(".md")).then_some(clean)
}

fn mask_non_ascii_for_link_scan(md: &str) -> String {
    if md.is_ascii() {
        return md.to_string();
    }
    md.chars()
        .map(|ch| if ch.is_ascii() { ch } else { '_' })
        .collect()
}

enum LinkStatus {
    Valid,
    EscapesRoot,
    WrongCase { expected: String, actual: String },
    Missing,
}

fn check_case_exact_relative_path(
    repo_root: &Path,
    base_rel_dir: &str,
    rel_target: &str,
) -> LinkStatus {
    let normalized_target = rel_target.replace('\\', "/");
    let rel_path = Path::new(&normalized_target);
    if rel_path.is_absolute() {
        return LinkStatus::EscapesRoot;
    }

    let mut components: Vec<String> = base_rel_dir
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_string)
        .collect();

    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => components.push(seg.to_string_lossy().into_owned()),
            Component::ParentDir => {
                if components.pop().is_none() {
                    return LinkStatus::EscapesRoot;
                }
            }
            Component::RootDir | Component::Prefix(_) => return LinkStatus::EscapesRoot,
        }
    }

    verify_components_case_exact(repo_root, &components)
}

fn verify_components_case_exact(repo_root: &Path, components: &[String]) -> LinkStatus {
    let mut cur_dir = repo_root.to_path_buf();
    for comp in components {
        let Ok(entries) = fs::read_dir(&cur_dir) else {
            return LinkStatus::Missing;
        };
        let mut exact_match = false;
        let mut ci_match: Option<String> = None;

        for entry in entries.flatten() {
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

fn check_retire_when_tags(
    doc_rel_posix: &str,
    markdown: &str,
    today_ymd: &str,
    warnings: &mut Vec<String>,
) {
    let stripped = strip_code_fences(markdown);
    for (idx, line) in stripped.split('\n').enumerate() {
        let line_no = idx + 1;
        let mut from = 0usize;
        while let Some(rel) = line.get(from..).and_then(|s| s.find("[retire-when:")) {
            let after_tag = from + rel + "[retire-when:".len();
            let Some(rest) = line.get(after_tag..) else {
                break;
            };
            let Some(close_rel) = rest.find(']') else {
                break;
            };
            let raw_val = rest.get(..close_rel).unwrap_or("").trim();
            if is_valid_iso_date(raw_val) && raw_val <= today_ymd {
                warnings.push(format!(
                    "[EXPIRED] {doc_rel_posix}:{line_no}: [retire-when: {raw_val}] expired (today is {today_ymd})."
                ));
            }
            from = after_tag + close_rel + 1;
        }
    }
}

fn is_valid_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits_ok = b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit);
    if !digits_ok {
        return false;
    }
    let month = (b[5] - b'0') * 10 + (b[6] - b'0');
    let day = (b[8] - b'0') * 10 + (b[9] - b'0');
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

// ---------------------------------------------------------------------------
// `.agents/fitness.json` loader & Thompson-NFA rule enforcement
// ---------------------------------------------------------------------------

fn load_fitness_spec(repo_root: &Path, errors: &mut Vec<String>) -> Option<FitnessSpec> {
    let path = repo_root.join(FITNESS_REL_PATH);
    if !path.is_file() {
        return None;
    }
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(err) => {
            errors.push(format!("Failed to read {FITNESS_REL_PATH}: {err}"));
            return None;
        }
    };
    let parsed = match parse_json(&raw) {
        Ok(val) => val,
        Err(err) => {
            errors.push(format!("Malformed {FITNESS_REL_PATH} (fail-closed): {err}"));
            return None;
        }
    };
    let Some(obj) = parsed.as_object() else {
        errors.push(format!(
            "Malformed {FITNESS_REL_PATH}: root must be a JSON object."
        ));
        return None;
    };

    let mut spec = FitnessSpec {
        max_agent_lines: parse_max_agent_lines(obj, errors),
        ..FitnessSpec::default()
    };
    parse_max_file_lines_rules(obj, &mut spec.max_file_lines, errors);
    parse_banned_pattern_rules(obj, &mut spec.banned_patterns, errors);
    parse_import_rules(obj, &mut spec.import_rules, errors);
    Some(spec)
}

fn parse_max_agent_lines(
    obj: &BTreeMap<String, JsonValue>,
    errors: &mut Vec<String>,
) -> Option<usize> {
    let val = obj.get("maxAgentLines")?;
    if matches!(val, JsonValue::Null) {
        return None;
    }
    match val.as_i64().and_then(|n| usize::try_from(n).ok()) {
        Some(n) if n >= 1 => Some(n),
        _ => {
            errors.push(format!(
                "Invalid maxAgentLines in {FITNESS_REL_PATH}: expected positive integer."
            ));
            None
        }
    }
}

fn compile_exclude_globs(
    item_obj: &BTreeMap<String, JsonValue>,
    context: &str,
    errors: &mut Vec<String>,
) -> Option<(Vec<String>, Vec<GlobMatcher>)> {
    let Some(raw_val) = item_obj.get("excludeGlobs") else {
        return Some((Vec::new(), Vec::new()));
    };
    let Some(arr) = raw_val.as_array() else {
        errors.push(format!(
            "Invalid excludeGlobs in {FITNESS_REL_PATH} ({context}): expected string array."
        ));
        return None;
    };
    let mut raw_strs = Vec::with_capacity(arr.len());
    let mut matchers = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(pat) = entry.as_str() else {
            errors.push(format!(
                "Invalid excludeGlobs entry in {FITNESS_REL_PATH} ({context}): expected string."
            ));
            return None;
        };
        match GlobMatcher::compile(pat) {
            Ok(m) => {
                raw_strs.push(pat.to_string());
                matchers.push(m);
            }
            Err(err) => {
                errors.push(format!(
                    "Invalid exclude glob '{pat}' in {FITNESS_REL_PATH} ({context}): {err}"
                ));
                return None;
            }
        }
    }
    Some((raw_strs, matchers))
}

fn parse_max_file_lines_rules(
    obj: &BTreeMap<String, JsonValue>,
    out: &mut Vec<MaxFileLinesRule>,
    errors: &mut Vec<String>,
) {
    let Some(val) = obj.get("maxFileLines") else {
        return;
    };
    let Some(arr) = val.as_array() else {
        errors.push(format!(
            "Invalid maxFileLines in {FITNESS_REL_PATH}: expected array."
        ));
        return;
    };

    for (idx, item) in arr.iter().enumerate() {
        let ctx = format!("maxFileLines[{idx}]");
        let Some(m) = item.as_object() else {
            errors.push(format!(
                "Invalid {ctx} in {FITNESS_REL_PATH}: expected object."
            ));
            continue;
        };
        let Some(glob_str) = m.get("glob").and_then(JsonValue::as_str) else {
            errors.push(format!(
                "Missing string 'glob' in {FITNESS_REL_PATH} ({ctx})."
            ));
            continue;
        };
        let Some(max_lines) = m
            .get("maxLines")
            .and_then(JsonValue::as_i64)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n >= 1)
        else {
            errors.push(format!(
                "Invalid 'maxLines' in {FITNESS_REL_PATH} ({ctx}): expected positive integer."
            ));
            continue;
        };
        let glob = match GlobMatcher::compile(glob_str) {
            Ok(g) => g,
            Err(err) => {
                errors.push(format!(
                    "Invalid glob '{glob_str}' in {FITNESS_REL_PATH} ({ctx}): {err}"
                ));
                continue;
            }
        };
        let Some((_, excludes)) = compile_exclude_globs(m, &ctx, errors) else {
            continue;
        };
        let label = m
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or(glob_str)
            .to_string();
        out.push(MaxFileLinesRule {
            label,
            glob,
            excludes,
            max_lines,
        });
    }
}

fn parse_banned_pattern_rules(
    obj: &BTreeMap<String, JsonValue>,
    out: &mut Vec<BannedPatternRule>,
    errors: &mut Vec<String>,
) {
    let Some(val) = obj.get("bannedPatterns") else {
        return;
    };
    let Some(arr) = val.as_array() else {
        errors.push(format!(
            "Invalid bannedPatterns in {FITNESS_REL_PATH}: expected array."
        ));
        return;
    };

    for (idx, item) in arr.iter().enumerate() {
        let ctx = format!("bannedPatterns[{idx}]");
        let Some(m) = item.as_object() else {
            errors.push(format!(
                "Invalid {ctx} in {FITNESS_REL_PATH}: expected object."
            ));
            continue;
        };
        let Some(name) = m
            .get("name")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            errors.push(format!("Missing 'name' in {FITNESS_REL_PATH} ({ctx})."));
            continue;
        };
        let Some(glob_str) = m.get("glob").and_then(JsonValue::as_str) else {
            errors.push(format!("Missing 'glob' in {FITNESS_REL_PATH} ({ctx})."));
            continue;
        };
        let Some(pat_str) = m.get("pattern").and_then(JsonValue::as_str) else {
            errors.push(format!("Missing 'pattern' in {FITNESS_REL_PATH} ({ctx})."));
            continue;
        };
        let glob = match GlobMatcher::compile(glob_str) {
            Ok(g) => g,
            Err(err) => {
                errors.push(format!(
                    "Invalid glob '{glob_str}' in {FITNESS_REL_PATH} ({name}): {err}"
                ));
                continue;
            }
        };
        let regex = match NfaRegex::compile(pat_str) {
            Ok(r) => r,
            Err(err) => {
                errors.push(format!(
                    "Invalid regex '{pat_str}' in {FITNESS_REL_PATH} ({name}): {err}"
                ));
                continue;
            }
        };
        let Some((raw_excludes, excludes)) = compile_exclude_globs(m, name, errors) else {
            continue;
        };
        let excludes_tests = raw_excludes
            .iter()
            .any(|g| g.to_ascii_lowercase().contains("test"));
        out.push(BannedPatternRule {
            name: name.to_string(),
            glob,
            excludes,
            excludes_tests,
            regex,
        });
    }
}

fn parse_import_rules(
    obj: &BTreeMap<String, JsonValue>,
    out: &mut Vec<ImportRule>,
    errors: &mut Vec<String>,
) {
    let Some(val) = obj.get("importRules") else {
        return;
    };
    let Some(arr) = val.as_array() else {
        errors.push(format!(
            "Invalid importRules in {FITNESS_REL_PATH}: expected array."
        ));
        return;
    };

    for (idx, item) in arr.iter().enumerate() {
        let ctx = format!("importRules[{idx}]");
        let Some(m) = item.as_object() else {
            errors.push(format!(
                "Invalid {ctx} in {FITNESS_REL_PATH}: expected object."
            ));
            continue;
        };
        let Some(from_str) = m.get("fromGlob").and_then(JsonValue::as_str) else {
            errors.push(format!("Missing 'fromGlob' in {FITNESS_REL_PATH} ({ctx})."));
            continue;
        };
        let from_glob = match GlobMatcher::compile(from_str) {
            Ok(g) => g,
            Err(err) => {
                errors.push(format!(
                    "Invalid fromGlob '{from_str}' in {FITNESS_REL_PATH} ({ctx}): {err}"
                ));
                continue;
            }
        };
        let Some((_, excludes)) = compile_exclude_globs(m, &ctx, errors) else {
            continue;
        };
        let Some(forbid_patterns) = compile_forbid_import_patterns(m, &ctx, errors) else {
            continue;
        };
        let label = m
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or(from_str)
            .to_string();
        let reason = m
            .get("reason")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        out.push(ImportRule {
            label,
            from_glob,
            excludes,
            forbid_patterns,
            reason,
        });
    }
}

fn compile_forbid_import_patterns(
    m: &BTreeMap<String, JsonValue>,
    ctx: &str,
    errors: &mut Vec<String>,
) -> Option<Vec<(String, NfaRegex)>> {
    let mut raw_pats = Vec::new();
    if let Some(arr_val) = m.get("forbidImportPatterns") {
        let Some(arr) = arr_val.as_array() else {
            errors.push(format!(
                "Invalid 'forbidImportPatterns' in {FITNESS_REL_PATH} ({ctx}): expected string array."
            ));
            return None;
        };
        for p in arr {
            let Some(s) = p.as_str() else {
                errors.push(format!(
                    "Invalid pattern entry in {FITNESS_REL_PATH} ({ctx}): expected string."
                ));
                return None;
            };
            raw_pats.push(s.to_string());
        }
    }
    if let Some(single_val) = m.get("forbidImportPattern") {
        let Some(s) = single_val.as_str() else {
            errors.push(format!(
                "Invalid 'forbidImportPattern' in {FITNESS_REL_PATH} ({ctx}): expected string."
            ));
            return None;
        };
        raw_pats.push(s.to_string());
    }
    if raw_pats.is_empty() {
        errors.push(format!(
            "Missing 'forbidImportPatterns' in {FITNESS_REL_PATH} ({ctx})."
        ));
        return None;
    }

    let mut compiled = Vec::with_capacity(raw_pats.len());
    for raw in raw_pats {
        match NfaRegex::compile(&raw) {
            Ok(re) => compiled.push((raw, re)),
            Err(err) => {
                errors.push(format!(
                    "Invalid regex '{raw}' in {FITNESS_REL_PATH} ({ctx}): {err}"
                ));
                return None;
            }
        }
    }
    Some(compiled)
}

fn matches_glob_and_not_excluded(
    rel_posix: &str,
    glob: &GlobMatcher,
    excludes: &[GlobMatcher],
) -> bool {
    glob.is_match(rel_posix) && !excludes.iter().any(|ex| ex.is_match(rel_posix))
}

fn enforce_fitness_on_file(
    spec: &FitnessSpec,
    rel_posix: &str,
    content: &str,
    errors: &mut Vec<String>,
) {
    let is_rust = rel_posix.ends_with(".rs");
    let line_count = content.lines().count();

    for rule in &spec.max_file_lines {
        if matches_glob_and_not_excluded(rel_posix, &rule.glob, &rule.excludes)
            && line_count > rule.max_lines
        {
            errors.push(format!(
                "Fitness maxFileLines ({}) exceeded in {rel_posix}: {line_count} lines > {}.",
                rule.label, rule.max_lines
            ));
        }
    }

    if rel_posix != FITNESS_REL_PATH && !spec.banned_patterns.is_empty() {
        let mut rust_test_stripped: Option<String> = None;
        for rule in &spec.banned_patterns {
            if !matches_glob_and_not_excluded(rel_posix, &rule.glob, &rule.excludes) {
                continue;
            }
            let target = if is_rust && rule.excludes_tests {
                rust_test_stripped
                    .get_or_insert_with(|| blank_rust_cfg_test_blocks(content))
                    .as_str()
            } else {
                content
            };
            if let Some(line_no) = first_matching_line(&rule.regex, target) {
                errors.push(format!(
                    "Fitness bannedPattern '{}' matched in {rel_posix}:{line_no}.",
                    rule.name
                ));
            }
        }
    }

    if !spec.import_rules.is_empty() {
        let mut rust_scrubbed: Option<String> = None;
        for rule in &spec.import_rules {
            if !matches_glob_and_not_excluded(rel_posix, &rule.from_glob, &rule.excludes) {
                continue;
            }
            let target = if is_rust {
                rust_scrubbed
                    .get_or_insert_with(|| scrub_rust_comments_and_strings(content, true))
                    .as_str()
            } else {
                content
            };
            for (pat_str, regex) in &rule.forbid_patterns {
                if let Some(line_no) = first_matching_line(regex, target) {
                    let suffix = rule
                        .reason
                        .as_deref()
                        .map(|r| format!(" ({r})"))
                        .unwrap_or_default();
                    errors.push(format!(
                        "Fitness importRule '{}' violated in {rel_posix}:{line_no} by '{pat_str}'{suffix}",
                        rule.label
                    ));
                }
            }
        }
    }
}

fn first_matching_line(regex: &NfaRegex, text: &str) -> Option<usize> {
    if !regex.is_match(text) {
        return None;
    }
    for (idx, line) in text.lines().enumerate() {
        if regex.is_match(line) {
            return Some(idx + 1);
        }
    }
    Some(1)
}

/// Blanks `#[cfg(test)]` and `#[test]` items/blocks in Rust source while keeping all
/// production comments and string literals intact so banned-token/secret patterns still fire.
fn blank_rust_cfg_test_blocks(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut pending_test_item = false;
    let mut sig_delim_depth = 0usize;
    let mut test_brace_depth = 0usize;

    while i < len {
        let in_test = pending_test_item || test_brace_depth > 0;
        if let Some(end) = skip_rust_comment_or_literal(bytes, i) {
            append_slice_or_blank(src, i, end, in_test, &mut out);
            i = end;
            continue;
        }

        if test_brace_depth == 0
            && bytes[i] == b'#'
            && bytes.get(i + 1) == Some(&b'[')
            && let Some(end) = find_attr_close(bytes, i + 2)
            && let Some(inner) = src.get(i + 2..end - 1)
        {
            if is_cfg_test_or_test_attr(inner) {
                pending_test_item = true;
                sig_delim_depth = 0;
            }
            if pending_test_item {
                append_slice_or_blank(src, i, end, true, &mut out);
                i = end;
                continue;
            }
        }

        let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        let b = bytes[i];
        if pending_test_item {
            match b {
                b'(' | b'[' => sig_delim_depth += 1,
                b')' | b']' => sig_delim_depth = sig_delim_depth.saturating_sub(1),
                b'{' if sig_delim_depth == 0 => {
                    pending_test_item = false;
                    test_brace_depth = 1;
                }
                b';' if sig_delim_depth == 0 => pending_test_item = false,
                _ => {}
            }
            out.push(if ch == '\n' { '\n' } else { ' ' });
        } else if test_brace_depth > 0 {
            if b == b'{' {
                test_brace_depth += 1;
            } else if b == b'}' {
                test_brace_depth -= 1;
            }
            out.push(if ch == '\n' { '\n' } else { ' ' });
        } else {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    out
}

fn append_slice_or_blank(src: &str, start: usize, end: usize, blank: bool, out: &mut String) {
    let Some(slice) = src.get(start..end) else {
        return;
    };
    if !blank {
        out.push_str(slice);
        return;
    }
    for ch in slice.chars() {
        out.push(if ch == '\n' { '\n' } else { ' ' });
    }
}

fn skip_rust_comment_or_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let b = *bytes.get(i)?;
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        let mut cur = i + 2;
        while cur < bytes.len() && bytes[cur] != b'\n' {
            cur += 1;
        }
        return Some(cur);
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        return Some(skip_nested_block_comment(bytes, i + 2));
    }
    if let Some(end) = skip_raw_string(bytes, i) {
        return Some(end);
    }
    let prev_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
    if matches!(b, b'b' | b'c') && !prev_ident && bytes.get(i + 1) == Some(&b'"') {
        return Some(skip_quoted_string(bytes, i + 2));
    }
    if b == b'"' {
        return Some(skip_quoted_string(bytes, i + 1));
    }
    None
}

fn skip_nested_block_comment(bytes: &[u8], mut i: usize) -> usize {
    let mut depth = 1usize;
    while i < bytes.len() && depth > 0 {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        return None;
    }
    let mut idx = if matches!(bytes[start], b'b' | b'c') && bytes.get(start + 1) == Some(&b'r') {
        start + 2
    } else if bytes[start] == b'r' {
        start + 1
    } else {
        return None;
    };
    let mut hashes = 0usize;
    while bytes.get(idx) == Some(&b'#') {
        hashes += 1;
        idx += 1;
    }
    if bytes.get(idx) != Some(&b'"') {
        return None;
    }
    idx += 1;
    while idx < bytes.len() {
        if bytes[idx] == b'"' && (0..hashes).all(|off| bytes.get(idx + 1 + off) == Some(&b'#')) {
            return Some(idx + 1 + hashes);
        }
        idx += 1;
    }
    Some(bytes.len())
}

fn skip_quoted_string(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
        } else if bytes[i] == b'"' {
            return i + 1;
        } else {
            i += 1;
        }
    }
    bytes.len()
}

fn find_attr_close(bytes: &[u8], mut i: usize) -> Option<usize> {
    let mut depth = 1usize;
    while i < bytes.len() {
        if let Some(end) = skip_rust_comment_or_literal(bytes, i) {
            i = end;
            continue;
        }
        match bytes[i] {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_cfg_test_or_test_attr(inner: &str) -> bool {
    let compact: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    compact == "cfg(test)"
        || compact == "test"
        || compact.ends_with("::test")
        || compact.starts_with("cfg(all(test,")
        || compact.ends_with(",test))")
}

// ---------------------------------------------------------------------------
// Directory collector & pack-scoped Python anti-pattern scan
// ---------------------------------------------------------------------------

fn collect_repo_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if ft.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                collect_repo_files(root, &path, out);
            }
        } else if ft.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push((rel.to_string_lossy().replace('\\', "/"), path));
        }
    }
}

fn scan_python_antipatterns(rel_posix: &str, content: &str, errors: &mut Vec<String>) {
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
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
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
        fs::create_dir_all(dir.path().join(".agents/rules/sub")).unwrap();
        fs::write(dir.path().join(".agents/INDEX.md"), "# Index\n").unwrap();
        fs::write(dir.path().join(".agents/rules/engineering.md"), "# Eng\n").unwrap();
        fs::write(
            dir.path().join(".agents/rules/sub/arch.md"),
            "Extends [engineering](./engineering.md).\n",
        )
        .unwrap();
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
        assert_eq!(report.agents_lines, 7);
        assert!(report.scanned_files >= 4);
    }

    #[test]
    fn detects_line_budget_placeholder_broken_links_and_expired_retire_when() {
        let dir = TempDir::new("errors");
        fs::create_dir_all(dir.path().join(".agents/rules")).unwrap();
        fs::create_dir_all(dir.path().join("docs")).unwrap();
        fs::write(dir.path().join(".agents/INDEX.md"), "# Index\n").unwrap();
        fs::write(
            dir.path().join(".agents/rules/legacy.md"),
            "- Temporary shim [retire-when: 2020-01-01]\n- Future [retire-when: 2099-12-31]\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("docs/arch.md"),
            "Unresolved {{ARCHITECTURE_OVERVIEW}} and [dead](./nope.md).\n",
        )
        .unwrap();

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
                .any(|e| e.contains("{{ARCHITECTURE_OVERVIEW}}"))
        );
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
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("[EXPIRED]"));
    }

    #[test]
    fn enforces_fitness_json_fail_closed_banned_patterns_imports_and_filtered_mode() {
        let dir = TempDir::new("fitness");
        fs::write(dir.path().join("AGENTS.md"), "# Clean\n").unwrap();
        fs::create_dir_all(dir.path().join(".agents")).unwrap();
        fs::create_dir_all(dir.path().join("src/core")).unwrap();

        // 1. Malformed fitness.json fails closed
        fs::write(dir.path().join(".agents/fitness.json"), "{bad json").unwrap();
        assert!(!run_verify(dir.path(), &RepoConfig::default()).ok);

        // 2. Valid fitness.json with maxAgentLines, maxFileLines, bannedPatterns, importRules
        let dbg_pat = concat!("dbg", r#"!\\("#);
        let fitness_json = format!(
            r#"{{
              "maxAgentLines": 50,
              "maxFileLines": [{{"glob": "src/**/*.rs", "maxLines": 5}}],
              "bannedPatterns": [
                {{"name": "no-dbg", "glob": "src/**/*.rs", "excludeGlobs": ["**/tests/**"], "pattern": "{dbg_pat}"}},
                {{"name": "no-secret-lit", "glob": "src/**/*.rs", "excludeGlobs": ["**/tests/**"], "pattern": "TOPSECRET_[0-9]+"}}
              ],
              "importRules": [
                {{"fromGlob": "src/core/**/*.rs", "forbidImportPatterns": ["\\bui_layer\\b"], "reason": "core cannot import ui"}}
              ]
            }}"#
        );
        fs::write(dir.path().join(".agents/fitness.json"), fitness_json).unwrap();

        // Doc comment mentioning ui_layer and inline #[cfg(test)] with dbg macro MUST NOT false-positive
        let dbg_call = concat!("dbg", "!(42);");
        fs::write(
            dir.path().join("src/core/clean.rs"),
            format!(
                "//! Mentions ui_layer in comment only.\npub fn ok() {{}}\n#[cfg(test)]\nmod tests {{ #[test] fn t() {{ {dbg_call} let _ = \"TOPSECRET_99\"; }} }}\n"
            ),
        )
        .unwrap();
        let clean_rep = run_verify(dir.path(), &RepoConfig::default());
        assert!(
            clean_rep.ok,
            "unexpected fitness errors: {:?}",
            clean_rep.errors
        );

        // Violating file triggers maxFileLines, bannedPatterns (even in prod string), and importRules
        fs::write(
            dir.path().join("src/core/bad.rs"),
            format!(
                "use crate::ui_layer;\npub fn bad() {{\n  let _s = \"TOPSECRET_123\";\n  {dbg_call}\n}}\n// line 6\n"
            ),
        )
        .unwrap();
        let full_rep = run_verify(dir.path(), &RepoConfig::default());
        assert!(!full_rep.ok);
        assert_eq!(full_rep.errors.len(), 4);

        // Filtered verify scoped only to clean.rs skips bad.rs
        let filtered = run_verify_filtered(
            dir.path(),
            &RepoConfig::default(),
            Some(&["src/core/clean.rs".to_string()]),
        );
        assert!(filtered.ok, "filtered errors: {:?}", filtered.errors);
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
        fs::create_dir_all(dir.path().join("templates")).unwrap();
        fs::write(
            dir.path().join("templates/sample.py"),
            "subprocess.run('ls', shell=True)\n",
        )
        .unwrap();

        assert!(run_verify(dir.path(), &RepoConfig::default()).ok);

        let with_py = run_verify(
            dir.path(),
            &RepoConfig {
                packs: vec!["python".to_string()],
                ..RepoConfig::default()
            },
        );
        assert!(!with_py.ok);
        assert_eq!(with_py.errors.len(), 2);
    }

    #[test]
    fn dogfood_repo_hub_docs_and_mcp_crate_pass_fitness_and_links() {
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .unwrap()
            .to_path_buf();
        let cfg = RepoConfig::load_or_default(&workspace_root).unwrap();

        let mut all_files = Vec::new();
        collect_repo_files(&workspace_root, &workspace_root, &mut all_files);
        let scoped: Vec<String> = all_files
            .into_iter()
            .map(|(rel, _)| rel)
            .filter(|rel| {
                rel.starts_with("crates/interlinked-mcp/")
                    || rel.starts_with(".agents/")
                    || rel.starts_with("docs/")
            })
            .collect();

        let rep = run_verify_filtered(&workspace_root, &cfg, Some(&scoped));
        assert!(
            rep.ok,
            "dogfood verify errors on repo hub/docs/interlinked-mcp: {:?}",
            rep.errors
        );
        assert!(
            rep.warnings.is_empty(),
            "dogfood verify warnings: {:?}",
            rep.warnings
        );
    }
}
