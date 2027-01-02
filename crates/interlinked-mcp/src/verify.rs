//! Repository harness verification (`AGENTS.md` budget, placeholder parity,
//! case-exact relative link validation, `retire-when` expiry, `.agents/fitness.json`
//! Thompson-NFA rules, and pack-scoped security anti-pattern scans).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};

use interlinked_core::config::RepoConfig;
use interlinked_core::fs_walk::{
    filter_existing_rel_paths, list_repo_files, parallel_map_chunks, read_utf8_bounded_single_open,
};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::markdown::{
    extract_placeholders, extract_relative_links, strip_code_fences, strip_inline_code,
};
use interlinked_core::pattern::{GlobMatcher, NfaRegex};
use interlinked_core::source_scan::{
    blank_rust_cfg_test_blocks, scrub_hash_comments_and_strings, scrub_rust_comments_and_strings,
};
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
const VERIFY_PARALLEL_CHUNK_SIZE: usize = 32;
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

struct DirListing {
    exact: HashSet<String>,
    lower_to_actual: HashMap<String, String>,
}

#[derive(Default)]
struct DirCaseCache {
    dirs: RwLock<HashMap<PathBuf, Option<Arc<DirListing>>>>,
}

impl DirCaseCache {
    fn verify_components<S: AsRef<str>>(&self, repo_root: &Path, components: &[S]) -> LinkStatus {
        let mut cur_dir = repo_root.to_path_buf();
        for raw in components {
            let comp = raw.as_ref();
            let Some(listing) = self.get_or_read(&cur_dir) else {
                return LinkStatus::Missing;
            };
            if listing.exact.contains(comp) {
                cur_dir.push(comp);
            } else if let Some(actual) = listing.lower_to_actual.get(&comp.to_ascii_lowercase()) {
                return LinkStatus::WrongCase {
                    expected: comp.to_string(),
                    actual: actual.clone(),
                };
            } else {
                return LinkStatus::Missing;
            }
        }
        LinkStatus::Valid
    }

    fn get_or_read(&self, dir: &Path) -> Option<Arc<DirListing>> {
        {
            let guard = self
                .dirs
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cached) = guard.get(dir) {
                return cached.clone();
            }
        }
        let loaded = read_dir_listing(dir).map(Arc::new);
        let mut guard = self
            .dirs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entry(dir.to_path_buf()).or_insert(loaded).clone()
    }
}

fn read_dir_listing(dir: &Path) -> Option<DirListing> {
    let entries = fs::read_dir(dir).ok()?;
    let mut exact = HashSet::new();
    let mut lower_to_actual: HashMap<String, String> = HashMap::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        lower_to_actual
            .entry(lower)
            .and_modify(|existing| {
                if name < *existing {
                    *existing = name.clone();
                }
            })
            .or_insert_with(|| name.clone());
        exact.insert(name);
    }
    Some(DirListing {
        exact,
        lower_to_actual,
    })
}

struct VerifyCtx<'a> {
    repo_root: &'a Path,
    dir_cache: &'a DirCaseCache,
    today_ymd: &'a str,
    python_active: bool,
    fitness: Option<&'a FitnessSpec>,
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

    let dir_cache = DirCaseCache::default();
    let python_active = cfg
        .packs
        .iter()
        .any(|p| p.trim().eq_ignore_ascii_case("python"));

    let ctx = VerifyCtx {
        repo_root,
        dir_cache: &dir_cache,
        today_ymd,
        python_active,
        fitness: fitness.as_ref(),
    };

    let (agents_lines, has_agents_hub) =
        verify_agents_hub(&ctx, max_agent_lines, &mut errors, &mut warnings);
    let has_index_doc = verify_index_doc(&ctx, &mut errors);

    let active_files: Vec<String> = match changed_files {
        Some(list) => filter_existing_rel_paths(repo_root, list, SKIP_DIRS),
        None => list_repo_files(repo_root, SKIP_DIRS),
    };

    let per_file = parallel_map_chunks(&active_files, VERIFY_PARALLEL_CHUNK_SIZE, |rel_posix| {
        inspect_repo_file(&ctx, rel_posix)
    });

    for (mut file_errors, mut file_warnings) in per_file {
        errors.append(&mut file_errors);
        warnings.append(&mut file_warnings);
    }

    let living_drifts = crate::living_spec::scan_living_specs(repo_root, &active_files);
    crate::living_spec::apply_living_spec_policy(cfg, &living_drifts, &mut errors, &mut warnings);

    let mut scanned_files = active_files.len();
    if has_agents_hub && !active_files.iter().any(|s| s == "AGENTS.md") {
        scanned_files += 1;
    }
    if has_index_doc && !active_files.iter().any(|s| s == ".agents/INDEX.md") {
        scanned_files += 1;
    }

    VerifyReport {
        ok: errors.is_empty(),
        agents_lines,
        errors,
        warnings,
        scanned_files,
    }
}

fn verify_agents_hub(
    ctx: &VerifyCtx<'_>,
    max_agent_lines: usize,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> (usize, bool) {
    let agents_path = ctx.repo_root.join("AGENTS.md");
    if !agents_path.is_file() {
        errors.push("Root AGENTS.md is missing.".to_string());
        return (0, false);
    }
    let content = match fs::read_to_string(&agents_path) {
        Ok(text) => text,
        Err(err) => {
            errors.push(format!("Failed to read AGENTS.md: {err}"));
            return (0, true);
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

    if let LinkStatus::WrongCase { expected, actual } = ctx
        .dir_cache
        .verify_components(ctx.repo_root, &["AGENTS.md"])
    {
        errors.push(format!(
            "Root AGENTS.md has wrong filename casing (expected '{expected}', found '{actual}' on disk)."
        ));
    }

    validate_markdown_doc(ctx.repo_root, ctx.dir_cache, "AGENTS.md", &content, errors);
    check_retire_when_tags("AGENTS.md", &content, ctx.today_ymd, warnings);
    (agents_lines, true)
}

fn verify_index_doc(ctx: &VerifyCtx<'_>, errors: &mut Vec<String>) -> bool {
    let index_path = ctx.repo_root.join(".agents/INDEX.md");
    if !index_path.is_file() {
        return false;
    }
    if let LinkStatus::WrongCase { expected, actual } = ctx
        .dir_cache
        .verify_components(ctx.repo_root, &[".agents", "INDEX.md"])
    {
        errors.push(format!(
            ".agents/INDEX.md has wrong filename casing (expected '{expected}', found '{actual}' on disk)."
        ));
    }
    if let Ok(content) = fs::read_to_string(&index_path) {
        validate_markdown_doc(
            ctx.repo_root,
            ctx.dir_cache,
            ".agents/INDEX.md",
            &content,
            errors,
        );
    }
    true
}

fn file_needs_content_read(
    rel_posix: &str,
    python_active: bool,
    fitness: Option<&FitnessSpec>,
) -> bool {
    if has_skipped_binary_extension(rel_posix) {
        return false;
    }
    if is_checked_markdown_doc(rel_posix)
        || (python_active && rel_posix.ends_with(".py") && !is_nonprod_python_path(rel_posix))
    {
        return true;
    }
    fitness.is_some_and(|spec| fitness_applies_to_file(spec, rel_posix))
}

fn has_skipped_binary_extension(rel_posix: &str) -> bool {
    let Some(ext) = Path::new(rel_posix).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    if ext.is_empty() || ext.len() > 8 || !ext.is_ascii() {
        return false;
    }
    let mut lower_buf = [0u8; 8];
    for (dst, src) in lower_buf.iter_mut().zip(ext.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    matches!(
        &lower_buf[..ext.len()],
        b"png"
            | b"jpg"
            | b"jpeg"
            | b"gif"
            | b"webp"
            | b"bmp"
            | b"ico"
            | b"tiff"
            | b"tga"
            | b"exr"
            | b"hdr"
            | b"dds"
            | b"ktx2"
            | b"woff"
            | b"woff2"
            | b"ttf"
            | b"otf"
            | b"eot"
            | b"pdf"
            | b"zip"
            | b"gz"
            | b"bz2"
            | b"xz"
            | b"zst"
            | b"7z"
            | b"tar"
            | b"rar"
            | b"wasm"
            | b"spv"
            | b"bc"
            | b"pch"
            | b"o"
            | b"obj"
            | b"a"
            | b"lib"
            | b"so"
            | b"dylib"
            | b"dll"
            | b"exe"
            | b"pdb"
            | b"rlib"
            | b"rmeta"
            | b"pyc"
            | b"pyo"
            | b"class"
            | b"jar"
            | b"mp3"
            | b"mp4"
            | b"wav"
            | b"ogg"
            | b"flac"
            | b"webm"
            | b"mov"
            | b"avi"
            | b"glb"
            | b"gltf"
            | b"fbx"
            | b"bin"
            | b"dat"
            | b"idx"
            | b"pack"
            | b"sqlite"
            | b"db"
            | b"mo"
    )
}

fn fitness_applies_to_file(spec: &FitnessSpec, rel_posix: &str) -> bool {
    if spec
        .max_file_lines
        .iter()
        .any(|r| matches_glob_and_not_excluded(rel_posix, &r.glob, &r.excludes))
    {
        return true;
    }
    if rel_posix != FITNESS_REL_PATH
        && spec
            .banned_patterns
            .iter()
            .any(|r| matches_glob_and_not_excluded(rel_posix, &r.glob, &r.excludes))
    {
        return true;
    }
    spec.import_rules
        .iter()
        .any(|r| matches_glob_and_not_excluded(rel_posix, &r.from_glob, &r.excludes))
}

fn inspect_repo_file(ctx: &VerifyCtx<'_>, rel_posix: &str) -> (Vec<String>, Vec<String>) {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    if !file_needs_content_read(rel_posix, ctx.python_active, ctx.fitness) {
        return (errors, warnings);
    }

    let full_path = ctx.repo_root.join(rel_posix);
    let Some(content) = read_utf8_bounded_single_open(&full_path, MAX_SCAN_FILE_BYTES) else {
        return (errors, warnings);
    };

    if is_checked_markdown_doc(rel_posix) {
        validate_markdown_doc(
            ctx.repo_root,
            ctx.dir_cache,
            rel_posix,
            &content,
            &mut errors,
        );
        if rel_posix.starts_with(".agents/rules/") {
            check_retire_when_tags(rel_posix, &content, ctx.today_ymd, &mut warnings);
        }
    }

    if ctx.python_active && rel_posix.ends_with(".py") {
        scan_python_antipatterns(rel_posix, &content, &mut errors);
    }

    if let Some(spec) = ctx.fitness {
        enforce_fitness_on_file(spec, rel_posix, &content, &mut errors);
    }

    (errors, warnings)
}

fn is_checked_markdown_doc(rel_posix: &str) -> bool {
    if !rel_posix.ends_with(".md") || rel_posix == "AGENTS.md" || rel_posix == ".agents/INDEX.md" {
        return false;
    }
    rel_posix.starts_with(".agents/rules/")
        || rel_posix.starts_with(".agents/skills/")
        || rel_posix.starts_with("docs/")
}

// ---------------------------------------------------------------------------
// Markdown placeholders, case-exact relative links & `[retire-when: YYYY-MM-DD]`
// ---------------------------------------------------------------------------

fn validate_markdown_doc(
    repo_root: &Path,
    dir_cache: &DirCaseCache,
    doc_rel_posix: &str,
    markdown: &str,
    errors: &mut Vec<String>,
) {
    let placeholder_buf: String;
    let placeholder_md = if doc_rel_posix.starts_with("docs/") {
        let unfenced = strip_code_fences(markdown);
        let mut buf = String::with_capacity(unfenced.len());
        for (idx, line) in unfenced.split('\n').enumerate() {
            if idx > 0 {
                buf.push('\n');
            }
            buf.push_str(&strip_inline_code(line));
        }
        placeholder_buf = buf;
        placeholder_buf.as_str()
    } else {
        markdown
    };

    for token in extract_placeholders(placeholder_md, true) {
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

    for (_, target) in extract_relative_links(markdown) {
        if !seen_targets.insert(target.clone()) {
            continue;
        }
        let mut status = check_case_exact_relative_path(repo_root, dir_cache, doc_parent, &target);
        if matches!(status, LinkStatus::Missing)
            && in_rules_dir
            && let Some(rule_file) = single_rule_filename(&target)
        {
            let fallback =
                check_case_exact_relative_path(repo_root, dir_cache, ".agents/rules", rule_file);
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

enum LinkStatus {
    Valid,
    EscapesRoot,
    WrongCase { expected: String, actual: String },
    Missing,
}

fn check_case_exact_relative_path(
    repo_root: &Path,
    dir_cache: &DirCaseCache,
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

    dir_cache.verify_components(repo_root, &components)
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

    let mut rust_scrubbed_no_tests: Option<String> = None;
    let mut rust_scrubbed_with_tests: Option<String> = None;
    let mut rust_test_stripped: Option<String> = None;

    if rel_posix != FITNESS_REL_PATH && !spec.banned_patterns.is_empty() {
        for rule in &spec.banned_patterns {
            if !matches_glob_and_not_excluded(rel_posix, &rule.glob, &rule.excludes) {
                continue;
            }
            let is_secret_rule = is_secret_banned_rule(&rule.name);
            let target = if is_rust {
                if !is_secret_rule {
                    if rule.excludes_tests {
                        rust_scrubbed_no_tests
                            .get_or_insert_with(|| scrub_rust_comments_and_strings(content, true))
                            .as_str()
                    } else {
                        rust_scrubbed_with_tests
                            .get_or_insert_with(|| scrub_rust_comments_and_strings(content, false))
                            .as_str()
                    }
                } else if rule.excludes_tests {
                    rust_test_stripped
                        .get_or_insert_with(|| blank_rust_cfg_test_blocks(content))
                        .as_str()
                } else {
                    content
                }
            } else {
                content
            };
            if let Some(line_no) = first_matching_banned_line(rule, target) {
                errors.push(format!(
                    "Fitness bannedPattern '{}' matched in {rel_posix}:{line_no}.",
                    rule.name
                ));
            }
        }
    }

    if !spec.import_rules.is_empty() {
        for rule in &spec.import_rules {
            if !matches_glob_and_not_excluded(rel_posix, &rule.from_glob, &rule.excludes) {
                continue;
            }
            let target = if is_rust {
                rust_scrubbed_no_tests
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

fn is_secret_banned_rule(rule_name: &str) -> bool {
    let lower = rule_name.to_ascii_lowercase();
    rule_name == "no-committed-private-key"
        || rule_name == "no-aws-akia-literal"
        || lower.contains("secret")
        || lower.contains("key")
        || lower.contains("akia")
}

fn first_matching_banned_line(rule: &BannedPatternRule, target: &str) -> Option<usize> {
    if !rule.regex.is_match(target) {
        return None;
    }
    let is_priv_key_rule = rule.name == "no-committed-private-key";
    let is_akia_rule = rule.name == "no-aws-akia-literal";
    let has_non_comment_pem_end = is_priv_key_rule && has_non_comment_pem_footer(target);

    let mut matched_any_line = false;
    for (idx, line) in target.lines().enumerate() {
        if !rule.regex.is_match(line) {
            continue;
        }
        matched_any_line = true;
        if is_priv_key_rule && is_exempt_private_key_mention(line, has_non_comment_pem_end) {
            continue;
        }
        if is_akia_rule && all_akia_tokens_on_line_are_example(line) {
            continue;
        }
        return Some(idx + 1);
    }
    if matched_any_line { None } else { Some(1) }
}

fn has_non_comment_pem_footer(text: &str) -> bool {
    let pem_end = concat!("-----", "END ");
    text.lines().any(|line| {
        let trimmed = line.trim_start();
        let is_comment = trimmed.starts_with("//")
            || trimmed.starts_with("* ")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('#');
        !is_comment && trimmed.contains(pem_end)
    })
}

fn is_exempt_private_key_mention(line: &str, has_non_comment_pem_end: bool) -> bool {
    if has_non_comment_pem_end {
        return false;
    }
    let trimmed = line.trim_start();
    trimmed.starts_with("//")
        || trimmed.starts_with("* ")
        || line.contains(concat!("`-----", "BEGIN"))
}

fn all_akia_tokens_on_line_are_example(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    let mut found_any = false;
    let mut i = 0usize;
    while i + 20 <= bytes.len() {
        if &bytes[i..i + 4] == b"AKIA"
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            let prev_alnum =
                i > 0 && (bytes[i - 1].is_ascii_uppercase() || bytes[i - 1].is_ascii_digit());
            let next_alnum = bytes
                .get(i + 20)
                .is_some_and(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
            if !prev_alnum && !next_alnum {
                found_any = true;
                if !bytes[i..i + 20].ends_with(b"EXAMPLE") {
                    return false;
                }
                i += 20;
                continue;
            }
            return false;
        }
        i += 1;
    }
    found_any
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

// ---------------------------------------------------------------------------
// Pack-scoped Python anti-pattern scan
// ---------------------------------------------------------------------------

fn is_nonprod_python_path(rel_posix: &str) -> bool {
    const NONPROD_SUBPATHS: &[&str] = &[
        "test/",
        "tests/",
        "unittests/",
        "selftests/",
        "examples/",
        "benches/",
        "benchmarks/",
        "utils/lit/",
        "utils/analyzer/",
        ".github/",
        "nixos/lib/test-driver/",
        "pkgs/build-support/",
    ];
    let lower = rel_posix.to_ascii_lowercase();
    if NONPROD_SUBPATHS
        .iter()
        .any(|sub| path_has_subpath(&lower, sub))
    {
        return true;
    }
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    file_name.starts_with("test_")
        || file_name.ends_with("_test.py")
        || file_name.ends_with("_tests.py")
}

fn path_has_subpath(lower_rel: &str, subpath: &str) -> bool {
    if lower_rel.starts_with(subpath) {
        return true;
    }
    let mut from = 0usize;
    while let Some(pos) = lower_rel.get(from..).and_then(|s| s.find(subpath)) {
        let abs = from + pos;
        if abs > 0 && lower_rel.as_bytes()[abs - 1] == b'/' {
            return true;
        }
        from = abs + 1;
    }
    false
}

fn scan_python_antipatterns(rel_posix: &str, content: &str, errors: &mut Vec<String>) {
    if is_nonprod_python_path(rel_posix) {
        return;
    }
    let scrubbed = scrub_hash_comments_and_strings(content);
    for (idx, line) in scrubbed.lines().enumerate() {
        if line.contains("shell=True") {
            errors.push(format!(
                "Security anti-pattern in {rel_posix}:{}: avoid subprocess with shell=True.",
                idx + 1
            ));
        }
        if line.contains("pickle.load(") {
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
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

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

        let scoped: Vec<String> = list_repo_files(&workspace_root, SKIP_DIRS)
            .into_iter()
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

    #[test]
    fn scale_benchmark_3000_files_skips_excluded_tests_and_catches_case_broken_links() {
        let dir = TempDir::new("mega-scale-3k");
        fs::create_dir_all(dir.path().join(".agents")).unwrap();
        fs::create_dir_all(dir.path().join("docs")).unwrap();
        fs::create_dir_all(dir.path().join("templates")).unwrap();
        fs::write(dir.path().join("templates/skipped_target.md"), "# Tpl\n").unwrap();

        fs::write(
            dir.path().join("AGENTS.md"),
            "# Mega Scale Repo\n\
             See [Doc 0](./docs/doc_000.md) and [Template](./templates/skipped_target.md).\n",
        )
        .unwrap();

        let fitness_json = r#"{
          "maxAgentLines": 100,
          "maxFileLines": [{"glob": "**/*.rs", "excludeGlobs": ["**/tests/**"], "maxLines": 200}],
          "bannedPatterns": [
            {"name": "no-secret", "glob": "**/*.rs", "excludeGlobs": ["**/tests/**"], "pattern": "HARDCODED_SECRET_[0-9]+"}
          ],
          "importRules": [
            {"fromGlob": "src/**/*.rs", "excludeGlobs": ["**/tests/**"], "forbidImportPatterns": ["\\bforbidden_layer\\b"]}
          ]
        }"#;
        fs::write(dir.path().join(".agents/fitness.json"), fitness_json).unwrap();

        // 2,400 excluded files under tests/ (containing banned token to prove 0-read skip)
        for shard in 0..24 {
            let shard_dir = dir.path().join(format!("tests/shard_{shard:02}"));
            fs::create_dir_all(&shard_dir).unwrap();
            for idx in 0..100 {
                fs::write(
                    shard_dir.join(format!("test_{idx:03}.rs")),
                    "pub const S: &str = \"HARDCODED_SECRET_999\";\n",
                )
                .unwrap();
            }
        }

        // 400 production files under src/
        for module in 0..8 {
            let mod_dir = dir.path().join(format!("src/mod_{module:02}"));
            fs::create_dir_all(&mod_dir).unwrap();
            for idx in 0..50 {
                fs::write(
                    mod_dir.join(format!("unit_{idx:02}.rs")),
                    "pub fn compute(x: u32) -> u32 {\n    x.saturating_add(1)\n}\n",
                )
                .unwrap();
            }
        }

        // 200 Markdown docs under docs/ (199 valid links + 1 case-broken link)
        for idx in 0..199 {
            let next = (idx + 1) % 199;
            fs::write(
                dir.path().join(format!("docs/doc_{idx:03}.md")),
                format!(
                    "# Doc {idx}\nSee [Next](./doc_{next:03}.md) and [Code](../src/mod_00/unit_00.rs).\n"
                ),
            )
            .unwrap();
        }
        fs::write(
            dir.path().join("docs/doc_199.md"),
            "# Doc 199\nBroken case [WrongDoc](./DOC_000.md) and [WrongSrc](../src/mod_00/UNIT_00.rs).\n",
        )
        .unwrap();

        let started = Instant::now();
        let report = run_verify(dir.path(), &RepoConfig::default());
        let elapsed = started.elapsed();

        assert!(!report.ok);
        assert!(
            report.scanned_files >= 3000,
            "expected >= 3000 scanned files, got {}",
            report.scanned_files
        );
        assert_eq!(
            report.errors.len(),
            2,
            "expected exactly 2 wrong-case link errors (0 from excluded tests/), got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("expected 'DOC_000.md', found 'doc_000.md' on disk"))
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("expected 'UNIT_00.rs', found 'unit_00.rs' on disk"))
        );
        assert!(
            elapsed.as_millis() < 2000,
            "run_verify on 3,000 files took {} ms (budget < 2000 ms)",
            elapsed.as_millis()
        );
    }

    #[test]
    fn dir_case_cache_enforces_real_disk_casing_against_git_index_drift_and_hub_files() {
        let dir = TempDir::new("dir-case-cache-git-drift");
        fs::create_dir_all(dir.path().join(".agents")).unwrap();
        fs::create_dir_all(dir.path().join("docs")).unwrap();

        // Wrong-cased `.agents/index.md` hub on disk + tracked docs
        fs::write(dir.path().join(".agents/index.md"), "# Index\n").unwrap();
        fs::write(dir.path().join("docs/guide.md"), "# Guide\n").unwrap();
        fs::write(dir.path().join("docs/deleted.md"), "# Deleted\n").unwrap();
        fs::write(
            dir.path().join("AGENTS.md"),
            "# Hub\n\
             See [Index](./.agents/INDEX.md), [Stale](./docs/guide.md), [Fresh](./docs/Guide.md), and [Gone](./docs/deleted.md).\n",
        )
        .unwrap();

        let git_ok = std::process::Command::new("git")
            .arg("-C")
            .arg(dir.path())
            .args(["init", "-q"])
            .status()
            .is_ok_and(|s| s.success());
        if git_ok {
            let _ = std::process::Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args([
                    "-c",
                    "core.autocrlf=false",
                    "add",
                    "AGENTS.md",
                    "docs/guide.md",
                    "docs/deleted.md",
                ])
                .status();
        }

        // Mutate disk without updating `.git/index`: case-only rename + unstaged delete
        let tmp_guide = dir.path().join("docs/guide_tmp.md");
        fs::rename(dir.path().join("docs/guide.md"), &tmp_guide).unwrap();
        fs::rename(&tmp_guide, dir.path().join("docs/Guide.md")).unwrap();
        fs::remove_file(dir.path().join("docs/deleted.md")).unwrap();

        let report = run_verify(dir.path(), &RepoConfig::default());
        assert!(!report.ok);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("expected 'INDEX.md', found 'index.md' on disk")),
            "expected wrong-case hub error, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("expected 'guide.md', found 'Guide.md' on disk")),
            "expected on-disk case-rename detection, got: {:?}",
            report.errors
        );
        assert!(
            !report.errors.iter().any(|e| e.contains("./docs/Guide.md")),
            "accurate './docs/Guide.md' link must pass, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("Broken relative link './docs/deleted.md'")),
            "unstaged deleted link target must fail, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn v213_changed_unicode_rust_python_and_secret_guards() {
        let dir = TempDir::new("v213-guards");
        for d in ["docs", "src", "tests", ".agents"] {
            fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        fs::write(dir.path().join("docs/café.md"), "# Cafe\n").unwrap();
        fs::write(
            dir.path().join("AGENTS.md"),
            "# Hub\nSee [Guide](./docs/café.md).\n",
        )
        .unwrap();
        let pem_begin = concat!("-----BEGIN RSA ", "PRIVATE KEY-----");
        let pem_end = concat!("-----END RSA ", "PRIVATE KEY-----");
        let akia_example = concat!("AKIA", "IOSFODNN7EXAMPLE");
        fs::write(dir.path().join("src/clean.rs"), format!("/// Mentions `.unwrap()` and `{pem_begin}`.\npub fn ok() {{ let _ = \"avoid .unwrap()\"; }}\n#[cfg(all(unix, test))]\nmod tests {{ fn t() {{ let _ = Some(1).unwrap(); }} }}\n")).unwrap();
        fs::write(
            dir.path().join("src/secret.rs"),
            format!("pub const K: &str = \"{akia_example}\";\n"),
        )
        .unwrap();
        fs::write(
            dir.path().join("src/real_key.pem"),
            format!("{pem_begin}\nMIIB\n{pem_end}\n"),
        )
        .unwrap();
        fs::write(dir.path().join("src/runner.py"), "\"\"\"docs mention shell=True\"\"\"\n# shell=True\nimport subprocess\nsubprocess.run('ls', shell=True)\n").unwrap();
        fs::write(
            dir.path().join("tests/test_runner.py"),
            "import subprocess\nsubprocess.run('ls', shell=True)\n",
        )
        .unwrap();
        fs::write(dir.path().join(".agents/fitness.json"), r#"{"bannedPatterns":[{"name":"no-unwrap-in-prod-rust","glob":"**/*.rs","excludeGlobs":["**/tests/**"],"pattern":"\\.unwrap\\("},{"name":"no-committed-private-key","glob":"**/*","pattern":"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"},{"name":"no-aws-akia-literal","glob":"**/*","pattern":"\\bAKIA[0-9A-Z]{16}\\b"}]}"#).unwrap();
        let cfg = RepoConfig {
            packs: vec!["python".into(), "rust".into()],
            ..RepoConfig::default()
        };
        let full = run_verify(dir.path(), &cfg);
        let has = |s: &str| full.errors.iter().any(|e| e.contains(s));
        assert!(has("src/real_key.pem"), "{:?}", full.errors);
        assert!(
            !has("src/clean.rs") && !has("src/secret.rs") && !has("tests/test_runner.py"),
            "{:?}",
            full.errors
        );
        assert!(
            full.errors
                .iter()
                .any(|e| e.contains("src/runner.py") && e.contains("shell=True")),
            "{:?}",
            full.errors
        );
        assert!(!has("Broken relative link"), "{:?}", full.errors);
        let filtered = run_verify_filtered(dir.path(), &cfg, Some(&["src/clean.rs".into()]));
        assert!(filtered.ok, "{:?}", filtered.errors);
        assert!(filtered.scanned_files <= 2);
    }
}
