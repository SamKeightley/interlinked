//! Stack and domain `pack.json` schema, frontmatter, and `fitnessDefaults` validator.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::markdown::{parse_frontmatter, validate_frontmatter_yaml12};
use interlinked_core::pattern::{GlobMatcher, NfaRegex};

use super::PackValidationReport;

const ALLOWED_PACK_KEYS: &[&str] = &[
    "$schema",
    "id",
    "name",
    "description",
    "detectFiles",
    "globs",
    "recommendedCommands",
    "fitnessDefaults",
    "primitives",
    "jitMicroCard",
    "files",
    "indexEntries",
];

const ALLOWED_FITNESS_KEYS: &[&str] = &["importRules", "bannedPatterns", "maxFileLines"];

enum PackTargetKind {
    Rule,
    Skill(String),
    SkillAsset,
}

pub(crate) fn is_lowercase_hyphenated_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    if !first.is_ascii_lowercase() || !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return false;
    }
    !s.contains("--")
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub(crate) fn validate_pack(pack_path: &Path, kit_root: Option<&Path>) -> PackValidationReport {
    let pack_display = pack_path.to_string_lossy().replace('\\', "/");
    if !pack_path.is_file() {
        return PackValidationReport {
            ok: false,
            pack_path: pack_display,
            id: None,
            errors: vec![format!("Pack file not found: {}", pack_path.display())],
        };
    }

    let raw = match fs::read_to_string(pack_path) {
        Ok(s) => s,
        Err(err) => {
            return PackValidationReport {
                ok: false,
                pack_path: pack_display,
                id: None,
                errors: vec![format!("Failed to read pack file: {err}")],
            };
        }
    };

    let parsed = match parse_json(&raw) {
        Ok(v) => v,
        Err(err) => {
            return PackValidationReport {
                ok: false,
                pack_path: pack_display,
                id: None,
                errors: vec![format!("Invalid JSON: {err}")],
            };
        }
    };

    let Some(obj) = parsed.as_object() else {
        return PackValidationReport {
            ok: false,
            pack_path: pack_display,
            id: None,
            errors: vec!["pack.json root must be a JSON object".to_string()],
        };
    };

    let mut errors = Vec::new();
    let pack_id = validate_pack_header(obj, &mut errors);

    if let Some(fd_val) = obj.get("fitnessDefaults") {
        validate_fitness_defaults(fd_val, &mut errors);
    }

    let search_bases = build_pack_search_bases(pack_path, kit_root);
    let indexable_targets = validate_pack_files_section(obj, &search_bases, &mut errors);
    let index_targets = validate_pack_index_entries(obj, &mut errors);
    check_pack_index_parity(&indexable_targets, &index_targets, &mut errors);

    PackValidationReport {
        ok: errors.is_empty(),
        pack_path: pack_display,
        id: pack_id,
        errors,
    }
}

fn validate_pack_header(
    obj: &BTreeMap<String, JsonValue>,
    errors: &mut Vec<String>,
) -> Option<String> {
    let unknown_keys: Vec<String> = obj
        .keys()
        .filter(|k| !ALLOWED_PACK_KEYS.contains(&k.as_str()))
        .cloned()
        .collect();
    if !unknown_keys.is_empty() {
        errors.push(format!(
            "Unknown key(s) in pack.json: {}",
            unknown_keys.join(", ")
        ));
    }

    let pack_id = obj
        .get("id")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    match obj.get("id").and_then(JsonValue::as_str) {
        Some(id) if is_lowercase_hyphenated_id(id) => {}
        Some(bad) => errors.push(format!(
            "Invalid 'id' (must be lowercase hyphenated): '{bad}'"
        )),
        None => errors.push("Missing or non-string required key: 'id'".to_string()),
    }

    match obj.get("name").and_then(JsonValue::as_str) {
        Some(name) if !name.trim().is_empty() => {}
        _ => errors.push("Missing or empty required key: 'name'".to_string()),
    }

    if let Some(desc_val) = obj.get("description")
        && desc_val.as_str().is_none_or(|s| s.trim().is_empty())
    {
        errors.push("'description' must be a non-empty string".to_string());
    }
    validate_pack_v22_fields(obj, errors);

    pack_id
}

fn validate_pack_v22_fields(obj: &BTreeMap<String, JsonValue>, errors: &mut Vec<String>) {
    if let Some(prims_val) = obj.get("primitives") {
        match prims_val.as_array() {
            Some(items) => {
                if items
                    .iter()
                    .any(|v| v.as_str().is_none_or(|s| s.trim().is_empty()))
                {
                    errors.push("'primitives' items must be non-empty strings".to_string());
                }
            }
            None => errors.push("'primitives' must be an array of strings".to_string()),
        }
    }
    if let Some(jit_val) = obj.get("jitMicroCard") {
        match jit_val.as_str() {
            Some(s) if !s.trim().is_empty() && s.len() <= 320 => {}
            _ => errors.push("'jitMicroCard' must be a non-empty string (<= 320 chars)".into()),
        }
    }
}

pub(crate) fn validate_fitness_defaults(fd_val: &JsonValue, errors: &mut Vec<String>) {
    let Some(fd_obj) = fd_val.as_object() else {
        errors.push("'fitnessDefaults' must be a JSON object".to_string());
        return;
    };
    for key in fd_obj.keys() {
        if !ALLOWED_FITNESS_KEYS.contains(&key.as_str()) {
            errors.push(format!("Unknown key in fitnessDefaults: '{key}'"));
        }
    }

    if let Some(bp_val) = fd_obj.get("bannedPatterns") {
        validate_banned_patterns(bp_val, errors);
    }
    if let Some(ir_val) = fd_obj.get("importRules") {
        validate_import_rules(ir_val, errors);
    }
    if let Some(mfl_val) = fd_obj.get("maxFileLines") {
        validate_max_file_lines(mfl_val, errors);
    }
}

fn validate_banned_patterns(bp_val: &JsonValue, errors: &mut Vec<String>) {
    let Some(arr) = bp_val.as_array() else {
        errors.push("fitnessDefaults.bannedPatterns must be an array".to_string());
        return;
    };
    for (idx, item) in arr.iter().enumerate() {
        let label = format!("fitnessDefaults.bannedPatterns[{idx}]");
        let Some(obj) = item.as_object() else {
            errors.push(format!("{label} must be an object"));
            continue;
        };
        check_allowed_rule_keys(
            obj,
            &["name", "glob", "pattern", "excludeGlobs"],
            &label,
            errors,
        );
        require_non_empty_str(obj, "name", &label, errors);
        validate_glob_field(obj, "glob", &label, errors);
        validate_regex_field(obj, "pattern", &label, errors);
        validate_exclude_globs(obj, &label, errors);
    }
}

fn validate_import_rules(ir_val: &JsonValue, errors: &mut Vec<String>) {
    let Some(arr) = ir_val.as_array() else {
        errors.push("fitnessDefaults.importRules must be an array".to_string());
        return;
    };
    for (idx, item) in arr.iter().enumerate() {
        let label = format!("fitnessDefaults.importRules[{idx}]");
        let Some(obj) = item.as_object() else {
            errors.push(format!("{label} must be an object"));
            continue;
        };
        check_allowed_rule_keys(
            obj,
            &["name", "fromGlob", "forbidImportPattern", "excludeGlobs"],
            &label,
            errors,
        );
        require_non_empty_str(obj, "name", &label, errors);
        validate_glob_field(obj, "fromGlob", &label, errors);
        validate_regex_field(obj, "forbidImportPattern", &label, errors);
        validate_exclude_globs(obj, &label, errors);
    }
}

fn validate_max_file_lines(mfl_val: &JsonValue, errors: &mut Vec<String>) {
    let Some(arr) = mfl_val.as_array() else {
        errors.push("fitnessDefaults.maxFileLines must be an array".to_string());
        return;
    };
    for (idx, item) in arr.iter().enumerate() {
        let label = format!("fitnessDefaults.maxFileLines[{idx}]");
        let Some(obj) = item.as_object() else {
            errors.push(format!("{label} must be an object"));
            continue;
        };
        check_allowed_rule_keys(
            obj,
            &["name", "glob", "maxLines", "excludeGlobs"],
            &label,
            errors,
        );
        require_non_empty_str(obj, "name", &label, errors);
        validate_glob_field(obj, "glob", &label, errors);
        match obj.get("maxLines").and_then(JsonValue::as_i64) {
            Some(n) if n >= 1 => {}
            _ => errors.push(format!("{label}.maxLines must be an integer >= 1")),
        }
        validate_exclude_globs(obj, &label, errors);
    }
}

fn check_allowed_rule_keys(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    label: &str,
    errors: &mut Vec<String>,
) {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            errors.push(format!("Unknown key '{k}' in {label}"));
        }
    }
}

fn require_non_empty_str(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    label: &str,
    errors: &mut Vec<String>,
) {
    if obj
        .get(key)
        .and_then(JsonValue::as_str)
        .is_none_or(|s| s.trim().is_empty())
    {
        errors.push(format!("{label}.{key} must be a non-empty string"));
    }
}

fn validate_glob_field(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    label: &str,
    errors: &mut Vec<String>,
) {
    let Some(raw) = obj
        .get(key)
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        errors.push(format!("{label}.{key} must be a non-empty glob string"));
        return;
    };
    if let Err(err) = GlobMatcher::compile(raw) {
        errors.push(format!("Invalid glob in {label}.{key} ('{raw}'): {err}"));
    }
}

fn validate_regex_field(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    label: &str,
    errors: &mut Vec<String>,
) {
    let Some(raw) = obj
        .get(key)
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        errors.push(format!("{label}.{key} must be a non-empty regex string"));
        return;
    };
    if let Err(err) = NfaRegex::compile(raw) {
        errors.push(format!("Invalid regex in {label}.{key} ('{raw}'): {err}"));
    }
}

fn validate_exclude_globs(
    obj: &BTreeMap<String, JsonValue>,
    label: &str,
    errors: &mut Vec<String>,
) {
    let Some(ex_val) = obj.get("excludeGlobs") else {
        return;
    };
    let Some(arr) = ex_val.as_array() else {
        errors.push(format!("{label}.excludeGlobs must be an array of strings"));
        return;
    };
    for (i, v) in arr.iter().enumerate() {
        let Some(g) = v.as_str().filter(|s| !s.trim().is_empty()) else {
            errors.push(format!(
                "{label}.excludeGlobs[{i}] must be a non-empty string"
            ));
            continue;
        };
        if let Err(err) = GlobMatcher::compile(g) {
            errors.push(format!(
                "Invalid glob in {label}.excludeGlobs[{i}] ('{g}'): {err}"
            ));
        }
    }
}

fn build_pack_search_bases(pack_path: &Path, kit_root: Option<&Path>) -> Vec<PathBuf> {
    let mut bases = Vec::new();
    if let Some(kr) = kit_root {
        bases.push(kr.to_path_buf());
    }
    if let Some(parent) = pack_path.parent() {
        bases.push(parent.to_path_buf());
        let mut anc_opt = parent.parent();
        for _ in 0..4 {
            let Some(anc) = anc_opt else { break };
            if anc.join("manifest.json").is_file() {
                bases.push(anc.to_path_buf());
                break;
            }
            anc_opt = anc.parent();
        }
    }
    if kit_root.is_none()
        && let Ok(cwd) = env::current_dir()
    {
        bases.push(cwd);
    }
    bases
}

fn validate_pack_files_section(
    obj: &BTreeMap<String, JsonValue>,
    search_bases: &[PathBuf],
    errors: &mut Vec<String>,
) -> BTreeSet<String> {
    let mut all_targets = BTreeSet::new();
    let mut indexable_targets = BTreeSet::new();

    let Some(files) = obj
        .get("files")
        .and_then(JsonValue::as_array)
        .filter(|a| !a.is_empty())
    else {
        errors.push("'files' must be a non-empty array".to_string());
        return indexable_targets;
    };

    for (idx, item) in files.iter().enumerate() {
        validate_single_pack_file(
            idx,
            item,
            search_bases,
            &mut all_targets,
            &mut indexable_targets,
            errors,
        );
    }
    indexable_targets
}

fn validate_single_pack_file(
    idx: usize,
    item: &JsonValue,
    search_bases: &[PathBuf],
    all_targets: &mut BTreeSet<String>,
    indexable_targets: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    let Some(fobj) = item.as_object() else {
        errors.push(format!("files[{idx}] must be an object"));
        return;
    };
    let Some(src) = fobj
        .get("source")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        errors.push(format!("files[{idx}].source must be a non-empty string"));
        return;
    };
    let Some(tgt_raw) = fobj
        .get("target")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        errors.push(format!("files[{idx}].target must be a non-empty string"));
        return;
    };

    let tgt = tgt_raw.trim_start_matches("./").replace('\\', "/");
    if !all_targets.insert(tgt.clone()) {
        errors.push(format!("Duplicate files target: {tgt}"));
    }

    let kind = classify_pack_target(&tgt);
    match &kind {
        Some(PackTargetKind::Rule | PackTargetKind::Skill(_)) => {
            indexable_targets.insert(tgt);
        }
        Some(PackTargetKind::SkillAsset) => {}
        None => {
            errors.push(format!(
                "files[{idx}].target must be .agents/rules/<name>.md, .agents/skills/<skill>/SKILL.md, or .agents/skills/<skill>/(scripts|references|assets)/...: {tgt}"
            ));
        }
    }

    let Some(resolved_path) = search_bases
        .iter()
        .map(|base| base.join(src))
        .find(|cand| cand.is_file())
    else {
        errors.push(format!("Missing source file for files[{idx}]: {src}"));
        return;
    };

    validate_pack_file_contents(&resolved_path, src, kind.as_ref(), errors);
}

fn validate_pack_index_entries(
    obj: &BTreeMap<String, JsonValue>,
    errors: &mut Vec<String>,
) -> BTreeSet<String> {
    let mut index_targets = BTreeSet::new();
    let Some(entries) = obj
        .get("indexEntries")
        .and_then(JsonValue::as_array)
        .filter(|a| !a.is_empty())
    else {
        errors.push("'indexEntries' must be a non-empty array".to_string());
        return index_targets;
    };

    for (idx, entry_val) in entries.iter().enumerate() {
        let Some(entry_str) = entry_val.as_str().filter(|s| !s.trim().is_empty()) else {
            errors.push(format!("indexEntries[{idx}] must be a non-empty string"));
            continue;
        };
        let links: Vec<String> = extract_index_entry_links(entry_str)
            .into_iter()
            .filter(|lk| is_valid_index_link(lk))
            .collect();
        if links.is_empty() {
            errors.push(format!(
                "indexEntries[{idx}] must link to ./rules/... or ./skills/.../SKILL.md: {entry_str}"
            ));
            continue;
        }
        for lk in links {
            let norm = format!(".agents/{}", lk.trim_start_matches("./"));
            if !index_targets.insert(norm) {
                errors.push(format!("Duplicate indexEntries link target: {lk}"));
            }
        }
    }
    index_targets
}

fn check_pack_index_parity(
    indexable_targets: &BTreeSet<String>,
    index_targets: &BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    for missing in indexable_targets.difference(index_targets) {
        errors.push(format!(
            "Target in 'files' missing from 'indexEntries': {missing}"
        ));
    }
    for extra in index_targets.difference(indexable_targets) {
        errors.push(format!(
            "Entry in 'indexEntries' has no matching target in 'files': {extra}"
        ));
    }
}

fn classify_pack_target(target: &str) -> Option<PackTargetKind> {
    if let Some(rest) = target.strip_prefix(".agents/rules/") {
        if let Some(stem) = rest.strip_suffix(".md")
            && !stem.is_empty()
            && !stem.contains('/')
            && !stem.chars().any(char::is_whitespace)
            && stem != ".."
            && stem != "."
        {
            return Some(PackTargetKind::Rule);
        }
        return None;
    }
    if let Some(rest) = target.strip_prefix(".agents/skills/") {
        let (skill, after) = rest.split_once('/')?;
        if !is_lowercase_hyphenated_id(skill) {
            return None;
        }
        if after == "SKILL.md" {
            return Some(PackTargetKind::Skill(skill.to_string()));
        }
        let is_aux = after
            .strip_prefix("scripts/")
            .or_else(|| after.strip_prefix("references/"))
            .or_else(|| after.strip_prefix("assets/"));
        if let Some(tail) = is_aux
            && !tail.trim().is_empty()
            && !tail.split('/').any(|seg| seg.is_empty() || seg == "..")
        {
            return Some(PackTargetKind::SkillAsset);
        }
    }
    None
}

fn is_valid_index_link(link: &str) -> bool {
    if let Some(rest) = link.strip_prefix("./rules/") {
        return rest
            .strip_suffix(".md")
            .is_some_and(|stem| !stem.is_empty() && !stem.contains('/') && !stem.contains(' '));
    }
    if let Some(rest) = link.strip_prefix("./skills/")
        && let Some(skill) = rest.strip_suffix("/SKILL.md")
    {
        return is_lowercase_hyphenated_id(skill);
    }
    false
}

fn extract_index_entry_links(entry: &str) -> Vec<String> {
    let bytes = entry.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' && (i == 0 || bytes[i - 1] != b'!') {
            let Some(close_bracket) = bytes
                .get(i + 1..)
                .and_then(|s| s.iter().position(|&b| b == b']'))
            else {
                break;
            };
            let cb = i + 1 + close_bracket;
            if bytes.get(cb + 1) == Some(&b'(')
                && let Some(close_paren) = bytes
                    .get(cb + 2..)
                    .and_then(|s| s.iter().position(|&b| b == b')'))
            {
                let cp = cb + 2 + close_paren;
                if let Some(raw) = entry.get(cb + 2..cp) {
                    out.push(raw.trim().to_string());
                }
                i = cp + 1;
                continue;
            }
            i = cb + 1;
        } else {
            i += 1;
        }
    }
    out
}

fn validate_pack_file_contents(
    resolved_path: &Path,
    src_label: &str,
    kind: Option<&PackTargetKind>,
    errors: &mut Vec<String>,
) {
    let Ok(raw_bytes) = fs::read(resolved_path) else {
        errors.push(format!("Failed to read source file: {src_label}"));
        return;
    };
    let probe_end = raw_bytes.len().min(8192);
    if raw_bytes.get(..probe_end).is_some_and(|b| b.contains(&0)) {
        return;
    }
    let content = String::from_utf8_lossy(&raw_bytes);

    let scan_rep = interlinked_mcp::scan::scan_text(src_label, &content);
    if !scan_rep.ok {
        for finding in &scan_rep.findings {
            errors.push(format!(
                "[SECURITY:{}:{}] {}:{}: {}",
                finding.severity, finding.rule, src_label, finding.line, finding.message
            ));
        }
    }

    match kind {
        Some(PackTargetKind::Rule) => validate_rule_frontmatter(src_label, &content, errors),
        Some(PackTargetKind::Skill(expected_skill)) => {
            let parent_folder = resolved_path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or(expected_skill);
            validate_skill_frontmatter(src_label, &content, expected_skill, parent_folder, errors);
        }
        Some(PackTargetKind::SkillAsset) | None => {}
    }
}

pub(crate) fn check_frontmatter_yaml12_strict(
    src_label: &str,
    content: &str,
    errors: &mut Vec<String>,
) -> bool {
    let issues = validate_frontmatter_yaml12(content);
    for issue in &issues {
        errors.push(format!("{src_label}:{}: {}", issue.line, issue.message));
    }
    issues.is_empty()
}

pub(crate) fn validate_rule_frontmatter(src_label: &str, content: &str, errors: &mut Vec<String>) {
    let _ = check_frontmatter_yaml12_strict(src_label, content, errors);
    let Some(fm) = parse_frontmatter(content) else {
        errors.push(format!(
            "Missing or invalid YAML frontmatter in {src_label}"
        ));
        return;
    };
    let desc = fm.get("description").map(String::as_str).unwrap_or("");
    if desc.trim().is_empty() {
        errors.push(format!(
            "Missing non-empty 'description' in frontmatter of {src_label}"
        ));
    }
}

pub(crate) fn validate_skill_frontmatter(
    src_label: &str,
    content: &str,
    expected_target_skill: &str,
    parent_folder: &str,
    errors: &mut Vec<String>,
) {
    let _ = check_frontmatter_yaml12_strict(src_label, content, errors);
    let Some(fm) = parse_frontmatter(content) else {
        errors.push(format!(
            "Missing or invalid YAML frontmatter in {src_label}"
        ));
        return;
    };
    let name = fm.get("name").map(String::as_str).unwrap_or("").trim();
    if name.is_empty() {
        errors.push(format!(
            "Missing 'name' in skill frontmatter of {src_label}"
        ));
    } else if !is_lowercase_hyphenated_id(name) {
        errors.push(format!(
            "Invalid skill frontmatter 'name' (must be lowercase hyphenated) in {src_label}: '{name}'"
        ));
    } else if name != expected_target_skill || name != parent_folder {
        errors.push(format!(
            "Skill frontmatter 'name' ('{name}') does not match skill directory ('{parent_folder}' / '{expected_target_skill}') in {src_label}"
        ));
    }

    let desc = fm
        .get("description")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if desc.is_empty() {
        errors.push(format!(
            "Missing non-empty 'description' in skill frontmatter of {src_label}"
        ));
    } else {
        let char_len = desc.chars().count();
        if char_len > 160 {
            errors.push(format!(
                "SKILL.md description exceeds 160-char budget ({char_len} chars > 160) in {src_label}"
            ));
        }
        if desc.contains('<') || desc.contains('>') {
            errors.push(format!(
                "SKILL.md description must not contain '<' or '>' in {src_label}"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_and_skill_frontmatter_enforce_strict_yaml12_scalars() {
        let mut errs = Vec::new();
        let bad_rule = "---\ndescription: Tier 2/3: unquoted colon\n---\n# Rule\n";
        validate_rule_frontmatter("rules/bad.md", bad_rule, &mut errs);
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("rules/bad.md:2:"));

        errs.clear();
        let ok_rule = "---\ndescription: \"Tier 2/3: quoted colon\"\n---\n# Rule\n";
        validate_rule_frontmatter("rules/ok.md", ok_rule, &mut errs);
        assert!(errs.is_empty());

        let dir = "demo-skill";
        let bad_skill = "---\nname: demo-skill\ndescription: Step 1: plan. Skip trivial.\n---\n";
        validate_skill_frontmatter("SKILL.md", bad_skill, dir, dir, &mut errs);
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("SKILL.md:3:"));

        errs.clear();
        let ok_skill = "---\nname: demo-skill\ndescription: \"Step 1: plan. Skip trivial.\"\n---\n";
        validate_skill_frontmatter("SKILL.md", ok_skill, dir, dir, &mut errs);
        assert!(errs.is_empty());
    }
}
