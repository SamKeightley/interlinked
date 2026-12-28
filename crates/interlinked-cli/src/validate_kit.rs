//! Pure-Rust supply-chain skill scanner, pack validator, and full boilerplate kit validator.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use interlinked_core::json::{JsonValue, parse_json};

#[derive(Debug, Clone)]
pub(crate) struct PackValidationReport {
    pub(crate) ok: bool,
    pub(crate) pack_path: String,
    pub(crate) id: Option<String>,
    pub(crate) errors: Vec<String>,
}

impl PackValidationReport {
    pub(crate) fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(self.ok));
        m.insert("pack".to_string(), JsonValue::Str(self.pack_path.clone()));
        m.insert(
            "id".to_string(),
            match &self.id {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "errors".to_string(),
            JsonValue::Array(self.errors.iter().cloned().map(JsonValue::Str).collect()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct KitValidationReport {
    pub(crate) ok: bool,
    pub(crate) target: String,
    pub(crate) manifest_version: Option<String>,
    pub(crate) packs_checked: usize,
    pub(crate) skills_checked: usize,
    pub(crate) rules_checked: usize,
    pub(crate) markdown_files_checked: usize,
    pub(crate) errors: Vec<String>,
}

impl KitValidationReport {
    pub(crate) fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(self.ok));
        m.insert("target".to_string(), JsonValue::Str(self.target.clone()));
        m.insert(
            "manifestVersion".to_string(),
            match &self.manifest_version {
                Some(v) => JsonValue::Str(v.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "packsChecked".to_string(),
            JsonValue::Int(i64::try_from(self.packs_checked).unwrap_or(0)),
        );
        m.insert(
            "skillsChecked".to_string(),
            JsonValue::Int(i64::try_from(self.skills_checked).unwrap_or(0)),
        );
        m.insert(
            "rulesChecked".to_string(),
            JsonValue::Int(i64::try_from(self.rules_checked).unwrap_or(0)),
        );
        m.insert(
            "markdownFilesChecked".to_string(),
            JsonValue::Int(i64::try_from(self.markdown_files_checked).unwrap_or(0)),
        );
        m.insert(
            "errors".to_string(),
            JsonValue::Array(self.errors.iter().cloned().map(JsonValue::Str).collect()),
        );
        JsonValue::Object(m)
    }
}

pub(crate) fn run_scan_skills_cmd(target: &Path, as_json: bool) -> i32 {
    match interlinked_mcp::scan::scan_path(target) {
        Ok(report) => {
            if as_json {
                println!("{}", report.to_json().to_pretty_string().trim_end());
            } else {
                for f in &report.findings {
                    println!(
                        "[{}:{}] {}:{}: {}",
                        f.severity, f.rule, f.file, f.line, f.message
                    );
                }
                println!(
                    "interlinked scan-skills {} (scanned={}, critical={}, high={}, medium={})",
                    if report.ok { "PASS" } else { "FAIL" },
                    report.scanned_files,
                    report.critical,
                    report.high,
                    report.medium
                );
            }
            if report.ok { 0 } else { 1 }
        }
        Err(err) => {
            if as_json {
                let mut m = BTreeMap::new();
                m.insert("ok".to_string(), JsonValue::Bool(false));
                m.insert("error".to_string(), JsonValue::Str(err.to_string()));
                println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
            } else {
                eprintln!("error: {err}");
            }
            1
        }
    }
}

pub(crate) fn run_validate_pack_cmd(
    pack_path: &Path,
    kit_root: Option<&Path>,
    as_json: bool,
) -> i32 {
    let report = validate_pack(pack_path, kit_root);
    if as_json {
        println!("{}", report.to_json().to_pretty_string().trim_end());
    } else {
        for err in &report.errors {
            println!("[ERR] {err}");
        }
        println!(
            "interlinked validate-pack {} (pack={}, errors={})",
            if report.ok { "PASS" } else { "FAIL" },
            report.id.as_deref().unwrap_or(&report.pack_path),
            report.errors.len()
        );
    }
    if report.ok { 0 } else { 1 }
}

pub(crate) fn run_validate_kit_cmd(kit_root: &Path, as_json: bool) -> i32 {
    let report = validate_kit(kit_root);
    if as_json {
        println!("{}", report.to_json().to_pretty_string().trim_end());
    } else {
        for err in &report.errors {
            println!("[ERR] {err}");
        }
        println!(
            "interlinked validate-kit {} (version={}, packs={}, skills={}, rules={}, md={}, errors={})",
            if report.ok { "PASS" } else { "FAIL" },
            report.manifest_version.as_deref().unwrap_or("unknown"),
            report.packs_checked,
            report.skills_checked,
            report.rules_checked,
            report.markdown_files_checked,
            report.errors.len()
        );
    }
    if report.ok { 0 } else { 1 }
}

pub(crate) fn is_lowercase_hyphenated_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    let Some(&last) = bytes.last() else {
        return false;
    };
    if !first.is_ascii_lowercase() || !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return false;
    }
    if s.contains("--") {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub(crate) fn parse_frontmatter(text: &str) -> Option<BTreeMap<String, String>> {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.lines().collect();
    if lines.len() < 3 || lines.first().copied()?.trim() != "---" {
        return None;
    }
    let mut end_idx = None;
    for (idx, line) in lines.iter().enumerate().skip(1) {
        if line.trim() == "---" {
            end_idx = Some(idx);
            break;
        }
    }
    let end_idx = end_idx?;

    let mut data = BTreeMap::new();
    let mut i = 1usize;
    while i < end_idx {
        let ln = lines.get(i).copied().unwrap_or("");
        if ln.trim().is_empty() || ln.trim_start().starts_with('#') {
            i += 1;
            continue;
        }
        let (raw_key, raw_rest) = ln.split_once(':')?;
        let key = raw_key.trim();
        if !is_valid_yaml_key(key) {
            return None;
        }
        let raw_val = raw_rest.trim();
        if matches!(raw_val, "" | ">" | ">-" | "|" | "|-") {
            let mut block = Vec::new();
            i += 1;
            while i < end_idx {
                let nxt = lines.get(i).copied().unwrap_or("");
                if nxt.starts_with(' ') || nxt.starts_with('\t') {
                    let trimmed = nxt.trim();
                    if !trimmed.is_empty() {
                        block.push(trimmed);
                    }
                    i += 1;
                } else if nxt.trim().is_empty() {
                    i += 1;
                } else {
                    break;
                }
            }
            let joined = block.join(" ");
            let collapsed = joined.split_whitespace().collect::<Vec<_>>().join(" ");
            data.insert(key.to_string(), collapsed);
        } else {
            let unquoted = strip_matching_quotes(raw_val);
            let collapsed = unquoted.split_whitespace().collect::<Vec<_>>().join(" ");
            data.insert(key.to_string(), collapsed);
            i += 1;
        }
    }
    Some(data)
}

fn is_valid_yaml_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s.get(1..s.len() - 1).unwrap_or(s)
    } else {
        s
    }
}

enum PackTargetKind {
    Rule,
    Skill(String),
    SkillAsset,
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

const ALLOWED_PACK_KEYS: &[&str] = &[
    "$schema",
    "id",
    "name",
    "description",
    "detectFiles",
    "globs",
    "recommendedCommands",
    "fitnessDefaults",
    "files",
    "indexEntries",
];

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

    let mut search_bases: Vec<PathBuf> = Vec::new();
    if let Some(kr) = kit_root {
        search_bases.push(kr.to_path_buf());
    }
    if let Some(parent) = pack_path.parent() {
        search_bases.push(parent.to_path_buf());
        let mut anc_opt = parent.parent();
        let mut hops = 0usize;
        while let Some(anc) = anc_opt {
            if anc.join("manifest.json").is_file() {
                search_bases.push(anc.to_path_buf());
                break;
            }
            hops += 1;
            if hops >= 4 {
                break;
            }
            anc_opt = anc.parent();
        }
    }
    if kit_root.is_none()
        && let Ok(cwd) = env::current_dir()
    {
        search_bases.push(cwd);
    }

    let mut all_targets = BTreeSet::new();
    let mut indexable_targets = BTreeSet::new();

    match obj.get("files").and_then(JsonValue::as_array) {
        Some(files) if !files.is_empty() => {
            for (idx, item) in files.iter().enumerate() {
                let Some(fobj) = item.as_object() else {
                    errors.push(format!("files[{idx}] must be an object"));
                    continue;
                };
                let Some(src) = fobj
                    .get("source")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.trim().is_empty())
                else {
                    errors.push(format!("files[{idx}].source must be a non-empty string"));
                    continue;
                };
                let Some(tgt_raw) = fobj
                    .get("target")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.trim().is_empty())
                else {
                    errors.push(format!("files[{idx}].target must be a non-empty string"));
                    continue;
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

                let resolved = search_bases
                    .iter()
                    .map(|base| base.join(src))
                    .find(|cand| cand.is_file());
                let Some(resolved_path) = resolved else {
                    errors.push(format!("Missing source file for files[{idx}]: {src}"));
                    continue;
                };

                validate_pack_file_contents(&resolved_path, src, kind.as_ref(), &mut errors);
            }
        }
        _ => errors.push("'files' must be a non-empty array".to_string()),
    }

    let mut index_targets = BTreeSet::new();
    match obj.get("indexEntries").and_then(JsonValue::as_array) {
        Some(entries) if !entries.is_empty() => {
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
        }
        _ => errors.push("'indexEntries' must be a non-empty array".to_string()),
    }

    if !indexable_targets.is_empty() || !index_targets.is_empty() {
        for missing in indexable_targets.difference(&index_targets) {
            errors.push(format!(
                "Target in 'files' missing from 'indexEntries': {missing}"
            ));
        }
        for extra in index_targets.difference(&indexable_targets) {
            errors.push(format!(
                "Entry in 'indexEntries' has no matching target in 'files': {extra}"
            ));
        }
    }

    PackValidationReport {
        ok: errors.is_empty(),
        pack_path: pack_display,
        id: pack_id,
        errors,
    }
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

pub(crate) fn validate_rule_frontmatter(src_label: &str, content: &str, errors: &mut Vec<String>) {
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

pub(crate) fn validate_kit(kit_root: &Path) -> KitValidationReport {
    let mut errors = Vec::new();
    let target_display = kit_root.to_string_lossy().replace('\\', "/");

    // (a) Valid JSON across all required kit JSON files
    let required_jsons = [
        "manifest.json",
        "pack.schema.json",
        "defaults.example.json",
        "templates/stacks/_example-pack/pack.json",
        "templates/core/.agents/fitness.json",
        ".agents/fitness.json",
        ".agents/autonomy.json",
        "evals/tasks.json",
    ];
    let mut parsed_jsons: BTreeMap<&str, JsonValue> = BTreeMap::new();
    for rel in required_jsons {
        let full = kit_root.join(rel);
        match fs::read_to_string(&full) {
            Ok(raw) => match parse_json(&raw) {
                Ok(val) => {
                    parsed_jsons.insert(rel, val);
                }
                Err(err) => errors.push(format!("Invalid JSON in {rel}: {err}")),
            },
            Err(err) => errors.push(format!("Missing or unreadable JSON file {rel}: {err}")),
        }
    }

    let Some(manifest) = parsed_jsons.get("manifest.json").cloned() else {
        return KitValidationReport {
            ok: false,
            target: target_display,
            manifest_version: None,
            packs_checked: 0,
            skills_checked: 0,
            rules_checked: 0,
            markdown_files_checked: 0,
            errors,
        };
    };

    let manifest_version = manifest
        .get("version")
        .and_then(JsonValue::as_str)
        .map(str::to_string);

    // (b) defaults.example.json shims & defaultDomains + presets domain IDs
    let shim_ids: BTreeSet<String> = manifest
        .get("shims")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.get("id").and_then(JsonValue::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let domain_ids: BTreeSet<String> = manifest
        .get("domains")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|d| d.get("id").and_then(JsonValue::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    if let Some(defaults) = parsed_jsons.get("defaults.example.json") {
        if let Some(def_shims) = defaults.get("shims").and_then(JsonValue::as_array) {
            for s in def_shims {
                if let Some(sid) = s.as_str()
                    && !shim_ids.contains(sid)
                {
                    errors.push(format!(
                        "Invalid shim ID '{sid}' in defaults.example.json (not in manifest.json)"
                    ));
                }
            }
        }
        if let Some(def_domains) = defaults.get("defaultDomains").and_then(JsonValue::as_array) {
            for d in def_domains {
                if let Some(did) = d.as_str()
                    && !domain_ids.contains(did)
                {
                    errors.push(format!(
                        "Invalid defaultDomains ID '{did}' in defaults.example.json (not in manifest.json)"
                    ));
                }
            }
        }
    }

    if let Some(presets) = manifest.get("presets").and_then(JsonValue::as_object) {
        for (preset_id, preset_val) in presets {
            if let Some(doms) = preset_val.get("domains").and_then(JsonValue::as_array) {
                for d in doms {
                    if let Some(did) = d.as_str()
                        && !domain_ids.contains(did)
                    {
                        errors.push(format!(
                            "Unknown domain '{did}' in manifest.json preset '{preset_id}'"
                        ));
                    }
                }
            }
        }
    }

    // (c) Version parity across docs and Cargo workspace version
    if let Some(ver) = &manifest_version {
        let ver_tag = format!("v{ver}");
        for doc_rel in ["README.md", "wiki/Home.md", "RELEASE_NOTES.md"] {
            let doc_path = kit_root.join(doc_rel);
            match fs::read_to_string(&doc_path) {
                Ok(text) => {
                    if !text.contains(&ver_tag) {
                        errors.push(format!(
                            "Version parity mismatch: '{ver_tag}' not found in {doc_rel}"
                        ));
                    }
                }
                Err(err) => errors.push(format!("Missing required version doc {doc_rel}: {err}")),
            }
        }
        if ver != interlinked_core::VERSION {
            errors.push(format!(
                "Version parity mismatch: manifest.json version '{ver}' != Cargo workspace version '{}'",
                interlinked_core::VERSION
            ));
        }
        let cargo_toml_path = kit_root.join("Cargo.toml");
        if cargo_toml_path.is_file()
            && let Ok(cargo_raw) = fs::read_to_string(&cargo_toml_path)
            && let Some(cargo_ver) = extract_workspace_cargo_version(&cargo_raw)
            && cargo_ver != *ver
        {
            errors.push(format!(
                "Version parity mismatch: manifest.json version '{ver}' != Cargo.toml [workspace.package] version '{cargo_ver}'"
            ));
        }
    } else {
        errors.push("manifest.json missing string 'version'".to_string());
    }

    // (d) All core, shims, packs, domains, and _example-pack files exist; packs pass validate-pack;
    //     shims <= 15 lines; AGENTS.md < 100 lines.
    for section in ["core", "shims"] {
        if let Some(items) = manifest.get(section).and_then(JsonValue::as_array) {
            for item in items {
                if let Some(src) = item.get("source").and_then(JsonValue::as_str) {
                    let full = kit_root.join(src);
                    if !full.is_file() {
                        errors.push(format!("Missing {section} source file: {src}"));
                    } else if section == "shims"
                        && let Ok(shim_text) = fs::read_to_string(&full)
                    {
                        let lines = shim_text.lines().count();
                        if lines > 15 {
                            errors.push(format!(
                                "Shim exceeds 15-line thin pointer budget: {src} ({lines} lines)"
                            ));
                        }
                    }
                }
            }
        }
    }

    let mut packs_checked = 0usize;
    for group in ["packs", "domains"] {
        if let Some(entries) = manifest.get(group).and_then(JsonValue::as_array) {
            for entry in entries {
                let Some(entry_id) = entry.get("id").and_then(JsonValue::as_str) else {
                    errors.push(format!("Entry in manifest['{group}'] missing 'id'"));
                    continue;
                };
                let Some(p_rel) = entry.get("manifest").and_then(JsonValue::as_str) else {
                    errors.push(format!(
                        "Entry '{entry_id}' in manifest['{group}'] missing 'manifest'"
                    ));
                    continue;
                };
                let p_path = kit_root.join(p_rel);
                if !p_path.is_file() {
                    errors.push(format!("Missing pack manifest: {p_rel}"));
                    continue;
                }
                let rep = validate_pack(&p_path, Some(kit_root));
                packs_checked += 1;
                if rep.id.as_deref() != Some(entry_id) {
                    errors.push(format!(
                        "Pack ID mismatch in {group} ({p_rel}): manifest has '{entry_id}', pack.json has '{}'",
                        rep.id.as_deref().unwrap_or("<none>")
                    ));
                }
                for perr in rep.errors {
                    errors.push(format!("Pack validation failed for {p_rel}: {perr}"));
                }
            }
        }
    }

    if let Some(example_pack) = parsed_jsons.get("templates/stacks/_example-pack/pack.json")
        && let Some(files) = example_pack.get("files").and_then(JsonValue::as_array)
    {
        for f in files {
            if let Some(src) = f.get("source").and_then(JsonValue::as_str)
                && !kit_root.join(src).is_file()
                && !kit_root
                    .join("templates/stacks/_example-pack")
                    .join(src)
                    .is_file()
            {
                errors.push(format!("Missing _example-pack source file: {src}"));
            }
        }
    }

    for agents_rel in ["templates/core/AGENTS.md", "AGENTS.md"] {
        let ap = kit_root.join(agents_rel);
        match fs::read_to_string(&ap) {
            Ok(txt) => {
                let count = txt.lines().count();
                if count >= 100 {
                    errors.push(format!(
                        "{agents_rel} exceeds 100-line budget ({count} lines >= 100)"
                    ));
                }
            }
            Err(err) => errors.push(format!("Missing {agents_rel}: {err}")),
        }
    }

    // (e) All templates/**/SKILL.md and templates/{core/.agents,stacks/*,domains/*}/rules/*.md frontmatter
    let mut skill_files = Vec::new();
    collect_named_files(&kit_root.join("templates"), "SKILL.md", &mut skill_files);
    skill_files.sort();
    for sf in &skill_files {
        let rel = rel_posix(kit_root, sf);
        let folder = sf
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("");
        match fs::read_to_string(sf) {
            Ok(txt) => validate_skill_frontmatter(&rel, &txt, folder, folder, &mut errors),
            Err(err) => errors.push(format!("Failed to read {rel}: {err}")),
        }
    }

    let rule_files = collect_kit_rule_files(kit_root);
    for rf in &rule_files {
        let rel = rel_posix(kit_root, rf);
        match fs::read_to_string(rf) {
            Ok(txt) => validate_rule_frontmatter(&rel, &txt, &mut errors),
            Err(err) => errors.push(format!("Failed to read {rel}: {err}")),
        }
    }

    // (f) 100% {{UPPER_SNAKE_CASE}} placeholder parity between templates/core/** and manifest["placeholders"]
    let mut core_files = Vec::new();
    collect_all_files(&kit_root.join("templates/core"), &mut core_files);
    core_files.sort();
    let mut used_placeholders = BTreeSet::new();
    for cf in &core_files {
        if let Ok(txt) = fs::read_to_string(cf) {
            extract_upper_placeholders(&txt, &mut used_placeholders);
        }
    }
    let declared_placeholders: BTreeSet<String> = manifest
        .get("placeholders")
        .and_then(JsonValue::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let undeclared: Vec<String> = used_placeholders
        .difference(&declared_placeholders)
        .cloned()
        .collect();
    let unused: Vec<String> = declared_placeholders
        .difference(&used_placeholders)
        .cloned()
        .collect();
    if !undeclared.is_empty() || !unused.is_empty() {
        errors.push(format!(
            "Placeholder parity mismatch! Undeclared: [{}], Unused: [{}]",
            undeclared.join(", "),
            unused.join(", ")
        ));
    }

    // (g) Dogfood parity: templates/core/.agents/{rules,skills} == .agents/{rules,skills} (LF-normalized)
    for sub in ["rules", "skills"] {
        let src_base = kit_root.join("templates/core/.agents").join(sub);
        let dst_base = kit_root.join(".agents").join(sub);
        let mut tpl_files = Vec::new();
        collect_all_files(&src_base, &mut tpl_files);
        tpl_files.sort();
        for tf in tpl_files {
            let Ok(sub_rel) = tf.strip_prefix(&src_base) else {
                continue;
            };
            let dogfood_path = dst_base.join(sub_rel);
            let rel_str = sub_rel.to_string_lossy().replace('\\', "/");
            if !dogfood_path.is_file() {
                errors.push(format!(
                    "Dogfood parity missing file: .agents/{sub}/{rel_str}"
                ));
                continue;
            }
            match (fs::read_to_string(&tf), fs::read_to_string(&dogfood_path)) {
                (Ok(a), Ok(b)) => {
                    if normalize_lf(&a) != normalize_lf(&b) {
                        errors.push(format!(
                            "Dogfood parity content drift: templates/core/.agents/{sub}/{rel_str} != .agents/{sub}/{rel_str}"
                        ));
                    }
                }
                _ => errors.push(format!(
                    "Failed to read dogfood pair for .agents/{sub}/{rel_str}"
                )),
            }
        }
    }

    // (h) Relative Markdown link validation outside triple-backtick code fences
    let md_files = collect_kit_markdown_files(kit_root, &mut errors);
    for mf in &md_files {
        let mf_rel = rel_posix(kit_root, mf);
        let Ok(raw_md) = fs::read_to_string(mf) else {
            errors.push(format!("Failed to read markdown file {mf_rel}"));
            continue;
        };
        let parent_dir = mf.parent().unwrap_or(kit_root);
        for link_rel in extract_kit_relative_links(&raw_md) {
            if mf_rel.starts_with("templates/domains/")
                && let Some(rule_tail) = link_rel.strip_prefix("./")
                && kit_root
                    .join("templates/core/.agents/rules")
                    .join(rule_tail)
                    .exists()
            {
                continue;
            }
            let joined = normalize_lexical_path(&parent_dir.join(&link_rel));
            if !joined.exists() {
                errors.push(format!("Broken relative link: {mf_rel} -> {link_rel}"));
            }
        }
    }

    // (i) Skill & template security scan
    let templates_dir = kit_root.join("templates");
    match interlinked_mcp::scan::scan_path(&templates_dir) {
        Ok(scan_rep) => {
            if !scan_rep.ok {
                for f in &scan_rep.findings {
                    errors.push(format!(
                        "[SECURITY:{}:{}] {}:{}: {}",
                        f.severity, f.rule, f.file, f.line, f.message
                    ));
                }
            }
        }
        Err(err) => errors.push(format!("Failed to scan templates/: {err}")),
    }

    KitValidationReport {
        ok: errors.is_empty(),
        target: target_display,
        manifest_version,
        packs_checked,
        skills_checked: skill_files.len(),
        rules_checked: rule_files.len(),
        markdown_files_checked: md_files.len(),
        errors,
    }
}

fn extract_workspace_cargo_version(cargo_toml: &str) -> Option<String> {
    let mut in_ws_pkg = false;
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_ws_pkg = trimmed == "[workspace.package]";
            continue;
        }
        if in_ws_pkg && let Some(rest) = trimmed.strip_prefix("version") {
            let rest = rest.trim_start();
            if let Some(after_eq) = rest.strip_prefix('=') {
                let val = after_eq.split('#').next().unwrap_or("").trim();
                let unq = strip_matching_quotes(val);
                if !unq.is_empty() {
                    return Some(unq.to_string());
                }
            }
        }
    }
    None
}

fn normalize_lf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

fn rel_posix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn collect_all_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_all_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn collect_named_files(dir: &Path, target_name: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_named_files(&path, target_name, out);
        } else if path.is_file() && entry.file_name().to_str() == Some(target_name) {
            out.push(path);
        }
    }
}

fn collect_md_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_md_files(&path, out);
        } else if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
        {
            out.push(path);
        }
    }
}

fn collect_kit_rule_files(kit_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect_direct_md(&kit_root.join("templates/core/.agents/rules"), &mut out);
    for group in ["templates/stacks", "templates/domains"] {
        if let Ok(entries) = fs::read_dir(kit_root.join(group)) {
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    collect_direct_md(&entry.path().join("rules"), &mut out);
                }
            }
        }
    }
    out.sort();
    out
}

fn collect_direct_md(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
        {
            out.push(path);
        }
    }
}

fn collect_kit_markdown_files(kit_root: &Path, errors: &mut Vec<String>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir_rel in [
        "templates/core",
        "templates/stacks",
        "templates/domains",
        "wiki",
        "evals",
        "docs",
        "release_notes",
    ] {
        let dir = kit_root.join(dir_rel);
        if dir.is_dir() {
            collect_md_files(&dir, &mut out);
        }
    }
    for root_doc in ["README.md", "RELEASE_NOTES.md", "AGENTS.md", "BOOTSTRAP.md"] {
        let p = kit_root.join(root_doc);
        if p.is_file() {
            out.push(p);
        } else {
            errors.push(format!("Missing required root markdown file: {root_doc}"));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn extract_upper_placeholders(text: &str, out: &mut BTreeSet<String>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        if bytes[i] == b'{'
            && bytes.get(i + 1) == Some(&b'{')
            && let Some(rest) = text.get(i + 2..)
            && let Some(close_rel) = rest.find("}}")
        {
            let inner = rest.get(..close_rel).unwrap_or("");
            if !inner.is_empty()
                && inner
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                out.insert(inner.to_string());
                i += 2 + close_rel + 2;
                continue;
            }
        }
        i += 1;
    }
}

fn extract_kit_relative_links(markdown: &str) -> Vec<String> {
    let stripped = strip_fenced_code_blocks(markdown);
    let mut out = Vec::new();
    for raw_line in stripped.lines() {
        let line = strip_matched_inline_code(raw_line);
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b']' && bytes.get(i + 1) == Some(&b'(') {
                if let Some(rest) = line.get(i + 2..)
                    && (rest.starts_with("./") || rest.starts_with("../"))
                {
                    let end = rest
                        .find(|c: char| c == ')' || c == '#' || c.is_whitespace())
                        .unwrap_or(rest.len());
                    if let Some(rel) = rest.get(..end)
                        && !rel.is_empty()
                    {
                        out.push(rel.to_string());
                    }
                    i += 2 + end;
                    continue;
                }
            } else if line.get(i..).is_some_and(|s| s.starts_with("src=\""))
                && let Some(rest) = line.get(i + 5..)
                && (rest.starts_with("./") || rest.starts_with("../"))
                && let Some(quote_end) = rest.find('"')
            {
                let raw_src = rest.get(..quote_end).unwrap_or("");
                let clean_src = raw_src.split('#').next().unwrap_or("");
                if !clean_src.is_empty() {
                    out.push(clean_src.to_string());
                }
                i += 5 + quote_end + 1;
                continue;
            }
            i += 1;
        }
    }
    out
}

fn strip_fenced_code_blocks(markdown: &str) -> String {
    let mut out = String::with_capacity(markdown.len());
    let mut active_fence: Option<(u8, usize)> = None;

    for line in markdown.lines() {
        let trimmed = line.trim_start();
        if let Some((fch, flen)) = active_fence {
            let run = trimmed.bytes().take_while(|&b| b == fch).count();
            let after = trimmed.get(run..).unwrap_or("");
            if run >= flen && after.trim().is_empty() {
                active_fence = None;
            }
            continue;
        }
        let bt_run = trimmed.bytes().take_while(|&b| b == b'`').count();
        if bt_run >= 3 {
            let after = trimmed.get(bt_run..).unwrap_or("");
            let needle = "`".repeat(bt_run);
            if !after.contains(&needle) {
                active_fence = Some((b'`', bt_run));
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn strip_matched_inline_code(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run = bytes
                .get(i..)
                .map(|s| s.iter().take_while(|&&b| b == b'`').count())
                .unwrap_or(1);
            let needle = "`".repeat(run);
            if let Some(after) = line.get(i + run..)
                && let Some(close_rel) = after.find(&needle)
            {
                i += run + close_rel + run;
                continue;
            }
        }
        if let Some(tail) = line.get(i..)
            && let Some(ch) = tail.chars().next()
        {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}
