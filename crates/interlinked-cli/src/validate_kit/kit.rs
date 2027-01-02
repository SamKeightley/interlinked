//! Full boilerplate kit validator (`interlinked validate-kit`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use interlinked_core::config::{RepoConfig, TOML_REL_PATH};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::markdown::{extract_placeholders, extract_relative_links, strip_code_fences};
use interlinked_core::util::normalize_lf;
use interlinked_cortex::{PrimitivesDag, SpecializationsCatalog};

use super::pack::{
    check_frontmatter_yaml12_strict, validate_pack, validate_rule_frontmatter,
    validate_skill_frontmatter,
};
use super::{
    KitValidationReport, collect_all_files, collect_md_files, collect_named_files,
    normalize_lexical_path, rel_posix,
};
use crate::commands::schema::subcommand_flags;

const REQUIRED_KIT_JSONS: &[&str] = &[
    "manifest.json",
    "pack.schema.json",
    "defaults.example.json",
    "templates/primitives.json",
    "templates/specializations.json",
    "templates/stacks/_example-pack/pack.json",
    "templates/core/.agents/fitness.json",
    ".agents/fitness.json",
    "templates/core/.agents/hooks.json",
    ".agents/hooks.json",
    "evals/tasks.json",
];

const BINARY_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "webp", "ico", "wasm", "pdf", "ttf", "woff2",
];

pub(crate) fn validate_kit(kit_root: &Path) -> KitValidationReport {
    let mut errors = Vec::new();
    let target_display = kit_root.to_string_lossy().replace('\\', "/");

    let parsed_jsons = load_required_kit_jsons(kit_root, &mut errors);
    validate_repo_toml(kit_root, &mut errors);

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

    validate_defaults_and_presets(
        &manifest,
        parsed_jsons.get("defaults.example.json"),
        &mut errors,
    );
    validate_version_parity(kit_root, manifest_version.as_deref(), &mut errors);
    validate_core_and_shims(kit_root, &manifest, &mut errors);

    let packs_checked = validate_all_packs(
        kit_root,
        &manifest,
        parsed_jsons.get("templates/stacks/_example-pack/pack.json"),
        &mut errors,
    );
    validate_agents_line_budgets(kit_root, &mut errors);

    let (skills_checked, rules_checked) = validate_all_frontmatters(kit_root, &mut errors);
    validate_placeholder_parity(kit_root, &manifest, &mut errors);
    validate_dogfood_parity(kit_root, &mut errors);
    validate_strict_lf_trees(kit_root, &mut errors);
    validate_template_cli_invocations(kit_root, &mut errors);

    let md_files = collect_kit_markdown_files(kit_root, &mut errors);
    validate_kit_markdown_links(kit_root, &md_files, &mut errors);
    validate_template_security(kit_root, &mut errors);
    validate_primitives_and_specializations(kit_root, &mut errors);
    validate_zero_python_files(kit_root, &mut errors);

    KitValidationReport {
        ok: errors.is_empty(),
        target: target_display,
        manifest_version,
        packs_checked,
        skills_checked,
        rules_checked,
        markdown_files_checked: md_files.len(),
        errors,
    }
}

fn load_required_kit_jsons(
    kit_root: &Path,
    errors: &mut Vec<String>,
) -> BTreeMap<&'static str, JsonValue> {
    let mut parsed_jsons = BTreeMap::new();
    for &rel in REQUIRED_KIT_JSONS {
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
    parsed_jsons
}

fn validate_repo_toml(kit_root: &Path, errors: &mut Vec<String>) {
    let toml_path = kit_root.join(TOML_REL_PATH);
    if !toml_path.is_file() {
        errors.push(format!("Missing required policy manifest {TOML_REL_PATH}"));
        return;
    }
    match RepoConfig::load_opt(kit_root) {
        Ok(Some(_)) => {}
        Ok(None) => errors.push(format!("Unconfigured {TOML_REL_PATH}")),
        Err(err) => errors.push(format!("Invalid {TOML_REL_PATH}: {err}")),
    }
}

fn validate_defaults_and_presets(
    manifest: &JsonValue,
    defaults_opt: Option<&JsonValue>,
    errors: &mut Vec<String>,
) {
    let shim_ids: BTreeSet<&str> = manifest
        .get("shims")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.get("id").and_then(JsonValue::as_str))
                .collect()
        })
        .unwrap_or_default();
    let domain_ids: BTreeSet<&str> = manifest
        .get("domains")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|d| d.get("id").and_then(JsonValue::as_str))
                .collect()
        })
        .unwrap_or_default();

    if let Some(defaults) = defaults_opt {
        if let Some(def_shims) = defaults.get("shims").and_then(JsonValue::as_array) {
            for s in def_shims.iter().filter_map(JsonValue::as_str) {
                if !shim_ids.contains(s) {
                    errors.push(format!(
                        "Invalid shim ID '{s}' in defaults.example.json (not in manifest.json)"
                    ));
                }
            }
        }
        if let Some(def_domains) = defaults.get("defaultDomains").and_then(JsonValue::as_array) {
            for d in def_domains.iter().filter_map(JsonValue::as_str) {
                if !domain_ids.contains(d) {
                    errors.push(format!(
                        "Invalid defaultDomains ID '{d}' in defaults.example.json (not in manifest.json)"
                    ));
                }
            }
        }
    }

    if let Some(presets) = manifest.get("presets").and_then(JsonValue::as_object) {
        for (preset_id, preset_val) in presets {
            if let Some(doms) = preset_val.get("domains").and_then(JsonValue::as_array) {
                for did in doms.iter().filter_map(JsonValue::as_str) {
                    if !domain_ids.contains(did) {
                        errors.push(format!(
                            "Unknown domain '{did}' in manifest.json preset '{preset_id}'"
                        ));
                    }
                }
            }
        }
    }
}

fn validate_version_parity(
    kit_root: &Path,
    manifest_version: Option<&str>,
    errors: &mut Vec<String>,
) {
    let Some(ver) = manifest_version else {
        errors.push("manifest.json missing string 'version'".to_string());
        return;
    };
    let ver_tag = format!("v{ver}");
    for doc_rel in ["README.md", "wiki/Home.md", "RELEASE_NOTES.md"] {
        match fs::read_to_string(kit_root.join(doc_rel)) {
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
        && cargo_ver != ver
    {
        errors.push(format!(
            "Version parity mismatch: manifest.json version '{ver}' != Cargo.toml [workspace.package] version '{cargo_ver}'"
        ));
    }
}

fn validate_core_and_shims(kit_root: &Path, manifest: &JsonValue, errors: &mut Vec<String>) {
    for section in ["core", "shims"] {
        let Some(items) = manifest.get(section).and_then(JsonValue::as_array) else {
            continue;
        };
        for item in items {
            let Some(src) = item.get("source").and_then(JsonValue::as_str) else {
                continue;
            };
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

fn validate_all_packs(
    kit_root: &Path,
    manifest: &JsonValue,
    example_pack: Option<&JsonValue>,
    errors: &mut Vec<String>,
) -> usize {
    let mut packs_checked = 0usize;
    for group in ["packs", "domains"] {
        let Some(entries) = manifest.get(group).and_then(JsonValue::as_array) else {
            continue;
        };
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

    if let Some(ex) = example_pack
        && let Some(files) = ex.get("files").and_then(JsonValue::as_array)
    {
        for src in files
            .iter()
            .filter_map(|f| f.get("source").and_then(JsonValue::as_str))
        {
            if !kit_root.join(src).is_file()
                && !kit_root
                    .join("templates/stacks/_example-pack")
                    .join(src)
                    .is_file()
            {
                errors.push(format!("Missing _example-pack source file: {src}"));
            }
        }
    }
    validate_pack_readme_listings(kit_root, manifest, errors);
    packs_checked
}

fn validate_pack_readme_listings(kit_root: &Path, manifest: &JsonValue, errors: &mut Vec<String>) {
    for (readme_rel, group, heading_prefix) in [
        ("templates/stacks/README.md", "packs", "Included Packs ("),
        (
            "templates/domains/README.md",
            "domains",
            "Included Domain Packs (",
        ),
    ] {
        let readme_path = kit_root.join(readme_rel);
        if !readme_path.is_file() {
            continue;
        }
        let Ok(readme) = fs::read_to_string(&readme_path) else {
            errors.push(format!("Unreadable pack catalog {readme_rel}"));
            continue;
        };
        let Some(entries) = manifest.get(group).and_then(JsonValue::as_array) else {
            continue;
        };
        let expected = entries.len();
        if !readme.contains(&format!("{heading_prefix}{expected} Packs)")) {
            errors.push(format!(
                "{readme_rel} heading must list {expected} packs to match manifest['{group}']"
            ));
        }
        for entry in entries {
            let Some(id) = entry.get("id").and_then(JsonValue::as_str) else {
                continue;
            };
            if !readme.contains(&format!("`{id}`")) {
                errors.push(format!(
                    "{readme_rel} is missing pack id `{id}` from manifest['{group}']"
                ));
            }
        }
    }
}

fn validate_agents_line_budgets(kit_root: &Path, errors: &mut Vec<String>) {
    for agents_rel in ["templates/core/AGENTS.md", "AGENTS.md"] {
        match fs::read_to_string(kit_root.join(agents_rel)) {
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
}

fn validate_all_frontmatters(kit_root: &Path, errors: &mut Vec<String>) -> (usize, usize) {
    let mut skill_files = Vec::new();
    collect_named_files(&kit_root.join("templates"), "SKILL.md", &mut skill_files);
    let maintain_skill = kit_root.join(".agents/skills/maintain-catalog/SKILL.md");
    if maintain_skill.is_file() {
        skill_files.push(maintain_skill);
    }
    skill_files.sort();
    for sf in &skill_files {
        let rel = rel_posix(kit_root, sf);
        let folder = sf
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("");
        match fs::read_to_string(sf) {
            Ok(txt) => validate_skill_frontmatter(&rel, &txt, folder, folder, errors),
            Err(err) => errors.push(format!("Failed to read {rel}: {err}")),
        }
    }

    let rule_files = collect_kit_rule_files(kit_root);
    for rf in &rule_files {
        let rel = rel_posix(kit_root, rf);
        match fs::read_to_string(rf) {
            Ok(txt) => validate_rule_frontmatter(&rel, &txt, errors),
            Err(err) => errors.push(format!("Failed to read {rel}: {err}")),
        }
    }

    let shim_frontmatters = validate_shim_frontmatters(kit_root, errors);
    (skill_files.len(), rule_files.len() + shim_frontmatters)
}

fn validate_shim_frontmatters(kit_root: &Path, errors: &mut Vec<String>) -> usize {
    let shims_dir = kit_root.join("templates/shims");
    if !shims_dir.is_dir() {
        return 0;
    }
    let mut shim_files = Vec::new();
    collect_all_files(&shims_dir, &mut shim_files);
    shim_files.sort();

    let mut checked = 0usize;
    for sf in &shim_files {
        if !is_shim_markdown_or_mdc(sf) {
            continue;
        }
        let rel = rel_posix(kit_root, sf);
        match fs::read_to_string(sf) {
            Ok(txt) => {
                let stripped = txt.strip_prefix('\u{feff}').unwrap_or(&txt);
                if stripped.starts_with("---\n") || stripped.starts_with("---\r\n") {
                    let _ = check_frontmatter_yaml12_strict(&rel, &txt, errors);
                    checked += 1;
                }
            }
            Err(err) => errors.push(format!("Failed to read {rel}: {err}")),
        }
    }
    checked
}

fn is_shim_markdown_or_mdc(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("mdc"))
}

fn validate_placeholder_parity(kit_root: &Path, manifest: &JsonValue, errors: &mut Vec<String>) {
    let mut core_files = Vec::new();
    collect_all_files(&kit_root.join("templates/core"), &mut core_files);
    core_files.sort();
    let mut used_placeholders = BTreeSet::new();
    for cf in &core_files {
        if let Ok(txt) = fs::read_to_string(cf) {
            for tok in extract_placeholders(&txt, true) {
                used_placeholders.insert(tok);
            }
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
}

fn validate_dogfood_parity(kit_root: &Path, errors: &mut Vec<String>) {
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

    // Byte-for-byte LF parity for hooks.json
    check_hooks_dogfood_parity(kit_root, errors);
    // INDEX.md parity modulo Mode-B `maintain-catalog` line
    check_index_dogfood_parity(kit_root, errors);
}

fn check_hooks_dogfood_parity(kit_root: &Path, errors: &mut Vec<String>) {
    let tpl_hooks = kit_root.join("templates/core/.agents/hooks.json");
    let dog_hooks = kit_root.join(".agents/hooks.json");
    if let (Ok(a), Ok(b)) = (
        fs::read_to_string(&tpl_hooks),
        fs::read_to_string(&dog_hooks),
    ) && normalize_lf(&a) != normalize_lf(&b)
    {
        errors.push(
            "Dogfood parity content drift: templates/core/.agents/hooks.json != .agents/hooks.json"
                .to_string(),
        );
    }
}

fn check_index_dogfood_parity(kit_root: &Path, errors: &mut Vec<String>) {
    let tpl_index = kit_root.join("templates/core/.agents/INDEX.md");
    let dog_index = kit_root.join(".agents/INDEX.md");
    let (Ok(tpl_raw), Ok(dog_raw)) = (
        fs::read_to_string(&tpl_index),
        fs::read_to_string(&dog_index),
    ) else {
        errors.push(
            "Dogfood parity missing .agents/INDEX.md or templates/core/.agents/INDEX.md"
                .to_string(),
        );
        return;
    };
    let tpl_norm = normalize_lf(&tpl_raw);
    let dog_norm = normalize_lf(&dog_raw);
    let tpl_lines: Vec<&str> = tpl_norm.lines().collect();
    let dog_lines: Vec<&str> = dog_norm
        .lines()
        .filter(|ln| !ln.contains("./skills/maintain-catalog/SKILL.md"))
        .collect();
    if tpl_lines != dog_lines {
        errors.push(
            "Dogfood parity content drift: templates/core/.agents/INDEX.md != .agents/INDEX.md (modulo maintain-catalog)"
                .to_string(),
        );
    }
}

fn validate_strict_lf_trees(kit_root: &Path, errors: &mut Vec<String>) {
    let mut files = Vec::new();
    for dir_rel in ["templates", "wiki"] {
        let dir = kit_root.join(dir_rel);
        if dir.is_dir() {
            collect_all_files(&dir, &mut files);
        }
    }
    files.sort();

    for path in files {
        if is_binary_extension(&path) {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let probe_end = bytes.len().min(8192);
        if bytes.get(..probe_end).is_some_and(|s| s.contains(&0)) {
            continue;
        }
        if bytes.contains(&b'\r') {
            errors.push(format!(
                "Strict LF violation (CR byte detected): {}",
                rel_posix(kit_root, &path)
            ));
        }
    }
}

fn is_binary_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            BINARY_EXTENSIONS
                .iter()
                .any(|b| ext.eq_ignore_ascii_case(b))
        })
}

fn validate_template_cli_invocations(kit_root: &Path, errors: &mut Vec<String>) {
    let mut md_files = Vec::new();
    for sub in [
        "templates/core/.agents/rules",
        "templates/core/.agents/skills",
    ] {
        let dir = kit_root.join(sub);
        if dir.is_dir() {
            collect_md_files(&dir, &mut md_files);
        }
    }
    md_files.sort();

    for path in md_files {
        let rel = rel_posix(kit_root, &path);
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let stripped = strip_code_fences(&raw);
        for (idx, line) in stripped.split('\n').enumerate() {
            let line_no = idx + 1;
            for span in extract_inline_code_spans(line) {
                verify_inline_interlinked_span(&rel, line_no, &span, errors);
            }
        }
    }
}

fn extract_inline_code_spans(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            if let Some(close_end) = find_matching_backtick_run(bytes, i + run, run) {
                spans.push(line[i + run..close_end - run].to_string());
                i = close_end;
                continue;
            }
            i += run;
        } else {
            i += 1;
        }
    }
    spans
}

fn find_matching_backtick_run(bytes: &[u8], mut i: usize, target_run: usize) -> Option<usize> {
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            if run == target_run {
                return Some(i + run);
            }
            i += run;
        } else {
            i += 1;
        }
    }
    None
}

fn verify_inline_interlinked_span(rel: &str, line_no: usize, span: &str, errors: &mut Vec<String>) {
    let trimmed = span.trim();
    let Some(rest) = trimmed.strip_prefix("interlinked ") else {
        return;
    };
    let mut tokens = rest.split_whitespace();
    let Some(subcmd) = tokens.next() else {
        return;
    };
    if subcmd.starts_with('<')
        || subcmd.starts_with('[')
        || matches!(subcmd, "--help" | "-h" | "--version" | "-V" | "help")
    {
        return;
    }

    let Some(valid_flags) = subcommand_flags(subcmd) else {
        errors.push(format!(
            "Unknown CLI subcommand 'interlinked {subcmd}' in {rel}:{line_no}"
        ));
        return;
    };

    for tok in tokens {
        if tok == "--" {
            break;
        }
        if tok.starts_with("--") {
            let raw_flag = tok.split('=').next().unwrap_or(tok);
            let clean_flag = raw_flag.trim_end_matches([',', ')', ';']);
            if clean_flag.len() > 2
                && !clean_flag.contains('<')
                && !clean_flag.contains('[')
                && clean_flag != "--help"
                && !valid_flags.contains(&clean_flag)
            {
                errors.push(format!(
                    "Unknown CLI flag '{clean_flag}' for 'interlinked {subcmd}' in {rel}:{line_no}"
                ));
            }
        }
    }
}

fn validate_kit_markdown_links(kit_root: &Path, md_files: &[PathBuf], errors: &mut Vec<String>) {
    for mf in md_files {
        let mf_rel = rel_posix(kit_root, mf);
        let Ok(raw_md) = fs::read_to_string(mf) else {
            errors.push(format!("Failed to read markdown file {mf_rel}"));
            continue;
        };
        let parent_dir = mf.parent().unwrap_or(kit_root);
        for (line_no, link_rel) in extract_relative_links(&raw_md) {
            if link_rel.contains('<') || link_rel.contains('>') || link_rel.contains("{{") {
                continue;
            }
            if link_resolves_in_kit(kit_root, &mf_rel, parent_dir, &link_rel) {
                continue;
            }
            errors.push(format!(
                "Broken relative link: {mf_rel}:{line_no} -> {link_rel}"
            ));
        }
    }
}

fn link_resolves_in_kit(kit_root: &Path, mf_rel: &str, parent_dir: &Path, link_rel: &str) -> bool {
    if normalize_lexical_path(&parent_dir.join(link_rel)).exists() {
        return true;
    }
    if mf_rel.starts_with("templates/domains/") || mf_rel.starts_with("templates/stacks/") {
        if mf_rel.contains("/rules/")
            && normalize_lexical_path(&kit_root.join("templates/core/.agents/rules").join(link_rel))
                .exists()
        {
            return true;
        }
        if mf_rel.contains("/skills/")
            && normalize_lexical_path(
                &kit_root
                    .join("templates/core/.agents/skills/orient-codebase")
                    .join(link_rel),
            )
            .exists()
        {
            return true;
        }
    }
    false
}

fn validate_template_security(kit_root: &Path, errors: &mut Vec<String>) {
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
}

pub(crate) fn validate_primitives_and_specializations(kit_root: &Path, errors: &mut Vec<String>) {
    let prim_path = kit_root.join("templates/primitives.json");
    let Ok(prim_raw) = fs::read_to_string(&prim_path) else {
        return;
    };
    let dag = match PrimitivesDag::from_json_str(&prim_raw) {
        Ok(d) => d,
        Err(err) => {
            errors.push(format!(
                "PrimitivesDag validation failed for templates/primitives.json: {err}"
            ));
            return;
        }
    };

    let spec_path = kit_root.join("templates/specializations.json");
    let Ok(spec_raw) = fs::read_to_string(&spec_path) else {
        return;
    };
    if let Err(err) = SpecializationsCatalog::from_json_str(&spec_raw, &dag) {
        errors.push(format!(
            "SpecializationsCatalog validation failed for templates/specializations.json: {err}"
        ));
    }
}

pub(crate) fn validate_zero_python_files(kit_root: &Path, errors: &mut Vec<String>) {
    if let Some(tracked) = git_tracked_kit_tree_files(kit_root) {
        for rel in tracked {
            if has_py_extension(&rel) && kit_root.join(&rel).is_file() {
                errors.push(format!(
                    "SYS-04 violation: tracked Python file forbidden under crates/, templates/, or scripts/: {rel}"
                ));
            }
        }
        return;
    }

    let mut disk_files = Vec::new();
    for sub in ["crates", "templates", "scripts"] {
        let dir = kit_root.join(sub);
        if dir.is_dir() {
            collect_all_files(&dir, &mut disk_files);
        }
    }
    disk_files.sort();
    for path in disk_files {
        let rel = rel_posix(kit_root, &path);
        if has_py_extension(&rel) {
            errors.push(format!(
                "SYS-04 violation: Python file forbidden under crates/, templates/, or scripts/: {rel}"
            ));
        }
    }
}

fn git_tracked_kit_tree_files(kit_root: &Path) -> Option<Vec<String>> {
    if !kit_root.join(".git").exists() {
        return None;
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(kit_root)
        .args(["ls-files", "-z", "--", "crates", "templates", "scripts"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let paths = out
        .stdout
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).replace('\\', "/"))
        .collect();
    Some(paths)
}

fn has_py_extension(rel: &str) -> bool {
    Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
}

fn extract_workspace_cargo_version(cargo_toml: &str) -> Option<String> {
    let mut in_ws_pkg = false;
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_ws_pkg = trimmed == "[workspace.package]";
            continue;
        }
        if in_ws_pkg
            && let Some(rest) = trimmed.strip_prefix("version")
            && let Some(after_eq) = rest.trim_start().strip_prefix('=')
        {
            let val = after_eq.split('#').next().unwrap_or("").trim();
            let unq = val.trim_matches(['"', '\'']);
            if !unq.is_empty() {
                return Some(unq.to_string());
            }
        }
    }
    None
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

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_kit_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-validate-kit-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validates_primitives_dag_specializations_and_sys04_zero_python() {
        let dir = temp_kit_dir("cortex-sys04");
        fs::create_dir_all(dir.join("templates")).unwrap();
        fs::create_dir_all(dir.join("scripts")).unwrap();

        let reg = interlinked_core::registry::Registry::open_default();
        let prim_raw = reg
            .get_file("templates/primitives.json")
            .or_else(|| {
                let ws_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
                fs::read_to_string(ws_root.join("templates/primitives.json")).ok()
            })
            .unwrap();
        let spec_raw = reg
            .get_file("templates/specializations.json")
            .or_else(|| {
                let ws_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
                fs::read_to_string(ws_root.join("templates/specializations.json")).ok()
            })
            .unwrap();

        fs::write(dir.join("templates/primitives.json"), &prim_raw).unwrap();
        fs::write(dir.join("templates/specializations.json"), &spec_raw).unwrap();

        let mut errors = Vec::new();
        validate_primitives_and_specializations(&dir, &mut errors);
        validate_zero_python_files(&dir, &mut errors);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");

        // SYS-04: adding a .py file under scripts/ must fail closed
        fs::write(dir.join("scripts/legacy.py"), "print('retired')\n").unwrap();
        validate_zero_python_files(&dir, &mut errors);
        assert!(
            errors.iter().any(|e| e.contains("SYS-04")),
            "expected SYS-04 error, got: {errors:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
