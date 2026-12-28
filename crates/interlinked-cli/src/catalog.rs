//! Native catalog apply, lockfile, budget, inspect, and upgrade.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::VERSION;
use interlinked_core::config::RepoConfig;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::registry::Registry;
use interlinked_core::sha256::sha256_hex;
use interlinked_core::util::{atomic_write_lf, canonicalize_confined};

use crate::detect::{
    detect_domains, detect_packs_from_scan, load_manifest, match_preset, scan_repo,
};
use crate::init::{InitOptions, install_catalog, run_init};

const LOCK_REL: &str = ".agents/interlinked.lock.json";

fn json_str_array(values: &[String]) -> JsonValue {
    JsonValue::Array(values.iter().cloned().map(JsonValue::Str).collect())
}

fn collect_managed(
    registry: &Registry,
    manifest: &JsonValue,
    packs: &[String],
    domains: &[String],
) -> Result<BTreeMap<String, (String, String)>, CoreError> {
    let mut managed = BTreeMap::new();
    if let Some(core) = manifest.get("core").and_then(JsonValue::as_array) {
        for item in core {
            let source = item.get("source").and_then(JsonValue::as_str).unwrap_or("");
            let target = item.get("target").and_then(JsonValue::as_str).unwrap_or("");
            if source.is_empty() || target.is_empty() || target == "AGENTS.md" {
                continue;
            }
            if let Some(content) = registry.get_file(source) {
                managed.insert(target.to_string(), (source.to_string(), content));
            }
        }
    }
    for (section, ids) in [("packs", packs), ("domains", domains)] {
        let Some(entries) = manifest.get(section).and_then(JsonValue::as_array) else {
            continue;
        };
        for id in ids {
            let Some(entry) = entries
                .iter()
                .find(|e| e.get("id").and_then(JsonValue::as_str) == Some(id.as_str()))
            else {
                continue;
            };
            let Some(pack_manifest) = entry.get("manifest").and_then(JsonValue::as_str) else {
                continue;
            };
            let Some(pack_raw) = registry.get_file(pack_manifest) else {
                continue;
            };
            let pack = parse_json(&pack_raw)?;
            if let Some(files) = pack.get("files").and_then(JsonValue::as_array) {
                for file in files {
                    let source = file.get("source").and_then(JsonValue::as_str).unwrap_or("");
                    let target = file.get("target").and_then(JsonValue::as_str).unwrap_or("");
                    if source.is_empty() || target.is_empty() {
                        continue;
                    }
                    let source_path = if registry.get_file(source).is_some() {
                        source.to_string()
                    } else {
                        let parent = Path::new(pack_manifest)
                            .parent()
                            .map(|p| p.to_string_lossy().replace('\\', "/"))
                            .unwrap_or_default();
                        format!("{parent}/{source}")
                    };
                    if let Some(content) = registry.get_file(&source_path) {
                        managed.insert(target.to_string(), (source_path, content));
                    }
                }
            }
        }
    }
    Ok(managed)
}

pub(crate) fn write_lockfile(
    repo_root: &Path,
    packs: &[String],
    domains: &[String],
    preset: Option<&str>,
) -> Result<(), CoreError> {
    let registry = Registry::open_default();
    let manifest = registry.manifest_json()?;
    let managed_src = collect_managed(&registry, &manifest, packs, domains)?;
    let mut managed = BTreeMap::new();
    for (target, (source, content)) in managed_src {
        let up_sha = sha256_hex(&content.as_bytes().replace_crlf());
        let disk = canonicalize_confined(repo_root, Path::new(&target))?;
        if disk.is_file() {
            let current = fs::read(&disk)?;
            let cur_sha = sha256_hex(&current);
            let cur_lf = sha256_hex(&current.replace_crlf());
            if cur_sha != up_sha && cur_lf != up_sha {
                continue;
            }
        }
        let mut entry = BTreeMap::new();
        entry.insert("source".to_string(), JsonValue::Str(source));
        entry.insert("sha256".to_string(), JsonValue::Str(up_sha));
        managed.insert(target, JsonValue::Object(entry));
    }
    let mut lock = BTreeMap::new();
    lock.insert(
        "schemaVersion".to_string(),
        JsonValue::Str("1.0.0".to_string()),
    );
    lock.insert(
        "interlinkedVersion".to_string(),
        JsonValue::Str(VERSION.to_string()),
    );
    lock.insert("engine".to_string(), JsonValue::Str("native".to_string()));
    lock.insert(
        "preset".to_string(),
        preset
            .map(|p| JsonValue::Str(p.to_string()))
            .unwrap_or(JsonValue::Null),
    );
    lock.insert("packs".to_string(), json_str_array(packs));
    lock.insert("domains".to_string(), json_str_array(domains));
    lock.insert("managedFiles".to_string(), JsonValue::Object(managed));
    let path = canonicalize_confined(repo_root, Path::new(LOCK_REL))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    atomic_write_lf(&path, &JsonValue::Object(lock).to_pretty_string())?;
    Ok(())
}

pub(crate) fn run_inspect(repo_root: &Path) -> Result<JsonValue, CoreError> {
    let manifest = load_manifest()?;
    let scan = scan_repo(repo_root);
    let packs = detect_packs_from_scan(repo_root, &manifest, &scan);
    let domains = detect_domains(&manifest, &scan, &packs);
    let preset = match_preset(&manifest, &domains);
    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert(
        "target".to_string(),
        JsonValue::Str(repo_root.display().to_string()),
    );
    root.insert("packs".to_string(), json_str_array(&packs));
    root.insert("domains".to_string(), json_str_array(&domains));
    root.insert(
        "preset".to_string(),
        preset.map(JsonValue::Str).unwrap_or(JsonValue::Null),
    );
    Ok(JsonValue::Object(root))
}

pub(crate) struct ApplyOptions {
    pub(crate) packs: Option<Vec<String>>,
    pub(crate) domains: Vec<String>,
    pub(crate) preset: Option<String>,
    pub(crate) force: bool,
    pub(crate) stealth: bool,
    pub(crate) emit_agents: bool,
    pub(crate) emit_commands: bool,
}

pub(crate) fn run_apply(repo_root: &Path, opts: &ApplyOptions) -> Result<JsonValue, CoreError> {
    let manifest = load_manifest()?;
    let scan = scan_repo(repo_root);
    let mut packs = match &opts.packs {
        Some(explicit) => explicit.clone(),
        None => detect_packs_from_scan(repo_root, &manifest, &scan),
    };
    let mut domains = if opts.domains.is_empty() {
        detect_domains(&manifest, &scan, &packs)
    } else {
        opts.domains.clone()
    };
    if let Some(preset_id) = &opts.preset
        && let Some(info) = manifest
            .get("presets")
            .and_then(JsonValue::as_object)
            .and_then(|m| m.get(preset_id))
        && let Some(list) = info.get("domains").and_then(JsonValue::as_array)
    {
        for item in list {
            if let Some(id) = item.as_str()
                && !domains.iter().any(|d| d == id)
            {
                domains.push(id.to_string());
            }
        }
    }
    packs.sort();
    packs.dedup();
    domains.sort();
    domains.dedup();

    let init = run_init(
        repo_root,
        &InitOptions {
            packs: Some(packs.clone()),
            domains: domains.clone(),
            level: None,
            sandbox: None,
            compile_gates: false,
            force: opts.force,
            stealth: opts.stealth,
            emit_agents: opts.emit_agents,
            emit_commands: opts.emit_commands,
        },
    )?;
    write_lockfile(
        repo_root,
        &init.config.packs,
        &init.config.domains,
        opts.preset.as_deref(),
    )?;

    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert("packs".to_string(), json_str_array(&init.config.packs));
    root.insert("domains".to_string(), json_str_array(&init.config.domains));
    root.insert("stealth".to_string(), JsonValue::Bool(opts.stealth));
    root.insert("emitAgents".to_string(), JsonValue::Bool(opts.emit_agents));
    root.insert(
        "emitCommands".to_string(),
        JsonValue::Bool(opts.emit_commands),
    );
    Ok(JsonValue::Object(root))
}

fn estimate_tokens(bytes: usize) -> usize {
    bytes.div_ceil(4)
}

fn measure_file(path: &Path, rel: &str) -> Option<(String, usize, usize)> {
    let raw = fs::read(path).ok()?;
    let lines = String::from_utf8_lossy(&raw).lines().count();
    Some((rel.to_string(), lines, raw.len()))
}

fn skill_frontmatter_tax(
    skills_dir: &Path,
    max_desc: usize,
    warnings: &mut Vec<String>,
) -> (usize, usize) {
    let mut bytes = 0usize;
    let mut count = 0usize;
    let Ok(entries) = fs::read_dir(skills_dir) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let skill = entry.path().join("SKILL.md");
        if !skill.is_file() {
            continue;
        }
        let Ok(text) = fs::read_to_string(&skill) else {
            continue;
        };
        let mut name = entry.file_name().to_string_lossy().to_string();
        let mut desc = String::new();
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("name:") {
                name = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("description:") {
                desc = v.trim().to_string();
            } else if line.trim() == "---" && !desc.is_empty() {
                break;
            }
        }
        if desc.len() > max_desc {
            warnings.push(format!(
                "Verbose SKILL.md description ({} chars > {max_desc}): {}",
                desc.len(),
                skill.display()
            ));
        }
        bytes += format!("{name}: {desc}\n").len();
        count += 1;
    }
    (bytes, count)
}

pub(crate) fn run_budget(repo_root: &Path, max_always: usize, max_desc: usize) -> JsonValue {
    let mut warnings = Vec::new();
    let mut always_bytes = 0usize;
    let mut always_files = 0usize;
    let mut always_items = Vec::new();

    let mut push_always = |rel: &str, category: &str| {
        if let Some((_, lines, bytes)) = measure_file(&repo_root.join(rel), rel) {
            always_bytes += bytes;
            always_files += 1;
            let mut item = BTreeMap::new();
            item.insert("path".to_string(), JsonValue::Str(rel.to_string()));
            item.insert("lines".to_string(), JsonValue::Int(lines as i64));
            item.insert("bytes".to_string(), JsonValue::Int(bytes as i64));
            item.insert(
                "estimatedTokens".to_string(),
                JsonValue::Int(estimate_tokens(bytes) as i64),
            );
            item.insert("category".to_string(), JsonValue::Str(category.to_string()));
            always_items.push(JsonValue::Object(item));
        }
    };
    push_always("AGENTS.md", "root-hub");
    push_always(".agents/INDEX.md", "index-catalog");
    for shim in ["CLAUDE.md", "GEMINI.md", ".github/copilot-instructions.md"] {
        push_always(shim, "always-shim");
    }

    let (skill_bytes, skill_count) =
        skill_frontmatter_tax(&repo_root.join(".agents/skills"), max_desc, &mut warnings);
    if skill_count > 0 {
        always_bytes += skill_bytes;
        always_files += 1;
        let mut item = BTreeMap::new();
        item.insert(
            "path".to_string(),
            JsonValue::Str(format!(
                ".agents/skills/*/SKILL.md (frontmatter x{skill_count})"
            )),
        );
        item.insert("bytes".to_string(), JsonValue::Int(skill_bytes as i64));
        item.insert(
            "estimatedTokens".to_string(),
            JsonValue::Int(estimate_tokens(skill_bytes) as i64),
        );
        item.insert(
            "category".to_string(),
            JsonValue::Str("skill-frontmatter-tax".to_string()),
        );
        always_items.push(JsonValue::Object(item));
    }

    let always_tokens = estimate_tokens(always_bytes);
    if always_tokens > max_always {
        warnings.push(format!(
            "Always-loaded context floor is ~{always_tokens} tokens (budget <= {max_always})"
        ));
    }

    let mut summary = BTreeMap::new();
    let mut floor = BTreeMap::new();
    floor.insert("files".to_string(), JsonValue::Int(always_files as i64));
    floor.insert("bytes".to_string(), JsonValue::Int(always_bytes as i64));
    floor.insert(
        "estimatedTokens".to_string(),
        JsonValue::Int(always_tokens as i64),
    );
    summary.insert("alwaysLoadedFloor".to_string(), JsonValue::Object(floor));

    let mut thresholds = BTreeMap::new();
    thresholds.insert(
        "maxAlwaysTokens".to_string(),
        JsonValue::Int(max_always as i64),
    );
    thresholds.insert(
        "maxSkillDescChars".to_string(),
        JsonValue::Int(max_desc as i64),
    );

    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(warnings.is_empty()));
    root.insert(
        "target".to_string(),
        JsonValue::Str(repo_root.display().to_string()),
    );
    root.insert("thresholds".to_string(), JsonValue::Object(thresholds));
    root.insert("summary".to_string(), JsonValue::Object(summary));
    root.insert(
        "alwaysLoadedItems".to_string(),
        JsonValue::Array(always_items),
    );
    root.insert(
        "warnings".to_string(),
        JsonValue::Array(warnings.into_iter().map(JsonValue::Str).collect()),
    );
    JsonValue::Object(root)
}

pub(crate) fn run_upgrade(repo_root: &Path, dry_run: bool) -> Result<JsonValue, CoreError> {
    let lock_path = canonicalize_confined(repo_root, Path::new(LOCK_REL))?;
    if !lock_path.is_file() {
        return Err(CoreError::NotFound(LOCK_REL.to_string()));
    }
    let lock = parse_json(&fs::read_to_string(&lock_path)?)?;
    let packs: Vec<String> = lock
        .get("packs")
        .and_then(JsonValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let domains: Vec<String> = lock
        .get("domains")
        .and_then(JsonValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let managed_lock = lock
        .get("managedFiles")
        .and_then(JsonValue::as_object)
        .cloned()
        .unwrap_or_default();

    let registry = Registry::open_default();
    let manifest = registry.manifest_json()?;
    let upstream = collect_managed(&registry, &manifest, &packs, &domains)?;

    let mut updated = 0i64;
    let mut skipped = 0i64;
    let mut added = 0i64;
    let mut new_managed = BTreeMap::new();

    for (rel, (source, content)) in &upstream {
        let dest = canonicalize_confined(repo_root, Path::new(rel))?;
        let up_sha = sha256_hex(&content.as_bytes().replace_crlf());
        let prev_sha = managed_lock
            .get(rel)
            .and_then(|v| v.get("sha256"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let mut recorded = up_sha.clone();
        if dest.is_file() {
            let current = fs::read(&dest)?;
            let cur_sha = sha256_hex(&current);
            let cur_lf = sha256_hex(&current.replace_crlf());
            if cur_sha == up_sha || cur_lf == up_sha {
                recorded = up_sha;
            } else if !prev_sha.is_empty() && (cur_sha == prev_sha || cur_lf == prev_sha) {
                if !dry_run {
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    atomic_write_lf(&dest, content)?;
                }
                updated += 1;
            } else {
                skipped += 1;
                recorded = prev_sha.to_string();
            }
        } else {
            if !dry_run {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                atomic_write_lf(&dest, content)?;
            }
            added += 1;
        }
        let mut entry = BTreeMap::new();
        entry.insert("source".to_string(), JsonValue::Str(source.clone()));
        entry.insert("sha256".to_string(), JsonValue::Str(recorded));
        new_managed.insert(rel.clone(), JsonValue::Object(entry));
    }

    if !dry_run {
        let mut next = lock.as_object().cloned().unwrap_or_default();
        next.insert(
            "interlinkedVersion".to_string(),
            JsonValue::Str(VERSION.to_string()),
        );
        next.insert("managedFiles".to_string(), JsonValue::Object(new_managed));
        atomic_write_lf(&lock_path, &JsonValue::Object(next).to_pretty_string())?;
        let _ = install_catalog(
            repo_root,
            &RepoConfig {
                packs,
                domains,
                ..RepoConfig::load_opt(repo_root)?.unwrap_or_default()
            },
            false,
        );
    }

    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert("dryRun".to_string(), JsonValue::Bool(dry_run));
    root.insert("updated".to_string(), JsonValue::Int(updated));
    root.insert("added".to_string(), JsonValue::Int(added));
    root.insert("skippedCustom".to_string(), JsonValue::Int(skipped));
    Ok(JsonValue::Object(root))
}

trait ReplaceCrlf {
    fn replace_crlf(&self) -> Vec<u8>;
}

impl ReplaceCrlf for [u8] {
    fn replace_crlf(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len());
        let mut i = 0;
        while i < self.len() {
            if i + 1 < self.len() && self[i] == b'\r' && self[i + 1] == b'\n' {
                out.push(b'\n');
                i += 2;
            } else {
                out.push(self[i]);
                i += 1;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crlf_and_lf_template_bytes_produce_identical_sha256() {
        let lf = b"line1\nline2\nline3\n";
        let crlf = b"line1\r\nline2\r\nline3\r\n";
        assert_eq!(
            sha256_hex(&lf.replace_crlf()),
            sha256_hex(&crlf.replace_crlf())
        );
    }
}
