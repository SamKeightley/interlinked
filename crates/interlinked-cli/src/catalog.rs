//! Native catalog apply, budget, inspect, and upgrade.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::VERSION;
use interlinked_core::config::{LOCK_REL_PATH, RepoConfig};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::markdown::parse_frontmatter;
use interlinked_core::registry::Registry;
use interlinked_core::sha256::sha256_hex;
use interlinked_core::util::{atomic_write_lf, canonicalize_confined, normalize_lf};

use crate::detect::{
    detect_domains, detect_packs_from_scan, load_manifest, match_preset, scan_repo,
};
use crate::init::{
    InitOptions, collect_managed_files, json_str_array, load_user_defaults, resolve_project_name,
    run_init, write_lockfile,
};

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
    pub(crate) shims: Option<Vec<String>>,
    pub(crate) force: bool,
    pub(crate) stealth: bool,
    pub(crate) posture: Option<String>,
    pub(crate) emit_agents: Option<bool>,
    pub(crate) emit_commands: Option<bool>,
}

pub(crate) fn run_apply(repo_root: &Path, opts: &ApplyOptions) -> Result<JsonValue, CoreError> {
    let manifest = load_manifest()?;
    let defaults = load_user_defaults(&manifest)?;
    let scan = scan_repo(repo_root);
    let mut packs = match &opts.packs {
        Some(explicit) => explicit.clone(),
        None => detect_packs_from_scan(repo_root, &manifest, &scan),
    };
    let mut domains = if opts.domains.is_empty() {
        let mut auto_doms = detect_domains(&manifest, &scan, &packs);
        if let Some(def_doms) = &defaults.default_domains {
            for d in def_doms {
                if !auto_doms.contains(d) {
                    auto_doms.push(d.clone());
                }
            }
        }
        auto_doms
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
            packs: Some(packs),
            domains,
            shims: opts.shims.clone(),
            level: None,
            sandbox: None,
            compile_gates: false,
            force: opts.force,
            stealth: opts.stealth,
            posture: opts.posture.clone(),
            emit_agents: opts.emit_agents,
            emit_commands: opts.emit_commands,
            off_root: false,
            home_override: None,
        },
    )?;

    if opts.preset.is_some() {
        write_lockfile(
            repo_root,
            &init.config.packs,
            &init.config.domains,
            opts.preset.as_deref(),
            &init.posture,
            init.multi_agent_default,
        )?;
    }

    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert("packs".to_string(), json_str_array(&init.config.packs));
    root.insert("domains".to_string(), json_str_array(&init.config.domains));
    root.insert("shims".to_string(), json_str_array(&init.shims));
    root.insert("posture".to_string(), JsonValue::Str(init.posture));
    root.insert(
        "multiAgentDefault".to_string(),
        JsonValue::Bool(init.multi_agent_default),
    );
    root.insert("stealth".to_string(), JsonValue::Bool(init.stealth));
    root.insert("emitAgents".to_string(), JsonValue::Bool(init.emit_agents));
    root.insert(
        "emitCommands".to_string(),
        JsonValue::Bool(init.emit_commands),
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
        if let Some(fm) = parse_frontmatter(&text) {
            if let Some(n) = fm.get("name").map(|s| s.trim()).filter(|s| !s.is_empty()) {
                name = n.to_string();
            }
            if let Some(d) = fm.get("description") {
                desc = d.trim().to_string();
            }
        }
        let desc_chars = desc.chars().count();
        if desc_chars > max_desc {
            warnings.push(format!(
                "Verbose SKILL.md description ({desc_chars} chars > {max_desc}): {}",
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
    let lock_path = canonicalize_confined(repo_root, Path::new(LOCK_REL_PATH))?;
    if !lock_path.is_file() {
        return Err(CoreError::NotFound(LOCK_REL_PATH.to_string()));
    }
    let lock = parse_json(&fs::read_to_string(&lock_path)?)?;
    let packs = extract_lock_str_list(&lock, "packs");
    let domains = extract_lock_str_list(&lock, "domains");
    let skip_paths: std::collections::BTreeSet<String> = extract_lock_str_list(&lock, "skipPaths")
        .into_iter()
        .collect();
    let managed_lock = lock
        .get("managedFiles")
        .and_then(JsonValue::as_object)
        .cloned()
        .unwrap_or_default();

    let registry = Registry::open_default();
    let manifest = registry.manifest_json()?;
    let project_name = resolve_project_name(repo_root);
    // `load_opt` fail-closes when a lockfile exists without policy. Upgrade is the
    // recovery path for pre-v17 repos, so missing policy uses defaults and migration
    // writes `.agents/interlinked.toml` after the catalog refresh.
    let has_policy_file = repo_root
        .join(interlinked_core::config::TOML_REL_PATH)
        .is_file()
        || repo_root
            .join(interlinked_core::config::LEGACY_AUTONOMY_REL_PATH)
            .is_file();
    let mut temp_cfg = if has_policy_file {
        RepoConfig::load_opt(repo_root)?.unwrap_or_default()
    } else {
        RepoConfig::default()
    };
    temp_cfg.version = VERSION.to_string();
    temp_cfg.packs = packs;
    temp_cfg.domains = domains;
    let upstream = collect_managed_files(&registry, &manifest, &project_name, &temp_cfg)?;

    let mut counts = UpgradeCounts::default();
    let mut new_managed = BTreeMap::new();

    for (rel, (source, content)) in &upstream {
        if skip_paths.contains(rel) {
            continue;
        }
        let dest = canonicalize_confined(repo_root, Path::new(rel))?;
        let up_sha = sha256_hex(normalize_lf(content).as_bytes());
        let prev_sha = managed_lock
            .get(rel)
            .and_then(|v| v.get("sha256"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let recorded =
            reconcile_managed_file(rel, &dest, content, &up_sha, prev_sha, dry_run, &mut counts)?;
        let mut entry = BTreeMap::new();
        entry.insert("source".to_string(), JsonValue::Str(source.clone()));
        entry.insert("sha256".to_string(), JsonValue::Str(recorded));
        new_managed.insert(rel.clone(), JsonValue::Object(entry));
    }

    if !dry_run {
        migrate_legacy_repo_artifacts(repo_root, &temp_cfg, &managed_lock)?;
        let mut next = lock.as_object().cloned().unwrap_or_default();
        next.insert(
            "interlinkedVersion".to_string(),
            JsonValue::Str(VERSION.to_string()),
        );
        next.insert("engine".to_string(), JsonValue::Str("native".to_string()));
        next.remove("embedCli");
        next.entry("posture".to_string())
            .or_insert_with(|| JsonValue::Str("standard".to_string()));
        next.entry("multiAgentDefault".to_string())
            .or_insert(JsonValue::Bool(false));
        next.insert("managedFiles".to_string(), JsonValue::Object(new_managed));
        atomic_write_lf(&lock_path, &JsonValue::Object(next).to_pretty_string())?;
    }

    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert("dryRun".to_string(), JsonValue::Bool(dry_run));
    root.insert("updated".to_string(), JsonValue::Int(counts.updated));
    root.insert("added".to_string(), JsonValue::Int(counts.added));
    root.insert("skippedCustom".to_string(), JsonValue::Int(counts.skipped));
    Ok(JsonValue::Object(root))
}

fn migrate_legacy_repo_artifacts(
    repo_root: &Path,
    cfg: &RepoConfig,
    managed_lock: &BTreeMap<String, JsonValue>,
) -> Result<(), CoreError> {
    let toml_path = canonicalize_confined(
        repo_root,
        Path::new(interlinked_core::config::TOML_REL_PATH),
    )?;
    if !toml_path.is_file() {
        let mut migrated = cfg.clone();
        if let Ok(Some(legacy)) = load_legacy_policy(repo_root) {
            migrated.level = legacy.level;
            migrated.stop_gate = legacy.stop_gate;
            migrated.allow = legacy.allow;
            migrated.deny = legacy.deny;
        }
        migrated.save(repo_root)?;
    } else if let Ok(Some(mut current)) = RepoConfig::load_opt(repo_root) {
        let mut changed = false;
        if current.version != VERSION {
            current.version = VERSION.to_string();
            changed = true;
        }
        if let Ok(Some(legacy)) = load_legacy_policy(repo_root)
            && current.allow.is_empty()
            && current.deny.is_empty()
            && (!legacy.allow.is_empty() || !legacy.deny.is_empty())
        {
            current.allow = legacy.allow;
            current.deny = legacy.deny;
            changed = true;
        }
        if changed {
            current.save(repo_root)?;
        }
    }

    // Remove unmodified legacy `.agents/autonomy.json` once migrated to `.agents/interlinked.toml`
    let legacy_auto = canonicalize_confined(
        repo_root,
        Path::new(interlinked_core::config::LEGACY_AUTONOMY_REL_PATH),
    )?;
    if legacy_auto.is_file()
        && let Some(prev) = managed_lock
            .get(".agents/autonomy.json")
            .and_then(|v| v.get("sha256"))
            .and_then(JsonValue::as_str)
        && let Ok(raw) = fs::read_to_string(&legacy_auto)
        && sha256_hex(normalize_lf(&raw).as_bytes()) == prev
    {
        let _ = fs::remove_file(&legacy_auto);
    }

    // Remove retired vendored `.agents/interlinked.py` from pre-v21 installs
    let legacy_py = canonicalize_confined(repo_root, Path::new(".agents/interlinked.py"))?;
    if legacy_py.is_file() {
        let _ = fs::remove_file(&legacy_py);
    }
    Ok(())
}

fn load_legacy_policy(repo_root: &Path) -> Result<Option<RepoConfig>, CoreError> {
    let legacy_auto = repo_root.join(interlinked_core::config::LEGACY_AUTONOMY_REL_PATH);
    if !legacy_auto.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&legacy_auto)?;
    RepoConfig::parse_legacy_json(&raw).map(Some)
}

#[derive(Default)]
struct UpgradeCounts {
    updated: i64,
    added: i64,
    skipped: i64,
}

fn reconcile_managed_file(
    rel: &str,
    dest: &Path,
    content: &str,
    up_sha: &str,
    prev_sha: &str,
    dry_run: bool,
    counts: &mut UpgradeCounts,
) -> Result<String, CoreError> {
    if !dest.is_file() {
        if !dry_run {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            atomic_write_lf(dest, content)?;
        }
        counts.added += 1;
        return Ok(up_sha.to_string());
    }

    let current = fs::read(dest)?;
    let cur_sha = sha256_hex(&current);
    let cur_text = String::from_utf8(current).ok();
    let cur_lf = cur_text
        .as_deref()
        .map(|s| sha256_hex(normalize_lf(s).as_bytes()));

    if cur_sha == up_sha || cur_lf.as_deref() == Some(up_sha) {
        return Ok(up_sha.to_string());
    }
    let is_legacy_upgradable = match (rel, cur_text.as_deref()) {
        (".agents/INDEX.md", Some(_)) if prev_sha.is_empty() => true,
        (".agents/hooks.json", Some(txt))
            if txt.contains("interlinked.py") || txt.contains("--target ..") =>
        {
            true
        }
        _ => false,
    };
    if is_legacy_upgradable
        || (!prev_sha.is_empty() && (cur_sha == prev_sha || cur_lf.as_deref() == Some(prev_sha)))
    {
        if !dry_run {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            atomic_write_lf(dest, content)?;
        }
        counts.updated += 1;
        return Ok(up_sha.to_string());
    }

    counts.skipped += 1;
    // Keep the last managed template hash so a later upgrade still sees the
    // file as customized. A newly discovered custom file has an empty
    // `prev_sha`; pin the current upstream hash instead of writing "".
    if prev_sha.is_empty() {
        Ok(up_sha.to_string())
    } else {
        Ok(prev_sha.to_string())
    }
}

fn extract_lock_str_list(lock: &JsonValue, key: &str) -> Vec<String> {
    lock.get(key)
        .and_then(JsonValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crlf_and_lf_template_bytes_produce_identical_sha256() {
        let lf = "line1\nline2\nline3\n";
        let crlf = "line1\r\nline2\r\nline3\r\n";
        assert_eq!(
            sha256_hex(normalize_lf(lf).as_bytes()),
            sha256_hex(normalize_lf(crlf).as_bytes())
        );
    }

    #[test]
    fn pre_v17_lockfile_without_autonomy_json_upgrades_to_toml_cleanly() {
        let tmp = std::env::temp_dir().join(format!(
            "interlinked-pre-v17-upgrade-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".agents")).unwrap();
        fs::write(tmp.join("AGENTS.md"), "# Hub\n").unwrap();
        fs::write(tmp.join(".agents/interlinked.py"), "# legacy v16\n").unwrap();
        fs::write(
            tmp.join(".agents/interlinked.lock.json"),
            r#"{"schemaVersion":"1.0.0","interlinkedVersion":"16.0.1","packs":["rust"],"domains":["testing-architecture"],"skipPaths":[],"managedFiles":{}}"#,
        )
        .unwrap();

        let res = run_upgrade(&tmp, false).unwrap();
        assert_eq!(res.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert!(tmp.join(".agents/interlinked.toml").is_file());
        assert!(!tmp.join(".agents/interlinked.py").exists());
        let cfg = RepoConfig::load_opt(&tmp).unwrap().unwrap();
        assert_eq!(cfg.version, VERSION);
        assert_eq!(cfg.packs, vec!["rust".to_string()]);
        assert_eq!(cfg.domains, vec!["testing-architecture".to_string()]);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn upgrade_refreshes_interlinked_toml_version() {
        let tmp = std::env::temp_dir().join(format!(
            "interlinked-upgrade-toml-version-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".agents")).unwrap();
        fs::write(tmp.join("AGENTS.md"), "# Hub\n").unwrap();
        let cfg = RepoConfig {
            version: "21.1.0".to_string(),
            packs: vec!["rust".to_string()],
            ..RepoConfig::default()
        };
        cfg.save(&tmp).unwrap();
        fs::write(
            tmp.join(".agents/interlinked.lock.json"),
            r#"{"schemaVersion":"1.0.0","interlinkedVersion":"21.1.0","packs":["rust"],"domains":[],"skipPaths":[],"managedFiles":{}}"#,
        )
        .unwrap();

        let res = run_upgrade(&tmp, false).unwrap();
        assert_eq!(res.get("ok").and_then(JsonValue::as_bool), Some(true));
        let loaded = RepoConfig::load_opt(&tmp).unwrap().unwrap();
        assert_eq!(loaded.version, VERSION);
        let lock =
            parse_json(&fs::read_to_string(tmp.join(".agents/interlinked.lock.json")).unwrap())
                .unwrap();
        assert_eq!(
            lock.get("interlinkedVersion").and_then(JsonValue::as_str),
            Some(VERSION)
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn upgrade_pins_upstream_hash_for_unlocked_custom_file() {
        let tmp = std::env::temp_dir().join(format!(
            "interlinked-upgrade-custom-unlocked-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".agents")).unwrap();
        fs::write(tmp.join("AGENTS.md"), "# Hub\n").unwrap();
        let cfg = RepoConfig {
            version: "21.2.0".to_string(),
            packs: vec!["rust".to_string()],
            ..RepoConfig::default()
        };
        cfg.save(&tmp).unwrap();
        fs::write(
            tmp.join(".agents/fitness.json"),
            "{\n  \"bannedPatterns\": []\n}\n",
        )
        .unwrap();
        fs::write(
            tmp.join(".agents/interlinked.lock.json"),
            r#"{"schemaVersion":"1.0.0","interlinkedVersion":"21.2.0","packs":["rust"],"domains":[],"skipPaths":[],"managedFiles":{}}"#,
        )
        .unwrap();

        let res = run_upgrade(&tmp, false).unwrap();
        assert_eq!(res.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert!(
            res.get("skippedCustom")
                .and_then(JsonValue::as_i64)
                .unwrap_or(0)
                >= 1
        );
        let custom = fs::read_to_string(tmp.join(".agents/fitness.json")).unwrap();
        assert!(custom.contains("\"bannedPatterns\": []"));
        let lock =
            parse_json(&fs::read_to_string(tmp.join(".agents/interlinked.lock.json")).unwrap())
                .unwrap();
        let recorded = lock
            .get("managedFiles")
            .and_then(|v| v.get(".agents/fitness.json"))
            .and_then(|v| v.get("sha256"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        assert!(!recorded.is_empty());
        let custom_sha = sha256_hex(normalize_lf(&custom).as_bytes());
        assert_ne!(recorded, custom_sha);
        let _ = fs::remove_dir_all(&tmp);
    }
}
