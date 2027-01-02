#![forbid(unsafe_code)]
//! Off-root `AGENTS.md`-only bootstrap (`interlinked init --off-root`).
//!
//! Writes ONLY `AGENTS.md` inside `<target>/AGENTS.md`, while placing
//! `interlinked.toml`, `INDEX.md`, `rules/`, `skills/`, `fitness.json`,
//! `hooks.json`, and `interlinked.lock.json` under `<interlinked_home>/workspaces/<slug>/`,
//! leaving zero `.agents/` directory inside the target repository.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::VERSION;
use interlinked_core::config::RepoConfig;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::off_root::off_root_layout;
use interlinked_core::registry::Registry;
use interlinked_core::sha256::sha256_hex;
use interlinked_core::util::{
    atomic_write_lf, canonicalize_confined, normalize_lf, resolve_git_common_dir,
};

use crate::init::{
    DEFAULT_POSTURE, InitOptions, InitReport, UserDefaults, append_pack_index_entries,
    collect_managed_files, emit_agent_commands_under, emit_agent_roles_under,
    find_pack_manifest_path, json_str_array, merge_fitness_defaults_at, merge_index_entries_at,
    render_core_template, resolve_init_domains, resolve_pack_source_path, resolve_project_name,
    update_fitness_max_agent_lines_at, write_root_agents_md, write_template_file,
};

pub(crate) fn run_init_off_root(
    repo_root: &Path,
    opts: &InitOptions,
    registry: &Registry,
    manifest: &JsonValue,
    defaults: &UserDefaults,
) -> Result<InitReport, CoreError> {
    let layout = off_root_layout(repo_root, opts.home_override.as_deref());
    fs::create_dir_all(&layout.root_dir)?;

    let emit_agents = opts.emit_agents.or(defaults.emit_agents).unwrap_or(false);
    let emit_commands = opts
        .emit_commands
        .or(defaults.emit_commands)
        .unwrap_or(false);
    let posture = match &opts.posture {
        Some(explicit) => explicit.clone(),
        None if opts.stealth => "stealth".to_string(),
        None => defaults
            .posture
            .clone()
            .unwrap_or_else(|| DEFAULT_POSTURE.to_string()),
    };
    let effective_stealth = opts.stealth || posture.eq_ignore_ascii_case("stealth");
    let multi_agent_default = defaults
        .multi_agent_default
        .unwrap_or_else(|| posture.eq_ignore_ascii_case("foundry"));

    let scan = crate::detect::scan_repo(repo_root);
    let detected_packs = crate::detect::detect_packs_from_scan(repo_root, manifest, &scan);
    let existing = if layout.config_toml.is_file() {
        fs::read_to_string(&layout.config_toml)
            .ok()
            .and_then(|s| RepoConfig::parse_toml(&s).ok())
    } else {
        None
    };
    let mut cfg = existing.unwrap_or_default();
    cfg.version = VERSION.to_string();
    cfg.packs = match &opts.packs {
        Some(explicit) => explicit.clone(),
        None if !detected_packs.is_empty() => detected_packs.clone(),
        None => cfg.packs,
    };
    cfg.domains = resolve_init_domains(
        opts,
        defaults,
        manifest,
        &scan,
        &cfg.packs,
        std::mem::take(&mut cfg.domains),
    );
    if let Some(level) = opts.level {
        cfg.level = level;
    }
    if let Some(sandbox) = opts.sandbox {
        cfg.sandbox = sandbox;
    }

    save_config_to_path(&layout.config_toml, &cfg)?;
    let project_name = resolve_project_name(repo_root);
    install_pack_assets_off_root(
        registry,
        manifest,
        &layout.root_dir,
        &project_name,
        &cfg,
        opts.force,
    )?;

    let agents_status = write_root_agents_md(registry, repo_root, &project_name, &cfg, opts.force)?;

    if agents_status == "preserved"
        && let Ok(content) = fs::read_to_string(repo_root.join("AGENTS.md"))
    {
        let existing_lines = content.lines().count();
        if existing_lines >= cfg.max_agent_lines.saturating_sub(5) {
            let ratcheted = existing_lines + 20;
            cfg.max_agent_lines = ratcheted;
            save_config_to_path(&layout.config_toml, &cfg)?;
            update_fitness_max_agent_lines_at(&layout.root_dir.join("fitness.json"), ratcheted)?;
        }
    }

    if emit_agents {
        emit_agent_roles_under(&layout.root_dir, opts.force)?;
    }
    if emit_commands {
        emit_agent_commands_under(&layout.root_dir, opts.force)?;
    }
    if effective_stealth {
        apply_off_root_stealth_exclude(repo_root)?;
    }

    write_off_root_lockfile(
        &layout.root_dir,
        &project_name,
        &cfg.packs,
        &cfg.domains,
        &posture,
        multi_agent_default,
    )?;

    Ok(InitReport {
        config: cfg,
        detected_packs,
        shims: Vec::new(),
        posture,
        multi_agent_default,
        agents_status,
        gates: Vec::new(),
        stealth: effective_stealth,
        emit_agents,
        emit_commands,
        store_mode: "off-root",
        store_path: layout.root_dir.to_string_lossy().replace('\\', "/"),
    })
}

fn save_config_to_path(dest: &Path, cfg: &RepoConfig) -> Result<(), CoreError> {
    let rendered = cfg.to_toml_string();
    atomic_write_lf(dest, &rendered)?;
    let written = fs::read_to_string(dest)?;
    let _ = RepoConfig::parse_toml(&written)?;
    Ok(())
}

fn apply_off_root_stealth_exclude(repo_root: &Path) -> Result<(), CoreError> {
    let Some(common_git_dir) = resolve_git_common_dir(repo_root) else {
        return Ok(());
    };
    let info_dir = common_git_dir.join("info");
    fs::create_dir_all(&info_dir)?;
    let exclude_path = info_dir.join("exclude");
    let current = fs::read_to_string(&exclude_path).unwrap_or_default();
    let mut updated = normalize_lf(&current);
    if !updated.lines().any(|line| line.trim() == "AGENTS.md") {
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str("AGENTS.md\n");
        atomic_write_lf(&exclude_path, &updated)?;
    }
    Ok(())
}

fn install_pack_assets_off_root(
    registry: &Registry,
    manifest: &JsonValue,
    off_root_dir: &Path,
    project_name: &str,
    cfg: &RepoConfig,
    force: bool,
) -> Result<(), CoreError> {
    if let Some(core) = manifest.get("core").and_then(JsonValue::as_array) {
        for item in core {
            let source = item.get("source").and_then(JsonValue::as_str).unwrap_or("");
            let target = item.get("target").and_then(JsonValue::as_str).unwrap_or("");
            let Some(sub_rel) = target.strip_prefix(".agents/") else {
                continue;
            };
            if source.is_empty() || sub_rel.is_empty() {
                continue;
            }
            let Some(raw) = registry.get_file(source) else {
                return Err(CoreError::NotFound(source.to_string()));
            };
            let body = if source.ends_with(".md") {
                render_core_template(&raw, project_name, cfg)
            } else {
                raw
            };
            write_template_file(off_root_dir, sub_rel, &body, force)?;
        }
    }

    let mut index_extra = String::new();
    let mut pack_fitness_defaults = Vec::new();
    for (section, ids) in [("packs", &cfg.packs), ("domains", &cfg.domains)] {
        let Some(entries) = manifest.get(section).and_then(JsonValue::as_array) else {
            continue;
        };
        for id in ids {
            let Some(pack_manifest) = find_pack_manifest_path(entries, id) else {
                continue;
            };
            let Some(pack_raw) = registry.get_file(pack_manifest) else {
                continue;
            };
            let pack = parse_json(&pack_raw)?;
            copy_pack_files_off_root(registry, off_root_dir, pack_manifest, &pack, force)?;
            append_pack_index_entries(&pack, &mut index_extra);
            if let Some(fd) = pack.get("fitnessDefaults") {
                pack_fitness_defaults.push(fd.clone());
            }
        }
    }

    merge_index_entries_at(&off_root_dir.join("INDEX.md"), &index_extra)?;
    merge_fitness_defaults_at(&off_root_dir.join("fitness.json"), &pack_fitness_defaults)?;
    Ok(())
}

fn copy_pack_files_off_root(
    registry: &Registry,
    off_root_dir: &Path,
    pack_manifest: &str,
    pack: &JsonValue,
    force: bool,
) -> Result<(), CoreError> {
    let Some(files) = pack.get("files").and_then(JsonValue::as_array) else {
        return Ok(());
    };
    for file in files {
        let source = file.get("source").and_then(JsonValue::as_str).unwrap_or("");
        let target = file.get("target").and_then(JsonValue::as_str).unwrap_or("");
        let Some(sub_rel) = target.strip_prefix(".agents/") else {
            continue;
        };
        if source.is_empty() || sub_rel.is_empty() {
            continue;
        }
        let source_path = resolve_pack_source_path(registry, pack_manifest, source);
        let Some(content) = registry.get_file(&source_path) else {
            return Err(CoreError::NotFound(source_path));
        };
        write_template_file(off_root_dir, sub_rel, &content, force)?;
    }
    Ok(())
}

fn write_off_root_lockfile(
    off_root_dir: &Path,
    project_name: &str,
    packs: &[String],
    domains: &[String],
    posture: &str,
    multi_agent_default: bool,
) -> Result<(), CoreError> {
    let registry = Registry::open_default();
    let manifest = registry.manifest_json()?;
    let temp_cfg = RepoConfig {
        packs: packs.to_vec(),
        domains: domains.to_vec(),
        ..RepoConfig::default()
    };
    let managed_src = collect_managed_files(&registry, &manifest, project_name, &temp_cfg)?;
    let mut managed = BTreeMap::new();
    for (target, (source, content)) in managed_src {
        let Some(sub_rel) = target.strip_prefix(".agents/") else {
            continue;
        };
        let norm_up = normalize_lf(&content);
        let up_sha = sha256_hex(norm_up.as_bytes());
        let disk = canonicalize_confined(off_root_dir, Path::new(sub_rel))?;
        if disk.is_file() {
            let current = fs::read(&disk)?;
            let cur_sha = sha256_hex(&current);
            let cur_lf = String::from_utf8(current)
                .ok()
                .map(|s| sha256_hex(normalize_lf(&s).as_bytes()));
            if cur_sha != up_sha && cur_lf.as_deref() != Some(up_sha.as_str()) {
                continue;
            }
        }
        let mut entry = BTreeMap::new();
        entry.insert("source".to_string(), JsonValue::Str(source));
        entry.insert("sha256".to_string(), JsonValue::Str(up_sha));
        managed.insert(sub_rel.to_string(), JsonValue::Object(entry));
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
        "storeMode".to_string(),
        JsonValue::Str("off-root".to_string()),
    );
    lock.insert("posture".to_string(), JsonValue::Str(posture.to_string()));
    lock.insert(
        "multiAgentDefault".to_string(),
        JsonValue::Bool(multi_agent_default),
    );
    lock.insert("preset".to_string(), JsonValue::Null);
    lock.insert("packs".to_string(), json_str_array(packs));
    lock.insert("domains".to_string(), json_str_array(domains));
    lock.insert("managedFiles".to_string(), JsonValue::Object(managed));

    let path = canonicalize_confined(off_root_dir, Path::new("interlinked.lock.json"))?;
    atomic_write_lf(&path, &JsonValue::Object(lock).to_pretty_string())
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use interlinked_core::off_root::off_root_layout;

    use crate::commands::learn_cmd::run_learn_with_home;
    use crate::commands::learn_pm::run_pm_with_home;
    use crate::commands::onboarding::cmd_init_with_home;

    static OFF_ROOT_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    struct TempSandbox {
        base: PathBuf,
        home: PathBuf,
        repo: PathBuf,
    }

    impl TempSandbox {
        fn create(tag: &str) -> Result<Self, String> {
            let seq = OFF_ROOT_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let base = env::temp_dir().join(format!(
                "interlinked-cli-offroot-{tag}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&base);
            let home = base.join("interlinked_home");
            let repo = base.join("sample_repo");
            fs::create_dir_all(&home).map_err(|e| e.to_string())?;
            fs::create_dir_all(repo.join("src")).map_err(|e| e.to_string())?;
            fs::write(
                repo.join("src/lib.rs"),
                "// TODO: tighten off-root storage\n// FIXME: check token budget\npub fn compute_score() -> u32 { 7 }\n",
            )
            .map_err(|e| e.to_string())?;
            Ok(Self { base, home, repo })
        }
    }

    impl Drop for TempSandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn assert_off_root_init_files(sb: &TempSandbox) -> Result<(), String> {
        let target = sb.repo.to_string_lossy().to_string();
        let rc_init = cmd_init_with_home(
            &s(&["--target", &target, "--off-root", "--yes", "--json"]),
            Some(sb.home.clone()),
        );
        assert_eq!(rc_init, 0);

        assert!(sb.repo.join("AGENTS.md").is_file());
        assert!(!sb.repo.join(".agents").exists());
        assert!(!sb.repo.join(".gitignore").exists());
        assert!(!sb.repo.join(".github").exists());

        let mut root_entries: Vec<String> = fs::read_dir(&sb.repo)
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        root_entries.sort();
        assert_eq!(
            root_entries,
            vec!["AGENTS.md".to_string(), "src".to_string()],
            "expected ONLY AGENTS.md alongside pre-existing src/"
        );

        let layout = off_root_layout(&sb.repo, Some(&sb.home));
        assert!(layout.config_toml.is_file() && layout.index_md.is_file());
        assert!(layout.rules_dir.is_dir() && layout.skills_dir.is_dir());
        assert!(layout.root_dir.join("fitness.json").is_file());
        assert!(layout.root_dir.join("hooks.json").is_file());
        assert!(layout.root_dir.join("interlinked.lock.json").is_file());
        Ok(())
    }

    fn assert_off_root_pm_and_learn(sb: &TempSandbox) {
        let target = sb.repo.to_string_lossy().to_string();
        let layout = off_root_layout(&sb.repo, Some(&sb.home));

        let rc_pm = run_pm_with_home(
            &s(&[
                "idea",
                "--title",
                "Off-root PM test",
                "--summary",
                "Stores state outside repository root",
                "--tags",
                "off-root,cli",
                "--target",
                &target,
                "--off-root",
                "--json",
            ]),
            Some(&sb.home),
        );
        assert_eq!(rc_pm, 0);
        assert!(layout.pm_json.is_file() && !sb.repo.join(".agents").exists());

        let rc_pm_auto = run_pm_with_home(
            &s(&["status", "--target", &target, "--json"]),
            Some(&sb.home),
        );
        assert_eq!(rc_pm_auto, 0);

        let rc_learn = run_learn_with_home(
            &s(&[
                "--target",
                &target,
                "--off-root",
                "--write",
                "--query",
                "compute_score",
                "--json",
            ]),
            Some(&sb.home),
        );
        assert_eq!(rc_learn, 0);
        assert!(layout.repo_knowledge_json.is_file() && !sb.repo.join(".agents").exists());

        let rc_learn_auto = run_learn_with_home(
            &s(&["--target", &target, "--query", "compute_score", "--json"]),
            Some(&sb.home),
        );
        assert_eq!(rc_learn_auto, 0);
        assert!(!sb.repo.join(".agents").exists());
    }

    #[test]
    fn off_root_init_pm_and_learn_keep_repo_clean_with_only_agents_md() -> Result<(), String> {
        let sb = TempSandbox::create("e2e")?;
        assert_off_root_init_files(&sb)?;
        assert_off_root_pm_and_learn(&sb);
        Ok(())
    }
}
