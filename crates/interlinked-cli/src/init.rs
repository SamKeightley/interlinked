//! Repository bootstrap (`interlinked init`): hub + pack-tree contract, personal defaults, and policy TOML.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::CoreError;
use interlinked_core::VERSION;
use interlinked_core::config::{AutonomyLevel, LOCK_REL_PATH, RepoConfig, SandboxMode};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::registry::Registry;
use interlinked_core::sha256::sha256_hex;
use interlinked_core::util::{
    atomic_write_lf, canonicalize_confined, home_dir, normalize_lf, resolve_git_common_dir,
};
use interlinked_gates::{GateWriteStatus, GeneratedGate, compile_gates};

const DEFAULT_SHIMS: &[&str] = &[];
pub(crate) const DEFAULT_POSTURE: &str = "standard";
const TBD_CMD: &str = "TBD — populate after first module/test is added";

#[derive(Debug, Clone, Default)]
pub(crate) struct UserDefaults {
    pub(crate) shims: Option<Vec<String>>,
    pub(crate) default_domains: Option<Vec<String>>,
    pub(crate) emit_agents: Option<bool>,
    pub(crate) emit_commands: Option<bool>,
    pub(crate) posture: Option<String>,
    pub(crate) multi_agent_default: Option<bool>,
}

#[derive(Debug, Clone)]
pub(crate) struct InitOptions {
    pub(crate) packs: Option<Vec<String>>,
    pub(crate) domains: Vec<String>,
    pub(crate) shims: Option<Vec<String>>,
    pub(crate) level: Option<AutonomyLevel>,
    pub(crate) sandbox: Option<SandboxMode>,
    pub(crate) compile_gates: bool,
    pub(crate) force: bool,
    pub(crate) stealth: bool,
    pub(crate) posture: Option<String>,
    pub(crate) emit_agents: Option<bool>,
    pub(crate) emit_commands: Option<bool>,
    pub(crate) off_root: bool,
    pub(crate) home_override: Option<PathBuf>,
}

pub(crate) fn parse_posture_flag(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "stealth" | "guided" | "team" | "foundry" | "standard" => Ok(norm),
        _ => Err(format!(
            "invalid --posture '{raw}' (expected stealth|guided|team|foundry)"
        )),
    }
}

#[derive(Debug, Clone)]
pub(crate) struct InitReport {
    pub(crate) config: RepoConfig,
    pub(crate) detected_packs: Vec<String>,
    pub(crate) shims: Vec<String>,
    pub(crate) posture: String,
    pub(crate) multi_agent_default: bool,
    pub(crate) agents_status: &'static str,
    pub(crate) gates: Vec<GeneratedGate>,
    pub(crate) stealth: bool,
    pub(crate) emit_agents: bool,
    pub(crate) emit_commands: bool,
    pub(crate) store_mode: &'static str,
    pub(crate) store_path: String,
}

impl InitReport {
    pub(crate) fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(true));
        root.insert(
            "version".to_string(),
            JsonValue::Str(self.config.version.clone()),
        );
        root.insert("packs".to_string(), json_str_array(&self.config.packs));
        root.insert(
            "detectedPacks".to_string(),
            json_str_array(&self.detected_packs),
        );
        root.insert("domains".to_string(), json_str_array(&self.config.domains));
        root.insert("shims".to_string(), json_str_array(&self.shims));
        root.insert("posture".to_string(), JsonValue::Str(self.posture.clone()));
        root.insert(
            "multiAgentDefault".to_string(),
            JsonValue::Bool(self.multi_agent_default),
        );
        root.insert(
            "level".to_string(),
            JsonValue::Int(i64::from(self.config.level.as_u8())),
        );
        root.insert(
            "profile".to_string(),
            JsonValue::Str(self.config.level.profile_name().to_string()),
        );
        root.insert(
            "sandbox".to_string(),
            JsonValue::Str(self.config.sandbox.as_str().to_string()),
        );
        root.insert(
            "agentsMd".to_string(),
            JsonValue::Str(self.agents_status.to_string()),
        );
        root.insert("stealth".to_string(), JsonValue::Bool(self.stealth));
        root.insert("emitAgents".to_string(), JsonValue::Bool(self.emit_agents));
        root.insert(
            "emitCommands".to_string(),
            JsonValue::Bool(self.emit_commands),
        );
        root.insert(
            "storeMode".to_string(),
            JsonValue::Str(self.store_mode.to_string()),
        );
        root.insert(
            "storePath".to_string(),
            JsonValue::Str(self.store_path.clone()),
        );
        let gates_json: Vec<JsonValue> = self
            .gates
            .iter()
            .map(|g| {
                let mut m = BTreeMap::new();
                m.insert("path".to_string(), JsonValue::Str(g.rel_path.clone()));
                m.insert(
                    "kind".to_string(),
                    JsonValue::Str(g.kind.as_str().to_string()),
                );
                m.insert(
                    "status".to_string(),
                    JsonValue::Str(gate_status_label(g.status).to_string()),
                );
                JsonValue::Object(m)
            })
            .collect();
        root.insert("gates".to_string(), JsonValue::Array(gates_json));
        JsonValue::Object(root)
    }
}

pub(crate) fn json_str_array(values: &[String]) -> JsonValue {
    JsonValue::Array(values.iter().cloned().map(JsonValue::Str).collect())
}

pub(crate) fn gate_status_label(status: GateWriteStatus) -> &'static str {
    match status {
        GateWriteStatus::Created => "created",
        GateWriteStatus::Unchanged => "unchanged",
        GateWriteStatus::SkippedExists => "skipped-exists",
        GateWriteStatus::Overwritten => "overwritten",
        GateWriteStatus::DryRunCreate => "dry-run-create",
        GateWriteStatus::DryRunOverwrite => "dry-run-overwrite",
    }
}

pub(crate) fn detect_packs(repo_root: &Path) -> Vec<String> {
    match crate::detect::load_manifest() {
        Ok(manifest) => crate::detect::detect_packs(repo_root, &manifest),
        Err(_) => Vec::new(),
    }
}

pub(crate) fn resolve_project_name(repo_root: &Path) -> String {
    repo_root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            repo_root
                .canonicalize()
                .ok()
                .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
                .as_deref()
                .map(|_| "")
                .filter(|s| !s.is_empty())
        })
        .map(str::to_string)
        .unwrap_or_else(|| {
            repo_root
                .canonicalize()
                .ok()
                .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "project".to_string())
        })
}

fn user_defaults_path() -> Option<PathBuf> {
    if let Ok(override_path) = env::var("INTERLINKED_DEFAULTS") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    home_dir().map(|h| h.join(".interlinked.json"))
}

pub(crate) fn load_user_defaults(manifest: &JsonValue) -> Result<UserDefaults, CoreError> {
    let Some(path) = user_defaults_path() else {
        return Ok(UserDefaults::default());
    };
    if !path.exists() {
        return Ok(UserDefaults::default());
    }
    let bytes = fs::read(&path)?;
    let raw = String::from_utf8(bytes).map_err(|_| {
        CoreError::MalformedConfig(format!(
            "user defaults file {} is not valid UTF-8 (fail-closed)",
            path.display()
        ))
    })?;
    let parsed = parse_json(&raw).map_err(|e| {
        CoreError::MalformedConfig(format!(
            "malformed JSON in user defaults {} (fail-closed): {e}",
            path.display()
        ))
    })?;
    let obj = parsed.as_object().ok_or_else(|| {
        CoreError::MalformedConfig(format!(
            "user defaults {} root must be a JSON object",
            path.display()
        ))
    })?;

    let mut out = UserDefaults::default();
    if let Some(shims_val) = obj.get("shims") {
        let raw_list = parse_json_str_list(shims_val, "shims")?;
        out.shims = Some(validate_shim_selection(&raw_list, manifest)?);
    }
    if let Some(dom_val) = obj.get("defaultDomains") {
        let raw_doms = parse_json_str_list(dom_val, "defaultDomains")?;
        validate_domain_ids(&raw_doms, manifest)?;
        out.default_domains = Some(raw_doms);
    }
    if let Some(ea) = obj.get("emitAgents") {
        out.emit_agents = Some(parse_json_bool(ea, "emitAgents")?);
    }
    if let Some(ec) = obj.get("emitCommands") {
        out.emit_commands = Some(parse_json_bool(ec, "emitCommands")?);
    }
    if let Some(pos) = obj.get("posture") {
        let s = pos
            .as_str()
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| {
                CoreError::MalformedConfig(
                    "user defaults 'posture' must be a non-empty string".to_string(),
                )
            })?;
        out.posture = Some(s.trim().to_string());
    }
    if let Some(ma) = obj.get("multiAgentDefault") {
        out.multi_agent_default = Some(parse_json_bool(ma, "multiAgentDefault")?);
    }
    Ok(out)
}

fn parse_json_str_list(val: &JsonValue, field: &str) -> Result<Vec<String>, CoreError> {
    let arr = val.as_array().ok_or_else(|| {
        CoreError::MalformedConfig(format!("user defaults '{field}' must be an array"))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            CoreError::MalformedConfig(format!("user defaults '{field}' items must be strings"))
        })?;
        let trimmed = s.trim();
        if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

fn parse_json_bool(val: &JsonValue, field: &str) -> Result<bool, CoreError> {
    val.as_bool().ok_or_else(|| {
        CoreError::MalformedConfig(format!("user defaults '{field}' must be a boolean"))
    })
}

pub(crate) fn parse_shims_flag(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Vec::new();
    }
    trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

fn validate_shim_selection(
    requested: &[String],
    manifest: &JsonValue,
) -> Result<Vec<String>, CoreError> {
    if requested.len() == 1 && requested[0].eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let valid_ids: Vec<String> = manifest
        .get("shims")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.get("id").and_then(JsonValue::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if requested.len() == 1 && requested[0].eq_ignore_ascii_case("all") {
        return Ok(valid_ids);
    }

    let mut out = Vec::new();
    for id in requested {
        if id.eq_ignore_ascii_case("none") {
            return Ok(Vec::new());
        }
        let norm = id.trim().to_ascii_lowercase();
        if !valid_ids.contains(&norm) {
            return Err(CoreError::MalformedConfig(format!(
                "unknown shim id '{id}' (expected one of {} or 'none')",
                valid_ids.join(", ")
            )));
        }
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    Ok(out)
}

fn validate_domain_ids(domains: &[String], manifest: &JsonValue) -> Result<(), CoreError> {
    let valid: BTreeSet<&str> = manifest
        .get("domains")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|d| d.get("id").and_then(JsonValue::as_str))
                .collect()
        })
        .unwrap_or_default();
    for d in domains {
        if !valid.is_empty() && !valid.contains(d.as_str()) {
            return Err(CoreError::MalformedConfig(format!(
                "unknown domain id '{d}' in user defaults"
            )));
        }
    }
    Ok(())
}

pub(crate) fn resolve_init_domains(
    opts: &InitOptions,
    defaults: &UserDefaults,
    manifest: &JsonValue,
    scan: &crate::detect::RepoScan,
    packs: &[String],
    current_domains: Vec<String>,
) -> Vec<String> {
    if !opts.domains.is_empty() {
        return opts.domains.clone();
    }
    let mut domains = if current_domains.is_empty() {
        crate::detect::detect_domains(manifest, scan, packs)
    } else {
        current_domains
    };
    if let Some(def_doms) = &defaults.default_domains {
        for d in def_doms {
            if !domains.contains(d) {
                domains.push(d.clone());
            }
        }
    }
    domains
}

pub(crate) fn run_init(repo_root: &Path, opts: &InitOptions) -> Result<InitReport, CoreError> {
    let registry = Registry::open_default();
    let manifest = registry.manifest_json()?;
    let defaults = load_user_defaults(&manifest)?;

    if opts.off_root {
        return crate::init_off_root::run_init_off_root(
            repo_root, opts, &registry, &manifest, &defaults,
        );
    }

    let active_shims = match &opts.shims {
        Some(cli_shims) => validate_shim_selection(cli_shims, &manifest)?,
        None => match &defaults.shims {
            Some(def_shims) => def_shims.clone(),
            None => DEFAULT_SHIMS.iter().map(|s| (*s).to_string()).collect(),
        },
    };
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
    let detected_packs = crate::detect::detect_packs_from_scan(repo_root, &manifest, &scan);
    let existing = RepoConfig::load_opt(repo_root).ok().flatten();
    let mut cfg = existing.unwrap_or_default();

    cfg.version = VERSION.to_string();
    cfg.packs = match &opts.packs {
        Some(explicit) => explicit.clone(),
        None if !detected_packs.is_empty() => detected_packs.clone(),
        None => cfg.packs,
    };
    cfg.domains = resolve_init_domains(
        opts,
        &defaults,
        &manifest,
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

    cfg.save(repo_root)?;

    let had_existing_fitness = repo_root.join(".agents/fitness.json").is_file();
    let project_name = resolve_project_name(repo_root);

    let installed_targets = install_pack_assets(
        &registry,
        &manifest,
        repo_root,
        &project_name,
        &cfg,
        &active_shims,
        opts.force,
    )?;

    let agents_status =
        write_root_agents_md(&registry, repo_root, &project_name, &cfg, opts.force)?;

    if agents_status == "preserved"
        && let Ok(content) = fs::read_to_string(repo_root.join("AGENTS.md"))
    {
        let existing_lines = content.lines().count();
        if existing_lines >= cfg.max_agent_lines.saturating_sub(5) {
            let ratcheted = existing_lines + 20;
            cfg.max_agent_lines = ratcheted;
            cfg.save(repo_root)?;
            update_fitness_max_agent_lines(repo_root, ratcheted)?;
        }
    }

    if emit_agents {
        emit_agent_roles(repo_root, opts.force)?;
    }
    if emit_commands {
        emit_agent_commands(repo_root, opts.force)?;
    }

    let gates = if opts.compile_gates {
        compile_gates(repo_root, &cfg, false, opts.force)?
    } else {
        Vec::new()
    };

    if effective_stealth {
        apply_stealth_git_exclude(
            repo_root,
            &installed_targets,
            emit_agents || emit_commands,
            &gates,
        )?;
    } else {
        ensure_standard_gitignore(repo_root, &manifest)?;
    }

    if !had_existing_fitness {
        calibrate_day1_brownfield_fitness(repo_root, &cfg)?;
    }

    write_lockfile(
        repo_root,
        &cfg.packs,
        &cfg.domains,
        None,
        &posture,
        multi_agent_default,
    )?;

    Ok(InitReport {
        config: cfg,
        detected_packs,
        shims: active_shims,
        posture,
        multi_agent_default,
        agents_status,
        gates,
        stealth: effective_stealth,
        emit_agents,
        emit_commands,
        store_mode: "in-repo",
        store_path: repo_root
            .join(".agents")
            .to_string_lossy()
            .replace('\\', "/"),
    })
}

pub(crate) fn write_root_agents_md(
    registry: &Registry,
    repo_root: &Path,
    project_name: &str,
    cfg: &RepoConfig,
    force: bool,
) -> Result<&'static str, CoreError> {
    let agents_path = canonicalize_confined(repo_root, Path::new("AGENTS.md"))?;
    let existed_before = agents_path.is_file();
    if existed_before && !force {
        return Ok("preserved");
    }
    let raw_tpl = registry
        .get_file("templates/core/AGENTS.md")
        .unwrap_or_else(|| "# {{PROJECT_NAME}}\n\n> {{PROJECT_SUMMARY}}\n".to_string());
    let mut rendered = render_core_template(&raw_tpl, project_name, cfg);
    if let Some(actual_name) = resolve_github_pr_template_name(repo_root)
        && actual_name != "pull_request_template.md"
    {
        rendered = rendered.replace(
            "./.github/pull_request_template.md",
            &format!("./.github/{actual_name}"),
        );
    }
    atomic_write_lf(&agents_path, &rendered)?;
    Ok(if existed_before { "written" } else { "created" })
}

fn resolve_github_pr_template_name(repo_root: &Path) -> Option<String> {
    let entries = fs::read_dir(repo_root.join(".github")).ok()?;
    let mut ci_match: Option<String> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "pull_request_template.md" {
            return Some(name);
        }
        if name.eq_ignore_ascii_case("pull_request_template.md") && ci_match.is_none() {
            ci_match = Some(name);
        }
    }
    ci_match
}

fn update_fitness_max_agent_lines(repo_root: &Path, max_lines: usize) -> Result<(), CoreError> {
    let fitness_path = canonicalize_confined(repo_root, Path::new(".agents/fitness.json"))?;
    update_fitness_max_agent_lines_at(&fitness_path, max_lines)
}

pub(crate) fn update_fitness_max_agent_lines_at(
    fitness_path: &Path,
    max_lines: usize,
) -> Result<(), CoreError> {
    if !fitness_path.is_file() {
        return Ok(());
    }
    let raw = fs::read_to_string(fitness_path)?;
    let parsed = parse_json(&raw)?;
    let Some(mut obj) = parsed.as_object().cloned() else {
        return Ok(());
    };
    let target_val = i64::try_from(max_lines).unwrap_or(i64::MAX);
    if obj.get("maxAgentLines").and_then(JsonValue::as_i64) != Some(target_val) {
        obj.insert("maxAgentLines".to_string(), JsonValue::Int(target_val));
        atomic_write_lf(fitness_path, &JsonValue::Object(obj).to_pretty_string())?;
    }
    Ok(())
}

fn calibrate_day1_brownfield_fitness(repo_root: &Path, cfg: &RepoConfig) -> Result<(), CoreError> {
    let fitness_path = canonicalize_confined(repo_root, Path::new(".agents/fitness.json"))?;
    if !fitness_path.is_file() {
        return Ok(());
    }

    for _ in 0..4 {
        let verify_rep = interlinked_mcp::verify::run_verify(repo_root, cfg);
        if verify_rep.ok {
            break;
        }

        let mut max_lines_quarantine: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut banned_quarantine: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for err in &verify_rep.errors {
            if let Some((label, rel_path)) = parse_max_file_lines_violation(err) {
                max_lines_quarantine
                    .entry(label.to_string())
                    .or_default()
                    .insert(rel_path.to_string());
            } else if let Some((rule_name, rel_path)) = parse_banned_pattern_violation(err)
                && !is_secret_fitness_rule(rule_name)
            {
                banned_quarantine
                    .entry(rule_name.to_string())
                    .or_default()
                    .insert(rel_path.to_string());
            }
        }

        if max_lines_quarantine.is_empty() && banned_quarantine.is_empty() {
            break;
        }

        let raw = fs::read_to_string(&fitness_path)?;
        let parsed = parse_json(&raw)?;
        let Some(mut fitness_obj) = parsed.as_object().cloned() else {
            break;
        };

        let mut changed = false;
        if !max_lines_quarantine.is_empty()
            && append_rule_exclusions(
                &mut fitness_obj,
                "maxFileLines",
                "glob",
                &max_lines_quarantine,
            )
        {
            changed = true;
        }
        if !banned_quarantine.is_empty()
            && append_rule_exclusions(
                &mut fitness_obj,
                "bannedPatterns",
                "name",
                &banned_quarantine,
            )
        {
            changed = true;
        }

        if !changed {
            break;
        }

        atomic_write_lf(
            &fitness_path,
            &JsonValue::Object(fitness_obj).to_pretty_string(),
        )?;

        if verify_rep.errors.len() < 16 {
            break;
        }
    }

    Ok(())
}

fn is_secret_fitness_rule(rule_name: &str) -> bool {
    let lower = rule_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "no-committed-private-key" | "no-aws-akia-literal"
    ) || lower.contains("private-key")
        || lower.contains("akia")
        || lower.contains("secret")
        || lower.contains("api-key")
        || lower.contains("credential")
}

fn parse_max_file_lines_violation(msg: &str) -> Option<(&str, &str)> {
    let rest = msg.strip_prefix("Fitness maxFileLines (")?;
    let (label, after_label) = rest.split_once(") exceeded in ")?;
    let (rel_path, _) = after_label
        .split_once(": ")
        .or_else(|| after_label.split_once(':'))?;
    let rel_path = rel_path.trim();
    if label.is_empty() || rel_path.is_empty() {
        return None;
    }
    Some((label, rel_path))
}

fn parse_banned_pattern_violation(msg: &str) -> Option<(&str, &str)> {
    let rest = msg.strip_prefix("Fitness bannedPattern '")?;
    let (rule_name, after_name) = rest.split_once("' matched in ")?;
    let trimmed = after_name.trim().trim_end_matches('.');
    let rel_path = if let Some((path, line_part)) = trimmed.rsplit_once(':')
        && line_part.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        path.trim()
    } else if let Some((path, rem)) = trimmed.split_once(':')
        && rem.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        path.trim()
    } else {
        return None;
    };
    if rule_name.is_empty() || rel_path.is_empty() {
        return None;
    }
    Some((rule_name, rel_path))
}

fn append_rule_exclusions(
    fitness_obj: &mut BTreeMap<String, JsonValue>,
    array_key: &str,
    fallback_key: &str,
    quarantine: &BTreeMap<String, BTreeSet<String>>,
) -> bool {
    let Some(JsonValue::Array(rules)) = fitness_obj.get_mut(array_key) else {
        return false;
    };
    let mut changed = false;
    for rule in rules.iter_mut() {
        let JsonValue::Object(rule_obj) = rule else {
            continue;
        };
        let label = rule_obj
            .get("name")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| rule_obj.get(fallback_key).and_then(JsonValue::as_str))
            .map(str::to_string);
        let Some(label) = label else {
            continue;
        };
        let Some(paths_to_add) = quarantine.get(&label) else {
            continue;
        };

        let mut existing_excludes: Vec<String> = rule_obj
            .get("excludeGlobs")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let mut rule_changed = false;
        for rel_path in paths_to_add {
            if !existing_excludes.iter().any(|e| e == rel_path) {
                existing_excludes.push(rel_path.clone());
                rule_changed = true;
            }
        }
        if rule_changed {
            rule_obj.insert(
                "excludeGlobs".to_string(),
                json_str_array(&existing_excludes),
            );
            changed = true;
        }
    }
    changed
}

fn ensure_standard_gitignore(repo_root: &Path, manifest: &JsonValue) -> Result<(), CoreError> {
    let gitignore_path = canonicalize_confined(repo_root, Path::new(".gitignore"))?;
    if !repo_root.join(".git").exists() && !gitignore_path.is_file() {
        return Ok(());
    }

    let entries: Vec<&str> = manifest
        .get("gitignoreRecommended")
        .and_then(JsonValue::as_array)
        .map(|arr| arr.iter().filter_map(JsonValue::as_str).collect())
        .filter(|v: &Vec<&str>| !v.is_empty())
        .unwrap_or_else(|| vec![".agents/handoff.md", ".agents/.receipt.json"]);

    let current = fs::read_to_string(&gitignore_path).unwrap_or_default();
    let mut updated = normalize_lf(&current);
    let mut changed = false;

    for entry in entries {
        if !updated.lines().any(|line| line.trim() == entry) {
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str(entry);
            updated.push('\n');
            changed = true;
        }
    }

    if changed {
        atomic_write_lf(&gitignore_path, &updated)?;
    }
    Ok(())
}

fn apply_stealth_git_exclude(
    repo_root: &Path,
    installed_targets: &[String],
    emitted_claude: bool,
    gates: &[GeneratedGate],
) -> Result<(), CoreError> {
    let Some(common_git_dir) = resolve_git_common_dir(repo_root) else {
        return Ok(());
    };
    let info_dir = common_git_dir.join("info");
    fs::create_dir_all(&info_dir)?;

    let mut entries = BTreeSet::new();
    entries.insert("AGENTS.md".to_string());
    entries.insert(".agents/".to_string());
    if emitted_claude {
        entries.insert(".agents/agents/".to_string());
        entries.insert(".agents/commands/".to_string());
    }
    for target in installed_targets {
        if target.starts_with(".agents/") {
            continue;
        }
        if target.starts_with(".cursor/") {
            entries.insert(".cursor/".to_string());
        } else if target.starts_with(".junie/") {
            entries.insert(".junie/".to_string());
        } else if target.starts_with("docs/decisions/") {
            entries.insert("docs/decisions/".to_string());
        } else {
            entries.insert(target.clone());
        }
    }
    for gate in gates {
        if matches!(
            gate.status,
            GateWriteStatus::Created | GateWriteStatus::Overwritten | GateWriteStatus::Unchanged
        ) {
            entries.insert(gate.rel_path.clone());
        }
    }

    let exclude_path = info_dir.join("exclude");
    let current = fs::read_to_string(&exclude_path).unwrap_or_default();
    let mut updated = normalize_lf(&current);
    let mut changed = false;

    for entry in entries {
        if !updated.lines().any(|line| line.trim() == entry) {
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str(&entry);
            updated.push('\n');
            changed = true;
        }
    }

    if changed {
        atomic_write_lf(&exclude_path, &updated)?;
    }
    Ok(())
}

fn emit_agent_roles(repo_root: &Path, force: bool) -> Result<(), CoreError> {
    let agents_root = canonicalize_confined(repo_root, Path::new(".agents"))?;
    emit_agent_roles_under(&agents_root, force)
}

pub(crate) fn emit_agent_roles_under(base_dir: &Path, force: bool) -> Result<(), CoreError> {
    let roles: &[(&str, &str)] = &[
        (
            "agents/interlinked-explorer.md",
            "---\n\
             name: interlinked-explorer\n\
             description: Read-only blast-radius and codebase scout mapping structure and impact before edits.\n\
             tools: Read, Grep, Glob, Bash\n\
             ---\n\n\
             Operate strictly read-only; never create, edit, or delete files.\n\
             Follow `AGENTS.md` and `.agents/skills/orient-codebase/SKILL.md`.\n\
             Run `interlinked map --target .` and `interlinked impact --target . --files <csv>`.\n\
             Return affected files, public contracts, and targeted tests concisely.\n",
        ),
        (
            "agents/interlinked-worker.md",
            "---\n\
             name: interlinked-worker\n\
             description: Disjoint file-lease implementation worker executing scoped slices under backpressure.\n\
             tools: Read, Edit, Write, MultiEdit, Grep, Glob, Bash\n\
             ---\n\n\
             Edit strictly inside your assigned file-lease globs; never touch `AGENTS.md`, `.agents/`, or sibling shards.\n\
             Follow `AGENTS.md`, `.agents/INDEX.md`, and `.agents/skills/agent-orchestration/SKILL.md`.\n\
             Run targeted tests via `interlinked run --target . -- <test_cmd>`.\n\
             Record completion via `interlinked tasks done --id <id> --target .` and report modified files and evidence.\n",
        ),
        (
            "agents/interlinked-verifier.md",
            "---\n\
             name: interlinked-verifier\n\
             description: Fresh-context Two-Stage Gatekeeper verifier auditing spec compliance and quality read-only.\n\
             tools: Read, Grep, Glob, Bash\n\
             ---\n\n\
             Never edit source files; audit with zero builder confirmation bias.\n\
             Follow `.agents/skills/agent-orchestration/SKILL.md` and `.agents/skills/convergent-audit/SKILL.md`.\n\
             Stage 1: verify each requirement binary PASS/FAIL against diff and tests.\n\
             Stage 2: audit security/architecture and run `interlinked orchestrate verify --target .`.\n",
        ),
    ];

    fs::create_dir_all(base_dir)?;
    for &(rel, body) in roles {
        let dest = canonicalize_confined(base_dir, Path::new(rel))?;
        if !dest.is_file() || force {
            atomic_write_lf(&dest, body)?;
        }
    }
    Ok(())
}

fn emit_agent_commands(repo_root: &Path, force: bool) -> Result<(), CoreError> {
    let agents_root = canonicalize_confined(repo_root, Path::new(".agents"))?;
    emit_agent_commands_under(&agents_root, force)
}

pub(crate) fn emit_agent_commands_under(base_dir: &Path, force: bool) -> Result<(), CoreError> {
    let specs: &[(&str, &str, &str, &str)] = &[
        (
            "orchestrate",
            "agent-orchestration",
            "orchestrate plan --target . --goal \"<goal>\" --write-tasks",
            "Plan disjoint multi-agent worker shards, task leases, and blind verifier gate.",
        ),
        (
            "doctor",
            "audit-context",
            "doctor --target .",
            "Run unified 0-100 harness health dashboard and prioritized remediations.",
        ),
        (
            "ship",
            "git-pr-workflow",
            "pr-check --target .",
            "Evaluate PR scope isolation, LOC budget, and Draft PR readiness.",
        ),
        (
            "audit",
            "convergent-audit",
            "verify --target .",
            "Run bounded convergent security, architecture, and fitness audit.",
        ),
        (
            "spec",
            "spec-feature",
            "impact --target . --files <csv>",
            "Author lean Given/When/Then acceptance spec and map blast radius.",
        ),
        (
            "gc",
            "garbage-collect",
            "doctor --target .",
            "Sweep stale assurance SHAs, expired retire-when tags, and context entropy.",
        ),
        (
            "handoff",
            "session-handoff",
            "tasks list --target .",
            "Write concise gitignored .agents/handoff.md before switching sessions or agents.",
        ),
    ];

    fs::create_dir_all(base_dir)?;
    for &(cmd_name, skill_name, cli_args, desc) in specs {
        let rel = format!("commands/{cmd_name}.md");
        let dest = canonicalize_confined(base_dir, Path::new(&rel))?;
        if !dest.is_file() || force {
            let body = format!(
                "---\ndescription: {desc}\n---\n\n\
                 Read and follow `.agents/skills/{skill_name}/SKILL.md` for `$ARGUMENTS`.\n\
                 Run `interlinked {cli_args}` for deterministic checks.\n\
                 Do not duplicate rules here; `AGENTS.md` and `.agents/` are authoritative.\n"
            );
            atomic_write_lf(&dest, &body)?;
        }
    }
    Ok(())
}

fn infer_commands(packs: &[String]) -> (&'static str, &'static str, &'static str, &'static str) {
    let primary = packs.first().map(String::as_str).unwrap_or("");
    match primary {
        "rust" => (
            "cargo fetch",
            "cargo test -- <test_name>",
            "cargo test --workspace",
            "cargo clippy --workspace --all-targets -- -D warnings",
        ),
        "python" => (
            "python -m pip install -e .",
            "pytest -q <path/to/test_file.py>",
            "pytest",
            "ruff check .",
        ),
        "typescript-node" => (
            "npm ci",
            "npm test -- <test_file>",
            "npm test",
            "npm run lint",
        ),
        "go" => (
            "go mod download",
            "go test -run <TestName> ./...",
            "go test ./...",
            "go vet ./...",
        ),
        "c-cpp" => (
            "cmake -S . -B build",
            "ctest --test-dir build -R <test_name>",
            "ctest --test-dir build --output-on-failure",
            "cmake --build build",
        ),
        "blood" => (
            "blood pkg fetch",
            "blood test <path_or_symbol> -k <filter>",
            "blood test",
            "blood lint",
        ),
        "zig" => (
            "zig build --fetch",
            "zig test <file.zig> --test-filter <test_name>",
            "zig build test",
            "zig fmt --check .",
        ),
        _ => (TBD_CMD, TBD_CMD, TBD_CMD, TBD_CMD),
    }
}

pub(crate) fn render_core_template(template: &str, project_name: &str, cfg: &RepoConfig) -> String {
    if !template.contains("{{") {
        return template.to_string();
    }
    let (install, single_test, full_test, lint_cmd) = infer_commands(&cfg.packs);
    let stack = if cfg.packs.is_empty() {
        "General / Polyglot".to_string()
    } else {
        cfg.packs.join(", ")
    };
    let landmines = if cfg.packs.is_empty() {
        "- Project test/lint commands are TBD; populate `AGENTS.md` Commands after the first module lands."
    } else {
        "- None recorded yet."
    };
    let replacements = [
        ("{{PROJECT_NAME}}", project_name.to_string()),
        (
            "{{PROJECT_SUMMARY}}",
            "Repository governed by interlinked engineering baseline.".to_string(),
        ),
        ("{{TECH_STACK}}", stack),
        ("{{CMD_INSTALL}}", install.to_string()),
        ("{{CMD_DEV}}", TBD_CMD.to_string()),
        ("{{CMD_TEST_SINGLE}}", single_test.to_string()),
        ("{{CMD_TEST_AFFECTED}}", full_test.to_string()),
        ("{{CMD_TEST}}", full_test.to_string()),
        ("{{CMD_LINT}}", lint_cmd.to_string()),
        ("{{CMD_TYPECHECK}}", TBD_CMD.to_string()),
        ("{{CMD_BUILD}}", TBD_CMD.to_string()),
        (
            "{{CANONICAL_EXAMPLE_ROWS}}",
            "| Core Module | `src/` (populate as first module lands) |".to_string(),
        ),
        (
            "{{LEGACY_QUARANTINE}}",
            "None (greenfield / no quarantined legacy directories).".to_string(),
        ),
        ("{{KNOWN_LANDMINES}}", landmines.to_string()),
        (
            "{{ARCHITECTURE_OVERVIEW}}",
            format!(
                "Core modules and trust boundaries for {project_name} (refine as architecture evolves)."
            ),
        ),
        (
            "{{KEY_INVARIANTS}}",
            "1. Keep root AGENTS.md under 100 lines.\n2. Run Single -> Affected -> Full verification before completion."
                .to_string(),
        ),
    ];
    let mut out = template.to_string();
    for (token, value) in replacements {
        out = out.replace(token, &value);
    }
    out
}

pub(crate) fn write_template_file(
    repo_root: &Path,
    target_rel: &str,
    content: &str,
    force: bool,
) -> Result<(), CoreError> {
    let dest = canonicalize_confined(repo_root, Path::new(target_rel))?;
    if dest.is_file() && !force {
        return Ok(());
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    atomic_write_lf(&dest, content)
}

fn install_pack_assets(
    registry: &Registry,
    manifest: &JsonValue,
    repo_root: &Path,
    project_name: &str,
    cfg: &RepoConfig,
    active_shims: &[String],
    force: bool,
) -> Result<Vec<String>, CoreError> {
    let mut installed_targets = Vec::new();

    if let Some(core) = manifest.get("core").and_then(JsonValue::as_array) {
        for item in core {
            let source = item.get("source").and_then(JsonValue::as_str).unwrap_or("");
            let target = item.get("target").and_then(JsonValue::as_str).unwrap_or("");
            if source.is_empty() || target.is_empty() || target == "AGENTS.md" {
                continue;
            }
            if target == ".github/pull_request_template.md"
                && !force
                && let Some(existing_name) = resolve_github_pr_template_name(repo_root)
                && existing_name != "pull_request_template.md"
            {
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
            write_template_file(repo_root, target, &body, force)?;
            installed_targets.push(target.to_string());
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
            copy_pack_files(
                registry,
                repo_root,
                pack_manifest,
                &pack,
                force,
                &mut installed_targets,
            )?;
            append_pack_index_entries(&pack, &mut index_extra);
            if let Some(fd) = pack.get("fitnessDefaults") {
                pack_fitness_defaults.push(fd.clone());
            }
        }
    }

    merge_index_entries(repo_root, &index_extra)?;
    merge_fitness_defaults(repo_root, &pack_fitness_defaults)?;
    install_selected_shims(
        registry,
        manifest,
        repo_root,
        active_shims,
        force,
        &mut installed_targets,
    )?;

    Ok(installed_targets)
}

pub(crate) fn find_pack_manifest_path<'a>(entries: &'a [JsonValue], id: &str) -> Option<&'a str> {
    entries
        .iter()
        .find(|e| e.get("id").and_then(JsonValue::as_str) == Some(id))
        .and_then(|e| e.get("manifest").and_then(JsonValue::as_str))
}

fn copy_pack_files(
    registry: &Registry,
    repo_root: &Path,
    pack_manifest: &str,
    pack: &JsonValue,
    force: bool,
    installed_targets: &mut Vec<String>,
) -> Result<(), CoreError> {
    let Some(files) = pack.get("files").and_then(JsonValue::as_array) else {
        return Ok(());
    };
    for file in files {
        let source = file.get("source").and_then(JsonValue::as_str).unwrap_or("");
        let target = file.get("target").and_then(JsonValue::as_str).unwrap_or("");
        if source.is_empty() || target.is_empty() {
            continue;
        }
        let source_path = resolve_pack_source_path(registry, pack_manifest, source);
        let Some(content) = registry.get_file(&source_path) else {
            return Err(CoreError::NotFound(source_path));
        };
        write_template_file(repo_root, target, &content, force)?;
        installed_targets.push(target.to_string());
    }
    Ok(())
}

pub(crate) fn resolve_pack_source_path(
    registry: &Registry,
    pack_manifest: &str,
    source: &str,
) -> String {
    if registry.get_file(source).is_some() {
        source.to_string()
    } else {
        let parent = Path::new(pack_manifest)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        format!("{parent}/{source}")
    }
}

pub(crate) fn append_pack_index_entries(pack: &JsonValue, index_extra: &mut String) {
    if let Some(lines) = pack.get("indexEntries").and_then(JsonValue::as_array) {
        for line in lines {
            if let Some(text) = line.as_str() {
                index_extra.push_str(text);
                index_extra.push('\n');
            }
        }
    }
}

fn merge_index_entries(repo_root: &Path, index_extra: &str) -> Result<(), CoreError> {
    if index_extra.is_empty() {
        return Ok(());
    }
    let index_path = canonicalize_confined(repo_root, Path::new(".agents/INDEX.md"))?;
    merge_index_entries_at(&index_path, index_extra)
}

pub(crate) fn merge_index_entries_at(
    index_path: &Path,
    index_extra: &str,
) -> Result<(), CoreError> {
    if index_extra.is_empty() {
        return Ok(());
    }
    let Ok(current) = fs::read_to_string(index_path) else {
        return Ok(());
    };
    let mut updated = normalize_lf(&current);
    let mut changed = false;
    for entry_line in index_extra.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !updated
            .lines()
            .any(|existing| existing.trim() == entry_line)
        {
            if !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str(entry_line);
            updated.push('\n');
            changed = true;
        }
    }
    if changed {
        atomic_write_lf(index_path, &updated)?;
    }
    Ok(())
}

fn merge_fitness_defaults(repo_root: &Path, defaults_list: &[JsonValue]) -> Result<(), CoreError> {
    if defaults_list.is_empty() {
        return Ok(());
    }
    let fitness_path = canonicalize_confined(repo_root, Path::new(".agents/fitness.json"))?;
    merge_fitness_defaults_at(&fitness_path, defaults_list)
}

pub(crate) fn merge_fitness_defaults_at(
    fitness_path: &Path,
    defaults_list: &[JsonValue],
) -> Result<(), CoreError> {
    if defaults_list.is_empty() || !fitness_path.is_file() {
        return Ok(());
    }
    let raw = fs::read_to_string(fitness_path)?;
    let parsed = parse_json(&raw)?;
    let Some(mut fitness_obj) = parsed.as_object().cloned() else {
        return Ok(());
    };

    let mut changed = false;
    for fd in defaults_list {
        for (array_key, dedup_field) in [
            ("bannedPatterns", "name"),
            ("importRules", "fromGlob"),
            ("maxFileLines", "glob"),
        ] {
            if let Some(incoming) = fd.get(array_key).and_then(JsonValue::as_array)
                && merge_fitness_rule_array(&mut fitness_obj, array_key, dedup_field, incoming)
            {
                changed = true;
            }
        }
    }

    if changed {
        atomic_write_lf(
            fitness_path,
            &JsonValue::Object(fitness_obj).to_pretty_string(),
        )?;
    }
    Ok(())
}

fn fitness_rule_key<'a>(item: &'a JsonValue, dedup_field: &str) -> Option<&'a str> {
    item.get("name")
        .and_then(JsonValue::as_str)
        .or_else(|| item.get(dedup_field).and_then(JsonValue::as_str))
}

fn merge_fitness_rule_array(
    fitness_obj: &mut BTreeMap<String, JsonValue>,
    array_key: &str,
    dedup_field: &str,
    incoming: &[JsonValue],
) -> bool {
    let mut existing_arr = fitness_obj
        .get(array_key)
        .and_then(JsonValue::as_array)
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    let mut seen: BTreeSet<String> = existing_arr
        .iter()
        .filter_map(|item| fitness_rule_key(item, dedup_field))
        .map(str::to_string)
        .collect();

    let mut added = false;
    for rule in incoming {
        if let Some(k) = fitness_rule_key(rule, dedup_field)
            && !seen.contains(k)
        {
            seen.insert(k.to_string());
            existing_arr.push(rule.clone());
            added = true;
        }
    }
    if added {
        fitness_obj.insert(array_key.to_string(), JsonValue::Array(existing_arr));
    }
    added
}

fn install_selected_shims(
    registry: &Registry,
    manifest: &JsonValue,
    repo_root: &Path,
    active_shims: &[String],
    force: bool,
    installed_targets: &mut Vec<String>,
) -> Result<(), CoreError> {
    let Some(shims) = manifest.get("shims").and_then(JsonValue::as_array) else {
        return Ok(());
    };
    for shim_id in active_shims {
        if let Some(shim) = shims
            .iter()
            .find(|s| s.get("id").and_then(JsonValue::as_str) == Some(shim_id.as_str()))
        {
            let source = shim.get("source").and_then(JsonValue::as_str).unwrap_or("");
            let target = shim.get("target").and_then(JsonValue::as_str).unwrap_or("");
            if !source.is_empty()
                && !target.is_empty()
                && let Some(content) = registry.get_file(source)
            {
                write_template_file(repo_root, target, &content, force)?;
                installed_targets.push(target.to_string());
            }
        }
    }
    Ok(())
}

pub(crate) fn collect_managed_files(
    registry: &Registry,
    manifest: &JsonValue,
    project_name: &str,
    cfg: &RepoConfig,
) -> Result<BTreeMap<String, (String, String)>, CoreError> {
    let mut managed = BTreeMap::new();
    if let Some(core) = manifest.get("core").and_then(JsonValue::as_array) {
        for item in core {
            let source = item.get("source").and_then(JsonValue::as_str).unwrap_or("");
            let target = item.get("target").and_then(JsonValue::as_str).unwrap_or("");
            if source.is_empty() || target.is_empty() || target == "AGENTS.md" {
                continue;
            }
            if let Some(raw) = registry.get_file(source) {
                let rendered = if source.ends_with(".md") {
                    render_core_template(&raw, project_name, cfg)
                } else {
                    raw
                };
                managed.insert(target.to_string(), (source.to_string(), rendered));
            }
        }
    }
    let mut index_extra = String::new();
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
            append_pack_index_entries(&pack, &mut index_extra);
            if let Some(files) = pack.get("files").and_then(JsonValue::as_array) {
                for file in files {
                    let source = file.get("source").and_then(JsonValue::as_str).unwrap_or("");
                    let target = file.get("target").and_then(JsonValue::as_str).unwrap_or("");
                    if source.is_empty() || target.is_empty() {
                        continue;
                    }
                    let source_path = resolve_pack_source_path(registry, pack_manifest, source);
                    if let Some(content) = registry.get_file(&source_path) {
                        managed.insert(target.to_string(), (source_path, content));
                    }
                }
            }
        }
    }
    if !index_extra.is_empty()
        && let Some((src, idx_body)) = managed.get_mut(".agents/INDEX.md")
    {
        let _ = src;
        let mut updated = normalize_lf(idx_body);
        for entry_line in index_extra.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if !updated
                .lines()
                .any(|existing| existing.trim() == entry_line)
            {
                if !updated.ends_with('\n') {
                    updated.push('\n');
                }
                updated.push_str(entry_line);
                updated.push('\n');
            }
        }
        *idx_body = updated;
    }
    Ok(managed)
}

pub(crate) fn write_lockfile(
    repo_root: &Path,
    packs: &[String],
    domains: &[String],
    preset: Option<&str>,
    posture: &str,
    multi_agent_default: bool,
) -> Result<(), CoreError> {
    let registry = Registry::open_default();
    let manifest = registry.manifest_json()?;
    let project_name = resolve_project_name(repo_root);
    let temp_cfg = RepoConfig {
        packs: packs.to_vec(),
        domains: domains.to_vec(),
        ..RepoConfig::default()
    };
    let managed_src = collect_managed_files(&registry, &manifest, &project_name, &temp_cfg)?;
    let mut managed = BTreeMap::new();
    for (target, (source, content)) in managed_src {
        let norm_up = normalize_lf(&content);
        let up_sha = sha256_hex(norm_up.as_bytes());
        let disk = canonicalize_confined(repo_root, Path::new(&target))?;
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
    lock.insert("posture".to_string(), JsonValue::Str(posture.to_string()));
    lock.insert(
        "multiAgentDefault".to_string(),
        JsonValue::Bool(multi_agent_default),
    );
    lock.insert(
        "preset".to_string(),
        preset
            .map(|p| JsonValue::Str(p.to_string()))
            .unwrap_or(JsonValue::Null),
    );
    lock.insert("packs".to_string(), json_str_array(packs));
    lock.insert("domains".to_string(), json_str_array(domains));
    lock.insert("managedFiles".to_string(), JsonValue::Object(managed));

    let path = canonicalize_confined(repo_root, Path::new(LOCK_REL_PATH))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    atomic_write_lf(&path, &JsonValue::Object(lock).to_pretty_string())
}
