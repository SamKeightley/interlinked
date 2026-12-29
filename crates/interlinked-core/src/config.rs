//! Fail-closed `.agents/interlinked.toml` configuration (with legacy `.agents/autonomy.json` fallback).

use std::fs;
use std::path::Path;

use crate::CoreError;
use crate::json::{JsonValue, parse_json};
use crate::util::{acquire_advisory_lock, atomic_write_lf};

pub const TOML_REL_PATH: &str = ".agents/interlinked.toml";
pub const LEGACY_AUTONOMY_REL_PATH: &str = ".agents/autonomy.json";
pub const LOCK_REL_PATH: &str = ".agents/interlinked.lock.json";
pub const SESSION_REL_PATH: &str = ".agents/.autonomy-session.json";
pub const CONFIG_LOCK_REL_PATH: &str = ".agents/.autonomy.lock";
pub const CORRUPT_TOML_REL_PATH: &str = ".agents/.interlinked.toml.corrupt";
pub const CORRUPT_LEGACY_REL_PATH: &str = ".agents/.autonomy.json.corrupt";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AutonomyLevel {
    L0Supervised = 0,
    L1ReadonlyVerify = 1,
    L2Standard = 2,
    L3BranchAutonomous = 3,
    L4FullAutonomous = 4,
}

impl AutonomyLevel {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::L0Supervised),
            1 => Some(Self::L1ReadonlyVerify),
            2 => Some(Self::L2Standard),
            3 => Some(Self::L3BranchAutonomous),
            4 => Some(Self::L4FullAutonomous),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "0" | "l0" | "supervised" => Some(Self::L0Supervised),
            "1" | "l1" | "readonly" | "readonly-verify" => Some(Self::L1ReadonlyVerify),
            "2" | "l2" | "standard" => Some(Self::L2Standard),
            "3" | "l3" | "branch" | "branch-autonomous" => Some(Self::L3BranchAutonomous),
            "4" | "l4" | "full" | "full-autonomous" => Some(Self::L4FullAutonomous),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::L0Supervised => 0,
            Self::L1ReadonlyVerify => 1,
            Self::L2Standard => 2,
            Self::L3BranchAutonomous => 3,
            Self::L4FullAutonomous => 4,
        }
    }

    pub fn profile_name(self) -> &'static str {
        match self {
            Self::L0Supervised => "supervised",
            Self::L1ReadonlyVerify => "readonly-verify",
            Self::L2Standard => "standard",
            Self::L3BranchAutonomous => "branch-autonomous",
            Self::L4FullAutonomous => "full-autonomous",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    Off,
    JobOnly,
    WorkspaceRw,
    StrictNoNet,
}

impl SandboxMode {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Some(Self::Off),
            "job" | "job-only" => Some(Self::JobOnly),
            "workspace" | "workspace-rw" => Some(Self::WorkspaceRw),
            "strict" | "strict-no-net" => Some(Self::StrictNoNet),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::JobOnly => "job-only",
            Self::WorkspaceRw => "workspace-rw",
            Self::StrictNoNet => "strict-no-net",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopGateMode {
    Advisory,
    Enforce,
    Off,
}

impl StopGateMode {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "advisory" | "warn" => Some(Self::Advisory),
            "enforce" => Some(Self::Enforce),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Advisory => "advisory",
            Self::Enforce => "enforce",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Posture {
    Stealth,
    #[default]
    Guided,
    Team,
    Foundry,
}

impl Posture {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "stealth" => Some(Self::Stealth),
            "guided" | "standard" => Some(Self::Guided),
            "team" => Some(Self::Team),
            "foundry" => Some(Self::Foundry),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stealth => "stealth",
            Self::Guided => "guided",
            Self::Team => "team",
            Self::Foundry => "foundry",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NetworkPolicyMode {
    None,
    #[default]
    LoopbackOnly,
    Full,
}

impl NetworkPolicyMode {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "none" | "off" | "no-net" => Some(Self::None),
            "loopback-only" | "loopback_only" | "loopback" => Some(Self::LoopbackOnly),
            "full" | "allow-all" | "all" => Some(Self::Full),
            _ => Option::None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::LoopbackOnly => "loopback-only",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoConfig {
    pub version: String,
    pub posture: Posture,
    pub packs: Vec<String>,
    pub domains: Vec<String>,
    pub level: AutonomyLevel,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub stop_gate: StopGateMode,
    pub sandbox: SandboxMode,
    pub network_mode: NetworkPolicyMode,
    pub jit_enabled: bool,
    pub max_agent_lines: usize,
    pub timeout_secs: u64,
    pub typestate_test_globs: Vec<String>,
}

impl Default for RepoConfig {
    fn default() -> Self {
        Self {
            version: crate::VERSION.to_string(),
            posture: Posture::Guided,
            packs: Vec::new(),
            domains: Vec::new(),
            level: AutonomyLevel::L2Standard,
            allow: Vec::new(),
            deny: Vec::new(),
            stop_gate: StopGateMode::Advisory,
            sandbox: SandboxMode::WorkspaceRw,
            network_mode: NetworkPolicyMode::LoopbackOnly,
            jit_enabled: true,
            max_agent_lines: 100,
            timeout_secs: 300,
            typestate_test_globs: Vec::new(),
        }
    }
}

struct PendingTomlArray {
    section: String,
    key: String,
    val_buf: String,
    bracket_depth: i32,
    start_line: usize,
}

#[derive(Default)]
struct AutonomyConsistency {
    seen_level: Option<(AutonomyLevel, usize)>,
    seen_profile: Option<(AutonomyLevel, String, usize)>,
}

impl AutonomyConsistency {
    fn check(&self) -> Result<(), CoreError> {
        if let (Some((lvl, lvl_line)), Some((prof_lvl, prof_raw, prof_line))) =
            (&self.seen_level, &self.seen_profile)
            && lvl != prof_lvl
        {
            return Err(CoreError::MalformedConfig(format!(
                "contradictory autonomy.level = {} (line {lvl_line}) and autonomy.profile = '{prof_raw}' (line {prof_line})",
                lvl.as_u8()
            )));
        }
        Ok(())
    }
}

impl RepoConfig {
    /// Load `.agents/interlinked.toml` (preferred) or legacy `.agents/autonomy.json`.
    /// Fails closed (`Err(CoreError::MalformedConfig)`) if either file is invalid or if
    /// `.agents/interlinked.lock.json` exists without either policy file.
    /// Returns `Ok(None)` only for unbootstrapped repositories.
    pub fn load_opt(repo_root: &Path) -> Result<Option<Self>, CoreError> {
        let toml_path = repo_root.join(TOML_REL_PATH);
        if toml_path.is_file() {
            let bytes = fs::read(&toml_path)?;
            let text = String::from_utf8(bytes).map_err(|_| {
                CoreError::MalformedConfig(format!(
                    "{TOML_REL_PATH} is not valid UTF-8 (fail-closed)"
                ))
            })?;
            return Self::parse_toml(&text).map(Some);
        }
        let legacy_path = repo_root.join(LEGACY_AUTONOMY_REL_PATH);
        if legacy_path.is_file() {
            let bytes = fs::read(&legacy_path)?;
            let text = String::from_utf8(bytes).map_err(|_| {
                CoreError::MalformedConfig(format!(
                    "{LEGACY_AUTONOMY_REL_PATH} is not valid UTF-8 (fail-closed)"
                ))
            })?;
            return Self::parse_legacy_json(&text).map(Some);
        }
        if repo_root.join(LOCK_REL_PATH).is_file() {
            return Err(CoreError::MalformedConfig(format!(
                "Missing {TOML_REL_PATH} or {LEGACY_AUTONOMY_REL_PATH} after bootstrap (fail-closed)"
            )));
        }
        Ok(None)
    }

    /// Loads repo policy and merges gitignored session grants from
    /// `.agents/.autonomy-session.json`. Session grants never rewrite repo policy.
    pub fn load_opt_with_session(repo_root: &Path) -> Result<Option<Self>, CoreError> {
        let mut cfg = Self::load_opt(repo_root)?;
        if let Some(ref mut loaded) = cfg {
            merge_session_allows(repo_root, loaded)?;
        }
        Ok(cfg)
    }

    pub fn load_or_default(repo_root: &Path) -> Result<Self, CoreError> {
        Ok(Self::load_opt_with_session(repo_root)?.unwrap_or_default())
    }

    pub fn save(&self, repo_root: &Path) -> Result<(), CoreError> {
        let lock_path = repo_root.join(CONFIG_LOCK_REL_PATH);
        let _guard = acquire_advisory_lock(&lock_path)?;
        self.save_unlocked(repo_root)
    }

    fn save_unlocked(&self, repo_root: &Path) -> Result<(), CoreError> {
        let dest = repo_root.join(TOML_REL_PATH);
        let rendered = self.to_toml_string();
        atomic_write_lf(&dest, &rendered)?;
        let written = fs::read_to_string(&dest)?;
        Self::parse_toml(&written)?;
        Ok(())
    }

    /// Adds a family to the gitignored session allowlist without mutating repo policy.
    pub fn add_session_allow(repo_root: &Path, family: &str) -> Result<Vec<String>, CoreError> {
        let lock_path = repo_root.join(CONFIG_LOCK_REL_PATH);
        let _guard = acquire_advisory_lock(&lock_path)?;
        let mut allow = load_session_allows(repo_root)?;
        if !allow.iter().any(|x| x.eq_ignore_ascii_case(family)) {
            allow.push(family.to_string());
        }
        save_session_allows(repo_root, &allow)?;
        Ok(allow)
    }

    /// Rewrites a malformed policy file to a valid default after quarantining the corrupt bytes.
    /// Other commands stay fail-closed until this explicit repair runs.
    pub fn repair(repo_root: &Path) -> Result<Self, CoreError> {
        let lock_path = repo_root.join(CONFIG_LOCK_REL_PATH);
        let _guard = acquire_advisory_lock(&lock_path)?;
        quarantine_if_present(
            &repo_root.join(TOML_REL_PATH),
            &repo_root.join(CORRUPT_TOML_REL_PATH),
        )?;
        quarantine_if_present(
            &repo_root.join(LEGACY_AUTONOMY_REL_PATH),
            &repo_root.join(CORRUPT_LEGACY_REL_PATH),
        )?;
        let cfg = Self::default();
        cfg.save_unlocked(repo_root)?;
        Ok(cfg)
    }

    pub fn to_toml_string(&self) -> String {
        let mut out = String::new();
        out.push_str("# Thin interlinked repository manifest (< 5 KB; zero vendored scripts)\n");
        out.push_str(&format!("version = {}\n", quote_toml(&self.version)));
        if self.posture != Posture::Guided {
            out.push_str(&format!(
                "posture = {}\n",
                quote_toml(self.posture.as_str())
            ));
        }
        out.push_str(&format!("packs = {}\n", format_toml_list(&self.packs)));
        out.push_str(&format!(
            "domains = {}\n\n",
            format_toml_list(&self.domains)
        ));

        out.push_str("[autonomy]\n");
        out.push_str(&format!("level = {}\n", self.level.as_u8()));
        out.push_str(&format!(
            "profile = {}\n",
            quote_toml(self.level.profile_name())
        ));
        out.push_str(&format!(
            "stop_gate = {}\n",
            quote_toml(self.stop_gate.as_str())
        ));
        out.push_str(&format!("allow = {}\n", format_toml_list(&self.allow)));
        out.push_str(&format!("deny = {}\n\n", format_toml_list(&self.deny)));

        out.push_str("[sandbox]\n");
        out.push_str(&format!("mode = {}\n", quote_toml(self.sandbox.as_str())));
        if self.network_mode != NetworkPolicyMode::LoopbackOnly {
            out.push_str(&format!(
                "default_network = {}\n",
                quote_toml(self.network_mode.as_str())
            ));
        }
        out.push_str(&format!("timeout_secs = {}\n\n", self.timeout_secs));

        out.push_str("[hooks]\n");
        out.push_str(&format!("jit = {}\n", self.jit_enabled));
        out.push_str(&format!("max_agent_lines = {}\n", self.max_agent_lines));
        if !self.typestate_test_globs.is_empty() {
            out.push_str("\n[gates.typestate]\n");
            out.push_str(&format!(
                "test_globs = {}\n",
                format_toml_list(&self.typestate_test_globs)
            ));
        }
        out
    }

    pub fn parse_toml(input: &str) -> Result<Self, CoreError> {
        let mut cfg = Self::default();
        let mut section = String::new();
        let mut pending: Option<PendingTomlArray> = None;
        let mut consistency = AutonomyConsistency::default();
        let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);

        for (idx, raw_line) in stripped.lines().enumerate() {
            let line_no = idx + 1;
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if let Some(mut cur) = pending.take() {
                let next_depth = advance_bracket_depth(cur.bracket_depth, line, line_no)?;
                cur.val_buf.push(' ');
                cur.val_buf.push_str(line);
                cur.bracket_depth = next_depth;
                if cur.bracket_depth == 0 {
                    apply_toml_kv(
                        &mut cfg,
                        &mut consistency,
                        &cur.section,
                        &cur.key,
                        &cur.val_buf,
                        cur.start_line,
                    )?;
                } else {
                    pending = Some(cur);
                }
                continue;
            }

            if line.starts_with('[') && line.ends_with(']') {
                section = parse_section_header(line, line_no)?;
                continue;
            }

            let Some((raw_key, raw_val)) = line.split_once('=') else {
                return Err(CoreError::MalformedConfig(format!(
                    "expected key = value at line {line_no}"
                )));
            };
            let key = raw_key.trim().to_ascii_lowercase();
            let val = raw_val.trim();
            if val.starts_with('[') {
                let depth = advance_bracket_depth(0, val, line_no)?;
                if depth > 0 {
                    pending = Some(PendingTomlArray {
                        section: section.clone(),
                        key,
                        val_buf: val.to_string(),
                        bracket_depth: depth,
                        start_line: line_no,
                    });
                    continue;
                }
            }
            apply_toml_kv(&mut cfg, &mut consistency, &section, &key, val, line_no)?;
        }

        if let Some(unclosed) = pending {
            return Err(CoreError::MalformedConfig(format!(
                "unclosed '[' array for '{}' starting at line {}",
                unclosed.key, unclosed.start_line
            )));
        }
        consistency.check()?;
        Ok(cfg)
    }

    pub fn parse_legacy_json(input: &str) -> Result<Self, CoreError> {
        let parsed = parse_json(input)
            .map_err(|e| CoreError::MalformedConfig(format!("invalid autonomy.json: {e}")))?;
        let obj = parsed.as_object().ok_or_else(|| {
            CoreError::MalformedConfig("autonomy.json root must be an object".to_string())
        })?;

        let mut cfg = Self::default();
        if let Some(lvl_val) = obj.get("level") {
            let n = lvl_val.as_i64().ok_or_else(|| {
                CoreError::MalformedConfig(
                    "autonomy.json 'level' must be integer 0..=4".to_string(),
                )
            })?;
            let u = u8::try_from(n)
                .ok()
                .and_then(AutonomyLevel::from_u8)
                .ok_or_else(|| {
                    CoreError::MalformedConfig(format!("autonomy.json 'level' out of range: {n}"))
                })?;
            cfg.level = u;
        }
        if let Some(allow_v) = obj.get("allow") {
            cfg.allow = json_str_list(allow_v, "allow")?;
        }
        if let Some(deny_v) = obj.get("deny") {
            cfg.deny = json_str_list(deny_v, "deny")?;
        }
        if let Some(sg_v) = obj.get("stopGate") {
            let s = sg_v.as_str().ok_or_else(|| {
                CoreError::MalformedConfig("autonomy.json 'stopGate' must be a string".to_string())
            })?;
            cfg.stop_gate = StopGateMode::from_name(s)
                .ok_or_else(|| CoreError::MalformedConfig(format!("invalid stopGate '{s}'")))?;
        }
        Ok(cfg)
    }
}

fn parse_section_header(line: &str, line_no: usize) -> Result<String, CoreError> {
    let inner = line[1..line.len() - 1].trim().to_ascii_lowercase();
    if inner.is_empty() || inner.contains('[') || inner.contains(']') {
        return Err(CoreError::MalformedConfig(format!(
            "invalid [section] header at line {line_no}"
        )));
    }
    Ok(inner)
}

fn advance_bracket_depth(
    start_depth: i32,
    fragment: &str,
    line_no: usize,
) -> Result<i32, CoreError> {
    let mut depth = start_depth;
    let mut in_quote = false;
    let mut escaped = false;

    for ch in fragment.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quote {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quote = !in_quote;
        } else if !in_quote {
            if ch == '[' {
                depth += 1;
            } else if ch == ']' {
                depth -= 1;
                if depth < 0 {
                    return Err(CoreError::MalformedConfig(format!(
                        "unmatched ']' at line {line_no}"
                    )));
                }
            }
        }
    }

    if in_quote {
        return Err(CoreError::MalformedConfig(format!(
            "unterminated string literal at line {line_no}"
        )));
    }
    Ok(depth)
}

fn json_str_list(val: &JsonValue, field: &str) -> Result<Vec<String>, CoreError> {
    let arr = val.as_array().ok_or_else(|| {
        CoreError::MalformedConfig(format!("autonomy.json '{field}' must be an array"))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            CoreError::MalformedConfig(format!("autonomy.json '{field}' items must be strings"))
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn apply_toml_kv(
    cfg: &mut RepoConfig,
    consistency: &mut AutonomyConsistency,
    section: &str,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), CoreError> {
    match section {
        "" | "project" => apply_root_or_project_kv(cfg, section, key, val, line_no),
        "autonomy" => apply_autonomy_kv(cfg, consistency, key, val, line_no),
        "sandbox" => apply_sandbox_kv(cfg, key, val, line_no),
        "hooks" | "context" => apply_hooks_or_context_kv(cfg, section, key, val, line_no),
        "gates.typestate" => apply_gates_typestate_kv(cfg, key, val, line_no),
        _ => Err(CoreError::MalformedConfig(format!(
            "unknown config key '{section}.{key}' at line {line_no}"
        ))),
    }
}

fn apply_root_or_project_kv(
    cfg: &mut RepoConfig,
    section: &str,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), CoreError> {
    match (section, key) {
        ("", "version") => cfg.version = parse_toml_str(val, line_no)?,
        ("", "packs") => cfg.packs = parse_toml_list(val, line_no)?,
        ("", "domains") => cfg.domains = parse_toml_list(val, line_no)?,
        ("" | "project", "posture") => {
            let s = parse_toml_str(val, line_no)?;
            cfg.posture = Posture::from_name(&s).ok_or_else(|| {
                CoreError::MalformedConfig(format!("invalid posture '{s}' at line {line_no}"))
            })?;
        }
        _ => {
            return Err(CoreError::MalformedConfig(format!(
                "unknown config key '{section}.{key}' at line {line_no}"
            )));
        }
    }
    Ok(())
}

fn apply_autonomy_kv(
    cfg: &mut RepoConfig,
    consistency: &mut AutonomyConsistency,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), CoreError> {
    match key {
        "level" => {
            let n: u8 = val.parse().map_err(|_| {
                CoreError::MalformedConfig(format!("invalid autonomy.level at line {line_no}"))
            })?;
            let lvl = AutonomyLevel::from_u8(n).ok_or_else(|| {
                CoreError::MalformedConfig(format!(
                    "autonomy.level out of range (0..=4) at line {line_no}"
                ))
            })?;
            cfg.level = lvl;
            consistency.seen_level = Some((lvl, line_no));
            consistency.check()?;
        }
        "profile" => {
            let s = parse_toml_str(val, line_no)?;
            let prof_lvl = AutonomyLevel::from_name(&s).ok_or_else(|| {
                CoreError::MalformedConfig(format!(
                    "invalid autonomy.profile '{s}' at line {line_no}"
                ))
            })?;
            if consistency.seen_level.is_none() {
                cfg.level = prof_lvl;
            }
            consistency.seen_profile = Some((prof_lvl, s, line_no));
            consistency.check()?;
        }
        "stop_gate" => {
            let s = parse_toml_str(val, line_no)?;
            cfg.stop_gate = StopGateMode::from_name(&s).ok_or_else(|| {
                CoreError::MalformedConfig(format!(
                    "invalid autonomy.stop_gate '{s}' at line {line_no}"
                ))
            })?;
        }
        "allow" => cfg.allow = parse_toml_list(val, line_no)?,
        "deny" => cfg.deny = parse_toml_list(val, line_no)?,
        _ => {
            return Err(CoreError::MalformedConfig(format!(
                "unknown config key 'autonomy.{key}' at line {line_no}"
            )));
        }
    }
    Ok(())
}

fn apply_sandbox_kv(
    cfg: &mut RepoConfig,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), CoreError> {
    match key {
        "mode" => {
            let s = parse_toml_str(val, line_no)?;
            cfg.sandbox = SandboxMode::from_name(&s).ok_or_else(|| {
                CoreError::MalformedConfig(format!("invalid sandbox.mode '{s}' at line {line_no}"))
            })?;
        }
        "default_network" | "network_mode" | "network" => {
            let s = parse_toml_str(val, line_no)?;
            cfg.network_mode = NetworkPolicyMode::from_name(&s).ok_or_else(|| {
                CoreError::MalformedConfig(format!("invalid sandbox.{key} '{s}' at line {line_no}"))
            })?;
        }
        "timeout_secs" => {
            cfg.timeout_secs = val.parse().map_err(|_| {
                CoreError::MalformedConfig(format!(
                    "invalid sandbox.timeout_secs at line {line_no}"
                ))
            })?;
        }
        _ => {
            return Err(CoreError::MalformedConfig(format!(
                "unknown config key 'sandbox.{key}' at line {line_no}"
            )));
        }
    }
    Ok(())
}

fn apply_hooks_or_context_kv(
    cfg: &mut RepoConfig,
    section: &str,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), CoreError> {
    match (section, key) {
        ("hooks", "jit") => cfg.jit_enabled = parse_toml_bool(val, line_no)?,
        ("hooks" | "context", "max_agent_lines") => {
            cfg.max_agent_lines = val.parse().map_err(|_| {
                CoreError::MalformedConfig(format!(
                    "invalid {section}.max_agent_lines at line {line_no}"
                ))
            })?;
        }
        _ => {
            return Err(CoreError::MalformedConfig(format!(
                "unknown config key '{section}.{key}' at line {line_no}"
            )));
        }
    }
    Ok(())
}

fn apply_gates_typestate_kv(
    cfg: &mut RepoConfig,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), CoreError> {
    match key {
        "test_globs" => {
            let globs = parse_toml_list(val, line_no)?;
            for pat in &globs {
                crate::pattern::GlobMatcher::compile(pat).map_err(|e| {
                    CoreError::MalformedConfig(format!(
                        "invalid gates.typestate.test_globs pattern '{pat}' at line {line_no}: {e}"
                    ))
                })?;
            }
            cfg.typestate_test_globs = globs;
            Ok(())
        }
        _ => Err(CoreError::MalformedConfig(format!(
            "unknown config key 'gates.typestate.{key}' at line {line_no}"
        ))),
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quote = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quote {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quote = !in_quote;
        } else if ch == '#' && !in_quote {
            return &line[..i];
        }
    }
    line
}

fn parse_toml_str(val: &str, line_no: usize) -> Result<String, CoreError> {
    if !(val.starts_with('"') && val.ends_with('"') && val.len() >= 2) {
        return Err(CoreError::MalformedConfig(format!(
            "expected quoted string at line {line_no}"
        )));
    }
    parse_json(val)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .ok_or_else(|| CoreError::MalformedConfig(format!("invalid string at line {line_no}")))
}

fn parse_toml_bool(val: &str, line_no: usize) -> Result<bool, CoreError> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(CoreError::MalformedConfig(format!(
            "expected true/false at line {line_no}"
        ))),
    }
}

fn parse_toml_list(val: &str, line_no: usize) -> Result<Vec<String>, CoreError> {
    let trimmed = val.trim();
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return Err(CoreError::MalformedConfig(format!(
            "expected [...] list at line {line_no}"
        )));
    }
    let mut cursor = trimmed[1..trimmed.len() - 1].trim();
    let mut out = Vec::new();
    while !cursor.is_empty() {
        let (item, rest) = consume_quoted_toml_item(cursor, line_no)?;
        out.push(item);
        let after = rest.trim_start();
        if after.is_empty() {
            break;
        }
        let Some(after_comma) = after.strip_prefix(',') else {
            return Err(CoreError::MalformedConfig(format!(
                "expected ',' or ']' in string array at line {line_no}"
            )));
        };
        cursor = after_comma.trim_start();
    }
    Ok(out)
}

fn consume_quoted_toml_item(input: &str, line_no: usize) -> Result<(String, &str), CoreError> {
    if !input.starts_with('"') {
        return Err(CoreError::MalformedConfig(format!(
            "array element must be quoted string at line {line_no}"
        )));
    }
    let mut escaped = false;
    for (idx, ch) in input.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            let token = &input[..=idx];
            let parsed = parse_toml_str(token, line_no)?;
            return Ok((parsed, &input[idx + 1..]));
        }
    }
    Err(CoreError::MalformedConfig(format!(
        "unterminated string in array at line {line_no}"
    )))
}

fn quote_toml(s: &str) -> String {
    JsonValue::Str(s.to_string()).to_compact_string()
}

fn format_toml_list(items: &[String]) -> String {
    let vals: Vec<JsonValue> = items.iter().map(|s| JsonValue::Str(s.clone())).collect();
    JsonValue::Array(vals).to_compact_string()
}

fn merge_session_allows(repo_root: &Path, cfg: &mut RepoConfig) -> Result<(), CoreError> {
    for family in load_session_allows(repo_root)? {
        if !cfg.allow.iter().any(|x| x.eq_ignore_ascii_case(&family)) {
            cfg.allow.push(family);
        }
    }
    Ok(())
}

fn load_session_allows(repo_root: &Path) -> Result<Vec<String>, CoreError> {
    let path = repo_root.join(SESSION_REL_PATH);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)?;
    let parsed = parse_json(&text)
        .map_err(|e| CoreError::MalformedConfig(format!("invalid {SESSION_REL_PATH}: {e}")))?;
    let obj = parsed.as_object().ok_or_else(|| {
        CoreError::MalformedConfig(format!("{SESSION_REL_PATH} root must be an object"))
    })?;
    let Some(JsonValue::Array(items)) = obj.get("allow") else {
        return Err(CoreError::MalformedConfig(format!(
            "{SESSION_REL_PATH} 'allow' must be an array"
        )));
    };
    let mut allow = Vec::new();
    for item in items {
        let Some(family) = item.as_str() else {
            return Err(CoreError::MalformedConfig(format!(
                "{SESSION_REL_PATH} allow items must be strings"
            )));
        };
        if !family.trim().is_empty() {
            allow.push(family.trim().to_string());
        }
    }
    Ok(allow)
}

fn save_session_allows(repo_root: &Path, allow: &[String]) -> Result<(), CoreError> {
    let mut map = std::collections::BTreeMap::new();
    map.insert(
        "allow".to_string(),
        JsonValue::Array(allow.iter().cloned().map(JsonValue::Str).collect()),
    );
    atomic_write_lf(
        &repo_root.join(SESSION_REL_PATH),
        &JsonValue::Object(map).to_pretty_string(),
    )
}

fn quarantine_if_present(src: &Path, dest: &Path) -> Result<(), CoreError> {
    if src.is_file() {
        let bytes = fs::read(src)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(dest, bytes)?;
        fs::remove_file(src)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_interlinked_toml() {
        let cfg = RepoConfig {
            packs: vec!["rust".to_string()],
            domains: vec!["testing-architecture".to_string()],
            level: AutonomyLevel::L3BranchAutonomous,
            allow: vec!["cargo test".to_string(), "git pull".to_string()],
            sandbox: SandboxMode::StrictNoNet,
            ..RepoConfig::default()
        };

        let serialized = cfg.to_toml_string();
        assert!(
            serialized.starts_with("# Thin interlinked repository manifest"),
            "unexpected header: {serialized}"
        );
        assert!(!serialized.contains("v20"));
        let reparsed = RepoConfig::parse_toml(&serialized).unwrap();
        assert_eq!(reparsed, cfg);
    }

    #[test]
    fn parses_multiline_toml_arrays_with_comments_and_trailing_commas() {
        let raw = r#"
version = "21.1.0"
packs = [
    "rust", # systems stack
    "typescript-node", # comment with ] bracket inside comment
]
domains = [
    "crypto-and-protocols",
    "testing-architecture",
]

[autonomy]
level = 3
profile = "branch-autonomous"
allow = [
    "cargo test",
    "echo [literal-brackets] #inside-string",
    "git status",
]
deny = ["rm", ]

[sandbox]
mode = "strict-no-net"
timeout_secs = 120

[hooks]
jit = true
max_agent_lines = 95
"#;
        let parsed = RepoConfig::parse_toml(raw).unwrap();
        assert_eq!(parsed.packs, vec!["rust", "typescript-node"]);
        assert_eq!(
            parsed.domains,
            vec!["crypto-and-protocols", "testing-architecture"]
        );
        assert_eq!(parsed.level, AutonomyLevel::L3BranchAutonomous);
        assert_eq!(
            parsed.allow,
            vec![
                "cargo test",
                "echo [literal-brackets] #inside-string",
                "git status"
            ]
        );
        assert_eq!(parsed.deny, vec!["rm"]);
        assert_eq!(parsed.sandbox, SandboxMode::StrictNoNet);
        assert_eq!(parsed.timeout_secs, 120);
        assert_eq!(parsed.max_agent_lines, 95);
    }

    #[test]
    fn fails_closed_on_contradictory_level_and_profile_or_unclosed_arrays() {
        // Contradiction: level first, profile second
        let err1 = RepoConfig::parse_toml("[autonomy]\nlevel = 2\nprofile = \"supervised\"\n")
            .unwrap_err();
        assert!(err1.to_string().contains("contradictory"), "{err1}");

        // Contradiction: profile first, level second
        let err2 = RepoConfig::parse_toml("[autonomy]\nprofile = \"full-autonomous\"\nlevel = 1\n")
            .unwrap_err();
        assert!(err2.to_string().contains("contradictory"), "{err2}");

        // Profile-only sets level cleanly
        let prof_only = RepoConfig::parse_toml("[autonomy]\nprofile = \"supervised\"\n").unwrap();
        assert_eq!(prof_only.level, AutonomyLevel::L0Supervised);

        // Unclosed multi-line array and malformed commas fail closed
        assert!(RepoConfig::parse_toml("packs = [\n  \"rust\",\n").is_err());
        assert!(RepoConfig::parse_toml("packs = [,]").is_err());
        assert!(RepoConfig::parse_toml("packs = [\"rust\",, \"go\"]").is_err());
    }

    #[test]
    fn fails_closed_on_malformed_toml_or_legacy_json() {
        assert!(RepoConfig::parse_toml("[autonomy]\nlevel = 9\n").is_err());
        assert!(RepoConfig::parse_toml("unknown_key = \"x\"\n").is_err());
        assert!(RepoConfig::parse_legacy_json("{\"level\": true}").is_err());
        assert!(RepoConfig::parse_legacy_json("{not json").is_err());
        let legacy_warn =
            RepoConfig::parse_legacy_json("{\"level\": 2, \"stopGate\": \"warn\"}").unwrap();
        assert_eq!(legacy_warn.stop_gate, StopGateMode::Advisory);
    }

    #[test]
    fn load_opt_fails_closed_when_lockfile_exists_without_policy_config() {
        let tmp = std::env::temp_dir().join(format!(
            "interlinked-core-lock-failclosed-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".agents")).unwrap();

        // Unbootstrapped repo returns Ok(None)
        assert_eq!(RepoConfig::load_opt(&tmp).unwrap(), None);

        // Lockfile present without interlinked.toml or autonomy.json must fail closed
        fs::write(tmp.join(LOCK_REL_PATH), "{\"schemaVersion\":\"1.0.0\"}\n").unwrap();
        let err = RepoConfig::load_opt(&tmp).unwrap_err();
        assert!(
            err.to_string().contains("fail-closed"),
            "unexpected error: {err}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn session_allows_merge_without_rewriting_repo_policy() {
        let tmp =
            std::env::temp_dir().join(format!("interlinked-core-session-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".agents")).unwrap();
        RepoConfig::default().save(&tmp).unwrap();
        RepoConfig::add_session_allow(&tmp, "git push").unwrap();

        let loaded = RepoConfig::load_or_default(&tmp).unwrap();
        assert!(loaded.allow.iter().any(|x| x == "git push"));
        let repo_only = RepoConfig::load_opt(&tmp).unwrap().unwrap();
        assert!(repo_only.allow.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn repair_quarantines_malformed_toml_and_restores_valid_default() {
        let tmp =
            std::env::temp_dir().join(format!("interlinked-core-repair-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".agents")).unwrap();
        fs::write(tmp.join(TOML_REL_PATH), "[autonomy]\nlevel = 9\n").unwrap();
        assert!(RepoConfig::load_opt(&tmp).is_err());

        let repaired = RepoConfig::repair(&tmp).unwrap();
        assert_eq!(repaired.level, AutonomyLevel::L2Standard);
        assert!(tmp.join(CORRUPT_TOML_REL_PATH).is_file());
        assert!(RepoConfig::load_opt(&tmp).unwrap().is_some());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_and_round_trips_posture_and_network_policy_modes() {
        assert_eq!(Posture::default(), Posture::Guided);
        assert_eq!(
            NetworkPolicyMode::default(),
            NetworkPolicyMode::LoopbackOnly
        );

        for p in [
            Posture::Stealth,
            Posture::Guided,
            Posture::Team,
            Posture::Foundry,
        ] {
            assert_eq!(Posture::from_name(p.as_str()), Some(p));
        }
        assert_eq!(Posture::from_name("standard"), Some(Posture::Guided));
        assert_eq!(Posture::from_name("invalid"), None);

        for nm in [
            NetworkPolicyMode::None,
            NetworkPolicyMode::LoopbackOnly,
            NetworkPolicyMode::Full,
        ] {
            assert_eq!(NetworkPolicyMode::from_name(nm.as_str()), Some(nm));
        }
        assert_eq!(NetworkPolicyMode::from_name("invalid"), None);

        let project_toml = "\
version = \"21.3.0\"
packs = [\"rust\"]

[project]
posture = \"foundry\"

[sandbox]
mode = \"strict-no-net\"
default_network = \"none\"
";
        let parsed = RepoConfig::parse_toml(project_toml).unwrap();
        assert_eq!(parsed.posture, Posture::Foundry);
        assert_eq!(parsed.network_mode, NetworkPolicyMode::None);

        let serialized = parsed.to_toml_string();
        let reparsed = RepoConfig::parse_toml(&serialized).unwrap();
        assert_eq!(reparsed, parsed);

        assert!(RepoConfig::parse_toml("posture = \"bogus\"\n").is_err());
        assert!(RepoConfig::parse_toml("[sandbox]\ndefault_network = \"bogus\"\n").is_err());
    }

    #[test]
    fn parses_and_round_trips_gates_typestate_test_globs() {
        let default_cfg = RepoConfig::default();
        assert!(default_cfg.typestate_test_globs.is_empty());
        assert!(!default_cfg.to_toml_string().contains("[gates.typestate]"));

        let raw = "\
version = \"21.3.0\"
packs = [\"rust\"]

[gates.typestate]
test_globs = [
    \"tests/**\",
    \"*_spec.rs\",
    \"crates/*/e2e/**\",
]
";
        let parsed = RepoConfig::parse_toml(raw).unwrap();
        assert_eq!(
            parsed.typestate_test_globs,
            vec!["tests/**", "*_spec.rs", "crates/*/e2e/**"]
        );

        let serialized = parsed.to_toml_string();
        assert!(serialized.contains("[gates.typestate]"));
        assert!(serialized.contains("test_globs = "));
        let reparsed = RepoConfig::parse_toml(&serialized).unwrap();
        assert_eq!(reparsed, parsed);

        assert!(RepoConfig::parse_toml("[gates.typestate]\nunknown = []\n").is_err());
        assert!(RepoConfig::parse_toml("[gates.typestate]\ntest_globs = \"tests/**\"\n").is_err());
        assert!(RepoConfig::parse_toml("[gates.typestate]\ntest_globs = [\"\"]\n").is_err());
        assert!(RepoConfig::parse_toml("[gates.typestate]\ntest_globs = [\"bad{\"]\n").is_err());
    }
}
