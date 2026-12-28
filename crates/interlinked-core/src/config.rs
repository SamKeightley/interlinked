//! Fail-closed `.agents/interlinked.toml` configuration (with legacy `.agents/autonomy.json` fallback).

use std::fs;
use std::path::Path;

use crate::CoreError;
use crate::json::{JsonValue, parse_json};
use crate::util::atomic_write_lf;

pub const TOML_REL_PATH: &str = ".agents/interlinked.toml";
pub const LEGACY_AUTONOMY_REL_PATH: &str = ".agents/autonomy.json";
pub const LOCK_REL_PATH: &str = ".agents/interlinked.lock.json";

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoConfig {
    pub version: String,
    pub packs: Vec<String>,
    pub domains: Vec<String>,
    pub level: AutonomyLevel,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub stop_gate: StopGateMode,
    pub sandbox: SandboxMode,
    pub jit_enabled: bool,
    pub max_agent_lines: usize,
    pub timeout_secs: u64,
}

impl Default for RepoConfig {
    fn default() -> Self {
        Self {
            version: crate::VERSION.to_string(),
            packs: Vec::new(),
            domains: Vec::new(),
            level: AutonomyLevel::L2Standard,
            allow: Vec::new(),
            deny: Vec::new(),
            stop_gate: StopGateMode::Advisory,
            sandbox: SandboxMode::WorkspaceRw,
            jit_enabled: true,
            max_agent_lines: 100,
            timeout_secs: 300,
        }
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

    pub fn load_or_default(repo_root: &Path) -> Result<Self, CoreError> {
        Ok(Self::load_opt(repo_root)?.unwrap_or_default())
    }

    pub fn save(&self, repo_root: &Path) -> Result<(), CoreError> {
        let dest = repo_root.join(TOML_REL_PATH);
        atomic_write_lf(&dest, &self.to_toml_string())
    }

    pub fn to_toml_string(&self) -> String {
        let mut out = String::new();
        out.push_str(
            "# Thin interlinked v20 repository manifest (< 5 KB; zero vendored scripts)\n",
        );
        out.push_str(&format!("version = {}\n", quote_toml(&self.version)));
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
        out.push_str(&format!("timeout_secs = {}\n\n", self.timeout_secs));

        out.push_str("[hooks]\n");
        out.push_str(&format!("jit = {}\n", self.jit_enabled));
        out.push_str(&format!("max_agent_lines = {}\n", self.max_agent_lines));
        out
    }

    pub fn parse_toml(input: &str) -> Result<Self, CoreError> {
        let mut cfg = Self::default();
        let mut section = String::new();
        let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);

        for (idx, raw_line) in stripped.lines().enumerate() {
            let line_no = idx + 1;
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                if section.is_empty() {
                    return Err(CoreError::MalformedConfig(format!(
                        "empty [section] at line {line_no}"
                    )));
                }
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                return Err(CoreError::MalformedConfig(format!(
                    "expected key = value at line {line_no}"
                )));
            };
            let key = raw_key.trim().to_ascii_lowercase();
            let val = raw_val.trim();
            apply_toml_kv(&mut cfg, &section, &key, val, line_no)?;
        }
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
    section: &str,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), CoreError> {
    match (section, key) {
        ("", "version") => cfg.version = parse_toml_str(val, line_no)?,
        ("", "packs") => cfg.packs = parse_toml_list(val, line_no)?,
        ("", "domains") => cfg.domains = parse_toml_list(val, line_no)?,
        ("autonomy", "level") => {
            let n: u8 = val.parse().map_err(|_| {
                CoreError::MalformedConfig(format!("invalid autonomy.level at line {line_no}"))
            })?;
            cfg.level = AutonomyLevel::from_u8(n).ok_or_else(|| {
                CoreError::MalformedConfig(format!(
                    "autonomy.level out of range (0..=4) at line {line_no}"
                ))
            })?;
        }
        ("autonomy", "profile") => {
            let s = parse_toml_str(val, line_no)?;
            if AutonomyLevel::from_name(&s).is_none() {
                return Err(CoreError::MalformedConfig(format!(
                    "invalid autonomy.profile '{s}' at line {line_no}"
                )));
            }
        }
        ("autonomy", "stop_gate") => {
            let s = parse_toml_str(val, line_no)?;
            cfg.stop_gate = StopGateMode::from_name(&s).ok_or_else(|| {
                CoreError::MalformedConfig(format!(
                    "invalid autonomy.stop_gate '{s}' at line {line_no}"
                ))
            })?;
        }
        ("autonomy", "allow") => cfg.allow = parse_toml_list(val, line_no)?,
        ("autonomy", "deny") => cfg.deny = parse_toml_list(val, line_no)?,
        ("sandbox", "mode") => {
            let s = parse_toml_str(val, line_no)?;
            cfg.sandbox = SandboxMode::from_name(&s).ok_or_else(|| {
                CoreError::MalformedConfig(format!("invalid sandbox.mode '{s}' at line {line_no}"))
            })?;
        }
        ("sandbox", "timeout_secs") => {
            cfg.timeout_secs = val.parse().map_err(|_| {
                CoreError::MalformedConfig(format!(
                    "invalid sandbox.timeout_secs at line {line_no}"
                ))
            })?;
        }
        ("hooks", "jit") => cfg.jit_enabled = parse_toml_bool(val, line_no)?,
        ("hooks", "max_agent_lines") => {
            cfg.max_agent_lines = val.parse().map_err(|_| {
                CoreError::MalformedConfig(format!(
                    "invalid hooks.max_agent_lines at line {line_no}"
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
    if !(val.starts_with('[') && val.ends_with(']')) {
        return Err(CoreError::MalformedConfig(format!(
            "expected [...] list at line {line_no}"
        )));
    }
    let parsed = parse_json(val).map_err(|_| {
        CoreError::MalformedConfig(format!("invalid string array at line {line_no}"))
    })?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| CoreError::MalformedConfig(format!("expected array at line {line_no}")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            CoreError::MalformedConfig(format!("array element must be string at line {line_no}"))
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn quote_toml(s: &str) -> String {
    JsonValue::Str(s.to_string()).to_compact_string()
}

fn format_toml_list(items: &[String]) -> String {
    let vals: Vec<JsonValue> = items.iter().map(|s| JsonValue::Str(s.clone())).collect();
    JsonValue::Array(vals).to_compact_string()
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
        let reparsed = RepoConfig::parse_toml(&serialized).unwrap();
        assert_eq!(reparsed, cfg);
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
}
