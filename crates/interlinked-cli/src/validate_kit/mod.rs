//! Pure-Rust supply-chain skill scanner, pack validator, and full boilerplate kit validator.

pub(crate) mod kit;
pub(crate) mod pack;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use interlinked_core::json::JsonValue;

pub(crate) use kit::validate_kit;
pub(crate) use pack::{is_lowercase_hyphenated_id, validate_pack};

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
            self.id
                .as_ref()
                .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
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
            self.manifest_version
                .as_ref()
                .map_or(JsonValue::Null, |v| JsonValue::Str(v.clone())),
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

pub(super) fn rel_posix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

pub(super) fn collect_all_files(dir: &Path, out: &mut Vec<PathBuf>) {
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

pub(super) fn collect_named_files(dir: &Path, target_name: &str, out: &mut Vec<PathBuf>) {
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

pub(super) fn collect_md_files(dir: &Path, out: &mut Vec<PathBuf>) {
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

pub(super) fn normalize_lexical_path(path: &Path) -> PathBuf {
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
