//! Bounded repository walk plus pack/domain/preset detection for native Day-2 commands.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use interlinked_core::json::JsonValue;
use interlinked_core::registry::Registry;

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".agents",
    "target",
    "node_modules",
    "dist",
    "build",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
];

#[derive(Debug, Clone, Default)]
pub(crate) struct RepoScan {
    pub files: Vec<String>,
    pub names: BTreeSet<String>,
    pub dirs: BTreeSet<String>,
    pub exts: BTreeSet<String>,
}

pub(crate) fn scan_repo(root: &Path) -> RepoScan {
    let mut scan = RepoScan::default();
    walk(root, root, 0, &mut scan);
    scan
}

fn walk(root: &Path, dir: &Path, depth: usize, scan: &mut RepoScan) {
    if depth > 5 || scan.files.len() >= 4000 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if SKIP_DIRS.iter().any(|s| name.eq_ignore_ascii_case(s)) {
                continue;
            }
            scan.dirs.insert(name.to_ascii_lowercase());
            walk(root, &path, depth + 1, scan);
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or(name.clone());
        scan.names.insert(name.to_ascii_lowercase());
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            scan.exts.insert(format!(".{}", ext.to_ascii_lowercase()));
        }
        scan.files.push(rel);
        if scan.files.len() >= 4000 {
            return;
        }
    }
}

fn glob_match(name: &str, pat: &str) -> bool {
    if let Some(suffix) = pat.strip_prefix("*.") {
        return name.ends_with(&format!(".{suffix}")) || name.ends_with(suffix);
    }
    name.eq_ignore_ascii_case(pat)
}

pub(crate) fn detect_packs(root: &Path, manifest: &JsonValue) -> Vec<String> {
    let scan = scan_repo(root);
    detect_packs_from_scan(root, manifest, &scan)
}

pub(crate) fn detect_packs_from_scan(
    root: &Path,
    manifest: &JsonValue,
    scan: &RepoScan,
) -> Vec<String> {
    let mut packs = Vec::new();
    let Some(entries) = manifest.get("packs").and_then(JsonValue::as_array) else {
        return packs;
    };
    for entry in entries {
        let Some(id) = entry.get("id").and_then(JsonValue::as_str) else {
            continue;
        };
        let mut hit = false;
        if let Some(detect) = entry.get("detectFiles").and_then(JsonValue::as_array) {
            for pat in detect {
                let Some(pat) = pat.as_str() else {
                    continue;
                };
                if pat.contains('/') {
                    if scan
                        .files
                        .iter()
                        .any(|f| f.eq_ignore_ascii_case(pat) || glob_match(f, pat))
                    {
                        hit = true;
                        break;
                    }
                } else if pat.contains('*') {
                    if scan.names.iter().any(|n| glob_match(n, pat))
                        || scan.files.iter().any(|f| {
                            Path::new(f)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| glob_match(&n.to_ascii_lowercase(), pat))
                        })
                    {
                        hit = true;
                        break;
                    }
                } else if root.join(pat).exists() || scan.names.contains(&pat.to_ascii_lowercase())
                {
                    hit = true;
                    break;
                }
            }
        }
        if hit && !packs.iter().any(|p| p == id) {
            packs.push(id.to_string());
        }
    }
    packs
}

fn valid_domains(manifest: &JsonValue) -> BTreeSet<String> {
    manifest
        .get("domains")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|d| d.get("id").and_then(JsonValue::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn push_domain(out: &mut Vec<String>, valid: &BTreeSet<String>, id: &str) {
    if valid.contains(id) && !out.iter().any(|d| d == id) {
        out.push(id.to_string());
    }
}

pub(crate) fn detect_domains(
    manifest: &JsonValue,
    scan: &RepoScan,
    packs: &[String],
) -> Vec<String> {
    let valid = valid_domains(manifest);
    let mut domains = Vec::new();
    if !scan.files.is_empty() || !packs.is_empty() {
        push_domain(&mut domains, &valid, "testing-architecture");
        push_domain(&mut domains, &valid, "architecture-health");
    }
    if scan
        .exts
        .iter()
        .any(|e| matches!(e.as_str(), ".wgsl" | ".glsl" | ".slang" | ".hlsl"))
    {
        push_domain(&mut domains, &valid, "graphics-rendering");
        push_domain(&mut domains, &valid, "systems-and-hardware");
    }
    if scan.exts.contains(".cu") {
        push_domain(&mut domains, &valid, "systems-and-hardware");
    }
    if scan.names.contains("project.godot")
        || scan
            .exts
            .iter()
            .any(|e| matches!(e.as_str(), ".unity" | ".godot" | ".uproject" | ".tscn"))
        || scan
            .dirs
            .iter()
            .any(|d| matches!(d.as_str(), "godot" | "unity" | "unreal"))
    {
        push_domain(&mut domains, &valid, "game-engineering");
    }
    if scan.exts.contains(".tf")
        || scan.names.contains("chart.yaml")
        || scan.names.contains("pulumi.yaml")
        || scan
            .dirs
            .iter()
            .any(|d| matches!(d.as_str(), "k8s" | "kubernetes" | "helm" | "terraform"))
    {
        push_domain(&mut domains, &valid, "cloud-iac-and-finops");
    }
    if scan.names.iter().any(|n| {
        matches!(
            n.as_str(),
            "dockerfile" | "containerfile" | "docker-compose.yml" | "compose.yaml"
        )
    }) || scan
        .files
        .iter()
        .any(|f| f.starts_with(".github/workflows/"))
    {
        push_domain(&mut domains, &valid, "devops-release");
    }
    if scan
        .files
        .iter()
        .any(|f| f.split('/').any(|p| p == "migrations"))
    {
        push_domain(&mut domains, &valid, "data-and-storage");
        push_domain(&mut domains, &valid, "data-migrations");
    }
    if scan.names.contains("pack.schema.json")
        || scan.names.contains(".mcp.json")
        || scan.dirs.contains("evals")
    {
        push_domain(&mut domains, &valid, "ai-and-agent-systems");
    }
    if scan.files.iter().any(|f| {
        let lower = f.to_ascii_lowercase();
        lower.contains("i18n")
            || lower.contains("locale")
            || lower.contains("timezone")
            || lower.contains("currency")
    }) {
        push_domain(&mut domains, &valid, "i18n-time-and-text");
    }
    if packs.iter().any(|p| p == "sql") {
        push_domain(&mut domains, &valid, "data-and-storage");
    }
    domains
}

pub(crate) fn match_preset(manifest: &JsonValue, domains: &[String]) -> Option<String> {
    let rec: BTreeSet<&str> = domains.iter().map(String::as_str).collect();
    let presets = manifest.get("presets")?.as_object()?;
    let mut best: Option<(f64, String)> = None;
    for (id, info) in presets {
        let Some(list) = info.get("domains").and_then(JsonValue::as_array) else {
            continue;
        };
        let preset: BTreeSet<&str> = list.iter().filter_map(JsonValue::as_str).collect();
        if preset.is_empty() {
            continue;
        }
        let shared = rec.intersection(&preset).count() as f64;
        if shared < 1.0 {
            continue;
        }
        let dice = (2.0 * shared) / (rec.len() as f64 + preset.len() as f64);
        if dice >= 0.6 && best.as_ref().is_none_or(|(score, _)| dice > *score) {
            best = Some((dice, id.clone()));
        }
    }
    best.map(|(_, id)| id)
}

pub(crate) fn load_manifest() -> Result<JsonValue, interlinked_core::CoreError> {
    Registry::open_default().manifest_json()
}
