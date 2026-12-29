//! Bounded repository walk plus pack/domain/preset detection for native Day-2 commands.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::json::JsonValue;
use interlinked_core::registry::Registry;

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".agents",
    "target",
    "node_modules",
    "dist",
    "build",
    "rustdoc",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".astro",
    ".turbo",
    ".wrangler",
    "coverage",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".blood",
];

#[derive(Debug, Clone, Default)]
pub(crate) struct RepoScan {
    pub files: Vec<String>,
    pub names: BTreeSet<String>,
    pub dirs: BTreeSet<String>,
    pub exts: BTreeSet<String>,
    pub mentions_scientific: bool,
}

fn is_nixpkgs_collection(root: &Path) -> bool {
    (root.join("flake.nix").is_file() || root.join("default.nix").is_file())
        && root.join("pkgs").is_dir()
        && !root.join("Cargo.toml").is_file()
        && !root.join("package.json").is_file()
        && !root.join("pyproject.toml").is_file()
}

pub(crate) fn scan_repo(root: &Path) -> RepoScan {
    let mut scan = RepoScan::default();
    let nixpkgs_collection = is_nixpkgs_collection(root);
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((root.to_path_buf(), 0));

    while let Some((dir, depth)) = queue.pop_front() {
        if depth > 5 || scan.files.len() >= 4000 {
            continue;
        }
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<(String, String, PathBuf, fs::FileType)> = Vec::new();
        for entry in read_dir.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let lower = name.to_ascii_lowercase();
            entries.push((lower, name, entry.path(), ft));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        for (_, name, path, ft) in &entries {
            if scan.files.len() >= 4000 {
                break;
            }
            if ft.is_file() {
                record_scanned_file(root, path, name.clone(), &mut scan);
            }
        }

        if scan.files.len() >= 4000 {
            break;
        }

        for (lower, name, path, ft) in entries {
            if !ft.is_dir() {
                continue;
            }
            if SKIP_DIRS.iter().any(|s| name.eq_ignore_ascii_case(s)) {
                continue;
            }
            if depth == 0
                && nixpkgs_collection
                && (name.eq_ignore_ascii_case("pkgs") || name.eq_ignore_ascii_case("nixos"))
            {
                continue;
            }
            scan.dirs.insert(lower);
            if depth < 5 {
                queue.push_back((path, depth + 1));
            }
        }
    }

    scan
}

fn record_scanned_file(root: &Path, path: &Path, name: String, scan: &mut RepoScan) {
    let lower_name = name.to_ascii_lowercase();
    let rel = path
        .strip_prefix(root)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or(name);
    if !scan.mentions_scientific
        && is_scientific_probe_file(&lower_name)
        && let Some(text) =
            interlinked_core::fs_walk::read_utf8_bounded_single_open(path, 128 * 1024)
        && mentions_scientific_token(&text)
    {
        scan.mentions_scientific = true;
    }
    scan.names.insert(lower_name);
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        scan.exts.insert(format!(".{}", ext.to_ascii_lowercase()));
    }
    scan.files.push(rel);
}

fn is_scientific_probe_file(lower_name: &str) -> bool {
    lower_name.ends_with(".py")
        || lower_name == "pyproject.toml"
        || lower_name == "pipfile"
        || lower_name == "environment.yml"
        || lower_name == "environment.yaml"
        || lower_name == "setup.cfg"
        || (lower_name.starts_with("requirements") && lower_name.ends_with(".txt"))
}

fn mentions_scientific_token(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for kw in ["scipy", "pint", "statsmodels"] {
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(kw) {
            let idx = pos + rel;
            let after = idx + kw.len();
            let before_ok =
                idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric() && bytes[idx - 1] != b'_';
            let after_ok = bytes
                .get(after)
                .is_none_or(|&b| !b.is_ascii_alphanumeric() && b != b'_');
            if before_ok && after_ok {
                return true;
            }
            pos = after;
        }
    }
    false
}

fn glob_match(text: &str, pat: &str) -> bool {
    if pat.contains('/') {
        let mut text_segs = text.split('/');
        let mut pat_segs = pat.split('/');
        loop {
            match (text_segs.next(), pat_segs.next()) {
                (Some(t), Some(p)) => {
                    if !segment_glob_match(t, p) {
                        return false;
                    }
                }
                (None, None) => return true,
                _ => return false,
            }
        }
    } else {
        segment_glob_match(text, pat)
    }
}

fn segment_glob_match(seg: &str, pat: &str) -> bool {
    if pat == "*" {
        return !seg.is_empty();
    }
    let seg_lower = seg.to_ascii_lowercase();
    if let Some(ext) = pat.strip_prefix("*.") {
        return seg_lower.ends_with(&format!(".{}", ext.to_ascii_lowercase()));
    }
    if let Some(suffix) = pat.strip_prefix('*') {
        return seg_lower.ends_with(&suffix.to_ascii_lowercase());
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        return seg_lower.starts_with(&prefix.to_ascii_lowercase());
    }
    if let Some((prefix, suffix)) = pat.split_once('*') {
        let p = prefix.to_ascii_lowercase();
        let s = suffix.to_ascii_lowercase();
        return seg_lower.len() >= p.len() + s.len()
            && seg_lower.starts_with(&p)
            && seg_lower.ends_with(&s);
    }
    seg.eq_ignore_ascii_case(pat)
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
                } else if scan.names.contains(&pat.to_ascii_lowercase()) || root.join(pat).exists()
                {
                    hit = true;
                    break;
                }
            }
        }
        if !hit
            && id == "rust"
            && scan.files.iter().any(|f| {
                let lower = f.to_ascii_lowercase();
                lower.starts_with("rust/") && lower.ends_with(".rs")
            })
        {
            hit = true;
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
    detect_graphics_and_game_domains(scan, &valid, &mut domains);
    detect_infra_and_data_domains(scan, packs, &valid, &mut domains);
    detect_specialized_domains(scan, &valid, &mut domains);
    domains
}

fn detect_graphics_and_game_domains(
    scan: &RepoScan,
    valid: &BTreeSet<String>,
    domains: &mut Vec<String>,
) {
    if scan.exts.iter().any(|e| {
        matches!(
            e.as_str(),
            ".wgsl" | ".glsl" | ".slang" | ".hlsl" | ".metal"
        )
    }) {
        push_domain(domains, valid, "graphics-rendering");
        push_domain(domains, valid, "systems-and-hardware");
    }
    if scan.exts.contains(".cu") {
        push_domain(domains, valid, "systems-and-hardware");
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
        push_domain(domains, valid, "game-engineering");
    }
}

fn detect_infra_and_data_domains(
    scan: &RepoScan,
    packs: &[String],
    valid: &BTreeSet<String>,
    domains: &mut Vec<String>,
) {
    if scan.exts.contains(".tf")
        || scan.names.contains("chart.yaml")
        || scan.names.contains("pulumi.yaml")
        || scan
            .dirs
            .iter()
            .any(|d| matches!(d.as_str(), "k8s" | "kubernetes" | "helm" | "terraform"))
    {
        push_domain(domains, valid, "cloud-iac-and-finops");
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
        push_domain(domains, valid, "devops-release");
    }
    if scan
        .files
        .iter()
        .any(|f| f.split('/').any(|p| p == "migrations"))
    {
        push_domain(domains, valid, "data-and-storage");
        push_domain(domains, valid, "data-migrations");
    }
    if packs.iter().any(|p| p == "sql") {
        push_domain(domains, valid, "data-and-storage");
    }
}

fn detect_specialized_domains(
    scan: &RepoScan,
    valid: &BTreeSet<String>,
    domains: &mut Vec<String>,
) {
    if scan.names.contains("pack.schema.json")
        || scan.names.contains(".mcp.json")
        || scan.dirs.contains("evals")
    {
        push_domain(domains, valid, "ai-and-agent-systems");
    }
    if scan.files.iter().any(|f| {
        let lower = f.to_ascii_lowercase();
        lower.contains("i18n")
            || lower.contains("locale")
            || lower.contains("timezone")
            || lower.contains("currency")
    }) {
        push_domain(domains, valid, "i18n-time-and-text");
    }
    if scan.exts.contains(".ipynb")
        || scan
            .dirs
            .iter()
            .any(|d| matches!(d.as_str(), "notebooks" | "experiments"))
        || scan.mentions_scientific
        || scan.files.iter().any(|f| mentions_scientific_token(f))
    {
        push_domain(domains, valid, "scientific-and-research");
    }
    if scan
        .exts
        .iter()
        .any(|e| matches!(e.as_str(), ".urdf" | ".sdf" | ".launch.py"))
        || scan.names.iter().any(|n| n.ends_with(".launch.py"))
        || scan
            .files
            .iter()
            .any(|f| f.to_ascii_lowercase().ends_with(".launch.py"))
        || scan
            .dirs
            .iter()
            .any(|d| matches!(d.as_str(), "ros" | "ros2" | "controllers" | "robotics"))
    {
        push_domain(domains, valid, "control-and-robotics");
    }
    if scan
        .names
        .iter()
        .any(|n| matches!(n.as_str(), "kbuild" | "kconfig" | "vmlinux.h") || n.ends_with(".bpf.c"))
    {
        push_domain(domains, valid, "kernel-and-driver-engineering");
    }
    if scan
        .exts
        .iter()
        .any(|e| matches!(e.as_str(), ".td" | ".mlir" | ".ll"))
    {
        push_domain(domains, valid, "compiler-and-toolchain-internals");
        push_domain(domains, valid, "parsers-compilers-and-provers");
    }
    detect_creative_and_vmm_domains(scan, valid, domains);
}

fn detect_creative_and_vmm_domains(
    scan: &RepoScan,
    valid: &BTreeSet<String>,
    domains: &mut Vec<String>,
) {
    if scan
        .exts
        .iter()
        .any(|e| matches!(e.as_str(), ".otio" | ".fcpxml" | ".vst3" | ".clap"))
        || scan.names.iter().any(|n| {
            matches!(
                n.as_str(),
                "remotion.config.ts" | "remotion.config.js" | "remotion.config.mjs"
            )
        })
    {
        push_domain(domains, valid, "media-audio-video");
    }
    if scan.exts.iter().any(|e| {
        matches!(
            e.as_str(),
            ".typ" | ".docx" | ".pptx" | ".xlsx" | ".idml" | ".ufo" | ".glyphs"
        )
    }) {
        push_domain(domains, valid, "document-typography-and-layout");
    }
    if scan.exts.iter().any(|e| {
        matches!(
            e.as_str(),
            ".step"
                | ".stp"
                | ".iges"
                | ".igs"
                | ".brep"
                | ".scad"
                | ".usd"
                | ".usda"
                | ".usdc"
                | ".3mf"
        )
    }) {
        push_domain(domains, valid, "cad-geometry-and-procedural");
    }
    if scan
        .dirs
        .iter()
        .any(|d| matches!(d.as_str(), "kvm" | "virtio" | "vmm" | "hypervisor"))
        || scan
            .names
            .iter()
            .any(|n| n == "seccomp.json" || n.ends_with(".seccomp"))
    {
        push_domain(domains, valid, "virtualization-and-sandboxing");
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use interlinked_core::json::parse_json;

    #[test]
    fn detects_scientific_and_robotics_domains_without_substring_false_positives() {
        let manifest = parse_json(
            r#"{
                "domains": [
                    {"id": "testing-architecture"},
                    {"id": "architecture-health"},
                    {"id": "scientific-and-research"},
                    {"id": "control-and-robotics"}
                ]
            }"#,
        )
        .unwrap();

        let mut sci_scan = RepoScan::default();
        sci_scan.exts.insert(".ipynb".to_string());
        sci_scan.files.push("analysis/sim.ipynb".to_string());
        let sci_domains = detect_domains(&manifest, &sci_scan, &[]);
        assert!(sci_domains.contains(&"scientific-and-research".to_string()));
        assert!(!sci_domains.contains(&"control-and-robotics".to_string()));

        let lib_scan = RepoScan {
            mentions_scientific: mentions_scientific_token("dependencies = [\"pint>=0.24\"]"),
            ..RepoScan::default()
        };
        assert!(lib_scan.mentions_scientific);
        assert!(
            detect_domains(&manifest, &lib_scan, &[])
                .contains(&"scientific-and-research".to_string())
        );

        // Word-boundary check: "pinto" or "_pint" must NOT match "pint"
        assert!(!mentions_scientific_token("pinto_bean = 1; _pint = 2"));

        let mut robo_scan = RepoScan::default();
        robo_scan.names.insert("arm_bringup.launch.py".to_string());
        robo_scan
            .files
            .push("bringup/arm_bringup.launch.py".to_string());
        let robo_domains = detect_domains(&manifest, &robo_scan, &[]);
        assert!(robo_domains.contains(&"control-and-robotics".to_string()));

        let mut urdf_scan = RepoScan::default();
        urdf_scan.exts.insert(".urdf".to_string());
        assert!(
            detect_domains(&manifest, &urdf_scan, &[])
                .contains(&"control-and-robotics".to_string())
        );
    }

    #[test]
    fn detects_packs_creative_vmm_workflows_and_rejects_dotless_suffixes() {
        let full_manifest =
            Registry::with_live_root(std::path::PathBuf::from("__nonexistent_test_registry__"))
                .manifest_json()
                .unwrap();
        let mut blood_scan = RepoScan::default();
        blood_scan.names.insert("package.blood".to_string());
        blood_scan.exts.insert(".blood".to_string());
        blood_scan.files.push("package.blood".to_string());
        blood_scan.files.push("src/main.blood".to_string());
        let blood_packs = detect_packs_from_scan(Path::new("."), &full_manifest, &blood_scan);
        assert!(blood_packs.contains(&"blood".to_string()));

        let mut kern_scan = RepoScan::default();
        kern_scan.names.insert("kbuild".to_string());
        kern_scan.names.insert("xdp_filter.bpf.c".to_string());
        kern_scan.files.push("drivers/net/Kbuild".to_string());
        let kern_domains = detect_domains(&full_manifest, &kern_scan, &[]);
        assert!(kern_domains.contains(&"kernel-and-driver-engineering".to_string()));

        let mut llvm_scan = RepoScan::default();
        llvm_scan.exts.insert(".td".to_string());
        llvm_scan.exts.insert(".mlir".to_string());
        llvm_scan.files.push("dialect/Ops.td".to_string());
        let llvm_domains = detect_domains(&full_manifest, &llvm_scan, &[]);
        assert!(llvm_domains.contains(&"compiler-and-toolchain-internals".to_string()));
        assert!(llvm_domains.contains(&"parsers-compilers-and-provers".to_string()));

        let mut metal_scan = RepoScan::default();
        metal_scan.exts.insert(".metal".to_string());
        metal_scan.names.insert("tonemap.metal".to_string());
        metal_scan.files.push("shaders/tonemap.metal".to_string());
        assert!(
            detect_packs_from_scan(Path::new("."), &full_manifest, &metal_scan)
                .contains(&"gpu-shaders".to_string())
        );
        assert!(
            detect_domains(&full_manifest, &metal_scan, &[])
                .contains(&"graphics-rendering".to_string())
        );

        let mut creative_scan = RepoScan::default();
        creative_scan.exts.insert(".otio".to_string());
        creative_scan.exts.insert(".typ".to_string());
        creative_scan.exts.insert(".step".to_string());
        creative_scan.dirs.insert("virtio".to_string());
        creative_scan.files.push("timeline/edit.otio".to_string());
        let creative_domains = detect_domains(&full_manifest, &creative_scan, &[]);
        assert!(creative_domains.contains(&"media-audio-video".to_string()));
        assert!(creative_domains.contains(&"document-typography-and-layout".to_string()));
        assert!(creative_domains.contains(&"cad-geometry-and-procedural".to_string()));
        assert!(creative_domains.contains(&"virtualization-and-sandboxing".to_string()));

        let mut wf_scan = RepoScan::default();
        wf_scan.names.insert("ci.yml".to_string());
        wf_scan.exts.insert(".yml".to_string());
        wf_scan.files.push(".github/workflows/ci.yml".to_string());
        let wf_packs =
            detect_packs_from_scan(Path::new("__nonexistent_dir__"), &full_manifest, &wf_scan);
        assert!(wf_packs.contains(&"shell-and-automation".to_string()));

        let mut dotless_scan = RepoScan::default();
        for n in ["publish", "icu", "psql"] {
            dotless_scan.names.insert(n.to_string());
            dotless_scan.files.push(format!("bin/{n}"));
        }
        let dotless_packs = detect_packs_from_scan(
            Path::new("__nonexistent_dir__"),
            &full_manifest,
            &dotless_scan,
        );
        assert!(!dotless_packs.contains(&"shell-and-automation".to_string()));
        assert!(!dotless_packs.contains(&"gpu-shaders".to_string()));
        assert!(!dotless_packs.contains(&"sql".to_string()));
    }

    #[test]
    fn scan_repo_uses_dir_entry_types_and_single_open_probe()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "interlinked_detect_scan_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("src"))?;
        fs::create_dir_all(root.join("node_modules/pkg"))?;
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"demo\"\n")?;
        fs::write(
            root.join("pyproject.toml"),
            "[project]\ndependencies = [\"scipy>=1.14\"]\n",
        )?;
        fs::write(root.join("src/lib.rs"), "pub fn demo() {}\n")?;
        fs::write(root.join("node_modules/pkg/ignored.py"), "import pint\n")?;

        let scan = scan_repo(&root);
        let _ = fs::remove_dir_all(&root);

        assert!(scan.mentions_scientific);
        assert!(scan.names.contains("cargo.toml"));
        assert!(scan.names.contains("pyproject.toml"));
        assert!(scan.exts.contains(".rs"));
        assert!(!scan.files.iter().any(|f| f.contains("node_modules")));
        Ok(())
    }

    #[test]
    fn v213_bfs_glob_kbuild_rust_and_nixpkgs_guard() -> Result<(), Box<dyn std::error::Error>> {
        assert!(!glob_match("publish", "*.sh"));
        assert!(glob_match("install.sh", "*.sh"));
        assert!(glob_match(
            ".github/workflows/ci.yml",
            ".github/workflows/*.yml"
        ));

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "interlinked_detect_v213_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("rust/kernel"))?;
        fs::write(root.join("Kbuild"), "obj-y += foo.o\n")?;
        fs::write(root.join("Makefile"), "all:\n")?;
        fs::write(root.join("rust/kernel/lib.rs"), "pub fn kernel() {}\n")?;
        fs::write(root.join("publish"), "echo hi\n")?;
        let scan = scan_repo(&root);
        let manifest = parse_json(
            r#"{"packs":[{"id":"c-cpp","detectFiles":["Kbuild","*.c","*.cpp"]},{"id":"rust","detectFiles":["Cargo.toml"]},{"id":"shell-and-automation","detectFiles":["Makefile","*.sh"]}]}"#,
        )?;
        let packs = detect_packs_from_scan(&root, &manifest, &scan);
        let _ = fs::remove_dir_all(&root);
        assert!(packs.contains(&"c-cpp".to_string()), "{packs:?}");
        assert!(packs.contains(&"rust".to_string()), "{packs:?}");

        let nix = std::env::temp_dir().join(format!(
            "interlinked_detect_nix_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(nix.join("pkgs/hello"))?;
        fs::write(nix.join("flake.nix"), "{}\n")?;
        fs::write(
            nix.join("pkgs/hello/Cargo.toml"),
            "[package]\nname=\"hello\"\n",
        )?;
        let nix_scan = scan_repo(&nix);
        let _ = fs::remove_dir_all(&nix);
        assert!(!nix_scan.files.iter().any(|f| f.starts_with("pkgs/")));
        Ok(())
    }
}
