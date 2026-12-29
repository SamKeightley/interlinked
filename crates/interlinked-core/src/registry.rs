//! Compiled-in + live `~/.interlinked/registry/` pack & template registry.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::CoreError;
use crate::json::{JsonValue, parse_json};
use crate::util::{atomic_write_lf, canonicalize_confined, interlinked_home};

include!(concat!(env!("OUT_DIR"), "/embedded_assets.rs"));

const EXTRA_KIT_ASSETS: &[&str] = &[
    "pack.schema.json",
    "defaults.example.json",
    "docs/frontier-theories.md",
    "evals/tasks.json",
];

#[derive(Debug, Clone)]
pub struct Registry {
    live_root: PathBuf,
}

impl Registry {
    pub fn open_default() -> Self {
        Self {
            live_root: interlinked_home().join("registry"),
        }
    }

    pub fn with_live_root(live_root: PathBuf) -> Self {
        Self { live_root }
    }

    pub fn live_root(&self) -> &Path {
        &self.live_root
    }

    /// Reads a registry file (e.g. `manifest.json` or `templates/stacks/rust/rules/rust.md`).
    /// Prefers live `~/.interlinked/registry/` when present; falls back to compiled-in assets.
    pub fn get_file(&self, rel_posix: &str) -> Option<String> {
        let clean = rel_posix.trim_start_matches("./").replace('\\', "/");
        if self.live_root.is_dir()
            && let Ok(p) = canonicalize_confined(&self.live_root, Path::new(&clean))
            && p.is_file()
            && let Ok(text) = fs::read_to_string(p)
        {
            return Some(text);
        }
        EMBEDDED_FILES
            .binary_search_by_key(&clean.as_str(), |(k, _)| *k)
            .ok()
            .and_then(|idx| EMBEDDED_FILES.get(idx))
            .map(|(_, content)| (*content).to_string())
    }

    pub fn list_embedded_paths(&self) -> Vec<&'static str> {
        EMBEDDED_FILES.iter().map(|(k, _)| *k).collect()
    }

    pub fn manifest_json(&self) -> Result<JsonValue, CoreError> {
        let raw = self
            .get_file("manifest.json")
            .ok_or_else(|| CoreError::NotFound("manifest.json".to_string()))?;
        parse_json(&raw)
    }

    pub fn manifest_version(&self) -> String {
        self.manifest_json()
            .ok()
            .and_then(|v| {
                v.get("version")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| crate::VERSION.to_string())
    }

    pub fn list_catalog_ids(&self, section: &str) -> Vec<String> {
        let Ok(manifest) = self.manifest_json() else {
            return Vec::new();
        };
        manifest
            .get(section)
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        item.get("id")
                            .and_then(JsonValue::as_str)
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Syncs `manifest.json`, schema/docs/eval top-level assets, and `templates/` from a local
    /// `interlinked` repository checkout into `~/.interlinked/registry/` so all repos pick up
    /// live edits with 0s recompile.
    pub fn sync_from_local_kit(&self, kit_root: &Path) -> Result<usize, CoreError> {
        let mut files: BTreeMap<String, String> = BTreeMap::new();
        let manifest_path = kit_root.join("manifest.json");
        if !manifest_path.is_file() {
            return Err(CoreError::NotFound(format!(
                "manifest.json not found in {}",
                kit_root.display()
            )));
        }
        files.insert(
            "manifest.json".to_string(),
            fs::read_to_string(&manifest_path)?,
        );
        for extra_rel in EXTRA_KIT_ASSETS {
            let candidate = kit_root.join(extra_rel);
            if candidate.is_file() {
                files.insert((*extra_rel).to_string(), fs::read_to_string(&candidate)?);
            }
        }
        let tpl_dir = kit_root.join("templates");
        if tpl_dir.is_dir() {
            collect_kit_text_files(kit_root, &tpl_dir, &mut files)?;
        }

        if self.live_root.is_dir() {
            let _ = fs::remove_dir_all(&self.live_root);
        }
        fs::create_dir_all(&self.live_root)?;
        let mut written = 0usize;
        for (rel, content) in &files {
            let dest = self.live_root.join(rel);
            atomic_write_lf(&dest, content)?;
            written += 1;
        }
        Ok(written)
    }
}

fn collect_kit_text_files(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, String>,
) -> Result<(), CoreError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_kit_text_files(root, &path, out)?;
        } else if path.is_file() {
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            if let Ok(text) = fs::read_to_string(&path) {
                out.insert(rel_posix, text);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_manifest_and_official_packs_strictly_lf_normalized() {
        let reg = Registry::with_live_root(PathBuf::from("/nonexistent-interlinked-live-root"));
        assert!(reg.get_file("manifest.json").is_some());
        assert!(reg.get_file("pack.schema.json").is_some());
        assert!(reg.get_file("defaults.example.json").is_some());
        assert!(reg.get_file("docs/frontier-theories.md").is_some());
        assert!(reg.get_file("evals/tasks.json").is_some());
        assert!(reg.get_file("templates/core/AGENTS.md").is_some());
        assert!(
            reg.get_file("templates/stacks/rust/rules/rust.md")
                .is_some()
        );
        assert!(reg.list_catalog_ids("packs").contains(&"rust".to_string()));
        assert!(
            reg.list_catalog_ids("domains")
                .contains(&"testing-architecture".to_string())
        );

        for (rel, content) in EMBEDDED_FILES {
            assert!(
                !content.contains('\r'),
                "embedded asset {rel} contains CR byte"
            );
        }
    }

    #[test]
    fn sync_from_local_kit_copies_extra_top_level_assets() {
        let base =
            std::env::temp_dir().join(format!("interlinked-core-reg-sync-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let kit = base.join("kit");
        let live = base.join("live");
        fs::create_dir_all(kit.join("docs")).unwrap();
        fs::create_dir_all(kit.join("evals")).unwrap();
        fs::create_dir_all(kit.join("templates/core")).unwrap();

        fs::write(kit.join("manifest.json"), "{\"version\":\"21.1.0\"}\r\n").unwrap();
        fs::write(kit.join("pack.schema.json"), "{\"type\":\"object\"}\r\n").unwrap();
        fs::write(kit.join("defaults.example.json"), "{}\r\n").unwrap();
        fs::write(kit.join("docs/frontier-theories.md"), "# Theories\r\n").unwrap();
        fs::write(kit.join("evals/tasks.json"), "[]\r\n").unwrap();
        fs::write(kit.join("templates/core/AGENTS.md"), "# Hub\r\n").unwrap();

        let reg = Registry::with_live_root(live);
        let count = reg.sync_from_local_kit(&kit).unwrap();
        assert_eq!(count, 6);
        assert_eq!(
            reg.get_file("docs/frontier-theories.md").as_deref(),
            Some("# Theories\n")
        );
        assert_eq!(reg.get_file("evals/tasks.json").as_deref(), Some("[]\n"));
        assert_eq!(
            reg.get_file("pack.schema.json").as_deref(),
            Some("{\"type\":\"object\"}\n")
        );
        assert_eq!(
            reg.get_file("defaults.example.json").as_deref(),
            Some("{}\n")
        );

        let _ = fs::remove_dir_all(&base);
    }
}
