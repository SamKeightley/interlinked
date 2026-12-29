#![forbid(unsafe_code)]
//! Fast `< 10 ms` dogfood parity checker and synchronizer (`interlinked sync --self [--check]`).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::json::JsonValue;
use interlinked_core::util::{atomic_write_lf, normalize_lf};

use super::fail_err;

const MAINTAIN_CATALOG_MARKER: &str = "./skills/maintain-catalog/SKILL.md";
const DEFAULT_MAINTAIN_CATALOG_ROW: &str = "| [`maintain-catalog`](./skills/maintain-catalog/SKILL.md) | Mode B only: edit this boilerplate catalog, packs, skills, and manifest. |";
const PACKS_SECTION_HEADER: &str = "\n## Installed Stack & Domain Packs";

pub(super) fn run_self_sync_check(kit_root: &Path, as_json: bool) -> i32 {
    match check_self_dogfood_parity(kit_root) {
        Ok((checked, drift)) => {
            let ok = drift.is_empty();
            if as_json {
                let json = build_check_json(kit_root, ok, checked, &drift);
                println!("{}", json.to_pretty_string().trim_end());
            } else if ok {
                println!("sync --self --check: PASS");
            } else {
                println!("sync --self --check: FAIL ({} drift item(s))", drift.len());
                for item in &drift {
                    println!("  - {item}");
                }
            }
            if ok { 0 } else { 1 }
        }
        Err(msg) => emit_sync_error(&msg, as_json),
    }
}

pub(super) fn run_self_sync_apply(kit_root: &Path, as_json: bool) -> i32 {
    match sync_self_dogfood(kit_root) {
        Ok(synced) => {
            let dest = kit_root.join(".agents");
            if as_json {
                let mut root = BTreeMap::new();
                root.insert("ok".to_string(), JsonValue::Bool(true));
                root.insert("mode".to_string(), JsonValue::Str("self".to_string()));
                root.insert(
                    "syncedFiles".to_string(),
                    JsonValue::Int(i64::try_from(synced).unwrap_or(i64::MAX)),
                );
                root.insert(
                    "target".to_string(),
                    JsonValue::Str(dest.to_string_lossy().replace('\\', "/")),
                );
                println!("{}", JsonValue::Object(root).to_compact_string());
            } else {
                println!("Synced {synced} dogfood file(s) into {}", dest.display());
            }
            0
        }
        Err(msg) => emit_sync_error(&msg, as_json),
    }
}

fn emit_sync_error(msg: &str, as_json: bool) -> i32 {
    if as_json {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(false));
        root.insert("error".to_string(), JsonValue::Str(msg.to_string()));
        println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
        1
    } else {
        fail_err(msg)
    }
}

fn build_check_json(kit_root: &Path, ok: bool, checked: usize, drift: &[String]) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(ok));
    root.insert("mode".to_string(), JsonValue::Str("self-check".to_string()));
    root.insert(
        "target".to_string(),
        JsonValue::Str(kit_root.to_string_lossy().replace('\\', "/")),
    );
    root.insert(
        "checkedFiles".to_string(),
        JsonValue::Int(i64::try_from(checked).unwrap_or(i64::MAX)),
    );
    root.insert(
        "drift".to_string(),
        JsonValue::Array(drift.iter().cloned().map(JsonValue::Str).collect()),
    );
    JsonValue::Object(root)
}

/// Verifies byte-exact LF parity between `<root>/templates/core/.agents/{rules,skills,hooks.json,INDEX.md}`
/// and `<root>/.agents/` without writing to disk.
pub(crate) fn check_self_dogfood_parity(kit_root: &Path) -> Result<(usize, Vec<String>), String> {
    let tpl_agents = kit_root.join("templates/core/.agents");
    if !tpl_agents.is_dir() {
        return Err(format!(
            "templates/core/.agents not found in {}",
            kit_root.display()
        ));
    }
    let dog_agents = kit_root.join(".agents");
    let mut checked = 0usize;
    let mut drift = Vec::new();

    check_subdir_parity(
        &tpl_agents,
        &dog_agents,
        "rules",
        false,
        &mut checked,
        &mut drift,
    );
    check_subdir_parity(
        &tpl_agents,
        &dog_agents,
        "skills",
        true,
        &mut checked,
        &mut drift,
    );
    check_single_file_parity(
        &tpl_agents.join("hooks.json"),
        &dog_agents.join("hooks.json"),
        "hooks.json",
        &mut checked,
        &mut drift,
    );
    check_index_file_parity(
        kit_root,
        &tpl_agents.join("INDEX.md"),
        &dog_agents.join("INDEX.md"),
        &mut checked,
        &mut drift,
    );

    Ok((checked, drift))
}

/// Copies `templates/core/.agents/{rules,skills,hooks.json,INDEX.md}` (normalized LF) into `<root>/.agents/`.
pub(crate) fn sync_self_dogfood(kit_root: &Path) -> Result<usize, String> {
    let tpl_agents = kit_root.join("templates/core/.agents");
    if !tpl_agents.is_dir() {
        return Err(format!(
            "templates/core/.agents not found in {}",
            kit_root.display()
        ));
    }
    let dog_agents = kit_root.join(".agents");
    let mut written = 0usize;

    for sub in ["rules", "skills"] {
        written += sync_subdir(&tpl_agents.join(sub), &dog_agents.join(sub))?;
    }

    let tpl_hooks = tpl_agents.join("hooks.json");
    let hooks_raw = fs::read_to_string(&tpl_hooks)
        .map_err(|e| format!("failed reading templates/core/.agents/hooks.json: {e}"))?;
    atomic_write_lf(&dog_agents.join("hooks.json"), &hooks_raw).map_err(|e| e.to_string())?;
    written += 1;

    let tpl_index = tpl_agents.join("INDEX.md");
    let index_raw = fs::read_to_string(&tpl_index)
        .map_err(|e| format!("failed reading templates/core/.agents/INDEX.md: {e}"))?;
    let dst_index = dog_agents.join("INDEX.md");
    let existing_dog = fs::read_to_string(&dst_index).ok();
    let merged_index = build_synced_index_content(kit_root, &index_raw, existing_dog.as_deref());
    atomic_write_lf(&dst_index, &merged_index).map_err(|e| e.to_string())?;
    written += 1;

    Ok(written)
}

fn sync_subdir(src_dir: &Path, dst_dir: &Path) -> Result<usize, String> {
    if !src_dir.is_dir() {
        return Err(format!("missing template directory {}", src_dir.display()));
    }
    let mut files = Vec::new();
    collect_files_sorted(src_dir, &mut files);
    let mut written = 0usize;
    for src_path in &files {
        let Ok(rel) = src_path.strip_prefix(src_dir) else {
            continue;
        };
        let content = fs::read_to_string(src_path)
            .map_err(|e| format!("failed reading {}: {e}", src_path.display()))?;
        atomic_write_lf(&dst_dir.join(rel), &content).map_err(|e| e.to_string())?;
        written += 1;
    }
    Ok(written)
}

fn check_subdir_parity(
    tpl_agents: &Path,
    dog_agents: &Path,
    sub: &str,
    allow_maintain_catalog: bool,
    checked: &mut usize,
    drift: &mut Vec<String>,
) {
    let src_dir = tpl_agents.join(sub);
    let dst_dir = dog_agents.join(sub);
    if !src_dir.is_dir() {
        drift.push(format!(
            "missing template directory: templates/core/.agents/{sub}"
        ));
        return;
    }
    let mut tpl_files = Vec::new();
    collect_files_sorted(&src_dir, &mut tpl_files);
    let mut expected_rels = BTreeSet::new();

    for src_path in &tpl_files {
        let Ok(rel) = src_path.strip_prefix(&src_dir) else {
            continue;
        };
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        let label = format!("{sub}/{rel_posix}");
        expected_rels.insert(rel_posix);
        check_single_file_parity(src_path, &dst_dir.join(rel), &label, checked, drift);
    }
    check_unexpected_dogfood_files(&dst_dir, sub, allow_maintain_catalog, &expected_rels, drift);
}

fn check_unexpected_dogfood_files(
    dst_dir: &Path,
    sub: &str,
    allow_maintain_catalog: bool,
    expected_rels: &BTreeSet<String>,
    drift: &mut Vec<String>,
) {
    if !dst_dir.is_dir() {
        return;
    }
    let mut dst_files = Vec::new();
    collect_files_sorted(dst_dir, &mut dst_files);
    for dst_path in &dst_files {
        let Ok(rel) = dst_path.strip_prefix(dst_dir) else {
            continue;
        };
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        if is_ignored_ephemeral(&rel_posix) {
            continue;
        }
        if allow_maintain_catalog && is_maintain_catalog_rel(&rel_posix) {
            continue;
        }
        if !expected_rels.contains(&rel_posix) {
            drift.push(format!("unexpected extra file: .agents/{sub}/{rel_posix}"));
        }
    }
}

fn is_maintain_catalog_rel(rel_posix: &str) -> bool {
    rel_posix == "maintain-catalog/SKILL.md" || rel_posix.starts_with("maintain-catalog/")
}

fn is_ignored_ephemeral(rel_posix: &str) -> bool {
    let base = rel_posix.rsplit('/').next().unwrap_or(rel_posix);
    matches!(base, ".DS_Store" | "Thumbs.db" | "desktop.ini")
        || (base.starts_with('.') && base.ends_with(".tmp"))
}

fn check_single_file_parity(
    src_path: &Path,
    dst_path: &Path,
    rel_label: &str,
    checked: &mut usize,
    drift: &mut Vec<String>,
) {
    *checked += 1;
    let Ok(src_bytes) = fs::read(src_path) else {
        drift.push(format!(
            "unreadable template: templates/core/.agents/{rel_label}"
        ));
        return;
    };
    if !dst_path.is_file() {
        drift.push(format!("missing file: .agents/{rel_label}"));
        return;
    }
    let Ok(dst_bytes) = fs::read(dst_path) else {
        drift.push(format!("unreadable file: .agents/{rel_label}"));
        return;
    };
    if dst_bytes.contains(&b'\r') {
        drift.push(format!("CRLF line-ending drift: .agents/{rel_label}"));
        return;
    }
    let expected = normalize_lf_bytes(&src_bytes);
    if dst_bytes.as_slice() != expected.as_ref() {
        drift.push(format!(
            "content drift: templates/core/.agents/{rel_label} != .agents/{rel_label}"
        ));
    }
}

fn normalize_lf_bytes(bytes: &[u8]) -> Cow<'_, [u8]> {
    if !bytes.contains(&b'\r') {
        return Cow::Borrowed(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push(b'\n');
            if bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
            } else {
                i += 1;
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Cow::Owned(out)
}

fn check_index_file_parity(
    kit_root: &Path,
    src_index: &Path,
    dst_index: &Path,
    checked: &mut usize,
    drift: &mut Vec<String>,
) {
    *checked += 1;
    let Ok(src_raw) = fs::read_to_string(src_index) else {
        drift.push("missing template: templates/core/.agents/INDEX.md".to_string());
        return;
    };
    if !dst_index.is_file() {
        drift.push("missing file: .agents/INDEX.md".to_string());
        return;
    }
    let Ok(dst_raw) = fs::read_to_string(dst_index) else {
        drift.push("unreadable file: .agents/INDEX.md".to_string());
        return;
    };
    if dst_raw.contains('\r') {
        drift.push("CRLF line-ending drift: .agents/INDEX.md".to_string());
        return;
    }
    let tpl_lf = normalize_lf(&src_raw);
    if dst_raw == tpl_lf {
        return;
    }
    let has_maintain = kit_root
        .join(".agents/skills/maintain-catalog/SKILL.md")
        .is_file();
    if has_maintain && strip_maintain_catalog_line(&dst_raw) == tpl_lf {
        return;
    }
    drift.push("content drift: templates/core/.agents/INDEX.md != .agents/INDEX.md".to_string());
}

fn strip_maintain_catalog_line(lf_text: &str) -> String {
    let mut out = String::with_capacity(lf_text.len());
    for chunk in lf_text.split_inclusive('\n') {
        if !chunk.contains(MAINTAIN_CATALOG_MARKER) {
            out.push_str(chunk);
        }
    }
    out
}

fn build_synced_index_content(
    kit_root: &Path,
    tpl_index_raw: &str,
    existing_dog_index: Option<&str>,
) -> String {
    let tpl_lf = normalize_lf(tpl_index_raw);
    let has_maintain = kit_root
        .join(".agents/skills/maintain-catalog/SKILL.md")
        .is_file();
    if !has_maintain || tpl_lf.contains(MAINTAIN_CATALOG_MARKER) {
        return tpl_lf;
    }
    let row = existing_dog_index
        .and_then(|dog| {
            dog.lines()
                .find(|ln| ln.contains(MAINTAIN_CATALOG_MARKER))
                .map(str::trim_end)
        })
        .unwrap_or(DEFAULT_MAINTAIN_CATALOG_ROW);

    if let Some(pos) = tpl_lf.find(PACKS_SECTION_HEADER) {
        let mut merged = String::with_capacity(tpl_lf.len() + row.len() + 2);
        merged.push_str(&tpl_lf[..pos]);
        if !merged.ends_with('\n') {
            merged.push('\n');
        }
        merged.push_str(row);
        merged.push('\n');
        merged.push_str(&tpl_lf[pos..]);
        return merged;
    }
    tpl_lf
}

fn collect_files_sorted(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            visit_sync_dir_entry(&entry, &mut stack, out);
        }
    }
    out.sort();
}

fn visit_sync_dir_entry(entry: &fs::DirEntry, stack: &mut Vec<PathBuf>, out: &mut Vec<PathBuf>) {
    let Ok(ft) = entry.file_type() else {
        return;
    };
    if ft.is_symlink() {
        return;
    }
    let p = entry.path();
    if ft.is_dir() {
        stack.push(p);
    } else if ft.is_file() {
        out.push(p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::dispatch;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn temp_kit_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-sync-self-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seed_clean_temp_kit(root: &Path) {
        for base in [root.join("templates/core/.agents"), root.join(".agents")] {
            fs::create_dir_all(base.join("rules")).unwrap();
            fs::create_dir_all(base.join("skills/orient-codebase")).unwrap();
            fs::write(base.join("rules/engineering.md"), "# Engineering\nclean\n").unwrap();
            fs::write(
                base.join("skills/orient-codebase/SKILL.md"),
                "---\nname: orient-codebase\ndescription: Orient.\n---\n",
            )
            .unwrap();
            fs::write(base.join("hooks.json"), "{\n  \"hooks\": []\n}\n").unwrap();
            fs::write(
                base.join("INDEX.md"),
                "# Index\n\n## Installed Stack & Domain Packs\n",
            )
            .unwrap();
        }
    }

    #[test]
    fn sync_self_check_passes_on_clean_kit_and_detects_then_heals_drift() {
        let dir = temp_kit_dir("clean-and-drift");
        seed_clean_temp_kit(&dir);
        let t = dir.to_string_lossy().to_string();

        // 1. Clean temp kit exits 0
        assert_eq!(
            dispatch(&s(&["sync", "--self", "--check", "--target", &t])),
            0
        );
        assert_eq!(
            dispatch(&s(&["sync", "--self", "--check", "--target", &t, "--json"])),
            0
        );

        // 2. Introduce content drift + CRLF drift -> exits 1 without mutating disk
        fs::write(
            dir.join(".agents/rules/engineering.md"),
            "# Engineering\ndrifted\n",
        )
        .unwrap();
        fs::write(
            dir.join(".agents/hooks.json"),
            "{\r\n  \"hooks\": []\r\n}\r\n",
        )
        .unwrap();

        let (_, drift) = check_self_dogfood_parity(&dir).unwrap();
        assert_eq!(drift.len(), 2);
        assert_eq!(
            dispatch(&s(&["sync", "--self", "--check", "--target", &t])),
            1
        );

        // 3. `sync --self` heals .agents/ with strict LF -> subsequent `--check` exits 0
        assert_eq!(dispatch(&s(&["sync", "--self", "--target", &t])), 0);
        assert_eq!(
            dispatch(&s(&["sync", "--self", "--check", "--target", &t])),
            0
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_self_check_passes_on_live_workspace_repository() {
        let ws_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        if !ws_root.join("templates/core/.agents/INDEX.md").is_file() {
            return;
        }
        let (checked, drift) = check_self_dogfood_parity(&ws_root).unwrap();
        assert!(checked >= 20);
        assert!(drift.is_empty(), "unexpected workspace drift: {drift:?}");
    }
}
