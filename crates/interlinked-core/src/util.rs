//! Path confinement, atomic LF file writes, global home discovery, and UTC timestamps.

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::CoreError;

pub fn home_dir() -> Option<PathBuf> {
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        return Some(PathBuf::from(home));
    }
    if let Ok(profile) = env::var("USERPROFILE")
        && !profile.trim().is_empty()
    {
        return Some(PathBuf::from(profile));
    }
    None
}

pub fn interlinked_home() -> PathBuf {
    if let Ok(custom) = env::var("INTERLINKED_HOME")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".interlinked")
}

/// Resolves `rel` strictly inside `root`, rejecting `..`, absolute escapes, and symlink escapes.
pub fn canonicalize_confined(root: &Path, rel: &Path) -> Result<PathBuf, CoreError> {
    if rel.is_absolute() {
        return Err(CoreError::PathEscape(format!(
            "absolute path not allowed: {}",
            rel.display()
        )));
    }
    for comp in rel.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(CoreError::PathEscape(format!(
                "path traversal not allowed: {}",
                rel.display()
            )));
        }
    }
    let canon_root = root.canonicalize()?;
    let joined = canon_root.join(rel);
    if joined.exists() {
        let canon_target = joined.canonicalize()?;
        if !canon_target.starts_with(&canon_root) {
            return Err(CoreError::PathEscape(format!(
                "symlink escape outside root: {}",
                rel.display()
            )));
        }
        return Ok(canon_target);
    }
    // Verify nearest existing ancestor does not escape `canon_root` via symlink.
    let mut probe = joined.parent();
    while let Some(ancestor) = probe {
        if ancestor.exists() {
            let canon_anc = ancestor.canonicalize()?;
            if !canon_anc.starts_with(&canon_root) {
                return Err(CoreError::PathEscape(format!(
                    "symlink ancestor escape outside root: {}",
                    rel.display()
                )));
            }
            break;
        }
        probe = ancestor.parent();
    }
    Ok(joined)
}

pub fn atomic_write_lf(path: &Path, content: &str) -> Result<(), CoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let normalized = content.replace("\r\n", "\n");
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".{}.{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("interlinked"),
        pid,
        nanos
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, normalized.as_bytes())?;
    if fs::rename(&tmp_path, path).is_err() {
        // Windows fallback when destination already exists
        let _ = fs::remove_file(path);
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::Io(err));
        }
    }
    Ok(())
}

/// Ensures `rel_entry` is ignored via `.git/info/exclude` if `.gitignore` does not already list it.
pub fn ensure_git_exclude(repo_root: &Path, rel_entry: &str) {
    let gitignore = repo_root.join(".gitignore");
    if let Ok(text) = fs::read_to_string(&gitignore)
        && text.lines().any(|l| l.trim() == rel_entry)
    {
        return;
    }
    let git_dir = repo_root.join(".git");
    if !git_dir.is_dir() {
        return;
    }
    let exclude = git_dir.join("info").join("exclude");
    let current = fs::read_to_string(&exclude).unwrap_or_default();
    if current.lines().any(|l| l.trim() == rel_entry) {
        return;
    }
    let mut updated = current;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(rel_entry);
    updated.push('\n');
    let _ = atomic_write_lf(&exclude, &updated);
}

/// Pure-std UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) using Howard Hinnant's civil algorithm.
pub fn utc_now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_utc(secs)
}

pub fn format_unix_utc(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_utc_epochs() {
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(1_704_067_200), "2024-01-01T00:00:00Z");
    }

    #[test]
    fn blocks_parent_dir_traversal() {
        let cwd = env::current_dir().unwrap();
        assert!(canonicalize_confined(&cwd, Path::new("../outside")).is_err());
    }
}
