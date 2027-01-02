//! Off-root `AGENTS.md`-only workspace storage layout.
//!
//! Enables a clean repository root where only `AGENTS.md` lives inside the repo,
//! while all agent state (`interlinked.toml`, `INDEX.md`, `rules/`, `skills/`,
//! `pm.json`, `repo_knowledge.json`, `cortex.bin`, `.receipt.json`) lives under
//! `<interlinked_home>/workspaces/<slug>/`.

use std::path::{Path, PathBuf};

use crate::sha256::sha256_hex;

const MAX_SLUG_BASENAME_LEN: usize = 24;
const SLUG_HASH_PREFIX_LEN: usize = 16;

/// Storage mode indicating whether agent workspace state lives inside the
/// repository (`.agents/`) or off-root under `<interlinked_home>/workspaces/<slug>/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentStoreMode {
    InRepo,
    OffRoot,
}

/// Canonical off-root filesystem paths for a single repository workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffRootLayout {
    pub workspace_slug: String,
    pub root_dir: PathBuf,
    pub config_toml: PathBuf,
    pub index_md: PathBuf,
    pub rules_dir: PathBuf,
    pub skills_dir: PathBuf,
    pub pm_json: PathBuf,
    pub repo_knowledge_json: PathBuf,
    pub cortex_bin: PathBuf,
    pub receipt_json: PathBuf,
}

/// Computes a deterministic, OS-independent workspace slug for `repo_root`.
///
/// Normalizes path separators (`\` -> `/`) and trims trailing `/`, sanitizes the
/// basename to lowercase ASCII `[a-z0-9-]` (defaulting to `"repo"` if empty,
/// max 24 chars), and appends `-<first 16 hex chars of sha256_hex(normalized)>`.
#[must_use]
pub fn compute_workspace_slug(repo_root: &Path) -> String {
    let raw = repo_root.to_string_lossy();
    let replaced = raw.replace('\\', "/");
    let normalized = replaced.trim_end_matches('/');

    let raw_basename = normalized.rsplit('/').next().unwrap_or("");
    let base = sanitize_slug_basename(raw_basename);

    let digest = sha256_hex(normalized.as_bytes());
    let hash_prefix = digest.get(..SLUG_HASH_PREFIX_LEN).unwrap_or(&digest);

    format!("{base}-{hash_prefix}")
}

fn sanitize_slug_basename(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SLUG_BASENAME_LEN));
    let mut prev_hyphen = false;

    for ch in raw.chars() {
        if out.len() >= MAX_SLUG_BASENAME_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_hyphen = false;
        } else if matches!(ch, '-' | '_' | ' ' | '.') && !out.is_empty() && !prev_hyphen {
            out.push('-');
            prev_hyphen = true;
        }
    }

    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "repo".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Resolves the root Interlinked home directory:
/// 1. `home_override` if `Some`
/// 2. `INTERLINKED_HOME` environment variable if non-empty
/// 3. `$HOME/.interlinked` or `%USERPROFILE%/.interlinked`
/// 4. `std::env::temp_dir().join(".interlinked")`
#[must_use]
pub fn resolve_interlinked_home(home_override: Option<&Path>) -> PathBuf {
    if let Some(dir) = home_override {
        return dir.to_path_buf();
    }
    if let Some(val) = std::env::var_os("INTERLINKED_HOME")
        && !val.is_empty()
    {
        return PathBuf::from(val);
    }
    if let Some(home) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
    {
        return PathBuf::from(home).join(".interlinked");
    }
    std::env::temp_dir().join(".interlinked")
}

/// Constructs the canonical [`OffRootLayout`] rooted at
/// `<interlinked_home>/workspaces/<slug>`.
#[must_use]
pub fn off_root_layout(repo_root: &Path, home_override: Option<&Path>) -> OffRootLayout {
    let workspace_slug = compute_workspace_slug(repo_root);
    let root_dir = resolve_interlinked_home(home_override)
        .join("workspaces")
        .join(&workspace_slug);

    OffRootLayout {
        config_toml: root_dir.join("interlinked.toml"),
        index_md: root_dir.join("INDEX.md"),
        rules_dir: root_dir.join("rules"),
        skills_dir: root_dir.join("skills"),
        pm_json: root_dir.join("pm.json"),
        repo_knowledge_json: root_dir.join("repo_knowledge.json"),
        cortex_bin: root_dir.join("cortex.bin"),
        receipt_json: root_dir.join(".receipt.json"),
        workspace_slug,
        root_dir,
    }
}

/// Resolves the active agent data directory and [`AgentStoreMode`] for `repo_root`.
///
/// Priority:
/// 1. `prefer_off_root == true` -> `(AgentStoreMode::OffRoot, layout.root_dir)`
/// 2. `repo_root.join(".agents").is_dir()` -> `(AgentStoreMode::InRepo, repo_root.join(".agents"))`
/// 3. `layout.root_dir.is_dir()` -> `(AgentStoreMode::OffRoot, layout.root_dir)`
/// 4. Default fallback -> `(AgentStoreMode::InRepo, repo_root.join(".agents"))`
#[must_use]
pub fn resolve_agent_data_dir(
    repo_root: &Path,
    prefer_off_root: bool,
    home_override: Option<&Path>,
) -> (AgentStoreMode, PathBuf) {
    let layout = off_root_layout(repo_root, home_override);
    if prefer_off_root {
        return (AgentStoreMode::OffRoot, layout.root_dir);
    }
    let in_repo = repo_root.join(".agents");
    if in_repo.is_dir() {
        return (AgentStoreMode::InRepo, in_repo);
    }
    if layout.root_dir.is_dir() {
        return (AgentStoreMode::OffRoot, layout.root_dir);
    }
    (AgentStoreMode::InRepo, in_repo)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

    struct TempTestDir {
        path: PathBuf,
    }

    impl TempTestDir {
        fn create(label: &str) -> std::io::Result<Self> {
            let seq = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path =
                std::env::temp_dir().join(format!("interlinked_off_root_{label}_{pid}_{seq}"));
            fs::create_dir_all(&path)?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn workspace_slug_is_deterministic_across_separators_and_sanitizes_basename() {
        let win = compute_workspace_slug(Path::new(r"d:\-dev\My_Repo.Name\\"));
        let posix = compute_workspace_slug(Path::new("d:/-dev/My_Repo.Name/"));
        let clean = compute_workspace_slug(Path::new("d:/-dev/My_Repo.Name"));
        assert_eq!(win, posix);
        assert_eq!(posix, clean);

        let expected_hash = &sha256_hex(b"d:/-dev/My_Repo.Name")[..16];
        assert_eq!(clean, format!("my-repo-name-{expected_hash}"));

        // Empty / punctuation-only basename falls back to "repo".
        let root_slug = compute_workspace_slug(Path::new("///"));
        assert!(root_slug.starts_with("repo-"));
        assert_eq!(root_slug.len(), "repo-".len() + 16);

        // Basename longer than 24 chars is capped at 24 chars before the hash suffix.
        let long_slug = compute_workspace_slug(Path::new(
            "/workspaces/this-is-a-very-long-repository-basename-exceeding-limit",
        ));
        let (base_part, hash_part) = long_slug.rsplit_once('-').unwrap_or(("", ""));
        assert!(!base_part.is_empty());
        assert!(base_part.len() <= MAX_SLUG_BASENAME_LEN);
        assert_eq!(hash_part.len(), SLUG_HASH_PREFIX_LEN);
        assert!(
            long_slug
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        );
    }

    #[test]
    fn off_root_layout_builds_all_canonical_paths() -> std::io::Result<()> {
        let home = TempTestDir::create("layout")?;
        let repo = Path::new("/projects/AlphaRepo");
        let layout = off_root_layout(repo, Some(home.path()));

        let expected_slug = compute_workspace_slug(repo);
        let expected_root = home.path().join("workspaces").join(&expected_slug);
        assert_eq!(layout.workspace_slug, expected_slug);
        assert_eq!(layout.root_dir, expected_root);
        assert_eq!(layout.config_toml, expected_root.join("interlinked.toml"));
        assert_eq!(layout.index_md, expected_root.join("INDEX.md"));
        assert_eq!(layout.rules_dir, expected_root.join("rules"));
        assert_eq!(layout.skills_dir, expected_root.join("skills"));
        assert_eq!(layout.pm_json, expected_root.join("pm.json"));
        assert_eq!(
            layout.repo_knowledge_json,
            expected_root.join("repo_knowledge.json")
        );
        assert_eq!(layout.cortex_bin, expected_root.join("cortex.bin"));
        assert_eq!(layout.receipt_json, expected_root.join(".receipt.json"));
        Ok(())
    }

    #[test]
    fn resolve_agent_data_dir_handles_prefer_off_root_autodetect_and_fallback()
    -> std::io::Result<()> {
        let sandbox = TempTestDir::create("resolve")?;
        let home_dir = sandbox.path().join("home");
        let repo_dir = sandbox.path().join("sample_repo");
        fs::create_dir_all(&home_dir)?;
        fs::create_dir_all(&repo_dir)?;

        let expected_layout = off_root_layout(&repo_dir, Some(&home_dir));

        // 1. Neither .agents/ nor off-root exists: default fallback is InRepo.
        let (mode, dir) = resolve_agent_data_dir(&repo_dir, false, Some(&home_dir));
        assert_eq!(mode, AgentStoreMode::InRepo);
        assert_eq!(dir, repo_dir.join(".agents"));

        // 2. Explicit prefer_off_root selects OffRoot even before directory exists.
        let (mode_pref, dir_pref) = resolve_agent_data_dir(&repo_dir, true, Some(&home_dir));
        assert_eq!(mode_pref, AgentStoreMode::OffRoot);
        assert_eq!(dir_pref, expected_layout.root_dir);

        // 3. When off-root dir exists and .agents/ is absent, auto-detects OffRoot.
        fs::create_dir_all(&expected_layout.root_dir)?;
        let (mode_auto, dir_auto) = resolve_agent_data_dir(&repo_dir, false, Some(&home_dir));
        assert_eq!(mode_auto, AgentStoreMode::OffRoot);
        assert_eq!(dir_auto, expected_layout.root_dir);

        // 4. When .agents/ exists and prefer_off_root is false, InRepo takes precedence.
        fs::create_dir_all(repo_dir.join(".agents"))?;
        let (mode_in_repo, dir_in_repo) = resolve_agent_data_dir(&repo_dir, false, Some(&home_dir));
        assert_eq!(mode_in_repo, AgentStoreMode::InRepo);
        assert_eq!(dir_in_repo, repo_dir.join(".agents"));

        // 5. Even with .agents/ present, prefer_off_root forces OffRoot.
        let (mode_forced, dir_forced) = resolve_agent_data_dir(&repo_dir, true, Some(&home_dir));
        assert_eq!(mode_forced, AgentStoreMode::OffRoot);
        assert_eq!(dir_forced, expected_layout.root_dir);

        Ok(())
    }
}
