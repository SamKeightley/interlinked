//! 4-mode [`WorkspaceOpener`] supporting Pure `.git` external sidecars (`0` foreign files
//! written inside `.git/`), Symbiotic `.git/drongo/`, Bare `.git`/`.drongo` with journaled
//! atomic Bare <-> Worktree conversion, and Standalone `.drongo/` workspaces.

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use interlinked_core::util::acquire_advisory_lock;
use interlinked_crypto::blake3_hash;

use crate::FsError;
use crate::atomic::{atomic_write_preserving_cache, sync_parent_directory};

const CONVERT_LOCK_NAME: &str = ".drongo-convert.lock";
const CONVERT_JOURNAL_NAME: &str = ".drongo-convert.journal";

/// Canonical 4-mode Drongo workspace operating mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceMode {
    /// Mode 1: Standard `.git` worktree or linked worktree backed by an external Drongo sidecar
    /// (writes **zero** foreign files inside `.git/`).
    PureGitSidecar {
        worktree: PathBuf,
        git_common_dir: PathBuf,
        external_sidecar_dir: PathBuf,
    },
    /// Mode 2: Colocated `.git` + `.git/drongo/` symbiotic workspace.
    SymbioticGitDrongo {
        worktree: PathBuf,
        git_common_dir: PathBuf,
        drongo_dir: PathBuf,
    },
    /// Mode 3: Bare `.git` (`core.bare = true`) or bare `.drongo` graph-only repository.
    BareGraphOnly {
        repo_dir: PathBuf,
        is_drongo_native: bool,
    },
    /// Mode 4: Pure standalone `.drongo/` workspace without `.git`.
    StandaloneDrongo {
        worktree: PathBuf,
        drongo_dir: PathBuf,
    },
}

/// Discovered workspace descriptor returned by [`WorkspaceOpener::discover`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredWorkspace {
    /// Canonical primary root (`worktree` for checked-out modes, `repo_dir` for `BareGraphOnly`).
    pub root: PathBuf,
    /// Worktree-local Git directory (`.git` or `.git/worktrees/<name>`), if Git-backed.
    pub git_dir: Option<PathBuf>,
    /// Active 4-mode workspace classification.
    pub mode: WorkspaceMode,
}

impl DiscoveredWorkspace {
    /// Returns the checked-out worktree directory, or `None` for [`WorkspaceMode::BareGraphOnly`].
    #[must_use]
    pub fn worktree(&self) -> Option<&Path> {
        match &self.mode {
            WorkspaceMode::PureGitSidecar { worktree, .. }
            | WorkspaceMode::SymbioticGitDrongo { worktree, .. }
            | WorkspaceMode::StandaloneDrongo { worktree, .. } => Some(worktree.as_path()),
            WorkspaceMode::BareGraphOnly { .. } => None,
        }
    }

    /// Returns the directory where Drongo CAS / `OpLog` / Layer state lives for this workspace.
    #[must_use]
    pub fn effective_drongo_dir(&self) -> &Path {
        match &self.mode {
            WorkspaceMode::PureGitSidecar {
                external_sidecar_dir,
                ..
            } => external_sidecar_dir.as_path(),
            WorkspaceMode::SymbioticGitDrongo { drongo_dir, .. }
            | WorkspaceMode::StandaloneDrongo { drongo_dir, .. } => drongo_dir.as_path(),
            WorkspaceMode::BareGraphOnly { repo_dir, .. } => repo_dir.as_path(),
        }
    }
}

/// Zero-dependency 4-mode workspace discoverer, path confiner, and Bare <-> Worktree converter.
pub struct WorkspaceOpener;

impl WorkspaceOpener {
    /// Discovers the enclosing workspace starting at `path` and walking upward.
    ///
    /// Resolves `.git` gitfiles (`gitdir:` + `commondir`), rejects `.git`/`.drongo` symlink
    /// spoofing, and leaves `.git/` 100% untouched in [`WorkspaceMode::PureGitSidecar`].
    pub fn discover(path: &Path) -> Result<DiscoveredWorkspace, FsError> {
        Self::discover_with_sidecar_base(path, None)
    }

    /// Discovers the enclosing workspace using an optional override `sidecar_base` directory
    /// for [`WorkspaceMode::PureGitSidecar`] external storage.
    pub fn discover_with_sidecar_base(
        path: &Path,
        sidecar_base: Option<&Path>,
    ) -> Result<DiscoveredWorkspace, FsError> {
        if !path.exists() {
            return Err(FsError::NotFound(path.display().to_string()));
        }
        let start_dir = if path.is_file() {
            path.parent().unwrap_or(path)
        } else {
            path
        };
        let canon_start = fs::canonicalize(start_dir)?;

        let mut cursor: Option<&Path> = Some(canon_start.as_path());
        while let Some(dir) = cursor {
            recover_journal_if_present(dir)?;
            if let Some(ws) = probe_directory(dir, sidecar_base)? {
                return Ok(ws);
            }
            cursor = dir.parent();
        }

        Err(FsError::NotFound(format!(
            "no .git, .drongo, or bare repository found at or above {}",
            canon_start.display()
        )))
    }

    /// Resolves a relative path `rel` strictly inside `root`, rejecting `..`, absolute prefixes,
    /// and any intermediate symlink or reparse-point component inside `root`.
    pub fn confine_path(root: &Path, rel: &Path) -> Result<PathBuf, FsError> {
        if rel.is_absolute() {
            return Err(FsError::PathEscape(format!(
                "absolute path rejected: {}",
                rel.display()
            )));
        }
        let canon_root = fs::canonicalize(root)?;
        let mut acc = canon_root.clone();
        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    acc.push(seg);
                    if let Ok(meta) = fs::symlink_metadata(&acc)
                        && meta.file_type().is_symlink()
                    {
                        return Err(FsError::PathEscape(format!(
                            "symlink/reparse traversal rejected inside workspace: {}",
                            rel.display()
                        )));
                    }
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(FsError::PathEscape(format!(
                        "parent/prefix traversal rejected: {}",
                        rel.display()
                    )));
                }
            }
        }
        if !acc.starts_with(&canon_root) {
            return Err(FsError::PathEscape(format!(
                "path escaped workspace root: {}",
                rel.display()
            )));
        }
        Ok(acc)
    }

    /// Atomically converts a repository between [`WorkspaceMode::BareGraphOnly`] (`to_bare = true`)
    /// and checked-out worktree layout (`to_bare = false`) under a cross-process advisory lock
    /// and crash-recovery journal.
    pub fn convert_bare_worktree(
        repo_or_worktree: &Path,
        to_bare: bool,
    ) -> Result<DiscoveredWorkspace, FsError> {
        convert_bare_worktree(repo_or_worktree, to_bare)
    }
}

/// Atomically converts `repo_or_worktree` between bare (`to_bare = true`) and checked-out
/// worktree (`to_bare = false`) layouts with an advisory lock and crash-recovery journal.
pub fn convert_bare_worktree(
    repo_or_worktree: &Path,
    to_bare: bool,
) -> Result<DiscoveredWorkspace, FsError> {
    let discovered = WorkspaceOpener::discover(repo_or_worktree)?;
    let root = &discovered.root;
    let lock_parent = root.parent().unwrap_or(root.as_path());
    let root_name = root.file_name().and_then(|n| n.to_str()).unwrap_or("repo");
    let lock_path = lock_parent.join(format!("{CONVERT_LOCK_NAME}.{root_name}"));
    let _guard = acquire_advisory_lock(&lock_path)?;

    match (&discovered.mode, to_bare) {
        (WorkspaceMode::BareGraphOnly { .. }, true) => Ok(discovered),
        (
            WorkspaceMode::PureGitSidecar { .. }
            | WorkspaceMode::SymbioticGitDrongo { .. }
            | WorkspaceMode::StandaloneDrongo { .. },
            false,
        ) => Ok(discovered),
        (
            WorkspaceMode::BareGraphOnly {
                repo_dir,
                is_drongo_native,
            },
            false,
        ) => convert_bare_to_worktree(repo_dir, *is_drongo_native),
        (
            WorkspaceMode::PureGitSidecar { worktree, .. }
            | WorkspaceMode::SymbioticGitDrongo { worktree, .. },
            true,
        ) => convert_worktree_to_bare(worktree, false),
        (WorkspaceMode::StandaloneDrongo { worktree, .. }, true) => {
            convert_worktree_to_bare(worktree, true)
        }
    }
}

fn probe_directory(
    dir: &Path,
    sidecar_base: Option<&Path>,
) -> Result<Option<DiscoveredWorkspace>, FsError> {
    // If caller passed `<worktree>/.git` directly and `core.bare` is false, step up to `<worktree>`.
    if dir.file_name().and_then(|n| n.to_str()) == Some(".git")
        && looks_like_git_repo_dir(dir)
        && !read_git_core_bare(&dir.join("config"))
        && let Some(worktree) = dir.parent()
    {
        return build_git_worktree_mode(worktree, dir, dir, sidecar_base).map(Some);
    }

    let dot_git = dir.join(".git");
    if let Ok(meta) = fs::symlink_metadata(&dot_git) {
        if meta.file_type().is_symlink() {
            return Err(FsError::PathEscape(format!(
                ".git must not be a symlink: {}",
                dot_git.display()
            )));
        }
        let (git_dir, git_common_dir) = resolve_git_and_common_dirs(dir, &dot_git, &meta)?;
        return build_git_worktree_mode(dir, &git_dir, &git_common_dir, sidecar_base).map(Some);
    }

    let dot_drongo = dir.join(".drongo");
    if let Ok(meta) = fs::symlink_metadata(&dot_drongo) {
        if meta.file_type().is_symlink() {
            return Err(FsError::PathEscape(format!(
                ".drongo must not be a symlink: {}",
                dot_drongo.display()
            )));
        }
        if meta.is_dir() {
            let canon_drongo = fs::canonicalize(&dot_drongo)?;
            return Ok(Some(DiscoveredWorkspace {
                root: dir.to_path_buf(),
                git_dir: None,
                mode: WorkspaceMode::StandaloneDrongo {
                    worktree: dir.to_path_buf(),
                    drongo_dir: canon_drongo,
                },
            }));
        }
    }

    if looks_like_bare_drongo_dir(dir) {
        return Ok(Some(DiscoveredWorkspace {
            root: dir.to_path_buf(),
            git_dir: None,
            mode: WorkspaceMode::BareGraphOnly {
                repo_dir: dir.to_path_buf(),
                is_drongo_native: true,
            },
        }));
    }

    if looks_like_git_repo_dir(dir)
        && (read_git_core_bare(&dir.join("config"))
            || dir.file_name().and_then(|n| n.to_str()) != Some(".git"))
    {
        return Ok(Some(DiscoveredWorkspace {
            root: dir.to_path_buf(),
            git_dir: Some(dir.to_path_buf()),
            mode: WorkspaceMode::BareGraphOnly {
                repo_dir: dir.to_path_buf(),
                is_drongo_native: false,
            },
        }));
    }

    Ok(None)
}

fn build_git_worktree_mode(
    worktree: &Path,
    git_dir: &Path,
    git_common_dir: &Path,
    sidecar_base: Option<&Path>,
) -> Result<DiscoveredWorkspace, FsError> {
    let canon_wt = fs::canonicalize(worktree)?;
    let canon_git = fs::canonicalize(git_dir)?;
    let canon_common = fs::canonicalize(git_common_dir)?;

    let symbiotic_dir = canon_common.join("drongo");
    if let Ok(sym_meta) = fs::symlink_metadata(&symbiotic_dir) {
        if sym_meta.file_type().is_symlink() {
            return Err(FsError::PathEscape(format!(
                ".git/drongo must not be a symlink: {}",
                symbiotic_dir.display()
            )));
        }
        if sym_meta.is_dir() {
            return Ok(DiscoveredWorkspace {
                root: canon_wt.clone(),
                git_dir: Some(canon_git),
                mode: WorkspaceMode::SymbioticGitDrongo {
                    worktree: canon_wt,
                    git_common_dir: canon_common,
                    drongo_dir: symbiotic_dir,
                },
            });
        }
    }

    let external_sidecar_dir = compute_external_sidecar_dir(&canon_common, sidecar_base);
    Ok(DiscoveredWorkspace {
        root: canon_wt.clone(),
        git_dir: Some(canon_git),
        mode: WorkspaceMode::PureGitSidecar {
            worktree: canon_wt,
            git_common_dir: canon_common,
            external_sidecar_dir,
        },
    })
}

fn resolve_git_and_common_dirs(
    worktree: &Path,
    dot_git: &Path,
    meta: &fs::Metadata,
) -> Result<(PathBuf, PathBuf), FsError> {
    let git_dir = if meta.is_dir() {
        fs::canonicalize(dot_git)?
    } else if meta.is_file() {
        parse_gitdir_pointer_file(worktree, dot_git)?
    } else {
        return Err(FsError::InvalidGitFile(format!(
            "unsupported .git file type at {}",
            dot_git.display()
        )));
    };

    let commondir_file = git_dir.join("commondir");
    let common_dir = if let Ok(cmeta) = fs::symlink_metadata(&commondir_file) {
        if cmeta.file_type().is_symlink() {
            return Err(FsError::PathEscape(format!(
                "commondir file must not be a symlink: {}",
                commondir_file.display()
            )));
        }
        resolve_commondir_file(&git_dir, &commondir_file)?
    } else {
        git_dir.clone()
    };

    if !looks_like_git_repo_dir(&common_dir) {
        return Err(FsError::PathEscape(format!(
            "resolved git common directory is not a valid Git repository: {}",
            common_dir.display()
        )));
    }

    Ok((git_dir, common_dir))
}

fn parse_gitdir_pointer_file(worktree: &Path, dot_git_file: &Path) -> Result<PathBuf, FsError> {
    let raw = fs::read_to_string(dot_git_file)
        .map_err(|e| FsError::InvalidGitFile(format!("failed reading .git file: {e}")))?;
    if raw.contains('\0') {
        return Err(FsError::InvalidGitFile("NUL byte in .git file".to_string()));
    }
    let first_line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .ok_or_else(|| FsError::InvalidGitFile("empty .git pointer file".to_string()))?;
    let target = first_line
        .strip_prefix("gitdir:")
        .ok_or_else(|| FsError::InvalidGitFile("missing 'gitdir:' prefix in .git".to_string()))?
        .trim();
    if target.is_empty() {
        return Err(FsError::InvalidGitFile("empty gitdir target".to_string()));
    }

    let target_path = Path::new(target);
    let joined = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        worktree.join(target_path)
    };
    if let Ok(tmeta) = fs::symlink_metadata(&joined)
        && tmeta.file_type().is_symlink()
    {
        return Err(FsError::PathEscape(format!(
            "gitdir target must not be a symlink: {}",
            joined.display()
        )));
    }
    let canon = fs::canonicalize(&joined).map_err(|_| {
        FsError::InvalidGitFile(format!(
            "gitdir target does not exist: {}",
            joined.display()
        ))
    })?;
    if !canon.is_dir() {
        return Err(FsError::InvalidGitFile(format!(
            "gitdir target is not a directory: {}",
            canon.display()
        )));
    }
    Ok(canon)
}

fn resolve_commondir_file(git_dir: &Path, commondir_file: &Path) -> Result<PathBuf, FsError> {
    let raw = fs::read_to_string(commondir_file)
        .map_err(|e| FsError::InvalidGitFile(format!("failed reading commondir: {e}")))?;
    if raw.contains('\0') {
        return Err(FsError::InvalidGitFile("NUL byte in commondir".to_string()));
    }
    let target = raw.trim();
    if target.is_empty() {
        return Err(FsError::InvalidGitFile("empty commondir file".to_string()));
    }
    let rel_or_abs = Path::new(target);
    let joined = if rel_or_abs.is_absolute() {
        rel_or_abs.to_path_buf()
    } else {
        git_dir.join(rel_or_abs)
    };
    let canon = fs::canonicalize(&joined).map_err(|_| {
        FsError::InvalidGitFile(format!(
            "commondir target does not exist: {}",
            joined.display()
        ))
    })?;
    Ok(canon)
}

fn looks_like_git_repo_dir(dir: &Path) -> bool {
    dir.join("HEAD").is_file() && (dir.join("objects").is_dir() || dir.join("refs").is_dir())
}

fn looks_like_bare_drongo_dir(dir: &Path) -> bool {
    dir.join("drongo.bare").is_file()
        || (dir.join("cas").is_dir() && dir.join("HEAD").is_file() && !dir.join("objects").is_dir())
}

fn read_git_core_bare(config_path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(config_path) else {
        return false;
    };
    let mut in_core = false;
    for raw_line in text.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_core = section.eq_ignore_ascii_case("core");
            continue;
        }
        if in_core
            && let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("bare")
        {
            return v.trim().eq_ignore_ascii_case("true");
        }
    }
    false
}

fn compute_external_sidecar_dir(canon_common_dir: &Path, override_base: Option<&Path>) -> PathBuf {
    let base = match override_base {
        Some(b) => b.to_path_buf(),
        None => default_sidecar_root(),
    };
    let norm = canon_common_dir.to_string_lossy().replace('\\', "/");
    let digest = blake3_hash(norm.as_bytes());
    let mut hex_id = String::with_capacity(32);
    for &b in &digest[..16] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        hex_id.push(char::from(HEX[usize::from(b >> 4)]));
        hex_id.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    base.join(hex_id)
}

fn default_sidecar_root() -> PathBuf {
    if let Ok(custom) = env::var("DRONGO_SIDECAR_ROOT")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    #[cfg(windows)]
    {
        if let Ok(local_app_data) = env::var("LOCALAPPDATA")
            && !local_app_data.trim().is_empty()
        {
            return PathBuf::from(local_app_data)
                .join("interlinked")
                .join("drongo-sidecar");
        }
    }
    if let Ok(xdg) = env::var("XDG_CACHE_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg)
            .join("interlinked")
            .join("drongo-sidecar");
    }
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join(".cache")
            .join("interlinked")
            .join("drongo-sidecar");
    }
    env::temp_dir().join("interlinked").join("drongo-sidecar")
}

fn convert_bare_to_worktree(
    repo_dir: &Path,
    is_drongo_native: bool,
) -> Result<DiscoveredWorkspace, FsError> {
    let target_meta_name = if is_drongo_native { ".drongo" } else { ".git" };
    let staging_name = if is_drongo_native {
        ".drongo.converting"
    } else {
        ".git.converting"
    };
    let journal_path = repo_dir.join(CONVERT_JOURNAL_NAME);
    let staging_dir = repo_dir.join(staging_name);
    let final_meta_dir = repo_dir.join(target_meta_name);

    let journal_body = format!("op=bare_to_worktree\ntarget={target_meta_name}\n");
    let _ = atomic_write_preserving_cache(&journal_path, journal_body.as_bytes())?;

    fs::create_dir_all(&staging_dir)?;
    for entry_res in fs::read_dir(repo_dir)? {
        let entry = entry_res?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == staging_name
            || name_str == target_meta_name
            || name_str == CONVERT_JOURNAL_NAME
        {
            continue;
        }
        fs::rename(entry.path(), staging_dir.join(&name))?;
    }

    if is_drongo_native {
        let _ = fs::remove_file(staging_dir.join("drongo.bare"));
    } else {
        rewrite_git_core_bare(&staging_dir.join("config"), false)?;
    }

    fs::rename(&staging_dir, &final_meta_dir)?;
    let _ = fs::remove_file(&journal_path);
    sync_parent_directory(repo_dir)?;
    WorkspaceOpener::discover(repo_dir)
}

fn convert_worktree_to_bare(
    worktree: &Path,
    is_drongo_native: bool,
) -> Result<DiscoveredWorkspace, FsError> {
    let meta_name = if is_drongo_native { ".drongo" } else { ".git" };
    let meta_dir = worktree.join(meta_name);
    if !meta_dir.is_dir() {
        return Err(FsError::ConversionFailed(format!(
            "cannot convert linked gitfile worktree to bare directly: {}",
            meta_dir.display()
        )));
    }

    // Verify no checked-out top-level entry collides with bare metadata entries.
    for entry_res in fs::read_dir(&meta_dir)? {
        let entry = entry_res?;
        let candidate = worktree.join(entry.file_name());
        if candidate.exists() {
            return Err(FsError::ConversionFailed(format!(
                "worktree file '{}' collides with bare repository metadata",
                candidate.display()
            )));
        }
    }

    let journal_path = worktree.join(CONVERT_JOURNAL_NAME);
    let journal_body = format!("op=worktree_to_bare\nsource={meta_name}\n");
    let _ = atomic_write_preserving_cache(&journal_path, journal_body.as_bytes())?;

    for entry_res in fs::read_dir(&meta_dir)? {
        let entry = entry_res?;
        fs::rename(entry.path(), worktree.join(entry.file_name()))?;
    }

    if is_drongo_native {
        let _ = atomic_write_preserving_cache(&worktree.join("drongo.bare"), b"bare = true\n")?;
    } else {
        rewrite_git_core_bare(&worktree.join("config"), true)?;
    }

    let _ = fs::remove_dir(&meta_dir);
    let _ = fs::remove_file(&journal_path);
    sync_parent_directory(worktree)?;
    WorkspaceOpener::discover(worktree)
}

fn recover_journal_if_present(dir: &Path) -> Result<(), FsError> {
    let journal_path = dir.join(CONVERT_JOURNAL_NAME);
    if !journal_path.is_file() {
        return Ok(());
    }
    let text = fs::read_to_string(&journal_path).unwrap_or_default();
    if text.contains("op=bare_to_worktree") {
        recover_bare_to_worktree(dir);
    } else if text.contains("op=worktree_to_bare") {
        recover_worktree_to_bare(dir);
    }
    let _ = fs::remove_file(&journal_path);
    Ok(())
}

fn recover_bare_to_worktree(dir: &Path) {
    for (staging, target) in [
        (".git.converting", ".git"),
        (".drongo.converting", ".drongo"),
    ] {
        let st_dir = dir.join(staging);
        let tg_dir = dir.join(target);
        if st_dir.is_dir() && !tg_dir.exists() {
            if target == ".git" {
                let _ = rewrite_git_core_bare(&st_dir.join("config"), false);
            }
            let _ = fs::rename(&st_dir, &tg_dir);
        }
    }
}

fn recover_worktree_to_bare(dir: &Path) {
    for source in [".git", ".drongo"] {
        let meta_dir = dir.join(source);
        if meta_dir.is_dir() {
            drain_dir_into(&meta_dir, dir);
            let _ = fs::remove_dir(&meta_dir);
        }
    }
    if dir.join("config").is_file() {
        let _ = rewrite_git_core_bare(&dir.join("config"), true);
    }
}

fn drain_dir_into(src_dir: &Path, dst_dir: &Path) {
    let Ok(entries) = fs::read_dir(src_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let dst = dst_dir.join(entry.file_name());
        if !dst.exists() {
            let _ = fs::rename(entry.path(), dst);
        }
    }
}

struct ConfigBareRewriter {
    bare_line: String,
    out_lines: Vec<String>,
    in_core: bool,
    saw_core: bool,
    updated_bare: bool,
}

impl ConfigBareRewriter {
    fn new(bare: bool) -> Self {
        let bare_val = if bare { "true" } else { "false" };
        Self {
            bare_line: format!("\tbare = {bare_val}"),
            out_lines: Vec::new(),
            in_core: false,
            saw_core: false,
            updated_bare: false,
        }
    }

    fn feed_line(&mut self, line: &str) {
        let trimmed = line.split(['#', ';']).next().unwrap_or("").trim();
        if let Some(sec) = parse_ini_section(trimmed) {
            if self.in_core && !self.updated_bare {
                self.out_lines.push(self.bare_line.clone());
                self.updated_bare = true;
            }
            self.in_core = sec.eq_ignore_ascii_case("core");
            if self.in_core {
                self.saw_core = true;
            }
            self.out_lines.push(line.to_string());
            return;
        }
        if self.in_core && is_bare_assignment(trimmed) {
            if !self.updated_bare {
                self.out_lines.push(self.bare_line.clone());
                self.updated_bare = true;
            }
            return;
        }
        self.out_lines.push(line.to_string());
    }

    fn finish(mut self) -> String {
        if self.in_core && !self.updated_bare {
            self.out_lines.push(self.bare_line);
        } else if !self.saw_core {
            self.out_lines.push("[core]".to_string());
            self.out_lines.push(self.bare_line);
        }
        let mut rendered = self.out_lines.join("\n");
        rendered.push('\n');
        rendered
    }
}

fn parse_ini_section(trimmed: &str) -> Option<&str> {
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
}

fn is_bare_assignment(trimmed: &str) -> bool {
    trimmed
        .split_once('=')
        .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("bare"))
}

fn rewrite_git_core_bare(config_path: &Path, bare: bool) -> Result<(), FsError> {
    let existing = fs::read_to_string(config_path).unwrap_or_default();
    let mut rewriter = ConfigBareRewriter::new(bare);
    for line in existing.lines() {
        rewriter.feed_line(line);
    }
    let rendered = rewriter.finish();
    let _ = atomic_write_preserving_cache(config_path, rendered.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static OPENER_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_ws_dir(tag: &str) -> PathBuf {
        let seq = OPENER_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "drongo-fs-opener-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn init_fake_git_dir(git_dir: &Path, bare: bool) {
        fs::create_dir_all(git_dir.join("objects")).unwrap();
        fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
        fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        let cfg = format!(
            "[core]\n\trepositoryformatversion = 0\n\tbare = {}\n",
            if bare { "true" } else { "false" }
        );
        fs::write(git_dir.join("config"), cfg.as_bytes()).unwrap();
    }

    #[test]
    fn discovers_pure_git_without_touching_dot_git_and_upgrades_to_symbiotic() {
        let base = temp_ws_dir("pure-symbiotic");
        let sidecar_root = base.join("sidecars");
        let repo = base.join("repo");
        let git_dir = repo.join(".git");
        init_fake_git_dir(&git_dir, false);
        fs::create_dir_all(repo.join("src/nested")).unwrap();

        let before_entries: Vec<_> = fs::read_dir(&git_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();

        let ws = WorkspaceOpener::discover_with_sidecar_base(
            &repo.join("src/nested"),
            Some(&sidecar_root),
        )
        .unwrap();

        // ZERO foreign files written into .git/!
        let after_entries: Vec<_> = fs::read_dir(&git_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(before_entries, after_entries);

        match &ws.mode {
            WorkspaceMode::PureGitSidecar {
                external_sidecar_dir,
                ..
            } => {
                assert!(external_sidecar_dir.starts_with(&sidecar_root));
            }
            other => panic!("expected PureGitSidecar, got {other:?}"),
        }

        // Creating .git/drongo switches discovery to SymbioticGitDrongo.
        fs::create_dir_all(git_dir.join("drongo")).unwrap();
        let sym = WorkspaceOpener::discover(&repo).unwrap();
        assert!(matches!(sym.mode, WorkspaceMode::SymbioticGitDrongo { .. }));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resolves_linked_worktree_gitfile_and_commondir() {
        let base = temp_ws_dir("worktree");
        let main_repo = base.join("main");
        let main_git = main_repo.join(".git");
        init_fake_git_dir(&main_git, false);

        let wt_admin = main_git.join("worktrees/feature-a");
        fs::create_dir_all(&wt_admin).unwrap();
        fs::write(wt_admin.join("HEAD"), b"ref: refs/heads/feature-a\n").unwrap();
        fs::write(wt_admin.join("commondir"), b"../..\n").unwrap();

        let linked_wt = base.join("linked-feature-a");
        fs::create_dir_all(&linked_wt).unwrap();
        let gitfile = format!("gitdir: {}\n", wt_admin.display());
        fs::write(linked_wt.join(".git"), gitfile.as_bytes()).unwrap();

        let ws = WorkspaceOpener::discover(&linked_wt).unwrap();
        let canon_main_git = fs::canonicalize(&main_git).unwrap();
        let canon_wt_admin = fs::canonicalize(&wt_admin).unwrap();
        assert_eq!(ws.git_dir.as_deref(), Some(canon_wt_admin.as_path()));
        match ws.mode {
            WorkspaceMode::PureGitSidecar { git_common_dir, .. } => {
                assert_eq!(git_common_dir, canon_main_git);
            }
            other => panic!("expected PureGitSidecar for linked worktree, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn discovers_standalone_drongo_and_converts_bare_worktree_roundtrip() {
        let base = temp_ws_dir("standalone-and-bare");

        // Standalone .drongo
        let standalone = base.join("pure-drongo");
        fs::create_dir_all(standalone.join(".drongo/cas")).unwrap();
        let ds = WorkspaceOpener::discover(&standalone).unwrap();
        assert!(matches!(ds.mode, WorkspaceMode::StandaloneDrongo { .. }));

        // Bare Git repo -> Worktree -> Bare roundtrip
        let bare = base.join("origin.git");
        init_fake_git_dir(&bare, true);
        let ws_bare = WorkspaceOpener::discover(&bare).unwrap();
        assert!(matches!(
            ws_bare.mode,
            WorkspaceMode::BareGraphOnly {
                is_drongo_native: false,
                ..
            }
        ));

        let ws_wt = convert_bare_worktree(&bare, false).unwrap();
        assert!(matches!(ws_wt.mode, WorkspaceMode::PureGitSidecar { .. }));
        assert!(bare.join(".git/HEAD").is_file());

        let ws_bare_again = convert_bare_worktree(&bare, true).unwrap();
        assert!(matches!(
            ws_bare_again.mode,
            WorkspaceMode::BareGraphOnly {
                is_drongo_native: false,
                ..
            }
        ));
        assert!(bare.join("HEAD").is_file());

        // Path confinement rejects `..` escape
        assert!(WorkspaceOpener::confine_path(&standalone, Path::new("../origin.git")).is_err());
        assert!(WorkspaceOpener::confine_path(&standalone, Path::new("src/lib.rs")).is_ok());

        let _ = fs::remove_dir_all(&base);
    }
}
