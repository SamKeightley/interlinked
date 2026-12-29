//! 4-mode `WorkspaceOpener`, OS Copy-on-Write projection, `SipHash24` `mtime` cache guard,
//! and ALICE 4-step `fsync` crash-consistency barrier.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod atomic;
pub mod cow;
pub mod opener;

use std::fmt;

use interlinked_core::CoreError;

pub use atomic::{
    atomic_write_preserving_cache, deterministic_mtime_secs, stamp_deterministic_mtime,
};
pub use cow::{
    CowStrategy, DEFAULT_SHARED_CACHE_DIRS, WorktreeCowReport, clone_file_cow,
    hardlink_or_copy_immutable, provision_cow_worktree_with_shared_caches,
};
pub use opener::{DiscoveredWorkspace, WorkspaceMode, WorkspaceOpener, convert_bare_worktree};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "drongo-fs"
}

/// Filesystem, discovery, confinement, and Copy-on-Write error type.
#[derive(Debug)]
pub enum FsError {
    /// Underlying OS filesystem error.
    Io(std::io::Error),
    /// Target workspace or file was not found.
    NotFound(String),
    /// Symlink, reparse-point, or `..` traversal escaped root confinement.
    PathEscape(String),
    /// Malformed `.git` pointer file or `commondir` entry.
    InvalidGitFile(String),
    /// Bare <-> Worktree conversion validation or journal recovery error.
    ConversionFailed(String),
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "filesystem I/O error: {err}"),
            Self::NotFound(msg) => write!(f, "workspace or path not found: {msg}"),
            Self::PathEscape(msg) => write!(f, "path confinement escape rejected: {msg}"),
            Self::InvalidGitFile(msg) => write!(f, "invalid .git pointer or commondir: {msg}"),
            Self::ConversionFailed(msg) => write!(f, "bare/worktree conversion failed: {msg}"),
        }
    }
}

impl std::error::Error for FsError {}

impl From<std::io::Error> for FsError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<CoreError> for FsError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Io(io_err) => Self::Io(io_err),
            CoreError::PathEscape(msg) => Self::PathEscape(msg),
            CoreError::NotFound(msg) => Self::NotFound(msg),
            other => Self::ConversionFailed(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_id_matches_manifest() {
        assert_eq!(crate_id(), "drongo-fs");
    }
}
