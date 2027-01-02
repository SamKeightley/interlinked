//! Pure-Rust `OdbReader` (RFC 1950/1951 Zlib/DEFLATE with header short-circuit, `MIDX` v1 & `.idx` v2,
//! era-rotated `.pack` reader & delta decoder, Murmur3 `BIDX`/`BDAT` Bloom, hardened `DIRC` v2/v3,
//! pure-Rust `SSHSIG` & `DrongoHybridPq` signatures, `GitCliSandbox`, and `52-byte` `bridge.map`).

#![forbid(unsafe_code)]

pub mod bloom;
pub mod bridge;
pub mod deflate;
pub mod dirc;
pub mod ed25519_ssh;
pub mod odb;
pub mod pack;
pub mod sigs;
pub mod worktree_ops;

use std::fmt;

use drongo_cas::CasError;
use drongo_fs::FsError;
use interlinked_core::CoreError;

pub use bloom::{
    BLOOM_SEED1, BLOOM_SEED2, CommitGraphBloom, DEFAULT_BLOOM_HASHES, bloom_may_contain_path,
    murmur3_32, murmur3_32_signed_v1,
};
pub use bridge::{BRIDGE_RECORD_BYTES, BridgeMap, save_symbiotic_commit};
pub use deflate::{
    GitHeaderPreview, adler32, inflate_git_header_only, zlib_compress, zlib_compress_stored,
    zlib_decompress, zlib_decompress_with_consumed,
};
pub use dirc::{DircEntry, DircIndex, DircStampKey, is_hidden_tool_ref};
pub use ed25519_ssh::{
    build_sshsig_signed_data, ed25519_public_key_from_seed, ed25519_sign, ed25519_verify,
    sha512_bytes,
};
pub use odb::{
    GitCommit, GitObject, GitObjectKind, GitTreeEntry, OdbReader, compute_git_oid, encode_commit,
    encode_tree, parse_commit, parse_tree, read_loose_header_only, read_loose_object, write_blob,
    write_commit, write_loose_object, write_tree,
};
pub use pack::{EraPackReader, MidxV1, PackIdxV2, apply_git_delta, build_pack_and_idx_v2};
pub use sigs::{
    DRONGO_PQ_SIG_DOMAIN, GitCliSandbox, ParsedSshSig, SignatureKind, classify_signature,
    encode_sshsig_pem, has_local_gpg_override, match_ssh_allowed_signer, parse_sshsig_pem,
    sanitize_global_gpg_program, sign_drongo_pq, sign_sshsig_ed25519, verify_drongo_pq,
    verify_drongo_pq_commit, verify_sshsig_commit, verify_sshsig_parsed, verify_sshsig_pem,
};
pub use worktree_ops::{
    GitWorktreeOps, UnifiedDiffHunk, parse_unified_diff_hunks, validate_commit_message,
    validate_repo_relative_path,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "drongo-git"
}

/// Unified error returned across pure-Rust Git ODB, pack, index, signature, and sandbox operations.
#[derive(Debug)]
pub enum GitError {
    /// Filesystem I/O failure.
    Io(std::io::Error),
    /// Malformed or truncated RFC 1950/1951 Zlib/DEFLATE stream.
    CorruptDeflate(&'static str),
    /// Decompressed output exceeded caller safety cap.
    OutputTooLarge { limit: usize },
    /// Malformed loose object, tree, or commit framing.
    CorruptObject(String),
    /// Malformed `.idx` v2, `MIDX` v1, `.pack`, or delta patch stream.
    CorruptPack(String),
    /// Malformed `DIRC` `.git/index` or `commit-graph` Bloom chunk.
    CorruptIndex(String),
    /// Invalid or unverifiable `SSHSIG`, `DrongoHybridPq`, or GPG signature.
    SignatureInvalid(String),
    /// Command rejected by `command_guard`, policy, or global-config sanitizer.
    PolicyDenied(String),
}

impl fmt::Display for GitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "Git I/O error: {err}"),
            Self::CorruptDeflate(msg) => write!(f, "corrupt zlib/deflate stream: {msg}"),
            Self::OutputTooLarge { limit } => {
                write!(f, "inflated Git object exceeds {limit}-byte limit")
            }
            Self::CorruptObject(msg) => write!(f, "corrupt Git object: {msg}"),
            Self::CorruptPack(msg) => write!(f, "corrupt Git pack/index: {msg}"),
            Self::CorruptIndex(msg) => write!(f, "corrupt Git index/bloom: {msg}"),
            Self::SignatureInvalid(msg) => write!(f, "invalid Git signature: {msg}"),
            Self::PolicyDenied(msg) => write!(f, "Git sandbox policy denied: {msg}"),
        }
    }
}

impl std::error::Error for GitError {}

impl From<std::io::Error> for GitError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<FsError> for GitError {
    fn from(err: FsError) -> Self {
        match err {
            FsError::Io(io_err) => Self::Io(io_err),
            other => Self::CorruptObject(other.to_string()),
        }
    }
}

impl From<CasError> for GitError {
    fn from(err: CasError) -> Self {
        match err {
            CasError::Io(io_err) => Self::Io(io_err),
            other => Self::CorruptObject(other.to_string()),
        }
    }
}

impl From<CoreError> for GitError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Io(io_err) => Self::Io(io_err),
            other => Self::PolicyDenied(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_id_matches_manifest() {
        assert_eq!(crate_id(), "drongo-git");
    }
}
