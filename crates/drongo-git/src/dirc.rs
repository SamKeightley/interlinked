//! Read-only `.git/index` (`DIRC` v2/v3) parser, v2 writer, 20-byte trailer stamp key
//! `(head_oid, trailer_sha1, size)`, and hidden tool/agent ref namespace filter.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use drongo_cas::GitOid20;
use drongo_fs::atomic_write_preserving_cache;
use interlinked_crypto::sha1_bytes;

use crate::GitError;

const DIRC_MAGIC: &[u8; 4] = b"DIRC";

const HIDDEN_REF_NAMESPACES: &[&str] = &[
    "refs/drongo",
    "refs/interlinked",
    "refs/jj",
    "refs/claude",
    "refs/t3",
    "refs/wip",
    "refs/prefetch",
    "refs/notes",
    "refs/pull",
    "refs/changes",
];

/// Returns `true` when `ref_name` belongs to an internal tool, agent, CRDT note, or review
/// namespace (`refs/{drongo,interlinked,jj,claude,t3,wip,prefetch,notes,pull,changes}/*`)
/// that must be excluded from default branch/tip graph walks.
#[must_use]
pub fn is_hidden_tool_ref(ref_name: &str) -> bool {
    let clean = ref_name.trim().trim_start_matches('/');
    for ns in HIDDEN_REF_NAMESPACES {
        if clean == *ns {
            return true;
        }
        if let Some(rest) = clean.strip_prefix(ns)
            && rest.starts_with('/')
        {
            return true;
        }
    }
    false
}

/// Fast `O(1)` `.git/index` cache validation stamp `(head_oid, trailer_sha1, size)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DircStampKey {
    pub head_oid: GitOid20,
    pub trailer_sha1: [u8; 20],
    pub size: u64,
}

impl DircStampKey {
    /// Reads ONLY `.git/index` file size and its trailing 20-byte SHA-1 checksum without
    /// reading or hashing the index body. Returns `Ok(None)` if `skipHash` (`[0; 20]`) is active.
    pub fn probe(index_path: &Path, head_oid: GitOid20) -> Result<Option<Self>, GitError> {
        let mut file = File::open(index_path)?;
        let size = file.metadata()?.len();
        if size < 32 {
            return Ok(None);
        }
        file.seek(SeekFrom::End(-20))?;
        let mut trailer_sha1 = [0u8; 20];
        file.read_exact(&mut trailer_sha1)?;
        if trailer_sha1 == [0u8; 20] {
            return Ok(None);
        }
        Ok(Some(Self {
            head_oid,
            trailer_sha1,
            size,
        }))
    }
}

/// Parsed entry inside a `.git/index` (`DIRC` v2 or v3) staging cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DircEntry {
    pub ctime_sec: u32,
    pub ctime_nsec: u32,
    pub mtime_sec: u32,
    pub mtime_nsec: u32,
    pub dev: u32,
    pub ino: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub file_size: u32,
    pub oid: GitOid20,
    pub stage: u8,
    pub assume_valid: bool,
    pub extended_flags: u16,
    pub path: String,
}

impl DircEntry {
    /// Convenience constructor for a clean stage-0 regular file entry (`0o100644`).
    #[must_use]
    pub fn stage0_file(path: &str, oid: GitOid20, file_size: u32) -> Self {
        Self {
            ctime_sec: 0,
            ctime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            dev: 0,
            ino: 0,
            mode: 0o100_644,
            uid: 0,
            gid: 0,
            file_size,
            oid,
            stage: 0,
            assume_valid: false,
            extended_flags: 0,
            path: path.to_string(),
        }
    }
}

/// Parsed `.git/index` (`DIRC` v2/v3) snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DircIndex {
    pub version: u32,
    pub entries: Vec<DircEntry>,
    pub trailer_sha1: [u8; 20],
}

impl DircIndex {
    /// Parses a `.git/index` file from disk without mutating or touching its stat metadata.
    pub fn read_file(index_path: &Path) -> Result<Self, GitError> {
        let raw = fs::read(index_path)?;
        Self::parse_bytes(&raw)
    }

    /// Parses raw `.git/index` (`DIRC` v2 or v3) bytes.
    pub fn parse_bytes(raw: &[u8]) -> Result<Self, GitError> {
        if raw.len() < 32 {
            return Err(GitError::CorruptIndex(
                "DIRC buffer shorter than 32 bytes".to_string(),
            ));
        }
        if &raw[..4] != DIRC_MAGIC {
            return Err(GitError::CorruptIndex("missing DIRC magic".to_string()));
        }
        let version = read_be_u32(raw, 4)?;
        if version != 2 && version != 3 {
            return Err(GitError::CorruptIndex(format!(
                "unsupported DIRC version {version} (expected 2 or 3)"
            )));
        }
        let count = read_be_u32(raw, 8)? as usize;
        let body_end = raw.len() - 20;
        let mut trailer_sha1 = [0u8; 20];
        trailer_sha1.copy_from_slice(&raw[body_end..]);

        if trailer_sha1 != [0u8; 20] && sha1_bytes(&raw[..body_end]) != trailer_sha1 {
            return Err(GitError::CorruptIndex(
                "DIRC SHA-1 trailer checksum mismatch".to_string(),
            ));
        }

        let mut cursor = 12usize;
        let mut entries = Vec::with_capacity(count.min(65_536));
        for _ in 0..count {
            let (entry, next_cursor) = parse_single_dirc_entry(&raw[..body_end], cursor, version)?;
            entries.push(entry);
            cursor = next_cursor;
        }
        validate_optional_extensions(&raw[..body_end], cursor)?;

        Ok(Self {
            version,
            entries,
            trailer_sha1,
        })
    }

    /// Serializes `entries` as a canonical sorted `DIRC` v2 `.git/index` byte buffer with SHA-1 trailer.
    pub fn encode_v2(entries: &[DircEntry]) -> Result<Vec<u8>, GitError> {
        let mut sorted = entries.to_vec();
        sorted.sort_by(|a, b| {
            a.path
                .as_bytes()
                .cmp(b.path.as_bytes())
                .then(a.stage.cmp(&b.stage))
        });

        let mut buf = Vec::with_capacity(32 + sorted.len() * 80);
        buf.extend_from_slice(DIRC_MAGIC);
        buf.extend_from_slice(&2u32.to_be_bytes());
        let count_u32 = u32::try_from(sorted.len())
            .map_err(|_| GitError::CorruptIndex("too many DIRC entries".to_string()))?;
        buf.extend_from_slice(&count_u32.to_be_bytes());

        for entry in &sorted {
            encode_v2_entry(entry, &mut buf)?;
        }

        let digest = sha1_bytes(&buf);
        buf.extend_from_slice(&digest);
        Ok(buf)
    }

    /// Atomically writes `entries` as a `DIRC` v2 `.git/index` file at `index_path`.
    pub fn write_v2_file(index_path: &Path, entries: &[DircEntry]) -> Result<[u8; 20], GitError> {
        let encoded = Self::encode_v2(entries)?;
        let mut trailer = [0u8; 20];
        trailer.copy_from_slice(&encoded[encoded.len() - 20..]);
        let _ = atomic_write_preserving_cache(index_path, &encoded)?;
        Ok(trailer)
    }
}

fn parse_single_dirc_entry(
    body: &[u8],
    start: usize,
    version: u32,
) -> Result<(DircEntry, usize), GitError> {
    if start + 62 > body.len() {
        return Err(GitError::CorruptIndex(
            "truncated DIRC entry header".to_string(),
        ));
    }
    let ctime_sec = read_be_u32(body, start)?;
    let ctime_nsec = read_be_u32(body, start + 4)?;
    let mtime_sec = read_be_u32(body, start + 8)?;
    let mtime_nsec = read_be_u32(body, start + 12)?;
    let dev = read_be_u32(body, start + 16)?;
    let ino = read_be_u32(body, start + 20)?;
    let mode = read_be_u32(body, start + 24)?;
    let uid = read_be_u32(body, start + 28)?;
    let gid = read_be_u32(body, start + 32)?;
    let file_size = read_be_u32(body, start + 36)?;

    let mut oid_bytes = [0u8; 20];
    oid_bytes.copy_from_slice(&body[start + 40..start + 60]);
    let flags = u16::from_be_bytes([body[start + 60], body[start + 61]]);
    let assume_valid = (flags & 0x8000) != 0;
    let has_extended = (flags & 0x4000) != 0;
    let stage = ((flags >> 12) & 0x03) as u8;

    if version == 2 && has_extended {
        return Err(GitError::CorruptIndex(
            "DIRC v2 entry cannot set extended flag".to_string(),
        ));
    }

    let (extended_flags, path_start) = if has_extended {
        if start + 64 > body.len() {
            return Err(GitError::CorruptIndex(
                "truncated DIRC v3 extended flags".to_string(),
            ));
        }
        (
            u16::from_be_bytes([body[start + 62], body[start + 63]]),
            start + 64,
        )
    } else {
        (0, start + 62)
    };

    let (path, path_end) = read_dirc_path(body, path_start, flags & 0x0FFF)?;
    let fixed_plus_path = path_end - start;
    let padded_len = (fixed_plus_path + 8) & !7;
    let next_cursor = start + padded_len;
    if next_cursor > body.len() {
        return Err(GitError::CorruptIndex(
            "truncated DIRC entry NUL padding".to_string(),
        ));
    }

    let entry = DircEntry {
        ctime_sec,
        ctime_nsec,
        mtime_sec,
        mtime_nsec,
        dev,
        ino,
        mode,
        uid,
        gid,
        file_size,
        oid: GitOid20(oid_bytes),
        stage,
        assume_valid,
        extended_flags,
        path,
    };
    Ok((entry, next_cursor))
}

fn read_dirc_path(
    body: &[u8],
    path_start: usize,
    low_len: u16,
) -> Result<(String, usize), GitError> {
    let nul_offset = body
        .get(path_start..)
        .and_then(|s| s.iter().position(|&b| b == 0))
        .ok_or_else(|| GitError::CorruptIndex("unterminated DIRC entry path".to_string()))?;
    let path_end = path_start + nul_offset;
    if low_len < 0x0FFF && nul_offset != usize::from(low_len) {
        return Err(GitError::CorruptIndex(
            "DIRC path length mismatch".to_string(),
        ));
    }
    if nul_offset == 0 {
        return Err(GitError::CorruptIndex("empty DIRC entry path".to_string()));
    }
    let path = String::from_utf8_lossy(&body[path_start..path_end]).into_owned();
    Ok((path, path_end))
}

fn validate_optional_extensions(body: &[u8], mut cursor: usize) -> Result<(), GitError> {
    while cursor < body.len() {
        if cursor + 8 > body.len() {
            return Err(GitError::CorruptIndex(
                "truncated DIRC extension header".to_string(),
            ));
        }
        let ext_len = read_be_u32(body, cursor + 4)? as usize;
        cursor = cursor
            .checked_add(8)
            .and_then(|c| c.checked_add(ext_len))
            .ok_or_else(|| GitError::CorruptIndex("DIRC extension size overflow".to_string()))?;
        if cursor > body.len() {
            return Err(GitError::CorruptIndex(
                "truncated DIRC extension body".to_string(),
            ));
        }
    }
    Ok(())
}

fn encode_v2_entry(entry: &DircEntry, buf: &mut Vec<u8>) -> Result<(), GitError> {
    let path_bytes = entry.path.as_bytes();
    if path_bytes.is_empty() || path_bytes.contains(&0) {
        return Err(GitError::CorruptIndex(
            "DIRC entry path must be non-empty without NUL bytes".to_string(),
        ));
    }
    let entry_start = buf.len();
    buf.extend_from_slice(&entry.ctime_sec.to_be_bytes());
    buf.extend_from_slice(&entry.ctime_nsec.to_be_bytes());
    buf.extend_from_slice(&entry.mtime_sec.to_be_bytes());
    buf.extend_from_slice(&entry.mtime_nsec.to_be_bytes());
    buf.extend_from_slice(&entry.dev.to_be_bytes());
    buf.extend_from_slice(&entry.ino.to_be_bytes());
    buf.extend_from_slice(&entry.mode.to_be_bytes());
    buf.extend_from_slice(&entry.uid.to_be_bytes());
    buf.extend_from_slice(&entry.gid.to_be_bytes());
    buf.extend_from_slice(&entry.file_size.to_be_bytes());
    buf.extend_from_slice(&entry.oid.0);

    let name_len = path_bytes.len().min(0x0FFF) as u16;
    let mut flags = name_len | (u16::from(entry.stage & 0x03) << 12);
    if entry.assume_valid {
        flags |= 0x8000;
    }
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(path_bytes);

    let unpadded = buf.len() - entry_start;
    let padded = (unpadded + 8) & !7;
    buf.resize(entry_start + padded, 0);
    Ok(())
}

fn read_be_u32(buf: &[u8], off: usize) -> Result<u32, GitError> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| GitError::CorruptIndex("unexpected EOF reading u32".to_string()))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static DIRC_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn hidden_ref_filter_excludes_all_ten_tool_namespaces_only() {
        for hidden in [
            "refs/drongo/keep/layer-1",
            "refs/interlinked/shards/core",
            "refs/jj/keep/abc",
            "refs/claude/session-1",
            "refs/t3/snap",
            "refs/wip/draft",
            "refs/prefetch/origin/main",
            "refs/notes/interlinked/peers/p1",
            "refs/pull/42/head",
            "refs/changes/01/1001/1",
        ] {
            assert!(is_hidden_tool_ref(hidden), "must hide {hidden}");
        }
        for visible in [
            "refs/heads/main",
            "refs/heads/drongo",
            "refs/heads/notes-cleanup",
            "refs/remotes/origin/main",
            "refs/tags/v21.3.0",
        ] {
            assert!(!is_hidden_tool_ref(visible), "must NOT hide {visible}");
        }
    }

    #[test]
    fn dirc_v2_encode_parse_and_stamp_key_roundtrip() {
        let seq = DIRC_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("drongo-git-dirc-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let idx_path = dir.join("index");

        let oid_a = GitOid20::from_git_blob(b"fn a() {}\n");
        let oid_b = GitOid20::from_git_blob(b"fn b() {}\n");
        // Test varied path lengths (including 8-byte alignment edge cases + unsorted input).
        let entries = vec![
            DircEntry::stage0_file("src/zebra.rs", oid_b, 10),
            DircEntry::stage0_file("a.rs", oid_a, 10),
            DircEntry::stage0_file("ab", oid_a, 2),
        ];

        let trailer = DircIndex::write_v2_file(&idx_path, &entries).unwrap();
        let parsed = DircIndex::read_file(&idx_path).unwrap();
        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.trailer_sha1, trailer);
        assert_eq!(parsed.entries.len(), 3);
        assert_eq!(parsed.entries[0].path, "a.rs");
        assert_eq!(parsed.entries[1].path, "ab");
        assert_eq!(parsed.entries[2].path, "src/zebra.rs");

        let head = GitOid20([0x55; 20]);
        let stamp = DircStampKey::probe(&idx_path, head).unwrap().unwrap();
        assert_eq!(stamp.head_oid, head);
        assert_eq!(stamp.trailer_sha1, trailer);
        assert_eq!(stamp.size, fs::metadata(&idx_path).unwrap().len());

        let _ = fs::remove_dir_all(&dir);
    }
}
