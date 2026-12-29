//! Pure-Rust Git loose object (`blob`, `tree`, `commit`, `tag`) reader/writer and unified
//! [`OdbReader`] over `MIDX` v1, `.idx` v2 + era-rotated `.pack`, and loose objects.

use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use drongo_cas::GitOid20;
use drongo_fs::atomic_write_preserving_cache;
use drongo_graph::CommitTopology;
use interlinked_crypto::sha1_bytes;

use crate::GitError;
use crate::deflate::{GitHeaderPreview, inflate_git_header_only, zlib_compress, zlib_decompress};
use crate::pack::{EraPackReader, MidxV1, PackIdxV2};

const DEFAULT_MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Canonical Git object type tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GitObjectKind {
    Commit,
    Tree,
    Blob,
    Tag,
}

impl GitObjectKind {
    /// Returns the lowercase Git header token (`"commit"`, `"tree"`, `"blob"`, `"tag"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
            Self::Tag => "tag",
        }
    }

    /// Parses a lowercase Git header token into a [`GitObjectKind`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "commit" => Some(Self::Commit),
            "tree" => Some(Self::Tree),
            "blob" => Some(Self::Blob),
            "tag" => Some(Self::Tag),
            _ => None,
        }
    }
}

/// Decoded Git object (`kind` + raw uncompressed payload without `<kind> <len>\0` header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitObject {
    pub kind: GitObjectKind,
    pub data: Vec<u8>,
}

impl GitObject {
    /// Computes the 20-byte Git SHA-1 identifier of this object.
    #[must_use]
    pub fn oid(&self) -> GitOid20 {
        compute_git_oid(self.kind, &self.data)
    }
}

/// Single entry inside a Git `tree` object (`mode` e.g. `0o100644` or `0o40000`, `name`, `oid`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitTreeEntry {
    pub mode: u32,
    pub name: String,
    pub oid: GitOid20,
}

impl GitTreeEntry {
    /// Returns `true` when this tree entry points to a subdirectory (`0o040000`).
    #[inline]
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        (self.mode & 0o170_000) == 0o040_000 || self.mode == 0o40_000
    }
}

/// Structured Git `commit` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCommit {
    pub tree: GitOid20,
    pub parents: Vec<GitOid20>,
    pub author: String,
    pub committer: String,
    pub extra_headers: Vec<(String, String)>,
    pub message: String,
}

/// Computes `SHA-1("<kind> <len>\0" || payload)` via `interlinked_crypto::sha1_bytes`.
#[must_use]
pub fn compute_git_oid(kind: GitObjectKind, payload: &[u8]) -> GitOid20 {
    let framed = frame_loose_payload(kind, payload);
    GitOid20(sha1_bytes(&framed))
}

fn frame_loose_payload(kind: GitObjectKind, payload: &[u8]) -> Vec<u8> {
    let hdr = format!("{} {}\0", kind.as_str(), payload.len());
    let mut framed = Vec::with_capacity(hdr.len() + payload.len());
    framed.extend_from_slice(hdr.as_bytes());
    framed.extend_from_slice(payload);
    framed
}

/// Resolves `<git_dir>/objects/<xx>/<38-hex>` for `oid`.
#[must_use]
pub fn loose_object_path(git_dir: &Path, oid: &GitOid20) -> PathBuf {
    let hex = oid.to_hex();
    git_dir.join("objects").join(&hex[..2]).join(&hex[2..])
}

/// Writes a loose Git object into `<git_dir>/objects/<xx>/<38-hex>` atomically and returns its SHA-1.
pub fn write_loose_object(
    git_dir: &Path,
    kind: GitObjectKind,
    payload: &[u8],
) -> Result<GitOid20, GitError> {
    let framed = frame_loose_payload(kind, payload);
    let oid = GitOid20(sha1_bytes(&framed));
    let compressed = zlib_compress(&framed);
    let obj_path = loose_object_path(git_dir, &oid);
    let _ = atomic_write_preserving_cache(&obj_path, &compressed)?;
    Ok(oid)
}

/// Writes a loose Git `blob` object.
pub fn write_blob(git_dir: &Path, data: &[u8]) -> Result<GitOid20, GitError> {
    write_loose_object(git_dir, GitObjectKind::Blob, data)
}

/// Writes a loose Git `tree` object (`entries` are automatically sorted in Git canonical tree order).
pub fn write_tree(git_dir: &Path, entries: &[GitTreeEntry]) -> Result<GitOid20, GitError> {
    let payload = encode_tree(entries)?;
    write_loose_object(git_dir, GitObjectKind::Tree, &payload)
}

/// Writes a loose Git `commit` object.
pub fn write_commit(git_dir: &Path, commit: &GitCommit) -> Result<GitOid20, GitError> {
    let payload = encode_commit(commit);
    write_loose_object(git_dir, GitObjectKind::Commit, &payload)
}

/// Reads and verifies a loose Git object from `<git_dir>/objects/<xx>/<38-hex>`.
pub fn read_loose_object(
    git_dir: &Path,
    oid: &GitOid20,
    max_bytes: usize,
) -> Result<Option<GitObject>, GitError> {
    let obj_path = loose_object_path(git_dir, oid);
    let compressed = match fs::read(&obj_path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(GitError::Io(err)),
    };
    let framed = zlib_decompress(&compressed, max_bytes.saturating_add(64))?;
    if sha1_bytes(&framed) != oid.0 {
        return Err(GitError::CorruptObject(format!(
            "loose object SHA-1 mismatch for {oid}"
        )));
    }
    parse_framed_loose(&framed).map(Some)
}

/// Reads ONLY the header preview of a loose Git object without inflating its full body.
pub fn read_loose_header_only(
    git_dir: &Path,
    oid: &GitOid20,
    max_header: usize,
) -> Result<Option<GitHeaderPreview>, GitError> {
    let obj_path = loose_object_path(git_dir, oid);
    let compressed = match fs::read(&obj_path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(GitError::Io(err)),
    };
    inflate_git_header_only(&compressed, max_header).map(Some)
}

fn parse_framed_loose(framed: &[u8]) -> Result<GitObject, GitError> {
    let nul_pos = framed
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| GitError::CorruptObject("missing NUL in loose object".to_string()))?;
    let hdr = std::str::from_utf8(&framed[..nul_pos])
        .map_err(|_| GitError::CorruptObject("non-UTF8 loose header".to_string()))?;
    let (kind_str, size_str) = hdr
        .split_once(' ')
        .ok_or_else(|| GitError::CorruptObject("malformed loose header".to_string()))?;
    let kind = GitObjectKind::from_name(kind_str)
        .ok_or_else(|| GitError::CorruptObject(format!("unknown object kind '{kind_str}'")))?;
    let expected_len = size_str
        .parse::<usize>()
        .map_err(|_| GitError::CorruptObject("invalid loose object size".to_string()))?;
    let payload = &framed[nul_pos + 1..];
    if payload.len() != expected_len {
        return Err(GitError::CorruptObject(format!(
            "loose object length mismatch: header {expected_len} vs actual {}",
            payload.len()
        )));
    }
    Ok(GitObject {
        kind,
        data: payload.to_vec(),
    })
}

/// Encodes `entries` into Git's binary `tree` object format (`"<octal-mode> <name>\0<20B-oid>"`),
/// sorting directory entries as if suffixed by `'/'` and formatting directory mode as `"40000"`
/// (no leading zero) so `git fsck --full` passes cleanly.
pub fn encode_tree(entries: &[GitTreeEntry]) -> Result<Vec<u8>, GitError> {
    let mut sorted = entries.to_vec();
    for entry in &sorted {
        if entry.name.is_empty() || entry.name.contains('/') || entry.name.contains('\0') {
            return Err(GitError::CorruptObject(format!(
                "invalid Git tree entry name '{}'",
                entry.name
            )));
        }
    }
    sorted.sort_by(git_tree_entry_cmp);

    let mut out = Vec::with_capacity(sorted.len() * 40);
    for entry in &sorted {
        let norm_mode = if entry.is_dir() { 0o40_000 } else { entry.mode };
        let prefix = format!("{norm_mode:o} {}\0", entry.name);
        out.extend_from_slice(prefix.as_bytes());
        out.extend_from_slice(&entry.oid.0);
    }
    Ok(out)
}

fn git_tree_entry_cmp(a: &GitTreeEntry, b: &GitTreeEntry) -> Ordering {
    let ab = a.name.as_bytes();
    let bb = b.name.as_bytes();
    let min_len = ab.len().min(bb.len());
    let prefix_cmp = ab[..min_len].cmp(&bb[..min_len]);
    if prefix_cmp != Ordering::Equal {
        return prefix_cmp;
    }
    let ca = ab
        .get(min_len)
        .copied()
        .or_else(|| a.is_dir().then_some(b'/'));
    let cb = bb
        .get(min_len)
        .copied()
        .or_else(|| b.is_dir().then_some(b'/'));
    match (ca, cb) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(x), Some(y)) => x.cmp(&y),
    }
}

/// Parses raw uncompressed Git `tree` payload bytes into [`GitTreeEntry`] records.
pub fn parse_tree(mut data: &[u8]) -> Result<Vec<GitTreeEntry>, GitError> {
    let mut entries = Vec::new();
    while !data.is_empty() {
        let nul_pos = data
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| GitError::CorruptObject("unterminated tree entry".to_string()))?;
        if nul_pos + 21 > data.len() {
            return Err(GitError::CorruptObject(
                "truncated tree entry OID".to_string(),
            ));
        }
        let header = std::str::from_utf8(&data[..nul_pos])
            .map_err(|_| GitError::CorruptObject("non-UTF8 tree entry".to_string()))?;
        let (mode_str, name) = header
            .split_once(' ')
            .ok_or_else(|| GitError::CorruptObject("malformed tree entry mode".to_string()))?;
        let mode = u32::from_str_radix(mode_str, 8)
            .map_err(|_| GitError::CorruptObject("invalid octal tree mode".to_string()))?;
        let mut oid = [0u8; 20];
        oid.copy_from_slice(&data[nul_pos + 1..nul_pos + 21]);
        entries.push(GitTreeEntry {
            mode,
            name: name.to_string(),
            oid: GitOid20(oid),
        });
        data = &data[nul_pos + 21..];
    }
    Ok(entries)
}

/// Encodes a [`GitCommit`] into canonical uncompressed Git commit bytes.
#[must_use]
pub fn encode_commit(commit: &GitCommit) -> Vec<u8> {
    let mut out = String::new();
    out.push_str("tree ");
    out.push_str(&commit.tree.to_hex());
    out.push('\n');
    for parent in &commit.parents {
        out.push_str("parent ");
        out.push_str(&parent.to_hex());
        out.push('\n');
    }
    out.push_str("author ");
    out.push_str(&commit.author);
    out.push('\n');
    out.push_str("committer ");
    out.push_str(&commit.committer);
    out.push('\n');
    for (key, val) in &commit.extra_headers {
        out.push_str(key);
        out.push(' ');
        for (line_idx, line) in val.split('\n').enumerate() {
            if line_idx > 0 {
                out.push_str("\n ");
            }
            out.push_str(line);
        }
        out.push('\n');
    }
    out.push('\n');
    out.push_str(&commit.message);
    out.into_bytes()
}

/// Parses raw uncompressed Git `commit` payload bytes into a [`GitCommit`].
pub fn parse_commit(data: &[u8]) -> Result<GitCommit, GitError> {
    let text = std::str::from_utf8(data)
        .map_err(|_| GitError::CorruptObject("non-UTF8 commit payload".to_string()))?;
    let (hdr_block, message) = match text.split_once("\n\n") {
        Some((h, m)) => (h, m.to_string()),
        None => (text, String::new()),
    };

    let mut tree: Option<GitOid20> = None;
    let mut parents = Vec::new();
    let mut author = String::new();
    let mut committer = String::new();
    let mut extra_headers: Vec<(String, String)> = Vec::new();

    for line in hdr_block.split('\n') {
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some((_, last_val)) = extra_headers.last_mut() {
                last_val.push('\n');
                last_val.push_str(cont);
            }
            continue;
        }
        apply_commit_header_line(
            line,
            &mut tree,
            &mut parents,
            &mut author,
            &mut committer,
            &mut extra_headers,
        )?;
    }

    let tree_oid =
        tree.ok_or_else(|| GitError::CorruptObject("commit missing tree header".to_string()))?;
    Ok(GitCommit {
        tree: tree_oid,
        parents,
        author,
        committer,
        extra_headers,
        message,
    })
}

fn apply_commit_header_line(
    line: &str,
    tree: &mut Option<GitOid20>,
    parents: &mut Vec<GitOid20>,
    author: &mut String,
    committer: &mut String,
    extra_headers: &mut Vec<(String, String)>,
) -> Result<(), GitError> {
    if line.is_empty() {
        return Ok(());
    }
    let Some((key, val)) = line.split_once(' ') else {
        return Err(GitError::CorruptObject(format!(
            "malformed commit header line '{line}'"
        )));
    };
    match key {
        "tree" => {
            *tree = Some(
                GitOid20::from_hex(val.trim())
                    .ok_or_else(|| GitError::CorruptObject("invalid tree OID".to_string()))?,
            );
        }
        "parent" => {
            let p = GitOid20::from_hex(val.trim())
                .ok_or_else(|| GitError::CorruptObject("invalid parent OID".to_string()))?;
            parents.push(p);
        }
        "author" => *author = val.to_string(),
        "committer" => *committer = val.to_string(),
        other => extra_headers.push((other.to_string(), val.to_string())),
    }
    Ok(())
}

/// Unified pure-Rust Git Object Database reader (`MIDX` v1 -> `.idx` v2 + era-rotated `.pack` -> loose).
pub struct OdbReader {
    git_dir: PathBuf,
    midx: Option<MidxV1>,
    midx_to_pack_slot: Vec<Option<usize>>,
    packs: Vec<(PackIdxV2, EraPackReader)>,
    max_object_bytes: usize,
}

impl OdbReader {
    /// Opens a Git directory (`<repo>/.git` or bare `<repo>`) and indexes all `.idx` v2 / `MIDX` v1 packs.
    pub fn open(git_dir: &Path) -> Result<Self, GitError> {
        let pack_dir = git_dir.join("objects").join("pack");
        let mut packs = Vec::new();
        let mut pack_name_to_slot: BTreeMap<String, usize> = BTreeMap::new();

        if pack_dir.is_dir() {
            discover_pack_files(&pack_dir, &mut packs, &mut pack_name_to_slot)?;
        }

        let midx_path = pack_dir.join("multi-pack-index");
        let (midx, midx_to_pack_slot) = if midx_path.is_file() {
            load_midx_mapping(&midx_path, &pack_name_to_slot)?
        } else {
            (None, Vec::new())
        };

        Ok(Self {
            git_dir: git_dir.to_path_buf(),
            midx,
            midx_to_pack_slot,
            packs,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
        })
    }

    /// Reads any loose or packed Git object by `oid`, resolving iterative delta chains automatically.
    pub fn read_object(&mut self, oid: &GitOid20) -> Result<Option<GitObject>, GitError> {
        if let Some((slot, offset)) = self.lookup_packed_location(oid) {
            return self.read_from_pack_slot(slot, offset).map(Some);
        }
        read_loose_object(&self.git_dir, oid, self.max_object_bytes)
    }

    /// Reads a fast header preview (`kind`, `size`, and commit `tree`/`parents`/`committer`),
    /// using loose header short-circuiting when available.
    pub fn read_header_only(
        &mut self,
        oid: &GitOid20,
    ) -> Result<Option<GitHeaderPreview>, GitError> {
        if let Some(preview) = read_loose_header_only(&self.git_dir, oid, DEFAULT_MAX_HEADER_BYTES)?
        {
            return Ok(Some(preview));
        }
        let Some(obj) = self.read_object(oid)? else {
            return Ok(None);
        };
        let mut preview = GitHeaderPreview {
            kind: obj.kind,
            payload_size: obj.data.len(),
            tree: None,
            parents: Vec::new(),
            committer: None,
        };
        if obj.kind == GitObjectKind::Commit
            && let Ok(parsed) = parse_commit(&obj.data)
        {
            preview.tree = Some(parsed.tree);
            preview.parents = parsed.parents;
            preview.committer = Some(parsed.committer);
        }
        Ok(Some(preview))
    }

    /// Walks reachable commits from `tips` in discovery order and builds a compact
    /// [`drongo_graph::CommitTopology`].
    pub fn load_commit_topology(&mut self, tips: &[GitOid20]) -> Result<CommitTopology, GitError> {
        let mut row_of: BTreeMap<GitOid20, u32> = BTreeMap::new();
        let mut oids: Vec<[u8; 20]> = Vec::new();
        let mut raw_parent_oids: Vec<Vec<GitOid20>> = Vec::new();
        let mut queue: VecDeque<GitOid20> = tips.iter().copied().collect();

        while let Some(cur) = queue.pop_front() {
            if row_of.contains_key(&cur) {
                continue;
            }
            let Some(hdr) = self.read_header_only(&cur)? else {
                continue;
            };
            if hdr.kind != GitObjectKind::Commit {
                continue;
            }
            let row = u32::try_from(oids.len()).unwrap_or(u32::MAX);
            row_of.insert(cur, row);
            oids.push(cur.0);
            for &p in &hdr.parents {
                if !row_of.contains_key(&p) {
                    queue.push_back(p);
                }
            }
            raw_parent_oids.push(hdr.parents);
        }

        let parents: Vec<Vec<u32>> = raw_parent_oids
            .into_iter()
            .map(|ps| {
                ps.into_iter()
                    .filter_map(|p| row_of.get(&p).copied())
                    .collect()
            })
            .collect();
        Ok(CommitTopology::from_commits(&oids, &parents))
    }

    fn lookup_packed_location(&self, oid: &GitOid20) -> Option<(usize, u64)> {
        if let Some(ref midx) = self.midx
            && let Some((midx_pack_id, offset)) = midx.lookup(oid)
            && let Some(Some(slot)) = self.midx_to_pack_slot.get(midx_pack_id)
        {
            return Some((*slot, offset));
        }
        for (slot, (idx, _)) in self.packs.iter().enumerate() {
            if let Some(offset) = idx.lookup(oid) {
                return Some((slot, offset));
            }
        }
        None
    }

    fn read_from_pack_slot(&mut self, slot: usize, offset: u64) -> Result<GitObject, GitError> {
        let max_bytes = self.max_object_bytes;
        let mut reader = self.packs[slot].1.try_clone_handle();
        let obj = reader.read_at_offset(offset, max_bytes, &mut |base_oid| {
            self.read_object(base_oid)
        })?;
        self.packs[slot].1 = reader;
        Ok(obj)
    }
}

fn discover_pack_files(
    pack_dir: &Path,
    packs: &mut Vec<(PackIdxV2, EraPackReader)>,
    name_to_slot: &mut BTreeMap<String, usize>,
) -> Result<(), GitError> {
    let mut idx_paths: Vec<PathBuf> = fs::read_dir(pack_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("idx"))
        .collect();
    idx_paths.sort();

    for idx_path in idx_paths {
        let pack_path = idx_path.with_extension("pack");
        if !pack_path.is_file() {
            continue;
        }
        let idx_bytes = fs::read(&idx_path)?;
        let parsed_idx = PackIdxV2::parse(&idx_bytes)?;
        let slot = packs.len();
        if let Some(pack_fname) = pack_path.file_name().and_then(|s| s.to_str()) {
            name_to_slot.insert(pack_fname.to_string(), slot);
        }
        if let Some(idx_fname) = idx_path.file_name().and_then(|s| s.to_str()) {
            name_to_slot.insert(idx_fname.to_string(), slot);
        }
        let reader = EraPackReader::new(pack_path, idx_bytes.len());
        packs.push((parsed_idx, reader));
    }
    Ok(())
}

fn load_midx_mapping(
    midx_path: &Path,
    name_to_slot: &BTreeMap<String, usize>,
) -> Result<(Option<MidxV1>, Vec<Option<usize>>), GitError> {
    let raw = fs::read(midx_path)?;
    let midx = MidxV1::parse(&raw)?;
    let mapping = midx
        .pack_names()
        .iter()
        .map(|name| {
            name_to_slot.get(name).copied().or_else(|| {
                let alt = name.strip_suffix(".idx").map(|s| format!("{s}.pack"))?;
                name_to_slot.get(&alt).copied()
            })
        })
        .collect();
    Ok((Some(midx), mapping))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_tree_directory_slash_sort_and_roundtrip() {
        let oid = GitOid20([0x33; 20]);
        // In Git's tree sort:
        // "foo-a" ('-' = 0x2D) < "foo.rs" ('.' = 0x2E) < "foo" dir ('/' = 0x2F) < "foo0" ('0' = 0x30)
        let entries = vec![
            GitTreeEntry {
                mode: 0o100_644,
                name: "foo0".to_string(),
                oid,
            },
            GitTreeEntry {
                mode: 0o040_000,
                name: "foo".to_string(),
                oid,
            },
            GitTreeEntry {
                mode: 0o100_644,
                name: "foo.rs".to_string(),
                oid,
            },
            GitTreeEntry {
                mode: 0o100_644,
                name: "foo-a".to_string(),
                oid,
            },
        ];

        let encoded = encode_tree(&entries).unwrap();
        // Verify directory mode has NO leading zero ("40000 foo\0").
        assert!(encoded.windows(10).any(|w| w == b"40000 foo\0"));
        assert!(!encoded.windows(11).any(|w| w == b"040000 foo\0"));

        let decoded = parse_tree(&encoded).unwrap();
        let names: Vec<&str> = decoded.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["foo-a", "foo.rs", "foo", "foo0"]);
    }

    #[test]
    fn commit_encode_and_parse_preserves_multiline_gpgsig_header() {
        let commit = GitCommit {
            tree: GitOid20([0x11; 20]),
            parents: vec![GitOid20([0x22; 20])],
            author: "Alice <alice@interlinked.dev> 1767000000 +0000".to_string(),
            committer: "Alice <alice@interlinked.dev> 1767000000 +0000".to_string(),
            extra_headers: vec![(
                "gpgsig".to_string(),
                "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----".to_string(),
            )],
            message: "feat: symbiotic drongo commit\n".to_string(),
        };

        let bytes = encode_commit(&commit);
        let parsed = parse_commit(&bytes).unwrap();
        assert_eq!(parsed, commit);
    }
}
