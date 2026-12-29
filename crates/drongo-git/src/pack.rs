//! Pure-Rust Git `.idx` v2 (`\xfftOc`), `MIDX` v1 (`PNAM`/`OIDF`/`OIDL`/`OOFF`/`LOFF`),
//! iterative `OBJ_OFS_DELTA` & `OBJ_REF_DELTA` delta patch decoder, and era-rotated `.pack` reader.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

use drongo_cas::GitOid20;
use interlinked_crypto::sha1_bytes;

use crate::GitError;
use crate::deflate::{zlib_compress, zlib_decompress_with_consumed};
use crate::odb::{GitObject, GitObjectKind, compute_git_oid};

const IDX_V2_MAGIC: [u8; 4] = [0xFF, b't', b'O', b'c'];
const MIDX_MAGIC: [u8; 4] = *b"MIDX";
const PACK_MAGIC: [u8; 4] = *b"PACK";

const MAX_DELTA_DEPTH: usize = 64;
const PACK_READ_WINDOW_BYTES: usize = 64 * 1024;
const MAX_CACHED_BASE_ENTRIES: usize = 32;
const MAX_CACHED_BASE_BYTES: usize = 8 * 1024 * 1024;

/// Parsed Git `.idx` v2 pack index (`\xfftOc`).
#[derive(Debug, Clone)]
pub struct PackIdxV2 {
    fanout: [u32; 256],
    oids: Vec<[u8; 20]>,
    offsets32: Vec<u32>,
    offsets64: Vec<u64>,
    raw_len: usize,
}

impl PackIdxV2 {
    /// Parses a `.idx` v2 buffer into memory.
    pub fn parse(raw: &[u8]) -> Result<Self, GitError> {
        if raw.len() < 8 + 256 * 4 + 40 {
            return Err(GitError::CorruptPack("idx v2 buffer too short".to_string()));
        }
        if raw[..4] != IDX_V2_MAGIC {
            return Err(GitError::CorruptPack("invalid idx v2 magic".to_string()));
        }
        let version = read_u32_be(raw, 4)?;
        if version != 2 {
            return Err(GitError::CorruptPack(format!(
                "unsupported pack idx version {version}"
            )));
        }

        let fanout = read_fanout_256(raw, 8)?;
        let count = fanout[255] as usize;
        let oids_off: usize = 8 + 256 * 4;
        let crc_off = oids_off
            .checked_add(count.saturating_mul(20))
            .ok_or_else(|| GitError::CorruptPack("idx OID table overflow".to_string()))?;
        let off32_off = crc_off
            .checked_add(count.saturating_mul(4))
            .ok_or_else(|| GitError::CorruptPack("idx CRC table overflow".to_string()))?;
        let off64_off = off32_off
            .checked_add(count.saturating_mul(4))
            .ok_or_else(|| GitError::CorruptPack("idx off32 table overflow".to_string()))?;

        if off64_off + 40 > raw.len() {
            return Err(GitError::CorruptPack("truncated idx v2 tables".to_string()));
        }

        let oids = read_oid_table(raw, oids_off, count)?;
        let (offsets32, max_large_idx) = read_off32_table(raw, off32_off, count)?;
        let large_count = max_large_idx.map_or(0, |m| m + 1);
        let trailer_off = off64_off
            .checked_add(large_count.saturating_mul(8))
            .ok_or_else(|| GitError::CorruptPack("idx off64 overflow".to_string()))?;
        if trailer_off + 40 > raw.len() {
            return Err(GitError::CorruptPack(
                "truncated idx v2 64-bit offset table".to_string(),
            ));
        }
        let offsets64 = read_u64_table(raw, off64_off, large_count)?;

        Ok(Self {
            fanout,
            oids,
            offsets32,
            offsets64,
            raw_len: raw.len(),
        })
    }

    /// Returns the total number of indexed objects.
    #[inline]
    #[must_use]
    pub fn object_count(&self) -> usize {
        self.oids.len()
    }

    /// Returns the byte size of the source `.idx` file.
    #[inline]
    #[must_use]
    pub const fn raw_len(&self) -> usize {
        self.raw_len
    }

    /// Looks up `oid` in `O(log(N / 256))` using the 256-entry first-byte fanout table.
    #[must_use]
    pub fn lookup(&self, oid: &GitOid20) -> Option<u64> {
        let first = usize::from(oid.0[0]);
        let lo = if first == 0 {
            0
        } else {
            self.fanout[first - 1] as usize
        };
        let hi = self.fanout[first] as usize;
        let bucket = self.oids.get(lo..hi)?;
        let rel = bucket.binary_search(&oid.0).ok()?;
        let pos = lo + rel;
        let raw32 = *self.offsets32.get(pos)?;
        if (raw32 & 0x8000_0000) == 0 {
            Some(u64::from(raw32))
        } else {
            let idx64 = (raw32 & 0x7FFF_FFFF) as usize;
            self.offsets64.get(idx64).copied()
        }
    }
}

/// Parsed Git `multi-pack-index` (`MIDX` v1: `PNAM`, `OIDF`, `OIDL`, `OOFF`, optional `LOFF`).
#[derive(Debug, Clone)]
pub struct MidxV1 {
    pack_names: Vec<String>,
    fanout: [u32; 256],
    oids: Vec<[u8; 20]>,
    ooff: Vec<(u32, u32)>,
    loff: Vec<u64>,
}

impl MidxV1 {
    /// Parses a `MIDX` v1 binary buffer.
    pub fn parse(raw: &[u8]) -> Result<Self, GitError> {
        if raw.len() < 12 + 12 + 20 {
            return Err(GitError::CorruptPack("MIDX buffer too short".to_string()));
        }
        if raw[..4] != MIDX_MAGIC {
            return Err(GitError::CorruptPack("invalid MIDX magic".to_string()));
        }
        if raw[4] != 1 || raw[5] != 1 {
            return Err(GitError::CorruptPack(format!(
                "unsupported MIDX version/hash ({}, {})",
                raw[4], raw[5]
            )));
        }
        let num_chunks = usize::from(raw[6]);
        let num_packs = read_u32_be(raw, 8)? as usize;

        let table_end = 12 + (num_chunks + 1) * 12;
        if table_end > raw.len() {
            return Err(GitError::CorruptPack(
                "truncated MIDX chunk table".to_string(),
            ));
        }
        let chunks = parse_midx_chunk_ranges(raw, num_chunks)?;

        let pnam_slice = require_midx_chunk(raw, &chunks, *b"PNAM")?;
        let oidf_slice = require_midx_chunk(raw, &chunks, *b"OIDF")?;
        let oidl_slice = require_midx_chunk(raw, &chunks, *b"OIDL")?;
        let ooff_slice = require_midx_chunk(raw, &chunks, *b"OOFF")?;

        if oidf_slice.len() != 256 * 4 {
            return Err(GitError::CorruptPack("MIDX OIDF size != 1024".to_string()));
        }
        let fanout = read_fanout_256(oidf_slice, 0)?;
        let total = fanout[255] as usize;
        if oidl_slice.len() != total * 20 || ooff_slice.len() != total * 8 {
            return Err(GitError::CorruptPack(
                "MIDX OIDL/OOFF length mismatch".to_string(),
            ));
        }

        let pack_names = parse_pnam_strings(pnam_slice, num_packs)?;
        let oids = read_oid_table(oidl_slice, 0, total)?;
        let ooff = parse_ooff_pairs(ooff_slice, total, num_packs)?;
        let loff = match find_midx_chunk(raw, &chunks, *b"LOFF") {
            Some(s) => read_u64_table(s, 0, s.len() / 8)?,
            None => Vec::new(),
        };

        Ok(Self {
            pack_names,
            fanout,
            oids,
            ooff,
            loff,
        })
    }

    /// Returns the `PNAM` pack filenames indexed by `pack_int_id`.
    #[must_use]
    pub fn pack_names(&self) -> &[String] {
        &self.pack_names
    }

    /// Looks up `oid` in one `O(log N)` search across all packs, returning `(pack_id, pack_offset)`.
    #[must_use]
    pub fn lookup(&self, oid: &GitOid20) -> Option<(usize, u64)> {
        let first = usize::from(oid.0[0]);
        let lo = if first == 0 {
            0
        } else {
            self.fanout[first - 1] as usize
        };
        let hi = self.fanout[first] as usize;
        let bucket = self.oids.get(lo..hi)?;
        let rel = bucket.binary_search(&oid.0).ok()?;
        let &(pack_id, raw_off) = self.ooff.get(lo + rel)?;
        let offset = if (raw_off & 0x8000_0000) == 0 {
            u64::from(raw_off)
        } else {
            *self.loff.get((raw_off & 0x7FFF_FFFF) as usize)?
        };
        Some((pack_id as usize, offset))
    }
}

/// Applies a Git `OBJ_OFS_DELTA` / `OBJ_REF_DELTA` binary patch stream against `base`.
pub fn apply_git_delta(base: &[u8], delta: &[u8]) -> Result<Vec<u8>, GitError> {
    let mut pos = 0usize;
    let src_size = read_delta_varint(delta, &mut pos)?;
    if src_size != base.len() {
        return Err(GitError::CorruptPack(format!(
            "delta base size mismatch: expected {src_size}, actual {}",
            base.len()
        )));
    }
    let dst_size = read_delta_varint(delta, &mut pos)?;
    let mut out = Vec::with_capacity(dst_size.min(16 * 1024 * 1024));

    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;
        if (cmd & 0x80) != 0 {
            let (cp_off, cp_size) = decode_delta_copy(cmd, delta, &mut pos)?;
            let slice = base
                .get(cp_off..cp_off.saturating_add(cp_size))
                .filter(|s| s.len() == cp_size)
                .ok_or_else(|| {
                    GitError::CorruptPack("delta COPY out of base bounds".to_string())
                })?;
            out.extend_from_slice(slice);
        } else if cmd != 0 {
            let lit_len = usize::from(cmd);
            let slice = delta
                .get(pos..pos + lit_len)
                .ok_or_else(|| GitError::CorruptPack("truncated delta INSERT".to_string()))?;
            out.extend_from_slice(slice);
            pos += lit_len;
        } else {
            return Err(GitError::CorruptPack(
                "reserved delta opcode 0x00".to_string(),
            ));
        }
    }

    if out.len() != dst_size {
        return Err(GitError::CorruptPack(format!(
            "delta output size mismatch: expected {dst_size}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

fn read_delta_varint(buf: &[u8], pos: &mut usize) -> Result<usize, GitError> {
    let mut result = 0usize;
    let mut shift = 0u32;
    loop {
        let b = *buf
            .get(*pos)
            .ok_or_else(|| GitError::CorruptPack("truncated delta size varint".to_string()))?;
        *pos += 1;
        if shift >= usize::BITS {
            return Err(GitError::CorruptPack("delta varint overflow".to_string()));
        }
        result |= usize::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

fn decode_delta_copy(cmd: u8, buf: &[u8], pos: &mut usize) -> Result<(usize, usize), GitError> {
    let mut off = 0usize;
    for (bit, shift) in [(0x01u8, 0u32), (0x02, 8), (0x04, 16), (0x08, 24)] {
        if (cmd & bit) != 0 {
            let b = *buf
                .get(*pos)
                .ok_or_else(|| GitError::CorruptPack("truncated delta COPY offset".to_string()))?;
            *pos += 1;
            off |= usize::from(b) << shift;
        }
    }
    let mut size = 0usize;
    for (bit, shift) in [(0x10u8, 0u32), (0x20, 8), (0x40, 16)] {
        if (cmd & bit) != 0 {
            let b = *buf
                .get(*pos)
                .ok_or_else(|| GitError::CorruptPack("truncated delta COPY size".to_string()))?;
            *pos += 1;
            size |= usize::from(b) << shift;
        }
    }
    if size == 0 {
        size = 0x10000;
    }
    Ok((off, size))
}

/// Era-rotated `.pack` chunk reader bounding file-cache and delta-base RSS (`B_rot = 64 + IdxMiB`).
pub struct EraPackReader {
    pack_path: PathBuf,
    rotation_period: usize,
    reads_in_era: usize,
    file: Option<File>,
    base_cache: Vec<(u64, GitObject)>,
    cached_bytes: usize,
}

enum RawPackEntry {
    Base(GitObject),
    OfsDelta { base_offset: u64, delta: Vec<u8> },
    RefDelta { base_oid: GitOid20, delta: Vec<u8> },
}

impl EraPackReader {
    /// Creates an era-rotated reader over `pack_path` calibrated to `idx_bytes`.
    #[must_use]
    pub fn new(pack_path: PathBuf, idx_bytes: usize) -> Self {
        let rotation_period = 64 + (idx_bytes / (1024 * 1024));
        Self {
            pack_path,
            rotation_period,
            reads_in_era: 0,
            file: None,
            base_cache: Vec::new(),
            cached_bytes: 0,
        }
    }

    /// Returns the configured era rotation interval in block reads.
    #[inline]
    #[must_use]
    pub const fn rotation_period(&self) -> usize {
        self.rotation_period
    }

    pub(crate) fn try_clone_handle(&mut self) -> Self {
        Self {
            pack_path: self.pack_path.clone(),
            rotation_period: self.rotation_period,
            reads_in_era: self.reads_in_era,
            file: self.file.take(),
            base_cache: std::mem::take(&mut self.base_cache),
            cached_bytes: self.cached_bytes,
        }
    }

    /// Reads and iteratively reconstructs a packed object at `offset` (up to `max_out` bytes).
    pub fn read_at_offset(
        &mut self,
        offset: u64,
        max_out: usize,
        ref_resolver: &mut dyn FnMut(&GitOid20) -> Result<Option<GitObject>, GitError>,
    ) -> Result<GitObject, GitError> {
        self.advance_era();
        let mut delta_stack: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut cur_offset = offset;

        let mut base_obj = loop {
            if let Some(hit) = self.find_cached_base(cur_offset) {
                break hit;
            }
            if delta_stack.len() >= MAX_DELTA_DEPTH {
                return Err(GitError::CorruptPack(
                    "pack delta chain exceeded maximum depth 64".to_string(),
                ));
            }
            match self.read_raw_entry(cur_offset, max_out)? {
                RawPackEntry::Base(obj) => {
                    self.insert_cached_base(cur_offset, &obj);
                    break obj;
                }
                RawPackEntry::OfsDelta { base_offset, delta } => {
                    delta_stack.push((cur_offset, delta));
                    cur_offset = base_offset;
                }
                RawPackEntry::RefDelta { base_oid, delta } => {
                    delta_stack.push((cur_offset, delta));
                    let resolved = ref_resolver(&base_oid)?.ok_or_else(|| {
                        GitError::CorruptPack(format!("missing REF_DELTA base {base_oid}"))
                    })?;
                    break resolved;
                }
            }
        };

        while let Some((frame_off, delta_bytes)) = delta_stack.pop() {
            let patched = apply_git_delta(&base_obj.data, &delta_bytes)?;
            if patched.len() > max_out {
                return Err(GitError::OutputTooLarge { limit: max_out });
            }
            base_obj = GitObject {
                kind: base_obj.kind,
                data: patched,
            };
            self.insert_cached_base(frame_off, &base_obj);
        }

        Ok(base_obj)
    }

    fn advance_era(&mut self) {
        self.reads_in_era += 1;
        if self.reads_in_era >= self.rotation_period {
            self.reads_in_era = 0;
            self.file = None;
            self.base_cache.clear();
            self.cached_bytes = 0;
        }
    }

    fn find_cached_base(&self, offset: u64) -> Option<GitObject> {
        self.base_cache
            .iter()
            .find(|(off, _)| *off == offset)
            .map(|(_, obj)| obj.clone())
    }

    fn insert_cached_base(&mut self, offset: u64, obj: &GitObject) {
        if obj.data.len() > MAX_CACHED_BASE_BYTES / 2 {
            return;
        }
        while !self.base_cache.is_empty()
            && (self.base_cache.len() >= MAX_CACHED_BASE_ENTRIES
                || self.cached_bytes + obj.data.len() > MAX_CACHED_BASE_BYTES)
        {
            let removed = self.base_cache.remove(0);
            self.cached_bytes = self.cached_bytes.saturating_sub(removed.1.data.len());
        }
        self.cached_bytes += obj.data.len();
        self.base_cache.push((offset, obj.clone()));
    }

    fn read_raw_entry(&mut self, offset: u64, max_out: usize) -> Result<RawPackEntry, GitError> {
        if self.file.is_none() {
            let mut f = File::open(&self.pack_path)?;
            validate_pack_file_header(&mut f)?;
            self.file = Some(f);
        }
        let Some(ref mut file) = self.file else {
            return Err(GitError::CorruptPack("pack handle unavailable".to_string()));
        };
        file.seek(SeekFrom::Start(offset))?;

        let mut window = read_pack_window(file, PACK_READ_WINDOW_BYTES)?;
        let mut hdr_pos = 0usize;
        let (type_id, expected_size) = parse_pack_entry_header(&window, &mut hdr_pos)?;
        if expected_size > max_out {
            return Err(GitError::OutputTooLarge { limit: max_out });
        }

        let extra = match type_id {
            6 => Some(DeltaHeader::Ofs(parse_ofs_negative_varint(
                &window,
                &mut hdr_pos,
                offset,
            )?)),
            7 => Some(DeltaHeader::Ref(parse_ref_oid(&window, &mut hdr_pos)?)),
            1..=4 => None,
            other => {
                return Err(GitError::CorruptPack(format!(
                    "invalid pack object type {other}"
                )));
            }
        };

        let inflated = inflate_from_pack_stream(file, &mut window, hdr_pos, max_out)?;
        match extra {
            None => {
                let kind = pack_type_to_kind(type_id)?;
                if inflated.len() != expected_size {
                    return Err(GitError::CorruptPack(
                        "pack entry inflated size mismatch".to_string(),
                    ));
                }
                Ok(RawPackEntry::Base(GitObject {
                    kind,
                    data: inflated,
                }))
            }
            Some(DeltaHeader::Ofs(base_offset)) => Ok(RawPackEntry::OfsDelta {
                base_offset,
                delta: inflated,
            }),
            Some(DeltaHeader::Ref(base_oid)) => Ok(RawPackEntry::RefDelta {
                base_oid,
                delta: inflated,
            }),
        }
    }
}

enum DeltaHeader {
    Ofs(u64),
    Ref(GitOid20),
}

fn pack_type_to_kind(type_id: u8) -> Result<GitObjectKind, GitError> {
    match type_id {
        1 => Ok(GitObjectKind::Commit),
        2 => Ok(GitObjectKind::Tree),
        3 => Ok(GitObjectKind::Blob),
        4 => Ok(GitObjectKind::Tag),
        _ => Err(GitError::CorruptPack("invalid base pack type".to_string())),
    }
}

fn validate_pack_file_header(file: &mut File) -> Result<(), GitError> {
    let mut hdr = [0u8; 12];
    file.read_exact(&mut hdr)
        .map_err(|_| GitError::CorruptPack("pack shorter than 12-byte header".to_string()))?;
    if hdr[..4] != PACK_MAGIC {
        return Err(GitError::CorruptPack("missing PACK magic".to_string()));
    }
    let ver = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if ver != 2 && ver != 3 {
        return Err(GitError::CorruptPack(format!(
            "unsupported PACK version {ver}"
        )));
    }
    Ok(())
}

fn read_pack_window(file: &mut File, chunk_len: usize) -> Result<Vec<u8>, GitError> {
    let mut buf = vec![0u8; chunk_len];
    let mut total = 0usize;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(GitError::Io(e)),
        }
    }
    buf.truncate(total);
    if buf.is_empty() {
        return Err(GitError::CorruptPack(
            "empty pack entry at offset".to_string(),
        ));
    }
    Ok(buf)
}

fn inflate_from_pack_stream(
    file: &mut File,
    window: &mut Vec<u8>,
    hdr_pos: usize,
    max_out: usize,
) -> Result<Vec<u8>, GitError> {
    loop {
        match zlib_decompress_with_consumed(&window[hdr_pos..], max_out) {
            Ok((data, _)) => return Ok(data),
            Err(GitError::OutputTooLarge { limit }) => {
                return Err(GitError::OutputTooLarge { limit });
            }
            Err(err) => {
                let more = read_more_bytes(file, PACK_READ_WINDOW_BYTES)?;
                if more.is_empty() {
                    return Err(err);
                }
                window.extend_from_slice(&more);
            }
        }
    }
}

fn read_more_bytes(file: &mut File, len: usize) -> Result<Vec<u8>, GitError> {
    let mut extra = vec![0u8; len];
    let n = file.read(&mut extra)?;
    extra.truncate(n);
    Ok(extra)
}

fn parse_pack_entry_header(buf: &[u8], pos: &mut usize) -> Result<(u8, usize), GitError> {
    let b0 = *buf
        .get(*pos)
        .ok_or_else(|| GitError::CorruptPack("truncated pack entry header".to_string()))?;
    *pos += 1;
    let type_id = (b0 >> 4) & 0x07;
    let mut size = usize::from(b0 & 0x0F);
    let mut shift = 4u32;
    let mut prev = b0;
    while (prev & 0x80) != 0 {
        let b = *buf
            .get(*pos)
            .ok_or_else(|| GitError::CorruptPack("truncated pack size varint".to_string()))?;
        *pos += 1;
        if shift >= usize::BITS {
            return Err(GitError::CorruptPack(
                "pack size varint overflow".to_string(),
            ));
        }
        size |= usize::from(b & 0x7F) << shift;
        shift += 7;
        prev = b;
    }
    Ok((type_id, size))
}

/// Parses Git's bijective base-128 `OBJ_OFS_DELTA` negative offset varint (`+1` continuation bias).
fn parse_ofs_negative_varint(
    buf: &[u8],
    pos: &mut usize,
    entry_offset: u64,
) -> Result<u64, GitError> {
    let mut b = *buf
        .get(*pos)
        .ok_or_else(|| GitError::CorruptPack("truncated OFS_DELTA offset".to_string()))?;
    *pos += 1;
    let mut neg = u64::from(b & 0x7F);
    while (b & 0x80) != 0 {
        b = *buf
            .get(*pos)
            .ok_or_else(|| GitError::CorruptPack("truncated OFS_DELTA continuation".to_string()))?;
        *pos += 1;
        neg = neg
            .checked_add(1)
            .and_then(|v| v.checked_shl(7))
            .ok_or_else(|| GitError::CorruptPack("OFS_DELTA offset overflow".to_string()))?
            | u64::from(b & 0x7F);
    }
    if neg == 0 || neg > entry_offset {
        return Err(GitError::CorruptPack(
            "invalid OFS_DELTA base offset".to_string(),
        ));
    }
    Ok(entry_offset - neg)
}

fn parse_ref_oid(buf: &[u8], pos: &mut usize) -> Result<GitOid20, GitError> {
    let slice = buf
        .get(*pos..*pos + 20)
        .ok_or_else(|| GitError::CorruptPack("truncated REF_DELTA OID".to_string()))?;
    *pos += 20;
    let mut raw = [0u8; 20];
    raw.copy_from_slice(slice);
    Ok(GitOid20(raw))
}

/// Synthesizes a valid Git `.pack` v2 and matching `.idx` v2 pair from `(kind, payload)` objects
/// (used for standalone `.drongo` Git push synthesis and hermetic pack tests).
pub fn build_pack_and_idx_v2(
    objects: &[(GitObjectKind, Vec<u8>)],
) -> Result<(Vec<u8>, Vec<u8>), GitError> {
    let count_u32 = u32::try_from(objects.len())
        .map_err(|_| GitError::CorruptPack("too many pack objects".to_string()))?;
    let mut pack = Vec::new();
    pack.extend_from_slice(&PACK_MAGIC);
    pack.extend_from_slice(&2u32.to_be_bytes());
    pack.extend_from_slice(&count_u32.to_be_bytes());

    let mut entries_meta: Vec<([u8; 20], u32, u64)> = Vec::with_capacity(objects.len());
    for (kind, data) in objects {
        let offset = u64::try_from(pack.len()).unwrap_or(u64::MAX);
        let entry_start = pack.len();
        encode_pack_base_header(*kind, data.len(), &mut pack);
        pack.extend_from_slice(&zlib_compress(data));
        let crc = crc32_zlib(&pack[entry_start..]);
        let oid = compute_git_oid(*kind, data);
        entries_meta.push((oid.0, crc, offset));
    }

    let pack_sha1 = sha1_bytes(&pack);
    pack.extend_from_slice(&pack_sha1);

    entries_meta.sort_by_key(|e| e.0);
    let idx = encode_idx_v2(&entries_meta, &pack_sha1);
    Ok((pack, idx))
}

fn encode_pack_base_header(kind: GitObjectKind, mut size: usize, out: &mut Vec<u8>) {
    let type_bits: u8 = match kind {
        GitObjectKind::Commit => 1,
        GitObjectKind::Tree => 2,
        GitObjectKind::Blob => 3,
        GitObjectKind::Tag => 4,
    };
    let mut first = (type_bits << 4) | ((size & 0x0F) as u8);
    size >>= 4;
    if size > 0 {
        first |= 0x80;
    }
    out.push(first);
    while size > 0 {
        let mut b = (size & 0x7F) as u8;
        size >>= 7;
        if size > 0 {
            b |= 0x80;
        }
        out.push(b);
    }
}

fn encode_idx_v2(sorted_entries: &[([u8; 20], u32, u64)], pack_sha1: &[u8; 20]) -> Vec<u8> {
    let mut idx = Vec::new();
    idx.extend_from_slice(&IDX_V2_MAGIC);
    idx.extend_from_slice(&2u32.to_be_bytes());

    let mut fanout = [0u32; 256];
    for (oid, _, _) in sorted_entries {
        fanout[usize::from(oid[0])] += 1;
    }
    let mut cum = 0u32;
    for slot in &mut fanout {
        cum += *slot;
        idx.extend_from_slice(&cum.to_be_bytes());
    }

    for (oid, _, _) in sorted_entries {
        idx.extend_from_slice(oid);
    }
    for (_, crc, _) in sorted_entries {
        idx.extend_from_slice(&crc.to_be_bytes());
    }

    let mut large64 = Vec::new();
    for &(_, _, off) in sorted_entries {
        if off < 0x8000_0000 {
            idx.extend_from_slice(&(off as u32).to_be_bytes());
        } else {
            let slot = (large64.len() as u32) | 0x8000_0000;
            large64.push(off);
            idx.extend_from_slice(&slot.to_be_bytes());
        }
    }
    for off64 in large64 {
        idx.extend_from_slice(&off64.to_be_bytes());
    }

    idx.extend_from_slice(pack_sha1);
    let idx_sha1 = sha1_bytes(&idx);
    idx.extend_from_slice(&idx_sha1);
    idx
}

fn crc32_zlib(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// ---------------------------------------------------------------------------
// Table & MIDX parsing helpers
// ---------------------------------------------------------------------------

fn read_u32_be(raw: &[u8], off: usize) -> Result<u32, GitError> {
    let s = raw
        .get(off..off + 4)
        .ok_or_else(|| GitError::CorruptPack("unexpected EOF reading u32".to_string()))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_be(raw: &[u8], off: usize) -> Result<u64, GitError> {
    let s = raw
        .get(off..off + 8)
        .ok_or_else(|| GitError::CorruptPack("unexpected EOF reading u64".to_string()))?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_fanout_256(raw: &[u8], start: usize) -> Result<[u32; 256], GitError> {
    let mut fanout = [0u32; 256];
    let mut prev = 0u32;
    for (i, slot) in fanout.iter_mut().enumerate() {
        let v = read_u32_be(raw, start + i * 4)?;
        if v < prev {
            return Err(GitError::CorruptPack(
                "non-monotonic fanout table".to_string(),
            ));
        }
        prev = v;
        *slot = v;
    }
    Ok(fanout)
}

fn read_oid_table(raw: &[u8], start: usize, count: usize) -> Result<Vec<[u8; 20]>, GitError> {
    let mut oids = Vec::with_capacity(count.min(65_536));
    for i in 0..count {
        let pos = start + i * 20;
        let slice = raw
            .get(pos..pos + 20)
            .ok_or_else(|| GitError::CorruptPack("truncated OID table".to_string()))?;
        let mut oid = [0u8; 20];
        oid.copy_from_slice(slice);
        oids.push(oid);
    }
    Ok(oids)
}

fn read_off32_table(
    raw: &[u8],
    start: usize,
    count: usize,
) -> Result<(Vec<u32>, Option<usize>), GitError> {
    let mut offsets32 = Vec::with_capacity(count.min(65_536));
    let mut max_large: Option<usize> = None;
    for i in 0..count {
        let v = read_u32_be(raw, start + i * 4)?;
        if (v & 0x8000_0000) != 0 {
            let idx = (v & 0x7FFF_FFFF) as usize;
            max_large = Some(max_large.map_or(idx, |m| m.max(idx)));
        }
        offsets32.push(v);
    }
    Ok((offsets32, max_large))
}

fn read_u64_table(raw: &[u8], start: usize, count: usize) -> Result<Vec<u64>, GitError> {
    let mut out = Vec::with_capacity(count.min(65_536));
    for i in 0..count {
        out.push(read_u64_be(raw, start + i * 8)?);
    }
    Ok(out)
}

type ChunkEntry = ([u8; 4], usize, usize);

fn parse_midx_chunk_ranges(raw: &[u8], num_chunks: usize) -> Result<Vec<ChunkEntry>, GitError> {
    let mut entries = Vec::with_capacity(num_chunks + 1);
    for i in 0..=num_chunks {
        let pos = 12 + i * 12;
        let mut id = [0u8; 4];
        id.copy_from_slice(&raw[pos..pos + 4]);
        let off = usize::try_from(read_u64_be(raw, pos + 4)?)
            .map_err(|_| GitError::CorruptPack("MIDX chunk offset overflow".to_string()))?;
        entries.push((id, off));
    }
    let mut ranges = Vec::with_capacity(num_chunks);
    for i in 0..num_chunks {
        let (id, start) = entries[i];
        let (_, end) = entries[i + 1];
        if end < start || end > raw.len() {
            return Err(GitError::CorruptPack(
                "invalid MIDX chunk bounds".to_string(),
            ));
        }
        ranges.push((id, start, end));
    }
    Ok(ranges)
}

fn find_midx_chunk<'a>(raw: &'a [u8], chunks: &[ChunkEntry], id: [u8; 4]) -> Option<&'a [u8]> {
    chunks
        .iter()
        .find(|(cid, _, _)| *cid == id)
        .map(|&(_, start, end)| &raw[start..end])
}

fn require_midx_chunk<'a>(
    raw: &'a [u8],
    chunks: &[ChunkEntry],
    id: [u8; 4],
) -> Result<&'a [u8], GitError> {
    find_midx_chunk(raw, chunks, id).ok_or_else(|| {
        GitError::CorruptPack(format!(
            "missing required MIDX chunk {}",
            String::from_utf8_lossy(&id)
        ))
    })
}

fn parse_pnam_strings(pnam: &[u8], num_packs: usize) -> Result<Vec<String>, GitError> {
    let mut names = Vec::with_capacity(num_packs);
    for part in pnam.split(|&b| b == 0) {
        if part.is_empty() {
            continue;
        }
        names.push(String::from_utf8_lossy(part).into_owned());
        if names.len() == num_packs {
            break;
        }
    }
    if names.len() != num_packs {
        return Err(GitError::CorruptPack(
            "MIDX PNAM pack count mismatch".to_string(),
        ));
    }
    Ok(names)
}

fn parse_ooff_pairs(
    ooff: &[u8],
    total: usize,
    num_packs: usize,
) -> Result<Vec<(u32, u32)>, GitError> {
    let mut pairs = Vec::with_capacity(total.min(65_536));
    for i in 0..total {
        let pack_id = read_u32_be(ooff, i * 8)?;
        if (pack_id as usize) >= num_packs {
            return Err(GitError::CorruptPack(
                "MIDX OOFF pack_id out of bounds".to_string(),
            ));
        }
        let off32 = read_u32_be(ooff, i * 8 + 4)?;
        pairs.push((pack_id, off32));
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::odb::OdbReader;

    static PACK_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn apply_git_delta_handles_copy_64k_zero_size_and_insert_opcodes() {
        let base = vec![b'X'; 70_000];
        // Build delta: src_size=70000, dst_size=65541, COPY(off=0, size=0 => 65536) + INSERT("hello")
        let mut delta = Vec::new();
        // LEB128(70_000): 70000 = 0x11170 -> low7=0x70|0x80=0xF0, mid7=0x22|0x80=0xA2, hi=0x04
        delta.extend_from_slice(&[0xF0, 0xA2, 0x04]);
        // LEB128(65_541): 65541 = 0x10005 -> low7=0x05|0x80=0x85, mid7=0x00|0x80=0x80, hi=0x04
        delta.extend_from_slice(&[0x85, 0x80, 0x04]);
        // COPY opcode 0x80 with 0 offset bits and 0 size bits => off=0, size=0x10000 (65536)!
        delta.push(0x80);
        // INSERT 5 literal bytes "hello"
        delta.push(5);
        delta.extend_from_slice(b"hello");

        let out = apply_git_delta(&base, &delta).unwrap();
        assert_eq!(out.len(), 65_541);
        assert_eq!(&out[..65_536], &base[..65_536]);
        assert_eq!(&out[65_536..], b"hello");
    }

    #[test]
    fn pack_v2_idx_v2_ofs_delta_and_midx_v1_roundtrip() {
        let seq = PACK_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("drongo-git-pack-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let pack_dir = dir.join("objects/pack");
        fs::create_dir_all(&pack_dir).unwrap();

        let blob_a = b"alpha base content for packfile\n".to_vec();
        let blob_b = b"beta second object in packfile\n".to_vec();
        let oid_a = compute_git_oid(GitObjectKind::Blob, &blob_a);
        let oid_b = compute_git_oid(GitObjectKind::Blob, &blob_b);

        let (pack_bytes, idx_bytes) = build_pack_and_idx_v2(&[
            (GitObjectKind::Blob, blob_a.clone()),
            (GitObjectKind::Blob, blob_b.clone()),
        ])
        .unwrap();

        fs::write(pack_dir.join("pack-test.pack"), &pack_bytes).unwrap();
        fs::write(pack_dir.join("pack-test.idx"), &idx_bytes).unwrap();

        // Build a synthetic MIDX v1 indexing `pack-test.idx` as well!
        let idx = PackIdxV2::parse(&idx_bytes).unwrap();
        let off_a = idx.lookup(&oid_a).unwrap() as u32;
        let off_b = idx.lookup(&oid_b).unwrap() as u32;
        let midx_bytes =
            synthesize_test_midx("pack-test.pack\0", &[(oid_a, off_a), (oid_b, off_b)]);
        let midx = MidxV1::parse(&midx_bytes).unwrap();
        assert_eq!(midx.lookup(&oid_a), Some((0, u64::from(off_a))));
        assert_eq!(midx.lookup(&oid_b), Some((0, u64::from(off_b))));
        fs::write(pack_dir.join("multi-pack-index"), &midx_bytes).unwrap();

        let mut odb = OdbReader::open(&dir).unwrap();
        assert_eq!(odb.read_object(&oid_a).unwrap().unwrap().data, blob_a);
        assert_eq!(odb.read_object(&oid_b).unwrap().unwrap().data, blob_b);

        let _ = fs::remove_dir_all(&dir);
    }

    fn synthesize_test_midx(pnam_nul: &str, items: &[(GitOid20, u32)]) -> Vec<u8> {
        let mut sorted = items.to_vec();
        sorted.sort_by_key(|(o, _)| o.0);

        let pnam = pnam_nul.as_bytes();
        let mut fanout = [0u32; 256];
        for (oid, _) in &sorted {
            fanout[usize::from(oid.0[0])] += 1;
        }
        let mut oidf = Vec::with_capacity(1024);
        let mut cum = 0u32;
        for f in fanout {
            cum += f;
            oidf.extend_from_slice(&cum.to_be_bytes());
        }
        let mut oidl = Vec::new();
        let mut ooff = Vec::new();
        for (oid, off) in &sorted {
            oidl.extend_from_slice(&oid.0);
            ooff.extend_from_slice(&0u32.to_be_bytes());
            ooff.extend_from_slice(&off.to_be_bytes());
        }

        // Header (12B) + 5 chunk table entries (60B) = 72
        let off_pnam = 72usize;
        let off_oidf = off_pnam + pnam.len();
        let off_oidl = off_oidf + oidf.len();
        let off_ooff = off_oidl + oidl.len();
        let off_end = off_ooff + ooff.len();

        let mut buf = Vec::new();
        buf.extend_from_slice(b"MIDX");
        buf.extend_from_slice(&[1, 1, 4, 0]);
        buf.extend_from_slice(&1u32.to_be_bytes());

        for (id, off) in [
            (*b"PNAM", off_pnam),
            (*b"OIDF", off_oidf),
            (*b"OIDL", off_oidl),
            (*b"OOFF", off_ooff),
            ([0, 0, 0, 0], off_end),
        ] {
            buf.extend_from_slice(&id);
            buf.extend_from_slice(&(off as u64).to_be_bytes());
        }
        buf.extend_from_slice(pnam);
        buf.extend_from_slice(&oidf);
        buf.extend_from_slice(&oidl);
        buf.extend_from_slice(&ooff);
        buf.extend_from_slice(&[0u8; 20]);
        buf
    }
}
