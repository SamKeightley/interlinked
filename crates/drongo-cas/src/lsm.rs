//! `O(1)`-RAM Merkle Mountain Range (`MmrAccumulator`) and 7-level sorted-run LSM `DiskStateStore`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use interlinked_crypto::{blake3_hash, ct_eq, siphash24};

use crate::CasError;

/// Maximum sorted-run compaction levels in [`DiskStateStore`] (`L0..L6`).
pub const MAX_LSM_LEVELS: usize = 7;

const DEFAULT_FLUSH_THRESHOLD_BYTES: usize = 256 * 1024;
const LEVEL_COMPACTION_FANOUT: usize = 4;
const SST_MAGIC: [u8; 8] = *b"DRGSST01";
const MANIFEST_MAGIC: [u8; 8] = *b"DRGMAN01";
const MEMWAL_MAGIC: [u8; 8] = *b"DRGMWL01";

// ============================================================================================== //
// O(1)-RAM Merkle Mountain Range (MmrAccumulator)
// ============================================================================================== //

/// `O(1)`-RAM Merkle Mountain Range maintaining at most 64 active mountain peaks (`<= 2^64 - 1` leaves).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmrAccumulator {
    peaks: [Option<[u8; 32]>; 64],
    leaf_count: u64,
}

impl Default for MmrAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl MmrAccumulator {
    /// Creates an empty `MmrAccumulator` with zero leaves.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            peaks: [None; 64],
            leaf_count: 0,
        }
    }

    /// Total leaves appended so far.
    #[inline]
    #[must_use]
    pub const fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    /// Number of active mountain peaks (always equal to `leaf_count.count_ones()`).
    #[inline]
    #[must_use]
    pub fn peak_count(&self) -> u32 {
        self.peaks.iter().filter(|p| p.is_some()).count() as u32
    }

    /// Appends `leaf_payload` in `O(1)` amortized time and returns its 0-based leaf index.
    pub fn append_leaf(&mut self, leaf_payload: &[u8]) -> u64 {
        let leaf_idx = self.leaf_count;
        let mut current = hash_mmr_leaf(leaf_idx, leaf_payload);
        let mut height = 0usize;

        while height < self.peaks.len() {
            if let Some(left_peak) = self.peaks[height].take() {
                current = hash_mmr_parent(&left_peak, &current);
                height += 1;
            } else {
                self.peaks[height] = Some(current);
                break;
            }
        }
        self.leaf_count = self.leaf_count.saturating_add(1);
        leaf_idx
    }

    /// Bags all active peaks right-to-left into a canonical 32-byte MMR root digest.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut acc: Option<[u8; 32]> = None;
        for peak in self.peaks.iter().flatten() {
            acc = Some(match acc {
                None => *peak,
                Some(right_bag) => hash_mmr_bag(peak, &right_bag),
            });
        }
        acc.unwrap_or([0u8; 32])
    }
}

fn hash_mmr_leaf(leaf_idx: u64, payload: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(9 + payload.len());
    buf.push(0x00);
    buf.extend_from_slice(&leaf_idx.to_le_bytes());
    buf.extend_from_slice(payload);
    blake3_hash(&buf)
}

fn hash_mmr_parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    blake3_hash(&buf)
}

fn hash_mmr_bag(left_peak: &[u8; 32], right_bag: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x02;
    buf[1..33].copy_from_slice(left_peak);
    buf[33..65].copy_from_slice(right_bag);
    blake3_hash(&buf)
}

// ============================================================================================== //
// 256-Bit SipHash Bloom Filter & Sorted SSTable Codec
// ============================================================================================== //

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct MiniBloom256([u64; 4]);

impl MiniBloom256 {
    fn insert(&mut self, key: &[u8]) {
        for (k0, k1) in [
            (0x1111_2222_3333_4444, 0x5555_6666_7777_8888),
            (0x9999_aaaa_bbbb_cccc, 0xdddd_eeee_ffff_0001),
        ] {
            let bit = (siphash24(k0, k1, key) as usize) & 255;
            self.0[bit >> 6] |= 1u64 << (bit & 63);
        }
    }

    fn may_contain(&self, key: &[u8]) -> bool {
        for (k0, k1) in [
            (0x1111_2222_3333_4444, 0x5555_6666_7777_8888),
            (0x9999_aaaa_bbbb_cccc, 0xdddd_eeee_ffff_0001),
        ] {
            let bit = (siphash24(k0, k1, key) as usize) & 255;
            if (self.0[bit >> 6] & (1u64 << (bit & 63))) == 0 {
                return false;
            }
        }
        true
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, lane) in self.0.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&lane.to_le_bytes());
        }
        out
    }

    fn from_bytes(raw: &[u8]) -> Self {
        let mut lanes = [0u64; 4];
        for (i, lane) in lanes.iter_mut().enumerate() {
            let o = i * 8;
            *lane = u64::from_le_bytes([
                raw[o],
                raw[o + 1],
                raw[o + 2],
                raw[o + 3],
                raw[o + 4],
                raw[o + 5],
                raw[o + 6],
                raw[o + 7],
            ]);
        }
        Self(lanes)
    }
}

#[derive(Debug, Clone)]
struct SstRunMeta {
    id: u64,
    level: usize,
    path: PathBuf,
    min_key: Vec<u8>,
    max_key: Vec<u8>,
    bloom: MiniBloom256,
}

type SstEntries = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

fn write_sst_file(
    path: &Path,
    entries: &SstEntries,
) -> Result<(Vec<u8>, Vec<u8>, MiniBloom256), CasError> {
    let mut bloom = MiniBloom256::default();
    let mut min_key = Vec::new();
    let mut max_key = Vec::new();
    let mut body = Vec::new();
    body.extend_from_slice(&SST_MAGIC);
    let count = u32::try_from(entries.len())
        .map_err(|_| CasError::InvalidArgument("SST entry count overflow"))?;
    body.extend_from_slice(&count.to_le_bytes());

    for (idx, (k, v)) in entries.iter().enumerate() {
        if idx == 0 {
            min_key.clone_from(k);
        }
        max_key.clone_from(k);
        bloom.insert(k);
        let k_len =
            u32::try_from(k.len()).map_err(|_| CasError::InvalidArgument("SST key too large"))?;
        body.extend_from_slice(&k_len.to_le_bytes());
        body.extend_from_slice(k);
        match v {
            Some(bytes) => {
                body.push(1);
                let v_len = u32::try_from(bytes.len())
                    .map_err(|_| CasError::InvalidArgument("SST value too large"))?;
                body.extend_from_slice(&v_len.to_le_bytes());
                body.extend_from_slice(bytes);
            }
            None => body.push(0),
        }
    }

    body.extend_from_slice(&bloom.to_bytes());
    let digest = blake3_hash(&body);
    body.extend_from_slice(&digest);
    atomic_write_file(path, &body)?;
    Ok((min_key, max_key, bloom))
}

fn read_sst_entries(path: &Path) -> Result<(SstEntries, MiniBloom256), CasError> {
    let raw = fs::read(path)?;
    if raw.len() < 8 + 4 + 32 + 32 || raw[..8] != SST_MAGIC {
        return Err(CasError::CorruptData("invalid SSTable header".into()));
    }
    let digest_off = raw.len() - 32;
    let bloom_off = digest_off - 32;
    let mut expected = [0u8; 32];
    expected.copy_from_slice(&raw[digest_off..]);
    let actual = blake3_hash(&raw[..digest_off]);
    if !ct_eq(&actual, &expected) {
        return Err(CasError::IntegrityMismatch { expected, actual });
    }

    let bloom = MiniBloom256::from_bytes(&raw[bloom_off..digest_off]);
    let count = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let mut pos = 12usize;
    let mut entries = BTreeMap::new();

    for _ in 0..count {
        let k = read_len_prefixed(&raw[..bloom_off], &mut pos)?;
        let tag = *raw
            .get(pos)
            .ok_or_else(|| CasError::CorruptData("truncated SSTable value tag".into()))?;
        pos += 1;
        let val = if tag == 1 {
            Some(read_len_prefixed(&raw[..bloom_off], &mut pos)?)
        } else if tag == 0 {
            None
        } else {
            return Err(CasError::CorruptData(
                "invalid SSTable tombstone tag".into(),
            ));
        };
        entries.insert(k, val);
    }
    if pos != bloom_off {
        return Err(CasError::CorruptData(
            "trailing bytes inside SSTable body".into(),
        ));
    }
    Ok((entries, bloom))
}

fn read_len_prefixed(buf: &[u8], pos: &mut usize) -> Result<Vec<u8>, CasError> {
    let len_end = pos
        .checked_add(4)
        .ok_or_else(|| CasError::CorruptData("length offset overflow".into()))?;
    let lb = buf
        .get(*pos..len_end)
        .ok_or_else(|| CasError::CorruptData("truncated length prefix".into()))?;
    let len = u32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]) as usize;
    let end = len_end
        .checked_add(len)
        .ok_or_else(|| CasError::CorruptData("slice end overflow".into()))?;
    let slice = buf
        .get(len_end..end)
        .ok_or_else(|| CasError::CorruptData("truncated variable slice".into()))?;
    *pos = end;
    Ok(slice.to_vec())
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<(), CasError> {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

// ============================================================================================== //
// 7-Level Sorted-Run LSM DiskStateStore
// ============================================================================================== //

/// Persistent 7-level sorted-run Log-Structured Merge (LSM) key-value store.
pub struct DiskStateStore {
    root: PathBuf,
    memtable: SstEntries,
    memtable_bytes: usize,
    flush_threshold_bytes: usize,
    next_sst_id: u64,
    levels: [Vec<SstRunMeta>; MAX_LSM_LEVELS],
}

impl DiskStateStore {
    /// Opens or initializes a 7-level LSM `DiskStateStore` rooted at `root`.
    pub fn open(root: &Path) -> Result<Self, CasError> {
        Self::open_with_threshold(root, DEFAULT_FLUSH_THRESHOLD_BYTES)
    }

    /// Opens or initializes a `DiskStateStore` with an explicit memtable flush threshold.
    pub fn open_with_threshold(
        root: &Path,
        flush_threshold_bytes: usize,
    ) -> Result<Self, CasError> {
        fs::create_dir_all(root)?;
        let mut store = Self {
            root: root.to_path_buf(),
            memtable: BTreeMap::new(),
            memtable_bytes: 0,
            flush_threshold_bytes: flush_threshold_bytes.max(64),
            next_sst_id: 1,
            levels: std::array::from_fn(|_| Vec::new()),
        };
        store.load_manifest()?;
        store.replay_memtable_wal()?;
        Ok(store)
    }

    /// Inserts or updates `key -> value`, journaling to the memtable WAL and triggering compaction
    /// when `memtable_bytes >= flush_threshold_bytes`.
    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), CasError> {
        self.append_memwal_entry(key, Some(value))?;
        self.memtable_bytes = self
            .memtable_bytes
            .saturating_add(key.len() + value.len() + 8);
        self.memtable.insert(key.to_vec(), Some(value.to_vec()));
        if self.memtable_bytes >= self.flush_threshold_bytes {
            self.flush()?;
        }
        Ok(())
    }

    /// Writes a deletion tombstone for `key`.
    pub fn delete(&mut self, key: &[u8]) -> Result<(), CasError> {
        self.append_memwal_entry(key, None)?;
        self.memtable_bytes = self.memtable_bytes.saturating_add(key.len() + 8);
        self.memtable.insert(key.to_vec(), None);
        if self.memtable_bytes >= self.flush_threshold_bytes {
            self.flush()?;
        }
        Ok(())
    }

    /// Point-queries `key` across the active memtable and levels `L0..L6` (newest to oldest).
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, CasError> {
        if let Some(entry) = self.memtable.get(key) {
            return Ok(entry.clone());
        }

        for level_runs in &self.levels {
            for run in level_runs.iter().rev() {
                if key < run.min_key.as_slice() || key > run.max_key.as_slice() {
                    continue;
                }
                if !run.bloom.may_contain(key) {
                    continue;
                }
                let (mut entries, _) = read_sst_entries(&run.path)?;
                if let Some(found) = entries.remove(key) {
                    return Ok(found);
                }
            }
        }
        Ok(None)
    }

    /// Scans all live `(key, value)` pairs matching `prefix` in lexicographical order.
    #[allow(clippy::type_complexity)]
    pub fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CasError> {
        let mut merged: SstEntries = BTreeMap::new();
        for level_runs in self.levels.iter().rev() {
            for run in level_runs {
                let (entries, _) = read_sst_entries(&run.path)?;
                for (k, v) in entries {
                    if k.starts_with(prefix) {
                        merged.insert(k, v);
                    }
                }
            }
        }
        for (k, v) in &self.memtable {
            if k.starts_with(prefix) {
                merged.insert(k.clone(), v.clone());
            }
        }
        Ok(merged
            .into_iter()
            .filter_map(|(k, v)| v.map(|bytes| (k, bytes)))
            .collect())
    }

    /// Flushes the active memtable into an `L0` sorted run and cascades leveled compaction.
    pub fn flush(&mut self) -> Result<(), CasError> {
        if self.memtable.is_empty() {
            return Ok(());
        }
        let entries = std::mem::take(&mut self.memtable);
        self.memtable_bytes = 0;

        let id = self.alloc_sst_id();
        let path = self.sst_path(0, id);
        let (min_key, max_key, bloom) = write_sst_file(&path, &entries)?;
        self.levels[0].push(SstRunMeta {
            id,
            level: 0,
            path,
            min_key,
            max_key,
            bloom,
        });

        self.compact_cascading()?;
        self.write_manifest()?;
        self.reset_memwal()
    }

    /// Active sorted-run counts across `[L0..L6]`.
    #[must_use]
    pub fn level_run_counts(&self) -> [usize; MAX_LSM_LEVELS] {
        std::array::from_fn(|lvl| self.levels[lvl].len())
    }

    fn alloc_sst_id(&mut self) -> u64 {
        let id = self.next_sst_id;
        self.next_sst_id = self.next_sst_id.saturating_add(1);
        id
    }

    fn sst_path(&self, level: usize, id: u64) -> PathBuf {
        self.root.join(format!("sst-L{level}-{id:08}.dat"))
    }

    fn manifest_path(&self) -> PathBuf {
        self.root.join("MANIFEST")
    }

    fn memwal_path(&self) -> PathBuf {
        self.root.join("memtable.wal")
    }

    fn compact_cascading(&mut self) -> Result<(), CasError> {
        for lvl in 0..(MAX_LSM_LEVELS - 1) {
            if self.levels[lvl].len() < LEVEL_COMPACTION_FANOUT {
                continue;
            }
            self.compact_level_into_next(lvl)?;
        }
        Ok(())
    }

    fn compact_level_into_next(&mut self, lvl: usize) -> Result<(), CasError> {
        let target_lvl = lvl + 1;
        let drop_tombstones = (target_lvl + 1..MAX_LSM_LEVELS).all(|hi| self.levels[hi].is_empty())
            && self.levels[target_lvl].is_empty();

        let mut merged: SstEntries = BTreeMap::new();
        for existing in &self.levels[target_lvl] {
            let (entries, _) = read_sst_entries(&existing.path)?;
            merged.extend(entries);
        }
        for incoming in &self.levels[lvl] {
            let (entries, _) = read_sst_entries(&incoming.path)?;
            merged.extend(entries);
        }
        if drop_tombstones {
            merged.retain(|_, v| v.is_some());
        }

        let old_target = std::mem::take(&mut self.levels[target_lvl]);
        let old_source = std::mem::take(&mut self.levels[lvl]);

        if !merged.is_empty() {
            let id = self.alloc_sst_id();
            let path = self.sst_path(target_lvl, id);
            let (min_key, max_key, bloom) = write_sst_file(&path, &merged)?;
            self.levels[target_lvl].push(SstRunMeta {
                id,
                level: target_lvl,
                path,
                min_key,
                max_key,
                bloom,
            });
        }

        for obsolete in old_source.into_iter().chain(old_target) {
            let _ = fs::remove_file(&obsolete.path);
        }
        Ok(())
    }

    fn write_manifest(&self) -> Result<(), CasError> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&MANIFEST_MAGIC);
        buf.extend_from_slice(&self.next_sst_id.to_le_bytes());
        let total_runs: u32 = self.levels.iter().map(|v| v.len() as u32).sum();
        buf.extend_from_slice(&total_runs.to_le_bytes());
        for level_runs in &self.levels {
            for run in level_runs {
                buf.push(run.level as u8);
                buf.extend_from_slice(&run.id.to_le_bytes());
            }
        }
        let digest = blake3_hash(&buf);
        buf.extend_from_slice(&digest);
        atomic_write_file(&self.manifest_path(), &buf)
    }

    fn load_manifest(&mut self) -> Result<(), CasError> {
        let path = self.manifest_path();
        if !path.exists() {
            return Ok(());
        }
        let raw = fs::read(&path)?;
        if raw.len() < 8 + 8 + 4 + 32 || raw[..8] != MANIFEST_MAGIC {
            return Err(CasError::CorruptData("corrupt LSM MANIFEST header".into()));
        }
        let body_end = raw.len() - 32;
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&raw[body_end..]);
        let actual = blake3_hash(&raw[..body_end]);
        if !ct_eq(&actual, &expected) {
            return Err(CasError::IntegrityMismatch { expected, actual });
        }

        self.next_sst_id = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        let run_count = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]) as usize;
        let mut pos = 20usize;
        for _ in 0..run_count {
            let slice = raw
                .get(pos..pos + 9)
                .ok_or_else(|| CasError::CorruptData("truncated LSM MANIFEST entry".into()))?;
            pos += 9;
            let level = usize::from(slice[0]);
            if level >= MAX_LSM_LEVELS {
                return Err(CasError::CorruptData(
                    "invalid LSM level in MANIFEST".into(),
                ));
            }
            let id = u64::from_le_bytes([
                slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7], slice[8],
            ]);
            let sst_path = self.sst_path(level, id);
            let (entries, bloom) = read_sst_entries(&sst_path)?;
            let min_key = entries.keys().next().cloned().unwrap_or_default();
            let max_key = entries.keys().next_back().cloned().unwrap_or_default();
            self.levels[level].push(SstRunMeta {
                id,
                level,
                path: sst_path,
                min_key,
                max_key,
                bloom,
            });
        }
        Ok(())
    }

    fn reset_memwal(&self) -> Result<(), CasError> {
        let mut f = File::create(self.memwal_path())?;
        f.write_all(&MEMWAL_MAGIC)?;
        f.sync_all()?;
        Ok(())
    }

    fn append_memwal_entry(&self, key: &[u8], val: Option<&[u8]>) -> Result<(), CasError> {
        let wal_path = self.memwal_path();
        if !wal_path.exists() {
            self.reset_memwal()?;
        }
        let mut rec = Vec::with_capacity(45 + key.len() + val.map_or(0, <[u8]>::len));
        let k_len = u32::try_from(key.len())
            .map_err(|_| CasError::InvalidArgument("LSM key exceeds u32"))?;
        rec.extend_from_slice(&k_len.to_le_bytes());
        rec.extend_from_slice(key);
        match val {
            Some(v) => {
                rec.push(1);
                let v_len = u32::try_from(v.len())
                    .map_err(|_| CasError::InvalidArgument("LSM value exceeds u32"))?;
                rec.extend_from_slice(&v_len.to_le_bytes());
                rec.extend_from_slice(v);
            }
            None => rec.push(0),
        }
        let tag = blake3_hash(&rec);
        let frame_len = u32::try_from(rec.len())
            .map_err(|_| CasError::InvalidArgument("LSM WAL frame overflow"))?;

        let mut f = OpenOptions::new().append(true).open(&wal_path)?;
        f.write_all(&frame_len.to_le_bytes())?;
        f.write_all(&tag)?;
        f.write_all(&rec)?;
        f.sync_data()?;
        Ok(())
    }

    fn replay_memtable_wal(&mut self) -> Result<(), CasError> {
        let wal_path = self.memwal_path();
        if !wal_path.exists() {
            return self.reset_memwal();
        }
        let raw = fs::read(&wal_path)?;
        if raw.len() < 8 || raw[..8] != MEMWAL_MAGIC {
            return Err(CasError::CorruptData(
                "invalid LSM memtable WAL magic".into(),
            ));
        }
        let mut pos = 8usize;
        while pos + 36 <= raw.len() {
            let flen =
                u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
            let mut expected = [0u8; 32];
            expected.copy_from_slice(&raw[pos + 4..pos + 36]);
            let Some(frame) = raw.get(pos + 36..pos + 36 + flen) else {
                break; // Cleanly ignore torn trailing frame at EOF
            };
            if !ct_eq(&blake3_hash(frame), &expected) {
                return Err(CasError::CorruptData(
                    "corrupt LSM memtable WAL record".into(),
                ));
            }
            self.apply_replayed_frame(frame)?;
            pos += 36 + flen;
        }
        Ok(())
    }

    fn apply_replayed_frame(&mut self, frame: &[u8]) -> Result<(), CasError> {
        let mut cur = 0usize;
        let key = read_len_prefixed(frame, &mut cur)?;
        let tag = *frame
            .get(cur)
            .ok_or_else(|| CasError::CorruptData("truncated WAL op tag".into()))?;
        cur += 1;
        let val = if tag == 1 {
            Some(read_len_prefixed(frame, &mut cur)?)
        } else {
            None
        };
        self.memtable_bytes = self
            .memtable_bytes
            .saturating_add(key.len() + val.as_ref().map_or(0, Vec::len) + 8);
        self.memtable.insert(key, val);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmr_accumulator_o1_peaks_match_popcount_and_deterministic_roots() {
        let mut mmr = MmrAccumulator::new();
        assert_eq!(mmr.leaf_count(), 0);
        assert_eq!(mmr.root(), [0u8; 32]);

        let mut prev_root = [0u8; 32];
        for n in 1u64..=65 {
            let idx = mmr.append_leaf(format!("leaf-{n}").as_bytes());
            assert_eq!(idx, n - 1);
            assert_eq!(mmr.leaf_count(), n);
            assert_eq!(mmr.peak_count(), n.count_ones());
            let r = mmr.root();
            assert_ne!(r, prev_root);
            prev_root = r;
        }

        let mut twin = MmrAccumulator::new();
        for n in 1u64..=65 {
            twin.append_leaf(format!("leaf-{n}").as_bytes());
        }
        assert_eq!(mmr.root(), twin.root());
    }

    #[test]
    fn lsm_disk_state_store_compacts_levels_and_recovers_memwal() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("drongo_lsm_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        {
            let mut lsm = DiskStateStore::open_with_threshold(&dir, 128).unwrap();
            for i in 0u32..40 {
                let k = format!("key-{i:03}");
                let v = format!("value-payload-{i:03}");
                lsm.put(k.as_bytes(), v.as_bytes()).unwrap();
            }
            for i in (0u32..40).step_by(5) {
                lsm.delete(format!("key-{i:03}").as_bytes()).unwrap();
            }
            // Leave one unflushed key in memtable WAL to test crash replay!
            lsm.put(b"unflushed-tail", b"alive").unwrap();
            assert!(lsm.level_run_counts().iter().skip(1).any(|&c| c > 0));
        }

        let reopened = DiskStateStore::open_with_threshold(&dir, 128).unwrap();
        assert_eq!(
            reopened.get(b"unflushed-tail").unwrap(),
            Some(b"alive".to_vec())
        );
        for i in 0u32..40 {
            let k = format!("key-{i:03}");
            let got = reopened.get(k.as_bytes()).unwrap();
            if i % 5 == 0 {
                assert_eq!(got, None);
            } else {
                assert_eq!(got, Some(format!("value-payload-{i:03}").into_bytes()));
            }
        }
        assert_eq!(reopened.get(b"absent-key").unwrap(), None);

        let _ = fs::remove_dir_all(&dir);
    }
}
