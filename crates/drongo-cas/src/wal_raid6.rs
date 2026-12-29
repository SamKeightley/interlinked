//! Append-only `Raid6Wal` with `GF(256)` (`0x11d` polynomial) dual-parity Reed-Solomon stripes,
//! CRC32 + BLAKE3 verification, and `O(k)` pre-image `LedgerUndoLog`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use interlinked_crypto::{blake3_hash, ct_eq};

use crate::CasError;

/// Primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11d`) low-8-bit reduction constant.
pub const GF256_POLY_REDUCTION: u8 = 0x1d;

/// Number of data shards per RAID-6 stripe (`D_0..D_3`).
pub const RAID6_DATA_SHARDS: usize = 4;

/// Number of Reed-Solomon parity shards per RAID-6 stripe (`P`, `Q`).
pub const RAID6_PARITY_SHARDS: usize = 2;

/// Total shards per RAID-6 stripe (`4 data + 2 parity = 6`).
pub const RAID6_TOTAL_SHARDS: usize = RAID6_DATA_SHARDS + RAID6_PARITY_SHARDS;

const WAL_FILE_MAGIC: [u8; 8] = *b"DRGWAL01";
const RECORD_MAGIC: [u8; 4] = *b"DRW6";
const SHARD_META_BYTES: usize = 4 + 32; // crc32 (4B) + blake3 (32B)
const RECORD_FIXED_HEADER_BYTES: usize = 4 + 8 + 4 + RAID6_TOTAL_SHARDS * SHARD_META_BYTES;
const PAYLOAD_ENVELOPE_OVERHEAD: usize = 4 + 4 + 32; // len (4B) + crc32 (4B) + blake3 (32B)

/// Constant-time multiplication in `GF(2^8)` modulo `0x11d`.
#[inline]
#[must_use]
pub const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut prod = 0u8;
    let mut bit = 0;
    while bit < 8 {
        let mask = (b & 1).wrapping_neg();
        prod ^= a & mask;
        let hi = a & 0x80;
        a <<= 1;
        let red = (hi >> 7).wrapping_neg();
        a ^= GF256_POLY_REDUCTION & red;
        b >>= 1;
        bit += 1;
    }
    prod
}

/// Computes generator power `2^exp` in `GF(2^8)` modulo `0x11d`.
#[inline]
#[must_use]
pub const fn gf256_pow2(exp: usize) -> u8 {
    let mut acc = 1u8;
    let mut i = 0;
    while i < exp {
        acc = gf256_mul(acc, 2);
        i += 1;
    }
    acc
}

/// Multiplicative inverse in `GF(2^8)` modulo `0x11d` via `a^254` (`0` maps to `0`).
#[inline]
#[must_use]
pub const fn gf256_inv(mut base: u8) -> u8 {
    let mut exp = 254u8;
    let mut acc = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf256_mul(acc, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    acc
}

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_crc32_table();

/// Computes standard IEEE 802.3 CRC-32 checksum over `data`.
#[inline]
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc as u8) ^ b) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// In-memory RAID-6 (`4 + 2`) Reed-Solomon stripe protecting a framed WAL record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raid6Stripe {
    pub seq: u64,
    pub shard_len: usize,
    pub shards: [Vec<u8>; RAID6_TOTAL_SHARDS],
    pub shard_crcs: [u32; RAID6_TOTAL_SHARDS],
    pub shard_hashes: [[u8; 32]; RAID6_TOTAL_SHARDS],
}

impl Raid6Stripe {
    /// Encodes `payload` at sequence `seq` into 4 data shards + `P` (XOR) + `Q` (`GF(256)` `2^i`) parity shards.
    pub fn encode(seq: u64, payload: &[u8]) -> Result<Self, CasError> {
        let len_u32 = u32::try_from(payload.len())
            .map_err(|_| CasError::InvalidArgument("WAL record exceeds 4 GiB"))?;
        let raw_total = PAYLOAD_ENVELOPE_OVERHEAD + payload.len();
        let shard_len = raw_total.div_ceil(RAID6_DATA_SHARDS).max(4);
        let padded_total = shard_len * RAID6_DATA_SHARDS;

        let mut framed = Vec::with_capacity(padded_total);
        framed.extend_from_slice(&len_u32.to_le_bytes());
        framed.extend_from_slice(&crc32_ieee(payload).to_le_bytes());
        framed.extend_from_slice(&blake3_hash(payload));
        framed.extend_from_slice(payload);
        framed.resize(padded_total, 0);

        let mut p_shard = vec![0u8; shard_len];
        let mut q_shard = vec![0u8; shard_len];
        let mut d0 = framed[0..shard_len].to_vec();
        let mut d1 = framed[shard_len..2 * shard_len].to_vec();
        let mut d2 = framed[2 * shard_len..3 * shard_len].to_vec();
        let mut d3 = framed[3 * shard_len..4 * shard_len].to_vec();

        for (idx, shard) in [&d0, &d1, &d2, &d3].iter().enumerate() {
            let coeff = gf256_pow2(idx);
            for b in 0..shard_len {
                p_shard[b] ^= shard[b];
                q_shard[b] ^= gf256_mul(coeff, shard[b]);
            }
        }

        let shards = [
            std::mem::take(&mut d0),
            std::mem::take(&mut d1),
            std::mem::take(&mut d2),
            std::mem::take(&mut d3),
            p_shard,
            q_shard,
        ];
        let mut shard_crcs = [0u32; RAID6_TOTAL_SHARDS];
        let mut shard_hashes = [[0u8; 32]; RAID6_TOTAL_SHARDS];
        for i in 0..RAID6_TOTAL_SHARDS {
            shard_crcs[i] = crc32_ieee(&shards[i]);
            shard_hashes[i] = blake3_hash(&shards[i]);
        }

        Ok(Self {
            seq,
            shard_len,
            shards,
            shard_crcs,
            shard_hashes,
        })
    }

    fn shard_is_valid(&self, idx: usize) -> bool {
        self.shards[idx].len() == self.shard_len
            && crc32_ieee(&self.shards[idx]) == self.shard_crcs[idx]
            && ct_eq(&blake3_hash(&self.shards[idx]), &self.shard_hashes[idx])
    }

    /// Verifies all shards, heals up to 2 erased/corrupted shards using `P` and `Q` Reed-Solomon
    /// syndromes, and authenticates the recovered payload's CRC32 and BLAKE3 digest.
    pub fn recover_payload(&self) -> Result<Vec<u8>, CasError> {
        let mut valid = [false; RAID6_TOTAL_SHARDS];
        let mut bad_total = 0usize;
        let mut bad_data = Vec::with_capacity(RAID6_DATA_SHARDS);

        for (i, slot) in valid.iter_mut().enumerate() {
            *slot = self.shard_is_valid(i);
            if !*slot {
                bad_total += 1;
                if i < RAID6_DATA_SHARDS {
                    bad_data.push(i);
                }
            }
        }

        if bad_total > RAID6_PARITY_SHARDS {
            return Err(CasError::UnrecoverableErasure {
                bad_shards: bad_total,
            });
        }

        let mut data_shards = [
            self.shards[0].clone(),
            self.shards[1].clone(),
            self.shards[2].clone(),
            self.shards[3].clone(),
        ];

        self.heal_data_shards(&mut data_shards, &bad_data, valid[4], valid[5], bad_total)?;
        extract_verified_payload(&data_shards, self.shard_len)
    }

    fn heal_data_shards(
        &self,
        data: &mut [Vec<u8>; RAID6_DATA_SHARDS],
        bad_data: &[usize],
        p_ok: bool,
        q_ok: bool,
        bad_total: usize,
    ) -> Result<(), CasError> {
        if bad_data.is_empty() {
            return Ok(());
        }
        if bad_data.len() == 1 && p_ok {
            let i = bad_data[0];
            data[i] = heal_single_p(data, &self.shards[4], i, self.shard_len);
            return self.verify_healed_shard(i, &data[i]);
        }
        if bad_data.len() == 1 && q_ok {
            let i = bad_data[0];
            data[i] = heal_single_q(data, &self.shards[5], i, self.shard_len);
            return self.verify_healed_shard(i, &data[i]);
        }
        if bad_data.len() == 2 && p_ok && q_ok {
            let (i, j) = (bad_data[0], bad_data[1]);
            let (rec_i, rec_j) =
                heal_dual_pq(data, &self.shards[4], &self.shards[5], i, j, self.shard_len);
            self.verify_healed_shard(i, &rec_i)?;
            self.verify_healed_shard(j, &rec_j)?;
            data[i] = rec_i;
            data[j] = rec_j;
            return Ok(());
        }
        Err(CasError::UnrecoverableErasure {
            bad_shards: bad_total,
        })
    }

    fn verify_healed_shard(&self, idx: usize, candidate: &[u8]) -> Result<(), CasError> {
        let actual = blake3_hash(candidate);
        if crc32_ieee(candidate) != self.shard_crcs[idx] || !ct_eq(&actual, &self.shard_hashes[idx])
        {
            return Err(CasError::IntegrityMismatch {
                expected: self.shard_hashes[idx],
                actual,
            });
        }
        Ok(())
    }

    fn to_wire_bytes(&self) -> Vec<u8> {
        let total = RECORD_FIXED_HEADER_BYTES + RAID6_TOTAL_SHARDS * self.shard_len;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&RECORD_MAGIC);
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&(self.shard_len as u32).to_le_bytes());
        for i in 0..RAID6_TOTAL_SHARDS {
            out.extend_from_slice(&self.shard_crcs[i].to_le_bytes());
            out.extend_from_slice(&self.shard_hashes[i]);
        }
        for shard in &self.shards {
            out.extend_from_slice(shard);
        }
        out
    }

    fn from_wire_slice(buf: &[u8], pos: &mut usize) -> Result<Self, CasError> {
        let hdr_end = pos
            .checked_add(RECORD_FIXED_HEADER_BYTES)
            .ok_or_else(|| CasError::CorruptData("WAL record offset overflow".into()))?;
        let hdr = buf
            .get(*pos..hdr_end)
            .ok_or_else(|| CasError::CorruptData("truncated WAL record header".into()))?;
        if hdr[0..4] != RECORD_MAGIC {
            return Err(CasError::CorruptData(
                "invalid RAID-6 WAL record magic".into(),
            ));
        }

        let seq = u64::from_le_bytes([
            hdr[4], hdr[5], hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11],
        ]);
        let shard_len = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
        if shard_len < 4 {
            return Err(CasError::CorruptData("invalid RAID-6 shard length".into()));
        }

        let mut shard_crcs = [0u32; RAID6_TOTAL_SHARDS];
        let mut shard_hashes = [[0u8; 32]; RAID6_TOTAL_SHARDS];
        let mut meta_off = 16usize;
        for i in 0..RAID6_TOTAL_SHARDS {
            shard_crcs[i] = u32::from_le_bytes([
                hdr[meta_off],
                hdr[meta_off + 1],
                hdr[meta_off + 2],
                hdr[meta_off + 3],
            ]);
            shard_hashes[i].copy_from_slice(&hdr[meta_off + 4..meta_off + 36]);
            meta_off += SHARD_META_BYTES;
        }

        let shards_bytes = shard_len
            .checked_mul(RAID6_TOTAL_SHARDS)
            .ok_or_else(|| CasError::CorruptData("RAID-6 stripe size overflow".into()))?;
        let rec_end = hdr_end
            .checked_add(shards_bytes)
            .ok_or_else(|| CasError::CorruptData("RAID-6 record end overflow".into()))?;
        let body = buf
            .get(hdr_end..rec_end)
            .ok_or_else(|| CasError::CorruptData("truncated RAID-6 stripe shards".into()))?;

        let shards = [
            body[0..shard_len].to_vec(),
            body[shard_len..2 * shard_len].to_vec(),
            body[2 * shard_len..3 * shard_len].to_vec(),
            body[3 * shard_len..4 * shard_len].to_vec(),
            body[4 * shard_len..5 * shard_len].to_vec(),
            body[5 * shard_len..6 * shard_len].to_vec(),
        ];
        *pos = rec_end;

        Ok(Self {
            seq,
            shard_len,
            shards,
            shard_crcs,
            shard_hashes,
        })
    }
}

fn heal_single_p(
    data: &[Vec<u8>; RAID6_DATA_SHARDS],
    p_shard: &[u8],
    bad_idx: usize,
    shard_len: usize,
) -> Vec<u8> {
    let mut rec = p_shard.to_vec();
    for (idx, shard) in data.iter().enumerate() {
        if idx != bad_idx {
            for b in 0..shard_len {
                rec[b] ^= shard[b];
            }
        }
    }
    rec
}

fn heal_single_q(
    data: &[Vec<u8>; RAID6_DATA_SHARDS],
    q_shard: &[u8],
    bad_idx: usize,
    shard_len: usize,
) -> Vec<u8> {
    let inv_g = gf256_inv(gf256_pow2(bad_idx));
    let mut rec = vec![0u8; shard_len];
    for (b, out_byte) in rec.iter_mut().enumerate() {
        let mut q_syn = q_shard[b];
        for (idx, shard) in data.iter().enumerate() {
            if idx != bad_idx {
                q_syn ^= gf256_mul(gf256_pow2(idx), shard[b]);
            }
        }
        *out_byte = gf256_mul(q_syn, inv_g);
    }
    rec
}

fn heal_dual_pq(
    data: &[Vec<u8>; RAID6_DATA_SHARDS],
    p_shard: &[u8],
    q_shard: &[u8],
    bad_i: usize,
    bad_j: usize,
    shard_len: usize,
) -> (Vec<u8>, Vec<u8>) {
    let gi = gf256_pow2(bad_i);
    let gj = gf256_pow2(bad_j);
    let inv_denom = gf256_inv(gi ^ gj);
    let mut rec_i = vec![0u8; shard_len];
    let mut rec_j = vec![0u8; shard_len];

    for b in 0..shard_len {
        let mut sp = p_shard[b];
        let mut sq = q_shard[b];
        for (idx, shard) in data.iter().enumerate() {
            if idx != bad_i && idx != bad_j {
                sp ^= shard[b];
                sq ^= gf256_mul(gf256_pow2(idx), shard[b]);
            }
        }
        let di = gf256_mul(sq ^ gf256_mul(gj, sp), inv_denom);
        let dj = sp ^ di;
        rec_i[b] = di;
        rec_j[b] = dj;
    }
    (rec_i, rec_j)
}

fn extract_verified_payload(
    data_shards: &[Vec<u8>; RAID6_DATA_SHARDS],
    shard_len: usize,
) -> Result<Vec<u8>, CasError> {
    let mut combined = Vec::with_capacity(shard_len * RAID6_DATA_SHARDS);
    for shard in data_shards {
        combined.extend_from_slice(shard);
    }
    if combined.len() < PAYLOAD_ENVELOPE_OVERHEAD {
        return Err(CasError::CorruptData(
            "WAL frame shorter than envelope".into(),
        ));
    }
    let payload_len =
        u32::from_le_bytes([combined[0], combined[1], combined[2], combined[3]]) as usize;
    let expected_crc = u32::from_le_bytes([combined[4], combined[5], combined[6], combined[7]]);
    let mut expected_b3 = [0u8; 32];
    expected_b3.copy_from_slice(&combined[8..40]);

    let end = PAYLOAD_ENVELOPE_OVERHEAD
        .checked_add(payload_len)
        .ok_or_else(|| CasError::CorruptData("WAL payload length overflow".into()))?;
    let payload = combined
        .get(PAYLOAD_ENVELOPE_OVERHEAD..end)
        .ok_or_else(|| CasError::CorruptData("WAL payload exceeds stripe bounds".into()))?;

    let actual_b3 = blake3_hash(payload);
    if crc32_ieee(payload) != expected_crc || !ct_eq(&actual_b3, &expected_b3) {
        return Err(CasError::IntegrityMismatch {
            expected: expected_b3,
            actual: actual_b3,
        });
    }
    Ok(payload.to_vec())
}

/// Append-only Write-Ahead Log protected by `GF(256)` (`0x11d`) RAID-6 dual-parity stripes.
pub struct Raid6Wal {
    file_path: PathBuf,
    next_seq: u64,
}

impl Raid6Wal {
    /// Opens or creates a `Raid6Wal` at `path` (if `path` is an existing directory, opens
    /// `path/drongo.wal`), verifying existing records on startup.
    pub fn open(path: &Path) -> Result<Self, CasError> {
        let file_path = if path.exists() && path.is_dir() {
            path.join("drongo.wal")
        } else {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            path.to_path_buf()
        };

        if !file_path.exists() {
            let mut f = File::create(&file_path)?;
            f.write_all(&WAL_FILE_MAGIC)?;
            f.sync_all()?;
            return Ok(Self {
                file_path,
                next_seq: 0,
            });
        }

        let wal = Self {
            file_path,
            next_seq: 0,
        };
        let existing = wal.read_verified()?;
        Ok(Self {
            file_path: wal.file_path,
            next_seq: existing.len() as u64,
        })
    }

    /// Underlying WAL file path on disk.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.file_path
    }

    /// Encodes `payload` into a dual-parity RAID-6 stripe, appends it atomically with `sync_data`,
    /// and returns its monotonic 0-based sequence index.
    pub fn append(&mut self, payload: &[u8]) -> Result<u64, CasError> {
        let seq = self.next_seq;
        let stripe = Raid6Stripe::encode(seq, payload)?;
        let wire = stripe.to_wire_bytes();

        let mut file = OpenOptions::new().append(true).open(&self.file_path)?;
        file.write_all(&wire)?;
        file.sync_data()?;

        self.next_seq = self.next_seq.saturating_add(1);
        Ok(seq)
    }

    /// Reads and verifies all WAL records from disk, transparently healing up to 2 corrupted
    /// shards per record stripe via Reed-Solomon `P + Q` parity.
    pub fn read_verified(&self) -> Result<Vec<Vec<u8>>, CasError> {
        let mut raw = Vec::new();
        File::open(&self.file_path)?.read_to_end(&mut raw)?;
        if raw.len() < WAL_FILE_MAGIC.len() || raw[..8] != WAL_FILE_MAGIC {
            return Err(CasError::CorruptData("invalid Raid6Wal file magic".into()));
        }

        let mut pos = WAL_FILE_MAGIC.len();
        let mut payloads = Vec::new();
        let mut expected_seq = 0u64;
        while pos < raw.len() {
            let stripe = Raid6Stripe::from_wire_slice(&raw, &mut pos)?;
            if stripe.seq != expected_seq {
                return Err(CasError::CorruptData("non-monotonic WAL sequence".into()));
            }
            payloads.push(stripe.recover_payload()?);
            expected_seq += 1;
        }
        Ok(payloads)
    }

    /// Locates the exact on-disk `(byte_offset, shard_len)` of `shard_idx` (`0..6`) in record
    /// `record_seq`, enabling targeted fault-injection tests and scrubbers.
    pub fn locate_record_shard(
        &self,
        record_seq: u64,
        shard_idx: usize,
    ) -> Result<(usize, usize), CasError> {
        if shard_idx >= RAID6_TOTAL_SHARDS {
            return Err(CasError::InvalidArgument("shard_idx out of bounds"));
        }
        let raw = fs::read(&self.file_path)?;
        if raw.len() < WAL_FILE_MAGIC.len() || raw[..8] != WAL_FILE_MAGIC {
            return Err(CasError::CorruptData("invalid Raid6Wal file magic".into()));
        }
        let mut pos = WAL_FILE_MAGIC.len();
        while pos < raw.len() {
            let rec_start = pos;
            let stripe = Raid6Stripe::from_wire_slice(&raw, &mut pos)?;
            if stripe.seq == record_seq {
                let off = rec_start + RECORD_FIXED_HEADER_BYTES + shard_idx * stripe.shard_len;
                return Ok((off, stripe.shard_len));
            }
        }
        Err(CasError::InvalidArgument("record_seq not found in WAL"))
    }
}

// ============================================================================================== //
// O(k) Transactional Pre-Image LedgerUndoLog
// ============================================================================================== //

#[derive(Debug, Clone, PartialEq, Eq)]
struct KeyDelta {
    key: Vec<u8>,
    before: Option<Vec<u8>>,
    after: Option<Vec<u8>>,
}

/// `O(k)` pre-image undo/redo/rollback log avoiding whole-map clones during staged mutations.
#[derive(Debug, Clone, Default)]
pub struct LedgerUndoLog {
    active: Vec<KeyDelta>,
    undo_stack: Vec<Vec<KeyDelta>>,
    redo_stack: Vec<Vec<KeyDelta>>,
}

impl LedgerUndoLog {
    /// Creates an empty `LedgerUndoLog`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of committed undoable transactions currently on the undo stack.
    #[inline]
    #[must_use]
    pub fn undo_depth(&self) -> usize {
        self.undo_stack.len()
    }

    /// Mutates `key -> value` in `state`, recording the pre-image in the active staging frame.
    pub fn stage_put(
        &mut self,
        state: &mut BTreeMap<Vec<u8>, Vec<u8>>,
        key: Vec<u8>,
        value: Vec<u8>,
    ) {
        let before = state.insert(key.clone(), value.clone());
        self.active.push(KeyDelta {
            key,
            before,
            after: Some(value),
        });
    }

    /// Deletes `key` from `state`, recording any removed pre-image in the active staging frame.
    pub fn stage_delete(&mut self, state: &mut BTreeMap<Vec<u8>, Vec<u8>>, key: &[u8]) {
        let before = state.remove(key);
        self.active.push(KeyDelta {
            key: key.to_vec(),
            before,
            after: None,
        });
    }

    /// Seals the active staging frame onto the undo stack and clears the redo history.
    pub fn commit_tx(&mut self) {
        if !self.active.is_empty() {
            let frame = std::mem::take(&mut self.active);
            self.undo_stack.push(frame);
            self.redo_stack.clear();
        }
    }

    /// Aborts and reverts all uncommitted mutations in the active staging frame in `O(k)`.
    pub fn rollback_active(&mut self, state: &mut BTreeMap<Vec<u8>, Vec<u8>>) {
        for delta in self.active.drain(..).rev() {
            apply_optional_value(state, delta.key, delta.before);
        }
    }

    /// Reverts the latest committed transaction in `O(k)` and pushes it onto the redo stack.
    pub fn undo(&mut self, state: &mut BTreeMap<Vec<u8>, Vec<u8>>) -> bool {
        let Some(frame) = self.undo_stack.pop() else {
            return false;
        };
        for delta in frame.iter().rev() {
            apply_optional_value(state, delta.key.clone(), delta.before.clone());
        }
        self.redo_stack.push(frame);
        true
    }

    /// Re-applies the most recently undone transaction in `O(k)`.
    pub fn redo(&mut self, state: &mut BTreeMap<Vec<u8>, Vec<u8>>) -> bool {
        let Some(frame) = self.redo_stack.pop() else {
            return false;
        };
        for delta in &frame {
            apply_optional_value(state, delta.key.clone(), delta.after.clone());
        }
        self.undo_stack.push(frame);
        true
    }
}

fn apply_optional_value(
    state: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    key: Vec<u8>,
    val: Option<Vec<u8>>,
) {
    match val {
        Some(v) => {
            state.insert(key, v);
        }
        None => {
            state.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf256_multiplicative_inverses_and_exhaustive_stripe_erasures() {
        for x in 1u8..=255 {
            assert_eq!(gf256_mul(x, gf256_inv(x)), 1);
        }

        let payload: Vec<u8> = (0..1029).map(|i| ((i * 37) ^ (i >> 3)) as u8).collect();
        let clean = Raid6Stripe::encode(7, &payload).unwrap();
        assert_eq!(clean.recover_payload().unwrap(), payload);

        // Exhaustively test all 6 single-shard erasures (D0..D3, P, Q).
        for s in 0..RAID6_TOTAL_SHARDS {
            let mut single = clean.clone();
            single.shards[s].fill(0xEE);
            assert_eq!(single.recover_payload().unwrap(), payload);
        }

        // Exhaustively test all C(6, 2) = 15 dual-shard erasures (Di+Dj, Di+P, Di+Q, P+Q).
        for i in 0..RAID6_TOTAL_SHARDS {
            for j in (i + 1)..RAID6_TOTAL_SHARDS {
                let mut dual = clean.clone();
                dual.shards[i].fill(0xAA);
                dual.shards[j].fill(0x55);
                assert_eq!(
                    dual.recover_payload().unwrap(),
                    payload,
                    "failed dual erasure recovery for shards ({i}, {j})"
                );
            }
        }

        // 3 simultaneous shard erasures must fail closed.
        let mut triple = clean;
        triple.shards[0][0] ^= 0xFF;
        triple.shards[1][0] ^= 0xFF;
        triple.shards[4][0] ^= 0xFF;
        assert!(matches!(
            triple.recover_payload(),
            Err(CasError::UnrecoverableErasure { bad_shards: 3 })
        ));
    }

    #[test]
    fn on_disk_raid6_wal_heals_single_and_dual_shard_bit_rot() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("drongo_raid6_wal_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("events.wal");

        let mut wal = Raid6Wal::open(&wal_path).unwrap();
        let r0 = b"milestone:genesis-root".to_vec();
        let r1 = vec![0x42u8; 4099];
        let r2 = b"layer:solo-feat-mesh".to_vec();
        assert_eq!(wal.append(&r0).unwrap(), 0);
        assert_eq!(wal.append(&r1).unwrap(), 1);
        assert_eq!(wal.append(&r2).unwrap(), 2);

        // Corrupt 1 shard in record 0 (data shard 2) and 2 shards in record 1 (data shards 1 & 3)
        // plus 2 shards in record 2 (data shard 0 + P shard 4, forcing Q-syndrome recovery!).
        let (off0, len0) = wal.locate_record_shard(0, 2).unwrap();
        let (off1a, len1a) = wal.locate_record_shard(1, 1).unwrap();
        let (off1b, len1b) = wal.locate_record_shard(1, 3).unwrap();
        let (off2a, len2a) = wal.locate_record_shard(2, 0).unwrap();
        let (off2b, len2b) = wal.locate_record_shard(2, 4).unwrap();

        let mut disk_bytes = fs::read(&wal_path).unwrap();
        disk_bytes[off0..off0 + len0].fill(0x00);
        disk_bytes[off1a..off1a + len1a].fill(0xFF);
        disk_bytes[off1b..off1b + len1b].fill(0x99);
        disk_bytes[off2a..off2a + len2a].fill(0x77);
        disk_bytes[off2b..off2b + len2b].fill(0x33);
        fs::write(&wal_path, &disk_bytes).unwrap();

        let recovered = wal.read_verified().unwrap();
        assert_eq!(recovered, vec![r0, r1, r2]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ledger_undo_log_rollback_undo_and_redo() {
        let mut map = BTreeMap::new();
        let mut log = LedgerUndoLog::new();

        log.stage_put(&mut map, b"k1".to_vec(), b"v1".to_vec());
        log.stage_put(&mut map, b"k2".to_vec(), b"v2".to_vec());
        log.commit_tx();
        let snap1 = map.clone();

        log.stage_put(&mut map, b"k1".to_vec(), b"v1_updated".to_vec());
        log.stage_delete(&mut map, b"k2");
        log.commit_tx();
        let snap2 = map.clone();

        // Uncommitted dirty edit rolled back cleanly.
        log.stage_put(&mut map, b"k3".to_vec(), b"aborted".to_vec());
        log.rollback_active(&mut map);
        assert_eq!(map, snap2);

        assert!(log.undo(&mut map));
        assert_eq!(map, snap1);
        assert!(log.redo(&mut map));
        assert_eq!(map, snap2);
    }
}
