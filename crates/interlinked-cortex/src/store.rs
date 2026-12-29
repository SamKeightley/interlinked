//! `cortex.bin` (`b"ILCX"`) 64-byte header + 5-table deterministic binary writer,
//! zero-copy validator/reader (`CortexView`), and `refs/notes/interlinked/peers/*` delta codec.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use drongo_graph::ShadowCapsule;
use drongo_syntax::SymbolId;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::util::acquire_advisory_lock;
use interlinked_crypto::{ct_eq, sha256_bytes};

use crate::CortexError;
use crate::bandit::{DIM, LinUcbBandit, PeerBanditDelta};
use crate::compositional_sec::{
    CapabilityPin, ErrorOracleClass, GrammarTag, RelationalSecuritySummary, TaintLevel,
};
use crate::connascence::{ConnascenceEdge, ConnascenceGraph};
use crate::primitives_dag::{PrimitiveCode, PrimitiveSet};

/// 4-byte file magic for `$GIT_COMMON_DIR/interlinked/cortex.bin`.
pub const CORTEX_MAGIC: [u8; 4] = *b"ILCX";
/// 4-byte binary note magic for `refs/notes/interlinked/peers/*`.
pub const PEER_NOTE_MAGIC: [u8; 4] = *b"ILPN";
/// Current `cortex.bin` binary format version.
pub const CORTEX_VERSION: u16 = 1;
/// Exact serialized byte width of [`CortexHeader`].
pub const CORTEX_HEADER_LEN: usize = 64;
/// Trailing SHA-256 integrity footer length in bytes.
pub const CORTEX_FOOTER_LEN: usize = 32;
/// Header flag bit 0: little-endian layout.
pub const CORTEX_FLAG_LITTLE_ENDIAN: u16 = 1 << 0;
/// Header flag bit 1: PQC-signed peer merge provenance.
pub const CORTEX_FLAG_PQC_SIGNED_MERGE: u16 = 1 << 1;

const TABLE_COUNT_HEADER_LEN: usize = 8;
const BANDIT_RECORD_STRIDE: usize = 4424;
const CONNASCENCE_RECORD_STRIDE: usize = 24;
const SHADOW_RECORD_STRIDE: usize = 128;
const SECURITY_RECORD_STRIDE: usize = 72;

/// OR-Set tombstone category in `SymbolShadowTable` (`SPECIFICATION.md` Section 2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FactKind {
    Invariant = 0,
    #[default]
    DeadEnd = 1,
    PerfBaseline = 2,
    ContractDrift = 3,
    ValidatedPattern = 4,
}

impl FactKind {
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Invariant,
            2 => Self::PerfBaseline,
            3 => Self::ContractDrift,
            4 => Self::ValidatedPattern,
            _ => Self::DeadEnd,
        }
    }
}

/// Exact 64-byte on-disk header for `cortex.bin` (`table_offsets[0]` is fixed at `64`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CortexHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub flags: u16,
    pub head_oid: [u8; 32],
    pub commit_epoch: u64,
    pub table_offsets: [u32; 5],
}

impl CortexHeader {
    /// Serializes this header into an exact 64-byte little-endian buffer.
    #[must_use]
    pub fn encode(&self) -> [u8; CORTEX_HEADER_LEN] {
        let mut buf = [0u8; CORTEX_HEADER_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..40].copy_from_slice(&self.head_oid);
        buf[40..48].copy_from_slice(&self.commit_epoch.to_le_bytes());
        for (i, &off) in self.table_offsets.iter().enumerate().skip(1) {
            let start = 48 + (i - 1) * 4;
            buf[start..start + 4].copy_from_slice(&off.to_le_bytes());
        }
        buf
    }

    /// Parses a 64-byte little-endian buffer into a [`CortexHeader`].
    pub fn decode(bytes: &[u8]) -> Result<Self, CortexError> {
        let Some(hdr) = bytes.get(..CORTEX_HEADER_LEN) else {
            return Err(CortexError::CorruptStore(
                "file shorter than 64-byte ILCX header".to_string(),
            ));
        };
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&hdr[0..4]);
        if magic != CORTEX_MAGIC {
            return Err(CortexError::CorruptStore(
                "invalid cortex.bin magic (expected b\"ILCX\")".to_string(),
            ));
        }
        let version = read_u16_le(hdr, 4);
        if version != CORTEX_VERSION {
            return Err(CortexError::CorruptStore(format!(
                "unsupported cortex.bin version {version}"
            )));
        }
        let flags = read_u16_le(hdr, 6);
        let mut head_oid = [0u8; 32];
        head_oid.copy_from_slice(&hdr[8..40]);
        let commit_epoch = read_u64_le(hdr, 40);
        let table_offsets = [
            CORTEX_HEADER_LEN as u32,
            read_u32_le(hdr, 48),
            read_u32_le(hdr, 52),
            read_u32_le(hdr, 56),
            read_u32_le(hdr, 60),
        ];
        Ok(Self {
            magic,
            version,
            flags,
            head_oid,
            commit_epoch,
            table_offsets,
        })
    }
}

/// Entry in Table 0 (`PrimitiveBanditTable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanditTableEntry {
    pub module_hash: u64,
    pub primitive: PrimitiveCode,
    pub prereqs: PrimitiveSet,
    pub bandit: LinUcbBandit,
}

/// Owned builder & snapshot for `cortex.bin` across all 5 tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CortexSnapshot {
    pub flags: u16,
    pub head_oid: [u8; 32],
    pub commit_epoch: u64,
    pub bandits: BTreeMap<(u64, PrimitiveCode), (PrimitiveSet, LinUcbBandit)>,
    pub connascence: Vec<ConnascenceEdge>,
    pub shadows: Vec<(FactKind, ShadowCapsule)>,
    pub security_summaries: Vec<(RelationalSecuritySummary, [u8; 32])>,
}

impl CortexSnapshot {
    #[must_use]
    pub fn new(head_oid: [u8; 32], commit_epoch: u64) -> Self {
        Self {
            flags: CORTEX_FLAG_LITTLE_ENDIAN,
            head_oid,
            commit_epoch,
            bandits: BTreeMap::new(),
            connascence: Vec::new(),
            shadows: Vec::new(),
            security_summaries: Vec::new(),
        }
    }

    /// Commutatively folds a peer Git-Note delta envelope into this snapshot.
    pub fn merge_peer_note(&mut self, note: &PeerNoteEnvelope) {
        self.commit_epoch = self.commit_epoch.max(note.epoch);
        for item in &note.bandit_deltas {
            let entry = self
                .bandits
                .entry((item.module_hash, item.primitive))
                .or_insert_with(|| (PrimitiveSet::EMPTY, LinUcbBandit::new()));
            entry.1.merge_delta(&item.delta);
        }
        let mut graph = ConnascenceGraph::from_table_entries(&self.connascence);
        graph.merge_edges(&note.connascence_edges);
        self.connascence = graph.to_table_entries();

        for cap in &note.shadows {
            let exists = self.shadows.iter().any(|(_, existing)| {
                existing.symbol_id == cap.symbol_id && existing.bad_body_hash == cap.bad_body_hash
            });
            if !exists {
                self.shadows.push((FactKind::DeadEnd, cap.clone()));
            }
        }
        self.shadows.sort_by(|(ka, ca), (kb, cb)| {
            (
                ca.symbol_id,
                *ka as u8,
                ca.bad_body_hash,
                ca.contract_hash,
                ca.green_root,
                ca.unix_ms,
            )
                .cmp(&(
                    cb.symbol_id,
                    *kb as u8,
                    cb.bad_body_hash,
                    cb.contract_hash,
                    cb.green_root,
                    cb.unix_ms,
                ))
        });
    }

    /// Serializes the 64-byte `b"ILCX"` header, 5 64-byte-aligned tables, and trailing 32-byte SHA-256.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut arena = StringArenaBuilder::default();
        let t0 = encode_bandit_table(&self.bandits);
        let t1 = encode_connascence_table(&self.connascence);
        let t2 = encode_shadow_table(&self.shadows, &mut arena);
        let t3 = encode_security_table(&self.security_summaries, &mut arena);
        let t4 = arena.finish();

        let mut body = Vec::new();
        let off0 = CORTEX_HEADER_LEN;
        body.extend_from_slice(&t0);
        pad_to_64(&mut body, off0);
        let off1 = off0 + body.len();
        body.extend_from_slice(&t1);
        pad_to_64(&mut body, off0);
        let off2 = off0 + body.len();
        body.extend_from_slice(&t2);
        pad_to_64(&mut body, off0);
        let off3 = off0 + body.len();
        body.extend_from_slice(&t3);
        pad_to_64(&mut body, off0);
        let off4 = off0 + body.len();
        body.extend_from_slice(&t4);

        let header = CortexHeader {
            magic: CORTEX_MAGIC,
            version: CORTEX_VERSION,
            flags: self.flags | CORTEX_FLAG_LITTLE_ENDIAN,
            head_oid: self.head_oid,
            commit_epoch: self.commit_epoch,
            table_offsets: [
                off0 as u32,
                off1 as u32,
                off2 as u32,
                off3 as u32,
                off4 as u32,
            ],
        };

        let mut full = Vec::with_capacity(CORTEX_HEADER_LEN + body.len() + CORTEX_FOOTER_LEN);
        full.extend_from_slice(&header.encode());
        full.extend_from_slice(&body);
        let digest = sha256_bytes(&full);
        full.extend_from_slice(&digest);
        full
    }

    /// Writes `cortex.bin` atomically under an advisory lockfile.
    pub fn save_to_path(&self, path: &Path) -> Result<(), CortexError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let lock_path = path.with_extension("bin.lock");
        let _guard = acquire_advisory_lock(&lock_path)?;
        let bytes = self.to_bytes();
        let tmp_path = path.with_extension(format!("bin.{}.tmp", std::process::id()));
        fs::write(&tmp_path, &bytes)?;
        if fs::rename(&tmp_path, path).is_err() {
            let _ = fs::remove_file(path);
            fs::rename(&tmp_path, path)?;
        }
        Ok(())
    }

    /// Reads, SHA-256 verifies, and materializes a [`CortexSnapshot`] from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, CortexError> {
        let bytes = fs::read(path)?;
        let view = CortexView::from_bytes(&bytes)?;
        Ok(view.to_owned_snapshot())
    }
}

/// Zero-copy validated reader over a `cortex.bin` byte slice (or `mmap` region).
#[derive(Debug, Clone, Copy)]
pub struct CortexView<'a> {
    header: CortexHeader,
    t0: &'a [u8],
    t1: &'a [u8],
    t2: &'a [u8],
    t3: &'a [u8],
    arena: &'a [u8],
}

impl<'a> CortexView<'a> {
    /// Verifies the trailing 32-byte SHA-256 digest in constant time, validates 64-byte header
    /// and 5 table bounds/alignments, and returns a zero-allocation [`CortexView`].
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, CortexError> {
        if bytes.len() < CORTEX_HEADER_LEN + CORTEX_FOOTER_LEN {
            return Err(CortexError::CorruptStore(
                "cortex.bin truncated below minimum header + footer size".to_string(),
            ));
        }
        let payload_end = bytes.len() - CORTEX_FOOTER_LEN;
        let expected_slice = &bytes[payload_end..];
        let mut expected = [0u8; 32];
        expected.copy_from_slice(expected_slice);
        let actual = sha256_bytes(&bytes[..payload_end]);
        if !ct_eq(&expected, &actual) {
            return Err(CortexError::IntegrityMismatch { expected, actual });
        }

        let header = CortexHeader::decode(&bytes[..CORTEX_HEADER_LEN])?;
        let offs: [usize; 5] = [
            header.table_offsets[0] as usize,
            header.table_offsets[1] as usize,
            header.table_offsets[2] as usize,
            header.table_offsets[3] as usize,
            header.table_offsets[4] as usize,
        ];
        validate_offsets(&offs, payload_end)?;

        let t0 = validate_fixed_table(&bytes[offs[0]..offs[1]], BANDIT_RECORD_STRIDE, "Bandit")?;
        let t1 = validate_fixed_table(
            &bytes[offs[1]..offs[2]],
            CONNASCENCE_RECORD_STRIDE,
            "Connascence",
        )?;
        let t2 = validate_fixed_table(&bytes[offs[2]..offs[3]], SHADOW_RECORD_STRIDE, "Shadow")?;
        let t3 =
            validate_fixed_table(&bytes[offs[3]..offs[4]], SECURITY_RECORD_STRIDE, "Security")?;
        let arena = validate_string_arena(&bytes[offs[4]..payload_end])?;

        Ok(Self {
            header,
            t0,
            t1,
            t2,
            t3,
            arena,
        })
    }

    #[must_use]
    pub const fn header(&self) -> &CortexHeader {
        &self.header
    }

    #[must_use]
    pub const fn bandit_count(&self) -> usize {
        self.t0.len() / BANDIT_RECORD_STRIDE
    }

    #[must_use]
    pub const fn connascence_count(&self) -> usize {
        self.t1.len() / CONNASCENCE_RECORD_STRIDE
    }

    #[must_use]
    pub const fn shadow_count(&self) -> usize {
        self.t2.len() / SHADOW_RECORD_STRIDE
    }

    #[must_use]
    pub const fn security_count(&self) -> usize {
        self.t3.len() / SECURITY_RECORD_STRIDE
    }

    /// Zero-deserialization `O(log N)` binary search for `(module_hash, primitive)` in Table 0.
    #[must_use]
    pub fn lookup_bandit(
        &self,
        module_hash: u64,
        primitive: PrimitiveCode,
    ) -> Option<BanditTableEntry> {
        let count = self.bandit_count();
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let rec = &self.t0[mid * BANDIT_RECORD_STRIDE..(mid + 1) * BANDIT_RECORD_STRIDE];
            let key = (read_u64_le(rec, 0), read_u16_le(rec, 8));
            match key.cmp(&(module_hash, primitive.0)) {
                std::cmp::Ordering::Equal => return Some(decode_bandit_record(rec)),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    /// Zero-deserialization `O(log E)` range lookup for outgoing connascence edges from `src_hash`.
    #[must_use]
    pub fn lookup_connascence_from(&self, src_hash: u64) -> Vec<ConnascenceEdge> {
        let count = self.connascence_count();
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let rec =
                &self.t1[mid * CONNASCENCE_RECORD_STRIDE..(mid + 1) * CONNASCENCE_RECORD_STRIDE];
            if read_u64_le(rec, 0) < src_hash {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut out = Vec::new();
        for idx in lo..count {
            let rec =
                &self.t1[idx * CONNASCENCE_RECORD_STRIDE..(idx + 1) * CONNASCENCE_RECORD_STRIDE];
            if read_u64_le(rec, 0) != src_hash {
                break;
            }
            out.push(decode_connascence_record(rec));
        }
        out
    }

    /// Zero-copy `O(log N)` lookup borrowing a `SymbolId`'s shadow note directly from `StringArena`.
    #[must_use]
    pub fn lookup_shadow_note_zero_copy(&self, symbol_id: SymbolId) -> Option<&'a str> {
        let idx = self.lower_bound_shadow(symbol_id);
        if idx >= self.shadow_count() {
            return None;
        }
        let rec = &self.t2[idx * SHADOW_RECORD_STRIDE..(idx + 1) * SHADOW_RECORD_STRIDE];
        if read_u128_le(rec, 0) != symbol_id.0 {
            return None;
        }
        let off = read_u32_le(rec, 120) as usize;
        let len = usize::from(read_u16_le(rec, 124));
        self.arena_str(off, len)
    }

    /// Returns all [`ShadowCapsule`] records anchored to `symbol_id`.
    #[must_use]
    pub fn lookup_shadows(&self, symbol_id: SymbolId) -> Vec<(FactKind, ShadowCapsule)> {
        let start = self.lower_bound_shadow(symbol_id);
        let mut out = Vec::new();
        for idx in start..self.shadow_count() {
            let rec = &self.t2[idx * SHADOW_RECORD_STRIDE..(idx + 1) * SHADOW_RECORD_STRIDE];
            if read_u128_le(rec, 0) != symbol_id.0 {
                break;
            }
            out.push(self.decode_shadow_record(rec));
        }
        out
    }

    /// `O(log N)` lookup of a symbol's 6-axis [`RelationalSecuritySummary`] and `proof_key`.
    #[must_use]
    pub fn lookup_security(
        &self,
        symbol_id: SymbolId,
    ) -> Option<(RelationalSecuritySummary, [u8; 32])> {
        let count = self.security_count();
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let rec = &self.t3[mid * SECURITY_RECORD_STRIDE..(mid + 1) * SECURITY_RECORD_STRIDE];
            match read_u128_le(rec, 0).cmp(&symbol_id.0) {
                std::cmp::Ordering::Equal => return Some(self.decode_security_record(rec)),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    #[must_use]
    pub fn to_owned_snapshot(&self) -> CortexSnapshot {
        let mut bandits = BTreeMap::new();
        for i in 0..self.bandit_count() {
            let rec = &self.t0[i * BANDIT_RECORD_STRIDE..(i + 1) * BANDIT_RECORD_STRIDE];
            let entry = decode_bandit_record(rec);
            bandits.insert(
                (entry.module_hash, entry.primitive),
                (entry.prereqs, entry.bandit),
            );
        }
        let mut connascence = Vec::with_capacity(self.connascence_count());
        for i in 0..self.connascence_count() {
            let rec = &self.t1[i * CONNASCENCE_RECORD_STRIDE..(i + 1) * CONNASCENCE_RECORD_STRIDE];
            connascence.push(decode_connascence_record(rec));
        }
        let mut shadows = Vec::with_capacity(self.shadow_count());
        for i in 0..self.shadow_count() {
            let rec = &self.t2[i * SHADOW_RECORD_STRIDE..(i + 1) * SHADOW_RECORD_STRIDE];
            shadows.push(self.decode_shadow_record(rec));
        }
        let mut security_summaries = Vec::with_capacity(self.security_count());
        for i in 0..self.security_count() {
            let rec = &self.t3[i * SECURITY_RECORD_STRIDE..(i + 1) * SECURITY_RECORD_STRIDE];
            security_summaries.push(self.decode_security_record(rec));
        }
        CortexSnapshot {
            flags: self.header.flags,
            head_oid: self.header.head_oid,
            commit_epoch: self.header.commit_epoch,
            bandits,
            connascence,
            shadows,
            security_summaries,
        }
    }

    fn lower_bound_shadow(&self, symbol_id: SymbolId) -> usize {
        let mut lo = 0usize;
        let mut hi = self.shadow_count();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let rec = &self.t2[mid * SHADOW_RECORD_STRIDE..(mid + 1) * SHADOW_RECORD_STRIDE];
            if read_u128_le(rec, 0) < symbol_id.0 {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    fn arena_str(&self, off: usize, len: usize) -> Option<&'a str> {
        let slice = self.arena.get(off..off.saturating_add(len))?;
        std::str::from_utf8(slice).ok()
    }

    fn decode_shadow_record(&self, rec: &[u8]) -> (FactKind, ShadowCapsule) {
        let symbol_id = SymbolId(read_u128_le(rec, 0));
        let mut contract_hash = [0u8; 32];
        contract_hash.copy_from_slice(&rec[16..48]);
        let mut bad_body_hash = [0u8; 32];
        bad_body_hash.copy_from_slice(&rec[48..80]);
        let mut green_root = [0u8; 32];
        green_root.copy_from_slice(&rec[80..112]);
        let unix_ms = read_u64_le(rec, 112);
        let off = read_u32_le(rec, 120) as usize;
        let len = usize::from(read_u16_le(rec, 124));
        let kind = FactKind::from_u8(rec[126]);
        let note = self.arena_str(off, len).unwrap_or("").to_string();
        (
            kind,
            ShadowCapsule {
                symbol_id,
                contract_hash,
                bad_body_hash,
                green_root,
                unix_ms,
                note,
            },
        )
    }

    fn decode_security_record(&self, rec: &[u8]) -> (RelationalSecuritySummary, [u8; 32]) {
        let symbol_id = SymbolId(read_u128_le(rec, 0));
        let mut proof_key = [0u8; 32];
        proof_key.copy_from_slice(&rec[16..48]);
        let name_off = read_u32_le(rec, 56) as usize;
        let name_len = read_u32_le(rec, 60) as usize;
        let oids_off = read_u32_le(rec, 64) as usize;
        let oids_len = read_u32_le(rec, 68) as usize;

        let name = self.arena_str(name_off, name_len).unwrap_or("");
        let mut summary = RelationalSecuritySummary::clean(symbol_id, name);
        summary.emitted_taint = TaintLevel::from_u8(rec[48]);
        summary.grammar_tag = GrammarTag::from_u8(rec[49]);
        summary.capability_pin = CapabilityPin::from_u8(rec[50]);
        summary.error_oracle = ErrorOracleClass::from_u8(rec[51]);
        summary.unpack_flag_bits(rec[52]);
        if let Some(oids_csv) = self.arena_str(oids_off, oids_len)
            && !oids_csv.is_empty()
        {
            summary.cbom_oids = oids_csv.split(',').map(str::to_string).collect();
        }
        (summary, proof_key)
    }
}

/// Module-scoped bandit delta entry inside [`PeerNoteEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedBanditDelta {
    pub module_hash: u64,
    pub primitive: PrimitiveCode,
    pub delta: PeerBanditDelta,
}

/// Git-Notes payload stored under `refs/notes/interlinked/peers/<peer-id>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerNoteEnvelope {
    pub peer_id: String,
    pub epoch: u64,
    pub bandit_deltas: Vec<ScopedBanditDelta>,
    pub connascence_edges: Vec<ConnascenceEdge>,
    pub shadows: Vec<ShadowCapsule>,
}

/// Encodes a [`PeerNoteEnvelope`] as lossless JSON (`i128` Q64.64 values stored as decimal strings).
#[must_use]
pub fn encode_peer_note_json(note: &PeerNoteEnvelope) -> String {
    let mut root = BTreeMap::new();
    root.insert("peerId".to_string(), JsonValue::Str(note.peer_id.clone()));
    root.insert("epoch".to_string(), JsonValue::Str(note.epoch.to_string()));
    let deltas: Vec<JsonValue> = note
        .bandit_deltas
        .iter()
        .map(encode_scoped_delta_json)
        .collect();
    root.insert("banditDeltas".to_string(), JsonValue::Array(deltas));
    let edges: Vec<JsonValue> = note
        .connascence_edges
        .iter()
        .map(|e| {
            let mut m = BTreeMap::new();
            m.insert("src".to_string(), JsonValue::Str(e.src_hash.to_string()));
            m.insert("dst".to_string(), JsonValue::Str(e.dst_hash.to_string()));
            m.insert("w".to_string(), JsonValue::Int(i64::from(e.weight_q16)));
            m.insert(
                "hl".to_string(),
                JsonValue::Int(i64::from(e.survival_half_life)),
            );
            JsonValue::Object(m)
        })
        .collect();
    root.insert("connascenceEdges".to_string(), JsonValue::Array(edges));
    let shadows: Vec<JsonValue> = note.shadows.iter().map(encode_shadow_json).collect();
    root.insert("shadows".to_string(), JsonValue::Array(shadows));
    JsonValue::Object(root).to_compact_string()
}

fn encode_shadow_json(s: &ShadowCapsule) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("symbolId".to_string(), JsonValue::Str(s.symbol_id.to_hex()));
    m.insert(
        "contractHash".to_string(),
        JsonValue::Str(hex32_encode(&s.contract_hash)),
    );
    m.insert(
        "badBodyHash".to_string(),
        JsonValue::Str(hex32_encode(&s.bad_body_hash)),
    );
    m.insert(
        "greenRoot".to_string(),
        JsonValue::Str(hex32_encode(&s.green_root)),
    );
    m.insert("unixMs".to_string(), JsonValue::Str(s.unix_ms.to_string()));
    m.insert("note".to_string(), JsonValue::Str(s.note.clone()));
    JsonValue::Object(m)
}

fn decode_shadow_json(item: &JsonValue) -> Result<ShadowCapsule, CortexError> {
    let m = item
        .as_object()
        .ok_or_else(|| CortexError::CorruptStore("shadow entry must be object".to_string()))?;
    let symbol_id = m
        .get("symbolId")
        .and_then(JsonValue::as_str)
        .and_then(SymbolId::from_hex)
        .ok_or_else(|| CortexError::CorruptStore("invalid shadow symbolId".to_string()))?;
    let contract_hash = decode_hex32_field(m, "contractHash")?;
    let bad_body_hash = decode_hex32_field(m, "badBodyHash")?;
    let green_root = decode_hex32_field(m, "greenRoot")?;
    let unix_ms = parse_u64_str_field(m, "unixMs")?;
    let note = m
        .get("note")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    Ok(ShadowCapsule {
        symbol_id,
        contract_hash,
        bad_body_hash,
        green_root,
        unix_ms,
        note,
    })
}

fn hex32_encode(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn decode_hex32_field(m: &BTreeMap<String, JsonValue>, key: &str) -> Result<[u8; 32], CortexError> {
    let raw = m
        .get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| CortexError::CorruptStore(format!("missing {key}")))?;
    if raw.len() != 64 {
        return Err(CortexError::CorruptStore(format!("invalid 64-hex {key}")));
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let byte_str = raw
            .get(idx * 2..idx * 2 + 2)
            .ok_or_else(|| CortexError::CorruptStore(format!("invalid hex boundary {key}")))?;
        *slot = u8::from_str_radix(byte_str, 16)
            .map_err(|_| CortexError::CorruptStore(format!("invalid hex digit in {key}")))?;
    }
    Ok(out)
}

/// Decodes a [`PeerNoteEnvelope`] from lossless JSON.
pub fn decode_peer_note_json(raw: &str) -> Result<PeerNoteEnvelope, CortexError> {
    let val = parse_json(raw)?;
    let Some(obj) = val.as_object() else {
        return Err(CortexError::CorruptStore(
            "peer note JSON must be an object".to_string(),
        ));
    };
    let peer_id = obj
        .get("peerId")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| CortexError::CorruptStore("missing peerId".to_string()))?
        .to_string();
    let epoch = parse_u64_str_field(obj, "epoch")?;

    let mut bandit_deltas = Vec::new();
    if let Some(arr) = obj.get("banditDeltas").and_then(JsonValue::as_array) {
        for item in arr {
            bandit_deltas.push(decode_scoped_delta_json(item, &peer_id, epoch)?);
        }
    }
    let mut connascence_edges = Vec::new();
    if let Some(arr) = obj.get("connascenceEdges").and_then(JsonValue::as_array) {
        for item in arr {
            let Some(m) = item.as_object() else {
                continue;
            };
            connascence_edges.push(ConnascenceEdge {
                src_hash: parse_u64_str_field(m, "src")?,
                dst_hash: parse_u64_str_field(m, "dst")?,
                weight_q16: m.get("w").and_then(JsonValue::as_i64).unwrap_or(0) as u16,
                survival_half_life: m.get("hl").and_then(JsonValue::as_i64).unwrap_or(1) as u16,
            });
        }
    }
    let mut shadows = Vec::new();
    if let Some(arr) = obj.get("shadows").and_then(JsonValue::as_array) {
        for item in arr {
            shadows.push(decode_shadow_json(item)?);
        }
    }
    Ok(PeerNoteEnvelope {
        peer_id,
        epoch,
        bandit_deltas,
        connascence_edges,
        shadows,
    })
}

/// Encodes a [`PeerNoteEnvelope`] into a SHA-256-protected `b"ILPN"` binary blob.
#[must_use]
pub fn encode_peer_note_binary(note: &PeerNoteEnvelope) -> Vec<u8> {
    let json = encode_peer_note_json(note);
    let mut out = Vec::with_capacity(8 + json.len() + 32);
    out.extend_from_slice(&PEER_NOTE_MAGIC);
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(json.as_bytes());
    let digest = sha256_bytes(&out);
    out.extend_from_slice(&digest);
    out
}

/// Decodes and SHA-256 verifies a `b"ILPN"` binary peer note blob.
pub fn decode_peer_note_binary(bytes: &[u8]) -> Result<PeerNoteEnvelope, CortexError> {
    if bytes.len() < 40 || bytes.get(..4) != Some(&PEER_NOTE_MAGIC) {
        return Err(CortexError::CorruptStore(
            "invalid binary peer note header".to_string(),
        ));
    }
    let payload_end = bytes.len() - 32;
    let mut expected = [0u8; 32];
    expected.copy_from_slice(&bytes[payload_end..]);
    let actual = sha256_bytes(&bytes[..payload_end]);
    if !ct_eq(&expected, &actual) {
        return Err(CortexError::IntegrityMismatch { expected, actual });
    }
    let len = read_u32_le(bytes, 4) as usize;
    let Some(json_bytes) = bytes.get(8..8_usize.saturating_add(len)) else {
        return Err(CortexError::CorruptStore(
            "truncated binary peer note payload".to_string(),
        ));
    };
    let text = std::str::from_utf8(json_bytes)
        .map_err(|_| CortexError::CorruptStore("invalid UTF-8 in peer note".to_string()))?;
    decode_peer_note_json(text)
}

// ---------------------------------------------------------------------------
// Table Encoders, Arena & Zero-Copy Helpers
// ---------------------------------------------------------------------------

#[derive(Default)]
struct StringArenaBuilder {
    bytes: Vec<u8>,
    dedup: BTreeMap<String, (u32, u32)>,
}

impl StringArenaBuilder {
    fn intern(&mut self, s: &str) -> (u32, u32) {
        if let Some(&span) = self.dedup.get(s) {
            return span;
        }
        let off = u32::try_from(self.bytes.len()).unwrap_or(0);
        let len = u32::try_from(s.len()).unwrap_or(0);
        self.bytes.extend_from_slice(s.as_bytes());
        self.dedup.insert(s.to_string(), (off, len));
        (off, len)
    }

    fn finish(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.bytes.len());
        out.extend_from_slice(&(self.bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.bytes);
        out
    }
}

fn pad_to_64(buf: &mut Vec<u8>, base_offset: usize) {
    while ((base_offset + buf.len()) & 63) != 0 {
        buf.push(0);
    }
}

fn encode_bandit_table(
    map: &BTreeMap<(u64, PrimitiveCode), (PrimitiveSet, LinUcbBandit)>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(TABLE_COUNT_HEADER_LEN + map.len() * BANDIT_RECORD_STRIDE);
    out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    for (&(mod_hash, prim), (prereqs, bandit)) in map {
        out.extend_from_slice(&mod_hash.to_le_bytes());
        out.extend_from_slice(&prim.0.to_le_bytes());
        out.extend_from_slice(&[0u8; 6]);
        out.extend_from_slice(&bandit.epoch.to_le_bytes());
        out.extend_from_slice(&bandit.ridge_lambda.to_le_bytes());
        out.extend_from_slice(&prereqs.to_le_bytes());
        for row in &bandit.a_mat {
            for &cell in row {
                out.extend_from_slice(&cell.to_le_bytes());
            }
        }
        for &b_val in &bandit.b_vec {
            out.extend_from_slice(&b_val.to_le_bytes());
        }
    }
    out
}

fn decode_bandit_record(rec: &[u8]) -> BanditTableEntry {
    let module_hash = read_u64_le(rec, 0);
    let primitive = PrimitiveCode(read_u16_le(rec, 8));
    let epoch = read_u64_le(rec, 16);
    let ridge_lambda = read_i128_le(rec, 24);
    let mut mask_bytes = [0u8; 32];
    mask_bytes.copy_from_slice(&rec[40..72]);
    let prereqs = PrimitiveSet::from_le_bytes(&mask_bytes);

    let mut a_mat = [[0_i128; DIM]; DIM];
    let mut cursor = 72usize;
    for row in &mut a_mat {
        for cell in row.iter_mut() {
            *cell = read_i128_le(rec, cursor);
            cursor += 16;
        }
    }
    let mut b_vec = [0_i128; DIM];
    for cell in &mut b_vec {
        *cell = read_i128_le(rec, cursor);
        cursor += 16;
    }
    BanditTableEntry {
        module_hash,
        primitive,
        prereqs,
        bandit: LinUcbBandit {
            ridge_lambda,
            epoch,
            a_mat,
            b_vec,
        },
    }
}

fn encode_connascence_table(edges: &[ConnascenceEdge]) -> Vec<u8> {
    let mut sorted = edges.to_vec();
    sorted.sort_by_key(|e| (e.src_hash, e.dst_hash));
    let mut out =
        Vec::with_capacity(TABLE_COUNT_HEADER_LEN + sorted.len() * CONNASCENCE_RECORD_STRIDE);
    out.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    for e in sorted {
        out.extend_from_slice(&e.src_hash.to_le_bytes());
        out.extend_from_slice(&e.dst_hash.to_le_bytes());
        out.extend_from_slice(&e.weight_q16.to_le_bytes());
        out.extend_from_slice(&e.survival_half_life.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
    }
    out
}

fn decode_connascence_record(rec: &[u8]) -> ConnascenceEdge {
    ConnascenceEdge {
        src_hash: read_u64_le(rec, 0),
        dst_hash: read_u64_le(rec, 8),
        weight_q16: read_u16_le(rec, 16),
        survival_half_life: read_u16_le(rec, 18),
    }
}

fn encode_shadow_table(
    shadows: &[(FactKind, ShadowCapsule)],
    arena: &mut StringArenaBuilder,
) -> Vec<u8> {
    let mut sorted = shadows.to_vec();
    sorted.sort_by(|(ka, ca), (kb, cb)| {
        (
            ca.symbol_id,
            *ka as u8,
            ca.bad_body_hash,
            ca.contract_hash,
            ca.green_root,
            ca.unix_ms,
        )
            .cmp(&(
                cb.symbol_id,
                *kb as u8,
                cb.bad_body_hash,
                cb.contract_hash,
                cb.green_root,
                cb.unix_ms,
            ))
    });
    let mut out = Vec::with_capacity(TABLE_COUNT_HEADER_LEN + sorted.len() * SHADOW_RECORD_STRIDE);
    out.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    for (kind, cap) in sorted {
        let safe_note =
            interlinked_core::telemetry_safe::TelemetrySafeStr::scrub_and_hash(&cap.note);
        let note_str = safe_note.as_str();
        let truncated = if note_str.len() > usize::from(u16::MAX) {
            &note_str[..usize::from(u16::MAX)]
        } else {
            note_str
        };
        let (off, len) = arena.intern(truncated);
        out.extend_from_slice(&cap.symbol_id.0.to_le_bytes());
        out.extend_from_slice(&cap.contract_hash);
        out.extend_from_slice(&cap.bad_body_hash);
        out.extend_from_slice(&cap.green_root);
        out.extend_from_slice(&cap.unix_ms.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&(len as u16).to_le_bytes());
        out.push(kind as u8);
        out.push(0);
    }
    out
}

fn encode_security_table(
    items: &[(RelationalSecuritySummary, [u8; 32])],
    arena: &mut StringArenaBuilder,
) -> Vec<u8> {
    let mut sorted = items.to_vec();
    sorted.sort_by_key(|(s, _)| s.symbol_id);
    let mut out =
        Vec::with_capacity(TABLE_COUNT_HEADER_LEN + sorted.len() * SECURITY_RECORD_STRIDE);
    out.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    for (sum, proof_key) in sorted {
        let (name_off, name_len) = arena.intern(&sum.symbol_name);
        let oids_csv = sum.cbom_oids.join(",");
        let (oids_off, oids_len) = arena.intern(&oids_csv);
        out.extend_from_slice(&sum.symbol_id.0.to_le_bytes());
        out.extend_from_slice(&proof_key);
        out.push(sum.emitted_taint as u8);
        out.push(sum.grammar_tag as u8);
        out.push(sum.capability_pin as u8);
        out.push(sum.error_oracle as u8);
        out.push(sum.pack_flag_bits());
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&name_off.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&oids_off.to_le_bytes());
        out.extend_from_slice(&oids_len.to_le_bytes());
    }
    out
}

fn validate_offsets(offs: &[usize; 5], payload_end: usize) -> Result<(), CortexError> {
    if offs[0] != CORTEX_HEADER_LEN {
        return Err(CortexError::CorruptStore(
            "table 0 offset must equal 64".to_string(),
        ));
    }
    for (idx, &off) in offs.iter().enumerate() {
        if (off & 63) != 0 || off > payload_end {
            return Err(CortexError::CorruptStore(format!(
                "table {idx} offset {off} invalid or unaligned"
            )));
        }
        if idx > 0 && off < offs[idx - 1] {
            return Err(CortexError::CorruptStore(
                "non-monotonic table offsets".to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_fixed_table<'a>(
    section: &'a [u8],
    stride: usize,
    label: &str,
) -> Result<&'a [u8], CortexError> {
    if section.len() < TABLE_COUNT_HEADER_LEN {
        return Err(CortexError::CorruptStore(format!(
            "{label} table missing count header"
        )));
    }
    let count = read_u32_le(section, 0) as usize;
    let needed = TABLE_COUNT_HEADER_LEN.saturating_add(count.saturating_mul(stride));
    let Some(records) = section.get(TABLE_COUNT_HEADER_LEN..needed) else {
        return Err(CortexError::CorruptStore(format!(
            "{label} table truncated for {count} entries"
        )));
    };
    Ok(records)
}

fn validate_string_arena(section: &[u8]) -> Result<&[u8], CortexError> {
    if section.len() < 4 {
        return Err(CortexError::CorruptStore(
            "StringArena missing length header".to_string(),
        ));
    }
    let len = read_u32_le(section, 0) as usize;
    let Some(arena) = section.get(4..4_usize.saturating_add(len)) else {
        return Err(CortexError::CorruptStore(
            "StringArena truncated".to_string(),
        ));
    };
    let _ = std::str::from_utf8(arena)
        .map_err(|_| CortexError::CorruptStore("StringArena contains invalid UTF-8".to_string()))?;
    Ok(arena)
}

fn encode_scoped_delta_json(item: &ScopedBanditDelta) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert(
        "moduleHash".to_string(),
        JsonValue::Str(item.module_hash.to_string()),
    );
    map.insert(
        "primitive".to_string(),
        JsonValue::Str(item.primitive.to_hex_string()),
    );
    map.insert(
        "deltaEpoch".to_string(),
        JsonValue::Str(item.delta.epoch.to_string()),
    );
    let mut flat_a = Vec::with_capacity(DIM * DIM);
    for row in &item.delta.delta_a {
        for &v in row {
            flat_a.push(JsonValue::Str(v.to_string()));
        }
    }
    let flat_b: Vec<JsonValue> = item
        .delta
        .delta_b
        .iter()
        .map(|v| JsonValue::Str(v.to_string()))
        .collect();
    map.insert("deltaA".to_string(), JsonValue::Array(flat_a));
    map.insert("deltaB".to_string(), JsonValue::Array(flat_b));
    JsonValue::Object(map)
}

fn decode_scoped_delta_json(
    val: &JsonValue,
    peer_id: &str,
    epoch: u64,
) -> Result<ScopedBanditDelta, CortexError> {
    let Some(obj) = val.as_object() else {
        return Err(CortexError::CorruptStore(
            "banditDelta must be an object".to_string(),
        ));
    };
    let module_hash = parse_u64_str_field(obj, "moduleHash")?;
    let prim_raw = obj
        .get("primitive")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let Some(primitive) = PrimitiveCode::from_hex_str(prim_raw) else {
        return Err(CortexError::CorruptStore(format!(
            "invalid primitive code '{prim_raw}'"
        )));
    };
    let Some(arr_a) = obj.get("deltaA").and_then(JsonValue::as_array) else {
        return Err(CortexError::CorruptStore("missing deltaA".to_string()));
    };
    let Some(arr_b) = obj.get("deltaB").and_then(JsonValue::as_array) else {
        return Err(CortexError::CorruptStore("missing deltaB".to_string()));
    };
    if arr_a.len() != DIM * DIM || arr_b.len() != DIM {
        return Err(CortexError::CorruptStore(
            "bandit delta dimension mismatch".to_string(),
        ));
    }
    let mut delta_a = [[0_i128; DIM]; DIM];
    for (idx, cell_val) in arr_a.iter().enumerate() {
        delta_a[idx / DIM][idx % DIM] = parse_i128_json(cell_val)?;
    }
    let mut delta_b = [0_i128; DIM];
    for (idx, cell_val) in arr_b.iter().enumerate() {
        delta_b[idx] = parse_i128_json(cell_val)?;
    }
    let delta_epoch = obj
        .get("deltaEpoch")
        .and_then(JsonValue::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(epoch);
    Ok(ScopedBanditDelta {
        module_hash,
        primitive,
        delta: PeerBanditDelta {
            peer_id: peer_id.to_string(),
            epoch: delta_epoch,
            delta_a,
            delta_b,
        },
    })
}

fn parse_u64_str_field(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, CortexError> {
    let raw = obj
        .get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| CortexError::CorruptStore(format!("missing string field '{key}'")))?;
    raw.parse::<u64>()
        .map_err(|_| CortexError::CorruptStore(format!("invalid u64 in '{key}'")))
}

fn parse_i128_json(val: &JsonValue) -> Result<i128, CortexError> {
    let raw = val
        .as_str()
        .ok_or_else(|| CortexError::CorruptStore("expected i128 string".to_string()))?;
    raw.parse::<i128>()
        .map_err(|_| CortexError::CorruptStore(format!("invalid i128 '{raw}'")))
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    let mut b = [0u8; 2];
    if let Some(s) = buf.get(off..off + 2) {
        b.copy_from_slice(s);
    }
    u16::from_le_bytes(b)
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    if let Some(s) = buf.get(off..off + 4) {
        b.copy_from_slice(s);
    }
    u32::from_le_bytes(b)
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    if let Some(s) = buf.get(off..off + 8) {
        b.copy_from_slice(s);
    }
    u64::from_le_bytes(b)
}

fn read_u128_le(buf: &[u8], off: usize) -> u128 {
    let mut b = [0u8; 16];
    if let Some(s) = buf.get(off..off + 16) {
        b.copy_from_slice(s);
    }
    u128::from_le_bytes(b)
}

fn read_i128_le(buf: &[u8], off: usize) -> i128 {
    let mut b = [0u8; 16];
    if let Some(s) = buf.get(off..off + 16) {
        b.copy_from_slice(s);
    }
    i128::from_le_bytes(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bandit::{Q64_ONE, encode_context_features};

    #[test]
    fn cortex_bin_ilcx_roundtrips_all_five_tables_and_detects_single_bit_tamper() {
        let mut snap = CortexSnapshot::new([0x42; 32], 128);
        let mut bandit = LinUcbBandit::new();
        let feats = encode_context_features("src/kem.rs", PrimitiveCode(0x1900), &["JIT:PQC"]);
        let delta = bandit.observe_with_delta("peer-1", &feats, Q64_ONE);

        let mut prereqs = PrimitiveSet::EMPTY;
        prereqs.insert(199);
        snap.bandits
            .insert((0xABCD_1234, PrimitiveCode(0x1900)), (prereqs, bandit));
        snap.connascence.push(ConnascenceEdge {
            src_hash: 10,
            dst_hash: 20,
            weight_q16: 32_767,
            survival_half_life: 512,
        });
        snap.shadows.push((
            FactKind::DeadEnd,
            ShadowCapsule {
                symbol_id: SymbolId(999),
                contract_hash: [1; 32],
                bad_body_hash: [2; 32],
                green_root: [3; 32],
                unix_ms: 1_700_000_000_000,
                note: "Reverted lock-free ring race on ARM64".to_string(),
            },
        ));
        let mut sec = RelationalSecuritySummary::clean(SymbolId(999), "verify_ring");
        sec.cbom_oids.push("2.16.840.1.101.3.4.4.2".to_string());
        snap.security_summaries.push((sec, [9; 32]));

        let mut bytes = snap.to_bytes();
        assert_eq!(&bytes[0..4], b"ILCX");
        let view = CortexView::from_bytes(&bytes).unwrap();
        assert_eq!(view.header().commit_epoch, 128);
        assert_eq!(
            view.lookup_shadow_note_zero_copy(SymbolId(999)),
            Some("Reverted lock-free ring race on ARM64")
        );
        assert_eq!(view.lookup_connascence_from(10).len(), 1);
        assert!(
            view.lookup_bandit(0xABCD_1234, PrimitiveCode(0x1900))
                .is_some()
        );
        assert!(view.lookup_security(SymbolId(999)).is_some());
        assert_eq!(view.to_owned_snapshot(), snap);

        // Flip 1 bit in payload -> trailing SHA-256 must fail closed
        bytes[70] ^= 0x01;
        assert!(matches!(
            CortexView::from_bytes(&bytes),
            Err(CortexError::IntegrityMismatch { .. })
        ));

        // Verify peer note JSON and binary roundtrip
        let note = PeerNoteEnvelope {
            peer_id: "peer-1".to_string(),
            epoch: 129,
            bandit_deltas: vec![ScopedBanditDelta {
                module_hash: 0xABCD_1234,
                primitive: PrimitiveCode(0x1900),
                delta,
            }],
            connascence_edges: snap.connascence.clone(),
            shadows: Vec::new(),
        };
        let json = encode_peer_note_json(&note);
        assert_eq!(decode_peer_note_json(&json).unwrap(), note);
        let bin = encode_peer_note_binary(&note);
        assert_eq!(decode_peer_note_binary(&bin).unwrap(), note);
    }
}
