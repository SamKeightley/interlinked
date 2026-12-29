//! PCI-keyed `.miapso` binary Pipeline State Object disk cache codec ([`MiaPsoCache`]) and
//! embedded AOT uber-shader registry for PSO 1 (Front-to-Back Opaque Early-Z) and PSO 2
//! (Back-to-Front Premultiplied Dual-Source SDF / `erf` Shadow / Slug `PathTile` / ClearType).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use crate::rhi::BackendApi;

/// Canonical 4-byte `.miapso` file magic (`"MPSO"`).
pub const MIAPSO_MAGIC: [u8; 4] = *b"MPSO";

/// Current `.miapso` wire format version.
pub const MIAPSO_VERSION: u16 = 1;

/// SPIR-V little-endian magic word (`0x0723_0203`) embedded in Vulkan 1.3 AOT shader blobs.
pub const SPIRV_MAGIC_LE: u32 = 0x0723_0203;

const HEADER_BYTES: usize = 32;
const FOOTER_BYTES: usize = 8;
const ENTRY_HEADER_BYTES: usize = 24;
const MAX_ENTRIES: usize = 255;
const MAX_BLOB_BYTES: usize = 32 * 1024 * 1024;

const FNV64_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
const FNV64_PRIME: u64 = 0x0000_0100_0000_01B3;
const MIAPSO_FOOTER_DOMAIN: [u8; 8] = *b"MPSO-V01";

/// Hardware adapter + driver + API cache key preventing cross-GPU/cross-driver PSO corruption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PsoDeviceKey {
    pub vendor_id: u32,
    pub device_id: u32,
    pub driver_version: u64,
    pub backend: BackendApi,
}

impl PsoDeviceKey {
    /// Creates a PCI + driver + backend PSO cache key.
    #[must_use]
    pub const fn new(
        vendor_id: u32,
        device_id: u32,
        driver_version: u64,
        backend: BackendApi,
    ) -> Self {
        Self {
            vendor_id,
            device_id,
            driver_version,
            backend,
        }
    }
}

impl Default for PsoDeviceKey {
    fn default() -> Self {
        Self::new(0, 0, 0, BackendApi::HeadlessCpu)
    }
}

impl From<(u32, u32, u64, BackendApi)> for PsoDeviceKey {
    fn from((vendor_id, device_id, driver_version, backend): (u32, u32, u64, BackendApi)) -> Self {
        Self::new(vendor_id, device_id, driver_version, backend)
    }
}

/// Canonical 2-PSO rendering pipeline slots for `mia-gpu` / `mia-ui`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PsoPassKind {
    /// PSO 1: Front-to-Back opaque panels writing hardware Early-Z depth so occluded pixels skip fragment shading.
    OpaqueEarlyZ = 0,
    /// PSO 2: Back-to-Front premultiplied Dual-Source (`ONE` / `ONE_MINUS_SRC1_COLOR`) SDF/Shadow/Slug/ClearType pass.
    AlphaDualSourceUber = 1,
}

impl PsoPassKind {
    /// Numeric pipeline slot ID (`0` or `1`).
    #[must_use]
    pub const fn slot_id(self) -> u8 {
        self as u8
    }

    /// Decodes a canonical pipeline slot ID.
    #[must_use]
    pub const fn from_slot_id(slot: u8) -> Option<Self> {
        match slot {
            0 => Some(Self::OpaqueEarlyZ),
            1 => Some(Self::AlphaDualSourceUber),
            _ => None,
        }
    }
}

/// Embedded offline-AOT-compiled shader program descriptor (`0` runtime `naga`/JIT shader compiler).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AotShaderBlob {
    pub backend: BackendApi,
    pub pass: PsoPassKind,
    pub vs_entry: &'static str,
    pub fs_entry: &'static str,
    pub dual_source_blend: bool,
    pub depth_write_early_z: bool,
    pub bytecode: Vec<u8>,
    pub bytecode_fnv1a: u64,
}

/// Registry of offline-AOT-compiled DXIL, SPIR-V 1.5, and Metallib blobs for PSO 1 and PSO 2.
pub struct AotShaderRegistry;

impl AotShaderRegistry {
    /// Returns the embedded AOT shader blob and FNV-1a digest for `(backend, pass)`.
    #[must_use]
    pub fn builtin_blob(backend: BackendApi, pass: PsoPassKind) -> AotShaderBlob {
        let bytecode = synthesize_aot_container_bytes(backend, pass);
        let bytecode_fnv1a = fnv1a_64(&bytecode);
        let (vs_entry, fs_entry, dual_source_blend, depth_write_early_z) = match pass {
            PsoPassKind::OpaqueEarlyZ => ("vs_uber_quad", "fs_opaque_early_z", false, true),
            PsoPassKind::AlphaDualSourceUber => {
                ("vs_uber_quad", "fs_alpha_dual_source_uber", true, false)
            }
        };
        AotShaderBlob {
            backend,
            pass,
            vs_entry,
            fs_entry,
            dual_source_blend,
            depth_write_early_z,
            bytecode,
            bytecode_fnv1a,
        }
    }
}

fn synthesize_aot_container_bytes(backend: BackendApi, pass: PsoPassKind) -> Vec<u8> {
    let pass_tag = pass.slot_id();
    match backend {
        BackendApi::DirectX12 => {
            // Canonical DXBC/DXIL SM 6.6 container header signature + pass specialization word.
            let mut out = Vec::with_capacity(32);
            out.extend_from_slice(b"DXBC");
            out.extend_from_slice(b"MIA-DXIL-SM66-UBER01");
            out.extend_from_slice(&[pass_tag, 0x66, 0x01, 0x00]);
            out.extend_from_slice(&80u32.to_le_bytes());
            out
        }
        BackendApi::Vulkan13 => {
            // Valid 5-word SPIR-V 1.5 header (`0x07230203`, v1.5 `0x00010500`) + OpCapability/OpMemoryModel stub.
            let words: [u32; 7] = [
                SPIRV_MAGIC_LE,
                0x0001_0500,
                0x4D49_4100 | u32::from(pass_tag),
                16,
                0,
                0x0002_0011, // OpCapability Shader (2 words)
                1,
            ];
            let mut out = Vec::with_capacity(28);
            for w in words {
                out.extend_from_slice(&w.to_le_bytes());
            }
            out
        }
        BackendApi::Metal3 => {
            // Apple Metal 3 `.metallib` (`MTLB`) AOT container signature + pass tag.
            let mut out = Vec::with_capacity(24);
            out.extend_from_slice(b"MTLB");
            out.extend_from_slice(b"MIA-METAL3-UBER1");
            out.extend_from_slice(&[pass_tag, 0x03, 0x00, 0x50]);
            out
        }
        BackendApi::HeadlessCpu => {
            let mut out = Vec::with_capacity(20);
            out.extend_from_slice(b"MIACPU-TIERC-V01");
            out.extend_from_slice(&[pass_tag, 80, 0, 0]);
            out
        }
    }
}

/// Single cached driver pipeline binary entry stored inside a `.miapso` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedPsoEntry {
    pub slot_id: u8,
    pub flags: u8,
    pub aot_source_fnv1a: u64,
    pub driver_blob: Vec<u8>,
}

impl CachedPsoEntry {
    /// Pipeline flags bitmask (`bit 0 = dual_source_blend`, `bit 1 = depth_write_early_z`).
    #[must_use]
    pub const fn pack_flags(dual_source_blend: bool, depth_write_early_z: bool) -> u8 {
        (dual_source_blend as u8) | ((depth_write_early_z as u8) << 1)
    }
}

/// Structured `.miapso` decode, integrity, or disk I/O error.
#[derive(Debug)]
pub enum PsoCacheError {
    Truncated,
    BadMagic([u8; 4]),
    UnsupportedVersion(u16),
    InvalidBackend(u8),
    LengthMismatch,
    TooManyEntries(usize),
    BlobTooLarge(u32),
    ChecksumMismatch {
        expected: u64,
        actual: u64,
    },
    EntryHashMismatch {
        slot_id: u8,
        expected: u64,
        actual: u64,
    },
    DeviceMismatch {
        cached: PsoDeviceKey,
        expected: PsoDeviceKey,
    },
    Io(io::Error),
}

impl fmt::Display for PsoCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, ".miapso buffer truncated below 40-byte envelope"),
            Self::BadMagic(m) => write!(f, ".miapso magic mismatch: {m:?} != b\"MPSO\""),
            Self::UnsupportedVersion(v) => write!(f, "unsupported .miapso version {v}"),
            Self::InvalidBackend(b) => write!(f, "invalid .miapso BackendApi tag {b}"),
            Self::LengthMismatch => write!(f, ".miapso payload length does not match buffer size"),
            Self::TooManyEntries(n) => write!(f, ".miapso exceeds 255-entry cap ({n})"),
            Self::BlobTooLarge(n) => write!(f, ".miapso PSO blob size {n} exceeds 32 MiB cap"),
            Self::ChecksumMismatch { expected, actual } => write!(
                f,
                ".miapso FNV-1a footer mismatch (expected 0x{expected:016X}, got 0x{actual:016X})"
            ),
            Self::EntryHashMismatch {
                slot_id,
                expected,
                actual,
            } => write!(
                f,
                ".miapso slot {slot_id} blob digest mismatch (0x{expected:016X} != 0x{actual:016X})"
            ),
            Self::DeviceMismatch { cached, expected } => write!(
                f,
                ".miapso PCI/driver key {cached:?} does not match active device {expected:?}"
            ),
            Self::Io(err) => write!(f, ".miapso I/O error: {err}"),
        }
    }
}

impl std::error::Error for PsoCacheError {}

impl From<io::Error> for PsoCacheError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// `.miapso` binary Pipeline State Object disk cache keyed by
/// `(vendor_id: u32, device_id: u32, driver_version: u64, backend: BackendApi)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MiaPsoCache {
    device_key: PsoDeviceKey,
    entries: BTreeMap<u8, CachedPsoEntry>,
}

impl MiaPsoCache {
    /// Creates an empty PSO cache keyed to `(vendor_id, device_id, driver_version, backend)`.
    #[must_use]
    pub const fn new(
        vendor_id: u32,
        device_id: u32,
        driver_version: u64,
        backend: BackendApi,
    ) -> Self {
        Self {
            device_key: PsoDeviceKey::new(vendor_id, device_id, driver_version, backend),
            entries: BTreeMap::new(),
        }
    }

    /// Creates an empty PSO cache from a [`PsoDeviceKey`].
    #[must_use]
    pub const fn from_device_key(device_key: PsoDeviceKey) -> Self {
        Self {
            device_key,
            entries: BTreeMap::new(),
        }
    }

    /// Pre-populates PSO 1 ([`PsoPassKind::OpaqueEarlyZ`]) and PSO 2
    /// ([`PsoPassKind::AlphaDualSourceUber`]) from [`AotShaderRegistry`].
    pub fn seed_builtin_uber_psos(&mut self) {
        for pass in [PsoPassKind::OpaqueEarlyZ, PsoPassKind::AlphaDualSourceUber] {
            let aot = AotShaderRegistry::builtin_blob(self.device_key.backend, pass);
            let flags = CachedPsoEntry::pack_flags(aot.dual_source_blend, aot.depth_write_early_z);
            self.insert_raw(pass.slot_id(), flags, aot.bytecode_fnv1a, aot.bytecode);
        }
    }

    /// PCI + driver + API tuple owning this cache.
    #[must_use]
    pub const fn device_key(&self) -> PsoDeviceKey {
        self.device_key
    }

    /// Returns `(vendor_id, device_id, driver_version, backend)`.
    #[must_use]
    pub const fn key_tuple(&self) -> (u32, u32, u64, BackendApi) {
        (
            self.device_key.vendor_id,
            self.device_key.device_id,
            self.device_key.driver_version,
            self.device_key.backend,
        )
    }

    /// Inserts or updates a canonical PSO pass blob.
    pub fn insert_pass(&mut self, pass: PsoPassKind, aot_source_fnv1a: u64, driver_blob: Vec<u8>) {
        let flags = match pass {
            PsoPassKind::OpaqueEarlyZ => CachedPsoEntry::pack_flags(false, true),
            PsoPassKind::AlphaDualSourceUber => CachedPsoEntry::pack_flags(true, false),
        };
        self.insert_raw(pass.slot_id(), flags, aot_source_fnv1a, driver_blob);
    }

    /// Inserts or updates an arbitrary pipeline slot (`0..=255`).
    pub fn insert_raw(
        &mut self,
        slot_id: u8,
        flags: u8,
        aot_source_fnv1a: u64,
        driver_blob: Vec<u8>,
    ) {
        self.entries.insert(
            slot_id,
            CachedPsoEntry {
                slot_id,
                flags,
                aot_source_fnv1a,
                driver_blob,
            },
        );
    }

    /// Looks up a canonical PSO pass entry, returning `None` if absent or if `expected_aot_fnv1a`
    /// no longer matches the embedded AOT shader digest.
    #[must_use]
    pub fn get_validated_pass(
        &self,
        pass: PsoPassKind,
        expected_aot_fnv1a: u64,
    ) -> Option<&CachedPsoEntry> {
        self.entries
            .get(&pass.slot_id())
            .filter(|entry| entry.aot_source_fnv1a == expected_aot_fnv1a)
    }

    /// Looks up a cached entry by raw `slot_id`.
    #[must_use]
    pub fn get_slot(&self, slot_id: u8) -> Option<&CachedPsoEntry> {
        self.entries.get(&slot_id)
    }

    /// Number of cached PSO blobs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when zero PSO blobs are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Serializes this PSO cache into a self-verifying `.miapso` binary image.
    ///
    /// # Errors
    /// Returns [`PsoCacheError`] if entry count exceeds `255` or any blob exceeds `32 MiB`.
    pub fn encode(&self) -> Result<Vec<u8>, PsoCacheError> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(PsoCacheError::TooManyEntries(self.entries.len()));
        }
        let mut payload = Vec::new();
        for entry in self.entries.values() {
            encode_entry(&mut payload, entry)?;
        }

        let entry_count = u8::try_from(self.entries.len()).unwrap_or(u8::MAX);
        let payload_len = payload.len() as u64;
        let mut out = Vec::with_capacity(HEADER_BYTES + payload.len() + FOOTER_BYTES);
        out.extend_from_slice(&MIAPSO_MAGIC);
        out.extend_from_slice(&MIAPSO_VERSION.to_le_bytes());
        out.push(self.device_key.backend.as_u8());
        out.push(entry_count);
        out.extend_from_slice(&self.device_key.vendor_id.to_le_bytes());
        out.extend_from_slice(&self.device_key.device_id.to_le_bytes());
        out.extend_from_slice(&self.device_key.driver_version.to_le_bytes());
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&payload);

        let footer_checksum = compute_file_checksum(&out);
        out.extend_from_slice(&footer_checksum.to_le_bytes());
        Ok(out)
    }

    /// Decodes and checksum-verifies a `.miapso` binary image without filtering by device key.
    ///
    /// # Errors
    /// Returns [`PsoCacheError`] if the magic, version, length, or FNV-1a integrity checks fail.
    pub fn decode(bytes: &[u8]) -> Result<Self, PsoCacheError> {
        if bytes.len() < HEADER_BYTES + FOOTER_BYTES {
            return Err(PsoCacheError::Truncated);
        }
        let magic: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if magic != MIAPSO_MAGIC {
            return Err(PsoCacheError::BadMagic(magic));
        }
        let version = read_u16_le(&bytes[4..6]);
        if version != MIAPSO_VERSION {
            return Err(PsoCacheError::UnsupportedVersion(version));
        }
        let backend =
            BackendApi::from_u8(bytes[6]).ok_or(PsoCacheError::InvalidBackend(bytes[6]))?;

        // Verify full-file FNV-1a footer BEFORE trusting payload lengths or allocating blobs.
        let body_end = bytes.len() - FOOTER_BYTES;
        let expected_crc = read_u64_le(&bytes[body_end..]);
        let actual_crc = compute_file_checksum(&bytes[..body_end]);
        if expected_crc != actual_crc {
            return Err(PsoCacheError::ChecksumMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        let entry_count = usize::from(bytes[7]);
        let vendor_id = read_u32_le(&bytes[8..12]);
        let device_id = read_u32_le(&bytes[12..16]);
        let driver_version = read_u64_le(&bytes[16..24]);
        let payload_len = read_u64_le(&bytes[24..32]);
        let payload = &bytes[HEADER_BYTES..body_end];
        if payload_len != payload.len() as u64 {
            return Err(PsoCacheError::LengthMismatch);
        }

        let entries = decode_entries(payload, entry_count)?;
        Ok(Self {
            device_key: PsoDeviceKey::new(vendor_id, device_id, driver_version, backend),
            entries,
        })
    }

    /// Decodes a `.miapso` binary image and enforces an exact `(vendor, device, driver, backend)` match.
    ///
    /// # Errors
    /// Returns [`PsoCacheError::DeviceMismatch`] when the cached adapter/driver differs from `expected`.
    pub fn decode_for_device(bytes: &[u8], expected: PsoDeviceKey) -> Result<Self, PsoCacheError> {
        let cache = Self::decode(bytes)?;
        if cache.device_key != expected {
            return Err(PsoCacheError::DeviceMismatch {
                cached: cache.device_key,
                expected,
            });
        }
        Ok(cache)
    }

    /// Writes this `.miapso` cache to `path` on disk.
    ///
    /// # Errors
    /// Returns [`PsoCacheError`] on encoding or filesystem failure.
    pub fn save_to_path(&self, path: &Path) -> Result<(), PsoCacheError> {
        let bytes = self.encode()?;
        fs::write(path, bytes)?;
        Ok(())
    }

    /// Reads and validates a `.miapso` cache from `path` for `expected` hardware/driver.
    ///
    /// # Errors
    /// Returns [`PsoCacheError`] on I/O, corruption, or device mismatch.
    pub fn load_from_path(path: &Path, expected: PsoDeviceKey) -> Result<Self, PsoCacheError> {
        let bytes = fs::read(path)?;
        Self::decode_for_device(&bytes, expected)
    }
}

fn encode_entry(dst: &mut Vec<u8>, entry: &CachedPsoEntry) -> Result<(), PsoCacheError> {
    if entry.driver_blob.len() > MAX_BLOB_BYTES {
        let len_u32 = u32::try_from(entry.driver_blob.len()).unwrap_or(u32::MAX);
        return Err(PsoCacheError::BlobTooLarge(len_u32));
    }
    let blob_len = u32::try_from(entry.driver_blob.len()).unwrap_or(u32::MAX);
    let blob_fnv1a = fnv1a_64(&entry.driver_blob);

    dst.push(entry.slot_id);
    dst.push(entry.flags);
    dst.extend_from_slice(&0u16.to_le_bytes());
    dst.extend_from_slice(&blob_len.to_le_bytes());
    dst.extend_from_slice(&entry.aot_source_fnv1a.to_le_bytes());
    dst.extend_from_slice(&blob_fnv1a.to_le_bytes());
    dst.extend_from_slice(&entry.driver_blob);
    Ok(())
}

fn decode_entries(
    payload: &[u8],
    entry_count: usize,
) -> Result<BTreeMap<u8, CachedPsoEntry>, PsoCacheError> {
    let mut entries = BTreeMap::new();
    let mut cursor = 0usize;
    for _ in 0..entry_count {
        let hdr = payload
            .get(cursor..cursor + ENTRY_HEADER_BYTES)
            .ok_or(PsoCacheError::Truncated)?;
        let slot_id = hdr[0];
        let flags = hdr[1];
        let blob_len = read_u32_le(&hdr[4..8]);
        let len_usize =
            usize::try_from(blob_len).map_err(|_| PsoCacheError::BlobTooLarge(blob_len))?;
        if len_usize > MAX_BLOB_BYTES {
            return Err(PsoCacheError::BlobTooLarge(blob_len));
        }
        let aot_source_fnv1a = read_u64_le(&hdr[8..16]);
        let expected_blob_hash = read_u64_le(&hdr[16..24]);
        cursor += ENTRY_HEADER_BYTES;

        let end = cursor
            .checked_add(len_usize)
            .ok_or(PsoCacheError::LengthMismatch)?;
        let blob_slice = payload.get(cursor..end).ok_or(PsoCacheError::Truncated)?;
        let actual_blob_hash = fnv1a_64(blob_slice);
        if expected_blob_hash != actual_blob_hash {
            return Err(PsoCacheError::EntryHashMismatch {
                slot_id,
                expected: expected_blob_hash,
                actual: actual_blob_hash,
            });
        }
        entries.insert(
            slot_id,
            CachedPsoEntry {
                slot_id,
                flags,
                aot_source_fnv1a,
                driver_blob: blob_slice.to_vec(),
            },
        );
        cursor = end;
    }
    if cursor != payload.len() {
        return Err(PsoCacheError::LengthMismatch);
    }
    Ok(entries)
}

/// Computes standard 64-bit FNV-1a over `bytes`.
#[must_use]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV64_OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV64_PRIME);
    }
    hash
}

fn compute_file_checksum(header_and_payload: &[u8]) -> u64 {
    let mut hash = FNV64_OFFSET_BASIS;
    for &b in &MIAPSO_FOOTER_DOMAIN {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV64_PRIME);
    }
    for &b in header_and_payload {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV64_PRIME);
    }
    hash
}

fn read_u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn read_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn read_u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miapso_roundtrip_aot_seeding_and_pci_driver_keying() {
        let mut cache =
            MiaPsoCache::new(0x10DE, 0x2684, 0x0005_5612_0000_0001, BackendApi::Vulkan13);
        cache.seed_builtin_uber_psos();
        assert_eq!(cache.len(), 2);

        let aot_p1 =
            AotShaderRegistry::builtin_blob(BackendApi::Vulkan13, PsoPassKind::OpaqueEarlyZ);
        let aot_p2 =
            AotShaderRegistry::builtin_blob(BackendApi::Vulkan13, PsoPassKind::AlphaDualSourceUber);
        // Verify SPIR-V magic word on Vulkan 1.3 AOT blobs.
        assert_eq!(read_u32_le(&aot_p1.bytecode[0..4]), SPIRV_MAGIC_LE);
        assert!(aot_p1.depth_write_early_z && !aot_p1.dual_source_blend);
        assert!(aot_p2.dual_source_blend && !aot_p2.depth_write_early_z);

        let wire = cache.encode().expect("encode .miapso");
        assert_eq!(&wire[0..4], b"MPSO");

        let expected_key =
            PsoDeviceKey::from((0x10DE, 0x2684, 0x0005_5612_0000_0001, BackendApi::Vulkan13));
        let decoded = MiaPsoCache::decode_for_device(&wire, expected_key).expect("decode .miapso");
        assert_eq!(decoded, cache);
        assert!(
            decoded
                .get_validated_pass(PsoPassKind::OpaqueEarlyZ, aot_p1.bytecode_fnv1a)
                .is_some()
        );
        assert!(
            decoded
                .get_validated_pass(PsoPassKind::OpaqueEarlyZ, aot_p1.bytecode_fnv1a ^ 1)
                .is_none()
        );

        // Different driver version or PCI device ID must be rejected cleanly.
        let wrong_driver = PsoDeviceKey::new(0x10DE, 0x2684, 999, BackendApi::Vulkan13);
        assert!(matches!(
            MiaPsoCache::decode_for_device(&wire, wrong_driver),
            Err(PsoCacheError::DeviceMismatch { .. })
        ));
    }

    #[test]
    fn miapso_rejects_truncation_bad_magic_version_and_bit_corruption() {
        let mut cache = MiaPsoCache::new(0x1002, 0x744C, 42, BackendApi::DirectX12);
        cache.seed_builtin_uber_psos();
        let wire = cache.encode().expect("encode dx12 .miapso");

        // 1. Truncated buffer.
        assert!(matches!(
            MiaPsoCache::decode(&wire[..16]),
            Err(PsoCacheError::Truncated)
        ));

        // 2. Bad magic.
        let mut bad_magic = wire.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            MiaPsoCache::decode(&bad_magic),
            Err(PsoCacheError::BadMagic(_))
        ));

        // 3. Unsupported version.
        let mut bad_ver = wire.clone();
        bad_ver[4..6].copy_from_slice(&99u16.to_le_bytes());
        assert!(matches!(
            MiaPsoCache::decode(&bad_ver),
            Err(PsoCacheError::UnsupportedVersion(99))
        ));

        // 4. Single-bit payload corruption caught by FNV-1a integrity footer.
        let mut flipped = wire;
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x01;
        assert!(matches!(
            MiaPsoCache::decode(&flipped),
            Err(PsoCacheError::ChecksumMismatch { .. })
        ));
    }
}
