//! Dual-keyed content-addressed store (`CasStore`) indexing `ObjectId` (BLAKE3) and `GitOid20` (SHA-1).

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::cdc::fastcdc_chunks;
use crate::iblt::IbltSketch;
use crate::lsm::{DiskStateStore, MmrAccumulator};
use crate::lz77::{lz77_compress, lz77_decompress};
use crate::wal_raid6::Raid6Wal;
use crate::{CasError, GitOid20, ObjectId};

const CODEC_RAW: u8 = 0;
const CODEC_LZ77: u8 = 1;
const PREFIX_B2G: &[u8] = b"b2g:";
const PREFIX_G2B: &[u8] = b"g2b:";

/// Dual-keyed Content-Addressed Store backed by LZ77 object files, 7-level LSM index,
/// RAID-6 ECC WAL, and `O(1)`-RAM Merkle Mountain Range provenance.
pub struct CasStore {
    objects_dir: PathBuf,
    index: DiskStateStore,
    wal: Raid6Wal,
    mmr: MmrAccumulator,
}

impl CasStore {
    /// Opens or creates a `CasStore` rooted at `root`.
    pub fn open(root: &Path) -> Result<Self, CasError> {
        let objects_dir = root.join("objects");
        let index_dir = root.join("index");
        let wal_path = root.join("wal").join("cas.wal");
        fs::create_dir_all(&objects_dir)?;

        let index = DiskStateStore::open(&index_dir)?;
        let wal = Raid6Wal::open(&wal_path)?;
        let mut mmr = MmrAccumulator::new();
        for rec in wal.read_verified()? {
            mmr.append_leaf(&rec);
        }

        Ok(Self {
            objects_dir,
            index,
            wal,
            mmr,
        })
    }

    /// Stores `data` by its BLAKE3 [`ObjectId`] and simultaneously indexes its Git loose-blob
    /// SHA-1 [`GitOid20`]. Idempotent when the object already exists on disk.
    pub fn put_blob(&mut self, data: &[u8]) -> Result<ObjectId, CasError> {
        let (id, _) = self.put_blob_dual(data)?;
        Ok(id)
    }

    /// Stores `data` and returns both its BLAKE3 [`ObjectId`] and Git loose-blob [`GitOid20`].
    pub fn put_blob_dual(&mut self, data: &[u8]) -> Result<(ObjectId, GitOid20), CasError> {
        let id = ObjectId::from_bytes(data);
        let git_oid = GitOid20::from_git_blob(data);
        let obj_path = self.object_file_path(&id);

        if !obj_path.exists() {
            if let Some(parent) = obj_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let framed = encode_blob_envelope(data)?;
            atomic_write(&obj_path, &framed)?;

            let mut wal_entry = [0u8; 52];
            wal_entry[..32].copy_from_slice(&id.0);
            wal_entry[32..52].copy_from_slice(&git_oid.0);
            self.wal.append(&wal_entry)?;
            self.mmr.append_leaf(&wal_entry);
        }

        let b2g_key = prefixed_key(PREFIX_B2G, &id.0);
        if self.index.get(&b2g_key)?.is_none() {
            self.index.put(&b2g_key, &git_oid.0)?;
            self.index
                .put(&prefixed_key(PREFIX_G2B, &git_oid.0), &id.0)?;
        }

        Ok((id, git_oid))
    }

    /// Retrieves and cryptographically verifies the raw bytes of `id`, returning `Ok(None)` if absent.
    pub fn get_blob(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, CasError> {
        let obj_path = self.object_file_path(id);
        if !obj_path.exists() {
            return Ok(None);
        }
        let framed = fs::read(&obj_path)?;
        let raw = decode_blob_envelope(&framed)?;
        let actual = ObjectId::from_bytes(&raw);
        if actual != *id {
            return Err(CasError::IntegrityMismatch {
                expected: id.0,
                actual: actual.0,
            });
        }
        Ok(Some(raw))
    }

    /// Chunks `data` via two-stage normalized FastCDC (`4 KB..64 KB`), stores every chunk,
    /// and returns the ordered chunk [`ObjectId`] manifest.
    pub fn put_chunked(&mut self, data: &[u8]) -> Result<Vec<ObjectId>, CasError> {
        let chunks = fastcdc_chunks(data);
        let mut ids = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            ids.push(self.put_blob(chunk)?);
        }
        Ok(ids)
    }

    /// Reassembles a multi-chunk payload from its ordered [`ObjectId`] manifest, returning
    /// `Ok(None)` if any referenced chunk is missing.
    pub fn get_chunked(&self, chunk_ids: &[ObjectId]) -> Result<Option<Vec<u8>>, CasError> {
        let mut out = Vec::new();
        for id in chunk_ids {
            let Some(chunk) = self.get_blob(id)? else {
                return Ok(None);
            };
            out.extend_from_slice(&chunk);
        }
        Ok(Some(out))
    }

    /// Resolves a 20-byte Git blob SHA-1 [`GitOid20`] to its native 32-byte BLAKE3 [`ObjectId`].
    pub fn resolve_git_oid(&self, git_oid: &GitOid20) -> Result<Option<ObjectId>, CasError> {
        let Some(bytes) = self.index.get(&prefixed_key(PREFIX_G2B, &git_oid.0))? else {
            return Ok(None);
        };
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CasError::CorruptData("malformed ObjectId in g2b index".into()))?;
        Ok(Some(ObjectId(arr)))
    }

    /// Resolves a 32-byte BLAKE3 [`ObjectId`] to its indexed 20-byte Git SHA-1 [`GitOid20`].
    pub fn resolve_blake3_to_git(&self, id: &ObjectId) -> Result<Option<GitOid20>, CasError> {
        let Some(bytes) = self.index.get(&prefixed_key(PREFIX_B2G, &id.0))? else {
            return Ok(None);
        };
        let arr: [u8; 20] = bytes
            .try_into()
            .map_err(|_| CasError::CorruptData("malformed GitOid20 in b2g index".into()))?;
        Ok(Some(GitOid20(arr)))
    }

    /// Retrieves a blob directly by its 20-byte Git SHA-1 [`GitOid20`].
    pub fn get_blob_by_git_oid(&self, git_oid: &GitOid20) -> Result<Option<Vec<u8>>, CasError> {
        let Some(id) = self.resolve_git_oid(git_oid)? else {
            return Ok(None);
        };
        self.get_blob(&id)
    }

    /// Current `O(1)`-RAM Merkle Mountain Range root over all stored objects.
    #[inline]
    #[must_use]
    pub fn mmr_root(&self) -> [u8; 32] {
        self.mmr.root()
    }

    /// Builds an `M`-cell [`IbltSketch`] over all indexed [`ObjectId`]s in this store.
    pub fn iblt_sketch(&self, cells: usize) -> Result<IbltSketch, CasError> {
        let mut sketch = IbltSketch::new(cells);
        for (key, _) in self.index.scan_prefix(PREFIX_B2G)? {
            if let Some(raw_id) = key.strip_prefix(PREFIX_B2G)
                && let Ok(arr) = <[u8; 32]>::try_from(raw_id)
            {
                sketch.insert(&ObjectId(arr));
            }
        }
        Ok(sketch)
    }

    fn object_file_path(&self, id: &ObjectId) -> PathBuf {
        let hex = id.to_hex();
        self.objects_dir
            .join(&hex[..2])
            .join(format!("{}.cas", &hex[2..]))
    }
}

fn prefixed_key(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(prefix.len() + suffix.len());
    k.extend_from_slice(prefix);
    k.extend_from_slice(suffix);
    k
}

fn encode_blob_envelope(raw: &[u8]) -> Result<Vec<u8>, CasError> {
    let raw_len =
        u64::try_from(raw.len()).map_err(|_| CasError::InvalidArgument("blob length overflow"))?;
    let compressed = lz77_compress(raw);
    if !raw.is_empty() && compressed.len() < raw.len() {
        let mut out = Vec::with_capacity(9 + compressed.len());
        out.push(CODEC_LZ77);
        out.extend_from_slice(&raw_len.to_le_bytes());
        out.extend_from_slice(&compressed);
        Ok(out)
    } else {
        let mut out = Vec::with_capacity(9 + raw.len());
        out.push(CODEC_RAW);
        out.extend_from_slice(&raw_len.to_le_bytes());
        out.extend_from_slice(raw);
        Ok(out)
    }
}

fn decode_blob_envelope(framed: &[u8]) -> Result<Vec<u8>, CasError> {
    if framed.len() < 9 {
        return Err(CasError::CorruptData(
            "truncated CAS object envelope".into(),
        ));
    }
    let codec = framed[0];
    let raw_len_u64 = u64::from_le_bytes([
        framed[1], framed[2], framed[3], framed[4], framed[5], framed[6], framed[7], framed[8],
    ]);
    let raw_len = usize::try_from(raw_len_u64)
        .map_err(|_| CasError::CorruptData("CAS object size exceeds address space".into()))?;
    let body = &framed[9..];

    match codec {
        CODEC_RAW => {
            if body.len() != raw_len {
                return Err(CasError::CorruptData("CAS raw length mismatch".into()));
            }
            Ok(body.to_vec())
        }
        CODEC_LZ77 => {
            let decoded = lz77_decompress(body, raw_len)?;
            if decoded.len() != raw_len {
                return Err(CasError::CorruptData("CAS LZ77 length mismatch".into()));
            }
            Ok(decoded)
        }
        _ => Err(CasError::CorruptData("unknown CAS object codec tag".into())),
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), CasError> {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = PathBuf::from(tmp);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cas_store_dual_index_chunked_roundtrip_and_tamper_detection() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("drongo_cas_store_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let blob = b"fn answer() -> u32 { 42 }\n".repeat(40);
        let large: Vec<u8> = (0..120_000).map(|i| ((i * 29) ^ (i >> 4)) as u8).collect();

        let (id, git_oid, chunk_ids, root_before) = {
            let mut store = CasStore::open(&dir).unwrap();
            let (id, git_oid) = store.put_blob_dual(&blob).unwrap();
            assert_eq!(store.get_blob(&id).unwrap(), Some(blob.clone()));
            assert_eq!(
                store.get_blob_by_git_oid(&git_oid).unwrap(),
                Some(blob.clone())
            );
            assert_eq!(store.resolve_blake3_to_git(&id).unwrap(), Some(git_oid));
            assert_eq!(store.resolve_git_oid(&git_oid).unwrap(), Some(id));

            let chunk_ids = store.put_chunked(&large).unwrap();
            assert!(chunk_ids.len() >= 2);
            assert_eq!(store.get_chunked(&chunk_ids).unwrap(), Some(large.clone()));
            (id, git_oid, chunk_ids, store.mmr_root())
        };

        // Reopen store and verify persistence across LSM, WAL, and MMR.
        let reopened = CasStore::open(&dir).unwrap();
        assert_eq!(reopened.mmr_root(), root_before);
        assert_eq!(reopened.get_blob(&id).unwrap(), Some(blob));
        assert_eq!(reopened.resolve_git_oid(&git_oid).unwrap(), Some(id));
        assert_eq!(reopened.get_chunked(&chunk_ids).unwrap(), Some(large));
        assert_eq!(reopened.get_blob(&ObjectId([0xFF; 32])).unwrap(), None);

        // Corrupt the stored object file payload -> must fail closed with IntegrityMismatch or CorruptData.
        let obj_path = reopened.object_file_path(&id);
        let mut raw_file = fs::read(&obj_path).unwrap();
        let last = raw_file.len() - 1;
        raw_file[last] ^= 0x01;
        fs::write(&obj_path, &raw_file).unwrap();
        assert!(reopened.get_blob(&id).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
