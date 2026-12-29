//! Dual-keyed BLAKE3/SHA-256 & GitOid CAS, FastCDC, LZ77, RAID-6 ECC WAL, LSM store, and RIBLT.

#![forbid(unsafe_code)]

pub mod cdc;
pub mod iblt;
pub mod lsm;
pub mod lz77;
pub mod store;
pub mod wal_raid6;

use std::fmt;

use interlinked_crypto::{blake3_hash, sha1_bytes};

pub use cdc::{AVG_CHUNK, GEAR_TABLE, MASK_L, MASK_S, MAX_CHUNK, MIN_CHUNK, fastcdc_chunks};
pub use iblt::{
    IBLT_K, IbltCell, IbltDiff, IbltSketch, RibltCodedSymbol, RibltDecoder, RibltEncoder,
};
pub use lsm::{DiskStateStore, MAX_LSM_LEVELS, MmrAccumulator};
pub use lz77::{lz77_compress, lz77_decompress};
pub use store::CasStore;
pub use wal_raid6::{
    GF256_POLY_REDUCTION, LedgerUndoLog, RAID6_DATA_SHARDS, RAID6_PARITY_SHARDS,
    RAID6_TOTAL_SHARDS, Raid6Stripe, Raid6Wal, crc32_ieee, gf256_inv, gf256_mul, gf256_pow2,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "drongo-cas"
}

/// Error returned by Content-Addressed Store, LZ77, LSM, and RAID-6 WAL operations.
#[derive(Debug)]
pub enum CasError {
    /// Filesystem I/O failure.
    Io(std::io::Error),
    /// Malformed or corrupted on-disk framing or metadata.
    CorruptData(String),
    /// Cryptographic BLAKE3 or CRC verification mismatch.
    IntegrityMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// Decompressed byte stream exceeded caller's `max_out` ceiling.
    DecompressionLimitExceeded { decoded: usize, max_out: usize },
    /// Invalid or truncated LZ77 token stream.
    InvalidCompressedStream(&'static str),
    /// More than 2 shards in a RAID-6 stripe suffered simultaneous corruption.
    UnrecoverableErasure { bad_shards: usize },
    /// Out-of-range or invalid caller parameter.
    InvalidArgument(&'static str),
}

impl fmt::Display for CasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "CAS I/O error: {err}"),
            Self::CorruptData(msg) => write!(f, "corrupt CAS data: {msg}"),
            Self::IntegrityMismatch { .. } => write!(f, "CAS BLAKE3 integrity verification failed"),
            Self::DecompressionLimitExceeded { decoded, max_out } => {
                write!(
                    f,
                    "LZ77 decompression output ({decoded} bytes) exceeds limit ({max_out} bytes)"
                )
            }
            Self::InvalidCompressedStream(msg) => write!(f, "invalid compressed stream: {msg}"),
            Self::UnrecoverableErasure { bad_shards } => {
                write!(
                    f,
                    "unrecoverable RAID-6 stripe erasure ({bad_shards} damaged shards > 2)"
                )
            }
            Self::InvalidArgument(msg) => write!(f, "invalid CAS argument: {msg}"),
        }
    }
}

impl std::error::Error for CasError {}

impl From<std::io::Error> for CasError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// 256-bit BLAKE3 content-addressed object identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ObjectId(pub [u8; 32]);

impl ObjectId {
    /// Computes the BLAKE3 `ObjectId` of `data`.
    #[inline]
    #[must_use]
    pub fn from_bytes(data: &[u8]) -> Self {
        Self(blake3_hash(data))
    }

    /// Formats the 32-byte digest as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Parses a 64-character hexadecimal string into an `ObjectId`.
    #[must_use]
    pub fn from_hex(s: &str) -> Option<Self> {
        decode_hex_fixed::<32>(s).map(Self)
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 160-bit Git SHA-1 object identifier (`20` bytes) for bijective `.git/objects` interop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct GitOid20(pub [u8; 20]);

impl GitOid20 {
    /// Computes the canonical Git loose-blob SHA-1 `SHA1("blob <len>\0" || data)`.
    #[must_use]
    pub fn from_git_blob(data: &[u8]) -> Self {
        let header = format!("blob {}\0", data.len());
        let mut framed = Vec::with_capacity(header.len() + data.len());
        framed.extend_from_slice(header.as_bytes());
        framed.extend_from_slice(data);
        Self(sha1_bytes(&framed))
    }

    /// Formats the 20-byte digest as a 40-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Parses a 40-character hexadecimal string into a `GitOid20`.
    #[must_use]
    pub fn from_hex(s: &str) -> Option<Self> {
        decode_hex_fixed::<20>(s).map(Self)
    }
}

impl fmt::Display for GitOid20 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX_LOWER[usize::from(b >> 4)]));
        out.push(char::from(HEX_LOWER[usize::from(b & 0x0F)]));
    }
    out
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    let raw = s.as_bytes();
    if raw.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(raw[i * 2])?;
        let lo = hex_nibble(raw[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_id_and_git_oid20_hex_roundtrips() {
        assert_eq!(crate_id(), "drongo-cas");

        let id = ObjectId::from_bytes(b"drongo-cas-payload");
        let hex64 = id.to_hex();
        assert_eq!(hex64.len(), 64);
        assert_eq!(ObjectId::from_hex(&hex64), Some(id));
        assert_eq!(ObjectId::from_hex(&hex64.to_ascii_uppercase()), Some(id));
        assert_eq!(ObjectId::from_hex("deadbeef"), None);
        assert_eq!(ObjectId::from_hex(&"z".repeat(64)), None);

        // Git empty blob SHA-1 == e69de29bb2d1d6434b8b29ae775ad8c2e48c5391
        let empty_git = GitOid20::from_git_blob(b"");
        assert_eq!(
            empty_git.to_hex(),
            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        );
        assert_eq!(GitOid20::from_hex(&empty_git.to_hex()), Some(empty_git));
        assert_eq!(GitOid20::from_hex("1234"), None);
    }
}
