//! Sans-I/O archive unpack validation, TUF 2-of-3 Ed25519 root quorum verification,
//! 48-hour release hold window enforcement, and immediate digest revocation.

use std::collections::{BTreeMap, BTreeSet};

use interlinked_crypto::{ct_eq, ed25519_verify, sha256_bytes};

use crate::manifest::ExtensionError;

/// Default maximum number of entries permitted inside an extension archive.
pub const DEFAULT_MAX_ARCHIVE_ENTRIES: usize = 512;

/// Default maximum total uncompressed size (64 MiB) permitted for an extension archive.
pub const DEFAULT_MAX_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum compression ratio (100x) permitted for any single archive entry.
pub const DEFAULT_MAX_COMPRESSION_RATIO: u32 = 100;

/// Mandatory 48-hour supply-chain hold window (in seconds) before new catalog releases activate.
pub const HOLD_WINDOW_SECS: u64 = 48 * 3600;

const TUF_CATALOG_DOMAIN_TAG: &[u8] = b"interlinked-extensions-tuf-catalog-v1\0";

/// Resource and anti-zip-bomb bounds for validating an extension archive unpack plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    pub max_entries: usize,
    pub max_uncompressed_bytes: u64,
    pub max_compression_ratio: u32,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ARCHIVE_ENTRIES,
            max_uncompressed_bytes: DEFAULT_MAX_UNCOMPRESSED_BYTES,
            max_compression_ratio: DEFAULT_MAX_COMPRESSION_RATIO,
        }
    }
}

/// Sans-I/O metadata describing a single archive entry prior to extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntryMeta {
    pub path: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub is_symlink: bool,
    pub sha256: [u8; 32],
}

fn check_compression_ratio(entry: &ArchiveEntryMeta, max_ratio: u32) -> Result<(), ExtensionError> {
    if entry.compressed_bytes == 0 {
        if entry.uncompressed_bytes > 0 {
            return Err(ExtensionError::ArchiveCompressionRatioExceeded {
                path: entry.path.clone(),
                ratio: u64::MAX,
                max: max_ratio,
            });
        }
        return Ok(());
    }
    let max_allowed = u128::from(entry.compressed_bytes) * u128::from(max_ratio);
    if u128::from(entry.uncompressed_bytes) > max_allowed {
        let ratio = entry.uncompressed_bytes.div_ceil(entry.compressed_bytes);
        return Err(ExtensionError::ArchiveCompressionRatioExceeded {
            path: entry.path.clone(),
            ratio,
            max: max_ratio,
        });
    }
    Ok(())
}

fn is_windows_reserved_device_name(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let bytes = upper.as_bytes();
    bytes.len() == 4
        && (bytes.starts_with(b"COM") || bytes.starts_with(b"LPT"))
        && (b'1'..=b'9').contains(&bytes[3])
}

fn validate_archive_path(path: &str) -> Result<(), ExtensionError> {
    if path.is_empty() {
        return Err(ExtensionError::ArchiveUnsafePath {
            path: path.to_owned(),
            reason: "empty path",
        });
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(ExtensionError::ArchiveUnsafePath {
            path: path.to_owned(),
            reason: "absolute path rejected",
        });
    }
    if path.contains(':') {
        return Err(ExtensionError::ArchiveUnsafePath {
            path: path.to_owned(),
            reason: "drive prefix or NTFS alternate data stream ':' rejected",
        });
    }
    if path.chars().any(|ch| ch.is_ascii_control()) {
        return Err(ExtensionError::ArchiveUnsafePath {
            path: path.to_owned(),
            reason: "control character in path rejected",
        });
    }
    for component in path.split(['/', '\\']) {
        validate_archive_path_component(path, component)?;
    }
    if path.contains('\\') {
        return Err(ExtensionError::ArchiveUnsafePath {
            path: path.to_owned(),
            reason: "backslash path separator rejected",
        });
    }
    Ok(())
}

fn validate_archive_path_component(path: &str, component: &str) -> Result<(), ExtensionError> {
    if component.is_empty() || component == "." {
        return Err(ExtensionError::ArchiveUnsafePath {
            path: path.to_owned(),
            reason: "non-canonical path component rejected",
        });
    }
    if component == ".." {
        return Err(ExtensionError::ArchiveUnsafePath {
            path: path.to_owned(),
            reason: "path traversal '..' rejected",
        });
    }
    if is_windows_reserved_device_name(component) {
        return Err(ExtensionError::ArchiveUnsafePath {
            path: path.to_owned(),
            reason: "Windows reserved device name rejected",
        });
    }
    Ok(())
}

/// Validates an archive's entry metadata against resource caps, anti-zip-bomb
/// compression ratios, symlink/path-traversal/Windows-device/ADS rules, and
/// exact manifest file-set SHA-256 digests.
pub fn validate_archive_unpack(
    entries: &[ArchiveEntryMeta],
    limits: &ArchiveLimits,
    expected_digests: &BTreeMap<String, [u8; 32]>,
) -> Result<(), ExtensionError> {
    if entries.len() > limits.max_entries {
        return Err(ExtensionError::ArchiveEntryLimitExceeded {
            count: entries.len(),
            max: limits.max_entries,
        });
    }

    let mut total_uncompressed: u64 = 0;
    let mut seen_paths: BTreeSet<&str> = BTreeSet::new();

    for entry in entries {
        if entry.is_symlink {
            return Err(ExtensionError::ArchiveSymlinkRejected {
                path: entry.path.clone(),
            });
        }
        validate_archive_path(&entry.path)?;
        check_compression_ratio(entry, limits.max_compression_ratio)?;

        total_uncompressed = total_uncompressed.saturating_add(entry.uncompressed_bytes);
        if total_uncompressed > limits.max_uncompressed_bytes {
            return Err(ExtensionError::ArchiveSizeLimitExceeded {
                bytes: total_uncompressed,
                max: limits.max_uncompressed_bytes,
            });
        }

        if !seen_paths.insert(entry.path.as_str()) {
            return Err(ExtensionError::ArchiveManifestFileSetMismatch {
                detail: format!("duplicate archive entry '{}'", entry.path),
            });
        }

        let Some(expected) = expected_digests.get(&entry.path) else {
            return Err(ExtensionError::ArchiveManifestFileSetMismatch {
                detail: format!("unexpected file '{}' not in manifest", entry.path),
            });
        };
        if !ct_eq(&entry.sha256, expected) {
            return Err(ExtensionError::ArchiveDigestMismatch {
                path: entry.path.clone(),
            });
        }
    }

    if seen_paths.len() != expected_digests.len() {
        return Err(ExtensionError::ArchiveManifestFileSetMismatch {
            detail: format!(
                "archive contains {} files, manifest expects {}",
                seen_paths.len(),
                expected_digests.len()
            ),
        });
    }
    Ok(())
}

/// Root signature referencing one of the three TUF root keys by index (`0..3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TufRootSignature {
    pub key_index: usize,
    pub signature: [u8; 64],
}

/// Signed catalog entry describing an extension release and its publication timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufCatalogEntry {
    pub package_id: String,
    pub version: String,
    pub sha256: [u8; 32],
    pub published_unix: u64,
}

/// Immediate SHA-256 digest revocation list that overrides hold windows and pins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevocationList {
    revoked_digests: BTreeSet<[u8; 32]>,
}

impl RevocationList {
    /// Creates an empty revocation list.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a revocation list populated from an iterator of SHA-256 digests.
    #[must_use]
    pub fn from_digests<I: IntoIterator<Item = [u8; 32]>>(digests: I) -> Self {
        Self {
            revoked_digests: digests.into_iter().collect(),
        }
    }

    /// Immediately marks `sha256` as revoked.
    pub fn revoke(&mut self, sha256: [u8; 32]) {
        self.revoked_digests.insert(sha256);
    }

    /// Returns `true` if `sha256` is revoked.
    #[must_use]
    pub fn is_revoked(&self, sha256: &[u8; 32]) -> bool {
        self.revoked_digests.contains(sha256)
    }

    /// Returns `Err(ExtensionError::RevokedDigest)` if `sha256` is revoked.
    pub fn ensure_not_revoked(&self, sha256: &[u8; 32]) -> Result<(), ExtensionError> {
        if self.is_revoked(sha256) {
            return Err(ExtensionError::RevokedDigest);
        }
        Ok(())
    }

    /// Exposes the underlying set of revoked SHA-256 digests.
    #[must_use]
    pub const fn digests(&self) -> &BTreeSet<[u8; 32]> {
        &self.revoked_digests
    }

    /// Returns the number of revoked digests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.revoked_digests.len()
    }

    /// Returns `true` when no digests are revoked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.revoked_digests.is_empty()
    }
}

/// Returns `true` iff at least [`HOLD_WINDOW_SECS`] (48 hours) have elapsed since
/// `entry.published_unix` as of `now_unix` (fail-closed on backward clock skew).
#[must_use]
pub const fn is_hold_elapsed(entry: &TufCatalogEntry, now_unix: u64) -> bool {
    match now_unix.checked_sub(entry.published_unix) {
        Some(elapsed) => elapsed >= HOLD_WINDOW_SECS,
        None => false,
    }
}

/// 2-of-3 Ed25519 TUF root quorum catalog verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufQuorumCatalog {
    pub root_keys: [[u8; 32]; 3],
    pub threshold: usize,
}

impl TufQuorumCatalog {
    /// Constructs a 2-of-3 quorum catalog verifier with three distinct Ed25519 root keys.
    pub fn new(root_keys: [[u8; 32]; 3]) -> Result<Self, ExtensionError> {
        Self::with_threshold(root_keys, 2)
    }

    /// Constructs a quorum catalog verifier with an explicit threshold (`2..=3`).
    pub fn with_threshold(
        root_keys: [[u8; 32]; 3],
        threshold: usize,
    ) -> Result<Self, ExtensionError> {
        let catalog = Self {
            root_keys,
            threshold,
        };
        catalog.validate_config()?;
        Ok(catalog)
    }

    fn validate_config(&self) -> Result<(), ExtensionError> {
        if !(2..=self.root_keys.len()).contains(&self.threshold) {
            return Err(ExtensionError::InvalidQuorumConfig(format!(
                "threshold {} must be in 2..={}",
                self.threshold,
                self.root_keys.len()
            )));
        }
        if ct_eq(&self.root_keys[0], &self.root_keys[1])
            || ct_eq(&self.root_keys[0], &self.root_keys[2])
            || ct_eq(&self.root_keys[1], &self.root_keys[2])
        {
            return Err(ExtensionError::InvalidQuorumConfig(
                "TUF root keys must be pairwise distinct".to_owned(),
            ));
        }
        Ok(())
    }

    /// Serializes `entries` into deterministic, domain-separated, length-prefixed
    /// canonical bytes suitable for Ed25519 signing and quorum verification.
    #[must_use]
    pub fn canonical_catalog_bytes(entries: &[TufCatalogEntry]) -> Vec<u8> {
        let mut sorted: Vec<&TufCatalogEntry> = entries.iter().collect();
        sorted.sort_by(|a, b| {
            (&a.package_id, &a.version, &a.sha256, a.published_unix).cmp(&(
                &b.package_id,
                &b.version,
                &b.sha256,
                b.published_unix,
            ))
        });

        let mut out = Vec::new();
        out.extend_from_slice(TUF_CATALOG_DOMAIN_TAG);
        out.extend_from_slice(&(sorted.len() as u64).to_be_bytes());
        for entry in sorted {
            append_len_prefixed(&mut out, entry.package_id.as_bytes());
            append_len_prefixed(&mut out, entry.version.as_bytes());
            out.extend_from_slice(&entry.sha256);
            out.extend_from_slice(&entry.published_unix.to_be_bytes());
        }
        out
    }

    /// Computes the SHA-256 digest of the canonical catalog representation.
    #[must_use]
    pub fn catalog_digest(entries: &[TufCatalogEntry]) -> [u8; 32] {
        sha256_bytes(&Self::canonical_catalog_bytes(entries))
    }

    /// Verifies that at least `self.threshold` (`>= 2`) distinct root keys produced
    /// valid Ed25519 signatures over the canonical catalog bytes.
    pub fn verify_tuf_quorum(
        &self,
        entries: &[TufCatalogEntry],
        signatures: &[TufRootSignature],
    ) -> Result<(), ExtensionError> {
        self.validate_config()?;
        let payload = Self::canonical_catalog_bytes(entries);
        let mut verified = [false; 3];
        let mut valid_count = 0usize;

        for sig in signatures {
            if sig.key_index >= self.root_keys.len() || verified[sig.key_index] {
                continue;
            }
            if ed25519_verify(&self.root_keys[sig.key_index], &payload, &sig.signature) {
                verified[sig.key_index] = true;
                valid_count += 1;
            }
        }

        if valid_count >= self.threshold {
            Ok(())
        } else {
            Err(ExtensionError::QuorumVerificationFailed {
                valid: valid_count,
                required: self.threshold,
            })
        }
    }

    /// Checks whether the mandatory 48-hour hold window has elapsed for `entry`.
    #[must_use]
    pub const fn is_hold_elapsed(&self, entry: &TufCatalogEntry, now_unix: u64) -> bool {
        is_hold_elapsed(entry, now_unix)
    }

    /// Enforces immediate revocation and the 48-hour hold window for a catalog entry.
    pub fn check_installable(
        &self,
        entry: &TufCatalogEntry,
        now_unix: u64,
        revocations: &RevocationList,
    ) -> Result<(), ExtensionError> {
        revocations.ensure_not_revoked(&entry.sha256)?;
        if !self.is_hold_elapsed(entry, now_unix) {
            let elapsed = now_unix.saturating_sub(entry.published_unix);
            let remaining_secs = HOLD_WINDOW_SECS.saturating_sub(elapsed);
            return Err(ExtensionError::HoldWindowNotElapsed {
                package_id: entry.package_id.clone(),
                remaining_secs,
            });
        }
        Ok(())
    }
}

fn append_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}
