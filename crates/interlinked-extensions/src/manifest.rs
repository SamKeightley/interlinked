//! Extension identity, display-text hardening, manifest validation, and
//! fail-closed project plugin pin verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use interlinked_crypto::ct_eq;

const GITHUB_PREFIX: &str = "io.github.";
const MAX_GITHUB_OWNER_LEN: usize = 39;
const MAX_GITHUB_REPO_LEN: usize = 100;

/// Errors returned by extension manifest, theme, archive, and TUF verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtensionError {
    InvalidPackageId(String),
    UnsafeDisplayText(String),
    InvalidManifest(String),
    MissingPinnedExtension {
        package_id: String,
        version: String,
    },
    PinDigestMismatch {
        package_id: String,
        version: String,
    },
    RevokedExtension {
        package_id: String,
    },
    ContrastViolation {
        pair: &'static str,
        ratio_thousandths: u32,
        minimum_thousandths: u32,
    },
    ArchiveEntryLimitExceeded {
        count: usize,
        max: usize,
    },
    ArchiveSizeLimitExceeded {
        bytes: u64,
        max: u64,
    },
    ArchiveCompressionRatioExceeded {
        path: String,
        ratio: u64,
        max: u32,
    },
    ArchiveSymlinkRejected {
        path: String,
    },
    ArchiveUnsafePath {
        path: String,
        reason: &'static str,
    },
    ArchiveDigestMismatch {
        path: String,
    },
    ArchiveManifestFileSetMismatch {
        detail: String,
    },
    InvalidQuorumConfig(String),
    QuorumVerificationFailed {
        valid: usize,
        required: usize,
    },
    HoldWindowNotElapsed {
        package_id: String,
        remaining_secs: u64,
    },
    RevokedDigest,
}

impl fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPackageId(msg) => write!(f, "invalid package id: {msg}"),
            Self::UnsafeDisplayText(msg) => write!(f, "unsafe display text: {msg}"),
            Self::InvalidManifest(msg) => write!(f, "invalid extension manifest: {msg}"),
            Self::MissingPinnedExtension {
                package_id,
                version,
            } => write!(f, "missing pinned extension {package_id}@{version}"),
            Self::PinDigestMismatch {
                package_id,
                version,
            } => write!(
                f,
                "digest mismatch for pinned extension {package_id}@{version}"
            ),
            Self::RevokedExtension { package_id } => {
                write!(f, "pinned extension is revoked: {package_id}")
            }
            Self::ContrastViolation {
                pair,
                ratio_thousandths,
                minimum_thousandths,
            } => write!(
                f,
                "WCAG contrast violation for {pair}: {}.{:03}:1 < {}.{:03}:1",
                ratio_thousandths / 1000,
                ratio_thousandths % 1000,
                minimum_thousandths / 1000,
                minimum_thousandths % 1000
            ),
            Self::ArchiveEntryLimitExceeded { count, max } => {
                write!(f, "archive entry count {count} exceeds limit {max}")
            }
            Self::ArchiveSizeLimitExceeded { bytes, max } => {
                write!(f, "archive uncompressed bytes {bytes} exceeds limit {max}")
            }
            Self::ArchiveCompressionRatioExceeded { path, ratio, max } => write!(
                f,
                "archive entry '{path}' compression ratio {ratio}x exceeds limit {max}x"
            ),
            Self::ArchiveSymlinkRejected { path } => {
                write!(f, "archive symlink entry rejected: {path}")
            }
            Self::ArchiveUnsafePath { path, reason } => {
                write!(f, "archive unsafe path '{path}': {reason}")
            }
            Self::ArchiveDigestMismatch { path } => {
                write!(f, "archive SHA-256 mismatch for '{path}'")
            }
            Self::ArchiveManifestFileSetMismatch { detail } => {
                write!(f, "archive file set does not match manifest: {detail}")
            }
            Self::InvalidQuorumConfig(msg) => write!(f, "invalid TUF quorum config: {msg}"),
            Self::QuorumVerificationFailed { valid, required } => write!(
                f,
                "TUF quorum verification failed: {valid} valid signatures < required {required}"
            ),
            Self::HoldWindowNotElapsed {
                package_id,
                remaining_secs,
            } => write!(
                f,
                "48h hold window not elapsed for {package_id} ({remaining_secs}s remaining)"
            ),
            Self::RevokedDigest => f.write_str("extension artifact digest is revoked"),
        }
    }
}

impl std::error::Error for ExtensionError {}

/// Validated reverse-domain package identifier (`io.github.<owner>.<name>`)
/// pinned to a numeric GitHub repository ID to defeat repo rename/jacking.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageId {
    id: String,
    owner: String,
    name: String,
    repo_id: u64,
}

impl PackageId {
    /// Parses and validates an `io.github.<owner>.<name>` package identifier
    /// bound to a non-zero numeric `repo_id`.
    pub fn parse(id: &str, repo_id: u64) -> Result<Self, ExtensionError> {
        if repo_id == 0 {
            return Err(ExtensionError::InvalidPackageId(
                "repo_id must be non-zero".to_owned(),
            ));
        }
        let Some(rest) = id.strip_prefix(GITHUB_PREFIX) else {
            return Err(ExtensionError::InvalidPackageId(
                "must start with 'io.github.'".to_owned(),
            ));
        };
        let mut parts = rest.split('.');
        let Some(owner) = parts.next() else {
            return Err(ExtensionError::InvalidPackageId(
                "missing owner segment".to_owned(),
            ));
        };
        let Some(name) = parts.next() else {
            return Err(ExtensionError::InvalidPackageId(
                "missing repo name segment".to_owned(),
            ));
        };
        if parts.next().is_some() {
            return Err(ExtensionError::InvalidPackageId(
                "expected exact 'io.github.<owner>.<name>' format".to_owned(),
            ));
        }
        validate_github_owner(owner)?;
        validate_github_repo(name)?;
        Ok(Self {
            id: id.to_owned(),
            owner: owner.to_owned(),
            name: name.to_owned(),
            repo_id,
        })
    }

    /// Returns the full canonical `io.github.<owner>.<name>` string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.id
    }

    /// Returns the validated lowercase owner segment.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Returns the validated lowercase repository name segment.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the immutable numeric repository identifier.
    #[must_use]
    pub const fn repo_id(&self) -> u64 {
        self.repo_id
    }
}

impl fmt::Display for PackageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.id)
    }
}

fn validate_github_owner(owner: &str) -> Result<(), ExtensionError> {
    if owner.is_empty() || owner.len() > MAX_GITHUB_OWNER_LEN {
        return Err(ExtensionError::InvalidPackageId(
            "owner length must be 1..=39".to_owned(),
        ));
    }
    let bytes = owner.as_bytes();
    let starts_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let ends_ok =
        bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit();
    if !starts_ok || !ends_ok || owner.contains("--") {
        return Err(ExtensionError::InvalidPackageId(
            "owner must start/end with lowercase alphanumeric and avoid '--'".to_owned(),
        ));
    }
    let all_valid = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    if !all_valid {
        return Err(ExtensionError::InvalidPackageId(
            "owner contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_github_repo(name: &str) -> Result<(), ExtensionError> {
    if name.is_empty() || name.len() > MAX_GITHUB_REPO_LEN {
        return Err(ExtensionError::InvalidPackageId(
            "repo name length must be 1..=100".to_owned(),
        ));
    }
    let bytes = name.as_bytes();
    let starts_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let ends_ok =
        bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit();
    if !starts_ok || !ends_ok {
        return Err(ExtensionError::InvalidPackageId(
            "repo name must start and end with lowercase alphanumeric".to_owned(),
        ));
    }
    let all_valid = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_');
    if !all_valid {
        return Err(ExtensionError::InvalidPackageId(
            "repo name contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

const fn is_bidi_control(ch: char) -> bool {
    matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{061C}')
}

const fn is_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200F}' | '\u{FEFF}' | '\u{2060}' | '\u{00AD}'
    )
}

const fn is_control_char(ch: char) -> bool {
    ch.is_ascii_control() || matches!(ch, '\u{0080}'..='\u{009F}')
}

const fn is_latin_letter(ch: char) -> bool {
    ch.is_ascii_alphabetic()
        || (matches!(ch, '\u{00C0}'..='\u{024F}') && ch != '\u{00D7}' && ch != '\u{00F7}')
        || matches!(ch, '\u{1E00}'..='\u{1EFF}')
}

const fn is_cyrillic_letter(ch: char) -> bool {
    matches!(
        ch,
        '\u{0400}'..='\u{052F}' | '\u{2DE0}'..='\u{2DFF}' | '\u{A640}'..='\u{A69F}'
    )
}

const fn is_greek_letter(ch: char) -> bool {
    matches!(ch, '\u{0370}'..='\u{03FF}' | '\u{1F00}'..='\u{1FFF}')
}

/// Validates user-visible extension text against BiDi overrides/isolates,
/// zero-width characters, ASCII/C1 control characters, and mixed Latin +
/// Cyrillic/Greek homoglyph spoofing.
pub fn validate_safe_display_text(text: &str) -> Result<(), ExtensionError> {
    if text.trim().is_empty() {
        return Err(ExtensionError::UnsafeDisplayText(
            "display text must not be empty or whitespace-only".to_owned(),
        ));
    }
    let mut has_latin = false;
    let mut has_cyrillic = false;
    let mut has_greek = false;

    for ch in text.chars() {
        if is_bidi_control(ch) {
            return Err(ExtensionError::UnsafeDisplayText(format!(
                "BiDi control character U+{:04X} rejected",
                u32::from(ch)
            )));
        }
        if is_zero_width(ch) {
            return Err(ExtensionError::UnsafeDisplayText(format!(
                "zero-width character U+{:04X} rejected",
                u32::from(ch)
            )));
        }
        if is_control_char(ch) {
            return Err(ExtensionError::UnsafeDisplayText(format!(
                "control character U+{:04X} rejected",
                u32::from(ch)
            )));
        }
        has_latin |= is_latin_letter(ch);
        has_cyrillic |= is_cyrillic_letter(ch);
        has_greek |= is_greek_letter(ch);
    }

    if (has_latin && (has_cyrillic || has_greek)) || (has_cyrillic && has_greek) {
        return Err(ExtensionError::UnsafeDisplayText(
            "mixed Latin/Cyrillic/Greek homoglyph spoofing rejected".to_owned(),
        ));
    }
    Ok(())
}

/// Functional category of an extension package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtensionKind {
    Theme,
    Resource,
    PluginTransform,
    PluginSession,
    PluginData,
}

/// Provenance trust tier assigned to an extension package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustTier {
    FirstParty,
    FromFile,
    ReviewedThirdParty,
}

/// Declarative extension package manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionManifest {
    pub package_id: PackageId,
    pub display_name: String,
    pub version: String,
    pub kind: ExtensionKind,
    pub trust_tier: TrustTier,
    pub entry_point: String,
    pub file_digests: BTreeMap<String, [u8; 32]>,
}

impl ExtensionManifest {
    /// Validates display metadata, version syntax, and entry-point presence.
    pub fn validate(&self) -> Result<(), ExtensionError> {
        validate_safe_display_text(&self.display_name)?;
        validate_version_token(&self.version)?;
        if self.entry_point.is_empty() {
            return Err(ExtensionError::InvalidManifest(
                "entry_point must not be empty".to_owned(),
            ));
        }
        if self.file_digests.is_empty() {
            return Err(ExtensionError::InvalidManifest(
                "file_digests must contain at least one file".to_owned(),
            ));
        }
        if !self.file_digests.contains_key(&self.entry_point) {
            return Err(ExtensionError::InvalidManifest(format!(
                "entry_point '{}' is missing from file_digests",
                self.entry_point
            )));
        }
        Ok(())
    }
}

fn validate_version_token(version: &str) -> Result<(), ExtensionError> {
    if version.is_empty() || version.len() > 64 {
        return Err(ExtensionError::InvalidManifest(
            "version length must be 1..=64".to_owned(),
        ));
    }
    let valid = version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'));
    if !valid {
        return Err(ExtensionError::InvalidManifest(
            "version contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

/// Immutable project-level pin binding a package ID and version to an exact SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectPluginPin {
    pub package_id: String,
    pub version: String,
    pub sha256: [u8; 32],
}

/// Fail-closed verification of project plugin pins before export.
///
/// Refuses export if any pinned extension is missing from `installed`, has a
/// digest mismatch against its pinned SHA-256, or matches any digest in `revoked`.
pub fn verify_pins_for_export(
    pins: &[ProjectPluginPin],
    installed: &BTreeMap<String, [u8; 32]>,
    revoked: &BTreeSet<[u8; 32]>,
) -> Result<(), ExtensionError> {
    for pin in pins {
        if revoked.contains(&pin.sha256) {
            return Err(ExtensionError::RevokedExtension {
                package_id: pin.package_id.clone(),
            });
        }
        let Some(actual_digest) = installed.get(&pin.package_id) else {
            return Err(ExtensionError::MissingPinnedExtension {
                package_id: pin.package_id.clone(),
                version: pin.version.clone(),
            });
        };
        if revoked.contains(actual_digest) {
            return Err(ExtensionError::RevokedExtension {
                package_id: pin.package_id.clone(),
            });
        }
        if !ct_eq(actual_digest, &pin.sha256) {
            return Err(ExtensionError::PinDigestMismatch {
                package_id: pin.package_id.clone(),
                version: pin.version.clone(),
            });
        }
    }
    Ok(())
}
