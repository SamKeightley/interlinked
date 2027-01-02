//! Two-tier post-quantum supply-chain trust envelope (`RootOffline -> CiRelease -> Catalog`)
//! backed by NIST FIPS 205 `SLH-DSA-SHAKE-256s` for `craft-font-index` and `craft-launcher`.
//!
//! - **Tier 1 (`CatalogKeyRole::RootOffline`)**: Air-gapped root public key pinned in the
//!   launcher binary signs a time-bounded [`KeyRotationDelegation`] authorizing a CI release key.
//! - **Tier 2 (`CatalogKeyRole::CiRelease`)**: Delegated CI release key signs a
//!   [`SignedCatalogEnvelope`] committing to schema version, monotonic sequence floor,
//!   delegation binding, and every [`CatalogAssetEntry`] (path, SHA-256, byte length, SPDX).

use std::fmt;

use crate::aead::ct_eq;
use crate::hashes::{blake3_hash, sha256_bytes};
use crate::pq_hybrid::{SlhDsa256sPublicKey, SlhDsa256sSecretKey, SlhDsaError};

/// Canonical domain separator for Tier-1 offline root key-rotation delegations.
pub const CATALOG_DELEGATION_DOMAIN: &[u8] = b"interlinked.catalog.delegation.v1";

/// Canonical domain separator for Tier-2 CI-signed catalog envelopes.
pub const CATALOG_ENVELOPE_DOMAIN: &[u8] = b"interlinked.catalog.envelope.v1";

/// Key hierarchy role in the two-tier FIPS 205 `SLH-DSA-256s` catalog trust chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CatalogKeyRole {
    /// Offline air-gapped root key pinned inside the client binary.
    RootOffline,
    /// Time-bounded CI release signing key authorized by [`Self::RootOffline`].
    CiRelease,
}

impl CatalogKeyRole {
    /// Returns the canonical domain-separation tag signed by this key role.
    #[must_use]
    pub const fn domain_tag(self) -> &'static [u8] {
        match self {
            Self::RootOffline => CATALOG_DELEGATION_DOMAIN,
            Self::CiRelease => CATALOG_ENVELOPE_DOMAIN,
        }
    }
}

/// Content-addressed asset entry inside a [`SignedCatalogEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogAssetEntry {
    pub path: String,
    pub sha256: [u8; 32],
    pub bytes: u64,
    pub spdx_license: String,
}

/// Offline-root-signed delegation authorizing a CI release key within `[not_before_unix, not_after_unix]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRotationDelegation {
    pub ci_public_key: SlhDsa256sPublicKey,
    pub key_id: [u8; 32],
    pub issued_seq: u64,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub root_signature: Vec<u8>,
}

/// Two-tier signed catalog manifest carrying its [`KeyRotationDelegation`] and asset entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCatalogEnvelope {
    pub schema_major: u16,
    pub schema_minor: u16,
    pub issued_seq: u64,
    pub issued_unix: u64,
    pub assets: Vec<CatalogAssetEntry>,
    pub delegation: KeyRotationDelegation,
    pub ci_signature: Vec<u8>,
}

/// Verification and signing error for the two-tier `SLH-DSA-256s` catalog trust envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogTrustError {
    InvalidSchemaMajor {
        expected: u16,
        actual: u16,
    },
    RollbackDetected {
        pin_floor: u64,
        actual: u64,
    },
    DelegationExpired {
        now: u64,
        not_before: u64,
        not_after: u64,
    },
    RootSignatureInvalid,
    CiSignatureInvalid,
    AssetDigestMismatch {
        path: String,
    },
    EmptyCatalog,
    Crypto(SlhDsaError),
}

impl From<SlhDsaError> for CatalogTrustError {
    fn from(err: SlhDsaError) -> Self {
        Self::Crypto(err)
    }
}

impl fmt::Display for CatalogTrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSchemaMajor { expected, actual } => {
                write!(
                    f,
                    "catalog schema major mismatch: expected {expected}, got {actual}"
                )
            }
            Self::RollbackDetected { pin_floor, actual } => {
                write!(
                    f,
                    "catalog rollback detected: sequence {actual} is below pinned floor {pin_floor}"
                )
            }
            Self::DelegationExpired {
                now,
                not_before,
                not_after,
            } => {
                write!(
                    f,
                    "CI key delegation outside validity window: now={now} not in [{not_before}, {not_after}]"
                )
            }
            Self::RootSignatureInvalid => {
                f.write_str("offline root SLH-DSA-256s delegation signature is invalid")
            }
            Self::CiSignatureInvalid => {
                f.write_str("CI release SLH-DSA-256s catalog envelope signature is invalid")
            }
            Self::AssetDigestMismatch { path } => {
                write!(f, "catalog asset digest or size mismatch for '{path}'")
            }
            Self::EmptyCatalog => f.write_str("catalog envelope must contain at least one asset"),
            Self::Crypto(err) => write!(f, "SLH-DSA-256s cryptographic error: {err}"),
        }
    }
}

impl std::error::Error for CatalogTrustError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(err) => Some(err),
            _ => None,
        }
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn encode_delegation_payload(
    root_pk: &SlhDsa256sPublicKey,
    ci_pk: &SlhDsa256sPublicKey,
    key_id: &[u8; 32],
    issued_seq: u64,
    not_before_unix: u64,
    not_after_unix: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(CATALOG_DELEGATION_DOMAIN.len() + 64 + 64 + 32 + 24);
    buf.extend_from_slice(CATALOG_DELEGATION_DOMAIN);
    buf.extend_from_slice(root_pk.as_bytes());
    buf.extend_from_slice(ci_pk.as_bytes());
    buf.extend_from_slice(key_id);
    buf.extend_from_slice(&issued_seq.to_le_bytes());
    buf.extend_from_slice(&not_before_unix.to_le_bytes());
    buf.extend_from_slice(&not_after_unix.to_le_bytes());
    buf
}

fn encode_envelope_payload(
    schema_major: u16,
    schema_minor: u16,
    issued_seq: u64,
    issued_unix: u64,
    delegation: &KeyRotationDelegation,
    assets: &[CatalogAssetEntry],
) -> Vec<u8> {
    let root_sig_commit = blake3_hash(&delegation.root_signature);
    let mut buf = Vec::with_capacity(CATALOG_ENVELOPE_DOMAIN.len() + 180 + assets.len() * 96);
    buf.extend_from_slice(CATALOG_ENVELOPE_DOMAIN);
    buf.extend_from_slice(&schema_major.to_le_bytes());
    buf.extend_from_slice(&schema_minor.to_le_bytes());
    buf.extend_from_slice(&issued_seq.to_le_bytes());
    buf.extend_from_slice(&issued_unix.to_le_bytes());
    buf.extend_from_slice(delegation.ci_public_key.as_bytes());
    buf.extend_from_slice(&delegation.key_id);
    buf.extend_from_slice(&delegation.issued_seq.to_le_bytes());
    buf.extend_from_slice(&delegation.not_before_unix.to_le_bytes());
    buf.extend_from_slice(&delegation.not_after_unix.to_le_bytes());
    buf.extend_from_slice(&root_sig_commit);
    buf.extend_from_slice(&(assets.len() as u64).to_le_bytes());
    for asset in assets {
        push_len_prefixed(&mut buf, asset.path.as_bytes());
        buf.extend_from_slice(&asset.sha256);
        buf.extend_from_slice(&asset.bytes.to_le_bytes());
        push_len_prefixed(&mut buf, asset.spdx_license.as_bytes());
    }
    buf
}

/// Signs a Tier-1 [`KeyRotationDelegation`] with the offline root `SLH-DSA-256s` key.
pub fn delegate_ci_key(
    root_sk: &SlhDsa256sSecretKey,
    ci_pk: SlhDsa256sPublicKey,
    issued_seq: u64,
    not_before_unix: u64,
    not_after_unix: u64,
    opt_rand: [u8; 32],
) -> Result<KeyRotationDelegation, CatalogTrustError> {
    if not_before_unix > not_after_unix {
        return Err(CatalogTrustError::DelegationExpired {
            now: not_before_unix,
            not_before: not_before_unix,
            not_after: not_after_unix,
        });
    }
    let root_pk = root_sk.public_key();
    let key_id = ci_pk.commitment();
    let payload = encode_delegation_payload(
        &root_pk,
        &ci_pk,
        &key_id,
        issued_seq,
        not_before_unix,
        not_after_unix,
    );
    let root_signature = root_sk.sign(
        &payload,
        CatalogKeyRole::RootOffline.domain_tag(),
        Some(opt_rand),
    )?;
    Ok(KeyRotationDelegation {
        ci_public_key: ci_pk,
        key_id,
        issued_seq,
        not_before_unix,
        not_after_unix,
        root_signature,
    })
}

/// Signs a Tier-2 [`SignedCatalogEnvelope`] with the delegated CI release `SLH-DSA-256s` key.
#[allow(clippy::too_many_arguments)]
pub fn sign_catalog_envelope(
    ci_sk: &SlhDsa256sSecretKey,
    delegation: KeyRotationDelegation,
    schema_major: u16,
    schema_minor: u16,
    issued_seq: u64,
    issued_unix: u64,
    assets: Vec<CatalogAssetEntry>,
    opt_rand: [u8; 32],
) -> Result<SignedCatalogEnvelope, CatalogTrustError> {
    if assets.is_empty() {
        return Err(CatalogTrustError::EmptyCatalog);
    }
    let payload = encode_envelope_payload(
        schema_major,
        schema_minor,
        issued_seq,
        issued_unix,
        &delegation,
        &assets,
    );
    let ci_signature = ci_sk.sign(
        &payload,
        CatalogKeyRole::CiRelease.domain_tag(),
        Some(opt_rand),
    )?;
    Ok(SignedCatalogEnvelope {
        schema_major,
        schema_minor,
        issued_seq,
        issued_unix,
        assets,
        delegation,
        ci_signature,
    })
}

/// Verifies a [`SignedCatalogEnvelope`] end-to-end against `pinned_root`, schema major version,
/// monotonic `pin_floor`, and delegation validity window at `now_unix`.
pub fn verify_catalog_envelope(
    env: &SignedCatalogEnvelope,
    pinned_root: &SlhDsa256sPublicKey,
    expected_major: u16,
    pin_floor: u64,
    now_unix: u64,
) -> Result<(), CatalogTrustError> {
    if env.schema_major != expected_major {
        return Err(CatalogTrustError::InvalidSchemaMajor {
            expected: expected_major,
            actual: env.schema_major,
        });
    }
    if env.assets.is_empty() {
        return Err(CatalogTrustError::EmptyCatalog);
    }
    if env.issued_seq < pin_floor {
        return Err(CatalogTrustError::RollbackDetected {
            pin_floor,
            actual: env.issued_seq,
        });
    }

    let del = &env.delegation;
    if !(del.not_before_unix..=del.not_after_unix).contains(&now_unix) {
        return Err(CatalogTrustError::DelegationExpired {
            now: now_unix,
            not_before: del.not_before_unix,
            not_after: del.not_after_unix,
        });
    }

    let expected_key_id = del.ci_public_key.commitment();
    if !ct_eq(&del.key_id, &expected_key_id) {
        return Err(CatalogTrustError::RootSignatureInvalid);
    }
    let del_payload = encode_delegation_payload(
        pinned_root,
        &del.ci_public_key,
        &del.key_id,
        del.issued_seq,
        del.not_before_unix,
        del.not_after_unix,
    );
    if !pinned_root.verify(
        &del_payload,
        CatalogKeyRole::RootOffline.domain_tag(),
        &del.root_signature,
    ) {
        return Err(CatalogTrustError::RootSignatureInvalid);
    }

    let env_payload = encode_envelope_payload(
        env.schema_major,
        env.schema_minor,
        env.issued_seq,
        env.issued_unix,
        del,
        &env.assets,
    );
    if !del.ci_public_key.verify(
        &env_payload,
        CatalogKeyRole::CiRelease.domain_tag(),
        &env.ci_signature,
    ) {
        return Err(CatalogTrustError::CiSignatureInvalid);
    }

    Ok(())
}

/// Verifies raw downloaded asset bytes against a [`CatalogAssetEntry`]'s byte size and SHA-256.
pub fn verify_asset_bytes(
    entry: &CatalogAssetEntry,
    bytes: &[u8],
) -> Result<(), CatalogTrustError> {
    if u64::try_from(bytes.len()) != Ok(entry.bytes) {
        return Err(CatalogTrustError::AssetDigestMismatch {
            path: entry.path.clone(),
        });
    }
    let digest = sha256_bytes(bytes);
    if !ct_eq(&digest, &entry.sha256) {
        return Err(CatalogTrustError::AssetDigestMismatch {
            path: entry.path.clone(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::*;
    use crate::pq_hybrid::{SLH_DSA_256S_SEED_BYTES, SLH_DSA_SHAKE_256S_SIG_BYTES};

    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 2;
    const DELEGATION_SEQ: u64 = 10;
    const ENVELOPE_SEQ: u64 = 42;
    const NOT_BEFORE: u64 = 1_700_000_000;
    const ISSUED_UNIX: u64 = 1_700_100_000;
    const NOT_AFTER: u64 = 1_705_000_000;
    const SAMPLE_ASSET_BYTES: &[u8] = b"interlinked-artcraft-font-index-woff2-payload";

    struct TrustFixture {
        root_pk: SlhDsa256sPublicKey,
        env: SignedCatalogEnvelope,
    }

    fn make_seed(tag: u8) -> [u8; SLH_DSA_256S_SEED_BYTES] {
        let mut seed = [0u8; SLH_DSA_256S_SEED_BYTES];
        for (i, byte) in seed.iter_mut().enumerate() {
            *byte = tag
                .wrapping_mul(31)
                .wrapping_add((i as u8).wrapping_mul(17));
        }
        seed
    }

    fn shared_fixture() -> Result<&'static TrustFixture, CatalogTrustError> {
        static FIXTURE: OnceLock<Result<TrustFixture, CatalogTrustError>> = OnceLock::new();
        let res = FIXTURE.get_or_init(|| {
            let root_sk = SlhDsa256sSecretKey::keygen_from_seed(make_seed(0x11));
            let ci_sk = SlhDsa256sSecretKey::keygen_from_seed(make_seed(0x22));
            let root_pk = root_sk.public_key();
            let ci_pk = ci_sk.public_key();

            let delegation = delegate_ci_key(
                &root_sk,
                ci_pk,
                DELEGATION_SEQ,
                NOT_BEFORE,
                NOT_AFTER,
                [0xA1u8; 32],
            )?;
            let entry = CatalogAssetEntry {
                path: "fonts/inter-regular.woff2".to_owned(),
                sha256: sha256_bytes(SAMPLE_ASSET_BYTES),
                bytes: SAMPLE_ASSET_BYTES.len() as u64,
                spdx_license: "OFL-1.1".to_owned(),
            };
            let env = sign_catalog_envelope(
                &ci_sk,
                delegation,
                SCHEMA_MAJOR,
                SCHEMA_MINOR,
                ENVELOPE_SEQ,
                ISSUED_UNIX,
                vec![entry],
                [0xB2u8; 32],
            )?;
            Ok(TrustFixture { root_pk, env })
        });
        res.as_ref().map_err(Clone::clone)
    }

    #[test]
    fn valid_root_to_ci_chain_and_asset_bytes_pass() -> Result<(), CatalogTrustError> {
        let fx = shared_fixture()?;
        assert_eq!(
            fx.env.delegation.root_signature.len(),
            SLH_DSA_SHAKE_256S_SIG_BYTES
        );
        assert_eq!(fx.env.ci_signature.len(), SLH_DSA_SHAKE_256S_SIG_BYTES);
        assert_eq!(
            CatalogKeyRole::RootOffline.domain_tag(),
            CATALOG_DELEGATION_DOMAIN
        );
        assert_eq!(
            CatalogKeyRole::CiRelease.domain_tag(),
            CATALOG_ENVELOPE_DOMAIN
        );

        verify_catalog_envelope(
            &fx.env,
            &fx.root_pk,
            SCHEMA_MAJOR,
            ENVELOPE_SEQ,
            ISSUED_UNIX,
        )?;
        verify_catalog_envelope(&fx.env, &fx.root_pk, SCHEMA_MAJOR, 0, NOT_BEFORE)?;
        verify_catalog_envelope(&fx.env, &fx.root_pk, SCHEMA_MAJOR, 1, NOT_AFTER)?;
        verify_asset_bytes(&fx.env.assets[0], SAMPLE_ASSET_BYTES)?;
        Ok(())
    }

    #[test]
    fn rollback_below_pin_floor_is_rejected() -> Result<(), CatalogTrustError> {
        let fx = shared_fixture()?;
        let err = verify_catalog_envelope(
            &fx.env,
            &fx.root_pk,
            SCHEMA_MAJOR,
            ENVELOPE_SEQ + 1,
            ISSUED_UNIX,
        );
        assert_eq!(
            err,
            Err(CatalogTrustError::RollbackDetected {
                pin_floor: ENVELOPE_SEQ + 1,
                actual: ENVELOPE_SEQ,
            })
        );
        Ok(())
    }

    #[test]
    fn expired_and_not_yet_valid_delegation_windows_are_rejected() -> Result<(), CatalogTrustError>
    {
        let fx = shared_fixture()?;
        let too_early = verify_catalog_envelope(
            &fx.env,
            &fx.root_pk,
            SCHEMA_MAJOR,
            ENVELOPE_SEQ,
            NOT_BEFORE - 1,
        );
        assert_eq!(
            too_early,
            Err(CatalogTrustError::DelegationExpired {
                now: NOT_BEFORE - 1,
                not_before: NOT_BEFORE,
                not_after: NOT_AFTER,
            })
        );

        let too_late = verify_catalog_envelope(
            &fx.env,
            &fx.root_pk,
            SCHEMA_MAJOR,
            ENVELOPE_SEQ,
            NOT_AFTER + 1,
        );
        assert_eq!(
            too_late,
            Err(CatalogTrustError::DelegationExpired {
                now: NOT_AFTER + 1,
                not_before: NOT_BEFORE,
                not_after: NOT_AFTER,
            })
        );
        Ok(())
    }

    #[test]
    fn schema_major_mismatch_and_empty_catalog_are_rejected() -> Result<(), CatalogTrustError> {
        let fx = shared_fixture()?;
        let mismatch = verify_catalog_envelope(
            &fx.env,
            &fx.root_pk,
            SCHEMA_MAJOR + 1,
            ENVELOPE_SEQ,
            ISSUED_UNIX,
        );
        assert_eq!(
            mismatch,
            Err(CatalogTrustError::InvalidSchemaMajor {
                expected: SCHEMA_MAJOR + 1,
                actual: SCHEMA_MAJOR,
            })
        );

        let mut empty_env = fx.env.clone();
        empty_env.assets.clear();
        assert_eq!(
            verify_catalog_envelope(
                &empty_env,
                &fx.root_pk,
                SCHEMA_MAJOR,
                ENVELOPE_SEQ,
                ISSUED_UNIX
            ),
            Err(CatalogTrustError::EmptyCatalog)
        );
        Ok(())
    }

    #[test]
    fn tampered_asset_digest_and_size_are_rejected() -> Result<(), CatalogTrustError> {
        let fx = shared_fixture()?;
        let mut tampered_bytes = SAMPLE_ASSET_BYTES.to_vec();
        tampered_bytes[0] ^= 0xFF;
        assert_eq!(
            verify_asset_bytes(&fx.env.assets[0], &tampered_bytes),
            Err(CatalogTrustError::AssetDigestMismatch {
                path: fx.env.assets[0].path.clone(),
            })
        );

        assert_eq!(
            verify_asset_bytes(&fx.env.assets[0], &SAMPLE_ASSET_BYTES[..8]),
            Err(CatalogTrustError::AssetDigestMismatch {
                path: fx.env.assets[0].path.clone(),
            })
        );

        let mut tampered_entry = fx.env.assets[0].clone();
        tampered_entry.sha256[31] ^= 0x01;
        assert_eq!(
            verify_asset_bytes(&tampered_entry, SAMPLE_ASSET_BYTES),
            Err(CatalogTrustError::AssetDigestMismatch {
                path: tampered_entry.path,
            })
        );
        Ok(())
    }

    #[test]
    fn tampered_root_and_ci_signatures_are_rejected() -> Result<(), CatalogTrustError> {
        let fx = shared_fixture()?;

        let mut bad_root = fx.env.clone();
        bad_root.delegation.root_signature[0] ^= 0x80;
        assert_eq!(
            verify_catalog_envelope(
                &bad_root,
                &fx.root_pk,
                SCHEMA_MAJOR,
                ENVELOPE_SEQ,
                ISSUED_UNIX
            ),
            Err(CatalogTrustError::RootSignatureInvalid)
        );

        let mut bad_ci = fx.env.clone();
        bad_ci.ci_signature[0] ^= 0x80;
        assert_eq!(
            verify_catalog_envelope(
                &bad_ci,
                &fx.root_pk,
                SCHEMA_MAJOR,
                ENVELOPE_SEQ,
                ISSUED_UNIX
            ),
            Err(CatalogTrustError::CiSignatureInvalid)
        );

        let mut tampered_asset_in_env = fx.env.clone();
        tampered_asset_in_env.assets[0].sha256[0] ^= 0x01;
        assert_eq!(
            verify_catalog_envelope(
                &tampered_asset_in_env,
                &fx.root_pk,
                SCHEMA_MAJOR,
                ENVELOPE_SEQ,
                ISSUED_UNIX
            ),
            Err(CatalogTrustError::CiSignatureInvalid)
        );

        assert!(
            !CatalogTrustError::RootSignatureInvalid
                .to_string()
                .is_empty()
        );
        assert!(!CatalogTrustError::CiSignatureInvalid.to_string().is_empty());
        assert!(!CatalogTrustError::EmptyCatalog.to_string().is_empty());
        assert!(
            !CatalogTrustError::Crypto(SlhDsaError::ContextTooLong)
                .to_string()
                .is_empty()
        );
        Ok(())
    }
}
