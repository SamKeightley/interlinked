//! Zero-dependency post-quantum hybrid cryptography (`ML-KEM-768`, `ML-DSA-65`, `Ed25519`,
//! `X25519`), AEAD, hashes (`BLAKE3`, `SHA-256`, `SHA-512`, `SHA3-256`, `SHA3-512`), KDF, and
//! hardened Shamir threshold primitives.

#![forbid(unsafe_code)]

pub mod aead;
pub mod catalog_trust;
pub mod ed25519;
pub mod hashes;
pub mod kdf;
pub mod pq_hybrid;
pub mod session_cipher;
pub mod sha512;
pub mod shamir;

use std::fmt;

pub use aead::{
    chacha20_poly1305_open, chacha20_poly1305_open_in_place, chacha20_poly1305_seal,
    chacha20_poly1305_try_seal_in_place, ct_eq,
};
pub use catalog_trust::{
    CATALOG_DELEGATION_DOMAIN, CATALOG_ENVELOPE_DOMAIN, CatalogAssetEntry, CatalogKeyRole,
    CatalogTrustError, KeyRotationDelegation, SignedCatalogEnvelope, delegate_ci_key,
    sign_catalog_envelope, verify_asset_bytes, verify_catalog_envelope,
};
pub use ed25519::{
    X25519_LOW_ORDER_POINTS, ed25519_public_key, ed25519_sign, ed25519_verify,
    is_canonical_high_order_x25519_point, x25519_checked,
};
pub use hashes::{
    blake3_hash, blake3_keyed, hmac_sha256, sha1_bytes, sha3_256, sha3_512, sha256_bytes, siphash24,
};
pub use kdf::{argon2id_derive, hkdf_sha256, zeroize_slice};
pub use pq_hybrid::{
    AgilePeerIdentity, AgilePeerKeypair, HYBRID_KEM_CT_BYTES, HYBRID_KEM_PK_BYTES,
    HYBRID_SIG_BYTES, HYBRID_SIGN_PK_BYTES, HybridKemCiphertext, HybridKemPublicKey,
    HybridKemSecretKey, HybridSignPublicKey, HybridSignSecretKey, HybridSignature,
    ML_DSA65_MAX_CONTEXT_BYTES, ML_DSA65_PK_BYTES, ML_DSA65_SIG_BYTES, ML_DSA65_SK_BYTES,
    ML_KEM768_CT_BYTES, ML_KEM768_DK_BYTES, ML_KEM768_EK_BYTES, ML_KEM768_SS_BYTES,
    MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, MlKem768Ciphertext, MlKem768PublicKey,
    MlKem768SecretKey, SLH_DSA_256S_PK_BYTES, SLH_DSA_256S_SEED_BYTES, SLH_DSA_256S_SK_BYTES,
    SLH_DSA_SHAKE_256S_SIG_BYTES, SlhDsa256sPublicKey, SlhDsa256sSecretKey, SlhDsaError,
    SlhDsaParamSet, SlhDsaParams, SlhDsaPublicKey, hybrid_kem_checked_encaps, hybrid_kem_decaps,
    hybrid_kem_encaps, hybrid_kem_keygen, hybrid_sign, hybrid_sign_keygen, hybrid_verify,
    ml_dsa65_keygen, ml_dsa65_sign, ml_dsa65_sign_ctx, ml_dsa65_verify, ml_dsa65_verify_ctx,
    ml_kem768_check_decapsulation_key, ml_kem768_check_encapsulation_key, ml_kem768_checked_encaps,
    ml_kem768_decaps, ml_kem768_encaps, ml_kem768_keygen, verify_ed25519_discovery,
    verify_slh_dsa_256s,
};
pub use session_cipher::{
    MAX_SESSION_PACKET_BYTES, REKEY_INTERVAL, REPLAY_WINDOW_PACKETS, SessionCipher,
};
pub use sha512::{Sha512Hasher, sha512_bytes};
pub use shamir::{
    LockedShareBuffer, PageLockHook, PageUnlockHook, ShamirShare, ZeroizingSecret32,
    shamir_combine, shamir_combine_locked, shamir_combine_zeroizing, shamir_split,
    shamir_split_locked,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-crypto"
}

/// Cryptographic error type across AEAD, KDF, Shamir threshold, and hybrid primitives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    AeadAuthFailed,
    AeadPayloadTooShort,
    AeadCounterOverflow,
    InvalidKdfParams(&'static str),
    InvalidShamirParams(&'static str),
    DuplicateShamirShareIndex(u8),
    MismatchedShareLength,
    InvalidKeyMaterial(&'static str),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AeadAuthFailed => f.write_str("ChaCha20-Poly1305 authentication tag mismatch"),
            Self::AeadPayloadTooShort => {
                f.write_str("ChaCha20-Poly1305 ciphertext shorter than 16-byte tag")
            }
            Self::AeadCounterOverflow => f.write_str("ChaCha20 32-bit block counter overflow"),
            Self::InvalidKdfParams(msg) => write!(f, "Invalid KDF parameters: {msg}"),
            Self::InvalidShamirParams(msg) => write!(f, "Invalid Shamir parameters: {msg}"),
            Self::DuplicateShamirShareIndex(idx) => {
                write!(f, "Duplicate Shamir share index: {idx}")
            }
            Self::MismatchedShareLength => {
                f.write_str("Shamir share payload must be exactly 32 bytes")
            }
            Self::InvalidKeyMaterial(msg) => write!(f, "Invalid key material: {msg}"),
        }
    }
}

impl std::error::Error for CryptoError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_root_contract_exports_and_error_display() {
        assert_eq!(crate_id(), "interlinked-crypto");
        assert!(!CryptoError::AeadAuthFailed.to_string().is_empty());

        let h_b3 = blake3_hash(b"root");
        let h_b3k = blake3_keyed(&[1u8; 32], b"root");
        let h_256 = sha256_bytes(b"abc");
        let h_512 = sha512_bytes(b"abc");
        let h_1 = sha1_bytes(b"abc");
        let h_3 = sha3_256(b"abc");
        let sip = siphash24(1, 2, b"abc");
        assert!(!ct_eq(&h_b3, &h_b3k));
        assert_eq!(h_256.len(), 32);
        assert_eq!(h_512.len(), 64);
        assert_eq!(h_1.len(), 20);
        assert_eq!(h_3.len(), 32);
        assert_ne!(sip, 0);

        let ed_pk = ed25519_public_key(&[9u8; 32]);
        let ed_sig = ed25519_sign(&[9u8; 32], b"root-ed25519");
        assert!(ed25519_verify(&ed_pk, b"root-ed25519", &ed_sig));

        let mut okm = [0u8; 32];
        hkdf_sha256(b"salt", b"ikm", b"info", &mut okm);
        let ct = chacha20_poly1305_seal(&okm, &[0u8; 12], b"aad", b"hello");
        assert_eq!(
            chacha20_poly1305_open(&okm, &[0u8; 12], b"aad", &ct).unwrap(),
            b"hello"
        );
        zeroize_slice(&mut okm);
        assert_eq!(okm, [0u8; 32]);
    }
}
