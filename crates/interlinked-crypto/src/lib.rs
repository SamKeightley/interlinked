//! Zero-dependency post-quantum hybrid cryptography, AEAD, KDF, and Shamir threshold primitives.

#![forbid(unsafe_code)]

pub mod aead;
pub mod hashes;
pub mod kdf;
pub mod pq_hybrid;
pub mod shamir;

use std::fmt;

pub use aead::{chacha20_poly1305_open, chacha20_poly1305_seal, ct_eq};
pub use hashes::{blake3_hash, blake3_keyed, sha1_bytes, sha3_256, sha256_bytes, siphash24};
pub use kdf::{argon2id_derive, hkdf_sha256, zeroize_slice};
pub use pq_hybrid::{
    AgilePeerIdentity, AgilePeerKeypair, HybridKemCiphertext, HybridKemPublicKey,
    HybridSignPublicKey, HybridSignature, SlhDsaPublicKey,
};
pub use shamir::{
    ShamirShare, ZeroizingSecret32, shamir_combine, shamir_combine_zeroizing, shamir_split,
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
        let h_1 = sha1_bytes(b"abc");
        let h_3 = sha3_256(b"abc");
        let sip = siphash24(1, 2, b"abc");
        assert!(!ct_eq(&h_b3, &h_b3k));
        assert_eq!(h_256.len(), 32);
        assert_eq!(h_1.len(), 20);
        assert_eq!(h_3.len(), 32);
        assert_ne!(sip, 0);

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
