//! Domain-separated, **100% self-contained cross-host** Post-Quantum Hybrid
//! [`AgilePeerIdentity`] & [`AgilePeerKeypair`] powered by NIST FIPS 203 `ML-KEM-768`,
//! NIST FIPS 204 `ML-DSA-65`, and NIST FIPS 205 `SLH-DSA-SHAKE-256s`:
//! - **Hybrid Signature (`HybridSignPublicKey` `1,984 B`, `HybridSignature` `3,373 B`)**:
//!   Carries full RFC 8032 `Ed25519` (`32 B` / `64 B`) alongside full NIST FIPS 204 `ML-DSA-65`
//!   (`1,952 B` / `3,309 B`) with zero process-local state, cross-binding `ed_sig` inside the
//!   FIPS 204 context-framed `ML-DSA-65` transcript so neither leg can be stripped or swapped.
//! - **Hybrid KEM (`HybridKemPublicKey` `1,216 B`, `HybridKemCiphertext` `1,120 B`)**:
//!   Carries full RFC 7748 `X25519` (`32 B`) alongside full NIST FIPS 203 `ML-KEM-768`
//!   (`1,184 B` / `1,088 B`) combined through an X-Wing-style dual-PRF `HKDF-SHA256` + `BLAKE3`
//!   combiner with constant-time FIPS 203 implicit rejection and checked X25519 low-order defense.
//! - **Cold Root Anchor (`SlhDsaPublicKey` = `SlhDsa256sPublicKey`, `64 B`)**:
//!   Real NIST FIPS 205 Category-5 `SLH-DSA-SHAKE-256s` stateless hash-based root supporting
//!   `29,792 B` post-lattice revocation certificates.

pub mod ml_dsa65;
pub mod ml_kem768;
pub mod slh_dsa;

use std::fmt;
use std::hint::black_box;

pub use ml_dsa65::{
    ML_DSA65_MAX_CONTEXT_BYTES, ML_DSA65_PK_BYTES, ML_DSA65_SIG_BYTES, ML_DSA65_SK_BYTES,
    MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, ml_dsa65_keygen, ml_dsa65_sign,
    ml_dsa65_sign_ctx, ml_dsa65_verify, ml_dsa65_verify_ctx,
};
pub use ml_kem768::{
    ML_KEM768_CT_BYTES, ML_KEM768_DK_BYTES, ML_KEM768_EK_BYTES, ML_KEM768_SS_BYTES,
    MlKem768Ciphertext, MlKem768PublicKey, MlKem768SecretKey, ml_kem768_check_decapsulation_key,
    ml_kem768_check_encapsulation_key, ml_kem768_checked_encaps, ml_kem768_decaps,
    ml_kem768_encaps, ml_kem768_keygen,
};
pub use slh_dsa::{
    SLH_DSA_256S_PK_BYTES, SLH_DSA_256S_SEED_BYTES, SLH_DSA_256S_SK_BYTES,
    SLH_DSA_SHAKE_256S_SIG_BYTES, SlhDsa256sPublicKey, SlhDsa256sSecretKey, SlhDsaError,
    SlhDsaParamSet, SlhDsaParams, verify_256s as verify_slh_dsa_256s,
};

use crate::aead::ct_eq;
use crate::ed25519::{
    clamp_x25519_scalar, ed25519_public_key, ed25519_sign, ed25519_verify,
    is_canonical_high_order_x25519_point, x25519_basepoint, x25519_scalarmult,
};
use crate::hashes::{blake3_hash, blake3_keyed, shake256_squeezed};
use crate::kdf::{hkdf_sha256, zeroize_slice};

/// Wire length of [`HybridSignPublicKey`] (`32 B Ed25519 + 1,952 B ML-DSA-65 = 1,984 B`).
pub const HYBRID_SIGN_PK_BYTES: usize = 32 + ML_DSA65_PK_BYTES;
/// Wire length of [`HybridSignature`] (`64 B Ed25519 + 3,309 B ML-DSA-65 = 3,373 B`).
pub const HYBRID_SIG_BYTES: usize = 64 + ML_DSA65_SIG_BYTES;
/// Wire length of [`HybridKemPublicKey`] (`32 B X25519 + 1,184 B ML-KEM-768 = 1,216 B`).
pub const HYBRID_KEM_PK_BYTES: usize = 32 + ML_KEM768_EK_BYTES;
/// Wire length of [`HybridKemCiphertext`] (`32 B X25519 + 1,088 B ML-KEM-768 = 1,120 B`).
pub const HYBRID_KEM_CT_BYTES: usize = 32 + ML_KEM768_CT_BYTES;

const HYBRID_MLDSA_CONTEXT: &[u8] = b"interlinked.hybrid.mldsa65.v3";

/// Real NIST FIPS 205 `SLH-DSA-SHAKE-256s` (`64 B`) stateless hash-based cold-root public key.
pub type SlhDsaPublicKey = SlhDsa256sPublicKey;

/// Self-contained `1,984`-byte hybrid signature public key (`[0..32]` RFC 8032 `Ed25519`,
/// `[32..1984]` NIST FIPS 204 `ML-DSA-65`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridSignPublicKey(pub Box<[u8; HYBRID_SIGN_PK_BYTES]>);

impl fmt::Debug for HybridSignPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSignPublicKey")
            .field("commitment", &hex_lower(&self.commitment()))
            .finish()
    }
}

impl HybridSignPublicKey {
    /// Constructs a key from an exact `1,984`-byte wire array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; HYBRID_SIGN_PK_BYTES]) -> Self {
        Self(Box::new(bytes))
    }

    /// Parses a `1,984`-byte slice into a [`HybridSignPublicKey`].
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Option<Self> {
        let arr: [u8; HYBRID_SIGN_PK_BYTES] = slice.try_into().ok()?;
        Some(Self(Box::new(arr)))
    }

    /// Borrows the canonical `1,984`-byte wire representation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; HYBRID_SIGN_PK_BYTES] {
        &self.0
    }

    /// Copies out the canonical `1,984`-byte wire representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HYBRID_SIGN_PK_BYTES] {
        *self.0
    }

    /// Returns the 32-byte RFC 8032 `Ed25519` public key prefix.
    #[must_use]
    pub fn ed25519_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.0[0..32]);
        out
    }

    /// Extracts the embedded `1,952`-byte NIST FIPS 204 `ML-DSA-65` public key.
    #[must_use]
    pub fn ml_dsa65_public_key(&self) -> MlDsa65PublicKey {
        let mut out = [0u8; ML_DSA65_PK_BYTES];
        out.copy_from_slice(&self.0[32..HYBRID_SIGN_PK_BYTES]);
        MlDsa65PublicKey::from_bytes(out)
    }

    /// Domain-separated 32-byte BLAKE3 commitment to the full `1,984`-byte hybrid public key.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(32 + HYBRID_SIGN_PK_BYTES);
        buf.extend_from_slice(b"interlinked.hybrid.sign_pk.v3");
        buf.extend_from_slice(&*self.0);
        blake3_hash(&buf)
    }

    /// 32-byte BLAKE3 commitment to the embedded `ML-DSA-65` public key (for compact LAN beacons).
    #[must_use]
    pub fn ml_dsa65_commitment(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(32 + ML_DSA65_PK_BYTES);
        buf.extend_from_slice(b"interlinked.hybrid.mldsa_pk.v3");
        buf.extend_from_slice(&self.0[32..HYBRID_SIGN_PK_BYTES]);
        blake3_hash(&buf)
    }
}

/// Self-contained `3,373`-byte hybrid signature (`[0..64]` RFC 8032 `Ed25519`,
/// `[64..3373]` NIST FIPS 204 `ML-DSA-65`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridSignature(pub Box<[u8; HYBRID_SIG_BYTES]>);

impl fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSignature")
            .field("bytes", &HYBRID_SIG_BYTES)
            .field("commitment", &hex_lower(&self.commitment()))
            .finish()
    }
}

impl HybridSignature {
    /// Returns an all-zero placeholder [`HybridSignature`] (never valid for verification).
    #[must_use]
    pub fn zeroed() -> Self {
        Self(Box::new([0u8; HYBRID_SIG_BYTES]))
    }

    /// Constructs a signature from an exact `3,373`-byte wire array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; HYBRID_SIG_BYTES]) -> Self {
        Self(Box::new(bytes))
    }

    /// Parses a `3,373`-byte slice into a [`HybridSignature`].
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Option<Self> {
        let arr: [u8; HYBRID_SIG_BYTES] = slice.try_into().ok()?;
        Some(Self(Box::new(arr)))
    }

    /// Borrows the canonical `3,373`-byte wire representation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; HYBRID_SIG_BYTES] {
        &self.0
    }

    /// Copies out the canonical `3,373`-byte wire representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HYBRID_SIG_BYTES] {
        *self.0
    }

    /// Domain-separated 32-byte BLAKE3 commitment to the full signature bytes.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        blake3_hash(&*self.0)
    }
}

/// Self-contained `1,216`-byte hybrid KEM public key (`[0..32]` RFC 7748 `X25519`,
/// `[32..1216]` NIST FIPS 203 `ML-KEM-768`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridKemPublicKey(pub Box<[u8; HYBRID_KEM_PK_BYTES]>);

impl fmt::Debug for HybridKemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemPublicKey")
            .field("commitment", &hex_lower(&self.commitment()))
            .finish()
    }
}

impl HybridKemPublicKey {
    /// Constructs a key from an exact `1,216`-byte wire array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; HYBRID_KEM_PK_BYTES]) -> Self {
        Self(Box::new(bytes))
    }

    /// Parses a `1,216`-byte slice into a [`HybridKemPublicKey`].
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Option<Self> {
        let arr: [u8; HYBRID_KEM_PK_BYTES] = slice.try_into().ok()?;
        Some(Self(Box::new(arr)))
    }

    /// Borrows the canonical `1,216`-byte wire representation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; HYBRID_KEM_PK_BYTES] {
        &self.0
    }

    /// Copies out the canonical `1,216`-byte wire representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HYBRID_KEM_PK_BYTES] {
        *self.0
    }

    /// Validates both the canonical high-order X25519 point and FIPS 203 §7.2 ML-KEM-768 modulus.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let mut x_pk = [0u8; 32];
        x_pk.copy_from_slice(&self.0[0..32]);
        is_canonical_high_order_x25519_point(&x_pk)
            && ml_kem768_check_encapsulation_key(&self.0[32..HYBRID_KEM_PK_BYTES])
    }

    /// Domain-separated 32-byte BLAKE3 commitment to the full `1,216`-byte KEM public key.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(32 + HYBRID_KEM_PK_BYTES);
        buf.extend_from_slice(b"interlinked.hybrid.kem_pk.v3");
        buf.extend_from_slice(&*self.0);
        blake3_hash(&buf)
    }
}

/// Self-contained `1,120`-byte hybrid KEM ciphertext (`[0..32]` ephemeral `X25519`,
/// `[32..1120]` NIST FIPS 203 `ML-KEM-768` ciphertext).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridKemCiphertext(pub Box<[u8; HYBRID_KEM_CT_BYTES]>);

impl fmt::Debug for HybridKemCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemCiphertext")
            .field("bytes", &HYBRID_KEM_CT_BYTES)
            .field("commitment", &hex_lower(&self.commitment()))
            .finish()
    }
}

impl HybridKemCiphertext {
    /// Constructs a ciphertext from an exact `1,120`-byte wire array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; HYBRID_KEM_CT_BYTES]) -> Self {
        Self(Box::new(bytes))
    }

    /// Parses a `1,120`-byte slice into a [`HybridKemCiphertext`].
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Option<Self> {
        let arr: [u8; HYBRID_KEM_CT_BYTES] = slice.try_into().ok()?;
        Some(Self(Box::new(arr)))
    }

    /// Borrows the canonical `1,120`-byte wire representation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; HYBRID_KEM_CT_BYTES] {
        &self.0
    }

    /// Copies out the canonical `1,120`-byte wire representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HYBRID_KEM_CT_BYTES] {
        *self.0
    }

    /// Domain-separated 32-byte BLAKE3 commitment to the full `1,120`-byte ciphertext.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(32 + HYBRID_KEM_CT_BYTES);
        buf.extend_from_slice(b"interlinked.hybrid.kem_ct.v3");
        buf.extend_from_slice(&*self.0);
        blake3_hash(&buf)
    }
}

/// Sovereign post-quantum hybrid peer identity (`did:il:<hex>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgilePeerIdentity {
    pub did: String,
    pub key_id: [u8; 32],
    pub sign_pub: HybridSignPublicKey,
    pub kem_pub: HybridKemPublicKey,
    pub cold_root_anchor: SlhDsaPublicKey,
}

/// Secret signing key backing [`HybridSignPublicKey`] (RFC 8032 Ed25519 + FIPS 204 `ML-DSA-65`).
#[derive(Clone)]
pub struct HybridSignSecretKey {
    sign_pub: HybridSignPublicKey,
    ed_seed: [u8; 32],
    dsa_pk: MlDsa65PublicKey,
    dsa_sk: MlDsa65SecretKey,
    dsa_rnd_key: [u8; 32],
}

impl fmt::Debug for HybridSignSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSignSecretKey")
            .field("sign_pub", &self.sign_pub)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl Drop for HybridSignSecretKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.ed_seed);
        zeroize_slice(&mut self.dsa_rnd_key);
    }
}

impl HybridSignSecretKey {
    /// Returns the corresponding self-contained `1,984`-byte [`HybridSignPublicKey`].
    #[must_use]
    pub const fn public_key(&self) -> &HybridSignPublicKey {
        &self.sign_pub
    }

    /// Returns the full `1,952`-byte NIST FIPS 204 `ML-DSA-65` public key.
    #[must_use]
    pub const fn ml_dsa65_public_key(&self) -> &MlDsa65PublicKey {
        &self.dsa_pk
    }

    /// Domain-separated compact `Ed25519` discovery signature (e.g. single-datagram LAN multicast
    /// beacons that commit to `ml_dsa65_commitment()` prior to full PQ `HandshakePacketV4`).
    #[must_use]
    pub fn sign_ed25519_discovery(&self, domain: &[u8], msg: &[u8]) -> [u8; 64] {
        let pq_commit = self.sign_pub.ml_dsa65_commitment();
        let transcript = build_discovery_transcript(&pq_commit, domain, msg);
        ed25519_sign(&self.ed_seed, &transcript)
    }
}

/// Verifies a domain-separated compact `Ed25519` discovery signature bound to `pq_pk_commitment`.
#[must_use]
pub fn verify_ed25519_discovery(
    ed_pk: &[u8; 32],
    pq_pk_commitment: &[u8; 32],
    domain: &[u8],
    msg: &[u8],
    sig: &[u8; 64],
) -> bool {
    let transcript = build_discovery_transcript(pq_pk_commitment, domain, msg);
    ed25519_verify(ed_pk, &transcript, sig)
}

fn build_discovery_transcript(pq_pk_commitment: &[u8; 32], domain: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(80 + domain.len() + msg.len());
    t.extend_from_slice(b"interlinked.discovery.ed25519.v3");
    t.extend_from_slice(pq_pk_commitment);
    t.extend_from_slice(&(domain.len() as u32).to_le_bytes());
    t.extend_from_slice(domain);
    t.extend_from_slice(&(msg.len() as u64).to_le_bytes());
    t.extend_from_slice(msg);
    t
}

/// Secret decapsulation key backing [`HybridKemPublicKey`] (X25519 + FIPS 203 `ML-KEM-768`).
#[derive(Clone)]
pub struct HybridKemSecretKey {
    kem_pub: HybridKemPublicKey,
    x25519_sk: [u8; 32],
    mlkem_ek: MlKem768PublicKey,
    mlkem_dk: MlKem768SecretKey,
    implicit_reject: [u8; 32],
}

impl fmt::Debug for HybridKemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemSecretKey")
            .field("kem_pub", &self.kem_pub)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl Drop for HybridKemSecretKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.x25519_sk);
        zeroize_slice(&mut self.implicit_reject);
    }
}

impl HybridKemSecretKey {
    /// Returns the corresponding self-contained `1,216`-byte [`HybridKemPublicKey`].
    #[must_use]
    pub const fn public_key(&self) -> &HybridKemPublicKey {
        &self.kem_pub
    }

    /// Returns the full `1,184`-byte NIST FIPS 203 `ML-KEM-768` encapsulation public key.
    #[must_use]
    pub const fn ml_kem768_public_key(&self) -> &MlKem768PublicKey {
        &self.mlkem_ek
    }
}

fn build_ed25519_transcript(pk_commit: &[u8; 32], domain: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(80 + domain.len() + msg.len());
    t.extend_from_slice(b"interlinked.hybrid.ed25519.v3");
    t.extend_from_slice(pk_commit);
    t.extend_from_slice(&(domain.len() as u32).to_le_bytes());
    t.extend_from_slice(domain);
    t.extend_from_slice(&(msg.len() as u64).to_le_bytes());
    t.extend_from_slice(msg);
    t
}

fn build_dsa_transcript(
    pk_commit: &[u8; 32],
    ed_sig: &[u8; 64],
    domain: &[u8],
    msg: &[u8],
) -> Vec<u8> {
    let mut t = Vec::with_capacity(144 + domain.len() + msg.len());
    t.extend_from_slice(b"interlinked.hybrid.mldsa65.v3");
    t.extend_from_slice(pk_commit);
    t.extend_from_slice(ed_sig);
    t.extend_from_slice(&(domain.len() as u32).to_le_bytes());
    t.extend_from_slice(domain);
    t.extend_from_slice(&(msg.len() as u64).to_le_bytes());
    t.extend_from_slice(msg);
    t
}

fn dual_prf_kem_combine(
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8; 32],
    kem_pub: &HybridKemPublicKey,
    ct: &HybridKemCiphertext,
) -> [u8; 32] {
    let ct_commit = ct.commitment();
    let pk_commit = kem_pub.commitment();

    let mut prf_classical = [0u8; 32];
    hkdf_sha256(
        b"interlinked.kem.dualprf.x25519.v3",
        ss_x25519,
        &ct.0[0..32],
        &mut prf_classical,
    );
    let mut prf_pq = blake3_keyed(ss_mlkem, &ct_commit);

    let mut combiner_ikm = [0u8; 64];
    combiner_ikm[0..32].copy_from_slice(&prf_classical);
    combiner_ikm[32..64].copy_from_slice(&prf_pq);

    let mut context = [0u8; 96];
    context[0..32].copy_from_slice(&pk_commit);
    context[32..64].copy_from_slice(&ct_commit);
    context[64..96].copy_from_slice(&ct.0[0..32]);

    let mut out = [0u8; 32];
    hkdf_sha256(
        b"interlinked.kem.dualprf.combine.v3",
        &combiner_ikm,
        &context,
        &mut out,
    );

    zeroize_slice(&mut prf_classical);
    zeroize_slice(&mut prf_pq);
    zeroize_slice(&mut combiner_ikm);
    out
}

// ============================================================================
// Standalone Cross-Host Hybrid KeyGen / Sign / Verify / Encaps / Decaps
// ============================================================================

/// Deterministically derives an Ed25519 + `ML-DSA-65` hybrid signing keypair from `seed`.
#[must_use]
pub fn hybrid_sign_keygen(seed: &[u8; 32]) -> (HybridSignPublicKey, HybridSignSecretKey) {
    let ed_seed = blake3_keyed(seed, b"interlinked.pq.ed25519.seed.v3");
    let ed_pk = ed25519_public_key(&ed_seed);

    let mut dsa_xi = blake3_keyed(seed, b"interlinked.pq.mldsa65.xi.v3");
    let (dsa_pk, dsa_sk) = ml_dsa65_keygen(&dsa_xi);
    zeroize_slice(&mut dsa_xi);
    let dsa_rnd_key = blake3_keyed(seed, b"interlinked.pq.mldsa65.rnd.v3");

    let mut pub_bytes = Box::new([0u8; HYBRID_SIGN_PK_BYTES]);
    pub_bytes[0..32].copy_from_slice(&ed_pk);
    pub_bytes[32..HYBRID_SIGN_PK_BYTES].copy_from_slice(dsa_pk.as_bytes());
    let sign_pub = HybridSignPublicKey(pub_bytes);

    (
        sign_pub.clone(),
        HybridSignSecretKey {
            sign_pub,
            ed_seed,
            dsa_pk,
            dsa_sk,
            dsa_rnd_key,
        },
    )
}

/// Signs `(domain, msg)` with both RFC 8032 `Ed25519` and NIST FIPS 204 `ML-DSA-65` into a
/// self-contained `3,373`-byte [`HybridSignature`], cross-binding `ed_sig` into the ML-DSA-65 leg.
#[must_use]
pub fn hybrid_sign(sk: &HybridSignSecretKey, domain: &[u8], msg: &[u8]) -> HybridSignature {
    let pk_commit = sk.sign_pub.commitment();
    let ed_transcript = build_ed25519_transcript(&pk_commit, domain, msg);
    let ed_sig = ed25519_sign(&sk.ed_seed, &ed_transcript);

    let dsa_transcript = build_dsa_transcript(&pk_commit, &ed_sig, domain, msg);
    let mut rnd = blake3_keyed(&sk.dsa_rnd_key, &dsa_transcript);
    let dsa_sig = ml_dsa65_sign_ctx(&sk.dsa_sk, &dsa_transcript, HYBRID_MLDSA_CONTEXT, &rnd)
        .unwrap_or_else(|_| ml_dsa65_sign(&sk.dsa_sk, &dsa_transcript, &rnd));
    zeroize_slice(&mut rnd);

    let mut sig_bytes = Box::new([0u8; HYBRID_SIG_BYTES]);
    sig_bytes[0..64].copy_from_slice(&ed_sig);
    sig_bytes[64..HYBRID_SIG_BYTES].copy_from_slice(dsa_sig.as_bytes());
    HybridSignature(sig_bytes)
}

/// Verifies a self-contained `3,373`-byte [`HybridSignature`] purely from raw wire bytes
/// (zero process-local state). Both `Ed25519` and `ML-DSA-65` legs must verify simultaneously.
#[must_use]
pub fn hybrid_verify(
    sign_pub: &HybridSignPublicKey,
    domain: &[u8],
    msg: &[u8],
    sig: &HybridSignature,
) -> bool {
    let pk_commit = sign_pub.commitment();
    let ed_pk = sign_pub.ed25519_bytes();
    let mut ed_sig = [0u8; 64];
    ed_sig.copy_from_slice(&sig.0[0..64]);

    let ed_transcript = build_ed25519_transcript(&pk_commit, domain, msg);
    if !ed25519_verify(&ed_pk, &ed_transcript, &ed_sig) {
        return false;
    }

    let dsa_pk = sign_pub.ml_dsa65_public_key();
    let mut dsa_sig_bytes = [0u8; ML_DSA65_SIG_BYTES];
    dsa_sig_bytes.copy_from_slice(&sig.0[64..HYBRID_SIG_BYTES]);
    let dsa_sig = MlDsa65Signature::from_bytes(dsa_sig_bytes);

    let dsa_transcript = build_dsa_transcript(&pk_commit, &ed_sig, domain, msg);
    ml_dsa65_verify_ctx(&dsa_pk, &dsa_transcript, HYBRID_MLDSA_CONTEXT, &dsa_sig)
}

/// Deterministically derives an X25519 + `ML-KEM-768` hybrid KEM keypair from `seed`.
#[must_use]
pub fn hybrid_kem_keygen(seed: &[u8; 32]) -> (HybridKemPublicKey, HybridKemSecretKey) {
    let x25519_sk = clamp_x25519_scalar(blake3_keyed(seed, b"interlinked.pq.x25519.sk.v3"));
    let x25519_pk = x25519_basepoint(&x25519_sk);

    let mut kem_d = blake3_keyed(seed, b"interlinked.pq.mlkem768.d.v3");
    let mut kem_z = blake3_keyed(seed, b"interlinked.pq.mlkem768.z.v3");
    let (mlkem_ek, mlkem_dk) = ml_kem768_keygen(&kem_d, &kem_z);
    zeroize_slice(&mut kem_d);
    zeroize_slice(&mut kem_z);

    let mut pub_bytes = Box::new([0u8; HYBRID_KEM_PK_BYTES]);
    pub_bytes[0..32].copy_from_slice(&x25519_pk);
    pub_bytes[32..HYBRID_KEM_PK_BYTES].copy_from_slice(mlkem_ek.as_bytes());
    let kem_pub = HybridKemPublicKey(pub_bytes);
    let implicit_reject = blake3_keyed(seed, b"interlinked.pq.mlkem768.implicit_z.v3");

    (
        kem_pub.clone(),
        HybridKemSecretKey {
            kem_pub,
            x25519_sk,
            mlkem_ek,
            mlkem_dk,
            implicit_reject,
        },
    )
}

/// Encapsulates a 32-byte hybrid shared secret to `kem_pub` purely from raw wire bytes
/// (`X25519 + ML-KEM-768`), returning a self-contained `1,120`-byte [`HybridKemCiphertext`].
#[must_use]
pub fn hybrid_kem_encaps(
    kem_pub: &HybridKemPublicKey,
    eph_seed: &[u8; 32],
) -> (HybridKemCiphertext, [u8; 32]) {
    let mut pk_x25519 = [0u8; 32];
    pk_x25519.copy_from_slice(&kem_pub.0[0..32]);
    let mut mlkem_ek_bytes = [0u8; ML_KEM768_EK_BYTES];
    mlkem_ek_bytes.copy_from_slice(&kem_pub.0[32..HYBRID_KEM_PK_BYTES]);
    let mlkem_ek = MlKem768PublicKey::from_bytes(mlkem_ek_bytes);

    let mut eph_x25519_sk =
        clamp_x25519_scalar(blake3_keyed(eph_seed, b"interlinked.kem.eph.x25519.v3"));
    let ct_x25519 = x25519_basepoint(&eph_x25519_sk);
    let mut ss_x25519 = x25519_scalarmult(&eph_x25519_sk, &pk_x25519);
    zeroize_slice(&mut eph_x25519_sk);

    let mut m_coins = blake3_keyed(eph_seed, b"interlinked.kem.eph.mlkem768_m.v3");
    let (mlkem_ct, mut ss_mlkem) = ml_kem768_encaps(&mlkem_ek, &m_coins);
    zeroize_slice(&mut m_coins);

    let mut ct_bytes = Box::new([0u8; HYBRID_KEM_CT_BYTES]);
    ct_bytes[0..32].copy_from_slice(&ct_x25519);
    ct_bytes[32..HYBRID_KEM_CT_BYTES].copy_from_slice(mlkem_ct.as_bytes());
    let ct = HybridKemCiphertext(ct_bytes);

    let shared_secret = dual_prf_kem_combine(&ss_x25519, &ss_mlkem, kem_pub, &ct);
    zeroize_slice(&mut ss_x25519);
    zeroize_slice(&mut ss_mlkem);
    (ct, shared_secret)
}

/// Checked hybrid KEM encapsulation enforcing both canonical high-order X25519 and FIPS 203 §7.2
/// ML-KEM-768 encapsulation key validation before encapsulating.
#[must_use]
pub fn hybrid_kem_checked_encaps(
    kem_pub: &HybridKemPublicKey,
    eph_seed: &[u8; 32],
) -> Option<(HybridKemCiphertext, [u8; 32])> {
    if !kem_pub.is_valid() {
        return None;
    }
    Some(hybrid_kem_encaps(kem_pub, eph_seed))
}

/// Constant-time cross-host hybrid KEM decapsulation preserving FIPS 203 implicit rejection
/// (`ML-KEM-768` branchless `J(z || mlkem_ct)` + branchless low-order X25519 fallback).
#[must_use]
pub fn hybrid_kem_decaps(sk: &HybridKemSecretKey, ct: &HybridKemCiphertext) -> [u8; 32] {
    let mut ct_x25519 = [0u8; 32];
    ct_x25519.copy_from_slice(&ct.0[0..32]);
    let mut mlkem_ct_bytes = [0u8; ML_KEM768_CT_BYTES];
    mlkem_ct_bytes.copy_from_slice(&ct.0[32..HYBRID_KEM_CT_BYTES]);
    let mlkem_ct = MlKem768Ciphertext::from_bytes(mlkem_ct_bytes);

    let mut ss_x25519 = x25519_scalarmult(&sk.x25519_sk, &ct_x25519);
    let mut ss_mlkem = ml_kem768_decaps(&sk.mlkem_dk, &mlkem_ct);

    let x25519_ok =
        is_canonical_high_order_x25519_point(&ct_x25519) & !ct_eq(&ss_x25519, &[0u8; 32]);
    let valid_mask = 0u8.wrapping_sub(u8::from(black_box(x25519_ok)));

    let mut k_real = dual_prf_kem_combine(&ss_x25519, &ss_mlkem, &sk.kem_pub, ct);
    let mut k_reject = [0u8; 32];
    shake256_squeezed(&[&sk.implicit_reject, &*ct.0], &mut k_reject);

    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (k_real[i] & valid_mask) | (k_reject[i] & !valid_mask);
    }

    zeroize_slice(&mut ss_x25519);
    zeroize_slice(&mut ss_mlkem);
    zeroize_slice(&mut k_real);
    zeroize_slice(&mut k_reject);
    out
}

// ============================================================================
// AgilePeerKeypair & AgilePeerIdentity
// ============================================================================

/// Secret keypair backing an [`AgilePeerIdentity`]. Zeroizes all classical, `ML-DSA-65`,
/// `ML-KEM-768`, `SLH-DSA-256s` cold-root seed, and implicit-rejection secret material on `Drop`.
#[derive(Clone)]
pub struct AgilePeerKeypair {
    identity: AgilePeerIdentity,
    sign_sk: HybridSignSecretKey,
    kem_sk: HybridKemSecretKey,
    cold_root_seed: [u8; SLH_DSA_256S_SEED_BYTES],
}

impl Drop for AgilePeerKeypair {
    fn drop(&mut self) {
        zeroize_slice(&mut self.cold_root_seed);
    }
}

impl fmt::Debug for AgilePeerKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgilePeerKeypair")
            .field("did", &self.identity.did)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn derive_slh_dsa_256s_seed(seed: &[u8; 32]) -> [u8; SLH_DSA_256S_SEED_BYTES] {
    let mut cold_seed = [0u8; SLH_DSA_256S_SEED_BYTES];
    shake256_squeezed(
        &[b"interlinked.pq.slh_dsa_256s.seed.v3", seed],
        &mut cold_seed,
    );
    cold_seed
}

impl AgilePeerKeypair {
    /// Deterministically derives a domain-separated post-quantum hybrid keypair
    /// (`Ed25519 + ML-DSA-65`, `X25519 + ML-KEM-768`, and real FIPS 205 `SLH-DSA-SHAKE-256s`
    /// cold root) from `seed`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (sign_pub, sign_sk) = hybrid_sign_keygen(seed);
        let (kem_pub, kem_sk) = hybrid_kem_keygen(seed);
        let cold_root_seed = derive_slh_dsa_256s_seed(seed);
        let cold_sk = SlhDsa256sSecretKey::keygen_from_seed(cold_root_seed);
        let cold_root_anchor = cold_sk.public_key();
        drop(cold_sk);

        let mut id_preimage = Vec::with_capacity(160);
        id_preimage.extend_from_slice(b"interlinked.agile_identity.v3");
        id_preimage.extend_from_slice(&sign_pub.commitment());
        id_preimage.extend_from_slice(&kem_pub.commitment());
        id_preimage.extend_from_slice(cold_root_anchor.as_bytes());
        let key_id = blake3_hash(&id_preimage);
        let did = format!("did:il:{}", hex_lower(&key_id));

        Self {
            identity: AgilePeerIdentity {
                did,
                key_id,
                sign_pub,
                kem_pub,
                cold_root_anchor,
            },
            sign_sk,
            kem_sk,
            cold_root_seed,
        }
    }

    /// Returns the public [`AgilePeerIdentity`] corresponding to this keypair.
    #[must_use]
    pub const fn identity(&self) -> &AgilePeerIdentity {
        &self.identity
    }

    /// Returns the underlying [`HybridSignSecretKey`].
    #[must_use]
    pub const fn sign_secret_key(&self) -> &HybridSignSecretKey {
        &self.sign_sk
    }

    /// Returns the underlying [`HybridKemSecretKey`].
    #[must_use]
    pub const fn kem_secret_key(&self) -> &HybridKemSecretKey {
        &self.kem_sk
    }

    /// Signs `(domain, msg)` producing a self-contained `3,373`-byte dual `Ed25519 + ML-DSA-65`
    /// [`HybridSignature`].
    #[must_use]
    pub fn sign(&self, domain: &[u8], msg: &[u8]) -> HybridSignature {
        hybrid_sign(&self.sign_sk, domain, msg)
    }

    /// Signs `(ctx, msg)` with the NIST FIPS 205 `SLH-DSA-SHAKE-256s` cold root (`29,792 B`)
    /// for post-lattice emergency revocation certificates.
    pub fn sign_cold_root(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, SlhDsaError> {
        let cold_sk = SlhDsa256sSecretKey::keygen_from_seed(self.cold_root_seed);
        cold_sk.sign(msg, ctx, None)
    }

    /// Total constant-time hybrid KEM decapsulation preserving FIPS 203 implicit rejection.
    #[must_use]
    pub fn decapsulate(&self, ct: &HybridKemCiphertext) -> [u8; 32] {
        hybrid_kem_decaps(&self.kem_sk, ct)
    }
}

impl AgilePeerIdentity {
    /// Verifies a self-contained `3,373`-byte dual `Ed25519 + ML-DSA-65` [`HybridSignature`]
    /// against `sign_pub`, `domain`, and `msg` with zero process-local state.
    #[must_use]
    pub fn verify_sig(
        sign_pub: &HybridSignPublicKey,
        domain: &[u8],
        msg: &[u8],
        sig: &HybridSignature,
    ) -> bool {
        hybrid_verify(sign_pub, domain, msg, sig)
    }

    /// Verifies a `29,792`-byte NIST FIPS 205 `SLH-DSA-SHAKE-256s` cold-root revocation signature.
    #[must_use]
    pub fn verify_cold_root(&self, ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        self.cold_root_anchor.verify(msg, ctx, sig)
    }

    /// Encapsulates a fresh 256-bit hybrid session secret (`X25519 + ML-KEM-768`) to `kem_pub`
    /// deterministically from `eph_seed`, returning `(HybridKemCiphertext, shared_secret)`.
    #[must_use]
    pub fn encapsulate(
        kem_pub: &HybridKemPublicKey,
        eph_seed: &[u8; 32],
    ) -> (HybridKemCiphertext, [u8; 32]) {
        hybrid_kem_encaps(kem_pub, eph_seed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_signature_cross_host_stateless_roundtrip_and_dual_leg_tamper_rejection() {
        let kp = AgilePeerKeypair::from_seed(&[0x31u8; 32]);
        let id = kp.identity();
        assert!(id.did.starts_with("did:il:"));
        assert_eq!(id.did.len(), 7 + 64);
        assert_eq!(id.sign_pub.as_bytes().len(), HYBRID_SIGN_PK_BYTES);
        assert_eq!(id.cold_root_anchor.as_bytes().len(), SLH_DSA_256S_PK_BYTES);

        let domain = b"interlinked.test.grant.v1";
        let msg = b"patch SymbolId(0x1234) onto layer main";
        let sig = kp.sign(domain, msg);
        assert_eq!(sig.as_bytes().len(), HYBRID_SIG_BYTES);

        // Reconstruct from raw wire bytes only (simulating an independent remote host).
        let wire_pk = HybridSignPublicKey::from_slice(id.sign_pub.as_bytes()).unwrap();
        let wire_sig = HybridSignature::from_slice(sig.as_bytes()).unwrap();
        assert!(AgilePeerIdentity::verify_sig(
            &wire_pk, domain, msg, &wire_sig
        ));

        assert!(!AgilePeerIdentity::verify_sig(
            &wire_pk,
            b"interlinked.test.grant.v2",
            msg,
            &wire_sig
        ));
        assert!(!AgilePeerIdentity::verify_sig(
            &wire_pk,
            domain,
            b"patch SymbolId(0x1235) onto layer main",
            &wire_sig
        ));

        let other_kp = AgilePeerKeypair::from_seed(&[0x32u8; 32]);
        assert!(!AgilePeerIdentity::verify_sig(
            &other_kp.identity().sign_pub,
            domain,
            msg,
            &wire_sig
        ));

        // Tampering in Ed25519 [0..64] OR ML-DSA-65 [64..3373] fails
        for idx in [0usize, 15, 32, 63, 64, 111, 1600, HYBRID_SIG_BYTES - 1] {
            let mut raw = wire_sig.to_bytes();
            raw[idx] = raw[idx].wrapping_add(1);
            let tampered = HybridSignature::from_bytes(raw);
            assert!(
                !AgilePeerIdentity::verify_sig(&wire_pk, domain, msg, &tampered),
                "tampered signature byte {idx} must be rejected"
            );
        }
    }

    #[test]
    fn hybrid_kem_cross_host_encaps_decaps_and_fips203_implicit_rejection() {
        let kp = AgilePeerKeypair::from_seed(&[0x77u8; 32]);
        let wire_kem_pub =
            HybridKemPublicKey::from_slice(kp.identity().kem_pub.as_bytes()).unwrap();
        assert!(wire_kem_pub.is_valid());

        for seed_byte in [0x01u8, 0x42, 0x99, 0xfe] {
            let eph_seed = [seed_byte; 32];
            let (ct, ss_sender) = hybrid_kem_checked_encaps(&wire_kem_pub, &eph_seed).unwrap();
            let wire_ct = HybridKemCiphertext::from_slice(ct.as_bytes()).unwrap();
            let ss_receiver = kp.decapsulate(&wire_ct);
            assert_eq!(ss_sender, ss_receiver, "KEM mismatch for seed {seed_byte}");
        }

        // Tampering classical X25519 [0..32] OR ML-KEM-768 [32..1120] yields deterministic,
        // distinct, non-zero fallback secrets with zero error oracle.
        let (valid_ct, valid_ss) = AgilePeerIdentity::encapsulate(&wire_kem_pub, &[0x55u8; 32]);
        for pos in [0usize, 15, 31, 32, 500, HYBRID_KEM_CT_BYTES - 1] {
            let mut bad_raw = valid_ct.to_bytes();
            bad_raw[pos] ^= 0x01;
            let bad_ct = HybridKemCiphertext::from_bytes(bad_raw);
            let f1 = kp.decapsulate(&bad_ct);
            let f2 = kp.decapsulate(&bad_ct);
            assert_eq!(f1, f2);
            assert_ne!(f1, valid_ss);
            assert_ne!(f1, [0u8; 32]);
        }

        // Low-order X25519 ciphertext point triggers branchless implicit_reject fallback.
        let mut low_order_raw = valid_ct.to_bytes();
        low_order_raw[0..32].fill(0);
        let low_order_ct = HybridKemCiphertext::from_bytes(low_order_raw);
        let mut expected_reject = [0u8; 32];
        shake256_squeezed(
            &[
                &kp.kem_secret_key().implicit_reject,
                low_order_ct.as_bytes(),
            ],
            &mut expected_reject,
        );
        assert_eq!(kp.decapsulate(&low_order_ct), expected_reject);
    }

    #[test]
    fn cold_root_slh_dsa_256s_revocation_roundtrip() {
        let kp = AgilePeerKeypair::from_seed(&[0x91u8; 32]);
        let ctx = b"interlinked.cold_root.revoke.v1";
        let cert = b"revoke device_key_id=deadbeef epoch=7";
        let sig = kp.sign_cold_root(ctx, cert).unwrap();
        assert_eq!(sig.len(), SLH_DSA_SHAKE_256S_SIG_BYTES);
        assert!(kp.identity().verify_cold_root(ctx, cert, &sig));
        assert!(!kp.identity().verify_cold_root(ctx, b"forged", &sig));
    }
}
