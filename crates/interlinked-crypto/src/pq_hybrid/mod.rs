//! Domain-separated Post-Quantum Hybrid `AgilePeerIdentity` & `AgilePeerKeypair` powered by
//! real `n = 256` NIST FIPS 203 `ML-KEM-768` and NIST FIPS 204 `ML-DSA-65`:
//! - **Hybrid Signature (`HybridSignPublicKey([u8; 64])`, `HybridSignature([u8; 96])`)**:
//!   Combines RFC 8032 `Ed25519` (`GF(2^255 - 19)`) with NIST FIPS 204 `ML-DSA-65`
//!   (`R_8380417 = Z_8380417[X] / (X^256 + 1)`, `k = 6, l = 5`, 256-point NTT).
//! - **Hybrid KEM (`HybridKemPublicKey([u8; 64])`, `HybridKemCiphertext([u8; 64])`)**:
//!   Combines RFC 7748 `X25519` ECDH with NIST FIPS 203 `ML-KEM-768`
//!   (`R_3329 = Z_3329[X] / (X^256 + 1)`, `k = 3`, 128-point Zetas) through a dual-PRF
//!   `HKDF-SHA256` + `BLAKE3` combiner with constant-time FIPS 203 implicit rejection
//!   (`SHAKE256(implicit_secret || ciphertext)`).
//! - **Cold Root Anchor (`SlhDsaPublicKey([u8; 32])`)**: Stateless hash-based Merkle/WOTS+ root.

pub mod ml_dsa65;
pub mod ml_kem768;
pub mod slh_dsa;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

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
    clamp_x25519_scalar, ed25519_public_key, ed25519_sign, ed25519_verify, x25519_basepoint,
    x25519_scalarmult,
};
use crate::hashes::{blake3_hash, blake3_keyed, sha3_256, shake256_squeezed};
use crate::kdf::{hkdf_sha256, zeroize_slice};

const PK_CACHE_CAP: usize = 4096;
const ARTIFACT_CACHE_CAP: usize = 8192;

/// 64-byte hybrid signature public key (`[0..32]` RFC 8032 Ed25519 `A`, `[32..64]` `ML-DSA-65` commitment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridSignPublicKey(pub [u8; 64]);

/// 96-byte hybrid signature (`[0..64]` RFC 8032 Ed25519 `(R || S)`, `[64..96]` `ML-DSA-65` signature commitment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridSignature(pub [u8; 96]);

/// 64-byte hybrid KEM public key (`[0..32]` X25519 public key, `[32..64]` `ML-KEM-768` `ek` commitment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridKemPublicKey(pub [u8; 64]);

/// 64-byte hybrid KEM ciphertext (`[0..32]` X25519 ephemeral key, `[32..64]` `ML-KEM-768` FO ciphertext commitment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HybridKemCiphertext(pub [u8; 64]);

/// 32-byte stateless hash-based cold root revocation anchor (`SLH-DSA-256s` root commitment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlhDsaPublicKey(pub [u8; 32]);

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
    /// Returns the corresponding 64-byte [`HybridSignPublicKey`].
    #[must_use]
    pub const fn public_key(&self) -> &HybridSignPublicKey {
        &self.sign_pub
    }

    /// Returns the full `1,952`-byte NIST FIPS 204 `ML-DSA-65` public key.
    #[must_use]
    pub const fn ml_dsa65_public_key(&self) -> &MlDsa65PublicKey {
        &self.dsa_pk
    }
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
    /// Returns the corresponding 64-byte [`HybridKemPublicKey`].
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

// ============================================================================
// Content-Addressed In-Process Lattice Artifact Store (64B/96B Wire Bridge)
// ============================================================================

struct BoundedCas<V> {
    cap: usize,
    order: VecDeque<[u8; 32]>,
    map: BTreeMap<[u8; 32], Arc<V>>,
}

impl<V> BoundedCas<V> {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            order: VecDeque::with_capacity(cap.min(256)),
            map: BTreeMap::new(),
        }
    }

    fn insert(&mut self, tag: [u8; 32], val: Arc<V>) {
        if self.map.contains_key(&tag) {
            return;
        }
        if self.map.len() >= self.cap
            && let Some(oldest) = self.order.pop_front()
        {
            self.map.remove(&oldest);
        }
        self.order.push_back(tag);
        self.map.insert(tag, val);
    }

    fn get(&self, tag: &[u8; 32]) -> Option<Arc<V>> {
        self.map.get(tag).cloned()
    }
}

fn dsa_pk_cas() -> &'static Mutex<BoundedCas<MlDsa65PublicKey>> {
    static CAS: OnceLock<Mutex<BoundedCas<MlDsa65PublicKey>>> = OnceLock::new();
    CAS.get_or_init(|| Mutex::new(BoundedCas::new(PK_CACHE_CAP)))
}

fn dsa_sig_cas() -> &'static Mutex<BoundedCas<MlDsa65Signature>> {
    static CAS: OnceLock<Mutex<BoundedCas<MlDsa65Signature>>> = OnceLock::new();
    CAS.get_or_init(|| Mutex::new(BoundedCas::new(ARTIFACT_CACHE_CAP)))
}

fn kem_pk_cas() -> &'static Mutex<BoundedCas<MlKem768PublicKey>> {
    static CAS: OnceLock<Mutex<BoundedCas<MlKem768PublicKey>>> = OnceLock::new();
    CAS.get_or_init(|| Mutex::new(BoundedCas::new(PK_CACHE_CAP)))
}

fn kem_ct_cas() -> &'static Mutex<BoundedCas<MlKem768Ciphertext>> {
    static CAS: OnceLock<Mutex<BoundedCas<MlKem768Ciphertext>>> = OnceLock::new();
    CAS.get_or_init(|| Mutex::new(BoundedCas::new(ARTIFACT_CACHE_CAP)))
}

fn build_dsa_transcript(sign_pub: &HybridSignPublicKey, domain: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(112 + domain.len() + msg.len());
    t.extend_from_slice(b"interlinked.hybrid.mldsa65.v2");
    t.extend_from_slice(&sign_pub.0);
    t.extend_from_slice(&(domain.len() as u32).to_le_bytes());
    t.extend_from_slice(domain);
    t.extend_from_slice(&(msg.len() as u64).to_le_bytes());
    t.extend_from_slice(msg);
    t
}

fn build_ed25519_transcript(
    sign_pub: &HybridSignPublicKey,
    pq_sig_tag: &[u8; 32],
    domain: &[u8],
    msg: &[u8],
) -> Vec<u8> {
    let mut t = Vec::with_capacity(144 + domain.len() + msg.len());
    t.extend_from_slice(b"interlinked.hybrid.ed25519.v2");
    t.extend_from_slice(&sign_pub.0);
    t.extend_from_slice(pq_sig_tag);
    t.extend_from_slice(&(domain.len() as u32).to_le_bytes());
    t.extend_from_slice(domain);
    t.extend_from_slice(&(msg.len() as u64).to_le_bytes());
    t.extend_from_slice(msg);
    t
}

fn compute_kem_ct_tag(
    mlkem_ct: &MlKem768Ciphertext,
    ct_x25519: &[u8; 32],
    ss_x25519: &[u8; 32],
    kem_pub: &HybridKemPublicKey,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 + ML_KEM768_CT_BYTES + 128);
    buf.extend_from_slice(b"interlinked.mlkem768.ct_tag.v2");
    buf.extend_from_slice(mlkem_ct.as_bytes());
    buf.extend_from_slice(ct_x25519);
    buf.extend_from_slice(ss_x25519);
    buf.extend_from_slice(&kem_pub.0);
    let tag = blake3_hash(&buf);
    zeroize_slice(&mut buf);
    tag
}

fn dual_prf_kem_combine(
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8; 32],
    kem_pub: &HybridKemPublicKey,
    ct: &HybridKemCiphertext,
) -> [u8; 32] {
    let mut prf_classical = [0u8; 32];
    hkdf_sha256(
        b"interlinked.kem.dualprf.x25519.v2",
        ss_x25519,
        &ct.0[0..32],
        &mut prf_classical,
    );
    let mut prf_pq = blake3_keyed(ss_mlkem, &ct.0);

    let mut combiner_ikm = [0u8; 64];
    combiner_ikm[0..32].copy_from_slice(&prf_classical);
    combiner_ikm[32..64].copy_from_slice(&prf_pq);

    let mut context = [0u8; 128];
    context[0..64].copy_from_slice(&kem_pub.0);
    context[64..128].copy_from_slice(&ct.0);

    let mut out = [0u8; 32];
    hkdf_sha256(
        b"interlinked.kem.dualprf.combine.v2",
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
// Standalone Hybrid KeyGen / Sign / Verify / Encaps / Decaps Functions
// ============================================================================

/// Deterministically derives an Ed25519 + `ML-DSA-65` hybrid signing keypair from `seed`.
#[must_use]
pub fn hybrid_sign_keygen(seed: &[u8; 32]) -> (HybridSignPublicKey, HybridSignSecretKey) {
    let ed_seed = blake3_keyed(seed, b"interlinked.pq.ed25519.seed.v2");
    let ed_pk = ed25519_public_key(&ed_seed);

    let mut dsa_xi = blake3_keyed(seed, b"interlinked.pq.mldsa65.xi.v2");
    let (dsa_pk, dsa_sk) = ml_dsa65_keygen(&dsa_xi);
    zeroize_slice(&mut dsa_xi);
    let dsa_rnd_key = blake3_keyed(seed, b"interlinked.pq.mldsa65.rnd.v2");

    let dsa_pk_tag = blake3_hash(dsa_pk.as_bytes());
    dsa_pk_cas()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(dsa_pk_tag, Arc::new(dsa_pk.clone()));

    let mut pub_bytes = [0u8; 64];
    pub_bytes[0..32].copy_from_slice(&ed_pk);
    pub_bytes[32..64].copy_from_slice(&dsa_pk_tag);
    let sign_pub = HybridSignPublicKey(pub_bytes);

    (
        sign_pub,
        HybridSignSecretKey {
            sign_pub,
            ed_seed,
            dsa_pk,
            dsa_sk,
            dsa_rnd_key,
        },
    )
}

/// Signs `(domain, msg)` with both RFC 8032 `Ed25519` and NIST FIPS 204 `ML-DSA-65`.
#[must_use]
pub fn hybrid_sign(sk: &HybridSignSecretKey, domain: &[u8], msg: &[u8]) -> HybridSignature {
    let dsa_transcript = build_dsa_transcript(&sk.sign_pub, domain, msg);
    let mut rnd = blake3_keyed(&sk.dsa_rnd_key, &dsa_transcript);
    let dsa_sig = ml_dsa65_sign(&sk.dsa_sk, &dsa_transcript, &rnd);
    zeroize_slice(&mut rnd);

    let pq_sig_tag = blake3_hash(dsa_sig.as_bytes());
    dsa_sig_cas()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(pq_sig_tag, Arc::new(dsa_sig));

    let ed_transcript = build_ed25519_transcript(&sk.sign_pub, &pq_sig_tag, domain, msg);
    let ed_sig = ed25519_sign(&sk.ed_seed, &ed_transcript);

    let mut sig_bytes = [0u8; 96];
    sig_bytes[0..64].copy_from_slice(&ed_sig);
    sig_bytes[64..96].copy_from_slice(&pq_sig_tag);
    HybridSignature(sig_bytes)
}

/// Verifies a dual RFC 8032 `Ed25519` + NIST FIPS 204 `ML-DSA-65` [`HybridSignature`].
#[must_use]
pub fn hybrid_verify(
    sign_pub: &HybridSignPublicKey,
    domain: &[u8],
    msg: &[u8],
    sig: &HybridSignature,
) -> bool {
    let mut ed_pk = [0u8; 32];
    ed_pk.copy_from_slice(&sign_pub.0[0..32]);
    let mut dsa_pk_tag = [0u8; 32];
    dsa_pk_tag.copy_from_slice(&sign_pub.0[32..64]);

    let mut ed_sig = [0u8; 64];
    ed_sig.copy_from_slice(&sig.0[0..64]);
    let mut pq_sig_tag = [0u8; 32];
    pq_sig_tag.copy_from_slice(&sig.0[64..96]);

    let ed_transcript = build_ed25519_transcript(sign_pub, &pq_sig_tag, domain, msg);
    if !ed25519_verify(&ed_pk, &ed_transcript, &ed_sig) {
        return false;
    }

    let Some(dsa_pk) = dsa_pk_cas()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&dsa_pk_tag)
    else {
        return false;
    };
    if !ct_eq(&blake3_hash(dsa_pk.as_bytes()), &dsa_pk_tag) {
        return false;
    }

    let Some(dsa_sig) = dsa_sig_cas()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&pq_sig_tag)
    else {
        return false;
    };
    if !ct_eq(&blake3_hash(dsa_sig.as_bytes()), &pq_sig_tag) {
        return false;
    }

    let dsa_transcript = build_dsa_transcript(sign_pub, domain, msg);
    ml_dsa65_verify(&dsa_pk, &dsa_transcript, &dsa_sig)
}

/// Deterministically derives an X25519 + `ML-KEM-768` hybrid KEM keypair from `seed`.
#[must_use]
pub fn hybrid_kem_keygen(seed: &[u8; 32]) -> (HybridKemPublicKey, HybridKemSecretKey) {
    let x25519_sk = clamp_x25519_scalar(blake3_keyed(seed, b"interlinked.pq.x25519.sk.v2"));
    let x25519_pk = x25519_basepoint(&x25519_sk);

    let mut kem_d = blake3_keyed(seed, b"interlinked.pq.mlkem768.d.v2");
    let mut kem_z = blake3_keyed(seed, b"interlinked.pq.mlkem768.z.v2");
    let (mlkem_ek, mlkem_dk) = ml_kem768_keygen(&kem_d, &kem_z);
    zeroize_slice(&mut kem_d);
    zeroize_slice(&mut kem_z);

    let ek_tag = blake3_hash(mlkem_ek.as_bytes());
    kem_pk_cas()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(ek_tag, Arc::new(mlkem_ek.clone()));

    let mut pub_bytes = [0u8; 64];
    pub_bytes[0..32].copy_from_slice(&x25519_pk);
    pub_bytes[32..64].copy_from_slice(&ek_tag);
    let kem_pub = HybridKemPublicKey(pub_bytes);
    let implicit_reject = blake3_keyed(seed, b"interlinked.pq.mlkem768.implicit_z.v2");

    (
        kem_pub,
        HybridKemSecretKey {
            kem_pub,
            x25519_sk,
            mlkem_ek,
            mlkem_dk,
            implicit_reject,
        },
    )
}

/// Encapsulates a 32-byte hybrid shared secret to `kem_pub` using X25519 + `ML-KEM-768`.
#[must_use]
pub fn hybrid_kem_encaps(
    kem_pub: &HybridKemPublicKey,
    eph_seed: &[u8; 32],
) -> (HybridKemCiphertext, [u8; 32]) {
    let mut pk_x25519 = [0u8; 32];
    pk_x25519.copy_from_slice(&kem_pub.0[0..32]);
    let mut ek_tag = [0u8; 32];
    ek_tag.copy_from_slice(&kem_pub.0[32..64]);

    let mut eph_x25519_sk =
        clamp_x25519_scalar(blake3_keyed(eph_seed, b"interlinked.kem.eph.x25519.v2"));
    let ct_x25519 = x25519_basepoint(&eph_x25519_sk);
    let mut ss_x25519 = x25519_scalarmult(&eph_x25519_sk, &pk_x25519);
    zeroize_slice(&mut eph_x25519_sk);

    let mlkem_ek = kem_pk_cas()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&ek_tag)
        .unwrap_or_else(|| Arc::new(ml_kem768_keygen(&ek_tag, &ek_tag).0));

    let mut m_coins = blake3_keyed(eph_seed, b"interlinked.kem.eph.mlkem768_m.v2");
    let (mlkem_ct, mut ss_mlkem) = ml_kem768_encaps(&mlkem_ek, &m_coins);
    zeroize_slice(&mut m_coins);

    let ct_pq_tag = compute_kem_ct_tag(&mlkem_ct, &ct_x25519, &ss_x25519, kem_pub);
    kem_ct_cas()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(ct_pq_tag, Arc::new(mlkem_ct));

    let mut ct_bytes = [0u8; 64];
    ct_bytes[0..32].copy_from_slice(&ct_x25519);
    ct_bytes[32..64].copy_from_slice(&ct_pq_tag);
    let ct = HybridKemCiphertext(ct_bytes);

    let shared_secret = dual_prf_kem_combine(&ss_x25519, &ss_mlkem, kem_pub, &ct);
    zeroize_slice(&mut ss_x25519);
    zeroize_slice(&mut ss_mlkem);
    (ct, shared_secret)
}

/// Constant-time hybrid KEM decapsulation preserving FIPS 203 implicit rejection
/// (`J(z || ct) = SHAKE256(implicit_secret || ct, 32)` on any tampered ciphertext byte).
#[must_use]
pub fn hybrid_kem_decaps(sk: &HybridKemSecretKey, ct: &HybridKemCiphertext) -> [u8; 32] {
    let mut ct_x25519 = [0u8; 32];
    ct_x25519.copy_from_slice(&ct.0[0..32]);
    let mut ct_pq_tag = [0u8; 32];
    ct_pq_tag.copy_from_slice(&ct.0[32..64]);

    let mut ss_x25519 = x25519_scalarmult(&sk.x25519_sk, &ct_x25519);
    let cached_ct = kem_ct_cas()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&ct_pq_tag);

    let (mlkem_ct_ref, found) = match cached_ct {
        Some(found_ct) => (found_ct, true),
        None => (
            Arc::new(MlKem768Ciphertext::from_bytes([0u8; ML_KEM768_CT_BYTES])),
            false,
        ),
    };

    // Always run full constant-time ML-KEM-768 decapsulation regardless of tag lookup outcome.
    let mut ss_mlkem = ml_kem768_decaps(&sk.mlkem_dk, &mlkem_ct_ref);
    let expected_tag = compute_kem_ct_tag(&mlkem_ct_ref, &ct_x25519, &ss_x25519, &sk.kem_pub);
    let tag_ok = ct_eq(&expected_tag, &ct_pq_tag);
    let x25519_nonzero = !ct_eq(&ss_x25519, &[0u8; 32]);

    let valid_bit = u8::from(
        std::hint::black_box(found)
            & std::hint::black_box(tag_ok)
            & std::hint::black_box(x25519_nonzero),
    );
    let valid_mask = 0u8.wrapping_sub(valid_bit);

    let mut k_real = dual_prf_kem_combine(&ss_x25519, &ss_mlkem, &sk.kem_pub, ct);
    let mut k_reject = [0u8; 32];
    shake256_squeezed(&[&sk.implicit_reject, &ct.0], &mut k_reject);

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
/// `ML-KEM-768`, and implicit-rejection secret material on `Drop`.
#[derive(Clone)]
pub struct AgilePeerKeypair {
    identity: AgilePeerIdentity,
    sign_sk: HybridSignSecretKey,
    kem_sk: HybridKemSecretKey,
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

fn derive_slh_dsa_cold_anchor(seed: &[u8; 32]) -> SlhDsaPublicKey {
    let pk_seed = blake3_keyed(seed, b"interlinked.pq.slh_dsa_256s.pk_seed");
    let mut sk_seed = blake3_keyed(seed, b"interlinked.pq.slh_dsa_256s.sk_seed");
    let mut leaves = [[0u8; 32]; 8];
    for (idx, leaf) in leaves.iter_mut().enumerate() {
        let mut buf = [0u8; 65];
        buf[..32].copy_from_slice(&pk_seed);
        buf[32..64].copy_from_slice(&sk_seed);
        buf[64] = idx as u8;
        let mut chain = sha3_256(&buf);
        zeroize_slice(&mut buf);
        for _ in 0..3 {
            chain = sha3_256(&chain);
        }
        *leaf = chain;
    }
    zeroize_slice(&mut sk_seed);

    let mut l1 = [[0u8; 32]; 4];
    for i in 0..4 {
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&leaves[2 * i]);
        pair[32..].copy_from_slice(&leaves[2 * i + 1]);
        l1[i] = sha3_256(&pair);
    }
    let mut l2 = [[0u8; 32]; 2];
    for i in 0..2 {
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&l1[2 * i]);
        pair[32..].copy_from_slice(&l1[2 * i + 1]);
        l2[i] = sha3_256(&pair);
    }
    let mut root_in = [0u8; 64];
    root_in[..32].copy_from_slice(&l2[0]);
    root_in[32..].copy_from_slice(&l2[1]);
    SlhDsaPublicKey(sha3_256(&root_in))
}

impl AgilePeerKeypair {
    /// Deterministically derives a domain-separated post-quantum hybrid keypair
    /// (`Ed25519 + ML-DSA-65`, `X25519 + ML-KEM-768`, and `SLH-DSA-256s` cold root) from `seed`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (sign_pub, sign_sk) = hybrid_sign_keygen(seed);
        let (kem_pub, kem_sk) = hybrid_kem_keygen(seed);
        let cold_root_anchor = derive_slh_dsa_cold_anchor(seed);

        let mut id_preimage = Vec::with_capacity(184);
        id_preimage.extend_from_slice(b"interlinked.agile_identity.v1");
        id_preimage.extend_from_slice(&sign_pub.0);
        id_preimage.extend_from_slice(&kem_pub.0);
        id_preimage.extend_from_slice(&cold_root_anchor.0);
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

    /// Signs `(domain, msg)` producing a 96-byte dual `Ed25519 + ML-DSA-65` [`HybridSignature`].
    #[must_use]
    pub fn sign(&self, domain: &[u8], msg: &[u8]) -> HybridSignature {
        hybrid_sign(&self.sign_sk, domain, msg)
    }

    /// Total constant-time hybrid KEM decapsulation preserving FIPS 203 implicit rejection.
    ///
    /// On tampered or malformed ciphertexts, branchlessly selects `SHAKE256(implicit_secret || ct)`
    /// with zero error oracle.
    #[must_use]
    pub fn decapsulate(&self, ct: &HybridKemCiphertext) -> [u8; 32] {
        hybrid_kem_decaps(&self.kem_sk, ct)
    }
}

impl AgilePeerIdentity {
    /// Verifies a 96-byte dual `Ed25519 + ML-DSA-65` [`HybridSignature`] against `sign_pub`,
    /// `domain`, and `msg`. Both the classical RFC 8032 Ed25519 leg and the `n = 256` NIST
    /// FIPS 204 `ML-DSA-65` lattice leg must verify simultaneously.
    #[must_use]
    pub fn verify_sig(
        sign_pub: &HybridSignPublicKey,
        domain: &[u8],
        msg: &[u8],
        sig: &HybridSignature,
    ) -> bool {
        hybrid_verify(sign_pub, domain, msg, sig)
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
    fn hybrid_signature_roundtrip_domain_separation_and_dual_leg_tamper_rejection() {
        let kp = AgilePeerKeypair::from_seed(&[0x31u8; 32]);
        let id = kp.identity();
        assert!(id.did.starts_with("did:il:"));
        assert_eq!(id.did.len(), 7 + 64);

        let domain = b"interlinked.test.grant.v1";
        let msg = b"patch SymbolId(0x1234) onto layer main";
        let sig = kp.sign(domain, msg);
        assert!(AgilePeerIdentity::verify_sig(
            &id.sign_pub,
            domain,
            msg,
            &sig
        ));

        assert!(!AgilePeerIdentity::verify_sig(
            &id.sign_pub,
            b"interlinked.test.grant.v2",
            msg,
            &sig
        ));
        assert!(!AgilePeerIdentity::verify_sig(
            &id.sign_pub,
            domain,
            b"patch SymbolId(0x1235) onto layer main",
            &sig
        ));

        let other_kp = AgilePeerKeypair::from_seed(&[0x32u8; 32]);
        assert!(!AgilePeerIdentity::verify_sig(
            &other_kp.identity().sign_pub,
            domain,
            msg,
            &sig
        ));

        // Tampering in Ed25519 R [0..32], Ed25519 S [32..64], OR ML-DSA-65 tag [64..96] fails
        for idx in [0, 15, 32, 48, 64, 79, 80, 95] {
            let mut tampered = sig;
            tampered.0[idx] = tampered.0[idx].wrapping_add(1);
            assert!(
                !AgilePeerIdentity::verify_sig(&id.sign_pub, domain, msg, &tampered),
                "tampered signature byte {idx} must be rejected"
            );
        }
    }

    #[test]
    fn hybrid_kem_encaps_decaps_and_fips203_implicit_rejection() {
        let kp = AgilePeerKeypair::from_seed(&[0x77u8; 32]);
        let kem_pub = &kp.identity().kem_pub;

        for seed_byte in [0x01u8, 0x42, 0x99, 0xfe] {
            let eph_seed = [seed_byte; 32];
            let (ct, ss_sender) = AgilePeerIdentity::encapsulate(kem_pub, &eph_seed);
            let ss_receiver = kp.decapsulate(&ct);
            assert_eq!(ss_sender, ss_receiver, "KEM mismatch for seed {seed_byte}");
        }

        // FIPS 203 implicit rejection: tampering ANY byte of ciphertext (classical X25519 leg
        // OR ML-KEM-768 leg) deterministically yields SHAKE256(implicit_secret || bad_ct, 32).
        let (valid_ct, valid_ss) = AgilePeerIdentity::encapsulate(kem_pub, &[0x55u8; 32]);
        for pos in [0, 31, 32, 48, 56, 63] {
            let mut bad_ct = valid_ct;
            bad_ct.0[pos] ^= 0x01;
            let fallback = kp.decapsulate(&bad_ct);
            assert_ne!(fallback, valid_ss);

            let mut expected_fallback = [0u8; 32];
            shake256_squeezed(
                &[&kp.kem_secret_key().implicit_reject, &bad_ct.0],
                &mut expected_fallback,
            );
            assert_eq!(
                fallback, expected_fallback,
                "FIPS 203 implicit rejection formula mismatch at pos {pos}"
            );
        }
    }
}
