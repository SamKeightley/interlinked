//! Pure-Rust, zero-dependency, `#![forbid(unsafe_code)]` offline OIDC JWK / JWKS signature
//! verifiers for `RS256` (`RSASSA-PKCS1-v1_5` + `SHA-256` over 2048..=4096-bit RSA moduli) and
//! `ES256` (`ECDSA` over NIST `P-256` / `secp256r1` + `SHA-256`).

use interlinked_core::json::{JsonValue, parse_json};
use interlinked_crypto::{HybridSignPublicKey, ct_eq, sha256_bytes};

use crate::MeshAuthError;
use crate::openpubkey::base64url_decode;

/// Maximum RSA limb width (`64 * 64 = 4096` bits).
const MAX_RSA_LIMBS: usize = 64;
/// Minimum accepted RSA modulus byte width (`256` bytes = `2048` bits, per RFC 7518 §3.3).
const MIN_RSA_MODULUS_BYTES: usize = 256;
/// Maximum accepted RSA modulus byte width (`512` bytes = `4096` bits).
const MAX_RSA_MODULUS_BYTES: usize = 512;

/// RFC 8017 §9.2 ASN.1 DER `DigestInfo` prefix for `SHA-256` (`19` bytes).
const SHA256_PKCS1_DER_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

// ---------------------------------------------------------------------------
// NIST P-256 (`secp256r1`) Constants (little-endian `[u64; 4]` limbs)
// ---------------------------------------------------------------------------

/// Prime field modulus $p = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1$.
const P256_P: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];

/// Subgroup order $n$ of NIST P-256 (`cofactor h = 1`).
const P256_N: [u64; 4] = [
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
];

/// Curve parameter $b$ of $y^2 = x^3 - 3x + b \pmod p$.
const P256_B: [u64; 4] = [
    0x3BCE_3C3E_27D2_604B,
    0x651D_06B0_CC53_B0F6,
    0xB3EB_BD55_7698_86BC,
    0x5AC6_35D8_AA3A_93E7,
];

/// Generator $G_x$ on NIST P-256.
const P256_GX: [u64; 4] = [
    0xF4A1_3945_D898_C296,
    0x7703_7D81_2DEB_33A0,
    0xF8BC_E6E5_63A4_40F2,
    0x6B17_D1F2_E12C_4247,
];

/// Generator $G_y$ on NIST P-256.
const P256_GY: [u64; 4] = [
    0xCBB6_4068_37BF_51F5,
    0x2BCE_3357_6B31_5ECE,
    0x8EE7_EB4A_7C0F_9E16,
    0x4FE3_42E2_FE1A_7F9B,
];

/// `p - 2` for Fermat inversion in $\mathbb{F}_p$.
const P256_P_MINUS_2: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFD,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];

/// `n - 2` for Fermat inversion in $\mathbb{F}_n$.
const P256_N_MINUS_2: [u64; 4] = [
    0xF3B9_CAC2_FC63_254F,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
];

// ---------------------------------------------------------------------------
// Public JWK Key Types
// ---------------------------------------------------------------------------

/// Validated RSA public key (`kty: "RSA"`) for offline `RS256` JWT verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaJwkPublicKey {
    /// Big-endian modulus `n` (`256..=512` bytes, odd, leading byte non-zero).
    pub n: Vec<u8>,
    /// Big-endian public exponent `e` (odd, `>= 3`, leading byte non-zero).
    pub e: Vec<u8>,
}

impl RsaJwkPublicKey {
    /// Validates raw big-endian RSA `(n, e)` components.
    pub fn from_components(n_raw: &[u8], e_raw: &[u8]) -> Result<Self, MeshAuthError> {
        let n = strip_leading_zeros(n_raw);
        let e = strip_leading_zeros(e_raw);
        if !(MIN_RSA_MODULUS_BYTES..=MAX_RSA_MODULUS_BYTES).contains(&n.len()) {
            return Err(MeshAuthError::MalformedJwt(
                "RSA JWK modulus 'n' must be 2048..=4096 bits",
            ));
        }
        if (n[0] & 0x80) == 0 && n.len() == MIN_RSA_MODULUS_BYTES {
            return Err(MeshAuthError::MalformedJwt(
                "RSA JWK modulus 'n' is shorter than 2048 bits",
            ));
        }
        if (n[n.len() - 1] & 1) == 0 {
            return Err(MeshAuthError::MalformedJwt(
                "RSA JWK modulus 'n' must be odd",
            ));
        }
        if e.is_empty() || e.len() > 32 || (e[e.len() - 1] & 1) == 0 || (e.len() == 1 && e[0] < 3) {
            return Err(MeshAuthError::MalformedJwt(
                "RSA JWK exponent 'e' must be odd and >= 3",
            ));
        }
        Ok(Self {
            n: n.to_vec(),
            e: e.to_vec(),
        })
    }

    /// Parses Base64url-encoded JWK `(n, e)` parameters (`RFC 7518 §6.3.1`).
    pub fn from_jwk_b64url(n_b64: &str, e_b64: &str) -> Result<Self, MeshAuthError> {
        let n_bytes = base64url_decode(n_b64)?;
        let e_bytes = base64url_decode(e_b64)?;
        if n_bytes.first() == Some(&0) || e_bytes.first() == Some(&0) {
            return Err(MeshAuthError::MalformedJwt(
                "non-minimal Base64urlUInt leading zero byte in RSA JWK",
            ));
        }
        Self::from_components(&n_bytes, &e_bytes)
    }

    /// Verifies an `RS256` (`RSASSA-PKCS1-v1_5` with `SHA-256`) signature over `signing_input`.
    pub fn verify_rs256(
        &self,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), MeshAuthError> {
        let valid = verify_rs256_raw(&self.n, &self.e, signing_input, signature);
        if !valid {
            return Err(MeshAuthError::InvalidJwtSignature);
        }
        Ok(())
    }
}

/// Validated NIST P-256 (`secp256r1`) public key (`kty: "EC", crv: "P-256"`) for `ES256`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcP256JwkPublicKey {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

impl EcP256JwkPublicKey {
    /// Validates 32-byte big-endian affine coordinates `(x, y)` on `secp256r1` (`P-256`),
    /// rejecting coordinates `>= p` and off-curve points (`InvalidCurve` attack mitigation).
    pub fn from_coordinates(x: [u8; 32], y: [u8; 32]) -> Result<Self, MeshAuthError> {
        let xl = u256_from_be(&x);
        let yl = u256_from_be(&y);
        if !u256_lt(&xl, &P256_P) || !u256_lt(&yl, &P256_P) {
            return Err(MeshAuthError::MalformedJwt(
                "EC P-256 JWK coordinate out of field range",
            ));
        }
        let fp = MontDomain256::new(P256_P);
        if !is_on_p256_curve(&fp, &xl, &yl) {
            return Err(MeshAuthError::MalformedJwt(
                "EC P-256 JWK public key point is not on secp256r1 curve",
            ));
        }
        Ok(Self { x, y })
    }

    /// Parses Base64url-encoded 32-byte `(x, y)` coordinates (`RFC 7518 §6.2.1`).
    pub fn from_jwk_b64url(x_b64: &str, y_b64: &str) -> Result<Self, MeshAuthError> {
        let x_vec = base64url_decode(x_b64)?;
        let y_vec = base64url_decode(y_b64)?;
        let x: [u8; 32] = x_vec
            .as_slice()
            .try_into()
            .map_err(|_| MeshAuthError::MalformedJwt("EC P-256 'x' must be 32 bytes"))?;
        let y: [u8; 32] = y_vec
            .as_slice()
            .try_into()
            .map_err(|_| MeshAuthError::MalformedJwt("EC P-256 'y' must be 32 bytes"))?;
        Self::from_coordinates(x, y)
    }

    /// Verifies a 64-byte JWS `ES256` (`r || s`) ECDSA signature over `signing_input`.
    pub fn verify_es256(
        &self,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), MeshAuthError> {
        if !verify_es256_raw(&self.x, &self.y, signing_input, signature) {
            return Err(MeshAuthError::InvalidJwtSignature);
        }
        Ok(())
    }
}

/// Algorithm-typed offline JWKS verification key supporting `PQH-DSA`, `RS256`, and `ES256`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidcJwkKey {
    /// Post-quantum hybrid signature key (`alg: "PQH-DSA"`).
    HybridPq(HybridSignPublicKey),
    /// Standard OIDC RSA public key (`alg: "RS256"`).
    RsaRs256(RsaJwkPublicKey),
    /// Standard OIDC NIST P-256 ECDSA public key (`alg: "ES256"`).
    EcEs256(EcP256JwkPublicKey),
}

/// Parses an RFC 7517 JSON Web Key Set (`{"keys": [...]}`) document, extracting all valid
/// `RSA` (`RS256`) and `EC` `P-256` (`ES256`) public keys with their `kid` identifiers.
pub fn parse_oidc_jwks_json(jwks_json: &str) -> Result<Vec<(String, OidcJwkKey)>, MeshAuthError> {
    let root = parse_json(jwks_json)
        .map_err(|_| MeshAuthError::MalformedJwt("invalid JWKS JSON document"))?;
    let keys_arr =
        root.get("keys")
            .and_then(JsonValue::as_array)
            .ok_or(MeshAuthError::MalformedJwt(
                "JWKS JSON missing 'keys' array",
            ))?;

    let mut parsed = Vec::with_capacity(keys_arr.len());
    for entry in keys_arr {
        if let Some(pair) = parse_single_jwk_entry(entry)? {
            parsed.push(pair);
        }
    }
    Ok(parsed)
}

fn parse_single_jwk_entry(
    entry: &JsonValue,
) -> Result<Option<(String, OidcJwkKey)>, MeshAuthError> {
    if let Some(use_val) = entry.get("use").and_then(JsonValue::as_str)
        && use_val != "sig"
    {
        return Ok(None);
    }
    let Some(kid) = entry.get("kid").and_then(JsonValue::as_str) else {
        return Ok(None);
    };
    if kid.is_empty() {
        return Ok(None);
    }
    let kty = entry
        .get("kty")
        .and_then(JsonValue::as_str)
        .ok_or(MeshAuthError::MalformedJwt("JWK missing 'kty'"))?;

    match kty {
        "RSA" => {
            let n_b64 = entry
                .get("n")
                .and_then(JsonValue::as_str)
                .ok_or(MeshAuthError::MalformedJwt("RSA JWK missing 'n'"))?;
            let e_b64 = entry
                .get("e")
                .and_then(JsonValue::as_str)
                .ok_or(MeshAuthError::MalformedJwt("RSA JWK missing 'e'"))?;
            let rsa = RsaJwkPublicKey::from_jwk_b64url(n_b64, e_b64)?;
            Ok(Some((kid.to_string(), OidcJwkKey::RsaRs256(rsa))))
        }
        "EC" => {
            let crv = entry.get("crv").and_then(JsonValue::as_str).unwrap_or("");
            if crv != "P-256" {
                return Ok(None);
            }
            let x_b64 = entry
                .get("x")
                .and_then(JsonValue::as_str)
                .ok_or(MeshAuthError::MalformedJwt("EC JWK missing 'x'"))?;
            let y_b64 = entry
                .get("y")
                .and_then(JsonValue::as_str)
                .ok_or(MeshAuthError::MalformedJwt("EC JWK missing 'y'"))?;
            let ec = EcP256JwkPublicKey::from_jwk_b64url(x_b64, y_b64)?;
            Ok(Some((kid.to_string(), OidcJwkKey::EcEs256(ec))))
        }
        _ => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Constant-Length Limb Montgomery `RS256` Engine (2048..=4096-bit)
// ---------------------------------------------------------------------------

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_nonzero..]
}

const fn compute_mont_n0_inv(n0: u64) -> u64 {
    let mut inv: u64 = 1;
    let mut i = 0;
    while i < 6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg()
}

fn rsa_limbs_from_be(bytes: &[u8], num_limbs: usize) -> [u64; MAX_RSA_LIMBS] {
    let mut out = [0u64; MAX_RSA_LIMBS];
    for (idx, &byte) in bytes.iter().rev().enumerate() {
        let limb_idx = idx / 8;
        let shift = (idx % 8) * 8;
        if limb_idx < num_limbs && limb_idx < MAX_RSA_LIMBS {
            out[limb_idx] |= u64::from(byte) << shift;
        }
    }
    out
}

fn rsa_limbs_to_be(limbs: &[u64; MAX_RSA_LIMBS], byte_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; byte_len];
    for idx in 0..byte_len {
        let limb_idx = idx / 8;
        let shift = (idx % 8) * 8;
        let byte = if limb_idx < MAX_RSA_LIMBS {
            ((limbs[limb_idx] >> shift) & 0xFF) as u8
        } else {
            0
        };
        out[byte_len - 1 - idx] = byte;
    }
    out
}

fn rsa_limbs_lt(a: &[u64; MAX_RSA_LIMBS], b: &[u64; MAX_RSA_LIMBS], num_limbs: usize) -> bool {
    let mut lt = 0u64;
    let mut gt = 0u64;
    for i in (0..num_limbs).rev() {
        let undecided = (lt | gt) ^ 1;
        if a[i] < b[i] {
            lt |= undecided;
        } else if a[i] > b[i] {
            gt |= undecided;
        }
    }
    lt == 1
}

fn rsa_cond_sub(
    val: &[u64],
    carry_top: u64,
    n: &[u64; MAX_RSA_LIMBS],
    num_limbs: usize,
) -> [u64; MAX_RSA_LIMBS] {
    let mut diff = [0u64; MAX_RSA_LIMBS];
    let mut borrow: u128 = 0;
    for i in 0..num_limbs {
        let lhs = u128::from(val[i]);
        let rhs = u128::from(n[i]) + borrow;
        if lhs >= rhs {
            diff[i] = (lhs - rhs) as u64;
            borrow = 0;
        } else {
            diff[i] = ((1u128 << 64) + lhs - rhs) as u64;
            borrow = 1;
        }
    }
    let ge = carry_top != 0 || borrow == 0;
    let mask = 0u64.wrapping_sub(u64::from(ge));
    let mut out = [0u64; MAX_RSA_LIMBS];
    for i in 0..num_limbs {
        out[i] = (val[i] & !mask) | (diff[i] & mask);
    }
    out
}

fn compute_rsa_mont_r2(n: &[u64; MAX_RSA_LIMBS], num_limbs: usize) -> [u64; MAX_RSA_LIMBS] {
    let mut acc = [0u64; MAX_RSA_LIMBS];
    acc[0] = 1;
    let total_doublings = num_limbs * 128;
    for _ in 0..total_doublings {
        let mut carry = 0u64;
        for limb in acc.iter_mut().take(num_limbs) {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        acc = rsa_cond_sub(&acc, carry, n, num_limbs);
    }
    acc
}

fn rsa_mont_mul(
    a: &[u64; MAX_RSA_LIMBS],
    b: &[u64; MAX_RSA_LIMBS],
    n: &[u64; MAX_RSA_LIMBS],
    n0_inv: u64,
    num_limbs: usize,
) -> [u64; MAX_RSA_LIMBS] {
    let mut t = [0u64; MAX_RSA_LIMBS + 2];
    for &ai in a.iter().take(num_limbs) {
        let mut carry: u128 = 0;
        for j in 0..num_limbs {
            let prod = u128::from(ai) * u128::from(b[j]) + u128::from(t[j]) + carry;
            t[j] = prod as u64;
            carry = prod >> 64;
        }
        let sum = u128::from(t[num_limbs]) + carry;
        t[num_limbs] = sum as u64;
        t[num_limbs + 1] = (sum >> 64) as u64;

        let m = t[0].wrapping_mul(n0_inv);
        let first = u128::from(t[0]) + u128::from(m) * u128::from(n[0]);
        let mut red_carry = first >> 64;
        for j in 1..num_limbs {
            let prod = u128::from(m) * u128::from(n[j]) + u128::from(t[j]) + red_carry;
            t[j - 1] = prod as u64;
            red_carry = prod >> 64;
        }
        let top = u128::from(t[num_limbs]) + red_carry;
        t[num_limbs - 1] = top as u64;
        t[num_limbs] = t[num_limbs + 1].wrapping_add((top >> 64) as u64);
        t[num_limbs + 1] = 0;
    }
    rsa_cond_sub(&t[..num_limbs], t[num_limbs], n, num_limbs)
}

fn verify_rs256_raw(n_be: &[u8], e_be: &[u8], signing_input: &[u8], sig_be: &[u8]) -> bool {
    let k = n_be.len();
    if !(MIN_RSA_MODULUS_BYTES..=MAX_RSA_MODULUS_BYTES).contains(&k) || sig_be.len() != k {
        return false;
    }
    if e_be.is_empty() || (n_be[k - 1] & 1) == 0 {
        return false;
    }

    let num_limbs = k.div_ceil(8);
    let n_limbs = rsa_limbs_from_be(n_be, num_limbs);
    let s_limbs = rsa_limbs_from_be(sig_be, num_limbs);
    if !rsa_limbs_lt(&s_limbs, &n_limbs, num_limbs) {
        return false;
    }

    let n0_inv = compute_mont_n0_inv(n_limbs[0]);
    let r2 = compute_rsa_mont_r2(&n_limbs, num_limbs);
    let mut one = [0u64; MAX_RSA_LIMBS];
    one[0] = 1;

    let s_mont = rsa_mont_mul(&s_limbs, &r2, &n_limbs, n0_inv, num_limbs);
    let mut acc = rsa_mont_mul(&one, &r2, &n_limbs, n0_inv, num_limbs);

    let mut started = false;
    for &byte in e_be {
        for shift in (0..8).rev() {
            let bit = (byte >> shift) & 1;
            if !started {
                if bit == 1 {
                    started = true;
                    acc = s_mont;
                }
            } else {
                acc = rsa_mont_mul(&acc, &acc, &n_limbs, n0_inv, num_limbs);
                if bit == 1 {
                    acc = rsa_mont_mul(&acc, &s_mont, &n_limbs, n0_inv, num_limbs);
                }
            }
        }
    }
    if !started {
        return false;
    }

    let em_limbs = rsa_mont_mul(&acc, &one, &n_limbs, n0_inv, num_limbs);
    let em_bytes = rsa_limbs_to_be(&em_limbs, k);
    let expected_em = build_pkcs1_v15_sha256_em(k, &sha256_bytes(signing_input));
    ct_eq(&em_bytes, &expected_em)
}

fn build_pkcs1_v15_sha256_em(k: usize, digest: &[u8; 32]) -> Vec<u8> {
    let t_len = SHA256_PKCS1_DER_PREFIX.len() + digest.len();
    let ps_len = k.saturating_sub(3 + t_len);
    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.push(0x01);
    em.resize(2 + ps_len, 0xFF);
    em.push(0x00);
    em.extend_from_slice(&SHA256_PKCS1_DER_PREFIX);
    em.extend_from_slice(digest);
    em
}

// ---------------------------------------------------------------------------
// 256-Bit `[u64; 4]` Prime-Field Arithmetic & NIST P-256 `ES256` Verifier
// ---------------------------------------------------------------------------

fn u256_from_be(bytes: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
        u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
    ]
}

fn u256_to_be(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

const fn u256_is_zero(a: &[u64; 4]) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

fn u256_lt(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
    }
    false
}

fn u256_sub_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow: u128 = 0;
    for i in 0..4 {
        let lhs = u128::from(a[i]);
        let rhs = u128::from(b[i]) + borrow;
        if lhs >= rhs {
            out[i] = (lhs - rhs) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + lhs - rhs) as u64;
            borrow = 1;
        }
    }
    (out, borrow as u64)
}

fn u256_cond_sub(val: &[u64; 4], carry_top: u64, m: &[u64; 4]) -> [u64; 4] {
    let (diff, borrow) = u256_sub_raw(val, m);
    let use_diff = carry_top != 0 || borrow == 0;
    let mask = 0u64.wrapping_sub(u64::from(use_diff));
    [
        (val[0] & !mask) | (diff[0] & mask),
        (val[1] & !mask) | (diff[1] & mask),
        (val[2] & !mask) | (diff[2] & mask),
        (val[3] & !mask) | (diff[3] & mask),
    ]
}

struct MontDomain256 {
    m: [u64; 4],
    m0_inv: u64,
    r2: [u64; 4],
    one_mont: [u64; 4],
}

impl MontDomain256 {
    fn new(m: [u64; 4]) -> Self {
        let m0_inv = compute_mont_n0_inv(m[0]);
        let mut r2 = [1u64, 0, 0, 0];
        for _ in 0..512 {
            let c0 = r2[0] >> 63;
            let c1 = r2[1] >> 63;
            let c2 = r2[2] >> 63;
            let c3 = r2[3] >> 63;
            r2 = [
                r2[0] << 1,
                (r2[1] << 1) | c0,
                (r2[2] << 1) | c1,
                (r2[3] << 1) | c2,
            ];
            r2 = u256_cond_sub(&r2, c3, &m);
        }
        let mut dom = Self {
            m,
            m0_inv,
            r2,
            one_mont: [0; 4],
        };
        dom.one_mont = dom.encode_mont(&[1, 0, 0, 0]);
        dom
    }

    fn encode_mont(&self, a: &[u64; 4]) -> [u64; 4] {
        self.mul(a, &self.r2)
    }

    fn decode_mont(&self, a_mont: &[u64; 4]) -> [u64; 4] {
        self.mul(a_mont, &[1, 0, 0, 0])
    }

    fn add(&self, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        let mut sum = [0u64; 4];
        let mut carry: u128 = 0;
        for i in 0..4 {
            let acc = u128::from(a[i]) + u128::from(b[i]) + carry;
            sum[i] = acc as u64;
            carry = acc >> 64;
        }
        u256_cond_sub(&sum, carry as u64, &self.m)
    }

    fn sub(&self, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        let (diff, borrow) = u256_sub_raw(a, b);
        if borrow == 0 {
            diff
        } else {
            let mut fixed = [0u64; 4];
            let mut carry: u128 = 0;
            for i in 0..4 {
                let acc = u128::from(diff[i]) + u128::from(self.m[i]) + carry;
                fixed[i] = acc as u64;
                carry = acc >> 64;
            }
            fixed
        }
    }

    fn mul(&self, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        let mut t = [0u64; 6];
        for &ai in a {
            let mut carry: u128 = 0;
            for j in 0..4 {
                let prod = u128::from(ai) * u128::from(b[j]) + u128::from(t[j]) + carry;
                t[j] = prod as u64;
                carry = prod >> 64;
            }
            let sum = u128::from(t[4]) + carry;
            t[4] = sum as u64;
            t[5] = (sum >> 64) as u64;

            let q = t[0].wrapping_mul(self.m0_inv);
            let first = u128::from(t[0]) + u128::from(q) * u128::from(self.m[0]);
            let mut red_carry = first >> 64;
            for j in 1..4 {
                let prod = u128::from(q) * u128::from(self.m[j]) + u128::from(t[j]) + red_carry;
                t[j - 1] = prod as u64;
                red_carry = prod >> 64;
            }
            let top = u128::from(t[4]) + red_carry;
            t[3] = top as u64;
            t[4] = t[5].wrapping_add((top >> 64) as u64);
            t[5] = 0;
        }
        u256_cond_sub(&[t[0], t[1], t[2], t[3]], t[4], &self.m)
    }

    fn sqr(&self, a: &[u64; 4]) -> [u64; 4] {
        self.mul(a, a)
    }

    fn pow(&self, base_mont: &[u64; 4], exp_limbs: &[u64; 4]) -> [u64; 4] {
        let mut acc = self.one_mont;
        for i in (0..4).rev() {
            let word = exp_limbs[i];
            for bit in (0..64).rev() {
                acc = self.sqr(&acc);
                if ((word >> bit) & 1) == 1 {
                    acc = self.mul(&acc, base_mont);
                }
            }
        }
        acc
    }
}

fn is_on_p256_curve(fp: &MontDomain256, x: &[u64; 4], y: &[u64; 4]) -> bool {
    let xm = fp.encode_mont(x);
    let ym = fp.encode_mont(y);
    let bm = fp.encode_mont(&P256_B);

    let y2 = fp.sqr(&ym);
    let x2 = fp.sqr(&xm);
    let x3 = fp.mul(&x2, &xm);
    let three_x = fp.add(&fp.add(&xm, &xm), &xm);
    let rhs = fp.add(&fp.sub(&x3, &three_x), &bm);
    ct_eq(
        &u256_to_be(&fp.decode_mont(&y2)),
        &u256_to_be(&fp.decode_mont(&rhs)),
    )
}

#[derive(Clone, Copy)]
struct JacobianPoint {
    x: [u64; 4],
    y: [u64; 4],
    z: [u64; 4],
}

impl JacobianPoint {
    const fn infinity() -> Self {
        Self {
            x: [0; 4],
            y: [0; 4],
            z: [0; 4],
        }
    }

    fn from_affine_mont(fp: &MontDomain256, x: &[u64; 4], y: &[u64; 4]) -> Self {
        Self {
            x: fp.encode_mont(x),
            y: fp.encode_mont(y),
            z: fp.one_mont,
        }
    }
}

fn p256_double(fp: &MontDomain256, p: &JacobianPoint) -> JacobianPoint {
    if u256_is_zero(&p.z) || u256_is_zero(&p.y) {
        return JacobianPoint::infinity();
    }
    let delta = fp.sqr(&p.z);
    let gamma = fp.sqr(&p.y);
    let beta = fp.mul(&p.x, &gamma);

    let x_minus_d = fp.sub(&p.x, &delta);
    let x_plus_d = fp.add(&p.x, &delta);
    let diff_prod = fp.mul(&x_minus_d, &x_plus_d);
    let alpha = fp.add(&fp.add(&diff_prod, &diff_prod), &diff_prod);

    let two_beta = fp.add(&beta, &beta);
    let four_beta = fp.add(&two_beta, &two_beta);
    let eight_beta = fp.add(&four_beta, &four_beta);
    let x3 = fp.sub(&fp.sqr(&alpha), &eight_beta);

    let yz = fp.mul(&p.y, &p.z);
    let z3 = fp.add(&yz, &yz);

    let gamma_sq = fp.sqr(&gamma);
    let two_g2 = fp.add(&gamma_sq, &gamma_sq);
    let four_g2 = fp.add(&two_g2, &two_g2);
    let eight_g2 = fp.add(&four_g2, &four_g2);
    let y3 = fp.sub(&fp.mul(&alpha, &fp.sub(&four_beta, &x3)), &eight_g2);

    JacobianPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn p256_add(fp: &MontDomain256, p1: &JacobianPoint, p2: &JacobianPoint) -> JacobianPoint {
    if u256_is_zero(&p1.z) {
        return *p2;
    }
    if u256_is_zero(&p2.z) {
        return *p1;
    }
    let z1_sq = fp.sqr(&p1.z);
    let z2_sq = fp.sqr(&p2.z);
    let u1 = fp.mul(&p1.x, &z2_sq);
    let u2 = fp.mul(&p2.x, &z1_sq);
    let s1 = fp.mul(&p1.y, &fp.mul(&p2.z, &z2_sq));
    let s2 = fp.mul(&p2.y, &fp.mul(&p1.z, &z1_sq));

    if u1 == u2 {
        return if s1 == s2 {
            p256_double(fp, p1)
        } else {
            JacobianPoint::infinity()
        };
    }

    let h = fp.sub(&u2, &u1);
    let r = fp.sub(&s2, &s1);
    let h2 = fp.sqr(&h);
    let h3 = fp.mul(&h, &h2);
    let u1_h2 = fp.mul(&u1, &h2);

    let x3 = fp.sub(&fp.sub(&fp.sqr(&r), &h3), &fp.add(&u1_h2, &u1_h2));
    let y3 = fp.sub(&fp.mul(&r, &fp.sub(&u1_h2, &x3)), &fp.mul(&s1, &h3));
    let z3 = fp.mul(&fp.mul(&p1.z, &p2.z), &h);
    JacobianPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn p256_scalar_mul(fp: &MontDomain256, point: &JacobianPoint, scalar: &[u64; 4]) -> JacobianPoint {
    let mut acc = JacobianPoint::infinity();
    for i in (0..4).rev() {
        let word = scalar[i];
        for bit in (0..64).rev() {
            acc = p256_double(fp, &acc);
            if ((word >> bit) & 1) == 1 {
                acc = p256_add(fp, &acc, point);
            }
        }
    }
    acc
}

fn verify_es256_raw(qx_be: &[u8; 32], qy_be: &[u8; 32], signing_input: &[u8], sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let mut r_be = [0u8; 32];
    let mut s_be = [0u8; 32];
    r_be.copy_from_slice(&sig[..32]);
    s_be.copy_from_slice(&sig[32..]);

    let r = u256_from_be(&r_be);
    let s = u256_from_be(&s_be);
    if u256_is_zero(&r) || !u256_lt(&r, &P256_N) || u256_is_zero(&s) || !u256_lt(&s, &P256_N) {
        return false;
    }

    let qx = u256_from_be(qx_be);
    let qy = u256_from_be(qy_be);
    if !u256_lt(&qx, &P256_P) || !u256_lt(&qy, &P256_P) {
        return false;
    }

    let fp = MontDomain256::new(P256_P);
    if !is_on_p256_curve(&fp, &qx, &qy) {
        return false;
    }

    let fn_dom = MontDomain256::new(P256_N);
    let digest = sha256_bytes(signing_input);
    let e_raw = u256_from_be(&digest);
    let e_mod = u256_cond_sub(&e_raw, 0, &P256_N);

    let s_mont = fn_dom.encode_mont(&s);
    let w_mont = fn_dom.pow(&s_mont, &P256_N_MINUS_2);
    let u1 = fn_dom.decode_mont(&fn_dom.mul(&fn_dom.encode_mont(&e_mod), &w_mont));
    let u2 = fn_dom.decode_mont(&fn_dom.mul(&fn_dom.encode_mont(&r), &w_mont));

    let g_pt = JacobianPoint::from_affine_mont(&fp, &P256_GX, &P256_GY);
    let q_pt = JacobianPoint::from_affine_mont(&fp, &qx, &qy);
    let r_pt = p256_add(
        &fp,
        &p256_scalar_mul(&fp, &g_pt, &u1),
        &p256_scalar_mul(&fp, &q_pt, &u2),
    );
    if u256_is_zero(&r_pt.z) {
        return false;
    }

    let z2_mont = fp.sqr(&r_pt.z);
    let z2_inv_mont = fp.pow(&z2_mont, &P256_P_MINUS_2);
    let rx_affine = fp.decode_mont(&fp.mul(&r_pt.x, &z2_inv_mont));
    let v = u256_cond_sub(&rx_affine, 0, &P256_N);
    ct_eq(&u256_to_be(&v), &r_be)
}

#[cfg(test)]
pub(crate) fn test_only_es256_sign_deterministic(
    d_be: &[u8; 32],
    k_be: &[u8; 32],
    signing_input: &[u8],
) -> ([u8; 32], [u8; 32], [u8; 64]) {
    let fp = MontDomain256::new(P256_P);
    let fn_dom = MontDomain256::new(P256_N);
    let d = u256_from_be(d_be);
    let k = u256_from_be(k_be);

    let g_pt = JacobianPoint::from_affine_mont(&fp, &P256_GX, &P256_GY);
    let q_pt = p256_scalar_mul(&fp, &g_pt, &d);
    let qz_inv = fp.pow(&q_pt.z, &P256_P_MINUS_2);
    let qz2_inv = fp.sqr(&qz_inv);
    let qz3_inv = fp.mul(&qz2_inv, &qz_inv);
    let qx = u256_to_be(&fp.decode_mont(&fp.mul(&q_pt.x, &qz2_inv)));
    let qy = u256_to_be(&fp.decode_mont(&fp.mul(&q_pt.y, &qz3_inv)));

    let k_pt = p256_scalar_mul(&fp, &g_pt, &k);
    let kz2_inv = fp.pow(&fp.sqr(&k_pt.z), &P256_P_MINUS_2);
    let rx = fp.decode_mont(&fp.mul(&k_pt.x, &kz2_inv));
    let r = u256_cond_sub(&rx, 0, &P256_N);

    let digest = sha256_bytes(signing_input);
    let e_mod = u256_cond_sub(&u256_from_be(&digest), 0, &P256_N);

    let k_inv_m = fn_dom.pow(&fn_dom.encode_mont(&k), &P256_N_MINUS_2);
    let rd_m = fn_dom.mul(&fn_dom.encode_mont(&r), &fn_dom.encode_mont(&d));
    let sum_m = fn_dom.add(&fn_dom.encode_mont(&e_mod), &rd_m);
    let s = fn_dom.decode_mont(&fn_dom.mul(&k_inv_m, &sum_m));

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&u256_to_be(&r));
    sig[32..].copy_from_slice(&u256_to_be(&s));
    (qx, qy, sig)
}

#[cfg(test)]
pub(crate) fn test_only_rs256_mersenne_3482_keypair_and_sign(
    signing_input: &[u8],
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    // Two mathematically proven Mersenne primes: M_1279 = 2^1279 - 1 and M_2203 = 2^2203 - 1.
    // Product n = M_1279 * M_2203 = 2^3482 - 2^2203 - 2^1279 + 1 (3482 bits = 436 bytes).
    // phi(n) = (2^1279 - 2) * (2^2203 - 2) = 2^3482 - 2^2204 - 2^1280 + 4.
    let mut n = [0u64; MAX_RSA_LIMBS];
    let mut phi = [0u64; MAX_RSA_LIMBS];
    let set_bit = |arr: &mut [u64; MAX_RSA_LIMBS], bit: usize| {
        arr[bit / 64] |= 1u64 << (bit % 64);
    };
    let sub_bit = |arr: &mut [u64; MAX_RSA_LIMBS], bit: usize| {
        let mut idx = bit / 64;
        let mask = 1u64 << (bit % 64);
        while arr[idx] < mask && idx == bit / 64 || (idx > bit / 64 && arr[idx] == 0) {
            if idx == bit / 64 {
                arr[idx] = arr[idx].wrapping_sub(mask);
            } else {
                arr[idx] = u64::MAX;
            }
            idx += 1;
        }
        if idx == bit / 64 {
            arr[idx] -= mask;
        } else {
            arr[idx] -= 1;
        }
    };

    set_bit(&mut n, 3482);
    sub_bit(&mut n, 2203);
    sub_bit(&mut n, 1279);
    n[0] += 1;

    set_bit(&mut phi, 3482);
    sub_bit(&mut phi, 2204);
    sub_bit(&mut phi, 1280);
    phi[0] += 4;

    let e_u64: u64 = 65_537;
    let mut phi_mod_e: u64 = 0;
    for i in (0..MAX_RSA_LIMBS).rev() {
        phi_mod_e =
            (((u128::from(phi_mod_e) << 64) | u128::from(phi[i])) % u128::from(e_u64)) as u64;
    }
    let mut k_mult: u64 = 1;
    while !(k_mult * phi_mod_e + 1).is_multiple_of(e_u64) {
        k_mult += 1;
    }

    // d = (k_mult * phi + 1) / 65537
    let mut num = [0u64; MAX_RSA_LIMBS + 1];
    let mut carry: u128 = 1;
    for i in 0..MAX_RSA_LIMBS {
        let prod = u128::from(phi[i]) * u128::from(k_mult) + carry;
        num[i] = prod as u64;
        carry = prod >> 64;
    }
    num[MAX_RSA_LIMBS] = carry as u64;

    let mut d_limbs = [0u64; MAX_RSA_LIMBS];
    let mut rem: u128 = 0;
    for i in (0..=MAX_RSA_LIMBS).rev() {
        let cur = (rem << 64) | u128::from(num[i]);
        let q = (cur / u128::from(e_u64)) as u64;
        rem = cur % u128::from(e_u64);
        if i < MAX_RSA_LIMBS {
            d_limbs[i] = q;
        }
    }

    let k_bytes = 436usize;
    let num_limbs = k_bytes.div_ceil(8);
    let n_be = rsa_limbs_to_be(&n, k_bytes);
    let d_be = rsa_limbs_to_be(&d_limbs, k_bytes);
    let em = build_pkcs1_v15_sha256_em(k_bytes, &sha256_bytes(signing_input));
    let em_limbs = rsa_limbs_from_be(&em, num_limbs);

    let n0_inv = compute_mont_n0_inv(n[0]);
    let r2 = compute_rsa_mont_r2(&n, num_limbs);
    let mut one = [0u64; MAX_RSA_LIMBS];
    one[0] = 1;

    let em_mont = rsa_mont_mul(&em_limbs, &r2, &n, n0_inv, num_limbs);
    let mut acc = rsa_mont_mul(&one, &r2, &n, n0_inv, num_limbs);
    let mut started = false;
    for &byte in &d_be {
        for shift in (0..8).rev() {
            let bit = (byte >> shift) & 1;
            if !started {
                if bit == 1 {
                    started = true;
                    acc = em_mont;
                }
            } else {
                acc = rsa_mont_mul(&acc, &acc, &n, n0_inv, num_limbs);
                if bit == 1 {
                    acc = rsa_mont_mul(&acc, &em_mont, &n, n0_inv, num_limbs);
                }
            }
        }
    }
    let sig_limbs = rsa_mont_mul(&acc, &one, &n, n0_inv, num_limbs);
    let sig_be = rsa_limbs_to_be(&sig_limbs, k_bytes);
    (n_be, vec![0x01, 0x00, 0x01], sig_be)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC7515_A2_N: &str = concat!(
        "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx",
        "HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs",
        "D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH",
        "SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV",
        "MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8",
        "NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ"
    );
    const RFC7515_A2_E: &str = "AQAB";
    const RFC7515_A2_INPUT: &str = concat!(
        "eyJhbGciOiJSUzI1NiJ9.",
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
    );
    const RFC7515_A2_SIG: &str = concat!(
        "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W",
        "2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkS",
        "jtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnv",
        "Wh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"
    );

    const RFC7515_A3_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    const RFC7515_A3_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
    const RFC7515_A3_INPUT: &str = concat!(
        "eyJhbGciOiJFUzI1NiJ9.",
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
    );
    const RFC7515_A3_SIG: &str =
        "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

    #[test]
    fn rs256_verifies_rfc7515_appendix_a2_2048bit_vector_and_rejects_tampering() {
        let rsa = RsaJwkPublicKey::from_jwk_b64url(RFC7515_A2_N, RFC7515_A2_E).unwrap();
        let sig = base64url_decode(RFC7515_A2_SIG).unwrap();
        assert_eq!(rsa.verify_rs256(RFC7515_A2_INPUT.as_bytes(), &sig), Ok(()));

        // Tampered payload rejected
        let mut tampered_input = RFC7515_A2_INPUT.as_bytes().to_vec();
        tampered_input[30] ^= 0x01;
        assert_eq!(
            rsa.verify_rs256(&tampered_input, &sig),
            Err(MeshAuthError::InvalidJwtSignature)
        );

        // 1-bit signature flip rejected
        let mut bad_sig = sig;
        bad_sig[128] ^= 0x80;
        assert_eq!(
            rsa.verify_rs256(RFC7515_A2_INPUT.as_bytes(), &bad_sig),
            Err(MeshAuthError::InvalidJwtSignature)
        );

        // Under-sized (< 2048-bit) RSA modulus rejected
        assert!(RsaJwkPublicKey::from_components(&[0xFF; 128], &[0x01, 0x00, 0x01]).is_err());
    }

    #[test]
    fn es256_verifies_rfc7515_appendix_a3_p256_vector_and_blocks_curve_attacks() {
        let ec = EcP256JwkPublicKey::from_jwk_b64url(RFC7515_A3_X, RFC7515_A3_Y).unwrap();
        let sig = base64url_decode(RFC7515_A3_SIG).unwrap();
        assert_eq!(ec.verify_es256(RFC7515_A3_INPUT.as_bytes(), &sig), Ok(()));

        // Tampered payload rejected
        let mut tampered = RFC7515_A3_INPUT.as_bytes().to_vec();
        tampered[25] ^= 0x01;
        assert_eq!(
            ec.verify_es256(&tampered, &sig),
            Err(MeshAuthError::InvalidJwtSignature)
        );

        // Zero and out-of-range (r, s) rejected
        assert_eq!(
            ec.verify_es256(RFC7515_A3_INPUT.as_bytes(), &[0u8; 64]),
            Err(MeshAuthError::InvalidJwtSignature)
        );
        assert_eq!(
            ec.verify_es256(RFC7515_A3_INPUT.as_bytes(), &[0xFFu8; 64]),
            Err(MeshAuthError::InvalidJwtSignature)
        );

        // Point-not-on-curve attack rejected
        let mut bad_y = ec.y;
        bad_y[31] ^= 0x01;
        assert!(EcP256JwkPublicKey::from_coordinates(ec.x, bad_y).is_err());
    }

    #[test]
    fn jwks_json_parser_extracts_rsa_and_ec_p256_keys() {
        let jwks_doc = format!(
            r#"{{"keys":[
                {{"kty":"RSA","use":"sig","kid":"rsa-k1","n":"{RFC7515_A2_N}","e":"{RFC7515_A2_E}"}},
                {{"kty":"EC","use":"sig","crv":"P-256","kid":"ec-k2","x":"{RFC7515_A3_X}","y":"{RFC7515_A3_Y}"}},
                {{"kty":"RSA","use":"enc","kid":"skip-enc","n":"{RFC7515_A2_N}","e":"{RFC7515_A2_E}"}}
            ]}}"#
        );
        let keys = parse_oidc_jwks_json(&jwks_doc).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].0, "rsa-k1");
        assert_eq!(keys[1].0, "ec-k2");
    }
}
