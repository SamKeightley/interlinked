//! Serverless `OpenPubkey` OAuth 2.1 `S256` PKCE verifier, `SHA3-256` device-key nonce binder,
//! strict Base64url JWT parser, offline JWKS signature & commitment verifier, and salted
//! `(iss, sub)` principal commitments.

use std::collections::BTreeMap;

use interlinked_core::json::{JsonValue, parse_json};
use interlinked_crypto::{
    AgilePeerIdentity, AgilePeerKeypair, HybridSignPublicKey, HybridSignature, blake3_keyed, ct_eq,
    sha3_256, sha256_bytes,
};
use interlinked_identity::IdentityNode;

use crate::MeshAuthError;

const OPK_JWT_SIGN_DOMAIN: &[u8] = b"interlinked.openpubkey.jwt_idp.v1";
const OPK_CIC_SIGN_DOMAIN: &[u8] = b"interlinked.openpubkey.cic_pop.v1";
const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes `data` as unpadded URL-safe Base64 (`RFC 4648 §5`).
#[must_use]
pub fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);

        out.push(B64URL_ALPHABET[(b0 >> 2) as usize] as char);
        out.push(B64URL_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() >= 2 {
            out.push(B64URL_ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() == 3 {
            out.push(B64URL_ALPHABET[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}

fn decode_b64url_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decodes unpadded (or `=`-padded) URL-safe Base64 (`RFC 4648 §5`), rejecting non-canonical
/// trailing bits and invalid characters.
pub fn base64url_decode(encoded: &str) -> Result<Vec<u8>, MeshAuthError> {
    let trimmed = encoded.trim_end_matches('=');
    let bytes = trimmed.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(MeshAuthError::InvalidBase64Url);
    }

    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let s0 = decode_b64url_sextet(chunk[0]).ok_or(MeshAuthError::InvalidBase64Url)?;
        let s1 = decode_b64url_sextet(chunk[1]).ok_or(MeshAuthError::InvalidBase64Url)?;
        out.push((s0 << 2) | (s1 >> 4));

        match chunk.len() {
            2 => {
                if (s1 & 0x0f) != 0 {
                    return Err(MeshAuthError::InvalidBase64Url);
                }
            }
            3 => {
                let s2 = decode_b64url_sextet(chunk[2]).ok_or(MeshAuthError::InvalidBase64Url)?;
                if (s2 & 0x03) != 0 {
                    return Err(MeshAuthError::InvalidBase64Url);
                }
                out.push((s1 << 4) | (s2 >> 2));
            }
            _ => {
                let s2 = decode_b64url_sextet(chunk[2]).ok_or(MeshAuthError::InvalidBase64Url)?;
                let s3 = decode_b64url_sextet(chunk[3]).ok_or(MeshAuthError::InvalidBase64Url)?;
                out.push((s1 << 4) | (s2 >> 2));
                out.push((s2 << 6) | s3);
            }
        }
    }
    Ok(out)
}

/// OAuth 2.1 `S256` PKCE verifier/challenge pair (`RFC 7636`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkceS256Pair {
    pub code_verifier: String,
    pub code_challenge: String,
}

/// Derives a 43-character URL-safe OAuth 2.1 PKCE `code_verifier` and its `S256` `code_challenge`.
#[must_use]
pub fn derive_pkce_s256(seed: &[u8; 32]) -> PkceS256Pair {
    let code_verifier = base64url_encode(seed);
    let digest = sha256_bytes(code_verifier.as_bytes());
    let code_challenge = base64url_encode(&digest);
    PkceS256Pair {
        code_verifier,
        code_challenge,
    }
}

fn is_rfc7636_verifier_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Verifies an OAuth 2.1 `S256` PKCE `code_verifier` against `expected_challenge` in constant time.
pub fn verify_pkce_s256(
    code_verifier: &str,
    expected_challenge: &str,
) -> Result<(), MeshAuthError> {
    if !(43..=128).contains(&code_verifier.len())
        || !code_verifier.bytes().all(is_rfc7636_verifier_char)
    {
        return Err(MeshAuthError::InvalidPkceVerifier);
    }
    let computed = base64url_encode(&sha256_bytes(code_verifier.as_bytes()));
    if !ct_eq(computed.as_bytes(), expected_challenge.as_bytes()) {
        return Err(MeshAuthError::PkceChallengeMismatch);
    }
    Ok(())
}

/// Computes the 32-byte `OpenPubkey` OIDC `nonce` commitment binding `device_pk`, `alg`, and
/// 128-bit `salt` via `SHA3-256`.
#[must_use]
pub fn compute_opk_nonce(device_pk: &HybridSignPublicKey, alg: &str, salt: &[u8; 16]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(116 + alg.len());
    preimage.extend_from_slice(b"interlinked.openpubkey.nonce.v1");
    preimage.extend_from_slice(&device_pk.0);
    preimage.extend_from_slice(&(alg.len() as u32).to_le_bytes());
    preimage.extend_from_slice(alg.as_bytes());
    preimage.extend_from_slice(salt);
    sha3_256(&preimage)
}

/// Computes a privacy-preserving, injective salted commitment to an OIDC `(iss, sub)` principal
/// for repository ACL storage without exposing raw email/subject PII on the mesh.
#[must_use]
pub fn salted_principal_commitment(repo_salt: &[u8; 32], iss: &str, sub: &str) -> [u8; 32] {
    let mut msg = Vec::with_capacity(40 + iss.len() + sub.len());
    msg.extend_from_slice(b"interlinked.opk.principal.v1");
    msg.extend_from_slice(&(iss.len() as u32).to_le_bytes());
    msg.extend_from_slice(iss.as_bytes());
    msg.extend_from_slice(&(sub.len() as u32).to_le_bytes());
    msg.extend_from_slice(sub.as_bytes());
    blake3_keyed(repo_salt, &msg)
}

/// Parsed JOSE JWT header fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtHeader {
    pub alg: String,
    pub kid: Option<String>,
    pub typ: Option<String>,
}

/// Parsed OIDC `id_token` claims used for offline `OpenPubkey` verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Option<String>,
    pub nonce: String,
    pub exp: u64,
    pub iat: Option<u64>,
}

/// Decoded 3-part JWS compact serialization (`header.payload.signature`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedJwt {
    pub header: JwtHeader,
    pub claims: JwtClaims,
    pub signing_input: String,
    pub signature_bytes: Vec<u8>,
}

fn require_json_str(obj: &JsonValue, field: &'static str) -> Result<String, MeshAuthError> {
    let s = obj
        .get(field)
        .and_then(JsonValue::as_str)
        .ok_or(MeshAuthError::MissingJwtClaim(field))?;
    if s.is_empty() {
        return Err(MeshAuthError::MissingJwtClaim(field));
    }
    Ok(s.to_string())
}

fn require_json_u64(obj: &JsonValue, field: &'static str) -> Result<u64, MeshAuthError> {
    let raw = obj
        .get(field)
        .and_then(JsonValue::as_i64)
        .ok_or(MeshAuthError::MissingJwtClaim(field))?;
    u64::try_from(raw).map_err(|_| MeshAuthError::MalformedJwt("negative timestamp claim"))
}

fn decode_jwt_json_part(
    b64_part: &str,
    malformed_msg: &'static str,
) -> Result<JsonValue, MeshAuthError> {
    let raw = base64url_decode(b64_part)?;
    let text = std::str::from_utf8(&raw).map_err(|_| MeshAuthError::MalformedJwt(malformed_msg))?;
    parse_json(text).map_err(|_| MeshAuthError::MalformedJwt(malformed_msg))
}

/// Parses a compact JWT (`header.payload.signature`), rejecting `"alg": "none"` unconditionally.
pub fn parse_jwt(token: &str) -> Result<ParsedJwt, MeshAuthError> {
    let mut parts = token.split('.');
    let header_b64 = parts
        .next()
        .ok_or(MeshAuthError::MalformedJwt("missing header"))?;
    let payload_b64 = parts
        .next()
        .ok_or(MeshAuthError::MalformedJwt("missing payload"))?;
    let sig_b64 = parts
        .next()
        .ok_or(MeshAuthError::MalformedJwt("missing signature"))?;
    if parts.next().is_some() || header_b64.is_empty() || payload_b64.is_empty() {
        return Err(MeshAuthError::MalformedJwt("JWT must have exactly 3 parts"));
    }

    let header_json = decode_jwt_json_part(header_b64, "invalid JWT header JSON")?;
    let alg = require_json_str(&header_json, "alg")?;
    if alg.eq_ignore_ascii_case("none") {
        return Err(MeshAuthError::ForbiddenJwtAlgorithm);
    }
    let header = JwtHeader {
        alg,
        kid: header_json
            .get("kid")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        typ: header_json
            .get("typ")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
    };

    let payload_json = decode_jwt_json_part(payload_b64, "invalid JWT payload JSON")?;
    let claims = JwtClaims {
        iss: require_json_str(&payload_json, "iss")?,
        sub: require_json_str(&payload_json, "sub")?,
        aud: payload_json
            .get("aud")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        nonce: require_json_str(&payload_json, "nonce")?,
        exp: require_json_u64(&payload_json, "exp")?,
        iat: payload_json
            .get("iat")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u64::try_from(v).ok()),
    };

    let signature_bytes = base64url_decode(sig_b64)?;
    if signature_bytes.is_empty() {
        return Err(MeshAuthError::MalformedJwt("empty signature"));
    }

    Ok(ParsedJwt {
        header,
        claims,
        signing_input: format!("{header_b64}.{payload_b64}"),
        signature_bytes,
    })
}

/// Cached offline JWKS verification keyring mapping `(iss, kid)` to post-quantum hybrid IdP keys.
#[derive(Debug, Clone, Default)]
pub struct OfflineJwksKeyring {
    keys: BTreeMap<(String, String), HybridSignPublicKey>,
}

impl OfflineJwksKeyring {
    /// Creates an empty offline JWKS cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a trusted offline JWKS signing key for `(issuer, kid)`.
    pub fn insert_key(
        &mut self,
        issuer: impl Into<String>,
        kid: impl Into<String>,
        pk: HybridSignPublicKey,
    ) {
        self.keys.insert((issuer.into(), kid.into()), pk);
    }

    /// Looks up a cached signing key for `(issuer, kid)`.
    #[must_use]
    pub fn get_key(&self, issuer: &str, kid: &str) -> Option<&HybridSignPublicKey> {
        self.keys.get(&(issuer.to_string(), kid.to_string()))
    }
}

/// Complete `OpenPubkey` PK Token (`id_token` + Client-Issued Credential device PoP signature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPubkeyAttestation {
    pub id_token: String,
    pub device_key_id: [u8; 32],
    pub device_pk: HybridSignPublicKey,
    pub cic_alg: String,
    pub cic_salt: [u8; 16],
    pub cic_device_sig: HybridSignature,
}

impl OpenPubkeyAttestation {
    /// Mints a signed `OpenPubkey` attestation from an IdP keypair (`idp_kp`) and hardware-bound
    /// device keypair (`device_kp`) for offline mesh verification and tests.
    #[must_use]
    pub fn issue_signed(
        idp_kp: &AgilePeerKeypair,
        kid: &str,
        claims_spec: (&str, &str, u64),
        device_kp: &AgilePeerKeypair,
        cic_alg: &str,
        cic_salt: [u8; 16],
    ) -> Self {
        let (iss, sub, exp) = claims_spec;
        let device_pk = device_kp.identity().sign_pub;
        let nonce_bytes = compute_opk_nonce(&device_pk, cic_alg, &cic_salt);
        let nonce_b64 = base64url_encode(&nonce_bytes);

        let mut hdr_map = BTreeMap::new();
        hdr_map.insert("alg".to_string(), JsonValue::Str("PQH-DSA".to_string()));
        hdr_map.insert("kid".to_string(), JsonValue::Str(kid.to_string()));
        hdr_map.insert("typ".to_string(), JsonValue::Str("JWT".to_string()));
        let hdr_b64 = base64url_encode(JsonValue::Object(hdr_map).to_compact_string().as_bytes());

        let mut pay_map = BTreeMap::new();
        pay_map.insert("iss".to_string(), JsonValue::Str(iss.to_string()));
        pay_map.insert("sub".to_string(), JsonValue::Str(sub.to_string()));
        pay_map.insert("nonce".to_string(), JsonValue::Str(nonce_b64));
        pay_map.insert(
            "exp".to_string(),
            JsonValue::Int(i64::try_from(exp).unwrap_or(i64::MAX)),
        );
        let pay_b64 = base64url_encode(JsonValue::Object(pay_map).to_compact_string().as_bytes());

        let signing_input = format!("{hdr_b64}.{pay_b64}");
        let idp_sig = idp_kp.sign(OPK_JWT_SIGN_DOMAIN, signing_input.as_bytes());
        let id_token = format!("{signing_input}.{}", base64url_encode(&idp_sig.0));
        let cic_device_sig = device_kp.sign(OPK_CIC_SIGN_DOMAIN, id_token.as_bytes());

        Self {
            id_token,
            device_key_id: device_kp.identity().key_id,
            device_pk,
            cic_alg: cic_alg.to_string(),
            cic_salt,
            cic_device_sig,
        }
    }
}

/// Verified principal result produced by [`verify_openpubkey_attestation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOpkPrincipal {
    pub principal_commitment: [u8; 32],
    pub issuer: String,
    pub device_pk: HybridSignPublicKey,
    pub expires_at_secs: u64,
}

/// Verifies an [`OpenPubkeyAttestation`] **100% offline** against `jwks`:
/// 1. Parses the JWT and checks `iss == expected_issuer` and `now_unix_secs < exp`.
/// 2. Verifies the IdP's offline JWKS signature over `header.payload`.
/// 3. Recomputes `compute_opk_nonce(device_pk, cic_alg, cic_salt)` and checks constant-time parity
///    against `claims.nonce`.
/// 4. Verifies the device key's Client-Issued Credential proof-of-possession signature (and
///    optional sovereign [`IdentityNode`] authorization).
/// 5. Returns the privacy-preserving [`salted_principal_commitment`].
pub fn verify_openpubkey_attestation(
    attestation: &OpenPubkeyAttestation,
    jwks: &OfflineJwksKeyring,
    expected_issuer: &str,
    now_unix_secs: u64,
    repo_salt: &[u8; 32],
    identity_anchor: Option<(&IdentityNode, u64)>,
) -> Result<VerifiedOpkPrincipal, MeshAuthError> {
    let parsed = parse_jwt(&attestation.id_token)?;
    if parsed.claims.iss != expected_issuer {
        return Err(MeshAuthError::JwtIssuerMismatch);
    }
    if now_unix_secs >= parsed.claims.exp {
        return Err(MeshAuthError::JwtExpired {
            now_secs: now_unix_secs,
            exp_secs: parsed.claims.exp,
        });
    }

    let kid = parsed
        .header
        .kid
        .as_deref()
        .ok_or(MeshAuthError::MissingJwtClaim("kid"))?;
    let idp_pk = jwks
        .get_key(&parsed.claims.iss, kid)
        .ok_or(MeshAuthError::UnknownJwksKey)?;
    let sig_arr: [u8; 96] = parsed
        .signature_bytes
        .as_slice()
        .try_into()
        .map_err(|_| MeshAuthError::InvalidJwtSignature)?;
    if !AgilePeerIdentity::verify_sig(
        idp_pk,
        OPK_JWT_SIGN_DOMAIN,
        parsed.signing_input.as_bytes(),
        &HybridSignature(sig_arr),
    ) {
        return Err(MeshAuthError::InvalidJwtSignature);
    }

    let expected_nonce = base64url_encode(&compute_opk_nonce(
        &attestation.device_pk,
        &attestation.cic_alg,
        &attestation.cic_salt,
    ));
    if !ct_eq(parsed.claims.nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(MeshAuthError::OpkNonceMismatch);
    }

    if !AgilePeerIdentity::verify_sig(
        &attestation.device_pk,
        OPK_CIC_SIGN_DOMAIN,
        attestation.id_token.as_bytes(),
        &attestation.cic_device_sig,
    ) {
        return Err(MeshAuthError::InvalidCicDeviceSignature);
    }

    if let Some((node, now_ms)) = identity_anchor {
        let Some(authorized_pk) =
            node.resolve_authorized_signer(&attestation.device_key_id, now_ms)
        else {
            return Err(MeshAuthError::UnauthorizedIdentityDevice);
        };
        if authorized_pk != attestation.device_pk {
            return Err(MeshAuthError::UnauthorizedIdentityDevice);
        }
    }

    let principal_commitment =
        salted_principal_commitment(repo_salt, &parsed.claims.iss, &parsed.claims.sub);
    Ok(VerifiedOpkPrincipal {
        principal_commitment,
        issuer: parsed.claims.iss,
        device_pk: attestation.device_pk,
        expires_at_secs: parsed.claims.exp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_rfc7636_roundtrip_and_rejection() {
        let pair = derive_pkce_s256(&[0x42u8; 32]);
        assert_eq!(pair.code_verifier.len(), 43);
        assert_eq!(
            verify_pkce_s256(&pair.code_verifier, &pair.code_challenge),
            Ok(())
        );
        assert_eq!(
            verify_pkce_s256("too-short", &pair.code_challenge),
            Err(MeshAuthError::InvalidPkceVerifier)
        );
        assert_eq!(
            verify_pkce_s256(&"a".repeat(43), &pair.code_challenge),
            Err(MeshAuthError::PkceChallengeMismatch)
        );
    }

    #[test]
    fn openpubkey_offline_verification_nonce_binding_and_salted_commitments() {
        let idp_kp = AgilePeerKeypair::from_seed(&[0x11u8; 32]);
        let root_kp = AgilePeerKeypair::from_seed(&[0x22u8; 32]);
        let other_kp = AgilePeerKeypair::from_seed(&[0x33u8; 32]);

        let mut jwks = OfflineJwksKeyring::new();
        jwks.insert_key(
            "https://accounts.google.com",
            "goog-pq-2026",
            idp_kp.identity().sign_pub,
        );
        let node = IdentityNode::new(root_kp.identity().clone());
        let repo_salt = [0x7fu8; 32];

        let att = OpenPubkeyAttestation::issue_signed(
            &idp_kp,
            "goog-pq-2026",
            ("https://accounts.google.com", "user-sub-12345", 2_000_000),
            &root_kp,
            "PQH-DSA",
            [0x55u8; 16],
        );

        let verified = verify_openpubkey_attestation(
            &att,
            &jwks,
            "https://accounts.google.com",
            1_500_000,
            &repo_salt,
            Some((&node, 1_500_000_000)),
        )
        .unwrap();
        assert_eq!(
            verified.principal_commitment,
            salted_principal_commitment(
                &repo_salt,
                "https://accounts.google.com",
                "user-sub-12345"
            )
        );

        // Injective principal commitment resists delimiter boundary shifts ("ab","c") vs ("a","bc")
        assert_ne!(
            salted_principal_commitment(&repo_salt, "ab", "c"),
            salted_principal_commitment(&repo_salt, "a", "bc")
        );

        // Expired token rejected
        assert_eq!(
            verify_openpubkey_attestation(
                &att,
                &jwks,
                "https://accounts.google.com",
                2_000_000,
                &repo_salt,
                None,
            ),
            Err(MeshAuthError::JwtExpired {
                now_secs: 2_000_000,
                exp_secs: 2_000_000,
            })
        );

        // Key substitution attack (attacker tries to bind another device_pk to the stolen id_token)
        let mut hijacked = att;
        hijacked.device_pk = other_kp.identity().sign_pub;
        hijacked.cic_device_sig = other_kp.sign(OPK_CIC_SIGN_DOMAIN, hijacked.id_token.as_bytes());
        assert_eq!(
            verify_openpubkey_attestation(
                &hijacked,
                &jwks,
                "https://accounts.google.com",
                1_500_000,
                &repo_salt,
                None,
            ),
            Err(MeshAuthError::OpkNonceMismatch)
        );
    }

    #[test]
    fn jwt_parser_rejects_alg_none() {
        let hdr = base64url_encode(br#"{"alg":"none"}"#);
        let pay = base64url_encode(br#"{"iss":"x","sub":"y","nonce":"z","exp":99}"#);
        let tok = format!("{hdr}.{pay}.AAAA");
        assert_eq!(parse_jwt(&tok), Err(MeshAuthError::ForbiddenJwtAlgorithm));
    }
}
