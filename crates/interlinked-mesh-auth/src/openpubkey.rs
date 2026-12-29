//! Serverless `OpenPubkey` OAuth 2.1 `S256` PKCE verifier, `127.0.0.1:0` loopback OAuth callback
//! listener, `SHA3-256` device-key nonce binder, strict Base64url JWT parser, offline JWKS
//! (`PQH-DSA`, `RS256`, `ES256`) signature & commitment verifier, and salted `(iss, sub)`
//! principal commitments.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use interlinked_core::json::{JsonValue, parse_json};
use interlinked_crypto::{
    AgilePeerIdentity, AgilePeerKeypair, HybridSignPublicKey, HybridSignature, blake3_keyed, ct_eq,
    sha3_256, sha256_bytes,
};
use interlinked_identity::IdentityNode;

use crate::MeshAuthError;
use crate::jwt_crypto::{EcP256JwkPublicKey, OidcJwkKey, RsaJwkPublicKey, parse_oidc_jwks_json};

const OPK_JWT_SIGN_DOMAIN: &[u8] = b"interlinked.openpubkey.jwt_idp.v1";
const OPK_CIC_SIGN_DOMAIN: &[u8] = b"interlinked.openpubkey.cic_pop.v1";
const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const MAX_CALLBACK_HTTP_BYTES: usize = 8192;

const LOOPBACK_SUCCESS_HTML: &str = concat!(
    "<!doctype html><html><head><meta charset=\"utf-8\">",
    "<title>Interlinked Sign-In Complete</title></head>",
    "<body><h1>Authentication complete</h1>",
    "<p>You may now close this browser tab and return to Interlinked.</p>",
    "<script>window.close();</script></body></html>"
);

const LOOPBACK_ERROR_HTML: &str = concat!(
    "<!doctype html><html><head><meta charset=\"utf-8\">",
    "<title>Interlinked Sign-In Failed</title></head>",
    "<body><h1>Authentication failed</h1>",
    "<p>Invalid OAuth state or missing authorization code.</p></body></html>"
);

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

/// Errors emitted by [`LoopbackPkceListener`] while awaiting an OAuth 2.1 loopback redirect.
#[derive(Debug)]
pub enum LoopbackPkceError {
    Io(io::Error),
    TimedOut,
    MalformedHttpRequest(&'static str),
    OAuthProviderError(String),
    StateMismatch,
    MissingAuthorizationCode,
}

impl fmt::Display for LoopbackPkceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "Loopback PKCE I/O error: {err}"),
            Self::TimedOut => f.write_str("Timed out awaiting OAuth loopback callback"),
            Self::MalformedHttpRequest(msg) => {
                write!(f, "Malformed OAuth loopback HTTP request: {msg}")
            }
            Self::OAuthProviderError(err) => write!(f, "OIDC provider returned error: {err}"),
            Self::StateMismatch => f.write_str("OAuth callback 'state' failed constant-time check"),
            Self::MissingAuthorizationCode => {
                f.write_str("OAuth callback missing 'code' query parameter")
            }
        }
    }
}

impl std::error::Error for LoopbackPkceError {}

impl From<io::Error> for LoopbackPkceError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Ephemeral `127.0.0.1:0` OAuth 2.1 PKCE redirect listener (`RFC 8252 §7.3`).
pub struct LoopbackPkceListener {
    listener: TcpListener,
    port: u16,
    redirect_uri: String,
}

impl LoopbackPkceListener {
    /// Binds an ephemeral local socket on `127.0.0.1:0` and constructs its `/callback` URI.
    pub fn bind() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        Ok(Self {
            listener,
            port,
            redirect_uri,
        })
    }

    /// Returns the OS-assigned loopback TCP port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the exact OAuth `redirect_uri` (`http://127.0.0.1:<port>/callback`).
    #[must_use]
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Accepts a single OAuth redirect HTTP request within `timeout`, verifies `expected_state`
    /// in constant time, writes an HTML success/error response page, and returns the `code`.
    pub fn accept_callback(
        &self,
        expected_state: &str,
        timeout: Duration,
    ) -> Result<String, LoopbackPkceError> {
        let mut stream = self.accept_with_deadline(timeout)?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let raw_req = read_http_request_head(&mut stream)?;
        let outcome = extract_verified_oauth_code(&raw_req, expected_state);
        match outcome {
            Ok(code) => {
                let _ = write_http_html_response(&mut stream, "200 OK", LOOPBACK_SUCCESS_HTML);
                Ok(code)
            }
            Err(err) => {
                let _ =
                    write_http_html_response(&mut stream, "400 Bad Request", LOOPBACK_ERROR_HTML);
                Err(err)
            }
        }
    }

    fn accept_with_deadline(&self, timeout: Duration) -> Result<TcpStream, LoopbackPkceError> {
        self.listener.set_nonblocking(true)?;
        let started = Instant::now();
        let poll = Duration::from_millis(5);
        loop {
            match self.listener.accept() {
                Ok((stream, _peer)) => {
                    stream.set_nonblocking(false)?;
                    return Ok(stream);
                }
                Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let elapsed = started.elapsed();
                    if elapsed >= timeout {
                        return Err(LoopbackPkceError::TimedOut);
                    }
                    thread::sleep((timeout.saturating_sub(elapsed)).min(poll));
                }
                Err(err) => return Err(LoopbackPkceError::Io(err)),
            }
        }
    }
}

fn read_http_request_head(stream: &mut TcpStream) -> Result<String, LoopbackPkceError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let keep = (MAX_CALLBACK_HTTP_BYTES.saturating_sub(buf.len())).min(n);
        buf.extend_from_slice(&chunk[..keep]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_CALLBACK_HTTP_BYTES {
            break;
        }
    }
    if buf.is_empty() {
        return Err(LoopbackPkceError::MalformedHttpRequest(
            "empty HTTP request",
        ));
    }
    std::str::from_utf8(&buf)
        .map(str::to_string)
        .map_err(|_| LoopbackPkceError::MalformedHttpRequest("non-UTF8 HTTP request line"))
}

fn extract_verified_oauth_code(
    raw_http: &str,
    expected_state: &str,
) -> Result<String, LoopbackPkceError> {
    let first_line = raw_http
        .lines()
        .next()
        .ok_or(LoopbackPkceError::MalformedHttpRequest(
            "missing request line",
        ))?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method != "GET" {
        return Err(LoopbackPkceError::MalformedHttpRequest(
            "expected HTTP GET callback",
        ));
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/callback" {
        return Err(LoopbackPkceError::MalformedHttpRequest(
            "unexpected callback path",
        ));
    }

    let params = parse_query_params(query);
    if let Some(err_code) = params.get("error") {
        return Err(LoopbackPkceError::OAuthProviderError(err_code.clone()));
    }
    let state = params
        .get("state")
        .ok_or(LoopbackPkceError::StateMismatch)?;
    if expected_state.is_empty() || !ct_eq(state.as_bytes(), expected_state.as_bytes()) {
        return Err(LoopbackPkceError::StateMismatch);
    }
    let code = params
        .get("code")
        .filter(|c| !c.is_empty())
        .ok_or(LoopbackPkceError::MissingAuthorizationCode)?;
    Ok(code.clone())
}

fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn write_http_html_response(stream: &mut TcpStream, status: &str, body: &str) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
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

/// Cached offline JWKS verification keyring mapping `(iss, kid)` to `PQH-DSA`, `RS256`, or `ES256`
/// IdP signing keys.
#[derive(Debug, Clone, Default)]
pub struct OfflineJwksKeyring {
    keys: BTreeMap<(String, String), OidcJwkKey>,
}

impl OfflineJwksKeyring {
    /// Creates an empty offline JWKS cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a trusted post-quantum hybrid signing key for `(issuer, kid)`.
    pub fn insert_key(
        &mut self,
        issuer: impl Into<String>,
        kid: impl Into<String>,
        pk: HybridSignPublicKey,
    ) {
        self.keys
            .insert((issuer.into(), kid.into()), OidcJwkKey::HybridPq(pk));
    }

    /// Registers an algorithm-typed OIDC JWK (`PQH-DSA`, `RS256`, or `ES256`) for `(issuer, kid)`.
    pub fn insert_oidc_key(
        &mut self,
        issuer: impl Into<String>,
        kid: impl Into<String>,
        key: OidcJwkKey,
    ) {
        self.keys.insert((issuer.into(), kid.into()), key);
    }

    /// Registers a validated RSA `RS256` public key for `(issuer, kid)`.
    pub fn insert_rsa_jwk(
        &mut self,
        issuer: impl Into<String>,
        kid: impl Into<String>,
        rsa_pk: RsaJwkPublicKey,
    ) {
        self.insert_oidc_key(issuer, kid, OidcJwkKey::RsaRs256(rsa_pk));
    }

    /// Registers a validated NIST P-256 `ES256` public key for `(issuer, kid)`.
    pub fn insert_ec_p256_jwk(
        &mut self,
        issuer: impl Into<String>,
        kid: impl Into<String>,
        ec_pk: EcP256JwkPublicKey,
    ) {
        self.insert_oidc_key(issuer, kid, OidcJwkKey::EcEs256(ec_pk));
    }

    /// Parses an RFC 7517 JWKS JSON document (`{"keys":[...]}`) and inserts all `RS256` / `ES256`
    /// signing keys under `issuer`, returning the number of keys loaded.
    pub fn load_jwks_json(
        &mut self,
        issuer: &str,
        jwks_json: &str,
    ) -> Result<usize, MeshAuthError> {
        let parsed_keys = parse_oidc_jwks_json(jwks_json)?;
        let count = parsed_keys.len();
        for (kid, key) in parsed_keys {
            self.insert_oidc_key(issuer.to_string(), kid, key);
        }
        Ok(count)
    }

    /// Looks up a cached post-quantum hybrid signing key for `(issuer, kid)`.
    #[must_use]
    pub fn get_key(&self, issuer: &str, kid: &str) -> Option<&HybridSignPublicKey> {
        match self.keys.get(&(issuer.to_string(), kid.to_string()))? {
            OidcJwkKey::HybridPq(pk) => Some(pk),
            OidcJwkKey::RsaRs256(_) | OidcJwkKey::EcEs256(_) => None,
        }
    }

    /// Looks up any cached OIDC JWK (`PQH-DSA`, `RS256`, or `ES256`) for `(issuer, kid)`.
    #[must_use]
    pub fn get_oidc_key(&self, issuer: &str, kid: &str) -> Option<&OidcJwkKey> {
        self.keys.get(&(issuer.to_string(), kid.to_string()))
    }
}

fn verify_jwt_signature_with_key(
    parsed: &ParsedJwt,
    key: &OidcJwkKey,
) -> Result<(), MeshAuthError> {
    match (parsed.header.alg.as_str(), key) {
        ("PQH-DSA", OidcJwkKey::HybridPq(idp_pk)) => {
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
            Ok(())
        }
        ("RS256", OidcJwkKey::RsaRs256(rsa_pk)) => {
            rsa_pk.verify_rs256(parsed.signing_input.as_bytes(), &parsed.signature_bytes)
        }
        ("ES256", OidcJwkKey::EcEs256(ec_pk)) => {
            ec_pk.verify_es256(parsed.signing_input.as_bytes(), &parsed.signature_bytes)
        }
        _ => Err(MeshAuthError::ForbiddenJwtAlgorithm),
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
        Self::from_oidc_id_token(id_token, device_kp, cic_alg, cic_salt)
    }

    /// Wraps an already-signed OIDC `id_token` (`RS256`, `ES256`, or `PQH-DSA`) whose `nonce`
    /// commits to `device_kp` with a hardware-bound CIC device proof-of-possession signature.
    #[must_use]
    pub fn from_oidc_id_token(
        id_token: String,
        device_kp: &AgilePeerKeypair,
        cic_alg: &str,
        cic_salt: [u8; 16],
    ) -> Self {
        let cic_device_sig = device_kp.sign(OPK_CIC_SIGN_DOMAIN, id_token.as_bytes());
        Self {
            id_token,
            device_key_id: device_kp.identity().key_id,
            device_pk: device_kp.identity().sign_pub,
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
/// 2. Verifies the IdP's offline JWKS signature (`RS256`, `ES256`, or `PQH-DSA`) over `header.payload`.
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
    let idp_key = jwks
        .get_oidc_key(&parsed.claims.iss, kid)
        .ok_or(MeshAuthError::UnknownJwksKey)?;
    verify_jwt_signature_with_key(&parsed, idp_key)?;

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
    use crate::jwt_crypto::{
        test_only_es256_sign_deterministic, test_only_rs256_mersenne_3482_keypair_and_sign,
    };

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
    fn openpubkey_verifies_es256_jwks_end_to_end_and_rejects_tampering() {
        let device_kp = AgilePeerKeypair::from_seed(&[0x44u8; 32]);
        let cic_salt = [0x99u8; 16];
        let nonce_b64 = base64url_encode(&compute_opk_nonce(
            &device_kp.identity().sign_pub,
            "PQH-DSA",
            &cic_salt,
        ));

        let hdr_b64 = base64url_encode(br#"{"alg":"ES256","kid":"gh-es256-1","typ":"JWT"}"#);
        let payload_str = format!(
            r#"{{"iss":"https://token.actions.githubusercontent.com","sub":"repo:org/app:ref:refs/heads/main","nonce":"{nonce_b64}","exp":2500000}}"#
        );
        let pay_b64 = base64url_encode(payload_str.as_bytes());
        let signing_input = format!("{hdr_b64}.{pay_b64}");

        let d_bytes = [0x2Au8; 32];
        let k_bytes = [0x5Bu8; 32];
        let (qx, qy, sig) =
            test_only_es256_sign_deterministic(&d_bytes, &k_bytes, signing_input.as_bytes());

        let jwks_json = format!(
            r#"{{"keys":[{{"kty":"EC","crv":"P-256","use":"sig","kid":"gh-es256-1","x":"{}","y":"{}"}}]}}"#,
            base64url_encode(&qx),
            base64url_encode(&qy)
        );
        let mut jwks = OfflineJwksKeyring::new();
        assert_eq!(
            jwks.load_jwks_json("https://token.actions.githubusercontent.com", &jwks_json)
                .unwrap(),
            1
        );

        let id_token = format!("{signing_input}.{}", base64url_encode(&sig));
        let att =
            OpenPubkeyAttestation::from_oidc_id_token(id_token, &device_kp, "PQH-DSA", cic_salt);
        let verified = verify_openpubkey_attestation(
            &att,
            &jwks,
            "https://token.actions.githubusercontent.com",
            2_000_000,
            &[0x33u8; 32],
            None,
        )
        .unwrap();
        assert_eq!(
            verified.issuer,
            "https://token.actions.githubusercontent.com"
        );

        // Tampered payload with re-signed device CIC must fail offline ES256 JWKS verification!
        let bad_pay = base64url_encode(
            format!(
                r#"{{"iss":"https://token.actions.githubusercontent.com","sub":"repo:evil/app","nonce":"{nonce_b64}","exp":2500000}}"#
            )
            .as_bytes(),
        );
        let forged_token = format!("{hdr_b64}.{bad_pay}.{}", base64url_encode(&sig));
        let forged_att = OpenPubkeyAttestation::from_oidc_id_token(
            forged_token,
            &device_kp,
            "PQH-DSA",
            cic_salt,
        );
        assert_eq!(
            verify_openpubkey_attestation(
                &forged_att,
                &jwks,
                "https://token.actions.githubusercontent.com",
                2_000_000,
                &[0x33u8; 32],
                None,
            ),
            Err(MeshAuthError::InvalidJwtSignature)
        );
    }

    #[test]
    fn openpubkey_verifies_rs256_jwks_end_to_end_and_rejects_tampering() {
        let device_kp = AgilePeerKeypair::from_seed(&[0x66u8; 32]);
        let cic_salt = [0xABu8; 16];
        let nonce_b64 = base64url_encode(&compute_opk_nonce(
            &device_kp.identity().sign_pub,
            "PQH-DSA",
            &cic_salt,
        ));

        let hdr_b64 = base64url_encode(br#"{"alg":"RS256","kid":"goog-rs256-1","typ":"JWT"}"#);
        let payload_str = format!(
            r#"{{"iss":"https://accounts.google.com","sub":"10987654321","nonce":"{nonce_b64}","exp":2500000}}"#
        );
        let pay_b64 = base64url_encode(payload_str.as_bytes());
        let signing_input = format!("{hdr_b64}.{pay_b64}");

        let (n_be, e_be, sig_be) =
            test_only_rs256_mersenne_3482_keypair_and_sign(signing_input.as_bytes());
        let jwks_json = format!(
            r#"{{"keys":[{{"kty":"RSA","use":"sig","kid":"goog-rs256-1","n":"{}","e":"{}"}}]}}"#,
            base64url_encode(&n_be),
            base64url_encode(&e_be)
        );

        let mut jwks = OfflineJwksKeyring::new();
        assert_eq!(
            jwks.load_jwks_json("https://accounts.google.com", &jwks_json)
                .unwrap(),
            1
        );

        let id_token = format!("{signing_input}.{}", base64url_encode(&sig_be));
        let att =
            OpenPubkeyAttestation::from_oidc_id_token(id_token, &device_kp, "PQH-DSA", cic_salt);
        let verified = verify_openpubkey_attestation(
            &att,
            &jwks,
            "https://accounts.google.com",
            2_000_000,
            &[0x19u8; 32],
            None,
        )
        .unwrap();
        assert_eq!(verified.issuer, "https://accounts.google.com");

        // Tampered RS256 payload must be rejected!
        let bad_pay = base64url_encode(
            format!(
                r#"{{"iss":"https://accounts.google.com","sub":"attacker","nonce":"{nonce_b64}","exp":2500000}}"#
            )
            .as_bytes(),
        );
        let bad_tok = format!("{hdr_b64}.{bad_pay}.{}", base64url_encode(&sig_be));
        let bad_att =
            OpenPubkeyAttestation::from_oidc_id_token(bad_tok, &device_kp, "PQH-DSA", cic_salt);
        assert_eq!(
            verify_openpubkey_attestation(
                &bad_att,
                &jwks,
                "https://accounts.google.com",
                2_000_000,
                &[0x19u8; 32],
                None,
            ),
            Err(MeshAuthError::InvalidJwtSignature)
        );
    }

    #[test]
    fn loopback_pkce_listener_accepts_valid_redirect_and_rejects_bad_state() {
        let listener = LoopbackPkceListener::bind().unwrap();
        let port = listener.port();
        assert!(port > 0);
        assert_eq!(
            listener.redirect_uri(),
            format!("http://127.0.0.1:{port}/callback")
        );

        let client = thread::spawn(move || {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream
                .write_all(
                    b"GET /callback?code=auth_code_xyz%2B123&state=csrf_state_token_99 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                )
                .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).unwrap();
            resp
        });

        let code = listener
            .accept_callback("csrf_state_token_99", Duration::from_secs(5))
            .unwrap();
        assert_eq!(code, "auth_code_xyz+123");
        let html_resp = client.join().unwrap();
        assert!(html_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(html_resp.contains("window.close()"));

        // State mismatch returns HTTP 400 and StateMismatch error
        let listener2 = LoopbackPkceListener::bind().unwrap();
        let port2 = listener2.port();
        let bad_client = thread::spawn(move || {
            let mut stream = TcpStream::connect(("127.0.0.1", port2)).unwrap();
            stream
                .write_all(
                    b"GET /callback?code=stolen_code&state=wrong_state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                )
                .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).unwrap();
            resp
        });
        let err = listener2
            .accept_callback("expected_state", Duration::from_secs(5))
            .unwrap_err();
        assert!(matches!(err, LoopbackPkceError::StateMismatch));
        let err_html = bad_client.join().unwrap();
        assert!(err_html.starts_with("HTTP/1.1 400 Bad Request"));
    }

    #[test]
    fn jwt_parser_rejects_alg_none() {
        let hdr = base64url_encode(br#"{"alg":"none"}"#);
        let pay = base64url_encode(br#"{"iss":"x","sub":"y","nonce":"z","exp":99}"#);
        let tok = format!("{hdr}.{pay}.AAAA");
        assert_eq!(parse_jwt(&tok), Err(MeshAuthError::ForbiddenJwtAlgorithm));
    }
}
