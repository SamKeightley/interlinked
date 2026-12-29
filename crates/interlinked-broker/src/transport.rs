//! `#![forbid(unsafe_code)]` Broker HTTPS Streaming Transport & OS-Sealed Vault Persistence (`Track A.2`).
//!
//! Bridges `interlinked-broker`'s pure-Rust SSE normalizer and [`CredentialVault`] to the
//! quarantined OS HAL (`interlinked_sandbox::os_https` and `interlinked_sandbox::os_vault`),
//! while providing deterministic in-memory mock implementations for unit testing.
//!
//! Invariant `IDB-01`: Vault persistence uses a compact binary TLV record sealed via OS DPAPI /
//! Keychain — **never** serializing [`SecretToken`]s into `JsonValue`, `drongo-cas`, or Git notes.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use interlinked_sandbox::os_https::{
    DEFAULT_HTTPS_CONNECT_TIMEOUT_MS, DEFAULT_HTTPS_STALL_TIMEOUT_MS, OsHttpsRequest,
    send_https_streaming,
};
use interlinked_sandbox::os_vault::{load_sealed_vault_blob, save_sealed_vault_blob};

use crate::BrokerError;
use crate::sse::{NormalizedStreamEvent, ProviderSsePipeline, ProviderWireFormat};
use crate::vault::{CredentialKind, CredentialVault, SecretToken, zeroize_secret_slice};

/// Outbound provider HTTPS streaming request.
#[derive(Debug, Clone)]
pub struct HttpsRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub connect_timeout_ms: u32,
    pub stall_timeout_ms: u32,
}

impl HttpsRequest {
    /// Creates a `POST` request with default 30s connect and 90s stall timeouts.
    #[must_use]
    pub fn post_json(url: impl Into<String>, headers: Vec<(String, String)>, body: String) -> Self {
        Self {
            method: "POST".to_string(),
            url: url.into(),
            headers,
            body: body.into_bytes(),
            connect_timeout_ms: DEFAULT_HTTPS_CONNECT_TIMEOUT_MS,
            stall_timeout_ms: DEFAULT_HTTPS_STALL_TIMEOUT_MS,
        }
    }
}

/// Upstream HTTP status code and headers received prior to streaming SSE body chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsResponseHead {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
}

/// Safe streaming HTTPS client boundary (`#![forbid(unsafe_code)]`).
pub trait HttpsStreamTransport {
    /// Transmits `req` and streams raw response body chunks into `on_chunk`.
    fn stream_request(
        &mut self,
        req: &HttpsRequest,
        on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), BrokerError>,
    ) -> Result<HttpsResponseHead, BrokerError>;
}

/// Production OS-native HTTPS transport delegating to `interlinked_sandbox::os_https`
/// (WinHTTP on Windows, `curl` streaming on macOS/Linux).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsHttpsTransport;

impl HttpsStreamTransport for OsHttpsTransport {
    fn stream_request(
        &mut self,
        req: &HttpsRequest,
        on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), BrokerError>,
    ) -> Result<HttpsResponseHead, BrokerError> {
        let os_req = OsHttpsRequest {
            method: req.method.clone(),
            url: req.url.clone(),
            headers: req.headers.clone(),
            body: req.body.clone(),
            connect_timeout_ms: req.connect_timeout_ms,
            stall_timeout_ms: req.stall_timeout_ms,
        };
        let mut callback_err: Option<BrokerError> = None;
        let meta = send_https_streaming(&os_req, |chunk| {
            if let Err(err) = on_chunk(chunk) {
                callback_err = Some(err);
                return Err(interlinked_core::CoreError::Io(std::io::Error::other(
                    "broker stream callback aborted",
                )));
            }
            Ok(())
        })
        .map_err(|err| {
            callback_err
                .take()
                .unwrap_or_else(|| BrokerError::TransportIo(err.to_string()))
        })?;

        Ok(HttpsResponseHead {
            status_code: meta.status_code,
            headers: meta.headers,
        })
    }
}

/// Pre-programmed response item for deterministic [`MockHttpsTransport`] tests.
#[derive(Debug, Clone)]
pub struct MockHttpsExchange {
    pub head: HttpsResponseHead,
    pub chunks: Vec<Vec<u8>>,
}

/// Deterministic Sans-I/O mock HTTPS transport recording outbound requests and replaying scripted chunks.
#[derive(Debug, Default)]
pub struct MockHttpsTransport {
    pub recorded_requests: Vec<HttpsRequest>,
    pub scripted_responses: VecDeque<MockHttpsExchange>,
}

impl MockHttpsTransport {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue_response(
        &mut self,
        status_code: u16,
        headers: Vec<(String, String)>,
        chunks: Vec<Vec<u8>>,
    ) {
        self.scripted_responses.push_back(MockHttpsExchange {
            head: HttpsResponseHead {
                status_code,
                headers,
            },
            chunks,
        });
    }
}

impl HttpsStreamTransport for MockHttpsTransport {
    fn stream_request(
        &mut self,
        req: &HttpsRequest,
        on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), BrokerError>,
    ) -> Result<HttpsResponseHead, BrokerError> {
        self.recorded_requests.push(req.clone());
        let Some(exchange) = self.scripted_responses.pop_front() else {
            return Err(BrokerError::TransportIo(
                "MockHttpsTransport queue exhausted".to_string(),
            ));
        };
        for chunk in &exchange.chunks {
            on_chunk(chunk)?;
        }
        Ok(exchange.head)
    }
}

/// Executes a single streaming SSE request over `transport`, decoding byte-ring frames into
/// [`NormalizedStreamEvent`]s when HTTP status is `2xx`, or returning the raw error body otherwise.
pub fn execute_sse_request(
    transport: &mut dyn HttpsStreamTransport,
    req: &HttpsRequest,
    wire_format: ProviderWireFormat,
) -> Result<
    (
        HttpsResponseHead,
        Result<Vec<NormalizedStreamEvent>, String>,
    ),
    BrokerError,
> {
    let mut raw_chunks: Vec<Vec<u8>> = Vec::new();
    let head = transport.stream_request(req, &mut |chunk| {
        raw_chunks.push(chunk.to_vec());
        Ok(())
    })?;

    if !(200..300).contains(&head.status_code) {
        let mut flat = Vec::new();
        for c in raw_chunks {
            flat.extend_from_slice(&c);
        }
        let body_text = String::from_utf8_lossy(&flat).to_string();
        return Ok((head, Err(body_text)));
    }

    let mut pipeline = ProviderSsePipeline::new(wire_format);
    let mut events = Vec::new();
    for chunk in &raw_chunks {
        let drained = pipeline.push_bytes(chunk)?;
        events.extend(drained);
    }
    let tail = pipeline.finish_eof()?;
    events.extend(tail);
    Ok((head, Ok(events)))
}

// ============================================================================
// OS-Sealed Binary TLV Persistence for `CredentialVault` (`IDB-01` Compliant)
// ============================================================================

const TLV_VERSION: u8 = 1;

/// Safe OS-sealed storage backend interface for [`CredentialVault`].
pub trait VaultStorageBackend {
    fn save_vault(&self, vault: &CredentialVault) -> Result<(), BrokerError>;
    fn load_vault(&self) -> Result<CredentialVault, BrokerError>;
}

/// Persists [`CredentialVault`] to an OS-sealed DPAPI / `0600` Keychain file (`~/.interlinked/vault.dpapi`).
#[derive(Debug, Clone)]
pub struct OsSealedVaultBackend {
    path: PathBuf,
    scope: String,
}

impl OsSealedVaultBackend {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, scope: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            scope: scope.into(),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl VaultStorageBackend for OsSealedVaultBackend {
    fn save_vault(&self, vault: &CredentialVault) -> Result<(), BrokerError> {
        let mut raw_tlv = encode_vault_tlv(vault)?;
        let res = save_sealed_vault_blob(&self.path, &self.scope, &raw_tlv)
            .map_err(|err| BrokerError::TransportIo(err.to_string()));
        zeroize_secret_slice(&mut raw_tlv);
        res
    }

    fn load_vault(&self) -> Result<CredentialVault, BrokerError> {
        if !self.path.exists() {
            return Ok(CredentialVault::new());
        }
        let mut raw_tlv = load_sealed_vault_blob(&self.path, &self.scope)
            .map_err(|err| BrokerError::TransportIo(err.to_string()))?;
        let res = decode_vault_tlv(&raw_tlv);
        zeroize_secret_slice(&mut raw_tlv);
        res
    }
}

fn encode_vault_tlv(vault: &CredentialVault) -> Result<Vec<u8>, BrokerError> {
    let entries = vault.entries_ordered();
    let count = u32::try_from(entries.len())
        .map_err(|_| BrokerError::InvalidCredential("vault entry count overflow".to_string()))?;
    let mut buf = Vec::new();
    buf.push(TLV_VERSION);
    buf.extend_from_slice(&count.to_le_bytes());

    for entry in entries {
        put_lp_bytes(&mut buf, entry.credential_id.as_bytes())?;
        put_lp_bytes(&mut buf, entry.provider_id.as_bytes())?;
        put_lp_bytes(&mut buf, entry.account_id.as_bytes())?;
        match entry.kind {
            CredentialKind::ByokApiKey => {
                buf.push(1);
                buf.extend_from_slice(&0u64.to_le_bytes());
            }
            CredentialKind::OAuthPkce { expires_at_ms } => {
                buf.push(2);
                buf.extend_from_slice(&expires_at_ms.unwrap_or(0).to_le_bytes());
            }
            CredentialKind::LocalHarness => {
                buf.push(3);
                buf.extend_from_slice(&0u64.to_le_bytes());
            }
        }
        let mut err_opt: Option<BrokerError> = None;
        entry.token().with_exposed_bytes(|secret_bytes| {
            if let Err(e) = put_lp_bytes(&mut buf, secret_bytes) {
                err_opt = Some(e);
            }
        });
        if let Some(e) = err_opt {
            zeroize_secret_slice(&mut buf);
            return Err(e);
        }
    }
    Ok(buf)
}

fn decode_vault_tlv(buf: &[u8]) -> Result<CredentialVault, BrokerError> {
    let mut pos = 0usize;
    let ver = *buf
        .get(pos)
        .ok_or_else(|| BrokerError::InvalidCredential("empty vault TLV".to_string()))?;
    if ver != TLV_VERSION {
        return Err(BrokerError::InvalidCredential(format!(
            "unsupported vault TLV version {ver}"
        )));
    }
    pos += 1;
    let count = take_u32(buf, &mut pos)?;
    let mut vault = CredentialVault::new();
    for _ in 0..count {
        let cred_id = take_lp_string(buf, &mut pos)?;
        let provider_id = take_lp_string(buf, &mut pos)?;
        let account_id = take_lp_string(buf, &mut pos)?;
        let kind_tag = *buf.get(pos).ok_or_else(|| {
            BrokerError::InvalidCredential("truncated vault kind tag".to_string())
        })?;
        pos += 1;
        let exp_raw = take_u64(buf, &mut pos)?;
        let kind = match kind_tag {
            1 => CredentialKind::ByokApiKey,
            2 => CredentialKind::OAuthPkce {
                expires_at_ms: (exp_raw > 0).then_some(exp_raw),
            },
            3 => CredentialKind::LocalHarness,
            other => {
                return Err(BrokerError::InvalidCredential(format!(
                    "unknown vault credential kind tag {other}"
                )));
            }
        };
        let secret_slice = take_lp_slice(buf, &mut pos)?;
        let token = SecretToken::from_bytes(secret_slice)?;
        vault.insert(cred_id, provider_id, account_id, kind, token);
    }
    Ok(vault)
}

fn put_lp_bytes(out: &mut Vec<u8>, data: &[u8]) -> Result<(), BrokerError> {
    let len = u32::try_from(data.len())
        .map_err(|_| BrokerError::InvalidCredential("vault field length overflow".to_string()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn take_u32(buf: &[u8], pos: &mut usize) -> Result<u32, BrokerError> {
    let slice = buf
        .get(*pos..*pos + 4)
        .ok_or_else(|| BrokerError::InvalidCredential("truncated vault u32".to_string()))?;
    *pos += 4;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(slice);
    Ok(u32::from_le_bytes(arr))
}

fn take_u64(buf: &[u8], pos: &mut usize) -> Result<u64, BrokerError> {
    let slice = buf
        .get(*pos..*pos + 8)
        .ok_or_else(|| BrokerError::InvalidCredential("truncated vault u64".to_string()))?;
    *pos += 8;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    Ok(u64::from_le_bytes(arr))
}

fn take_lp_slice<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], BrokerError> {
    let len = take_u32(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| BrokerError::InvalidCredential("vault slice overflow".to_string()))?;
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| BrokerError::InvalidCredential("truncated vault field".to_string()))?;
    *pos = end;
    Ok(slice)
}

fn take_lp_string(buf: &[u8], pos: &mut usize) -> Result<String, BrokerError> {
    let bytes = take_lp_slice(buf, pos)?;
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|e| BrokerError::InvalidCredential(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_sealed_vault_backend_roundtrips_without_json_serialization() {
        let path = std::env::temp_dir().join(format!(
            "interlinked-broker-vault-{}.dpapi",
            std::process::id()
        ));
        let backend = OsSealedVaultBackend::new(&path, "broker.vault.test");

        let mut vault = CredentialVault::new();
        let raw_tok = format!("oauth_token_{}", "dpapi_roundtrip_778899");
        vault.insert(
            "anthropic-primary",
            "anthropic",
            "team-1",
            CredentialKind::OAuthPkce {
                expires_at_ms: Some(9_000_000),
            },
            SecretToken::from_secret_str(&raw_tok).unwrap(),
        );
        backend.save_vault(&vault).unwrap();

        // Raw file on disk must never contain the plaintext token
        let on_disk = std::fs::read(&path).unwrap();
        assert!(
            !on_disk
                .windows(raw_tok.len())
                .any(|w| w == raw_tok.as_bytes())
        );

        let loaded = backend.load_vault().unwrap();
        let _ = std::fs::remove_file(&path);
        let entry = loaded.get("anthropic-primary").unwrap();
        assert_eq!(entry.provider_id, "anthropic");
        assert!(entry.is_valid_at(8_000_000));
        assert!(
            entry
                .token()
                .ct_eq(&SecretToken::from_secret_str(&raw_tok).unwrap())
        );
    }

    #[test]
    fn execute_sse_request_decodes_mock_stream_events() {
        let mut mock = MockHttpsTransport::new();
        mock.enqueue_response(
            200,
            vec![("content-type".to_string(), "text/event-stream".to_string())],
            vec![
                b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"Hi \"}}\n\n".to_vec(),
                b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"there\"}}\n\n".to_vec(),
                b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_vec(),
            ],
        );
        let req = HttpsRequest::post_json(
            "https://api.anthropic.com/v1/messages",
            Vec::new(),
            "{}".to_string(),
        );
        let (head, outcome) =
            execute_sse_request(&mut mock, &req, ProviderWireFormat::AnthropicMessages).unwrap();
        assert_eq!(head.status_code, 200);
        let events = outcome.unwrap();
        assert!(events.contains(&NormalizedStreamEvent::TextDelta("Hi ".to_string())));
        assert!(events.contains(&NormalizedStreamEvent::TextDelta("there".to_string())));
        assert!(events.contains(&NormalizedStreamEvent::MessageStop));
    }
}
