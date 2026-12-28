//! Zero-dependency HTTP/1.1 MCP Streamable HTTP transport (`2025-06-18` / `2025-03-26`).
//!
//! Designed for Google Gemini Custom MCP Connectors, Cloud Run / serverless
//! cloud agents, and local loopback HTTP sessions with fail-closed Bearer
//! authentication, constant-time token verification, DNS-rebinding `Origin`
//! guards, bounded header/body budgets, and optional SSE framing.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use interlinked_core::CoreError;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::registry::Registry;
use interlinked_core::sha256::sha256_hex;

use crate::server::{
    DEFAULT_MCP_PROTOCOL_VERSION, handle_rpc_request, negotiate_protocol_version, rpc_error_value,
};

const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADER_COUNT: usize = 64;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_SESSIONS: usize = 256;

static SESSION_NONCE: AtomicU64 = AtomicU64::new(1);

/// Configuration for the read-only MCP Streamable HTTP server (`interlinked mcp --http`).
#[derive(Debug, Clone)]
pub struct HttpMcpConfig {
    /// Socket address to bind, e.g. `127.0.0.1:8787` or `0.0.0.0:8787`.
    pub bind_addr: String,
    /// MCP HTTP endpoint path (defaults to `"/mcp"`).
    pub endpoint: String,
    /// Bearer token required in `Authorization: Bearer <token>`.
    pub auth_token: Option<String>,
    /// Permit unauthenticated requests ONLY when bound strictly to loopback (`127.0.0.1` / `[::1]`).
    pub allow_unauthenticated_loopback: bool,
    /// Explicit CORS / DNS-rebinding `Origin` allowlist (e.g. `https://gemini.google.com` or `*`).
    pub allowed_origins: Vec<String>,
    /// Optional bounded request count before graceful shutdown (useful for tests & one-shot sessions).
    pub max_requests: Option<usize>,
}

impl Default for HttpMcpConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8787".to_string(),
            endpoint: "/mcp".to_string(),
            auth_token: None,
            allow_unauthenticated_loopback: false,
            allowed_origins: Vec::new(),
            max_requests: None,
        }
    }
}

/// Binds `cfg.bind_addr` and starts the synchronous MCP Streamable HTTP server loop.
pub fn serve_http(
    cfg: &HttpMcpConfig,
    repo_root: &Path,
    registry: &Registry,
) -> Result<(), CoreError> {
    let addr = cfg.bind_addr.trim();
    if addr.is_empty() {
        return Err(CoreError::MalformedConfig(
            "empty HTTP bind address".to_string(),
        ));
    }
    let listener = TcpListener::bind(addr)?;
    serve_http_listener(listener, cfg, repo_root, registry)
}

/// Runs the synchronous MCP Streamable HTTP server loop on an already-bound `TcpListener`.
pub fn serve_http_listener(
    listener: TcpListener,
    cfg: &HttpMcpConfig,
    repo_root: &Path,
    registry: &Registry,
) -> Result<(), CoreError> {
    let local_addr = listener.local_addr()?;
    let is_loopback = local_addr.ip().is_loopback();
    let expected_token = cfg
        .auth_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());

    if expected_token.is_none() {
        if !is_loopback {
            return Err(CoreError::MalformedConfig(
                "non-loopback HTTP MCP requires --auth-token or INTERLINKED_MCP_TOKEN".to_string(),
            ));
        }
        if !cfg.allow_unauthenticated_loopback {
            return Err(CoreError::MalformedConfig(
                "HTTP MCP requires --auth-token / INTERLINKED_MCP_TOKEN (or --no-auth on loopback)"
                    .to_string(),
            ));
        }
    }

    if cfg.max_requests == Some(0) {
        return Ok(());
    }

    let endpoint = normalize_endpoint(&cfg.endpoint);
    let mut sessions: VecDeque<String> = VecDeque::with_capacity(MAX_SESSIONS);
    let mut handled = 0usize;

    for incoming in listener.incoming() {
        if let Ok(mut stream) = incoming {
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            handle_connection(
                &mut stream,
                &endpoint,
                expected_token,
                &cfg.allowed_origins,
                repo_root,
                registry,
                &mut sessions,
            );
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Write);
        }

        handled = handled.saturating_add(1);
        if let Some(limit) = cfg.max_requests
            && handled >= limit
        {
            break;
        }
    }

    Ok(())
}

fn normalize_endpoint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "/mcp".to_string();
    }
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    if with_slash.len() > 1 && with_slash.ends_with('/') {
        with_slash.trim_end_matches('/').to_string()
    } else {
        with_slash
    }
}

struct ParsedRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum ReadRequestError {
    EmptyConnection,
    BadRequest(&'static str),
    HeadersTooLarge,
    PayloadTooLarge,
}

fn handle_connection(
    stream: &mut TcpStream,
    endpoint: &str,
    expected_token: Option<&str>,
    allowed_origins: &[String],
    repo_root: &Path,
    registry: &Registry,
    sessions: &mut VecDeque<String>,
) {
    let req = match read_http_request(stream) {
        Ok(r) => r,
        Err(ReadRequestError::EmptyConnection) => return,
        Err(ReadRequestError::BadRequest(msg)) => {
            let body = json_message_body("error", msg);
            let _ = write_http_response(
                stream,
                400,
                "Bad Request",
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            );
            return;
        }
        Err(ReadRequestError::HeadersTooLarge) => {
            let body =
                json_message_body("error", "request headers exceed 16 KiB / 64 header limit");
            let _ = write_http_response(
                stream,
                431,
                "Request Header Fields Too Large",
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            );
            return;
        }
        Err(ReadRequestError::PayloadTooLarge) => {
            let body = json_message_body("error", "payload exceeds 4 MiB limit");
            let _ = write_http_response(
                stream,
                413,
                "Payload Too Large",
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            );
            return;
        }
    };

    // Unauthenticated health probe for Cloud Run / load balancers
    if req.method == "GET" && req.path == "/healthz" {
        let mut health = BTreeMap::new();
        health.insert("ok".to_string(), JsonValue::Bool(true));
        health.insert(
            "service".to_string(),
            JsonValue::Str("interlinked-mcp".to_string()),
        );
        health.insert(
            "version".to_string(),
            JsonValue::Str(interlinked_core::VERSION.to_string()),
        );
        let body = JsonValue::Object(health).to_compact_string();
        let _ = write_http_response(
            stream,
            200,
            "OK",
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        );
        return;
    }

    if req.path != endpoint {
        let body = json_message_body("error", "not found");
        let _ = write_http_response(
            stream,
            404,
            "Not Found",
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        );
        return;
    }

    // DNS-rebinding & Origin check (when Origin header is present)
    let origin = get_header(&req.headers, "origin");
    if let Some(orig) = origin
        && !is_origin_allowed(orig, allowed_origins)
    {
        let body = json_message_body("error", "forbidden origin");
        let _ = write_http_response(
            stream,
            403,
            "Forbidden",
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        );
        return;
    }

    let cors_origin = resolve_cors_origin(origin, allowed_origins);

    // Unauthenticated CORS preflight on <endpoint>
    if req.method == "OPTIONS" {
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS"),
            (
                "Access-Control-Allow-Headers",
                "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
            ),
            (
                "Access-Control-Expose-Headers",
                "Mcp-Session-Id, MCP-Protocol-Version",
            ),
        ];
        if let Some(co) = cors_origin {
            hdrs.push(("Access-Control-Allow-Origin", co));
            hdrs.push(("Vary", "Origin"));
        }
        let _ = write_http_response(stream, 204, "No Content", &hdrs, b"");
        return;
    }

    // Constant-time Bearer token check (when configured)
    if let Some(expected) = expected_token {
        let auth_hdr = get_header(&req.headers, "authorization");
        if !verify_bearer_header(auth_hdr, expected) {
            let body = json_message_body("error", "unauthorized");
            let mut hdrs: Vec<(&str, &str)> = vec![
                ("Content-Type", "application/json"),
                ("WWW-Authenticate", "Bearer realm=\"interlinked-mcp\""),
            ];
            if let Some(co) = cors_origin {
                hdrs.push(("Access-Control-Allow-Origin", co));
                hdrs.push(("Vary", "Origin"));
            }
            let _ = write_http_response(stream, 401, "Unauthorized", &hdrs, body.as_bytes());
            return;
        }
    }

    match req.method.as_str() {
        "GET" => {
            let body = json_message_body(
                "error",
                "server-initiated SSE stream not required for stateless MCP endpoint",
            );
            let mut hdrs: Vec<(&str, &str)> = vec![
                ("Content-Type", "application/json"),
                ("Allow", "POST, DELETE, OPTIONS"),
            ];
            if let Some(co) = cors_origin {
                hdrs.push(("Access-Control-Allow-Origin", co));
                hdrs.push(("Vary", "Origin"));
            }
            let _ = write_http_response(stream, 405, "Method Not Allowed", &hdrs, body.as_bytes());
        }
        "DELETE" => {
            if let Some(sid) = get_header(&req.headers, "mcp-session-id") {
                let target_sid = sid.trim();
                sessions.retain(|existing| existing != target_sid);
            }
            let mut hdrs: Vec<(&str, &str)> = Vec::new();
            if let Some(co) = cors_origin {
                hdrs.push(("Access-Control-Allow-Origin", co));
                hdrs.push(("Vary", "Origin"));
            }
            let _ = write_http_response(stream, 204, "No Content", &hdrs, b"");
        }
        "POST" => {
            handle_post_mcp(stream, &req, cors_origin, repo_root, registry, sessions);
        }
        _ => {
            let body = json_message_body("error", "method not allowed");
            let _ = write_http_response(
                stream,
                405,
                "Method Not Allowed",
                &[
                    ("Content-Type", "application/json"),
                    ("Allow", "POST, DELETE, OPTIONS"),
                ],
                body.as_bytes(),
            );
        }
    }
}

fn handle_post_mcp(
    stream: &mut TcpStream,
    req: &ParsedRequest,
    cors_origin: Option<&str>,
    repo_root: &Path,
    registry: &Registry,
    sessions: &mut VecDeque<String>,
) {
    let Ok(body_text) = std::str::from_utf8(&req.body) else {
        let err = rpc_error_value(JsonValue::Null, -32700, "Parse error: invalid UTF-8 body");
        let payload = err.to_compact_string();
        let _ = write_http_response(
            stream,
            400,
            "Bad Request",
            &[("Content-Type", "application/json")],
            payload.as_bytes(),
        );
        return;
    };

    let parsed = match parse_json(body_text) {
        Ok(val) => val,
        Err(err) => {
            let rpc_err = rpc_error_value(JsonValue::Null, -32700, &format!("Parse error: {err}"));
            let payload = rpc_err.to_compact_string();
            let _ = write_http_response(
                stream,
                400,
                "Bad Request",
                &[("Content-Type", "application/json")],
                payload.as_bytes(),
            );
            return;
        }
    };

    let mut minted_session: Option<String> = None;
    let mut negotiated_proto: Option<&'static str> = None;

    let response_value: Option<JsonValue> = match &parsed {
        JsonValue::Object(_) => {
            if parsed.get("method").and_then(JsonValue::as_str) == Some("initialize") {
                let req_ver = parsed
                    .get("params")
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(JsonValue::as_str);
                negotiated_proto = Some(negotiate_protocol_version(req_ver));
                let sid = mint_session_id();
                if sessions.len() >= MAX_SESSIONS {
                    sessions.pop_front();
                }
                sessions.push_back(sid.clone());
                minted_session = Some(sid);
            }
            handle_rpc_request(&parsed, repo_root, registry)
        }
        JsonValue::Array(items) => {
            if items.is_empty() {
                let err = rpc_error_value(
                    JsonValue::Null,
                    -32600,
                    "Invalid Request: empty batch array",
                );
                let payload = err.to_compact_string();
                let _ = write_http_response(
                    stream,
                    400,
                    "Bad Request",
                    &[("Content-Type", "application/json")],
                    payload.as_bytes(),
                );
                return;
            }
            let mut out = Vec::new();
            for item in items {
                if !matches!(item, JsonValue::Object(_)) {
                    out.push(rpc_error_value(
                        JsonValue::Null,
                        -32600,
                        "Invalid Request: batch entry must be an object",
                    ));
                    continue;
                }
                if item.get("method").and_then(JsonValue::as_str) == Some("initialize") {
                    let req_ver = item
                        .get("params")
                        .and_then(|p| p.get("protocolVersion"))
                        .and_then(JsonValue::as_str);
                    negotiated_proto = Some(negotiate_protocol_version(req_ver));
                    let sid = mint_session_id();
                    if sessions.len() >= MAX_SESSIONS {
                        sessions.pop_front();
                    }
                    sessions.push_back(sid.clone());
                    minted_session = Some(sid);
                }
                if let Some(resp) = handle_rpc_request(item, repo_root, registry) {
                    out.push(resp);
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(JsonValue::Array(out))
            }
        }
        _ => {
            let err = rpc_error_value(
                JsonValue::Null,
                -32600,
                "Invalid Request: expected JSON-RPC object or batch array",
            );
            let payload = err.to_compact_string();
            let _ = write_http_response(
                stream,
                400,
                "Bad Request",
                &[("Content-Type", "application/json")],
                payload.as_bytes(),
            );
            return;
        }
    };

    let mut base_hdrs: Vec<(&str, &str)> = vec![(
        "Access-Control-Expose-Headers",
        "Mcp-Session-Id, MCP-Protocol-Version",
    )];
    if let Some(co) = cors_origin {
        base_hdrs.push(("Access-Control-Allow-Origin", co));
        base_hdrs.push(("Vary", "Origin"));
    }

    let Some(resp_json) = response_value else {
        // Notification(s) / client response -> 202 Accepted with empty body
        let _ = write_http_response(stream, 202, "Accepted", &base_hdrs, b"");
        return;
    };

    let proto_hdr = negotiated_proto.unwrap_or_else(|| {
        get_header(&req.headers, "mcp-protocol-version")
            .map(|v| negotiate_protocol_version(Some(v.trim())))
            .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION)
    });
    base_hdrs.push(("MCP-Protocol-Version", proto_hdr));
    if let Some(ref sid) = minted_session {
        base_hdrs.push(("Mcp-Session-Id", sid.as_str()));
    }

    let accept = get_header(&req.headers, "accept").unwrap_or("");
    if prefers_sse_only(accept) {
        base_hdrs.push(("Content-Type", "text/event-stream"));
        base_hdrs.push(("Cache-Control", "no-cache"));
        let sse_body = format!(
            "event: message\ndata: {}\n\n",
            resp_json.to_compact_string()
        );
        let _ = write_http_response(stream, 200, "OK", &base_hdrs, sse_body.as_bytes());
    } else {
        base_hdrs.push(("Content-Type", "application/json"));
        let json_body = resp_json.to_compact_string();
        let _ = write_http_response(stream, 200, "OK", &base_hdrs, json_body.as_bytes());
    }
}

fn prefers_sse_only(accept: &str) -> bool {
    let lower = accept.to_ascii_lowercase();
    lower.contains("text/event-stream")
        && !lower.contains("application/json")
        && !lower.contains("*/*")
}

fn mint_session_id() -> String {
    let seq = SESSION_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let seed = format!("interlinked-mcp-session:{pid}:{nanos}:{seq}");
    let digest = sha256_hex(seed.as_bytes());
    digest.get(..32).unwrap_or(&digest).to_string()
}

fn constant_time_eq_64(a: &[u8; 64], b: &[u8; 64]) -> bool {
    let a = std::hint::black_box(a);
    let b = std::hint::black_box(b);
    let mut diff: u8 = 0;
    for i in 0..64 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

fn sha256_hex_64(input: &[u8]) -> [u8; 64] {
    let hex = sha256_hex(input);
    let mut out = [0u8; 64];
    for (dst, src) in out.iter_mut().zip(hex.as_bytes().iter()) {
        *dst = *src;
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = sha256_hex_64(a);
    let db = sha256_hex_64(b);
    constant_time_eq_64(&da, &db)
}

fn verify_bearer_header(header_val: Option<&str>, expected_token: &str) -> bool {
    let (valid_scheme, candidate) = match header_val {
        Some(raw) => {
            let trimmed = raw.trim();
            match trimmed.split_once(char::is_whitespace) {
                Some((scheme, rest)) if scheme.eq_ignore_ascii_case("Bearer") => {
                    let cand = rest.trim();
                    (!cand.is_empty(), cand)
                }
                _ => (false, ""),
            }
        }
        None => (false, ""),
    };
    let hashes_match = constant_time_eq(candidate.as_bytes(), expected_token.as_bytes());
    std::hint::black_box(valid_scheme) && hashes_match
}

fn has_http_ctl(s: &str) -> bool {
    s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
}

fn is_origin_allowed(origin: &str, allowed_origins: &[String]) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty()
        || has_http_ctl(trimmed)
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    if allowed_origins
        .iter()
        .any(|o| o.trim() == "*" || o.trim().eq_ignore_ascii_case(trimmed))
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "https://gemini.google.com" || lower == "https://aistudio.google.com" {
        return true;
    }
    for loopback_prefix in ["http://localhost", "http://127.0.0.1", "http://[::1]"] {
        if let Some(rest) = lower.strip_prefix(loopback_prefix) {
            if rest.is_empty() {
                return true;
            }
            if let Some(port_str) = rest.strip_prefix(':')
                && !port_str.is_empty()
                && port_str.bytes().all(|b| b.is_ascii_digit())
                && port_str.parse::<u16>().is_ok()
            {
                return true;
            }
        }
    }
    false
}

fn resolve_cors_origin<'a>(origin: Option<&'a str>, allowed_origins: &[String]) -> Option<&'a str> {
    if let Some(orig) = origin {
        if is_origin_allowed(orig, allowed_origins) {
            return Some(orig.trim());
        }
        return None;
    }
    if allowed_origins.iter().any(|o| o.trim() == "*") {
        return Some("*");
    }
    None
}

fn get_header<'a>(headers: &'a [(String, String)], lower_name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find_map(|(k, v)| (k == lower_name).then_some(v.as_str()))
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedRequest, ReadRequestError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let (hdr_end, body_start) = loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    return Err(ReadRequestError::EmptyConnection);
                }
                return Err(ReadRequestError::BadRequest(
                    "unexpected EOF in HTTP headers",
                ));
            }
            Ok(n) => n,
            Err(_) => {
                if buf.is_empty() {
                    return Err(ReadRequestError::EmptyConnection);
                }
                return Err(ReadRequestError::BadRequest("socket read failure"));
            }
        };
        if let Some(slice) = chunk.get(..n) {
            buf.extend_from_slice(slice);
        }
        if let Some((he, bs)) = find_header_terminator(&buf) {
            if he > MAX_HEADER_BYTES {
                return Err(ReadRequestError::HeadersTooLarge);
            }
            break (he, bs);
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(ReadRequestError::HeadersTooLarge);
        }
    };

    let hdr_bytes = buf
        .get(..hdr_end)
        .ok_or(ReadRequestError::BadRequest("malformed header bounds"))?;
    let hdr_text = std::str::from_utf8(hdr_bytes)
        .map_err(|_| ReadRequestError::BadRequest("non-UTF-8 HTTP headers"))?;

    let mut lines = hdr_text.lines();
    let req_line = lines
        .next()
        .ok_or(ReadRequestError::BadRequest("missing request line"))?
        .trim_end_matches('\r');
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP method"))?
        .to_ascii_uppercase();
    let raw_target = req_parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP target"))?;
    let version = req_parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP version"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(ReadRequestError::BadRequest("unsupported HTTP version"));
    }

    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for raw_hdr in lines {
        let trimmed = raw_hdr.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(ReadRequestError::HeadersTooLarge);
        }
        let Some((name, val)) = trimmed.split_once(':') else {
            return Err(ReadRequestError::BadRequest("malformed HTTP header"));
        };
        if has_http_ctl(name) || has_http_ctl(val) {
            return Err(ReadRequestError::BadRequest(
                "control character in HTTP header",
            ));
        }
        let key = name.trim().to_ascii_lowercase();
        if key.is_empty() || key.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(ReadRequestError::BadRequest("invalid HTTP header name"));
        }
        let value = val.trim().to_string();
        if key == "content-length" {
            let parsed = value
                .parse::<usize>()
                .map_err(|_| ReadRequestError::BadRequest("invalid Content-Length"))?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(ReadRequestError::BadRequest(
                    "conflicting Content-Length headers",
                ));
            }
            content_length = Some(parsed);
        } else if key == "transfer-encoding" {
            if value.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else {
                return Err(ReadRequestError::BadRequest(
                    "unsupported Transfer-Encoding",
                ));
            }
        }
        headers.push((key, value));
    }

    // RFC 9112 §6.3: reject messages containing both Transfer-Encoding and Content-Length
    if is_chunked && content_length.is_some() {
        return Err(ReadRequestError::BadRequest(
            "ambiguous Content-Length with Transfer-Encoding",
        ));
    }

    let mut leftover = buf.get(body_start..).unwrap_or(&[]).to_vec();

    let body = if is_chunked {
        read_chunked_body(stream, &mut leftover)?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(ReadRequestError::PayloadTooLarge);
        }
        let mut out = Vec::with_capacity(len);
        let take_initial = leftover.len().min(len);
        if let Some(initial) = leftover.get(..take_initial) {
            out.extend_from_slice(initial);
        }
        while out.len() < len {
            let want = (len - out.len()).min(chunk.len());
            let Some(dst) = chunk.get_mut(..want) else {
                break;
            };
            let n = stream
                .read(dst)
                .map_err(|_| ReadRequestError::BadRequest("truncated request body"))?;
            if n == 0 {
                return Err(ReadRequestError::BadRequest("unexpected EOF in body"));
            }
            if let Some(read_slice) = dst.get(..n) {
                out.extend_from_slice(read_slice);
            }
        }
        out
    } else {
        Vec::new()
    };

    Ok(ParsedRequest {
        method,
        path,
        headers,
        body,
    })
}

fn read_chunked_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>, ReadRequestError> {
    let mut decoded = Vec::new();
    let mut scratch = [0u8; 4096];
    let mut cursor = 0usize;

    loop {
        let line_end = loop {
            if let Some(rel) = buf
                .get(cursor..)
                .and_then(|s| s.windows(2).position(|w| w == b"\r\n"))
            {
                break cursor + rel;
            }
            if buf.len().saturating_sub(cursor) > 1024 {
                return Err(ReadRequestError::BadRequest("oversized chunk size line"));
            }
            let n = stream
                .read(&mut scratch)
                .map_err(|_| ReadRequestError::BadRequest("chunked read error"))?;
            if n == 0 {
                return Err(ReadRequestError::BadRequest(
                    "unexpected EOF in chunked body",
                ));
            }
            if let Some(s) = scratch.get(..n) {
                buf.extend_from_slice(s);
            }
        };

        let size_bytes = buf
            .get(cursor..line_end)
            .ok_or(ReadRequestError::BadRequest("bad chunk bounds"))?;
        let size_str = std::str::from_utf8(size_bytes)
            .map_err(|_| ReadRequestError::BadRequest("non-UTF-8 chunk size"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(size_str, 16)
            .map_err(|_| ReadRequestError::BadRequest("invalid hex chunk size"))?;

        cursor = line_end + 2;
        if chunk_size == 0 {
            break;
        }
        if decoded.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err(ReadRequestError::PayloadTooLarge);
        }

        let needed_end = cursor.saturating_add(chunk_size).saturating_add(2);
        while buf.len() < needed_end {
            let n = stream
                .read(&mut scratch)
                .map_err(|_| ReadRequestError::BadRequest("chunked payload read error"))?;
            if n == 0 {
                return Err(ReadRequestError::BadRequest("truncated chunk payload"));
            }
            if let Some(s) = scratch.get(..n) {
                buf.extend_from_slice(s);
            }
        }

        let payload = buf
            .get(cursor..cursor + chunk_size)
            .ok_or(ReadRequestError::BadRequest("chunk slice out of bounds"))?;
        decoded.extend_from_slice(payload);
        if buf.get(cursor + chunk_size..needed_end) != Some(b"\r\n") {
            return Err(ReadRequestError::BadRequest("missing CRLF after chunk"));
        }
        cursor = needed_end;
    }

    Ok(decoded)
}

fn find_header_terminator(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if buf.get(i..i + 4) == Some(b"\r\n\r\n") {
            return Some((i, i + 4));
        }
        if buf.get(i..i + 2) == Some(b"\n\n") {
            return Some((i, i + 2));
        }
    }
    None
}

fn json_message_body(key: &str, msg: &str) -> String {
    let mut m = BTreeMap::new();
    m.insert(key.to_string(), JsonValue::Str(msg.to_string()));
    JsonValue::Object(m).to_compact_string()
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    for &(k, v) in headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    head.push_str("Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::thread;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-mcp-http-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn test_registry() -> Registry {
        Registry::with_live_root(PathBuf::from("/nonexistent-interlinked-http-test-registry"))
    }

    struct RawHttpResponse {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    }

    impl RawHttpResponse {
        fn header(&self, lower_name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find_map(|(k, v)| (k == lower_name).then_some(v.as_str()))
        }
    }

    fn send_raw_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> RawHttpResponse {
        let mut stream = TcpStream::connect(addr).expect("connect to loopback listener");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let mut raw_req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
        for &(k, v) in headers {
            raw_req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty()
            && !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        {
            raw_req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        raw_req.push_str("\r\n");
        raw_req.push_str(body);

        stream.write_all(raw_req.as_bytes()).unwrap();
        stream.flush().unwrap();

        let mut resp_bytes = Vec::new();
        stream.read_to_end(&mut resp_bytes).unwrap();
        let resp_str = String::from_utf8(resp_bytes).unwrap();
        let (head_part, body_part) = resp_str
            .split_once("\r\n\r\n")
            .expect("HTTP response separator");

        let mut lines = head_part.lines();
        let status_line = lines.next().unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();

        let mut parsed_headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                parsed_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }

        RawHttpResponse {
            status,
            headers: parsed_headers,
            body: body_part.to_string(),
        }
    }

    #[test]
    fn fail_closed_rejects_unauthenticated_non_loopback_and_default_loopback() {
        let dir = TempDir::new("fail-closed");
        let reg = test_registry();

        // Non-loopback (0.0.0.0) without token MUST fail closed even if allow_unauthenticated_loopback is true
        let non_loopback = TcpListener::bind("0.0.0.0:0").unwrap();
        let cfg_non_loop = HttpMcpConfig {
            auth_token: None,
            allow_unauthenticated_loopback: true,
            ..HttpMcpConfig::default()
        };
        let err = serve_http_listener(non_loopback, &cfg_non_loop, dir.path(), &reg).unwrap_err();
        assert!(matches!(err, CoreError::MalformedConfig(_)));
        assert!(err.to_string().contains("non-loopback"));

        // Loopback (127.0.0.1) without token AND without allow_unauthenticated_loopback MUST fail closed
        let loopback = TcpListener::bind("127.0.0.1:0").unwrap();
        let cfg_loop_no_flag = HttpMcpConfig {
            auth_token: None,
            allow_unauthenticated_loopback: false,
            ..HttpMcpConfig::default()
        };
        let err2 = serve_http_listener(loopback, &cfg_loop_no_flag, dir.path(), &reg).unwrap_err();
        assert!(matches!(err2, CoreError::MalformedConfig(_)));
    }

    #[test]
    fn constant_time_bearer_and_origin_guards_unit_checks() {
        assert!(constant_time_eq(b"secret-token-1", b"secret-token-1"));
        assert!(!constant_time_eq(b"secret-token-1", b"secret-token-2"));
        assert!(!constant_time_eq(b"secret", b"secret\0"));
        assert!(verify_bearer_header(Some("Bearer tok_123"), "tok_123"));
        assert!(verify_bearer_header(Some("bearer   tok_123 "), "tok_123"));
        assert!(!verify_bearer_header(Some("Basic tok_123"), "tok_123"));
        assert!(!verify_bearer_header(None, "tok_123"));

        assert!(is_origin_allowed("https://gemini.google.com", &[]));
        assert!(is_origin_allowed("https://aistudio.google.com", &[]));
        assert!(is_origin_allowed("http://localhost:3000", &[]));
        assert!(is_origin_allowed("http://127.0.0.1:8787", &[]));
        assert!(is_origin_allowed("http://[::1]:8787", &[]));
        assert!(!is_origin_allowed("http://localhost.evil.example", &[]));
        assert!(!is_origin_allowed("https://evil.example", &[]));
        assert!(!is_origin_allowed(
            "https://evil.example\rX-Injected: 1",
            &["*".to_string()]
        ));
    }

    #[test]
    fn end_to_end_streamable_http_session_over_loopback_tcp() {
        let dir = TempDir::new("e2e");
        fs::write(dir.path().join("AGENTS.md"), "# Test Repo\n").unwrap();
        let repo_path = dir.path().to_path_buf();
        let reg = test_registry();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let total_requests = 13usize;
        let cfg = HttpMcpConfig {
            bind_addr: addr.to_string(),
            endpoint: "/mcp".to_string(),
            auth_token: Some("gemini-secret-token".to_string()),
            allow_unauthenticated_loopback: false,
            allowed_origins: Vec::new(),
            max_requests: Some(total_requests),
        };

        let server_handle = thread::spawn(move || {
            serve_http_listener(listener, &cfg, &repo_path, &reg).unwrap();
        });

        let auth = ("Authorization", "Bearer gemini-secret-token");
        let json_ct = ("Content-Type", "application/json");
        let gemini_origin = ("Origin", "https://gemini.google.com");

        // 1. GET /healthz (unauthenticated)
        let r_health = send_raw_http(addr, "GET", "/healthz", &[], "");
        assert_eq!(r_health.status, 200);
        let health_json = parse_json(&r_health.body).unwrap();
        assert_eq!(health_json.get("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            health_json.get("service").and_then(JsonValue::as_str),
            Some("interlinked-mcp")
        );

        // 2. OPTIONS /mcp (unauthenticated CORS preflight with Gemini Origin)
        let r_opt = send_raw_http(addr, "OPTIONS", "/mcp", &[gemini_origin], "");
        assert_eq!(r_opt.status, 204);
        assert!(
            r_opt
                .header("access-control-allow-methods")
                .unwrap()
                .contains("POST")
        );
        assert!(
            r_opt
                .header("access-control-expose-headers")
                .unwrap()
                .contains("Mcp-Session-Id")
        );

        // 3. 401 Unauthorized on bad Bearer token
        let r_unauth = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Authorization", "Bearer wrong-token"), json_ct],
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        );
        assert_eq!(r_unauth.status, 401);
        assert!(
            r_unauth
                .header("www-authenticate")
                .unwrap()
                .contains("Bearer")
        );

        // 4. 403 Forbidden on untrusted Origin
        let r_forbid = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[auth, json_ct, ("Origin", "https://attacker.example")],
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        );
        assert_eq!(r_forbid.status, 403);

        // 5. POST /mcp initialize with 2025-06-18 -> mints 32-hex Mcp-Session-Id
        let r_init = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[
                auth,
                json_ct,
                gemini_origin,
                ("Accept", "application/json, text/event-stream"),
            ],
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"gemini","version":"1.0"}}}"#,
        );
        assert_eq!(r_init.status, 200);
        assert_eq!(r_init.header("content-type"), Some("application/json"));
        assert_eq!(r_init.header("mcp-protocol-version"), Some("2025-06-18"));
        let session_id = r_init.header("mcp-session-id").unwrap().to_string();
        assert_eq!(session_id.len(), 32);
        assert!(session_id.bytes().all(|b| b.is_ascii_hexdigit()));
        let init_json = parse_json(&r_init.body).unwrap();
        assert_eq!(
            init_json
                .get("result")
                .and_then(|r| r.get("protocolVersion"))
                .and_then(JsonValue::as_str),
            Some("2025-06-18")
        );

        // 6. POST /mcp notifications/initialized -> 202 Accepted with empty body
        let r_notif = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[auth, json_ct, ("Mcp-Session-Id", &session_id)],
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        );
        assert_eq!(r_notif.status, 202);
        assert_eq!(r_notif.header("content-length"), Some("0"));
        assert!(r_notif.body.is_empty());

        // 7. POST /mcp tools/list -> 14 tools
        let r_tools = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[auth, json_ct],
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        );
        assert_eq!(r_tools.status, 200);
        let tools_json = parse_json(&r_tools.body).unwrap();
        assert_eq!(
            tools_json
                .get("result")
                .and_then(|r| r.get("tools"))
                .and_then(JsonValue::as_array)
                .unwrap()
                .len(),
            14
        );

        // 8. POST /mcp tools/call interlinked_check_diff & interlinked_catalog (JSON-RPC batch!)
        let r_batch = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[auth, json_ct],
            r#"[{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"interlinked_check_diff","arguments":{"path":"src/lib.rs","content":"pub fn add(a: i32, b: i32) -> i32 { a + b }"}}},{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"interlinked_catalog","arguments":{"section":"all"}}}]"#,
        );
        assert_eq!(r_batch.status, 200);
        let batch_arr = parse_json(&r_batch.body).unwrap();
        let arr = batch_arr.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(
            arr[0]
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("ok")),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            arr[1]
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("stackCount")),
            Some(&JsonValue::Int(17))
        );

        // 9. POST /mcp resources/list + resources/read interlinked://theories/frontier-theories
        let r_res = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[auth, json_ct],
            r#"[{"jsonrpc":"2.0","id":5,"method":"resources/list"},{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"interlinked://theories/frontier-theories"}}]"#,
        );
        assert_eq!(r_res.status, 200);
        let res_arr = parse_json(&r_res.body).unwrap();
        let res_items = res_arr.as_array().unwrap();
        assert!(
            !res_items[0]
                .get("result")
                .and_then(|r| r.get("resources"))
                .and_then(JsonValue::as_array)
                .unwrap()
                .is_empty()
        );
        let theory_text = res_items[1]
            .get("result")
            .and_then(|r| r.get("contents"))
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get("text"))
            .and_then(JsonValue::as_str)
            .unwrap();
        assert!(theory_text.contains("Ousterhout") || !theory_text.is_empty());

        // 10. POST /mcp prompts/list + prompts/get interlinked_review
        let r_prompts = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[auth, json_ct],
            r#"[{"jsonrpc":"2.0","id":7,"method":"prompts/list"},{"jsonrpc":"2.0","id":8,"method":"prompts/get","params":{"name":"interlinked_review","arguments":{"diff":"+pub fn ok() {}"}}}]"#,
        );
        assert_eq!(r_prompts.status, 200);
        let pr_arr = parse_json(&r_prompts.body).unwrap();
        assert_eq!(
            pr_arr.as_array().unwrap()[0]
                .get("result")
                .and_then(|r| r.get("prompts"))
                .and_then(JsonValue::as_array)
                .unwrap()
                .len(),
            4
        );

        // 11. SSE framing when Accept is strictly text/event-stream
        let r_sse = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[auth, json_ct, ("Accept", "text/event-stream")],
            r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#,
        );
        assert_eq!(r_sse.status, 200);
        assert_eq!(r_sse.header("content-type"), Some("text/event-stream"));
        assert!(r_sse.body.starts_with("event: message\ndata: "));
        assert!(r_sse.body.ends_with("\n\n"));

        // 12. GET /mcp -> 405 Method Not Allowed
        let r_get = send_raw_http(addr, "GET", "/mcp", &[auth], "");
        assert_eq!(r_get.status, 405);
        assert!(r_get.header("allow").unwrap().contains("POST"));

        // 13. DELETE /mcp -> 204 No Content
        let r_del = send_raw_http(
            addr,
            "DELETE",
            "/mcp",
            &[auth, ("Mcp-Session-Id", &session_id)],
            "",
        );
        assert_eq!(r_del.status, 204);

        // Server exits cleanly after max_requests (13)
        server_handle.join().unwrap();
    }

    #[test]
    fn enforces_payload_limit_invalid_json_and_unauthenticated_loopback_opt_in() {
        let dir = TempDir::new("limits");
        let repo_path = dir.path().to_path_buf();
        let reg = test_registry();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let cfg = HttpMcpConfig {
            bind_addr: addr.to_string(),
            endpoint: "/mcp".to_string(),
            auth_token: None,
            allow_unauthenticated_loopback: true,
            allowed_origins: vec!["https://custom.example".to_string()],
            max_requests: Some(3),
        };

        let handle = thread::spawn(move || {
            serve_http_listener(listener, &cfg, &repo_path, &reg).unwrap();
        });

        // 1. Oversized Content-Length (> 4 MiB) -> 413 Payload Too Large
        let r_large = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Content-Type", "application/json"),
                ("Content-Length", "5000000"),
            ],
            "{}",
        );
        assert_eq!(r_large.status, 413);

        // 2. Malformed JSON -> 400 Bad Request with JSON-RPC -32700 error
        let r_bad_json = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Content-Type", "application/json")],
            "{malformed",
        );
        assert_eq!(r_bad_json.status, 400);
        let err_json = parse_json(&r_bad_json.body).unwrap();
        assert_eq!(
            err_json.get("error").and_then(|e| e.get("code")),
            Some(&JsonValue::Int(-32700))
        );

        // 3. Unauthenticated loopback opt-in + custom allowed_origins works cleanly
        let r_ok = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Content-Type", "application/json"),
                ("Origin", "https://custom.example"),
            ],
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        );
        assert_eq!(r_ok.status, 200);
        assert_eq!(
            r_ok.header("access-control-allow-origin"),
            Some("https://custom.example")
        );

        handle.join().unwrap();
    }
}
