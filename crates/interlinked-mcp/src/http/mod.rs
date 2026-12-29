//! Zero-dependency HTTP/1.1 MCP Streamable HTTP transport (`2025-06-18` / `2025-03-26`).
//!
//! Designed for Google Gemini Custom MCP Connectors, Cloud Run / serverless
//! cloud agents, and local loopback HTTP sessions with fail-closed Bearer
//! authentication, constant-time token verification, DNS-rebinding `Origin` and
//! `Host` guards (`[F-03]`), chunked wire budgets (`[F-01]`), and a bounded
//! 32-worker concurrent connection pool with hard request deadlines (`[F-02]`).

mod auth;
mod oauth;
mod wire;

use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use interlinked_core::CoreError;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::registry::Registry;

use crate::bridge::BridgeOAuthPin;
use crate::server::{
    DEFAULT_MCP_PROTOCOL_VERSION, handle_rpc_request, negotiate_protocol_version, rpc_error_value,
};

use auth::{
    is_origin_allowed, is_unauth_loopback_host_allowed, mint_session_id, resolve_cors_origin,
    verify_bearer_header,
};
use oauth::handle_authorize_route;
use wire::{
    IO_TIMEOUT, ParsedRequest, ReadRequestError, get_header, json_message_body, read_http_request,
    write_http_response,
};

const MAX_SESSIONS: usize = 256;
const MAX_CONCURRENT_CONNECTIONS: usize = 32;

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

struct ConcurrencyPool {
    active: AtomicUsize,
    gate: Mutex<()>,
    cvar: Condvar,
}

struct PoolPermit<'a> {
    pool: &'a ConcurrencyPool,
}

impl ConcurrencyPool {
    fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            gate: Mutex::new(()),
            cvar: Condvar::new(),
        }
    }

    fn acquire(&self) -> PoolPermit<'_> {
        loop {
            let cur = self.active.load(Ordering::Acquire);
            if cur < MAX_CONCURRENT_CONNECTIONS {
                if self
                    .active
                    .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return PoolPermit { pool: self };
                }
                continue;
            }
            let guard = self.gate.lock().unwrap_or_else(|e| e.into_inner());
            if self.active.load(Ordering::Acquire) >= MAX_CONCURRENT_CONNECTIONS {
                drop(self.cvar.wait(guard));
            }
        }
    }
}

impl Drop for PoolPermit<'_> {
    fn drop(&mut self) {
        self.pool.active.fetch_sub(1, Ordering::Release);
        let _guard = self.pool.gate.lock().unwrap_or_else(|e| e.into_inner());
        self.pool.cvar.notify_one();
    }
}

struct ConnectionCtx<'a> {
    endpoint: &'a str,
    local_ip: IpAddr,
    is_loopback: bool,
    expected_token: Option<&'a str>,
    allowed_origins: &'a [String],
    repo_root: &'a Path,
    registry: &'a Registry,
    sessions: &'a Arc<Mutex<VecDeque<String>>>,
    oauth_pin: &'a Mutex<BridgeOAuthPin>,
}

/// Binds `cfg.bind_addr` and starts the concurrent MCP Streamable HTTP server loop.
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

/// Runs the bounded-concurrency MCP Streamable HTTP server loop on an already-bound `TcpListener`.
pub fn serve_http_listener(
    listener: TcpListener,
    cfg: &HttpMcpConfig,
    repo_root: &Path,
    registry: &Registry,
) -> Result<(), CoreError> {
    let oauth_pin = Arc::new(Mutex::new(BridgeOAuthPin::new()));
    serve_http_listener_with_oauth_pin(listener, cfg, oauth_pin, repo_root, registry)
}

/// Runs the bounded-concurrency MCP Streamable HTTP server loop with shared [`BridgeOAuthPin`]
/// state backing `GET /authorize?redirect_uri=...&pin=...` (`[IDB-01]`).
pub fn serve_http_listener_with_oauth_pin(
    listener: TcpListener,
    cfg: &HttpMcpConfig,
    oauth_pin: Arc<Mutex<BridgeOAuthPin>>,
    repo_root: &Path,
    registry: &Registry,
) -> Result<(), CoreError> {
    let local_addr = listener.local_addr()?;
    let local_ip = local_addr.ip();
    let is_loopback = local_ip.is_loopback();
    let expected_token = cfg
        .auth_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());

    validate_bind_auth_policy(
        is_loopback,
        expected_token,
        cfg.allow_unauthenticated_loopback,
    )?;

    if cfg.max_requests == Some(0) {
        return Ok(());
    }

    let endpoint = normalize_endpoint(&cfg.endpoint);
    let sessions: Arc<Mutex<VecDeque<String>>> =
        Arc::new(Mutex::new(VecDeque::with_capacity(MAX_SESSIONS)));
    let pool = ConcurrencyPool::new();
    let ctx = ConnectionCtx {
        endpoint: &endpoint,
        local_ip,
        is_loopback,
        expected_token,
        allowed_origins: &cfg.allowed_origins,
        repo_root,
        registry,
        sessions: &sessions,
        oauth_pin: &oauth_pin,
    };

    thread::scope(|scope| {
        let mut handled = 0usize;
        for incoming in listener.incoming() {
            if let Ok(mut stream) = incoming {
                let permit = pool.acquire();
                let ctx_ref = &ctx;
                scope.spawn(move || {
                    let _permit = permit;
                    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                    handle_connection(&mut stream, ctx_ref);
                    let _ = stream.flush();
                    let _ = stream.shutdown(Shutdown::Write);
                });
            }

            handled = handled.saturating_add(1);
            if let Some(limit) = cfg.max_requests
                && handled >= limit
            {
                break;
            }
        }
    });

    Ok(())
}

fn validate_bind_auth_policy(
    is_loopback: bool,
    expected_token: Option<&str>,
    allow_unauth_loopback: bool,
) -> Result<(), CoreError> {
    if expected_token.is_some() {
        return Ok(());
    }
    if !is_loopback {
        return Err(CoreError::MalformedConfig(
            "non-loopback HTTP MCP requires --auth-token or INTERLINKED_MCP_TOKEN".to_string(),
        ));
    }
    if !allow_unauth_loopback {
        return Err(CoreError::MalformedConfig(
            "HTTP MCP requires --auth-token / INTERLINKED_MCP_TOKEN (or --no-auth on loopback)"
                .to_string(),
        ));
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

fn handle_connection(stream: &mut TcpStream, ctx: &ConnectionCtx<'_>) {
    let req = match read_http_request(stream, IO_TIMEOUT) {
        Ok(r) => r,
        Err(err) => {
            write_read_error_response(stream, err);
            return;
        }
    };

    // `[F-03]` DNS-rebinding `Host` guard when running on loopback without Bearer auth
    if ctx.is_loopback && ctx.expected_token.is_none() {
        let host_ok = get_header(&req.headers, "host")
            .is_some_and(|h| is_unauth_loopback_host_allowed(h, ctx.local_ip, ctx.allowed_origins));
        if !host_ok {
            write_json_error(stream, 403, "Forbidden", "forbidden host");
            return;
        }
    }

    if req.method == "GET" && req.path == "/healthz" {
        write_healthz_response(stream);
        return;
    }

    let origin = get_header(&req.headers, "origin");
    if let Some(orig) = origin
        && !is_origin_allowed(orig, ctx.allowed_origins)
    {
        write_json_error(stream, 403, "Forbidden", "forbidden origin");
        return;
    }
    let cors_origin = resolve_cors_origin(origin, ctx.allowed_origins);

    if req.path == "/authorize" {
        handle_authorize_route(stream, &req, cors_origin, ctx.expected_token, ctx.oauth_pin);
        return;
    }

    if req.path != ctx.endpoint {
        write_json_error(stream, 404, "Not Found", "not found");
        return;
    }

    if req.method == "OPTIONS" {
        write_cors_preflight(stream, cors_origin);
        return;
    }

    if let Some(expected) = ctx.expected_token
        && !verify_bearer_header(get_header(&req.headers, "authorization"), expected)
    {
        write_unauthorized(stream, cors_origin);
        return;
    }

    dispatch_mcp_method(stream, &req, cors_origin, ctx);
}

fn write_read_error_response(stream: &mut TcpStream, err: ReadRequestError) {
    match err {
        ReadRequestError::EmptyConnection => {}
        ReadRequestError::BadRequest(msg) => write_json_error(stream, 400, "Bad Request", msg),
        ReadRequestError::HeadersTooLarge => write_json_error(
            stream,
            431,
            "Request Header Fields Too Large",
            "request headers exceed 16 KiB / 64 header limit",
        ),
        ReadRequestError::PayloadTooLarge => write_json_error(
            stream,
            413,
            "Payload Too Large",
            "payload exceeds 4 MiB limit",
        ),
    }
}

fn write_json_error(stream: &mut TcpStream, status: u16, reason: &str, msg: &str) {
    let body = json_message_body("error", msg);
    let _ = write_http_response(
        stream,
        status,
        reason,
        &[("Content-Type", "application/json")],
        body.as_bytes(),
    );
}

fn write_healthz_response(stream: &mut TcpStream) {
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
}

fn write_cors_preflight(stream: &mut TcpStream, cors_origin: Option<&str>) {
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
    append_cors_headers(&mut hdrs, cors_origin);
    let _ = write_http_response(stream, 204, "No Content", &hdrs, b"");
}

fn write_unauthorized(stream: &mut TcpStream, cors_origin: Option<&str>) {
    let body = json_message_body("error", "unauthorized");
    let mut hdrs: Vec<(&str, &str)> = vec![
        ("Content-Type", "application/json"),
        ("WWW-Authenticate", "Bearer realm=\"interlinked-mcp\""),
    ];
    append_cors_headers(&mut hdrs, cors_origin);
    let _ = write_http_response(stream, 401, "Unauthorized", &hdrs, body.as_bytes());
}

fn append_cors_headers<'a>(hdrs: &mut Vec<(&'a str, &'a str)>, cors_origin: Option<&'a str>) {
    if let Some(co) = cors_origin {
        hdrs.push(("Access-Control-Allow-Origin", co));
        hdrs.push(("Vary", "Origin"));
    }
}

fn dispatch_mcp_method(
    stream: &mut TcpStream,
    req: &ParsedRequest,
    cors_origin: Option<&str>,
    ctx: &ConnectionCtx<'_>,
) {
    match req.method.as_str() {
        "GET" => {
            let body = json_message_body(
                "error",
                "server-initiated SSE stream not required for stateless MCP endpoint",
            );
            let mut hdrs = vec![
                ("Content-Type", "application/json"),
                ("Allow", "POST, DELETE, OPTIONS"),
            ];
            append_cors_headers(&mut hdrs, cors_origin);
            let _ = write_http_response(stream, 405, "Method Not Allowed", &hdrs, body.as_bytes());
        }
        "DELETE" => {
            if let Some(sid) = get_header(&req.headers, "mcp-session-id") {
                let target_sid = sid.trim();
                let mut guard = ctx.sessions.lock().unwrap_or_else(|e| e.into_inner());
                guard.retain(|existing| existing != target_sid);
            }
            let mut hdrs = Vec::new();
            append_cors_headers(&mut hdrs, cors_origin);
            let _ = write_http_response(stream, 204, "No Content", &hdrs, b"");
        }
        "POST" => handle_post_mcp(stream, req, cors_origin, ctx),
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
    ctx: &ConnectionCtx<'_>,
) {
    let parsed = match parse_rpc_body(&req.body) {
        Ok(val) => val,
        Err(rpc_err) => {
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

    let (response_value, minted_session, negotiated_proto) =
        match evaluate_rpc_payload(&parsed, ctx) {
            Ok(res) => res,
            Err(rpc_err) => {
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

    let mut base_hdrs: Vec<(&str, &str)> = vec![(
        "Access-Control-Expose-Headers",
        "Mcp-Session-Id, MCP-Protocol-Version",
    )];
    append_cors_headers(&mut base_hdrs, cors_origin);

    let Some(resp_json) = response_value else {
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

    write_rpc_response_payload(stream, &req.headers, &mut base_hdrs, &resp_json);
}

fn parse_rpc_body(body: &[u8]) -> Result<JsonValue, JsonValue> {
    let Ok(body_text) = std::str::from_utf8(body) else {
        return Err(rpc_error_value(
            JsonValue::Null,
            -32700,
            "Parse error: invalid UTF-8 body",
        ));
    };
    parse_json(body_text)
        .map_err(|err| rpc_error_value(JsonValue::Null, -32700, &format!("Parse error: {err}")))
}

type RpcEvalOutcome = (Option<JsonValue>, Option<String>, Option<&'static str>);

fn evaluate_rpc_payload(
    parsed: &JsonValue,
    ctx: &ConnectionCtx<'_>,
) -> Result<RpcEvalOutcome, JsonValue> {
    let mut minted_session = None;
    let mut negotiated_proto = None;

    match parsed {
        JsonValue::Object(_) => {
            maybe_mint_init_session(
                parsed,
                ctx.sessions,
                &mut minted_session,
                &mut negotiated_proto,
            );
            let resp = handle_rpc_request(parsed, ctx.repo_root, ctx.registry);
            Ok((resp, minted_session, negotiated_proto))
        }
        JsonValue::Array(items) => {
            if items.is_empty() {
                return Err(rpc_error_value(
                    JsonValue::Null,
                    -32600,
                    "Invalid Request: empty batch array",
                ));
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
                maybe_mint_init_session(
                    item,
                    ctx.sessions,
                    &mut minted_session,
                    &mut negotiated_proto,
                );
                if let Some(resp) = handle_rpc_request(item, ctx.repo_root, ctx.registry) {
                    out.push(resp);
                }
            }
            let val = (!out.is_empty()).then_some(JsonValue::Array(out));
            Ok((val, minted_session, negotiated_proto))
        }
        _ => Err(rpc_error_value(
            JsonValue::Null,
            -32600,
            "Invalid Request: expected JSON-RPC object or batch array",
        )),
    }
}

fn maybe_mint_init_session(
    item: &JsonValue,
    sessions: &Arc<Mutex<VecDeque<String>>>,
    minted_session: &mut Option<String>,
    negotiated_proto: &mut Option<&'static str>,
) {
    if item.get("method").and_then(JsonValue::as_str) != Some("initialize") {
        return;
    }
    let req_ver = item
        .get("params")
        .and_then(|p| p.get("protocolVersion"))
        .and_then(JsonValue::as_str);
    *negotiated_proto = Some(negotiate_protocol_version(req_ver));
    let sid = mint_session_id();
    let mut guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_SESSIONS {
        guard.pop_front();
    }
    guard.push_back(sid.clone());
    *minted_session = Some(sid);
}

fn write_rpc_response_payload(
    stream: &mut TcpStream,
    req_headers: &[(String, String)],
    base_hdrs: &mut Vec<(&str, &str)>,
    resp_json: &JsonValue,
) {
    let accept = get_header(req_headers, "accept").unwrap_or("");
    if prefers_sse_only(accept) {
        base_hdrs.push(("Content-Type", "text/event-stream"));
        base_hdrs.push(("Cache-Control", "no-cache"));
        let sse_body = format!(
            "event: message\ndata: {}\n\n",
            resp_json.to_compact_string()
        );
        let _ = write_http_response(stream, 200, "OK", base_hdrs, sse_body.as_bytes());
    } else {
        base_hdrs.push(("Content-Type", "application/json"));
        let json_body = resp_json.to_compact_string();
        let _ = write_http_response(stream, 200, "OK", base_hdrs, json_body.as_bytes());
    }
}

fn prefers_sse_only(accept: &str) -> bool {
    let lower = accept.to_ascii_lowercase();
    lower.contains("text/event-stream")
        && !lower.contains("application/json")
        && !lower.contains("*/*")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use auth::constant_time_eq;
    use std::fs;
    use std::io::Read;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use std::time::{Duration, Instant};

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

    fn send_raw_wire(addr: SocketAddr, raw_req: &[u8]) -> RawHttpResponse {
        let mut stream = TcpStream::connect(addr).expect("connect to loopback listener");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let mut reader = stream.try_clone().expect("clone loopback socket");
        let read_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                        ) && !buf.is_empty() =>
                    {
                        break;
                    }
                    Err(e) => panic!("loopback HTTP read failed: {e:?}"),
                }
            }
            buf
        });

        for slice in raw_req.chunks(16 * 1024) {
            if stream.write_all(slice).is_err() {
                break;
            }
        }
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);

        let resp_bytes = read_handle.join().unwrap();
        let resp_str = String::from_utf8(resp_bytes).unwrap();
        let (head_part, body_part) = resp_str
            .split_once("\r\n\r\n")
            .expect("HTTP response separator");

        let mut lines = head_part.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let parsed_headers = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect();

        RawHttpResponse {
            status,
            headers: parsed_headers,
            body: body_part.to_string(),
        }
    }

    fn send_raw_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> RawHttpResponse {
        let mut raw_req = format!("{method} {path} HTTP/1.1\r\n");
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            raw_req.push_str(&format!("Host: {addr}\r\n"));
        }
        for &(k, v) in headers {
            raw_req.push_str(&format!("{k}: {v}\r\n"));
        }
        let has_cl_or_te = headers.iter().any(|(k, _)| {
            k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("transfer-encoding")
        });
        if !body.is_empty() && !has_cl_or_te {
            raw_req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        raw_req.push_str("\r\n");
        raw_req.push_str(body);
        send_raw_wire(addr, raw_req.as_bytes())
    }

    #[test]
    fn fail_closed_rejects_unauthenticated_non_loopback_and_default_loopback() {
        let dir = TempDir::new("fail-closed");
        let reg = test_registry();

        let non_loopback = TcpListener::bind("0.0.0.0:0").unwrap();
        let cfg_non_loop = HttpMcpConfig {
            allow_unauthenticated_loopback: true,
            ..HttpMcpConfig::default()
        };
        let err = serve_http_listener(non_loopback, &cfg_non_loop, dir.path(), &reg).unwrap_err();
        assert!(err.to_string().contains("non-loopback"));

        let loopback = TcpListener::bind("127.0.0.1:0").unwrap();
        let err2 =
            serve_http_listener(loopback, &HttpMcpConfig::default(), dir.path(), &reg).unwrap_err();
        assert!(matches!(err2, CoreError::MalformedConfig(_)));
    }

    #[test]
    fn constant_time_bearer_origin_and_host_guards_unit_checks() {
        assert!(constant_time_eq(b"secret-token-1", b"secret-token-1"));
        assert!(!constant_time_eq(b"secret-token-1", b"secret-token-2"));
        assert!(verify_bearer_header(Some("Bearer tok_123"), "tok_123"));
        assert!(!verify_bearer_header(Some("Basic tok_123"), "tok_123"));

        assert!(is_origin_allowed("https://gemini.google.com", &[]));
        assert!(is_origin_allowed("http://localhost:3000", &[]));
        assert!(!is_origin_allowed("http://localhost.evil.example", &[]));

        let loop_ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(is_unauth_loopback_host_allowed(
            "localhost:8787",
            loop_ip,
            &[]
        ));
        assert!(is_unauth_loopback_host_allowed(
            "127.0.0.1:8787",
            loop_ip,
            &[]
        ));
        assert!(is_unauth_loopback_host_allowed("[::1]:8787", loop_ip, &[]));
        assert!(!is_unauth_loopback_host_allowed(
            "evil.attacker.example:8787",
            loop_ip,
            &[]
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
        let cfg = HttpMcpConfig {
            bind_addr: addr.to_string(),
            endpoint: "/mcp".to_string(),
            auth_token: Some("gemini-secret-token".to_string()),
            allow_unauthenticated_loopback: false,
            allowed_origins: Vec::new(),
            max_requests: Some(8),
        };

        let server_handle = thread::spawn(move || {
            serve_http_listener(listener, &cfg, &repo_path, &reg).unwrap();
        });

        let auth = ("Authorization", "Bearer gemini-secret-token");
        let json_ct = ("Content-Type", "application/json");
        let gemini_origin = ("Origin", "https://gemini.google.com");

        assert_eq!(send_raw_http(addr, "GET", "/healthz", &[], "").status, 200);
        assert_eq!(
            send_raw_http(addr, "OPTIONS", "/mcp", &[gemini_origin], "").status,
            204
        );
        assert_eq!(
            send_raw_http(
                addr,
                "POST",
                "/mcp",
                &[("Authorization", "Bearer wrong"), json_ct],
                r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#
            )
            .status,
            401
        );
        assert_eq!(
            send_raw_http(
                addr,
                "POST",
                "/mcp",
                &[auth, json_ct, ("Origin", "https://attacker.example")],
                r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#
            )
            .status,
            403
        );

        let r_init = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[auth, json_ct, gemini_origin],
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        );
        assert_eq!(r_init.status, 200);
        let sid = r_init.header("mcp-session-id").unwrap().to_string();
        assert_eq!(sid.len(), 32);

        assert_eq!(
            send_raw_http(
                addr,
                "POST",
                "/mcp",
                &[auth, json_ct, ("Mcp-Session-Id", &sid)],
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            )
            .status,
            202
        );

        let r_sse = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[auth, json_ct, ("Accept", "text/event-stream")],
            r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#,
        );
        assert_eq!(r_sse.header("content-type"), Some("text/event-stream"));
        assert!(r_sse.body.starts_with("event: message\ndata: "));

        assert_eq!(
            send_raw_http(
                addr,
                "DELETE",
                "/mcp",
                &[auth, ("Mcp-Session-Id", &sid)],
                ""
            )
            .status,
            204
        );

        server_handle.join().unwrap();
    }

    #[test]
    fn f01_f03_enforces_chunked_wire_cap_stacked_te_and_host_rebinding_guards() {
        let dir = TempDir::new("f01-f03");
        let repo_path = dir.path().to_path_buf();
        let reg = test_registry();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = HttpMcpConfig {
            bind_addr: addr.to_string(),
            endpoint: "/mcp".to_string(),
            auth_token: None,
            allow_unauthenticated_loopback: true,
            allowed_origins: Vec::new(),
            max_requests: Some(6),
        };

        let handle = thread::spawn(move || {
            serve_http_listener(listener, &cfg, &repo_path, &reg).unwrap();
        });

        // 1. Missing Host header on HTTP/1.1 -> 400 Bad Request
        let no_host = b"POST /mcp HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(send_raw_wire(addr, no_host).status, 400);

        // 2. Duplicate Host header -> 400 Bad Request
        let dup_host = format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nHost: {addr}\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        assert_eq!(send_raw_wire(addr, dup_host.as_bytes()).status, 400);

        // 3. DNS-rebinding Host on unauthenticated loopback -> 403 Forbidden
        let rebind = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Host", "rebind.attacker.example:8787"),
                ("Content-Type", "application/json"),
            ],
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        );
        assert_eq!(rebind.status, 403);

        // 4. Stacked Transfer-Encoding: gzip, chunked -> 400 Bad Request
        let stacked_te = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Transfer-Encoding", "gzip, chunked")],
            "2\r\n{}\r\n0\r\n\r\n",
        );
        assert_eq!(stacked_te.status, 400);

        // 5. Chunked wire-amplification flood (decoded < 1 MiB, wire > 4 MiB + 64 KiB) -> 413
        let tiny_chunks = "1\r\na\r\n".repeat(900_000);
        let wire_flood = format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked\r\n\r\n{tiny_chunks}0\r\n\r\n"
        );
        assert_eq!(send_raw_wire(addr, wire_flood.as_bytes()).status, 413);

        // 6. Valid chunked POST with trailing CRLF + trailer succeeds with 200 OK
        let payload = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let chunked_body = format!(
            "{:x}\r\n{payload}\r\n0\r\nX-Trail: 1\r\n\r\n",
            payload.len()
        );
        let ok_chunked = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Content-Type", "application/json"),
                ("Transfer-Encoding", "chunked"),
            ],
            &chunked_body,
        );
        assert_eq!(ok_chunked.status, 200);

        handle.join().unwrap();
    }

    #[test]
    fn f02_concurrent_worker_pool_resists_slowloris_head_of_line_blocking_and_enforces_deadline() {
        // Part A: verify hard total wall-clock deadline on dripping client
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a1 = l1.local_addr().unwrap();
        let drip = thread::spawn(move || {
            let mut cli = TcpStream::connect(a1).unwrap();
            let _ = cli.write_all(b"POST /mcp HTTP/1.1\r\n");
            for _ in 0..8 {
                thread::sleep(Duration::from_millis(35));
                if cli.write_all(b"X-Drip: 1\r\n").is_err() {
                    break;
                }
            }
        });
        let (mut srv_stream, _) = l1.accept().unwrap();
        let t0 = Instant::now();
        let res = read_http_request(&mut srv_stream, Duration::from_millis(120));
        assert!(res.is_err());
        assert!(t0.elapsed() < Duration::from_secs(2));
        let _ = drip.join();

        // Part B: verify slow stalled client on connection 1 does NOT block concurrent clients 2..7
        let dir = TempDir::new("f02-pool");
        let repo_path = dir.path().to_path_buf();
        let reg = test_registry();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = HttpMcpConfig {
            bind_addr: addr.to_string(),
            endpoint: "/mcp".to_string(),
            auth_token: None,
            allow_unauthenticated_loopback: true,
            allowed_origins: Vec::new(),
            max_requests: Some(7),
        };
        let srv = thread::spawn(move || {
            serve_http_listener(listener, &cfg, &repo_path, &reg).unwrap();
        });

        let mut slow = TcpStream::connect(addr).unwrap();
        slow.write_all(b"POST /mcp HTTP/1.1\r\n").unwrap();

        let fast_start = Instant::now();
        thread::scope(|s| {
            for idx in 0..6 {
                s.spawn(move || {
                    let body = format!(r#"{{"jsonrpc":"2.0","id":{idx},"method":"ping"}}"#);
                    let r = send_raw_http(
                        addr,
                        "POST",
                        "/mcp",
                        &[("Content-Type", "application/json")],
                        &body,
                    );
                    assert_eq!(r.status, 200);
                });
            }
        });
        assert!(fast_start.elapsed() < Duration::from_secs(3));
        drop(slow);
        srv.join().unwrap();
    }

    #[test]
    fn idb01_authorize_route_enforces_pin_on_first_success_over_http() {
        let dir = TempDir::new("idb01-oauth");
        let repo_path = dir.path().to_path_buf();
        let reg = test_registry();
        let oauth_state = Arc::new(Mutex::new(BridgeOAuthPin::with_seed([0x77u8; 32])));
        let oauth_for_srv = Arc::clone(&oauth_state);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = HttpMcpConfig {
            bind_addr: addr.to_string(),
            endpoint: "/mcp".to_string(),
            auth_token: Some("pin-849201".to_string()),
            allow_unauthenticated_loopback: false,
            allowed_origins: Vec::new(),
            max_requests: Some(5),
        };

        let srv = thread::spawn(move || {
            serve_http_listener_with_oauth_pin(listener, &cfg, oauth_for_srv, &repo_path, &reg)
                .unwrap();
        });

        let gemini_a =
            "https%3A%2F%2Foauth-redirect.googleusercontent.com%2Fr%2Fuser_bound_custom-mcp-alpha1";
        let gemini_a_raw =
            "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-alpha1";
        let gemini_b =
            "https%3A%2F%2Foauth-redirect.googleusercontent.com%2Fr%2Fuser_bound_custom-mcp-bravo2";

        // 1. Wrong PIN on valid URI -> 401 and does NOT prematurely pin redirect_uri
        let bad_pin = send_raw_http(
            addr,
            "GET",
            &format!("/authorize?redirect_uri={gemini_a}&pin=wrong"),
            &[],
            "",
        );
        assert_eq!(bad_pin.status, 401);
        assert!(!oauth_state.lock().unwrap().is_pinned());

        // 2. Valid PIN on untrusted external redirect_uri -> 403 and does NOT pin
        let untrusted = send_raw_http(
            addr,
            "GET",
            "/authorize?redirect_uri=https%3A%2F%2Fevil.example%2Fcb&pin=pin-849201",
            &[],
            "",
        );
        assert_eq!(untrusted.status, 403);
        assert!(!oauth_state.lock().unwrap().is_pinned());

        // 3. First verified PIN pins exact Gemini redirect_uri and mints 302 Location code
        let first_ok = send_raw_http(
            addr,
            "GET",
            &format!("/authorize?redirect_uri={gemini_a}&pin=pin-849201&state=s1"),
            &[],
            "",
        );
        assert_eq!(first_ok.status, 302);
        let loc1 = first_ok.header("location").unwrap();
        assert!(loc1.starts_with(&format!("{gemini_a_raw}?code=il_auth_")));
        assert!(loc1.ends_with("&state=s1"));
        assert_eq!(
            oauth_state.lock().unwrap().pinned_redirect_uri(),
            Some(gemini_a_raw)
        );

        // 4. Repeat request on exact pinned redirect_uri + valid PIN mints a fresh single-use code
        let second_ok = send_raw_http(
            addr,
            "GET",
            &format!("/authorize?redirect_uri={gemini_a}&pin=pin-849201"),
            &[],
            "",
        );
        assert_eq!(second_ok.status, 302);
        assert_ne!(
            first_ok.header("location"),
            second_ok.header("location"),
            "authorization codes must not repeat"
        );

        // 5. Diverging redirect_uri (even another valid Gemini connector slug) is rejected (403)
        let diverged = send_raw_http(
            addr,
            "GET",
            &format!("/authorize?redirect_uri={gemini_b}&pin=pin-849201"),
            &[],
            "",
        );
        assert_eq!(diverged.status, 403);
        assert!(diverged.body.contains("diverges from pinned redirect_uri"));

        srv.join().unwrap();
    }
}
