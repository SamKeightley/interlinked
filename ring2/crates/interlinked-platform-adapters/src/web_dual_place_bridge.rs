//! Pure-Rust loopback-only (`127.0.0.1:0`) HTTP/1.1 + SSE dual-place bridge wrapping a
//! shared `Arc<Mutex<(M, DispatchRouter<M>)>>`.
//!
//! Enforces strict loopback binding, bounded request framing (`MAX_WEB_BRIDGE_REQ_BYTES`),
//! `Origin`/`Host` DNS-rebinding & CSRF checks, `RemotePeer` origin confinement on HTTP
//! actions, and immediate hardware `Esc` [`HostKillSwitch`] revocation.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use interlinked_core::json::{JsonValue, parse_json};
use interlinked_dispatch::{
    DispatchRouter, Principal, RouteOutcome, RouteRequest, RouteStatus, ViewNode, render_view_html,
    view_node_to_json,
};
use interlinked_model::FocusEpoch;
use interlinked_surface_proto::HostKillSwitch;

use crate::AdapterError;

/// Strict upper bound (16 KiB) on raw HTTP/1.1 request bytes accepted by the loopback bridge.
pub const MAX_WEB_BRIDGE_REQ_BYTES: usize = 16 * 1024;

const IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Configuration for [`DualPlaceWebBridge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebBridgeConfig {
    pub bind_addr: SocketAddr,
    pub remote_principal: Principal,
}

impl WebBridgeConfig {
    /// Builds the recommended fail-closed loopback (`127.0.0.1:0`) configuration.
    #[must_use]
    pub const fn loopback_default(remote_principal: Principal) -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            remote_principal,
        }
    }
}

/// Validates an HTTP `Origin` header against DNS-rebinding / CSRF attacks.
///
/// Permits an absent `Origin` header, `http://127.0.0.1[:<port>]`, or
/// `http://localhost[:<port>]`, and rejects all external or malformed origins.
#[must_use]
pub fn is_allowed_loopback_origin(origin: Option<&str>) -> bool {
    let Some(raw) = origin else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    let Some(authority) = trimmed.strip_prefix("http://") else {
        return false;
    };
    is_allowed_loopback_authority(authority)
}

fn is_allowed_loopback_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.chars().any(char::is_control) {
        return false;
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host != "127.0.0.1" && host != "localhost" {
        return false;
    }
    match port_opt {
        None => true,
        Some(port_str) => {
            !port_str.is_empty()
                && port_str.bytes().all(|b| b.is_ascii_digit())
                && matches!(port_str.parse::<u16>(), Ok(p) if p > 0)
        }
    }
}

/// Loopback-only HTTP/1.1 + SSE dual-place bridge sharing a single `(M, DispatchRouter<M>)`
/// between local desktop dispatches and live loopback web clients.
pub struct DualPlaceWebBridge<M: Send + 'static> {
    local_addr: SocketAddr,
    state: Arc<Mutex<(M, DispatchRouter<M>)>>,
    kill_switch: Arc<Mutex<HostKillSwitch>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl<M: Send + 'static> DualPlaceWebBridge<M> {
    /// Validates `config` fail-closed, binds a loopback-only `TcpListener`, and spawns
    /// the background HTTP/1.1 + SSE request handler thread.
    pub fn start(
        state: Arc<Mutex<(M, DispatchRouter<M>)>>,
        config: WebBridgeConfig,
    ) -> Result<Self, AdapterError> {
        validate_bridge_config(&config)?;
        let listener = TcpListener::bind(config.bind_addr)
            .map_err(|err| AdapterError::WebBridge(format!("bind failed: {err}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| AdapterError::WebBridge(format!("local_addr failed: {err}")))?;

        let kill_switch = Arc::new(Mutex::new(HostKillSwitch::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let worker_state = Arc::clone(&state);
        let worker_ks = Arc::clone(&kill_switch);
        let worker_stop = Arc::clone(&stop);
        let remote_principal = config.remote_principal;

        let handle = thread::Builder::new()
            .name("web-dual-place-bridge".to_string())
            .spawn(move || {
                run_accept_loop(
                    listener,
                    worker_state,
                    worker_ks,
                    remote_principal,
                    worker_stop,
                );
            })
            .map_err(|err| AdapterError::WebBridge(format!("spawn failed: {err}")))?;

        Ok(Self {
            local_addr,
            state,
            kill_switch,
            stop,
            worker: Some(handle),
        })
    }

    /// Returns the bound `127.0.0.1:<port>` address of this bridge.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a clone of the shared `(M, DispatchRouter<M>)` handle.
    #[must_use]
    pub fn shared_state(&self) -> Arc<Mutex<(M, DispatchRouter<M>)>> {
        Arc::clone(&self.state)
    }

    /// Projects the current canonical [`ViewNode`] from the shared model.
    pub fn current_view(&self) -> Result<ViewNode, AdapterError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| AdapterError::WebBridge("bridge state mutex poisoned".to_string()))?;
        Ok(guard.1.project_view(&guard.0))
    }

    /// Applies a local desktop route dispatch directly against the shared model and router.
    pub fn apply_local_desktop_action(
        &self,
        route: impl Into<String>,
        principal: Principal,
        payload: JsonValue,
    ) -> Result<RouteOutcome, AdapterError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| AdapterError::WebBridge("bridge state mutex poisoned".to_string()))?;
        let focus_epoch = guard.1.current_focus_epoch();
        let req = RouteRequest {
            path: route.into(),
            principal,
            focus_epoch,
            payload,
        };
        let (model, router) = &mut *guard;
        Ok(router.dispatch(model, req))
    }

    /// Triggers the monotonic hardware `Esc` [`HostKillSwitch`] and latches the router's
    /// kill-switch so all remote HTTP actions are immediately rejected with `403 Forbidden`.
    pub fn trigger_esc_kill_switch(&self) -> Result<u64, AdapterError> {
        let epoch = {
            let mut ks = self
                .kill_switch
                .lock()
                .map_err(|_| AdapterError::WebBridge("kill-switch mutex poisoned".to_string()))?;
            ks.trigger_esc_kill_switch()
        };
        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| AdapterError::WebBridge("bridge state mutex poisoned".to_string()))?;
            guard.1.trigger_kill_switch();
        }
        Ok(epoch)
    }

    /// Returns `true` iff the hardware kill-switch has been triggered.
    #[must_use]
    pub fn is_kill_switch_revoked(&self) -> bool {
        self.kill_switch
            .lock()
            .map(|ks| ks.is_revoked())
            .unwrap_or(true)
    }

    /// Signals the listener thread to shut down, wakes `accept()` cleanly, and joins it.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(250));
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl<M: Send + 'static> Drop for DualPlaceWebBridge<M> {
    fn drop(&mut self) {
        self.stop();
    }
}

fn validate_bridge_config(config: &WebBridgeConfig) -> Result<(), AdapterError> {
    if config.bind_addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(AdapterError::WebBridge(format!(
            "non-loopback bind address '{}' is forbidden; only 127.0.0.1 is permitted",
            config.bind_addr
        )));
    }
    if !config.remote_principal.origin.is_remote() {
        return Err(AdapterError::WebBridge(
            "web bridge principal must use InputOrigin::RemotePeer".to_string(),
        ));
    }
    Ok(())
}

fn run_accept_loop<M: Send + 'static>(
    listener: TcpListener,
    state: Arc<Mutex<(M, DispatchRouter<M>)>>,
    kill_switch: Arc<Mutex<HostKillSwitch>>,
    remote_principal: Principal,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                handle_connection(&mut stream, &state, &kill_switch, remote_principal);
            }
            Err(_) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
            }
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

enum HttpReadError {
    BadRequest(&'static str),
    PayloadTooLarge,
    Closed,
}

struct HttpResponse {
    status_line: &'static str,
    content_type: &'static str,
    extra_headers: &'static str,
    body: String,
}

impl HttpResponse {
    fn json(status_line: &'static str, body: String) -> Self {
        Self {
            status_line,
            content_type: "application/json",
            extra_headers: "",
            body,
        }
    }

    fn error_json(status_line: &'static str, error: &str) -> Self {
        let mut map = BTreeMap::new();
        map.insert("error".to_string(), JsonValue::Str(error.to_string()));
        Self::json(status_line, JsonValue::Object(map).to_compact_string())
    }
}

fn handle_connection<M>(
    stream: &mut TcpStream,
    state: &Arc<Mutex<(M, DispatchRouter<M>)>>,
    kill_switch: &Arc<Mutex<HostKillSwitch>>,
    remote_principal: Principal,
) {
    let response = match read_http_request(stream) {
        Ok(req) => route_http_request(&req, state, kill_switch, remote_principal),
        Err(HttpReadError::PayloadTooLarge) => {
            HttpResponse::error_json("413 Payload Too Large", "request exceeds 16 KiB limit")
        }
        Err(HttpReadError::BadRequest(msg)) => HttpResponse::error_json("400 Bad Request", msg),
        Err(HttpReadError::Closed) => return,
    };
    let _ = write_http_response(stream, &response);
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedHttpRequest, HttpReadError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|_| HttpReadError::BadRequest("read error"))?;
        if n == 0 {
            return if buf.is_empty() {
                Err(HttpReadError::Closed)
            } else {
                Err(HttpReadError::BadRequest("truncated request headers"))
            };
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_WEB_BRIDGE_REQ_BYTES {
            return Err(HttpReadError::PayloadTooLarge);
        }
    };

    let (method, target, headers) = parse_request_head(&buf[..header_end - 4])?;
    let content_length = parse_content_length(&headers)?;
    let total_needed = header_end
        .checked_add(content_length)
        .ok_or(HttpReadError::PayloadTooLarge)?;
    if total_needed > MAX_WEB_BRIDGE_REQ_BYTES {
        return Err(HttpReadError::PayloadTooLarge);
    }

    while buf.len() < total_needed {
        let n = stream
            .read(&mut chunk)
            .map_err(|_| HttpReadError::BadRequest("body read error"))?;
        if n == 0 {
            return Err(HttpReadError::BadRequest("truncated request body"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_WEB_BRIDGE_REQ_BYTES {
            return Err(HttpReadError::PayloadTooLarge);
        }
    }

    let body = buf[header_end..total_needed].to_vec();
    Ok(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn parse_request_head(
    head_bytes: &[u8],
) -> Result<(String, String, BTreeMap<String, String>), HttpReadError> {
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| HttpReadError::BadRequest("invalid utf-8 in headers"))?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(HttpReadError::BadRequest("missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(HttpReadError::BadRequest("missing HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or(HttpReadError::BadRequest("missing request target"))?
        .to_string();
    let version = parts
        .next()
        .ok_or(HttpReadError::BadRequest("missing HTTP version"))?;
    if !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return Err(HttpReadError::BadRequest("unsupported HTTP version"));
    }

    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpReadError::BadRequest("malformed header line"));
        };
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
    }
    Ok((method, target, headers))
}

fn parse_content_length(headers: &BTreeMap<String, String>) -> Result<usize, HttpReadError> {
    match headers.get("content-length") {
        None => Ok(0),
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| HttpReadError::BadRequest("invalid content-length")),
    }
}

fn route_http_request<M>(
    req: &ParsedHttpRequest,
    state: &Arc<Mutex<(M, DispatchRouter<M>)>>,
    kill_switch: &Arc<Mutex<HostKillSwitch>>,
    remote_principal: Principal,
) -> HttpResponse {
    if !is_allowed_loopback_origin(req.headers.get("origin").map(String::as_str)) {
        return HttpResponse::error_json("403 Forbidden", "forbidden origin");
    }
    if let Some(host) = req.headers.get("host")
        && !is_allowed_loopback_authority(host)
    {
        return HttpResponse::error_json("403 Forbidden", "forbidden host");
    }

    let path = req.target.split('?').next().unwrap_or(req.target.as_str());
    match (req.method.as_str(), path) {
        ("GET", "/") => render_get_view(state, GetKind::Html),
        ("GET", "/view.json") => render_get_view(state, GetKind::Json),
        ("GET", "/events") => render_get_view(state, GetKind::Sse),
        ("POST", p) if p.starts_with("/action/") => {
            let route = &p["/action/".len()..];
            handle_post_action(route, &req.body, state, kill_switch, remote_principal)
        }
        _ => HttpResponse::error_json("404 Not Found", "route not found"),
    }
}

enum GetKind {
    Html,
    Json,
    Sse,
}

fn render_get_view<M>(state: &Arc<Mutex<(M, DispatchRouter<M>)>>, kind: GetKind) -> HttpResponse {
    let view = match state.lock() {
        Ok(guard) => guard.1.project_view(&guard.0),
        Err(_) => return HttpResponse::error_json("500 Internal Server Error", "state poisoned"),
    };
    match kind {
        GetKind::Html => HttpResponse {
            status_line: "200 OK",
            content_type: "text/html; charset=utf-8",
            extra_headers: "",
            body: render_view_html(&view),
        },
        GetKind::Json => HttpResponse::json("200 OK", view_node_to_json(&view).to_compact_string()),
        GetKind::Sse => {
            let json = view_node_to_json(&view).to_compact_string();
            HttpResponse {
                status_line: "200 OK",
                content_type: "text/event-stream",
                extra_headers: "Cache-Control: no-cache\r\n",
                body: format!("event: view\ndata: {json}\n\n"),
            }
        }
    }
}

fn handle_post_action<M>(
    route: &str,
    body: &[u8],
    state: &Arc<Mutex<(M, DispatchRouter<M>)>>,
    kill_switch: &Arc<Mutex<HostKillSwitch>>,
    remote_principal: Principal,
) -> HttpResponse {
    if route.is_empty() || route.contains("..") || route.chars().any(char::is_control) {
        return HttpResponse::error_json("400 Bad Request", "invalid action route");
    }

    let payload = match parse_action_payload(body) {
        Ok(val) => val,
        Err(msg) => return HttpResponse::error_json("400 Bad Request", msg),
    };

    let ks_revoked = kill_switch.lock().map(|ks| ks.is_revoked()).unwrap_or(true);

    let outcome = match state.lock() {
        Ok(mut guard) => {
            if ks_revoked {
                guard.1.trigger_kill_switch();
            }
            let focus_epoch = extract_focus_epoch(&payload, guard.1.current_focus_epoch());
            let req = RouteRequest {
                path: route.to_string(),
                principal: remote_principal,
                focus_epoch,
                payload,
            };
            let (model, router) = &mut *guard;
            router.dispatch(model, req)
        }
        Err(_) => return HttpResponse::error_json("500 Internal Server Error", "state poisoned"),
    };

    encode_action_outcome(&outcome)
}

fn parse_action_payload(body: &[u8]) -> Result<JsonValue, &'static str> {
    if body.is_empty() {
        return Ok(JsonValue::Null);
    }
    let text = std::str::from_utf8(body).map_err(|_| "invalid utf-8 body")?;
    if text.trim().is_empty() {
        return Ok(JsonValue::Null);
    }
    parse_json(text).map_err(|_| "invalid JSON body")
}

fn extract_focus_epoch(payload: &JsonValue, fallback: FocusEpoch) -> FocusEpoch {
    match payload.get("focus_epoch").and_then(JsonValue::as_i64) {
        Some(raw) if raw >= 0 => FocusEpoch::new(raw as u64),
        _ => fallback,
    }
}

fn encode_action_outcome(outcome: &RouteOutcome) -> HttpResponse {
    let view_json = view_node_to_json(&outcome.view);
    match &outcome.status {
        RouteStatus::Ok => HttpResponse::json("200 OK", view_json.to_compact_string()),
        RouteStatus::DeniedPolicy(_) | RouteStatus::RejectedKillSwitch => {
            let mut map = BTreeMap::new();
            map.insert(
                "status".to_string(),
                JsonValue::Str("forbidden".to_string()),
            );
            map.insert(
                "audit_note".to_string(),
                JsonValue::Str(outcome.audit_note.clone()),
            );
            map.insert("view".to_string(), view_json);
            HttpResponse::json("403 Forbidden", JsonValue::Object(map).to_compact_string())
        }
        RouteStatus::NotFound(_) => {
            let mut map = BTreeMap::new();
            map.insert(
                "status".to_string(),
                JsonValue::Str("not_found".to_string()),
            );
            map.insert(
                "audit_note".to_string(),
                JsonValue::Str(outcome.audit_note.clone()),
            );
            map.insert("view".to_string(), view_json);
            HttpResponse::json("404 Not Found", JsonValue::Object(map).to_compact_string())
        }
    }
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let bytes = resp.body.as_bytes();
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
        resp.status_line,
        resp.content_type,
        bytes.len(),
        resp.extra_headers
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(bytes)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use interlinked_dispatch::{AgentGrantFlags, InputOrigin, RoutePolicy};

    use super::*;

    type TestResult = Result<(), AdapterError>;

    #[derive(Debug, Default)]
    struct SharedDocModel {
        title: String,
        revision: i64,
        last_actor: String,
    }

    fn project_doc(model: &SharedDocModel) -> ViewNode {
        ViewNode::Container {
            id: "doc-shell".to_string(),
            title: model.title.clone(),
            children: vec![
                ViewNode::Text {
                    value: format!("rev={} actor={}", model.revision, model.last_actor),
                },
                ViewNode::ActionButton {
                    label: "Bump".to_string(),
                    route: "doc/bump".to_string(),
                    enabled: true,
                },
                ViewNode::ActionButton {
                    label: "Reset".to_string(),
                    route: "doc/reset".to_string(),
                    enabled: true,
                },
            ],
        }
    }

    fn handle_bump(model: &mut SharedDocModel, req: &RouteRequest) -> Result<String, String> {
        let step = req
            .payload
            .get("step")
            .and_then(JsonValue::as_i64)
            .unwrap_or(1);
        model.revision = model.revision.saturating_add(step);
        model.last_actor = if req.principal.origin.is_hardware_local() {
            "desktop".to_string()
        } else {
            "web-peer".to_string()
        };
        Ok(format!("bumped rev to {}", model.revision))
    }

    fn handle_reset(model: &mut SharedDocModel, _req: &RouteRequest) -> Result<String, String> {
        model.revision = 0;
        model.last_actor = "desktop-reset".to_string();
        Ok("reset rev to 0".to_string())
    }

    fn remote_web_principal() -> Principal {
        Principal::new(
            [0x44; 32],
            2,
            InputOrigin::RemotePeer {
                peer_key_id: [0x88; 32],
            },
            AgentGrantFlags::WRITE_FS,
        )
    }

    fn local_desktop_principal() -> Principal {
        Principal::local_hardware([0x11; 32], 4, AgentGrantFlags::WRITE_FS)
    }

    fn make_shared_state() -> Arc<Mutex<(SharedDocModel, DispatchRouter<SharedDocModel>)>> {
        let model = SharedDocModel {
            title: "Dual-Place Studio".to_string(),
            revision: 0,
            last_actor: "init".to_string(),
        };
        let mut router = DispatchRouter::new(project_doc);
        let _ = router.advance_focus_epoch();
        router.register(
            "doc/bump",
            RoutePolicy::remote_allowed(2, AgentGrantFlags::WRITE_FS),
            handle_bump,
        );
        router.register(
            "doc/reset",
            RoutePolicy::hardware_local(3, AgentGrantFlags::WRITE_FS),
            handle_reset,
        );
        Arc::new(Mutex::new((model, router)))
    }

    fn send_raw_http(addr: SocketAddr, request: &str) -> Result<(String, String), AdapterError> {
        let mut stream = TcpStream::connect(addr)
            .map_err(|err| AdapterError::WebBridge(format!("connect failed: {err}")))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        stream
            .write_all(request.as_bytes())
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        stream
            .flush()
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        let mut raw = String::new();
        stream
            .read_to_string(&mut raw)
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        let Some((head, body)) = raw.split_once("\r\n\r\n") else {
            return Err(AdapterError::WebBridge(
                "missing HTTP response separator".to_string(),
            ));
        };
        Ok((head.to_string(), body.to_string()))
    }

    #[test]
    fn bridge_rejects_non_loopback_and_non_remote_principal_configs() {
        let state = make_shared_state();

        let non_loopback = WebBridgeConfig {
            bind_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            remote_principal: remote_web_principal(),
        };
        assert!(matches!(
            DualPlaceWebBridge::start(Arc::clone(&state), non_loopback),
            Err(AdapterError::WebBridge(_))
        ));

        let external_ip = WebBridgeConfig {
            bind_addr: SocketAddr::from(([192, 168, 1, 10], 8080)),
            remote_principal: remote_web_principal(),
        };
        assert!(matches!(
            DualPlaceWebBridge::start(Arc::clone(&state), external_ip),
            Err(AdapterError::WebBridge(_))
        ));

        let escalated_principal = WebBridgeConfig::loopback_default(local_desktop_principal());
        assert!(matches!(
            DualPlaceWebBridge::start(state, escalated_principal),
            Err(AdapterError::WebBridge(_))
        ));
    }

    #[test]
    fn origin_validation_blocks_dns_rebinding_and_external_origins() {
        assert!(is_allowed_loopback_origin(None));
        assert!(is_allowed_loopback_origin(Some("http://127.0.0.1")));
        assert!(is_allowed_loopback_origin(Some("http://127.0.0.1:8080")));
        assert!(is_allowed_loopback_origin(Some("http://localhost")));
        assert!(is_allowed_loopback_origin(Some("http://localhost:3000")));

        for forbidden in [
            "https://evil.example",
            "http://evil.example",
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
            "http://127.0.0.1:80@evil.example",
            "http://127.0.0.1:0",
            "http://127.0.0.1/path",
            "null",
            "",
        ] {
            assert!(
                !is_allowed_loopback_origin(Some(forbidden)),
                "expected origin '{forbidden}' to be rejected"
            );
        }
    }

    #[test]
    fn dual_place_bridge_enforces_csrf_host_and_payload_limits() -> TestResult {
        let state = make_shared_state();
        let config = WebBridgeConfig::loopback_default(remote_web_principal());
        let mut bridge = DualPlaceWebBridge::start(state, config)?;
        let addr = bridge.local_addr();

        // External Origin is rejected with 403 Forbidden.
        let (h_csrf, _) = send_raw_http(
            addr,
            &format!(
                "POST /action/doc/bump HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{{}}",
                addr.port()
            ),
        )?;
        assert!(h_csrf.starts_with("HTTP/1.1 403 Forbidden"));

        // External Host (DNS rebinding) is rejected with 403 Forbidden.
        let (h_rebind, _) = send_raw_http(
            addr,
            "GET /view.json HTTP/1.1\r\nHost: rebind.attacker.example:80\r\n\r\n",
        )?;
        assert!(h_rebind.starts_with("HTTP/1.1 403 Forbidden"));

        // Oversized request (> 16 KiB) is rejected with 413 Payload Too Large.
        let huge_len = MAX_WEB_BRIDGE_REQ_BYTES + 128;
        let (h_big, _) = send_raw_http(
            addr,
            &format!(
                "POST /action/doc/bump HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {huge_len}\r\n\r\n",
                addr.port()
            ),
        )?;
        assert!(h_big.starts_with("HTTP/1.1 413 Payload Too Large"));

        bridge.stop();
        Ok(())
    }

    fn assert_http_views_match(addr: SocketAddr, expected_view: &ViewNode) -> TestResult {
        let expected_json = view_node_to_json(expected_view).to_compact_string();

        let (h_html, b_html) = send_raw_http(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port()),
        )?;
        assert!(h_html.starts_with("HTTP/1.1 200 OK"));
        assert!(h_html.contains("Content-Type: text/html; charset=utf-8"));
        assert_eq!(b_html, render_view_html(expected_view));
        assert!(b_html.contains("data-il-route=\"doc/bump\""));

        let (h_json, b_json) = send_raw_http(
            addr,
            &format!(
                "GET /view.json HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            ),
        )?;
        assert!(h_json.starts_with("HTTP/1.1 200 OK"));
        assert!(h_json.contains("Content-Type: application/json"));
        assert_eq!(b_json, expected_json);

        let (h_sse, b_sse) = send_raw_http(
            addr,
            &format!(
                "GET /events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            ),
        )?;
        assert!(h_sse.starts_with("HTTP/1.1 200 OK"));
        assert!(h_sse.contains("Content-Type: text/event-stream"));
        assert_eq!(b_sse, format!("event: view\ndata: {expected_json}\n\n"));
        Ok(())
    }

    #[test]
    fn dual_place_bridge_shares_model_across_desktop_http_sse_and_enforces_kill_switch()
    -> TestResult {
        let state = make_shared_state();
        let config = WebBridgeConfig::loopback_default(remote_web_principal());
        let mut bridge = DualPlaceWebBridge::start(state, config)?;
        let addr = bridge.local_addr();
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        // 1. Local desktop mutates the shared model; HTTP /, /view.json, and SSE /events match.
        let mut bump_payload = BTreeMap::new();
        bump_payload.insert("step".to_string(), JsonValue::Int(5));
        let desktop_out = bridge.apply_local_desktop_action(
            "doc/bump",
            local_desktop_principal(),
            JsonValue::Object(bump_payload),
        )?;
        assert_eq!(desktop_out.status, RouteStatus::Ok);
        let expected_view = bridge.current_view()?;
        assert_http_views_match(addr, &expected_view)?;

        // 2. Authorized remote POST /action/doc/bump succeeds and updates desktop view.
        let post_body = r#"{"step":3}"#;
        let (h_post, b_post) = send_raw_http(
            addr,
            &format!(
                "POST /action/doc/bump HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n{post_body}",
                addr.port(),
                addr.port(),
                post_body.len()
            ),
        )?;
        assert!(h_post.starts_with("HTTP/1.1 200 OK"));
        let after_web_view = bridge.current_view()?;
        assert_eq!(
            b_post,
            view_node_to_json(&after_web_view).to_compact_string()
        );
        assert!(render_view_html(&after_web_view).contains("rev=8 actor=web-peer"));

        // 3. Remote POST to hardware-local-only route is denied with 403 Forbidden.
        let (h_local_only, _) = send_raw_http(
            addr,
            &format!(
                "POST /action/doc/reset HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://localhost:{}\r\nContent-Length: 0\r\n\r\n",
                addr.port(),
                addr.port()
            ),
        )?;
        assert!(h_local_only.starts_with("HTTP/1.1 403 Forbidden"));

        // 4. Trigger hardware Esc kill-switch: remote POST immediately returns 403 Forbidden,
        //    while local desktop actions keep succeeding.
        let revoked_epoch = bridge.trigger_esc_kill_switch()?;
        assert_eq!(revoked_epoch, 1);
        assert!(bridge.is_kill_switch_revoked());

        let (h_killed, _) = send_raw_http(
            addr,
            &format!(
                "POST /action/doc/bump HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n{post_body}",
                addr.port(),
                addr.port(),
                post_body.len()
            ),
        )?;
        assert!(h_killed.starts_with("HTTP/1.1 403 Forbidden"));

        let desktop_after_ks = bridge.apply_local_desktop_action(
            "doc/reset",
            local_desktop_principal(),
            JsonValue::Null,
        )?;
        assert_eq!(desktop_after_ks.status, RouteStatus::Ok);
        assert!(render_view_html(&desktop_after_ks.view).contains("rev=0 actor=desktop-reset"));

        bridge.stop();
        Ok(())
    }
}
