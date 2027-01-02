//! Zero-dependency loopback HTTP/1.1 client for local SLM sidecar classification.
//!
//! Enforces loopback-only addressing by default, bounded socket timeouts, bounded
//! response reads, strict JSON parsing via `interlinked_core::json`, and fail-open
//! cascade degradation through `interlinked_cortex::cascade`.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use interlinked_core::json::{JsonValue, parse_json};
use interlinked_cortex::cascade::{
    CascadeDecision, DEFAULT_LOCAL_SLM_SETTLE_PERMILLE, ModelTier, NanoUsd, TierEstimate,
    evaluate_confidence_cascade,
};

use crate::circuit::CircuitBreaker;

/// Default connect/read/write timeout in milliseconds for local SLM classification.
pub const DEFAULT_SLM_TIMEOUT_MS: u64 = 150;

/// Default maximum HTTP response size in bytes (`64 KiB`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024;

const DEFAULT_SLM_HOST: &str = "127.0.0.1";
const DEFAULT_SLM_PORT: u16 = 11_434;
const DEFAULT_SLM_PATH: &str = "/v1/chat/completions";
const DEFAULT_SLM_MODEL: &str = "qwen2.5-coder:3b";
const READ_CHUNK_BYTES: usize = 4_096;
const SYSTEM_CLASSIFY_PROMPT: &str = "Classify the request and respond with strict JSON only: {\"label\":\"<label>\",\"confidence_permille\":<0-1000>}.";

/// Errors produced by [`LocalSlmClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrainError {
    NonLoopbackHostForbidden(String),
    CircuitOpen,
    TimeoutOrIo(String),
    HttpStatus(u16),
    ResponseTooLarge(usize),
    MalformedResponse(String),
    Cascade(String),
}

impl fmt::Display for BrainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackHostForbidden(host) => {
                write!(f, "Non-loopback SLM host '{host}' is forbidden by default")
            }
            Self::CircuitOpen => f.write_str("Local SLM circuit breaker is open"),
            Self::TimeoutOrIo(detail) => write!(f, "Local SLM timeout or I/O error: {detail}"),
            Self::HttpStatus(code) => write!(f, "Local SLM returned HTTP status {code}"),
            Self::ResponseTooLarge(bytes) => {
                write!(
                    f,
                    "Local SLM response exceeded maximum size ({bytes} bytes)"
                )
            }
            Self::MalformedResponse(detail) => {
                write!(f, "Malformed local SLM response: {detail}")
            }
            Self::Cascade(detail) => write!(f, "Confidence cascade error: {detail}"),
        }
    }
}

impl std::error::Error for BrainError {}

/// Configuration for [`LocalSlmClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSlmConfig {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub model: String,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
    pub allow_non_loopback: bool,
}

impl Default for LocalSlmConfig {
    fn default() -> Self {
        Self {
            host: DEFAULT_SLM_HOST.to_string(),
            port: DEFAULT_SLM_PORT,
            path: DEFAULT_SLM_PATH.to_string(),
            model: DEFAULT_SLM_MODEL.to_string(),
            timeout_ms: DEFAULT_SLM_TIMEOUT_MS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            allow_non_loopback: false,
        }
    }
}

/// Bounded, circuit-broken HTTP/1.1 client for an OpenAI-compatible local SLM server.
#[derive(Debug, Clone)]
pub struct LocalSlmClient {
    config: LocalSlmConfig,
    breaker: CircuitBreaker,
}

impl LocalSlmClient {
    /// Creates a new client with the default [`CircuitBreaker`].
    ///
    /// Rejects non-loopback hosts unless `config.allow_non_loopback` is explicitly `true`.
    pub fn new(config: LocalSlmConfig) -> Result<Self, BrainError> {
        Self::with_circuit_breaker(config, CircuitBreaker::default())
    }

    /// Creates a new client with a caller-supplied [`CircuitBreaker`].
    ///
    /// Rejects non-loopback hosts unless `config.allow_non_loopback` is explicitly `true`.
    pub fn with_circuit_breaker(
        config: LocalSlmConfig,
        breaker: CircuitBreaker,
    ) -> Result<Self, BrainError> {
        if !config.allow_non_loopback && !is_loopback_host(&config.host) {
            return Err(BrainError::NonLoopbackHostForbidden(config.host));
        }
        Ok(Self { config, breaker })
    }

    /// Returns the client's configuration.
    #[must_use]
    pub fn config(&self) -> &LocalSlmConfig {
        &self.config
    }

    /// Returns a shared reference to the internal [`CircuitBreaker`].
    #[must_use]
    pub fn breaker(&self) -> &CircuitBreaker {
        &self.breaker
    }

    /// Sends a classification prompt to the local SLM and returns a `ModelTier::LocalSlm`
    /// [`TierEstimate`] with `NanoUsd::ZERO` frontier cost.
    pub fn classify(&mut self, prompt: &str, now_ms: u64) -> Result<TierEstimate, BrainError> {
        if !self.breaker.allow_request(now_ms) {
            return Err(BrainError::CircuitOpen);
        }
        match self.execute_classify_request(prompt) {
            Ok(estimate) => {
                self.breaker.record_success();
                Ok(estimate)
            }
            Err(err) => {
                self.breaker.record_failure(now_ms);
                Err(err)
            }
        }
    }

    /// Runs local SLM classification and evaluates the confidence-gated 4-tier cascade.
    ///
    /// When the local SLM succeeds, settles at `ModelTier::LocalSlm` if confidence meets
    /// [`DEFAULT_LOCAL_SLM_SETTLE_PERMILLE`], otherwise escalates through `fast`, `mid`,
    /// and `arbiter`. When the local SLM fails or the circuit is open, degrades cleanly
    /// to `fast` -> `mid` -> `arbiter` without blocking.
    pub fn classify_and_cascade(
        &mut self,
        prompt: &str,
        now_ms: u64,
        fast: Option<TierEstimate>,
        mid: Option<TierEstimate>,
        arbiter: Option<TierEstimate>,
    ) -> Result<CascadeDecision, BrainError> {
        match self.classify(prompt, now_ms) {
            Ok(local) => evaluate_confidence_cascade(
                local,
                fast,
                mid,
                arbiter,
                DEFAULT_LOCAL_SLM_SETTLE_PERMILLE,
            )
            .map_err(|err| BrainError::Cascade(err.to_string())),
            Err(err) => degrade_without_local(fast, mid, arbiter, &err),
        }
    }

    fn execute_classify_request(&self, prompt: &str) -> Result<TierEstimate, BrainError> {
        let body = build_request_body(&self.config.model, prompt);
        let request_bytes = build_http_request(&self.config, &body)?;
        let raw_response = self.connect_and_exchange(&request_bytes)?;
        let body_bytes = parse_http_response(&raw_response)?;
        parse_slm_response_body(&body_bytes)
    }

    fn connect_and_exchange(&self, request_bytes: &[u8]) -> Result<Vec<u8>, BrainError> {
        let timeout = Duration::from_millis(self.config.timeout_ms.max(1));
        let deadline = Instant::now() + timeout;
        let addr = resolve_socket_addr(&self.config.host, self.config.port)?;

        let mut stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|err| BrainError::TimeoutOrIo(err.to_string()))?;
        let _ = stream.set_nodelay(true);

        let write_timeout = remaining_timeout(deadline)?;
        stream
            .set_write_timeout(Some(write_timeout))
            .map_err(|err| BrainError::TimeoutOrIo(err.to_string()))?;
        stream
            .write_all(request_bytes)
            .map_err(|err| BrainError::TimeoutOrIo(err.to_string()))?;
        stream
            .flush()
            .map_err(|err| BrainError::TimeoutOrIo(err.to_string()))?;

        read_bounded_http_response(&mut stream, self.config.max_response_bytes, deadline)
    }
}

fn degrade_without_local(
    fast: Option<TierEstimate>,
    mid: Option<TierEstimate>,
    arbiter: Option<TierEstimate>,
    cause: &BrainError,
) -> Result<CascadeDecision, BrainError> {
    if let Some(est) = fast {
        return Ok(CascadeDecision {
            final_label: est.label,
            settled_at: ModelTier::FastFrontier,
            total_cost: est.cost,
            escalated_steps: 1,
        });
    }
    if let Some(est) = mid {
        return Ok(CascadeDecision {
            final_label: est.label,
            settled_at: ModelTier::MidFrontier,
            total_cost: est.cost,
            escalated_steps: 2,
        });
    }
    if let Some(est) = arbiter {
        return Ok(CascadeDecision {
            final_label: est.label,
            settled_at: ModelTier::TopArbiter,
            total_cost: est.cost,
            escalated_steps: 3,
        });
    }
    Err(BrainError::Cascade(format!(
        "local SLM unavailable ({cause}) and no fallback tier estimate was provided"
    )))
}

fn is_loopback_host(host: &str) -> bool {
    if host.is_empty() || host.bytes().any(|b| b <= b' ') {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = strip_ipv6_brackets(host);
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}

fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr, BrainError> {
    let unbracketed = strip_ipv6_brackets(host);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs = (unbracketed, port)
        .to_socket_addrs()
        .map_err(|err| BrainError::TimeoutOrIo(err.to_string()))?;
    addrs.next().ok_or_else(|| {
        BrainError::TimeoutOrIo(format!("no socket addresses resolved for '{host}'"))
    })
}

fn build_request_body(model: &str, prompt: &str) -> String {
    let mut system_msg = BTreeMap::new();
    system_msg.insert("role".to_string(), JsonValue::Str("system".to_string()));
    system_msg.insert(
        "content".to_string(),
        JsonValue::Str(SYSTEM_CLASSIFY_PROMPT.to_string()),
    );

    let mut user_msg = BTreeMap::new();
    user_msg.insert("role".to_string(), JsonValue::Str("user".to_string()));
    user_msg.insert("content".to_string(), JsonValue::Str(prompt.to_string()));

    let mut root = BTreeMap::new();
    root.insert("model".to_string(), JsonValue::Str(model.to_string()));
    root.insert("temperature".to_string(), JsonValue::Int(0));
    root.insert(
        "messages".to_string(),
        JsonValue::Array(vec![
            JsonValue::Object(system_msg),
            JsonValue::Object(user_msg),
        ]),
    );
    JsonValue::Object(root).to_compact_string()
}

fn build_http_request(config: &LocalSlmConfig, body: &str) -> Result<Vec<u8>, BrainError> {
    if config.host.contains(['\r', '\n']) || config.path.contains(['\r', '\n']) {
        return Err(BrainError::TimeoutOrIo(
            "HTTP host or path contains forbidden CR/LF characters".to_string(),
        ));
    }
    let normalized_path = if config.path.is_empty() {
        "/"
    } else if config.path.starts_with('/') {
        config.path.as_str()
    } else {
        return Err(BrainError::TimeoutOrIo(format!(
            "HTTP path '{}' must start with '/'",
            config.path
        )));
    };

    let host_header = if config.host.contains(':') && !config.host.starts_with('[') {
        format!("[{}]:{}", config.host, config.port)
    } else {
        format!("{}:{}", config.host, config.port)
    };

    let req = format!(
        "POST {normalized_path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: application/json\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\
         \r\n\
         {body}",
        body.len()
    );
    Ok(req.into_bytes())
}

fn remaining_timeout(deadline: Instant) -> Result<Duration, BrainError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(BrainError::TimeoutOrIo(
            "local SLM request deadline exceeded".to_string(),
        ));
    }
    Ok(deadline.saturating_duration_since(now))
}

fn read_bounded_http_response(
    stream: &mut TcpStream,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, BrainError> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    let mut expected_total: Option<usize> = None;

    loop {
        let timeout = remaining_timeout(deadline)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|err| BrainError::TimeoutOrIo(err.to_string()))?;

        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let next_len = raw.len().saturating_add(n);
                if next_len > max_bytes {
                    return Err(BrainError::ResponseTooLarge(next_len));
                }
                raw.extend_from_slice(&chunk[..n]);

                if expected_total.is_none()
                    && let Some(header_end) = find_header_end(&raw)
                {
                    expected_total =
                        resolve_expected_total_len(&raw[..header_end], header_end, max_bytes)?;
                }
                if expected_total.is_some_and(|total| raw.len() >= total) {
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(BrainError::TimeoutOrIo(err.to_string())),
        }
    }

    Ok(raw)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn resolve_expected_total_len(
    header_bytes: &[u8],
    header_end: usize,
    max_bytes: usize,
) -> Result<Option<usize>, BrainError> {
    let (_, content_length, _) = parse_http_headers(header_bytes)?;
    let Some(body_len) = content_length else {
        return Ok(None);
    };
    let total = header_end.saturating_add(body_len);
    if total > max_bytes {
        return Err(BrainError::ResponseTooLarge(total));
    }
    Ok(Some(total))
}

fn parse_http_headers(header_bytes: &[u8]) -> Result<(u16, Option<usize>, bool), BrainError> {
    let header_str = std::str::from_utf8(header_bytes).map_err(|_| {
        BrainError::MalformedResponse("HTTP headers are not valid UTF-8".to_string())
    })?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| BrainError::MalformedResponse("missing HTTP status line".to_string()))?;
    let status = parse_status_code(status_line)?;

    let mut content_length = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            let trimmed_name = name.trim();
            let trimmed_value = value.trim();
            if trimmed_name.eq_ignore_ascii_case("content-length") {
                let parsed = trimmed_value.parse::<usize>().map_err(|_| {
                    BrainError::MalformedResponse(format!(
                        "invalid Content-Length header '{trimmed_value}'"
                    ))
                })?;
                content_length = Some(parsed);
            } else if trimmed_name.eq_ignore_ascii_case("transfer-encoding")
                && trimmed_value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    Ok((status, content_length, is_chunked))
}

fn parse_status_code(status_line: &str) -> Result<u16, BrainError> {
    let mut parts = status_line.split_ascii_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| BrainError::MalformedResponse("empty HTTP status line".to_string()))?;
    if !version.starts_with("HTTP/") {
        return Err(BrainError::MalformedResponse(format!(
            "unexpected HTTP version '{version}'"
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| BrainError::MalformedResponse("missing HTTP status code".to_string()))?;
    code_str.parse::<u16>().map_err(|_| {
        BrainError::MalformedResponse(format!("invalid HTTP status code '{code_str}'"))
    })
}

fn parse_http_response(raw: &[u8]) -> Result<Vec<u8>, BrainError> {
    let header_end = find_header_end(raw).ok_or_else(|| {
        BrainError::MalformedResponse("incomplete HTTP response headers".to_string())
    })?;
    let (status, content_length, is_chunked) = parse_http_headers(&raw[..header_end])?;
    if !(200..=299).contains(&status) {
        return Err(BrainError::HttpStatus(status));
    }

    let raw_body = &raw[header_end..];
    if is_chunked {
        return decode_chunked_body(raw_body);
    }
    if let Some(len) = content_length {
        let exact = raw_body.get(..len).ok_or_else(|| {
            BrainError::MalformedResponse("HTTP body truncated before Content-Length".to_string())
        })?;
        return Ok(exact.to_vec());
    }
    Ok(raw_body.to_vec())
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, BrainError> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    loop {
        let line_end = find_crlf(raw, pos).ok_or_else(|| {
            BrainError::MalformedResponse("truncated chunked size line".to_string())
        })?;
        let size_line = std::str::from_utf8(&raw[pos..line_end]).map_err(|_| {
            BrainError::MalformedResponse("invalid UTF-8 in chunk size line".to_string())
        })?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
            BrainError::MalformedResponse(format!("invalid chunk size '{hex_part}'"))
        })?;
        pos = line_end + 2;

        if chunk_len == 0 {
            return Ok(out);
        }
        let chunk_end = pos.saturating_add(chunk_len);
        let chunk_data = raw.get(pos..chunk_end).ok_or_else(|| {
            BrainError::MalformedResponse("truncated chunked payload".to_string())
        })?;
        out.extend_from_slice(chunk_data);
        if raw.get(chunk_end..chunk_end.saturating_add(2)) != Some(b"\r\n") {
            return Err(BrainError::MalformedResponse(
                "missing CRLF after chunk payload".to_string(),
            ));
        }
        pos = chunk_end + 2;
    }
}

fn find_crlf(bytes: &[u8], start: usize) -> Option<usize> {
    bytes
        .get(start..)?
        .windows(2)
        .position(|window| window == b"\r\n")
        .map(|offset| start + offset)
}

fn parse_slm_response_body(body: &[u8]) -> Result<TierEstimate, BrainError> {
    let body_str = std::str::from_utf8(body)
        .map_err(|_| BrainError::MalformedResponse("HTTP body is not valid UTF-8".to_string()))?;
    let outer = parse_json(body_str)
        .map_err(|err| BrainError::MalformedResponse(format!("outer JSON invalid: {err}")))?;
    let content = outer
        .get("choices")
        .and_then(JsonValue::as_array)
        .and_then(|choices| choices.first())
        .and_then(|first| first.get("message"))
        .and_then(|msg| msg.get("content"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            BrainError::MalformedResponse(
                "missing string field choices[0].message.content".to_string(),
            )
        })?;

    let inner = parse_json(content.trim())
        .map_err(|err| BrainError::MalformedResponse(format!("content JSON invalid: {err}")))?;
    let label = inner
        .get("label")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            BrainError::MalformedResponse("missing non-empty string field 'label'".to_string())
        })?;
    let raw_conf = inner
        .get("confidence_permille")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| {
            BrainError::MalformedResponse("missing integer field 'confidence_permille'".to_string())
        })?;
    if !(0..=1_000).contains(&raw_conf) {
        return Err(BrainError::MalformedResponse(format!(
            "confidence_permille {raw_conf} outside 0..=1000"
        )));
    }
    let confidence_permille = u16::try_from(raw_conf).map_err(|_| {
        BrainError::MalformedResponse(format!("confidence_permille {raw_conf} out of u16 range"))
    })?;

    Ok(TierEstimate {
        tier: ModelTier::LocalSlm,
        label: label.to_string(),
        confidence_permille,
        cost: NanoUsd::ZERO,
    })
}
