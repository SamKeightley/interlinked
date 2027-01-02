//! Quarantined OS-native streaming HTTPS/HTTP client HAL (`Track A.2`).
//!
//! - **Windows (`winhttp.dll`):** Zero-dependency Win32 FFI (`WinHttpOpen`, `WinHttpSetTimeouts`,
//!   `WinHttpConnect`, `WinHttpOpenRequest`, `WinHttpSendRequest`, `WinHttpReceiveResponse`,
//!   `WinHttpQueryHeaders`, and chunked `WinHttpReadData`) wrapped in RAII handle guards.
//! - **Unix (`macos` / `linux`):** Streams via `/usr/bin/curl` (`--silent --show-error --no-buffer`)
//!   with explicit connect and stall speed limits.
//! - **Policy:** External endpoints require `https://`; `http://` is permitted strictly for
//!   loopback (`127.0.0.1`, `localhost`, `[::1]`) local model servers and deterministic tests.

use std::io;

use interlinked_core::CoreError;

/// Default TCP/TLS connection establishment timeout (`30_000` ms).
pub const DEFAULT_HTTPS_CONNECT_TIMEOUT_MS: u32 = 30_000;
/// Default mid-stream stall/receive timeout (`90_000` ms).
pub const DEFAULT_HTTPS_STALL_TIMEOUT_MS: u32 = 90_000;

/// Validated URL components for [`send_https_streaming`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpsUrl {
    pub use_tls: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

/// Outbound streaming HTTPS request parameters.
#[derive(Debug, Clone)]
pub struct OsHttpsRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub connect_timeout_ms: u32,
    pub stall_timeout_ms: u32,
}

impl OsHttpsRequest {
    /// Constructs a `POST` request with default 30s connect / 90s stall timeouts.
    #[must_use]
    pub fn post(url: impl Into<String>, headers: Vec<(String, String)>, body: Vec<u8>) -> Self {
        Self {
            method: "POST".to_string(),
            url: url.into(),
            headers,
            body,
            connect_timeout_ms: DEFAULT_HTTPS_CONNECT_TIMEOUT_MS,
            stall_timeout_ms: DEFAULT_HTTPS_STALL_TIMEOUT_MS,
        }
    }
}

/// HTTP status code and response headers returned once response headers arrive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsHttpsResponseMeta {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
}

/// Parses and validates an outbound broker URL, enforcing TLS (`https://`) for all non-loopback hosts.
pub fn parse_https_url(raw: &str) -> Result<ParsedHttpsUrl, CoreError> {
    let trimmed = raw.trim();
    let (use_tls, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
        (true, after)
    } else if let Some(after) = trimmed.strip_prefix("http://") {
        (false, after)
    } else {
        return Err(invalid_url(
            "URL must start with https:// (or loopback http://)",
        ));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(slash) => (&rest[..slash], rest[slash..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid_url(
            "URL authority must be non-empty and omit userinfo",
        ));
    }

    let (host, port) = split_host_and_port(authority, if use_tls { 443 } else { 80 })?;
    if !use_tls && !is_loopback_host(&host) {
        return Err(invalid_url(
            "plaintext http:// is restricted to loopback hosts (127.0.0.1, localhost, [::1])",
        ));
    }

    Ok(ParsedHttpsUrl {
        use_tls,
        host,
        port,
        path_and_query,
    })
}

fn split_host_and_port(authority: &str, default_port: u16) -> Result<(String, u16), CoreError> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(close) = bracketed.find(']') else {
            return Err(invalid_url("unclosed IPv6 bracket in URL host"));
        };
        let host = format!("[{}]", &bracketed[..close]);
        let tail = &bracketed[close + 1..];
        if tail.is_empty() {
            return Ok((host, default_port));
        }
        let port_str = tail
            .strip_prefix(':')
            .ok_or_else(|| invalid_url("invalid trailing characters after IPv6 host"))?;
        let port = parse_port(port_str)?;
        return Ok((host, port));
    }

    if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() {
            return Err(invalid_url("missing hostname before port"));
        }
        let port = parse_port(p)?;
        return Ok((h.to_string(), port));
    }

    Ok((authority.to_string(), default_port))
}

fn parse_port(raw: &str) -> Result<u16, CoreError> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| invalid_url("invalid numeric TCP port in URL"))?;
    if port == 0 {
        return Err(invalid_url("TCP port must be non-zero"));
    }
    Ok(port)
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

fn invalid_url(msg: &str) -> CoreError {
    CoreError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg))
}

/// Executes an outbound HTTPS (or loopback HTTP) request and invokes `on_chunk` for each streamed
/// response body slice in arrival order.
pub fn send_https_streaming<F>(
    req: &OsHttpsRequest,
    mut on_chunk: F,
) -> Result<OsHttpsResponseMeta, CoreError>
where
    F: FnMut(&[u8]) -> Result<(), CoreError>,
{
    let parsed = parse_https_url(&req.url)?;
    if req.method.trim().is_empty() {
        return Err(invalid_url("HTTP method must not be empty"));
    }

    #[cfg(windows)]
    {
        winhttp_impl::send_streaming(req, &parsed, &mut on_chunk)
    }

    #[cfg(not(windows))]
    {
        unix_curl_impl::send_streaming(req, &parsed, &mut on_chunk)
    }
}

/// Convenience helper collecting the entire response body into a byte vector.
pub fn send_https_buffered(
    req: &OsHttpsRequest,
) -> Result<(OsHttpsResponseMeta, Vec<u8>), CoreError> {
    let mut body = Vec::new();
    let meta = send_https_streaming(req, |chunk| {
        body.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok((meta, body))
}

pub(crate) fn parse_raw_header_lines(raw_headers: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (idx, line) in raw_headers.lines().enumerate() {
        let trimmed = line.trim_end_matches('\r').trim();
        if trimmed.is_empty() {
            continue;
        }
        if idx == 0 && trimmed.starts_with("HTTP/") {
            continue;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            out.push((name.trim().to_string(), val.trim().to_string()));
        }
    }
    out
}

#[cfg(windows)]
mod winhttp_impl {
    use std::ffi::c_void;
    use std::io;
    use std::ptr;

    use interlinked_core::CoreError;

    use super::{OsHttpsRequest, OsHttpsResponseMeta, ParsedHttpsUrl, parse_raw_header_lines};

    const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
    const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_ADDREQ_FLAG_ADD: u32 = 0x2000_0000;
    const WINHTTP_ADDREQ_FLAG_REPLACE: u32 = 0x8000_0000;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_RAW_HEADERS_CRLF: u32 = 22;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

    // SAFETY: Declarations match the documented Windows `winhttp.dll` C ABI (`winhttp.h`).
    #[allow(unsafe_code)]
    #[link(name = "winhttp")]
    unsafe extern "system" {
        fn WinHttpOpen(
            psz_agent_w: *const u16,
            dw_access_type: u32,
            psz_proxy_w: *const u16,
            psz_proxy_bypass_w: *const u16,
            dw_flags: u32,
        ) -> *mut c_void;
        fn WinHttpSetTimeouts(
            h_internet: *mut c_void,
            n_resolve_timeout: i32,
            n_connect_timeout: i32,
            n_send_timeout: i32,
            n_receive_timeout: i32,
        ) -> i32;
        fn WinHttpConnect(
            h_session: *mut c_void,
            pswz_server_name: *const u16,
            n_server_port: u16,
            dw_reserved: u32,
        ) -> *mut c_void;
        fn WinHttpOpenRequest(
            h_connect: *mut c_void,
            pwsz_verb: *const u16,
            pwsz_object_name: *const u16,
            pwsz_version: *const u16,
            pwsz_referrer: *const u16,
            ppwsz_accept_types: *const *const u16,
            dw_flags: u32,
        ) -> *mut c_void;
        fn WinHttpAddRequestHeaders(
            h_request: *mut c_void,
            lpsz_headers: *const u16,
            dw_headers_length: u32,
            dw_modifiers: u32,
        ) -> i32;
        fn WinHttpSendRequest(
            h_request: *mut c_void,
            lpsz_headers: *const u16,
            dw_headers_length: u32,
            lp_optional: *const c_void,
            dw_optional_length: u32,
            dw_total_length: u32,
            dw_context: usize,
        ) -> i32;
        fn WinHttpReceiveResponse(h_request: *mut c_void, lp_reserved: *mut c_void) -> i32;
        fn WinHttpQueryHeaders(
            h_request: *mut c_void,
            dw_info_level: u32,
            pwsz_name: *const u16,
            lp_buffer: *mut c_void,
            lpdw_buffer_length: *mut u32,
            lpdw_index: *mut u32,
        ) -> i32;
        fn WinHttpQueryDataAvailable(
            h_request: *mut c_void,
            lpdw_number_of_bytes_available: *mut u32,
        ) -> i32;
        fn WinHttpReadData(
            h_request: *mut c_void,
            lp_buffer: *mut c_void,
            dw_number_of_bytes_to_read: u32,
            lpdw_number_of_bytes_read: *mut u32,
        ) -> i32;
        fn WinHttpCloseHandle(h_internet: *mut c_void) -> i32;
    }

    struct WinHttpHandle(*mut c_void);

    #[allow(unsafe_code)]
    impl Drop for WinHttpHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an exclusively owned handle created by `WinHttpOpen`,
                // `WinHttpConnect`, or `WinHttpOpenRequest`, closed once on drop.
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        let mut wide: Vec<u16> = s.encode_utf16().collect();
        wide.push(0);
        wide
    }

    #[allow(unsafe_code)]
    pub(super) fn send_streaming(
        req: &OsHttpsRequest,
        parsed: &ParsedHttpsUrl,
        on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), CoreError>,
    ) -> Result<OsHttpsResponseMeta, CoreError> {
        let access_type = if super::is_loopback_host(&parsed.host) {
            WINHTTP_ACCESS_TYPE_NO_PROXY
        } else {
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
        };
        let agent_w = to_wide_nul("interlinked-broker/22.1");
        // SAFETY: `agent_w` is NUL-terminated UTF-16; null proxy args select direct or automatic OS proxy.
        let session_raw =
            unsafe { WinHttpOpen(agent_w.as_ptr(), access_type, ptr::null(), ptr::null(), 0) };
        if session_raw.is_null() {
            return Err(CoreError::Io(io::Error::last_os_error()));
        }
        let session = WinHttpHandle(session_raw);

        let connect_ms = i32::try_from(req.connect_timeout_ms.max(500)).unwrap_or(30_000);
        let stall_ms = i32::try_from(req.stall_timeout_ms.max(500)).unwrap_or(90_000);
        // SAFETY: `session.0` is a valid session handle from `WinHttpOpen`.
        let timeout_ok =
            unsafe { WinHttpSetTimeouts(session.0, connect_ms, connect_ms, connect_ms, stall_ms) };
        if timeout_ok == 0 {
            return Err(CoreError::Io(io::Error::last_os_error()));
        }

        let host_clean = parsed.host.trim_start_matches('[').trim_end_matches(']');
        let host_w = to_wide_nul(host_clean);
        // SAFETY: `session.0` is valid and `host_w` is NUL-terminated UTF-16.
        let conn_raw = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), parsed.port, 0) };
        if conn_raw.is_null() {
            return Err(CoreError::Io(io::Error::last_os_error()));
        }
        let conn = WinHttpHandle(conn_raw);

        let verb_w = to_wide_nul(req.method.trim());
        let path_w = to_wide_nul(&parsed.path_and_query);
        let flags = if parsed.use_tls {
            WINHTTP_FLAG_SECURE
        } else {
            0
        };
        // SAFETY: `conn.0` is valid; `verb_w` and `path_w` are NUL-terminated UTF-16.
        let req_raw = unsafe {
            WinHttpOpenRequest(
                conn.0,
                verb_w.as_ptr(),
                path_w.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                flags,
            )
        };
        if req_raw.is_null() {
            return Err(CoreError::Io(io::Error::last_os_error()));
        }
        let request = WinHttpHandle(req_raw);

        add_request_headers(request.0, &req.headers)?;
        transmit_and_receive(request.0, &req.body)?;
        let meta = query_response_meta(request.0)?;
        pump_response_chunks(request.0, on_chunk)?;
        Ok(meta)
    }

    #[allow(unsafe_code)]
    fn add_request_headers(
        h_req: *mut c_void,
        headers: &[(String, String)],
    ) -> Result<(), CoreError> {
        if headers.is_empty() {
            return Ok(());
        }
        let mut combined = String::new();
        for (k, v) in headers {
            if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
                return Err(CoreError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "CR/LF header injection rejected",
                )));
            }
            combined.push_str(k.trim());
            combined.push_str(": ");
            combined.push_str(v.trim());
            combined.push_str("\r\n");
        }
        let wide = to_wide_nul(&combined);
        let modifiers = WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE;
        // SAFETY: `h_req` is a valid request handle and `wide` is NUL-terminated (`u32::MAX` length sentinel).
        let ok = unsafe { WinHttpAddRequestHeaders(h_req, wide.as_ptr(), u32::MAX, modifiers) };
        if ok == 0 {
            return Err(CoreError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn transmit_and_receive(h_req: *mut c_void, body: &[u8]) -> Result<(), CoreError> {
        let body_len = u32::try_from(body.len()).map_err(|_| {
            CoreError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTPS request body exceeds 4 GiB WinHTTP limit",
            ))
        })?;
        let body_ptr = if body.is_empty() {
            ptr::null()
        } else {
            body.as_ptr().cast::<c_void>()
        };
        // SAFETY: `h_req` is valid and `body_ptr` references `body_len` initialized bytes during the call.
        let sent =
            unsafe { WinHttpSendRequest(h_req, ptr::null(), 0, body_ptr, body_len, body_len, 0) };
        if sent == 0 {
            return Err(CoreError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `h_req` is valid after `WinHttpSendRequest` succeeded.
        let recv = unsafe { WinHttpReceiveResponse(h_req, ptr::null_mut()) };
        if recv == 0 {
            return Err(CoreError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn query_response_meta(h_req: *mut c_void) -> Result<OsHttpsResponseMeta, CoreError> {
        let mut status_dw: u32 = 0;
        let mut status_len = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
        // SAFETY: `status_dw` is a valid 4-byte `u32` output buffer.
        let ok = unsafe {
            WinHttpQueryHeaders(
                h_req,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                ptr::null(),
                (&raw mut status_dw).cast::<c_void>(),
                &raw mut status_len,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(CoreError::Io(io::Error::last_os_error()));
        }
        let status_code = u16::try_from(status_dw).unwrap_or(500);

        let mut byte_len: u32 = 0;
        // SAFETY: Probing required UTF-16 buffer byte length with null output pointer.
        let _ = unsafe {
            WinHttpQueryHeaders(
                h_req,
                WINHTTP_QUERY_RAW_HEADERS_CRLF,
                ptr::null(),
                ptr::null_mut(),
                &raw mut byte_len,
                ptr::null_mut(),
            )
        };
        let mut headers = Vec::new();
        if byte_len > 0 {
            let u16_count = (byte_len as usize).div_ceil(2) + 1;
            let mut raw_u16 = vec![0u16; u16_count];
            // SAFETY: `raw_u16` has at least `byte_len` bytes of writable UTF-16 capacity.
            let hdr_ok = unsafe {
                WinHttpQueryHeaders(
                    h_req,
                    WINHTTP_QUERY_RAW_HEADERS_CRLF,
                    ptr::null(),
                    raw_u16.as_mut_ptr().cast::<c_void>(),
                    &raw mut byte_len,
                    ptr::null_mut(),
                )
            };
            if hdr_ok != 0 {
                let valid_u16 = (byte_len as usize) / 2;
                let text = String::from_utf16_lossy(raw_u16.get(..valid_u16).unwrap_or(&[]));
                headers = parse_raw_header_lines(&text);
            }
        }
        Ok(OsHttpsResponseMeta {
            status_code,
            headers,
        })
    }

    #[allow(unsafe_code)]
    fn pump_response_chunks(
        h_req: *mut c_void,
        on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), CoreError>,
    ) -> Result<(), CoreError> {
        let mut scratch = [0u8; 8192];
        loop {
            let mut avail: u32 = 0;
            // SAFETY: `h_req` is valid after `WinHttpReceiveResponse`; `avail` is valid `u32`.
            let ok_avail = unsafe { WinHttpQueryDataAvailable(h_req, &raw mut avail) };
            if ok_avail == 0 {
                return Err(CoreError::Io(io::Error::last_os_error()));
            }
            if avail == 0 {
                break;
            }
            let to_read = avail.min(u32::try_from(scratch.len()).unwrap_or(8192));
            let mut read_now: u32 = 0;
            // SAFETY: `scratch` has ` >= to_read` writable bytes and `read_now` is valid `u32`.
            let ok_read = unsafe {
                WinHttpReadData(
                    h_req,
                    scratch.as_mut_ptr().cast::<c_void>(),
                    to_read,
                    &raw mut read_now,
                )
            };
            if ok_read == 0 {
                return Err(CoreError::Io(io::Error::last_os_error()));
            }
            if read_now == 0 {
                break;
            }
            on_chunk(&scratch[..read_now as usize])?;
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod unix_curl_impl {
    use std::io::{self, Read, Write};
    use std::process::{Command, Stdio};

    use interlinked_core::CoreError;

    use super::{OsHttpsRequest, OsHttpsResponseMeta, ParsedHttpsUrl, parse_raw_header_lines};

    pub(super) fn send_streaming(
        req: &OsHttpsRequest,
        _parsed: &ParsedHttpsUrl,
        on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), CoreError>,
    ) -> Result<OsHttpsResponseMeta, CoreError> {
        let connect_secs = (req.connect_timeout_ms.max(1_000) / 1_000).to_string();
        let stall_secs = (req.stall_timeout_ms.max(1_000) / 1_000).to_string();

        let mut cmd = Command::new("curl");
        cmd.args([
            "--silent",
            "--show-error",
            "--no-buffer",
            "--include",
            "--request",
            req.method.trim(),
            "--connect-timeout",
            &connect_secs,
            "--speed-time",
            &stall_secs,
            "--speed-limit",
            "1",
        ]);
        for (k, v) in &req.headers {
            if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
                return Err(CoreError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "CR/LF header injection rejected",
                )));
            }
            cmd.arg("--header")
                .arg(format!("{}: {}", k.trim(), v.trim()));
        }
        if !req.body.is_empty() {
            cmd.args(["--data-binary", "@-"]);
        }
        cmd.arg(&req.url)
            .stdin(if req.body.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&req.body)?;
        }

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| CoreError::Io(io::Error::other("missing curl stdout pipe")))?;
        let meta = pump_curl_response(&mut stdout, on_chunk)?;
        let status = child.wait()?;
        if !status.success() && meta.status_code == 0 {
            return Err(CoreError::Io(io::Error::other(
                "curl transport terminated with non-zero exit status",
            )));
        }
        Ok(meta)
    }

    fn pump_curl_response(
        stdout: &mut dyn Read,
        on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), CoreError>,
    ) -> Result<OsHttpsResponseMeta, CoreError> {
        let mut hdr_buf = Vec::new();
        let mut scratch = [0u8; 4096];
        let mut meta: Option<OsHttpsResponseMeta> = None;

        loop {
            let n = stdout.read(&mut scratch)?;
            if n == 0 {
                break;
            }
            if meta.is_some() {
                on_chunk(&scratch[..n])?;
                continue;
            }
            hdr_buf.extend_from_slice(&scratch[..n]);
            while let Some((status_code, headers, consumed)) = try_split_http_head(&hdr_buf) {
                hdr_buf.drain(..consumed);
                if (100..200).contains(&status_code) {
                    continue;
                }
                meta = Some(OsHttpsResponseMeta {
                    status_code,
                    headers,
                });
                if !hdr_buf.is_empty() {
                    on_chunk(&hdr_buf)?;
                    hdr_buf.clear();
                }
                break;
            }
        }
        Ok(meta.unwrap_or(OsHttpsResponseMeta {
            status_code: 0,
            headers: Vec::new(),
        }))
    }

    type ParsedHttpHead = (u16, Vec<(String, String)>, usize);

    fn try_split_http_head(buf: &[u8]) -> Option<ParsedHttpHead> {
        let (end, sep_len) = find_header_end(buf)?;
        let text = String::from_utf8_lossy(&buf[..end]);
        let first_line = text.lines().next().unwrap_or("");
        let status_code = first_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(200);
        let headers = parse_raw_header_lines(&text);
        Some((status_code, headers, end + sep_len))
    }

    fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Some((pos, 4));
        }
        buf.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    #[test]
    fn url_parser_enforces_https_except_on_loopback() {
        let cloud = parse_https_url("https://api.anthropic.com/v1/messages").unwrap();
        assert!(cloud.use_tls);
        assert_eq!(cloud.host, "api.anthropic.com");
        assert_eq!(cloud.port, 443);
        assert_eq!(cloud.path_and_query, "/v1/messages");

        assert!(parse_https_url("http://api.anthropic.com/v1/messages").is_err());

        let local = parse_https_url("http://127.0.0.1:8088/v1/stream?beta=1").unwrap();
        assert!(!local.use_tls);
        assert_eq!(local.host, "127.0.0.1");
        assert_eq!(local.port, 8088);
        assert_eq!(local.path_and_query, "/v1/stream?beta=1");
    }

    #[test]
    fn streaming_transport_pumps_sse_chunks_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            let mut req_buf = [0u8; 1024];
            while let Ok(n) = sock.read(&mut req_buf) {
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&req_buf[..n]);
                if let Some(hdr_end) = received.windows(4).position(|w| w == b"\r\n\r\n")
                    && received.len() >= hdr_end + 4 + b"{\"stream\":true}".len()
                {
                    break;
                }
            }
            let resp = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/event-stream\r\n",
                "x-ratelimit-remaining-tokens: 42000\r\n",
                "Connection: close\r\n\r\n",
                "data: {\"delta\":\"hello\"}\n\n",
                "data: [DONE]\n\n"
            );
            sock.write_all(resp.as_bytes()).unwrap();
            sock.flush().unwrap();
            let _ = sock.shutdown(std::net::Shutdown::Write);
            let _ = sock.read(&mut req_buf);
        });

        let req = OsHttpsRequest::post(
            format!("http://127.0.0.1:{}/v1/messages", addr.port()),
            vec![("Authorization".to_string(), "Bearer test".to_string())],
            b"{\"stream\":true}".to_vec(),
        );
        let (meta, body) = send_https_buffered(&req).unwrap();
        server.join().unwrap();

        assert_eq!(meta.status_code, 200);
        assert!(
            meta.headers.iter().any(|(k, v)| k
                .eq_ignore_ascii_case("x-ratelimit-remaining-tokens")
                && v == "42000")
        );
        let body_str = String::from_utf8(body).unwrap();
        assert!(body_str.contains("data: {\"delta\":\"hello\"}"));
        assert!(body_str.contains("data: [DONE]"));
    }
}
