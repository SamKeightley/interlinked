//! Bounded, deadline-enforced HTTP/1.1 request parser, chunked decoder (`[F-01]`),
//! `Host` header validator (`[F-03]`), and response serializer (`[F-02]`).

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use interlinked_core::json::JsonValue;

pub(super) const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADER_COUNT: usize = 64;
pub(super) const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_CHUNKED_WIRE_BYTES: usize = MAX_BODY_BYTES + 64 * 1024;
const MAX_TRAILER_BYTES: usize = 4096;
const DRAIN_THRESHOLD: usize = 4096;

pub(super) struct ParsedRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) query: Option<String>,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
}

pub(super) enum ReadRequestError {
    EmptyConnection,
    BadRequest(&'static str),
    HeadersTooLarge,
    PayloadTooLarge,
}

pub(super) fn has_http_ctl(s: &str) -> bool {
    s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
}

pub(super) fn get_header<'a>(headers: &'a [(String, String)], lower_name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find_map(|(k, v)| (k == lower_name).then_some(v.as_str()))
}

fn read_with_deadline(
    stream: &mut TcpStream,
    dst: &mut [u8],
    deadline: Instant,
) -> io::Result<usize> {
    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP request total deadline exceeded",
        ));
    };
    if rem.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP request total deadline exceeded",
        ));
    }
    stream.set_read_timeout(Some(rem))?;
    stream.read(dst)
}

pub(super) fn read_http_request(
    stream: &mut TcpStream,
    total_timeout: Duration,
) -> Result<ParsedRequest, ReadRequestError> {
    let deadline = Instant::now() + total_timeout;
    let (buf, hdr_end, body_start) = read_raw_headers(stream, deadline)?;

    let hdr_bytes = buf
        .get(..hdr_end)
        .ok_or(ReadRequestError::BadRequest("malformed header bounds"))?;
    let hdr_text = std::str::from_utf8(hdr_bytes)
        .map_err(|_| ReadRequestError::BadRequest("non-UTF-8 HTTP headers"))?;

    let mut lines = hdr_text.lines();
    let (method, path, query, version) = parse_request_line(lines.next())?;
    let parsed_hdrs = parse_header_lines(lines, version)?;

    let mut leftover = buf.get(body_start..).unwrap_or(&[]).to_vec();
    let body = if parsed_hdrs.is_chunked {
        read_chunked_body(stream, &mut leftover, deadline)?
    } else if let Some(len) = parsed_hdrs.content_length {
        read_fixed_body(stream, &leftover, len, deadline)?
    } else {
        Vec::new()
    };

    Ok(ParsedRequest {
        method,
        path,
        query,
        headers: parsed_hdrs.headers,
        body,
    })
}

fn read_raw_headers(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<(Vec<u8>, usize, usize), ReadRequestError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    loop {
        let n = match read_with_deadline(stream, &mut chunk, deadline) {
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
                return Err(ReadRequestError::BadRequest(
                    "socket read timeout or failure",
                ));
            }
        };
        if let Some(slice) = chunk.get(..n) {
            buf.extend_from_slice(slice);
        }
        if let Some((he, bs)) = find_header_terminator(&buf) {
            if he > MAX_HEADER_BYTES {
                return Err(ReadRequestError::HeadersTooLarge);
            }
            return Ok((buf, he, bs));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(ReadRequestError::HeadersTooLarge);
        }
    }
}

fn parse_request_line(
    first_line: Option<&str>,
) -> Result<(String, String, Option<String>, &'static str), ReadRequestError> {
    let req_line = first_line
        .ok_or(ReadRequestError::BadRequest("missing request line"))?
        .trim_end_matches('\r');
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP method"))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP target"))?;
    let raw_ver = parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(ReadRequestError::BadRequest("malformed HTTP request line"));
    }
    let version = match raw_ver {
        "HTTP/1.1" => "HTTP/1.1",
        "HTTP/1.0" => "HTTP/1.0",
        _ => return Err(ReadRequestError::BadRequest("unsupported HTTP version")),
    };
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (raw_target.to_string(), None),
    };
    Ok((method, path, query, version))
}

struct HeaderScan {
    headers: Vec<(String, String)>,
    content_length: Option<usize>,
    is_chunked: bool,
}

fn parse_header_lines<'a>(
    lines: impl Iterator<Item = &'a str>,
    version: &str,
) -> Result<HeaderScan, ReadRequestError> {
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut te_count = 0usize;
    let mut host_count = 0usize;

    for raw_hdr in lines {
        let trimmed = raw_hdr.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(ReadRequestError::HeadersTooLarge);
        }
        let (key, value) = split_and_validate_header(trimmed)?;
        match key.as_str() {
            "host" => {
                host_count += 1;
                if !is_valid_host_authority(&value) {
                    return Err(ReadRequestError::BadRequest("invalid Host header"));
                }
            }
            "content-length" => {
                let parsed = value
                    .parse::<usize>()
                    .map_err(|_| ReadRequestError::BadRequest("invalid Content-Length"))?;
                if content_length.is_some_and(|prev| prev != parsed) {
                    return Err(ReadRequestError::BadRequest(
                        "conflicting Content-Length headers",
                    ));
                }
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                te_count += 1;
                if te_count > 1 || !value.eq_ignore_ascii_case("chunked") {
                    return Err(ReadRequestError::BadRequest(
                        "unsupported or stacked Transfer-Encoding",
                    ));
                }
            }
            _ => {}
        }
        headers.push((key, value));
    }

    if (version == "HTTP/1.1" && host_count != 1) || host_count > 1 {
        return Err(ReadRequestError::BadRequest(
            "HTTP/1.1 requires exactly one valid Host header",
        ));
    }
    let is_chunked = te_count == 1;
    if is_chunked && content_length.is_some() {
        return Err(ReadRequestError::BadRequest(
            "ambiguous Content-Length with Transfer-Encoding",
        ));
    }

    Ok(HeaderScan {
        headers,
        content_length,
        is_chunked,
    })
}

fn split_and_validate_header(trimmed: &str) -> Result<(String, String), ReadRequestError> {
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
    Ok((key, val.trim().to_string()))
}

pub(super) fn split_host_and_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty() || authority.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6, tail) = after_open.split_once(']')?;
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let bracketed = &authority[..ipv6.len() + 2];
        if tail.is_empty() {
            return Some((bracketed, None));
        }
        let port_str = tail.strip_prefix(':')?;
        let port = parse_strict_port(port_str)?;
        return Some((bracketed, Some(port)));
    }

    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(parse_strict_port(p)?)),
        None => (authority, None),
    };
    let valid_host = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    valid_host.then_some((host, port_opt))
}

fn parse_strict_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_str.parse::<u16>().ok()
}

fn is_valid_host_authority(value: &str) -> bool {
    split_host_and_port(value).is_some()
}

fn read_fixed_body(
    stream: &mut TcpStream,
    leftover: &[u8],
    len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, ReadRequestError> {
    if len > MAX_BODY_BYTES {
        return Err(ReadRequestError::PayloadTooLarge);
    }
    let mut out = Vec::with_capacity(len);
    let take_initial = leftover.len().min(len);
    if let Some(initial) = leftover.get(..take_initial) {
        out.extend_from_slice(initial);
    }
    let mut chunk = [0u8; 4096];
    while out.len() < len {
        let want = (len - out.len()).min(chunk.len());
        let Some(dst) = chunk.get_mut(..want) else {
            break;
        };
        let n = read_with_deadline(stream, dst, deadline)
            .map_err(|_| ReadRequestError::BadRequest("truncated or timed-out request body"))?;
        if n == 0 {
            return Err(ReadRequestError::BadRequest("unexpected EOF in body"));
        }
        if let Some(read_slice) = dst.get(..n) {
            out.extend_from_slice(read_slice);
        }
    }
    Ok(out)
}

fn read_chunked_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>, ReadRequestError> {
    let mut total_wire_bytes = buf.len();
    if total_wire_bytes > MAX_CHUNKED_WIRE_BYTES {
        return Err(ReadRequestError::PayloadTooLarge);
    }

    let mut decoded = Vec::new();
    let mut scratch = [0u8; 4096];
    let mut cursor = 0usize;

    loop {
        let line_end = read_chunk_size_line(
            stream,
            buf,
            cursor,
            &mut scratch,
            &mut total_wire_bytes,
            deadline,
        )?;
        let chunk_size = parse_chunk_size_hex(buf, cursor, line_end)?;
        cursor = line_end + 2;

        if chunk_size == 0 {
            consume_chunked_trailers(
                stream,
                buf,
                cursor,
                &mut scratch,
                &mut total_wire_bytes,
                deadline,
            )?;
            break;
        }
        if decoded.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err(ReadRequestError::PayloadTooLarge);
        }

        let needed_end = cursor.saturating_add(chunk_size).saturating_add(2);
        fill_buffer_until(
            stream,
            buf,
            needed_end,
            &mut scratch,
            &mut total_wire_bytes,
            deadline,
        )?;

        let payload = buf
            .get(cursor..cursor + chunk_size)
            .ok_or(ReadRequestError::BadRequest("chunk slice out of bounds"))?;
        decoded.extend_from_slice(payload);
        if buf.get(cursor + chunk_size..needed_end) != Some(b"\r\n") {
            return Err(ReadRequestError::BadRequest("missing CRLF after chunk"));
        }
        cursor = needed_end;

        if cursor >= DRAIN_THRESHOLD {
            buf.drain(..cursor);
            cursor = 0;
        }
    }

    Ok(decoded)
}

fn read_chunk_size_line(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    cursor: usize,
    scratch: &mut [u8; 4096],
    total_wire_bytes: &mut usize,
    deadline: Instant,
) -> Result<usize, ReadRequestError> {
    loop {
        if let Some(rel) = buf
            .get(cursor..)
            .and_then(|s| s.windows(2).position(|w| w == b"\r\n"))
        {
            return Ok(cursor + rel);
        }
        if buf.len().saturating_sub(cursor) > 1024 {
            return Err(ReadRequestError::BadRequest("oversized chunk size line"));
        }
        read_more_chunked_wire(stream, buf, scratch, total_wire_bytes, deadline)?;
    }
}

fn parse_chunk_size_hex(
    buf: &[u8],
    cursor: usize,
    line_end: usize,
) -> Result<usize, ReadRequestError> {
    let size_bytes = buf
        .get(cursor..line_end)
        .ok_or(ReadRequestError::BadRequest("bad chunk bounds"))?;
    let size_str = std::str::from_utf8(size_bytes)
        .map_err(|_| ReadRequestError::BadRequest("non-UTF-8 chunk size"))?
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ReadRequestError::BadRequest("invalid hex chunk size"));
    }
    usize::from_str_radix(size_str, 16)
        .map_err(|_| ReadRequestError::BadRequest("invalid hex chunk size"))
}

fn fill_buffer_until(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    needed_end: usize,
    scratch: &mut [u8; 4096],
    total_wire_bytes: &mut usize,
    deadline: Instant,
) -> Result<(), ReadRequestError> {
    while buf.len() < needed_end {
        read_more_chunked_wire(stream, buf, scratch, total_wire_bytes, deadline)?;
    }
    Ok(())
}

fn consume_chunked_trailers(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    cursor: usize,
    scratch: &mut [u8; 4096],
    total_wire_bytes: &mut usize,
    deadline: Instant,
) -> Result<(), ReadRequestError> {
    loop {
        let tail = buf.get(cursor..).unwrap_or(&[]);
        if tail.starts_with(b"\r\n") {
            return Ok(());
        }
        if tail.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(());
        }
        if tail.len() > MAX_TRAILER_BYTES {
            return Err(ReadRequestError::BadRequest("oversized chunked trailers"));
        }
        read_more_chunked_wire(stream, buf, scratch, total_wire_bytes, deadline)?;
    }
}

fn read_more_chunked_wire(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    scratch: &mut [u8; 4096],
    total_wire_bytes: &mut usize,
    deadline: Instant,
) -> Result<(), ReadRequestError> {
    let n = read_with_deadline(stream, scratch, deadline)
        .map_err(|_| ReadRequestError::BadRequest("chunked read timeout or error"))?;
    if n == 0 {
        return Err(ReadRequestError::BadRequest(
            "unexpected EOF in chunked body",
        ));
    }
    *total_wire_bytes = total_wire_bytes.saturating_add(n);
    if *total_wire_bytes > MAX_CHUNKED_WIRE_BYTES {
        return Err(ReadRequestError::PayloadTooLarge);
    }
    if let Some(s) = scratch.get(..n) {
        buf.extend_from_slice(s);
    }
    Ok(())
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

pub(super) fn json_message_body(key: &str, msg: &str) -> String {
    let mut m = BTreeMap::new();
    m.insert(key.to_string(), JsonValue::Str(msg.to_string()));
    JsonValue::Object(m).to_compact_string()
}

pub(super) fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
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
    stream.flush()?;
    // RFC 9112 §9.6 lingering close: send FIN first and briefly drain unread client
    // bytes on early 4xx/5xx rejections so BSD/macOS kernels do not emit TCP RST
    // that discards the in-flight HTTP error response before the client reads it.
    let _ = stream.shutdown(std::net::Shutdown::Write);
    if status >= 400 {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
        let mut sink = [0u8; 4096];
        let mut drained = 0usize;
        while drained < 256 * 1024 {
            match stream.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
    }
    Ok(())
}
