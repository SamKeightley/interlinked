//! JSON-RPC 2.0 wire framing (`Content-Length` + NDJSON), protocol version
//! negotiation, and shared registry pack helpers.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};

use interlinked_core::CoreError;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::registry::Registry;

pub(crate) const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Framing {
    ContentLength,
    Ndjson,
}

/// Negotiates the MCP protocol version for `initialize`.
///
/// Echoes `"2025-06-18"`, `"2025-03-26"`, or `"2024-11-05"` verbatim; maps other
/// `"2025-*"` / `"2026-*"` client versions to `"2025-06-18"`; defaults to
/// `"2024-11-05"` when omitted.
pub(crate) fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    match requested {
        Some("2025-06-18") => "2025-06-18",
        Some("2025-03-26") => "2025-03-26",
        Some("2024-11-05") => "2024-11-05",
        Some(v) if v.starts_with("2025-") || v.starts_with("2026-") => "2025-06-18",
        _ => DEFAULT_MCP_PROTOCOL_VERSION,
    }
}

pub(crate) fn rpc_error_value(id: JsonValue, code: i64, message: &str) -> JsonValue {
    rpc_error(id, code, message)
}

pub(super) fn rpc_ok(id: JsonValue, result: JsonValue) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
    root.insert("id".to_string(), id);
    root.insert("result".to_string(), result);
    JsonValue::Object(root)
}

pub(super) fn rpc_error(id: JsonValue, code: i64, message: &str) -> JsonValue {
    let mut err = BTreeMap::new();
    err.insert("code".to_string(), JsonValue::Int(code));
    err.insert("message".to_string(), JsonValue::Str(message.to_string()));

    let mut root = BTreeMap::new();
    root.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
    root.insert("id".to_string(), id);
    root.insert("error".to_string(), JsonValue::Object(err));
    JsonValue::Object(root)
}

pub(super) fn read_next_frame<R: BufRead>(
    reader: &mut R,
) -> Result<Option<(Framing, String)>, CoreError> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(len_opt) = parse_content_length_header(trimmed) {
            let text = read_content_length_body(reader, len_opt)?;
            return Ok(Some((Framing::ContentLength, text)));
        }
        return Ok(Some((Framing::Ndjson, trimmed.to_string())));
    }
}

fn read_content_length_body<R: BufRead>(
    reader: &mut R,
    mut content_len: Option<usize>,
) -> Result<String, CoreError> {
    let mut hdr = String::new();
    loop {
        hdr.clear();
        let hn = reader.read_line(&mut hdr)?;
        if hn == 0 {
            return Err(CoreError::InvalidJson(
                "unexpected EOF inside Content-Length headers".to_string(),
            ));
        }
        let htrim = hdr.trim();
        if htrim.is_empty() {
            break;
        }
        if content_len.is_none()
            && let Some(parsed) = parse_content_length_header(htrim)
        {
            content_len = parsed;
        }
    }

    let Some(len) = content_len else {
        return Err(CoreError::InvalidJson(
            "invalid Content-Length header value".to_string(),
        ));
    };
    if len > MAX_FRAME_BYTES {
        return Err(CoreError::InvalidJson(format!(
            "frame size {len} exceeds maximum {MAX_FRAME_BYTES}"
        )));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    String::from_utf8(body)
        .map_err(|_| CoreError::InvalidJson("non-UTF-8 MCP frame body".to_string()))
}

fn parse_content_length_header(line: &str) -> Option<Option<usize>> {
    let (name, val) = line.split_once(':')?;
    name.trim()
        .eq_ignore_ascii_case("content-length")
        .then(|| val.trim().parse::<usize>().ok())
}

pub(super) fn write_frame<W: Write>(
    writer: &mut W,
    framing: Framing,
    resp: &JsonValue,
) -> Result<(), CoreError> {
    let body = resp.to_compact_string();
    match framing {
        Framing::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
        }
        Framing::Ndjson => {
            writeln!(writer, "{body}")?;
        }
    }
    writer.flush()?;
    Ok(())
}

pub(super) fn is_safe_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.contains("..")
        && !seg.contains('/')
        && !seg.contains('\\')
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(super) fn pack_description_from_item(registry: &Registry, item: &JsonValue) -> Option<String> {
    let manifest_rel = item.get("manifest").and_then(JsonValue::as_str)?;
    let raw = registry.get_file(manifest_rel)?;
    let parsed = parse_json(&raw).ok()?;
    parsed
        .get("description")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
}

pub(super) fn read_pack_markdown(registry: &Registry, kind_dir: &str, id: &str) -> Option<String> {
    let direct_rule = format!("templates/{kind_dir}/{id}/rules/{id}.md");
    let pack_manifest_rel = format!("templates/{kind_dir}/{id}/pack.json");

    if let Some(pack_raw) = registry.get_file(&pack_manifest_rel)
        && let Ok(pack_json) = parse_json(&pack_raw)
        && let Some(files) = pack_json.get("files").and_then(JsonValue::as_array)
    {
        let mut rule_chunks = Vec::new();
        let mut all_chunks = Vec::new();
        for entry in files {
            let Some(src) = entry.get("source").and_then(JsonValue::as_str) else {
                continue;
            };
            if let Some(content) = registry.get_file(src) {
                if src.contains("/rules/") && src.ends_with(".md") {
                    rule_chunks.push(content.clone());
                }
                all_chunks.push(content);
            }
        }
        if !rule_chunks.is_empty() {
            return Some(rule_chunks.join("\n\n---\n\n"));
        }
        if !all_chunks.is_empty() {
            return Some(all_chunks.join("\n\n---\n\n"));
        }
    }

    registry.get_file(&direct_rule)
}
