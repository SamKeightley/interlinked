//! Clean-room line-framed JSON IPC protocol (`effectcraft-helper-host`) for
//! Ring-2 out-of-process media, CAD, and plugin helpers.
//!
//! Helper stdout may contain arbitrary third-party library banners or logging.
//! Only lines beginning with [`HELPER_LINE_PREFIX`] are parsed as protocol
//! messages; all other lines within `max_stdout_bytes` are ignored as chatter.

use std::fmt;

use interlinked_core::json::{JsonValue, parse_json, write_escaped_str};

/// Prefix marking a structured JSON protocol frame on helper stdin/stdout.
pub const HELPER_LINE_PREFIX: &str = "@il-helper ";

/// Errors produced by the helper IPC protocol and supervisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperError {
    StdoutLimitExceeded {
        actual: usize,
        max: usize,
    },
    MalformedJson(String),
    MalformedMessage(String),
    InvalidHexDigest(String),
    HelperBlocklisted {
        helper_id: String,
        consecutive_crashes: u32,
    },
    ExchangeLimitExceeded {
        actual: usize,
        max: usize,
    },
    ExchangeIntegrityMismatch {
        id: String,
        expected: [u8; 32],
        actual: [u8; 32],
    },
    ExchangeMissing {
        id: String,
    },
    InvalidRequest(String),
}

impl fmt::Display for HelperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StdoutLimitExceeded { actual, max } => {
                write!(
                    f,
                    "helper stdout line ({actual} bytes) exceeds cap ({max} bytes)"
                )
            }
            Self::MalformedJson(msg) => write!(f, "malformed helper JSON: {msg}"),
            Self::MalformedMessage(msg) => write!(f, "malformed helper message: {msg}"),
            Self::InvalidHexDigest(msg) => write!(f, "invalid BLAKE3 hex digest: {msg}"),
            Self::HelperBlocklisted {
                helper_id,
                consecutive_crashes,
            } => write!(
                f,
                "helper '{helper_id}' is blocklisted after {consecutive_crashes} consecutive crashes"
            ),
            Self::ExchangeLimitExceeded { actual, max } => {
                write!(
                    f,
                    "exchange payload ({actual} bytes) exceeds cap ({max} bytes)"
                )
            }
            Self::ExchangeIntegrityMismatch { id, .. } => {
                write!(f, "BLAKE3 integrity mismatch for exchange region '{id}'")
            }
            Self::ExchangeMissing { id } => {
                write!(f, "exchange region '{id}' is not registered")
            }
            Self::InvalidRequest(msg) => write!(f, "invalid helper request: {msg}"),
        }
    }
}

impl std::error::Error for HelperError {}

/// Out-of-process helper categories isolated across OS process and license boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HelperKind {
    DwgAcadrustMpl2,
    AudioSymphoniaMpl2,
    CodecHwFfmpeg,
    OpenFxNative,
    AudioPluginClapVst3,
}

impl HelperKind {
    /// Returns the canonical wire identifier for this helper kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DwgAcadrustMpl2 => "dwg-acadrust-mpl2",
            Self::AudioSymphoniaMpl2 => "audio-symphonia-mpl2",
            Self::CodecHwFfmpeg => "codec-hw-ffmpeg",
            Self::OpenFxNative => "openfx-native",
            Self::AudioPluginClapVst3 => "audio-plugin-clap-vst3",
        }
    }

    /// Parses a wire identifier into a [`HelperKind`].
    #[must_use]
    pub fn parse_str(value: &str) -> Option<Self> {
        match value {
            "dwg-acadrust-mpl2" => Some(Self::DwgAcadrustMpl2),
            "audio-symphonia-mpl2" => Some(Self::AudioSymphoniaMpl2),
            "codec-hw-ffmpeg" => Some(Self::CodecHwFfmpeg),
            "openfx-native" => Some(Self::OpenFxNative),
            "audio-plugin-clap-vst3" => Some(Self::AudioPluginClapVst3),
            _ => None,
        }
    }

    /// Explains why this helper executes out-of-process across a license/ABI boundary.
    #[must_use]
    pub const fn license_boundary_note(self) -> &'static str {
        match self {
            Self::DwgAcadrustMpl2 => {
                "MPL-2.0 file-level copyleft DWG parser isolated across an OS process boundary"
            }
            Self::AudioSymphoniaMpl2 => {
                "MPL-2.0 audio codec and demuxer isolated across an OS process boundary"
            }
            Self::CodecHwFfmpeg => {
                "LGPL/GPL external FFmpeg and hardware codec helper isolated over bounded IPC"
            }
            Self::OpenFxNative => {
                "Third-party native OpenFX video plugin isolated for crash containment and ABI/license separation"
            }
            Self::AudioPluginClapVst3 => {
                "Third-party CLAP/VST3 audio plugin isolated for crash containment and SDK/license separation"
            }
        }
    }
}

/// Resource and framing bounds enforced by the host supervisor for a helper process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelperLimits {
    pub max_memory_bytes: u64,
    pub max_exchange_bytes: usize,
    pub timeout_ms: u64,
    pub max_stdout_bytes: usize,
}

impl Default for HelperLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: 512 * 1024 * 1024,
            max_exchange_bytes: 64 * 1024 * 1024,
            timeout_ms: 30_000,
            max_stdout_bytes: 64 * 1024,
        }
    }
}

/// Request message sent from the Ring-2 host to an out-of-process helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperRequest {
    pub seq: u64,
    pub kind: HelperKind,
    pub op: String,
    pub exchange_id: Option<String>,
    pub exchange_bytes: usize,
    pub exchange_blake3: Option<[u8; 32]>,
}

/// Response message emitted by an out-of-process helper on stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperResponse {
    pub seq: u64,
    pub ok: bool,
    pub detail: String,
    pub exchange_bytes: usize,
    pub exchange_blake3: Option<[u8; 32]>,
}

/// Encodes a [`HelperRequest`] as a single prefixed JSON line without a trailing newline.
#[must_use]
pub fn encode_helper_request(req: &HelperRequest) -> String {
    let mut out = String::with_capacity(192);
    out.push_str(HELPER_LINE_PREFIX);
    out.push_str("{\"seq\":");
    out.push_str(&req.seq.to_string());
    out.push_str(",\"kind\":");
    write_escaped_str(&mut out, req.kind.as_str());
    out.push_str(",\"op\":");
    write_escaped_str(&mut out, &req.op);
    out.push_str(",\"exchange_id\":");
    match &req.exchange_id {
        Some(id) => write_escaped_str(&mut out, id),
        None => out.push_str("null"),
    }
    out.push_str(",\"exchange_bytes\":");
    out.push_str(&req.exchange_bytes.to_string());
    out.push_str(",\"exchange_blake3\":");
    write_optional_hex32(&mut out, req.exchange_blake3);
    out.push('}');
    out
}

/// Encodes a [`HelperResponse`] as a single prefixed JSON line without a trailing newline.
#[must_use]
pub fn encode_helper_response(resp: &HelperResponse) -> String {
    let mut out = String::with_capacity(160);
    out.push_str(HELPER_LINE_PREFIX);
    out.push_str("{\"seq\":");
    out.push_str(&resp.seq.to_string());
    out.push_str(",\"ok\":");
    out.push_str(if resp.ok { "true" } else { "false" });
    out.push_str(",\"detail\":");
    write_escaped_str(&mut out, &resp.detail);
    out.push_str(",\"exchange_bytes\":");
    out.push_str(&resp.exchange_bytes.to_string());
    out.push_str(",\"exchange_blake3\":");
    write_optional_hex32(&mut out, resp.exchange_blake3);
    out.push('}');
    out
}

/// Decodes a single helper stdout line into an optional [`HelperResponse`].
///
/// Enforces `max_stdout_bytes` fail-closed before prefix inspection so runaway
/// chatter cannot bypass the line cap. Lines not starting with
/// [`HELPER_LINE_PREFIX`] return `Ok(None)`.
pub fn decode_helper_response_line(
    line: &str,
    max_stdout_bytes: usize,
) -> Result<Option<HelperResponse>, HelperError> {
    if line.len() > max_stdout_bytes {
        return Err(HelperError::StdoutLimitExceeded {
            actual: line.len(),
            max: max_stdout_bytes,
        });
    }

    let trimmed = line.trim_end_matches(['\r', '\n']);
    let Some(payload) = trimmed.strip_prefix(HELPER_LINE_PREFIX) else {
        return Ok(None);
    };

    let parsed = parse_json(payload).map_err(|err| HelperError::MalformedJson(err.to_string()))?;
    parse_response_object(&parsed).map(Some)
}

fn parse_response_object(value: &JsonValue) -> Result<HelperResponse, HelperError> {
    if value.as_object().is_none() {
        return Err(HelperError::MalformedMessage(
            "helper response must be a JSON object".to_string(),
        ));
    }

    let seq = extract_non_negative_u64(value, "seq")?;
    let ok = value
        .get("ok")
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| HelperError::MalformedMessage("missing or invalid 'ok' bool".to_string()))?;
    let detail = value
        .get("detail")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            HelperError::MalformedMessage("missing or invalid 'detail' string".to_string())
        })?
        .to_string();
    let exchange_bytes = extract_exchange_bytes(value)?;
    let exchange_blake3 = extract_optional_blake3(value)?;

    Ok(HelperResponse {
        seq,
        ok,
        detail,
        exchange_bytes,
        exchange_blake3,
    })
}

fn extract_non_negative_u64(obj: &JsonValue, field: &str) -> Result<u64, HelperError> {
    let raw = obj.get(field).and_then(JsonValue::as_i64).ok_or_else(|| {
        HelperError::MalformedMessage(format!("missing or invalid '{field}' int"))
    })?;
    u64::try_from(raw)
        .map_err(|_| HelperError::MalformedMessage(format!("negative '{field}' value: {raw}")))
}

fn extract_exchange_bytes(obj: &JsonValue) -> Result<usize, HelperError> {
    match obj.get("exchange_bytes") {
        None | Some(JsonValue::Null) => Ok(0),
        Some(val) => {
            let raw = val.as_i64().ok_or_else(|| {
                HelperError::MalformedMessage("invalid 'exchange_bytes' integer".to_string())
            })?;
            usize::try_from(raw).map_err(|_| {
                HelperError::MalformedMessage(format!("out-of-range 'exchange_bytes': {raw}"))
            })
        }
    }
}

fn extract_optional_blake3(obj: &JsonValue) -> Result<Option<[u8; 32]>, HelperError> {
    match obj.get("exchange_blake3") {
        None | Some(JsonValue::Null) => Ok(None),
        Some(val) => {
            let hex = val.as_str().ok_or_else(|| {
                HelperError::MalformedMessage("invalid 'exchange_blake3' string".to_string())
            })?;
            decode_hex_32(hex).map(Some)
        }
    }
}

fn write_optional_hex32(out: &mut String, digest: Option<[u8; 32]>) {
    match digest {
        Some(bytes) => {
            out.push('"');
            out.push_str(&encode_hex_32(&bytes));
            out.push('"');
        }
        None => out.push_str("null"),
    }
}

/// Encodes a 32-byte digest as a 64-character lowercase hexadecimal string.
#[must_use]
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a 64-character hexadecimal string into a 32-byte digest.
pub fn decode_hex_32(hex: &str) -> Result<[u8; 32], HelperError> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return Err(HelperError::InvalidHexDigest(format!(
            "expected 64 hex chars, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    let (pairs, _) = raw.as_chunks::<2>();
    for (idx, chunk) in pairs.iter().enumerate() {
        let hi = decode_hex_nibble(chunk[0])?;
        let lo = decode_hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(byte: u8) -> Result<u8, HelperError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(HelperError::InvalidHexDigest(format!(
            "invalid hex byte 0x{byte:02x}"
        ))),
    }
}
