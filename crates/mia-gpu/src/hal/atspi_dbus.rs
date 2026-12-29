//! Pure-Rust little-endian D-Bus v1 wire message framer (`16-byte` header prefix + `8-byte`
//! struct/body alignment, `OBJECT_PATH`, `INTERFACE`, `MEMBER`, `SIGNATURE` marshaling) for
//! zero-dep Linux `AT-SPI2` [`A11yDirtyBatch`] delta emission, dormant-until-queried
//! [`A11yBridgeState`], and physical-caret [`ImeCandidateRect`] anchoring.

#![forbid(unsafe_code)]

use std::fmt;

use crate::rhi::DamageRect;

/// D-Bus wire protocol major version (`1`).
pub const DBUS_PROTOCOL_VERSION: u8 = 1;

/// Byte offset where the `a(yv)` header fields array payload starts (`12B` preamble + `4B` array len).
pub const DBUS_HEADER_FIELDS_OFFSET: usize = 16;

/// Maximum buffered deltas inside one [`A11yDirtyBatch`] (`1,024` nodes).
pub const MAX_A11Y_DIRTY_BATCH: usize = 1024;

const FIELD_OBJECT_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SIGNATURE: u8 = 8;

const MAX_DBUS_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// D-Bus message byte-order tag (`'l'` = little-endian, `'B'` = big-endian).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DbusEndian {
    Little = b'l',
    Big = b'B',
}

/// D-Bus message type tag (byte 1 of the fixed header).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DbusMessageType {
    MethodCall = 1,
    MethodReturn = 2,
    Error = 3,
    Signal = 4,
}

impl DbusMessageType {
    #[must_use]
    const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::MethodCall),
            2 => Some(Self::MethodReturn),
            3 => Some(Self::Error),
            4 => Some(Self::Signal),
            _ => None,
        }
    }
}

/// Wire framing or validation error for pure-Rust D-Bus marshaling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbusWireError {
    ZeroSerial,
    UnsupportedEndian(u8),
    UnsupportedVersion(u8),
    InvalidMessageType(u8),
    InvalidObjectPath(String),
    InvalidHeaderString(&'static str),
    SignatureTooLong(usize),
    Truncated,
    MalformedHeaderField,
    NonZeroAlignmentPadding,
    LengthMismatch,
}

impl fmt::Display for DbusWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSerial => write!(f, "D-Bus message serial must be non-zero"),
            Self::UnsupportedEndian(e) => write!(f, "unsupported D-Bus endian byte 0x{e:02X}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported D-Bus protocol version {v}"),
            Self::InvalidMessageType(t) => write!(f, "invalid D-Bus message type {t}"),
            Self::InvalidObjectPath(p) => write!(f, "invalid D-Bus OBJECT_PATH '{p}'"),
            Self::InvalidHeaderString(kind) => write!(f, "invalid D-Bus {kind} header field"),
            Self::SignatureTooLong(len) => write!(f, "D-Bus SIGNATURE length {len} exceeds 255"),
            Self::Truncated => write!(f, "truncated D-Bus wire frame"),
            Self::MalformedHeaderField => write!(f, "malformed D-Bus a(yv) header field"),
            Self::NonZeroAlignmentPadding => write!(f, "non-zero D-Bus alignment padding byte"),
            Self::LengthMismatch => write!(f, "D-Bus frame length does not match header lengths"),
        }
    }
}

impl std::error::Error for DbusWireError {}

/// Little-endian D-Bus body marshaler tracking aligned payload bytes and type signature.
#[derive(Debug, Clone, Default)]
pub struct DbusBodyBuilder {
    bytes: Vec<u8>,
    signature: String,
}

impl DbusBodyBuilder {
    /// Creates an empty little-endian D-Bus body builder.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            signature: String::new(),
        }
    }

    /// Appends a 4-byte aligned `UINT32` (`"u"`).
    pub fn push_u32(&mut self, value: u32) {
        pad_vec_to_align(&mut self.bytes, 4);
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self.signature.push('u');
    }

    /// Appends a 4-byte aligned `INT32` (`"i"`).
    pub fn push_i32(&mut self, value: i32) {
        pad_vec_to_align(&mut self.bytes, 4);
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self.signature.push('i');
    }

    /// Appends a 4-byte aligned `BOOLEAN` (`"b"`, encoded as `0u32` or `1u32`).
    pub fn push_bool(&mut self, value: bool) {
        pad_vec_to_align(&mut self.bytes, 4);
        self.bytes
            .extend_from_slice(&u32::from(value).to_le_bytes());
        self.signature.push('b');
    }

    /// Appends a 4-byte aligned UTF-8 `STRING` (`"s"`).
    ///
    /// # Errors
    /// Returns [`DbusWireError::InvalidHeaderString`] if `text` contains an interior NUL byte.
    pub fn push_string(&mut self, text: &str) -> Result<(), DbusWireError> {
        if text.as_bytes().contains(&0) {
            return Err(DbusWireError::InvalidHeaderString("STRING"));
        }
        marshal_dbus_string(&mut self.bytes, text);
        self.signature.push('s');
        Ok(())
    }

    /// Consumes the builder and returns `(signature, body_bytes)`.
    #[must_use]
    pub fn finish(self) -> (String, Vec<u8>) {
        (self.signature, self.bytes)
    }
}

/// Pure-Rust little-endian D-Bus wire message (`Signal` / `MethodCall` for Linux `AT-SPI2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbusMessage {
    pub endian: DbusEndian,
    pub msg_type: DbusMessageType,
    pub flags: u8,
    pub serial: u32,
    pub object_path: String,
    pub interface: String,
    pub member: String,
    pub destination: Option<String>,
    pub signature: String,
    pub body: Vec<u8>,
}

impl DbusMessage {
    /// Flag bit suppressing method-return replies (`NO_REPLY_EXPECTED = 0x01`).
    pub const FLAG_NO_REPLY_EXPECTED: u8 = 0x01;

    /// Constructs a validated little-endian D-Bus `Signal` message.
    ///
    /// # Errors
    /// Returns [`DbusWireError`] if `serial == 0` or any header identifier violates D-Bus syntax.
    pub fn new_signal(
        serial: u32,
        object_path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: Vec<u8>,
    ) -> Result<Self, DbusWireError> {
        validate_common_headers(serial, object_path, interface, member, signature)?;
        Ok(Self {
            endian: DbusEndian::Little,
            msg_type: DbusMessageType::Signal,
            flags: Self::FLAG_NO_REPLY_EXPECTED,
            serial,
            object_path: object_path.to_owned(),
            interface: interface.to_owned(),
            member: member.to_owned(),
            destination: None,
            signature: signature.to_owned(),
            body,
        })
    }

    /// Attaches an optional `DESTINATION` bus name (`e.g. "org.a11y.Bus"`).
    ///
    /// # Errors
    /// Returns [`DbusWireError`] if `destination` is empty or contains NUL bytes.
    pub fn with_destination(mut self, destination: &str) -> Result<Self, DbusWireError> {
        if destination.is_empty() || destination.as_bytes().contains(&0) {
            return Err(DbusWireError::InvalidHeaderString("DESTINATION"));
        }
        self.destination = Some(destination.to_owned());
        Ok(self)
    }

    /// Marshals this message into a complete little-endian D-Bus v1 wire frame:
    /// - `[0..12]` fixed 12-byte preamble (`'l'`, type, flags, version `1`, `body_len`, `serial`)
    /// - `[12..16]` `a(yv)` byte length (placing the first header field at 16-byte aligned offset `16`)
    /// - `[16..]` 8-byte aligned `(yv)` fields (`OBJECT_PATH`, `INTERFACE`, `MEMBER`, `DESTINATION`, `SIGNATURE`)
    /// - header padded to a 16-byte (and 8-byte) aligned boundary when `pad_header_to_16` is false/true:
    ///   per D-Bus v1 spec, header ends on an 8-byte boundary (starting from 16-byte offset `16`) followed by `body`.
    ///
    /// # Errors
    /// Returns [`DbusWireError`] if any header field or length exceeds D-Bus protocol bounds.
    pub fn encode(&self) -> Result<Vec<u8>, DbusWireError> {
        if self.endian != DbusEndian::Little {
            return Err(DbusWireError::UnsupportedEndian(self.endian as u8));
        }
        validate_common_headers(
            self.serial,
            &self.object_path,
            &self.interface,
            &self.member,
            &self.signature,
        )?;
        if self.body.len() > MAX_DBUS_MESSAGE_BYTES {
            return Err(DbusWireError::LengthMismatch);
        }

        let mut fields_buf = Vec::with_capacity(128);
        marshal_header_str_field(&mut fields_buf, FIELD_OBJECT_PATH, b'o', &self.object_path);
        marshal_header_str_field(&mut fields_buf, FIELD_INTERFACE, b's', &self.interface);
        marshal_header_str_field(&mut fields_buf, FIELD_MEMBER, b's', &self.member);
        if let Some(dest) = &self.destination {
            marshal_header_str_field(&mut fields_buf, FIELD_DESTINATION, b's', dest);
        }
        if !self.signature.is_empty() {
            marshal_header_sig_field(&mut fields_buf, &self.signature);
        }

        let fields_len_u32 =
            u32::try_from(fields_buf.len()).map_err(|_| DbusWireError::LengthMismatch)?;
        let body_len_u32 =
            u32::try_from(self.body.len()).map_err(|_| DbusWireError::LengthMismatch)?;

        let mut wire =
            Vec::with_capacity(DBUS_HEADER_FIELDS_OFFSET + fields_buf.len() + 16 + self.body.len());
        wire.push(self.endian as u8);
        wire.push(self.msg_type as u8);
        wire.push(self.flags);
        wire.push(DBUS_PROTOCOL_VERSION);
        wire.extend_from_slice(&body_len_u32.to_le_bytes());
        wire.extend_from_slice(&self.serial.to_le_bytes());
        wire.extend_from_slice(&fields_len_u32.to_le_bytes());

        wire.extend_from_slice(&fields_buf);
        // Align end of header to 8-byte boundary (relative to byte 0, where offset 16 is already 16-byte aligned).
        pad_vec_to_align(&mut wire, 8);
        wire.extend_from_slice(&self.body);
        Ok(wire)
    }

    /// Parses and validates a little-endian D-Bus v1 wire frame back into a [`DbusMessage`].
    ///
    /// # Errors
    /// Returns [`DbusWireError`] on truncation, bad alignment padding, or malformed header variants.
    pub fn decode(wire: &[u8]) -> Result<Self, DbusWireError> {
        if wire.len() < DBUS_HEADER_FIELDS_OFFSET {
            return Err(DbusWireError::Truncated);
        }
        if wire[0] != DbusEndian::Little as u8 {
            return Err(DbusWireError::UnsupportedEndian(wire[0]));
        }
        let msg_type =
            DbusMessageType::from_u8(wire[1]).ok_or(DbusWireError::InvalidMessageType(wire[1]))?;
        let flags = wire[2];
        if wire[3] != DBUS_PROTOCOL_VERSION {
            return Err(DbusWireError::UnsupportedVersion(wire[3]));
        }
        let body_len = read_u32_le(&wire[4..8]) as usize;
        let serial = read_u32_le(&wire[8..12]);
        if serial == 0 {
            return Err(DbusWireError::ZeroSerial);
        }
        let fields_len = read_u32_le(&wire[12..16]) as usize;
        let raw_header_end = DBUS_HEADER_FIELDS_OFFSET
            .checked_add(fields_len)
            .ok_or(DbusWireError::LengthMismatch)?;
        let aligned_body_start = raw_header_end
            .checked_next_multiple_of(8)
            .ok_or(DbusWireError::LengthMismatch)?;
        let expected_total = aligned_body_start
            .checked_add(body_len)
            .ok_or(DbusWireError::LengthMismatch)?;
        if wire.len() != expected_total {
            return Err(if wire.len() < expected_total {
                DbusWireError::Truncated
            } else {
                DbusWireError::LengthMismatch
            });
        }
        verify_zero_padding(&wire[raw_header_end..aligned_body_start])?;

        let parsed = parse_header_fields(&wire[DBUS_HEADER_FIELDS_OFFSET..raw_header_end])?;
        validate_common_headers(
            serial,
            &parsed.object_path,
            &parsed.interface,
            &parsed.member,
            &parsed.signature,
        )?;

        Ok(Self {
            endian: DbusEndian::Little,
            msg_type,
            flags,
            serial,
            object_path: parsed.object_path,
            interface: parsed.interface,
            member: parsed.member,
            destination: parsed.destination,
            signature: parsed.signature,
            body: wire[aligned_body_start..].to_vec(),
        })
    }
}

#[derive(Default)]
struct ParsedHeaders {
    object_path: String,
    interface: String,
    member: String,
    destination: Option<String>,
    signature: String,
}

fn parse_header_fields(fields_slice: &[u8]) -> Result<ParsedHeaders, DbusWireError> {
    let mut out = ParsedHeaders::default();
    let mut cursor = 0usize;
    while cursor < fields_slice.len() {
        let aligned = cursor
            .checked_next_multiple_of(8)
            .ok_or(DbusWireError::MalformedHeaderField)?;
        if aligned > fields_slice.len() {
            return Err(DbusWireError::MalformedHeaderField);
        }
        verify_zero_padding(&fields_slice[cursor..aligned])?;
        cursor = aligned;

        let hdr = fields_slice
            .get(cursor..cursor + 4)
            .ok_or(DbusWireError::Truncated)?;
        let code = hdr[0];
        if hdr[1] != 1 || hdr[3] != 0 {
            return Err(DbusWireError::MalformedHeaderField);
        }
        let sig_byte = hdr[2];
        cursor += 4;

        cursor = decode_one_field(&mut out, fields_slice, cursor, code, sig_byte)?;
    }
    Ok(out)
}

fn decode_one_field(
    out: &mut ParsedHeaders,
    buf: &[u8],
    cursor: usize,
    code: u8,
    sig_byte: u8,
) -> Result<usize, DbusWireError> {
    match (code, sig_byte) {
        (FIELD_OBJECT_PATH, b'o') => {
            let (val, next) = unmarshal_dbus_string(buf, cursor)?;
            out.object_path = val;
            Ok(next)
        }
        (FIELD_INTERFACE, b's') => {
            let (val, next) = unmarshal_dbus_string(buf, cursor)?;
            out.interface = val;
            Ok(next)
        }
        (FIELD_MEMBER, b's') => {
            let (val, next) = unmarshal_dbus_string(buf, cursor)?;
            out.member = val;
            Ok(next)
        }
        (FIELD_DESTINATION, b's') => {
            let (val, next) = unmarshal_dbus_string(buf, cursor)?;
            out.destination = Some(val);
            Ok(next)
        }
        (FIELD_SIGNATURE, b'g') => {
            let len = usize::from(*buf.get(cursor).ok_or(DbusWireError::Truncated)?);
            let start = cursor + 1;
            let end = start + len;
            let raw = buf.get(start..=end).ok_or(DbusWireError::Truncated)?;
            if raw[len] != 0 {
                return Err(DbusWireError::MalformedHeaderField);
            }
            out.signature = std::str::from_utf8(&raw[..len])
                .map_err(|_| DbusWireError::MalformedHeaderField)?
                .to_owned();
            Ok(end + 1)
        }
        _ => Err(DbusWireError::MalformedHeaderField),
    }
}

fn unmarshal_dbus_string(buf: &[u8], cursor: usize) -> Result<(String, usize), DbusWireError> {
    // Cursor is at `struct_start + 4`, already 4-byte aligned.
    let len_bytes = buf
        .get(cursor..cursor + 4)
        .ok_or(DbusWireError::Truncated)?;
    let str_len = read_u32_le(len_bytes) as usize;
    let start = cursor + 4;
    let end = start
        .checked_add(str_len)
        .ok_or(DbusWireError::MalformedHeaderField)?;
    let slice_with_nul = buf.get(start..=end).ok_or(DbusWireError::Truncated)?;
    if slice_with_nul[str_len] != 0 {
        return Err(DbusWireError::MalformedHeaderField);
    }
    let text = std::str::from_utf8(&slice_with_nul[..str_len])
        .map_err(|_| DbusWireError::MalformedHeaderField)?
        .to_owned();
    Ok((text, end + 1))
}

fn marshal_header_str_field(dst: &mut Vec<u8>, field_code: u8, variant_sig: u8, value: &str) {
    // Align each `(yv)` struct element to an 8-byte boundary inside `a(yv)` (which starts at offset 16).
    pad_vec_to_align(dst, 8);
    dst.push(field_code);
    dst.extend_from_slice(&[1, variant_sig, 0]);
    marshal_dbus_string(dst, value);
}

fn marshal_header_sig_field(dst: &mut Vec<u8>, sig: &str) {
    pad_vec_to_align(dst, 8);
    dst.push(FIELD_SIGNATURE);
    dst.extend_from_slice(&[1, b'g', 0]);
    let len_u8 = u8::try_from(sig.len()).unwrap_or(0);
    dst.push(len_u8);
    dst.extend_from_slice(sig.as_bytes());
    dst.push(0);
}

fn marshal_dbus_string(dst: &mut Vec<u8>, value: &str) {
    pad_vec_to_align(dst, 4);
    let len_u32 = u32::try_from(value.len()).unwrap_or(0);
    dst.extend_from_slice(&len_u32.to_le_bytes());
    dst.extend_from_slice(value.as_bytes());
    dst.push(0);
}

fn pad_vec_to_align(dst: &mut Vec<u8>, align: usize) {
    let rem = dst.len() % align;
    if rem != 0 {
        dst.resize(dst.len() + (align - rem), 0);
    }
}

fn verify_zero_padding(pad: &[u8]) -> Result<(), DbusWireError> {
    if pad.iter().all(|&b| b == 0) {
        Ok(())
    } else {
        Err(DbusWireError::NonZeroAlignmentPadding)
    }
}

fn validate_common_headers(
    serial: u32,
    object_path: &str,
    interface: &str,
    member: &str,
    signature: &str,
) -> Result<(), DbusWireError> {
    if serial == 0 {
        return Err(DbusWireError::ZeroSerial);
    }
    if !is_valid_dbus_object_path(object_path) {
        return Err(DbusWireError::InvalidObjectPath(object_path.to_owned()));
    }
    if interface.is_empty() || interface.as_bytes().contains(&0) || !interface.contains('.') {
        return Err(DbusWireError::InvalidHeaderString("INTERFACE"));
    }
    if member.is_empty() || member.as_bytes().contains(&0) || member.contains('.') {
        return Err(DbusWireError::InvalidHeaderString("MEMBER"));
    }
    if signature.len() > 255 || signature.as_bytes().contains(&0) {
        return Err(DbusWireError::SignatureTooLong(signature.len()));
    }
    Ok(())
}

/// Validates a D-Bus `OBJECT_PATH` per D-Bus Specification Section "Valid Object Paths".
#[must_use]
pub fn is_valid_dbus_object_path(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    if !path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    path.split('/')
        .skip(1)
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

fn read_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

// ============================================================================
// AT-SPI2 Delta Batcher, Dormant-First Bridge & Physical-Caret IME Anchor
// ============================================================================

/// Semantic accessibility widget role mapped onto `UIA` / `NSAccessibility` / `AT-SPI2`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum A11yRole {
    #[default]
    Panel = 1,
    Window = 2,
    Button = 3,
    Label = 4,
    TextInput = 5,
    CodeEditor = 6,
    ListItem = 7,
    TreeItem = 8,
    Tab = 9,
    Terminal = 10,
}

/// Single semantic accessibility tree mutation queued for assistive technologies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A11yNodeDelta {
    pub node_id: u32,
    pub role: A11yRole,
    pub label: String,
    pub bounds_px: DamageRect,
    pub focused: bool,
    pub removed: bool,
}

/// Bounded `1,024`-slot accessibility delta queue marshaled over `AT-SPI2` D-Bus on flush.
#[derive(Debug, Clone, Default)]
pub struct A11yDirtyBatch {
    deltas: Vec<A11yNodeDelta>,
}

impl A11yDirtyBatch {
    /// Creates an empty accessibility delta batch.
    #[must_use]
    pub const fn new() -> Self {
        Self { deltas: Vec::new() }
    }

    /// Appends `delta` if capacity (`1,024`) permits, returning `true` when queued.
    pub fn push(&mut self, delta: A11yNodeDelta) -> bool {
        if self.deltas.len() >= MAX_A11Y_DIRTY_BATCH {
            return false;
        }
        self.deltas.push(delta);
        true
    }

    /// Queued semantic deltas.
    #[must_use]
    pub fn deltas(&self) -> &[A11yNodeDelta] {
        &self.deltas
    }

    /// Number of queued semantic deltas.
    #[must_use]
    pub fn len(&self) -> usize {
        self.deltas.len()
    }

    /// Returns `true` when no semantic deltas are pending.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.deltas.is_empty()
    }

    /// Clears all queued deltas.
    pub fn clear(&mut self) {
        self.deltas.clear();
    }

    /// Marshals every queued delta into a little-endian Linux `AT-SPI2` D-Bus `Signal` wire frame.
    ///
    /// # Errors
    /// Returns [`DbusWireError`] if `app_root_path` is not a valid D-Bus object path prefix.
    pub fn encode_atspi_wire_frames(
        &self,
        app_root_path: &str,
        next_serial: &mut u32,
    ) -> Result<Vec<Vec<u8>>, DbusWireError> {
        let trimmed_root = app_root_path.trim_end_matches('/');
        let mut frames = Vec::with_capacity(self.deltas.len());
        for delta in &self.deltas {
            if *next_serial == 0 {
                *next_serial = 1;
            }
            let serial = *next_serial;
            *next_serial = next_serial.wrapping_add(1).max(1);

            let obj_path = format!("{trimmed_root}/node_{}", delta.node_id);
            let mut body_builder = DbusBodyBuilder::new();
            body_builder.push_u32(delta.role as u32);
            body_builder.push_string(&delta.label)?;
            body_builder.push_i32(delta.bounds_px.x);
            body_builder.push_i32(delta.bounds_px.y);
            body_builder.push_i32(delta.bounds_px.w);
            body_builder.push_i32(delta.bounds_px.h);
            body_builder.push_bool(delta.focused);
            body_builder.push_bool(delta.removed);
            let (sig, body) = body_builder.finish();

            let member = if delta.removed {
                "ChildrenChanged"
            } else {
                "PropertyChange"
            };
            let msg = DbusMessage::new_signal(
                serial,
                &obj_path,
                "org.a11y.atspi.Event.Object",
                member,
                &sig,
                body,
            )?;
            frames.push(msg.encode()?);
        }
        Ok(frames)
    }
}

/// Physical wrapped caret and line-exclusion anchor published to OS IME candidate popups
/// (`imm32` `CFS_EXCLUDE`, macOS `NSTextInputClient`, Wayland `zwp_text_input_v3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImeCandidateRect {
    /// Physical device-pixel caret rectangle `[x, y, w, h]`.
    pub caret_px: DamageRect,
    /// Physical line exclusion box so CJK candidate popups never obscure active text.
    pub exclusion_line_px: DamageRect,
    /// Display scale factor in `UQ8.8` fixed-point (`256 == 1.0x`, `384 == 1.5x`).
    pub scale_factor_q8_8: u16,
    /// Whether an active pre-edit composition string is currently open.
    pub preedit_active: bool,
}

impl ImeCandidateRect {
    /// Constructs a physical caret IME anchor at `scale_factor`.
    #[must_use]
    pub fn from_caret(
        caret_px: DamageRect,
        exclusion_line_px: DamageRect,
        scale_factor: f32,
        preedit_active: bool,
    ) -> Self {
        let clamped_scale = scale_factor.clamp(0.5, 8.0);
        let scale_factor_q8_8 = (clamped_scale * 256.0).round() as u16;
        Self {
            caret_px,
            exclusion_line_px,
            scale_factor_q8_8,
            preedit_active,
        }
    }
}

/// Dormant-until-queried OS accessibility & physical-caret IME bridge state.
///
/// Stays `0`-cost dormant until an OS screen reader queries assistive state
/// (`WM_GETOBJECT` / `accessibilityChildren` / `org.a11y.Status.IsEnabled`).
#[derive(Debug, Clone)]
pub struct A11yBridgeState {
    active: bool,
    app_root_path: String,
    next_dbus_serial: u32,
    dirty_batch: A11yDirtyBatch,
    ime_anchor: Option<ImeCandidateRect>,
}

impl Default for A11yBridgeState {
    fn default() -> Self {
        Self::new()
    }
}

impl A11yBridgeState {
    /// Creates a dormant accessibility and IME bridge rooted at `/org/a11y/atspi/accessible`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            active: false,
            app_root_path: "/org/a11y/atspi/accessible".to_owned(),
            next_dbus_serial: 1,
            dirty_batch: A11yDirtyBatch::new(),
            ime_anchor: None,
        }
    }

    /// Returns `true` once an OS assistive client has queried the window.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Activates accessibility delta emission upon receiving an OS assistive query.
    pub fn activate_on_os_query(&mut self) {
        self.active = true;
    }

    /// Queues a semantic delta when active; performs a `0`-alloc no-op while dormant.
    pub fn record_delta(&mut self, delta: A11yNodeDelta) -> bool {
        if !self.active {
            return false;
        }
        self.dirty_batch.push(delta)
    }

    /// Flushes all pending deltas into little-endian `AT-SPI2` D-Bus wire frames.
    ///
    /// # Errors
    /// Returns [`DbusWireError`] if marshaling fails.
    pub fn flush_atspi_frames(&mut self) -> Result<Vec<Vec<u8>>, DbusWireError> {
        if !self.active || self.dirty_batch.is_empty() {
            return Ok(Vec::new());
        }
        let frames = self
            .dirty_batch
            .encode_atspi_wire_frames(&self.app_root_path, &mut self.next_dbus_serial)?;
        self.dirty_batch.clear();
        Ok(frames)
    }

    /// Number of un-flushed semantic deltas currently buffered.
    #[must_use]
    pub fn pending_delta_count(&self) -> usize {
        self.dirty_batch.len()
    }

    /// Updates the physical caret exclusion box for OS IME candidate window placement.
    pub fn set_ime_anchor(&mut self, anchor: Option<ImeCandidateRect>) {
        self.ime_anchor = anchor;
    }

    /// Active physical caret IME candidate anchor, if focused inside an editable surface.
    #[must_use]
    pub const fn ime_anchor(&self) -> Option<ImeCandidateRect> {
        self.ime_anchor
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dbus_wire_message_header_alignment_and_roundtrip() {
        let mut body_builder = DbusBodyBuilder::new();
        body_builder.push_u32(7);
        body_builder
            .push_string("Stage Hunk")
            .expect("valid utf8 string");
        body_builder.push_bool(true);
        let (sig, body) = body_builder.finish();
        assert_eq!(sig, "usb");
        let body_len = body.len();

        let msg = DbusMessage::new_signal(
            42,
            "/org/a11y/atspi/accessible/node_19",
            "org.a11y.atspi.Event.Object",
            "PropertyChange",
            &sig,
            body,
        )
        .expect("construct signal")
        .with_destination("org.a11y.Bus")
        .expect("set destination");

        let wire = msg.encode().expect("encode dbus frame");
        assert_eq!(wire[0], DbusEndian::Little as u8);
        assert_eq!(wire[1], DbusMessageType::Signal as u8);
        assert_eq!(wire[3], DBUS_PROTOCOL_VERSION);

        // Header fields start at 16-byte aligned offset 16, and body starts on an 8-byte boundary.
        let fields_len = read_u32_le(&wire[12..16]) as usize;
        let body_offset = (DBUS_HEADER_FIELDS_OFFSET + fields_len).next_multiple_of(8);
        assert_eq!(body_offset % 8, 0);
        assert_eq!(wire.len(), body_offset + body_len);

        let decoded = DbusMessage::decode(&wire).expect("decode dbus frame");
        assert_eq!(decoded, msg);

        // Validation guards: serial 0 and malformed object paths must fail closed.
        assert_eq!(
            DbusMessage::new_signal(
                0,
                "/org/a11y/root",
                "org.a11y.atspi.Event",
                "StateChanged",
                "",
                Vec::new(),
            )
            .unwrap_err(),
            DbusWireError::ZeroSerial
        );
        assert!(matches!(
            DbusMessage::new_signal(
                1,
                "/org/a11y//trailing/",
                "org.a11y.atspi.Event",
                "StateChanged",
                "",
                Vec::new(),
            ),
            Err(DbusWireError::InvalidObjectPath(_))
        ));
    }

    #[test]
    fn dormant_a11y_bridge_and_ime_caret_anchor_lifecycle() {
        let mut bridge = A11yBridgeState::new();
        assert!(!bridge.is_active());

        let sample_delta = A11yNodeDelta {
            node_id: 101,
            role: A11yRole::Button,
            label: "Commit Layer".to_owned(),
            bounds_px: DamageRect::new(24, 40, 140, 28),
            focused: true,
            removed: false,
        };

        // While dormant, recording deltas is a zero-cost no-op.
        assert!(!bridge.record_delta(sample_delta.clone()));
        assert_eq!(bridge.pending_delta_count(), 0);
        assert!(
            bridge
                .flush_atspi_frames()
                .expect("dormant flush")
                .is_empty()
        );

        // Physical-caret IME anchor works independently of assistive screen-reader activation.
        let ime = ImeCandidateRect::from_caret(
            DamageRect::new(320, 184, 2, 20),
            DamageRect::new(120, 184, 600, 20),
            1.5,
            true,
        );
        bridge.set_ime_anchor(Some(ime));
        assert_eq!(
            bridge.ime_anchor().expect("ime anchor").scale_factor_q8_8,
            384
        );

        // Once OS queries assistive tree, deltas queue and flush as valid D-Bus AT-SPI2 signals.
        bridge.activate_on_os_query();
        assert!(bridge.is_active());
        assert!(bridge.record_delta(sample_delta));
        assert_eq!(bridge.pending_delta_count(), 1);

        let frames = bridge.flush_atspi_frames().expect("active flush");
        assert_eq!(frames.len(), 1);
        assert_eq!(bridge.pending_delta_count(), 0);

        let parsed = DbusMessage::decode(&frames[0]).expect("parse emitted atspi signal");
        assert_eq!(parsed.object_path, "/org/a11y/atspi/accessible/node_101");
        assert_eq!(parsed.interface, "org.a11y.atspi.Event.Object");
        assert_eq!(parsed.member, "PropertyChange");
        assert_eq!(parsed.signature, "usiiiibb");
    }
}
