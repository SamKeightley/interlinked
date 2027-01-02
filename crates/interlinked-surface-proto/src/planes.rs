//! URSDP 4-plane live-sharing protocol wire types and deterministic binary codec.
//!
//! - **Plane 1 ([`ModelTwinDelta`]):** Focus-epoch-scoped collaborative model mutations.
//! - **Plane 2 ([`RetainedSceneMirror`]):** Lossless [`UberPrimitiveInstance`] & [`DamageRect`]
//!   retained UI display batches mirroring [`UiFrameOutput`].
//! - **Plane 3 ([`PixelEscapeHatch`]):** Content-addressed tile fallback referencing `drongo-cas`.
//! - **Plane 4 ([`PresenceUpdate`]):** Ephemeral peer cursor, focus label, and viewport telemetry.

use std::fmt;

use drongo_cas::ObjectId;
use interlinked_dispatch::InputOrigin;
use interlinked_model::FocusEpoch;
use mia_gpu::{DamageRect, UberPrimitiveInstance};
use mia_ui::UiFrameOutput;

/// 4-byte protocol magic header (`"URSP"`).
pub const URSDP_MAGIC: [u8; 4] = *b"URSP";

/// Current URSDP wire protocol version.
pub const URSDP_VERSION: u8 = 1;

const TAG_MODEL_TWIN: u8 = 1;
const TAG_RETAINED_SCENE: u8 = 2;
const TAG_PIXEL_TILE: u8 = 3;
const TAG_PRESENCE: u8 = 4;
const TAG_KILL_SWITCH_NOTICE: u8 = 5;

const ORIGIN_HARDWARE_LOCAL: u8 = 0;
const ORIGIN_REMOTE_PEER: u8 = 1;

const UBER_INSTANCE_WIRE_BYTES: usize = 80;
const DAMAGE_RECT_WIRE_BYTES: usize = 16;

/// Errors produced by URSDP wire framing, capability enforcement, and session transport bridging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SurfaceProtoError {
    /// Leading 4-byte magic header did not match [`URSDP_MAGIC`].
    InvalidMagic,
    /// Protocol version byte is unsupported by this build.
    UnsupportedVersion(u8),
    /// Input buffer ended unexpectedly or did not match encoded length metadata.
    Truncated,
    /// Unexpected trailing bytes remained after decoding a valid frame.
    TrailingBytes,
    /// Unknown frame, origin, or boolean discriminant tag byte.
    InvalidTag(u8),
    /// Length-prefixed text field was not valid UTF-8.
    InvalidUtf8,
    /// Offered filename was empty, oversized, contained path traversal, or control characters.
    InvalidFilename,
    /// Wire field violated protocol size or index bounds.
    InvalidBounds(&'static str),
    /// Per-chunk BLAKE3 digest did not match the received chunk payload.
    ChunkHashMismatch { transfer_id: u64, chunk_index: u32 },
    /// Reassembled file BLAKE3 digest did not match the offered root hash.
    RootHashMismatch { transfer_id: u64 },
    /// Chunk referenced an unknown or inactive file transfer identifier.
    UnknownTransfer(u64),
    /// File offer reused an already active or completed transfer identifier.
    DuplicateTransfer(u64),
    /// Host kill-switch is active; remote peer input and transfers are revoked.
    KillSwitchActive,
    /// Capability or delta targeted a stale [`FocusEpoch`].
    StaleFocusEpoch { expected: u64, current: u64 },
    /// Transfer payload size exceeded the capability's byte ceiling.
    PayloadExceedsCap { limit: usize, actual: usize },
    /// Keyed BLAKE3 authentication tag on a [`crate::TransferCapability`] failed verification.
    InvalidTransferMac,
    /// Single-use [`crate::TransferCapability`] was already redeemed (replay rejected).
    TransferAlreadyRedeemed,
    /// Underlying `drongo-mesh` framing or routing error.
    Mesh(String),
    /// Underlying `interlinked-mesh-auth` session AEAD or anti-replay guard error.
    Session(String),
}

impl fmt::Display for SurfaceProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => f.write_str("invalid URSDP magic header"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported URSDP wire version: {v}"),
            Self::Truncated => f.write_str("truncated or malformed URSDP frame payload"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes after decoded frame"),
            Self::InvalidTag(tag) => write!(f, "invalid URSDP discriminant tag: 0x{tag:02x}"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 string in URSDP frame"),
            Self::InvalidFilename => {
                f.write_str("invalid or unsafe filename in collaborative file offer")
            }
            Self::InvalidBounds(msg) => write!(f, "protocol bounds violation: {msg}"),
            Self::ChunkHashMismatch {
                transfer_id,
                chunk_index,
            } => write!(
                f,
                "chunk BLAKE3 hash mismatch for transfer {transfer_id} chunk {chunk_index}"
            ),
            Self::RootHashMismatch { transfer_id } => {
                write!(
                    f,
                    "reassembled file root BLAKE3 hash mismatch for transfer {transfer_id}"
                )
            }
            Self::UnknownTransfer(id) => write!(f, "unknown file transfer id: {id}"),
            Self::DuplicateTransfer(id) => write!(f, "duplicate file transfer id: {id}"),
            Self::KillSwitchActive => {
                f.write_str("host kill-switch is active; remote peer activity is revoked")
            }
            Self::StaleFocusEpoch { expected, current } => write!(
                f,
                "stale focus epoch: expected {expected}, current {current}"
            ),
            Self::PayloadExceedsCap { limit, actual } => write!(
                f,
                "transfer payload ({actual} B) exceeds capability cap ({limit} B)"
            ),
            Self::InvalidTransferMac => {
                f.write_str("transfer capability BLAKE3 MAC verification failed")
            }
            Self::TransferAlreadyRedeemed => {
                f.write_str("transfer capability already redeemed (replay rejected)")
            }
            Self::Mesh(msg) => write!(f, "mesh transport error: {msg}"),
            Self::Session(msg) => write!(f, "session security error: {msg}"),
        }
    }
}

impl std::error::Error for SurfaceProtoError {}

/// Plane 1: Focus-epoch-tagged collaborative buffer text delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelTwinDelta {
    pub seq: u64,
    pub focus_epoch: FocusEpoch,
    pub buffer_id: String,
    pub text: String,
    pub origin: InputOrigin,
}

/// Plane 2: Lossless retained scene display batches and partial-present damage rectangles.
#[derive(Debug, Clone, PartialEq)]
pub struct RetainedSceneMirror {
    pub frame_seq: u64,
    pub viewport_px: [u32; 2],
    pub skipped_idle: bool,
    pub opaque: Vec<UberPrimitiveInstance>,
    pub alpha: Vec<UberPrimitiveInstance>,
    pub damage: Vec<DamageRect>,
}

impl RetainedSceneMirror {
    /// Captures a [`UiFrameOutput`] into a deterministic wire-serializable [`RetainedSceneMirror`].
    #[must_use]
    pub fn from_ui_frame(frame_seq: u64, viewport_px: [u32; 2], output: &UiFrameOutput) -> Self {
        Self {
            frame_seq,
            viewport_px,
            skipped_idle: output.skipped_idle,
            opaque: output.opaque_instances.clone(),
            alpha: output.alpha_instances.clone(),
            damage: output.damage.clone(),
        }
    }

    /// Reconstructs a [`UiFrameOutput`] suitable for local Tier-C or GPU rasterization.
    #[must_use]
    pub fn to_ui_frame_output(&self) -> UiFrameOutput {
        UiFrameOutput {
            opaque_instances: self.opaque.clone(),
            alpha_instances: self.alpha.clone(),
            damage: self.damage.clone(),
            frame_fingerprint: self.frame_seq,
            skipped_idle: self.skipped_idle,
        }
    }
}

/// Plane 3: Content-addressed raster tile escape hatch referencing `drongo-cas`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelEscapeHatch {
    pub tile_x: u16,
    pub tile_y: u16,
    pub tile_size: u16,
    pub cas_oid: ObjectId,
}

/// Plane 4: Ephemeral remote peer cursor, focused element label, and viewport telemetry.
#[derive(Debug, Clone, PartialEq)]
pub struct PresenceUpdate {
    pub peer_key_id: [u8; 32],
    pub cursor_px: [f32; 2],
    pub focused_label: String,
    pub viewport_px: [u32; 2],
}

/// Top-level URSDP live-sharing wire frame spanning all four planes plus kill-switch notice.
#[derive(Debug, Clone, PartialEq)]
pub enum UrsdpFrame {
    ModelTwin(ModelTwinDelta),
    RetainedScene(RetainedSceneMirror),
    PixelTile(PixelEscapeHatch),
    Presence(PresenceUpdate),
    KillSwitchNotice { revoked_at_epoch: u64 },
}

impl UrsdpFrame {
    /// Serializes this frame into deterministic little-endian binary bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&URSDP_MAGIC);
        out.push(URSDP_VERSION);
        match self {
            Self::ModelTwin(delta) => {
                out.push(TAG_MODEL_TWIN);
                encode_model_twin(&mut out, delta);
            }
            Self::RetainedScene(scene) => {
                out.push(TAG_RETAINED_SCENE);
                encode_retained_scene(&mut out, scene);
            }
            Self::PixelTile(tile) => {
                out.push(TAG_PIXEL_TILE);
                encode_pixel_tile(&mut out, tile);
            }
            Self::Presence(presence) => {
                out.push(TAG_PRESENCE);
                encode_presence(&mut out, presence);
            }
            Self::KillSwitchNotice { revoked_at_epoch } => {
                out.push(TAG_KILL_SWITCH_NOTICE);
                out.extend_from_slice(&revoked_at_epoch.to_le_bytes());
            }
        }
        out
    }

    /// Decodes a deterministic binary [`UrsdpFrame`].
    pub fn decode(bytes: &[u8]) -> Result<Self, SurfaceProtoError> {
        let mut reader = ByteReader::new(bytes);
        let magic = reader.read_fixed::<4>()?;
        if magic != URSDP_MAGIC {
            return Err(SurfaceProtoError::InvalidMagic);
        }
        let version = reader.read_u8()?;
        if version != URSDP_VERSION {
            return Err(SurfaceProtoError::UnsupportedVersion(version));
        }
        let tag = reader.read_u8()?;
        let frame = match tag {
            TAG_MODEL_TWIN => Self::ModelTwin(decode_model_twin(&mut reader)?),
            TAG_RETAINED_SCENE => Self::RetainedScene(decode_retained_scene(&mut reader)?),
            TAG_PIXEL_TILE => Self::PixelTile(decode_pixel_tile(&mut reader)?),
            TAG_PRESENCE => Self::Presence(decode_presence(&mut reader)?),
            TAG_KILL_SWITCH_NOTICE => Self::KillSwitchNotice {
                revoked_at_epoch: reader.read_u64()?,
            },
            other => return Err(SurfaceProtoError::InvalidTag(other)),
        };
        if reader.remaining() != 0 {
            return Err(SurfaceProtoError::Truncated);
        }
        Ok(frame)
    }
}

fn encode_str(out: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    let take = s.len().min(len as usize);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&s.as_bytes()[..take]);
}

fn encode_model_twin(out: &mut Vec<u8>, delta: &ModelTwinDelta) {
    out.extend_from_slice(&delta.seq.to_le_bytes());
    out.extend_from_slice(&delta.focus_epoch.raw().to_le_bytes());
    encode_str(out, &delta.buffer_id);
    encode_str(out, &delta.text);
    match delta.origin {
        InputOrigin::HardwareLocal => out.push(ORIGIN_HARDWARE_LOCAL),
        InputOrigin::RemotePeer { peer_key_id } => {
            out.push(ORIGIN_REMOTE_PEER);
            out.extend_from_slice(&peer_key_id);
        }
    }
}

fn decode_model_twin(reader: &mut ByteReader<'_>) -> Result<ModelTwinDelta, SurfaceProtoError> {
    let seq = reader.read_u64()?;
    let focus_epoch = FocusEpoch::new(reader.read_u64()?);
    let buffer_id = reader.read_string()?;
    let text = reader.read_string()?;
    let origin = match reader.read_u8()? {
        ORIGIN_HARDWARE_LOCAL => InputOrigin::HardwareLocal,
        ORIGIN_REMOTE_PEER => InputOrigin::RemotePeer {
            peer_key_id: reader.read_fixed::<32>()?,
        },
        other => return Err(SurfaceProtoError::InvalidTag(other)),
    };
    Ok(ModelTwinDelta {
        seq,
        focus_epoch,
        buffer_id,
        text,
        origin,
    })
}

fn encode_f32x4(out: &mut Vec<u8>, vals: [f32; 4]) {
    for v in vals {
        out.extend_from_slice(&v.to_bits().to_le_bytes());
    }
}

fn encode_uber_instance(out: &mut Vec<u8>, inst: &UberPrimitiveInstance) {
    encode_f32x4(out, inst.bounds_px);
    encode_f32x4(out, inst.clip_px);
    encode_f32x4(out, inst.param_a);
    encode_f32x4(out, inst.param_b);
    out.extend_from_slice(&inst.color_fill.to_le_bytes());
    out.extend_from_slice(&inst.color_alt.to_le_bytes());
    out.extend_from_slice(&inst.kind_tex_flags.to_le_bytes());
    out.extend_from_slice(&inst.z_order.to_le_bytes());
}

fn decode_f32x4(reader: &mut ByteReader<'_>) -> Result<[f32; 4], SurfaceProtoError> {
    Ok([
        reader.read_f32()?,
        reader.read_f32()?,
        reader.read_f32()?,
        reader.read_f32()?,
    ])
}

fn decode_uber_instance(
    reader: &mut ByteReader<'_>,
) -> Result<UberPrimitiveInstance, SurfaceProtoError> {
    let bounds_px = decode_f32x4(reader)?;
    let clip_px = decode_f32x4(reader)?;
    let param_a = decode_f32x4(reader)?;
    let param_b = decode_f32x4(reader)?;
    let color_fill = reader.read_u32()?;
    let color_alt = reader.read_u32()?;
    let kind_tex_flags = reader.read_u32()?;
    let z_order = reader.read_u32()?;
    Ok(UberPrimitiveInstance {
        bounds_px,
        clip_px,
        param_a,
        param_b,
        color_fill,
        color_alt,
        kind_tex_flags,
        z_order,
    })
}

fn encode_damage_rect(out: &mut Vec<u8>, rect: DamageRect) {
    out.extend_from_slice(&rect.x.to_le_bytes());
    out.extend_from_slice(&rect.y.to_le_bytes());
    out.extend_from_slice(&rect.w.to_le_bytes());
    out.extend_from_slice(&rect.h.to_le_bytes());
}

fn decode_damage_rect(reader: &mut ByteReader<'_>) -> Result<DamageRect, SurfaceProtoError> {
    Ok(DamageRect {
        x: reader.read_i32()?,
        y: reader.read_i32()?,
        w: reader.read_i32()?,
        h: reader.read_i32()?,
    })
}

fn encode_retained_scene(out: &mut Vec<u8>, scene: &RetainedSceneMirror) {
    let opaque_len = u32::try_from(scene.opaque.len()).unwrap_or(u32::MAX);
    let alpha_len = u32::try_from(scene.alpha.len()).unwrap_or(u32::MAX);
    let damage_len = u32::try_from(scene.damage.len()).unwrap_or(u32::MAX);
    let reserve = (opaque_len as usize)
        .saturating_add(alpha_len as usize)
        .saturating_mul(UBER_INSTANCE_WIRE_BYTES)
        .saturating_add((damage_len as usize).saturating_mul(DAMAGE_RECT_WIRE_BYTES))
        .saturating_add(29);
    out.reserve(reserve);

    out.extend_from_slice(&scene.frame_seq.to_le_bytes());
    out.extend_from_slice(&scene.viewport_px[0].to_le_bytes());
    out.extend_from_slice(&scene.viewport_px[1].to_le_bytes());
    out.push(u8::from(scene.skipped_idle));

    out.extend_from_slice(&opaque_len.to_le_bytes());
    for inst in scene.opaque.iter().take(opaque_len as usize) {
        encode_uber_instance(out, inst);
    }

    out.extend_from_slice(&alpha_len.to_le_bytes());
    for inst in scene.alpha.iter().take(alpha_len as usize) {
        encode_uber_instance(out, inst);
    }

    out.extend_from_slice(&damage_len.to_le_bytes());
    for &rect in scene.damage.iter().take(damage_len as usize) {
        encode_damage_rect(out, rect);
    }
}

fn decode_instance_vec(
    reader: &mut ByteReader<'_>,
) -> Result<Vec<UberPrimitiveInstance>, SurfaceProtoError> {
    let count = reader.read_u32()? as usize;
    let needed = count
        .checked_mul(UBER_INSTANCE_WIRE_BYTES)
        .ok_or(SurfaceProtoError::Truncated)?;
    if reader.remaining() < needed {
        return Err(SurfaceProtoError::Truncated);
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(decode_uber_instance(reader)?);
    }
    Ok(items)
}

fn decode_damage_vec(reader: &mut ByteReader<'_>) -> Result<Vec<DamageRect>, SurfaceProtoError> {
    let count = reader.read_u32()? as usize;
    let needed = count
        .checked_mul(DAMAGE_RECT_WIRE_BYTES)
        .ok_or(SurfaceProtoError::Truncated)?;
    if reader.remaining() < needed {
        return Err(SurfaceProtoError::Truncated);
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(decode_damage_rect(reader)?);
    }
    Ok(items)
}

fn decode_retained_scene(
    reader: &mut ByteReader<'_>,
) -> Result<RetainedSceneMirror, SurfaceProtoError> {
    let frame_seq = reader.read_u64()?;
    let viewport_px = [reader.read_u32()?, reader.read_u32()?];
    let skipped_idle = match reader.read_u8()? {
        0 => false,
        1 => true,
        other => return Err(SurfaceProtoError::InvalidTag(other)),
    };
    let opaque = decode_instance_vec(reader)?;
    let alpha = decode_instance_vec(reader)?;
    let damage = decode_damage_vec(reader)?;
    Ok(RetainedSceneMirror {
        frame_seq,
        viewport_px,
        skipped_idle,
        opaque,
        alpha,
        damage,
    })
}

fn encode_pixel_tile(out: &mut Vec<u8>, tile: &PixelEscapeHatch) {
    out.extend_from_slice(&tile.tile_x.to_le_bytes());
    out.extend_from_slice(&tile.tile_y.to_le_bytes());
    out.extend_from_slice(&tile.tile_size.to_le_bytes());
    out.extend_from_slice(&tile.cas_oid.0);
}

fn decode_pixel_tile(reader: &mut ByteReader<'_>) -> Result<PixelEscapeHatch, SurfaceProtoError> {
    Ok(PixelEscapeHatch {
        tile_x: reader.read_u16()?,
        tile_y: reader.read_u16()?,
        tile_size: reader.read_u16()?,
        cas_oid: ObjectId(reader.read_fixed::<32>()?),
    })
}

fn encode_presence(out: &mut Vec<u8>, presence: &PresenceUpdate) {
    out.extend_from_slice(&presence.peer_key_id);
    out.extend_from_slice(&presence.cursor_px[0].to_bits().to_le_bytes());
    out.extend_from_slice(&presence.cursor_px[1].to_bits().to_le_bytes());
    encode_str(out, &presence.focused_label);
    out.extend_from_slice(&presence.viewport_px[0].to_le_bytes());
    out.extend_from_slice(&presence.viewport_px[1].to_le_bytes());
}

fn decode_presence(reader: &mut ByteReader<'_>) -> Result<PresenceUpdate, SurfaceProtoError> {
    let peer_key_id = reader.read_fixed::<32>()?;
    let cursor_px = [reader.read_f32()?, reader.read_f32()?];
    let focused_label = reader.read_string()?;
    let viewport_px = [reader.read_u32()?, reader.read_u32()?];
    Ok(PresenceUpdate {
        peer_key_id,
        cursor_px,
        focused_label,
        viewport_px,
    })
}

struct ByteReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], SurfaceProtoError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(SurfaceProtoError::Truncated)?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(SurfaceProtoError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], SurfaceProtoError> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, SurfaceProtoError> {
        Ok(self.read_fixed::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16, SurfaceProtoError> {
        Ok(u16::from_le_bytes(self.read_fixed::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, SurfaceProtoError> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_i32(&mut self) -> Result<i32, SurfaceProtoError> {
        Ok(i32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, SurfaceProtoError> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_f32(&mut self) -> Result<f32, SurfaceProtoError> {
        Ok(f32::from_bits(self.read_u32()?))
    }

    fn read_string(&mut self) -> Result<String, SurfaceProtoError> {
        let len = self.read_u32()? as usize;
        let bytes = self.read_slice(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| SurfaceProtoError::InvalidUtf8)
    }
}
