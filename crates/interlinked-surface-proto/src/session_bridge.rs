//! Sans-I/O bridge sealing and opening [`UrsdpFrame`] payloads over priority-multiplexed
//! `drongo-mesh` [`WireFrame`] envelopes and live `interlinked-mesh-auth` [`Session`] ciphers.

use std::time::Instant;

use drongo_mesh::{ChannelTag, MeshError, WireFrame};
use interlinked_mesh_auth::Session;

use crate::planes::{SurfaceProtoError, UrsdpFrame};

fn channel_and_sequence(frame: &UrsdpFrame) -> (ChannelTag, u64) {
    match frame {
        UrsdpFrame::ModelTwin(delta) => (ChannelTag::IntentLease, delta.seq),
        UrsdpFrame::Presence(_) => (ChannelTag::IntentLease, 0),
        UrsdpFrame::KillSwitchNotice { revoked_at_epoch } => {
            (ChannelTag::IntentLease, *revoked_at_epoch)
        }
        UrsdpFrame::RetainedScene(scene) => (ChannelTag::BulkCas, scene.frame_seq),
        UrsdpFrame::PixelTile(tile) => {
            let seq = (u64::from(tile.tile_x) << 16) | u64::from(tile.tile_y);
            (ChannelTag::BulkCas, seq)
        }
    }
}

pub(crate) fn map_mesh_error(err: MeshError) -> SurfaceProtoError {
    match err {
        MeshError::SessionGuard(msg) => SurfaceProtoError::Session(msg),
        MeshError::SessionDecryptionFailed => SurfaceProtoError::Session(err.to_string()),
        other => SurfaceProtoError::Mesh(other.to_string()),
    }
}

/// Encodes `frame` into a priority-tagged [`WireFrame`] (`IntentLease` for Plane 1/4/KillSwitch,
/// `BulkCas` for Plane 2/3) and seals it through `session`.
pub fn seal_ursdp_frame(
    frame: &UrsdpFrame,
    session: &mut Session,
    now: Instant,
) -> Result<Vec<u8>, SurfaceProtoError> {
    let (channel, sequence) = channel_and_sequence(frame);
    let wire = WireFrame::new(channel, sequence, frame.encode());
    wire.seal_session(session, now).map_err(map_mesh_error)
}

/// Opens, authenticates, anti-replay verifies, and decodes a sealed [`UrsdpFrame`] packet from
/// `session`, validating that its [`ChannelTag`] matches its URSDP plane assignment.
pub fn open_ursdp_frame(
    packet: &[u8],
    session: &mut Session,
    now: Instant,
) -> Result<UrsdpFrame, SurfaceProtoError> {
    let wire = WireFrame::open_session(packet, session, now).map_err(map_mesh_error)?;
    let frame = UrsdpFrame::decode(&wire.payload)?;
    let (expected_channel, _) = channel_and_sequence(&frame);
    if wire.channel != expected_channel {
        return Err(SurfaceProtoError::InvalidTag(wire.channel as u8));
    }
    Ok(frame)
}
