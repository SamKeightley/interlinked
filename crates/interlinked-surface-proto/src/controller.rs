//! 100% Sans-I/O URSDP Live Share host and guest controllers.
//!
//! - [`HostShareController`]: Owns the authoritative [`DispatchState`], monotonic
//!   [`HostKillSwitch`], single-use `FocusEpoch`-bound [`TransferAuthority`], [`PolicyGate`],
//!   and ephemeral remote peer presence map.
//! - [`GuestShareController`]: Mirrors Plane-2 [`RetainedSceneMirror`] frames onto an
//!   incremental Tier-C [`PersistentCpuSurface`], builds Plane-1 [`ModelTwinDelta`] edits and
//!   Plane-4 [`PresenceUpdate`] telemetry, and latches disconnect on [`UrsdpFrame::KillSwitchNotice`].

use std::collections::BTreeMap;

use interlinked_dispatch::{
    AgentGrantFlags, AuthorizedIntent, DispatchState, InputOrigin, MutateBufferCap, PolicyGate,
    Principal, reduce_intent,
};
use interlinked_model::FocusEpoch;
use mia_ui::{FontAtlas, PersistentCpuSurface, SlugScene, UiFrameOutput, golden_frame_fnv1a};

use crate::planes::{
    ModelTwinDelta, PresenceUpdate, RetainedSceneMirror, SurfaceProtoError, UrsdpFrame,
};
use crate::security::{HostKillSwitch, TransferAuthority, TransferCapability};

const REMOTE_EDIT_MIN_AUTONOMY: u8 = 1;

/// Deterministic outcome produced by [`HostShareController::handle_remote_frame`].
#[derive(Debug, Clone, PartialEq)]
pub enum HostShareAction {
    /// A remote Plane-1 [`ModelTwinDelta`] passed kill-switch and policy gates and mutated state.
    AppliedBufferEdit { buffer_id: String, epoch: u64 },
    /// A remote Plane-4 [`PresenceUpdate`] was recorded in the host presence table.
    UpdatedPeerPresence(PresenceUpdate),
    /// The frame was blocked because the monotonic [`HostKillSwitch`] is active.
    RejectedByKillSwitch,
    /// The frame failed [`PolicyGate`] authorization or Ring-1 reducer validation.
    RejectedByPolicy(String),
    /// The frame type is not actionable on the host ingress path.
    Ignored,
}

/// 100% Sans-I/O host-side URSDP live-sharing controller.
#[derive(Debug, Clone)]
pub struct HostShareController {
    kill_switch: HostKillSwitch,
    transfer_auth: TransferAuthority,
    gate: PolicyGate,
    state: DispatchState,
    frame_seq: u64,
    peer_presences: BTreeMap<[u8; 32], PresenceUpdate>,
}

impl HostShareController {
    /// Constructs a new host controller with an armed kill-switch and keyed transfer authority.
    #[must_use]
    pub fn new(transfer_secret: [u8; 32]) -> Self {
        Self {
            kill_switch: HostKillSwitch::new(),
            transfer_auth: TransferAuthority::new(transfer_secret),
            gate: PolicyGate,
            state: DispatchState::new(),
            frame_seq: 0,
            peer_presences: BTreeMap::new(),
        }
    }

    /// Increments the monotonic frame sequence and captures `output` into a Plane-2
    /// [`UrsdpFrame::RetainedScene`].
    #[must_use]
    pub fn publish_scene_frame(
        &mut self,
        viewport_px: [u32; 2],
        output: &UiFrameOutput,
    ) -> UrsdpFrame {
        self.frame_seq = self.frame_seq.saturating_add(1);
        UrsdpFrame::RetainedScene(RetainedSceneMirror::from_ui_frame(
            self.frame_seq,
            viewport_px,
            output,
        ))
    }

    /// Processes an incoming peer [`UrsdpFrame`] against the host kill-switch, [`PolicyGate`],
    /// and pure Ring-1 [`DispatchState`] reducer.
    pub fn handle_remote_frame(
        &mut self,
        remote_principal: Principal,
        frame: UrsdpFrame,
    ) -> HostShareAction {
        if self
            .kill_switch
            .check_remote_allowed(remote_principal.origin)
            .is_err()
        {
            return HostShareAction::RejectedByKillSwitch;
        }

        match frame {
            UrsdpFrame::ModelTwin(delta) => self.apply_model_twin(remote_principal, delta),
            UrsdpFrame::Presence(presence) => {
                self.peer_presences
                    .insert(presence.peer_key_id, presence.clone());
                HostShareAction::UpdatedPeerPresence(presence)
            }
            UrsdpFrame::RetainedScene(_)
            | UrsdpFrame::PixelTile(_)
            | UrsdpFrame::KillSwitchNotice { .. } => HostShareAction::Ignored,
        }
    }

    fn apply_model_twin(
        &mut self,
        remote_principal: Principal,
        delta: ModelTwinDelta,
    ) -> HostShareAction {
        if self.kill_switch.check_remote_allowed(delta.origin).is_err() {
            return HostShareAction::RejectedByKillSwitch;
        }

        let _ = self.gate;
        let auth = match PolicyGate::authorize_mutation_with_grants::<MutateBufferCap>(
            remote_principal,
            REMOTE_EDIT_MIN_AUTONOMY,
            false,
            AgentGrantFlags::WRITE_FS,
        ) {
            Ok(auth) => auth,
            Err(err) => return HostShareAction::RejectedByPolicy(err.to_string()),
        };

        let buffer_id = delta.buffer_id;
        let intent = AuthorizedIntent::UpsertBufferText {
            auth,
            buffer_id: buffer_id.clone(),
            text: delta.text,
        };
        match reduce_intent(&mut self.state, intent) {
            Ok((tx, _effects, _mask)) => HostShareAction::AppliedBufferEdit {
                buffer_id,
                epoch: tx.epoch,
            },
            Err(err) => HostShareAction::RejectedByPolicy(err.to_string()),
        }
    }

    /// Mints a single-use [`TransferCapability`] bound to the host's current [`FocusEpoch`].
    #[must_use]
    pub fn mint_transfer_cap(&mut self, max_bytes: usize) -> TransferCapability {
        self.transfer_auth.mint(self.state.focus_epoch, max_bytes)
    }

    /// Verifies and atomically redeems `cap` against the host's current [`FocusEpoch`] and
    /// [`HostKillSwitch`].
    pub fn redeem_transfer_cap(
        &mut self,
        cap: &TransferCapability,
        payload_bytes: usize,
    ) -> Result<(), SurfaceProtoError> {
        self.transfer_auth.redeem_once(
            cap,
            self.state.focus_epoch,
            payload_bytes,
            &self.kill_switch,
        )
    }

    /// Monotonically latches the hardware `Esc` kill-switch, clears remote peer presences, and
    /// returns the broadcast [`UrsdpFrame::KillSwitchNotice`].
    #[must_use]
    pub fn trigger_esc_kill_switch(&mut self) -> UrsdpFrame {
        let revoked_at_epoch = self.kill_switch.trigger_esc_kill_switch();
        self.peer_presences.clear();
        UrsdpFrame::KillSwitchNotice { revoked_at_epoch }
    }

    /// Returns the authoritative Ring-1 [`DispatchState`].
    #[must_use]
    pub const fn state(&self) -> &DispatchState {
        &self.state
    }

    /// Returns the monotonic [`HostKillSwitch`].
    #[must_use]
    pub const fn kill_switch(&self) -> &HostKillSwitch {
        &self.kill_switch
    }

    /// Returns the currently tracked remote peer [`PresenceUpdate`] entries.
    #[must_use]
    pub const fn peer_presences(&self) -> &BTreeMap<[u8; 32], PresenceUpdate> {
        &self.peer_presences
    }

    /// Advances the host's [`FocusEpoch`] and returns the new epoch, invalidating prior
    /// epoch-scoped transfer capabilities.
    pub fn advance_focus_epoch(&mut self) -> FocusEpoch {
        self.state.focus_epoch.next()
    }
}

/// Deterministic outcome produced by [`GuestShareController::apply_host_frame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestShareAction {
    /// A Plane-2 [`RetainedSceneMirror`] was incrementally rasterized onto the guest CPU surface.
    RenderedScene {
        frame_seq: u64,
        dirty_rects: usize,
        frame_hash: u64,
    },
    /// The host triggered its kill-switch and disconnected this guest session.
    HostKillSwitchDisconnected { revoked_at_epoch: u64 },
    /// The frame was ignored (unsupported plane on guest ingress or already disconnected).
    Ignored,
}

/// 100% Sans-I/O guest-side URSDP live-sharing controller.
#[derive(Debug, Clone)]
pub struct GuestShareController {
    surface: PersistentCpuSurface,
    peer_key_id: [u8; 32],
    last_frame_seq: u64,
    disconnected: bool,
}

impl GuestShareController {
    /// Creates a new guest controller with an initial `width x height` persistent CPU surface.
    #[must_use]
    pub fn new(peer_key_id: [u8; 32], width: u32, height: u32) -> Self {
        Self {
            surface: PersistentCpuSurface::new(width, height),
            peer_key_id,
            last_frame_seq: 0,
            disconnected: false,
        }
    }

    /// Applies an incoming host [`UrsdpFrame`], incrementally rasterizing Plane-2 scenes or
    /// latching disconnect on [`UrsdpFrame::KillSwitchNotice`].
    pub fn apply_host_frame(
        &mut self,
        frame: UrsdpFrame,
        atlas: &FontAtlas,
        slug: &SlugScene,
    ) -> GuestShareAction {
        match frame {
            UrsdpFrame::KillSwitchNotice { revoked_at_epoch } => {
                self.disconnected = true;
                GuestShareAction::HostKillSwitchDisconnected { revoked_at_epoch }
            }
            UrsdpFrame::RetainedScene(scene) => {
                if self.disconnected {
                    return GuestShareAction::Ignored;
                }
                self.surface
                    .resize(scene.viewport_px[0], scene.viewport_px[1]);
                let ui_output = scene.to_ui_frame_output();
                let dirty = self.surface.render_frame(&ui_output, atlas, slug);
                let frame_hash = golden_frame_fnv1a(self.surface.pixels_rgba8());
                self.last_frame_seq = scene.frame_seq;
                GuestShareAction::RenderedScene {
                    frame_seq: scene.frame_seq,
                    dirty_rects: dirty.len(),
                    frame_hash,
                }
            }
            UrsdpFrame::ModelTwin(_) | UrsdpFrame::PixelTile(_) | UrsdpFrame::Presence(_) => {
                GuestShareAction::Ignored
            }
        }
    }

    /// Builds a Plane-1 [`UrsdpFrame::ModelTwin`] tagged with this guest's remote peer identity.
    #[must_use]
    pub fn build_model_twin_edit(
        &self,
        seq: u64,
        focus_epoch: FocusEpoch,
        buffer_id: String,
        text: String,
    ) -> UrsdpFrame {
        UrsdpFrame::ModelTwin(ModelTwinDelta {
            seq,
            focus_epoch,
            buffer_id,
            text,
            origin: InputOrigin::RemotePeer {
                peer_key_id: self.peer_key_id,
            },
        })
    }

    /// Builds a Plane-4 [`UrsdpFrame::Presence`] tagged with this guest's peer identity.
    #[must_use]
    pub fn build_presence(
        &self,
        cursor_px: [f32; 2],
        focused_label: String,
        viewport_px: [u32; 2],
    ) -> UrsdpFrame {
        UrsdpFrame::Presence(PresenceUpdate {
            peer_key_id: self.peer_key_id,
            cursor_px,
            focused_label,
            viewport_px,
        })
    }

    /// Returns the guest's retained Tier-C [`PersistentCpuSurface`].
    #[must_use]
    pub const fn surface(&self) -> &PersistentCpuSurface {
        &self.surface
    }

    /// Returns `true` once the host's kill-switch notice has disconnected this guest.
    #[must_use]
    pub const fn is_disconnected(&self) -> bool {
        self.disconnected
    }

    /// Returns the sequence number of the last Plane-2 scene rendered by this guest.
    #[must_use]
    pub const fn last_frame_seq(&self) -> u64 {
        self.last_frame_seq
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use drongo_cas::ObjectId;
    use interlinked_crypto::AgilePeerKeypair;
    use interlinked_mesh_auth::EstablishedSession;
    use mia_gpu::{DamageRect, UberPrimitiveInstance};
    use mia_ui::rasterize_frame_rgba8;

    use super::*;
    use crate::planes::PixelEscapeHatch;
    use crate::session_bridge::{open_ursdp_frame, seal_ursdp_frame};

    const GUEST_KEY_ID: [u8; 32] = [0x5A; 32];
    const HOST_KEY_ID: [u8; 32] = [0x11; 32];
    const TRANSFER_SECRET: [u8; 32] = [0x7E; 32];

    fn remote_principal(autonomy: u8, grants: AgentGrantFlags) -> Principal {
        Principal::new(
            GUEST_KEY_ID,
            autonomy,
            InputOrigin::RemotePeer {
                peer_key_id: GUEST_KEY_ID,
            },
            grants,
        )
    }

    fn sample_scene_output(width: f32, height: f32, accent: u32) -> UiFrameOutput {
        let bg = UberPrimitiveInstance::rounded_quad(
            [0.0, 0.0, width, height],
            [0.0, 0.0, width, height],
            [0.0; 4],
            [0.0; 4],
            0x1819_26FF,
            0,
            1,
        );
        let card = UberPrimitiveInstance::rounded_quad(
            [8.0, 8.0, 24.0, 20.0],
            [0.0, 0.0, width, height],
            [0.0; 4],
            [0.0; 4],
            accent,
            0,
            2,
        );
        UiFrameOutput {
            opaque_instances: vec![card, bg],
            alpha_instances: Vec::new(),
            damage: vec![DamageRect::new(0, 0, width as i32, height as i32)],
            frame_fingerprint: 0,
            skipped_idle: false,
        }
    }

    #[test]
    fn host_publishes_scenes_and_guest_renders_with_pixel_parity_and_resize() {
        let mut host = HostShareController::new(TRANSFER_SECRET);
        let mut guest = GuestShareController::new(GUEST_KEY_ID, 32, 32);
        let atlas = FontAtlas::new();
        let slug = SlugScene::new();

        // First scene resizes guest surface from 32x32 to 64x48 and matches reference rasterizer.
        let out1 = sample_scene_output(64.0, 48.0, 0x8AAD_F4FF);
        let expected_hash1 =
            golden_frame_fnv1a(&rasterize_frame_rgba8(64, 48, &out1, &atlas, &slug));
        let wire1 = host.publish_scene_frame([64, 48], &out1);

        let act1 = guest.apply_host_frame(wire1, &atlas, &slug);
        assert_eq!(
            act1,
            GuestShareAction::RenderedScene {
                frame_seq: 1,
                dirty_rects: 1,
                frame_hash: expected_hash1,
            }
        );
        assert_eq!(guest.last_frame_seq(), 1);
        assert_eq!(guest.surface().pixels_rgba8().len(), 64 * 48 * 4);
        assert!(!guest.is_disconnected());

        // Idle frame returns 0 dirty rects and preserves pixel hash.
        let idle = UiFrameOutput {
            opaque_instances: Vec::new(),
            alpha_instances: Vec::new(),
            damage: Vec::new(),
            frame_fingerprint: 1,
            skipped_idle: true,
        };
        let wire_idle = host.publish_scene_frame([64, 48], &idle);
        assert_eq!(
            guest.apply_host_frame(wire_idle, &atlas, &slug),
            GuestShareAction::RenderedScene {
                frame_seq: 2,
                dirty_rects: 0,
                frame_hash: expected_hash1,
            }
        );
        assert_eq!(guest.last_frame_seq(), 2);

        // Updated scene produces new pixel hash matching direct reference rasterizer.
        let out3 = sample_scene_output(64.0, 48.0, 0xA6DA_95FF);
        let expected_hash3 =
            golden_frame_fnv1a(&rasterize_frame_rgba8(64, 48, &out3, &atlas, &slug));
        let wire3 = host.publish_scene_frame([64, 48], &out3);
        let act3 = guest.apply_host_frame(wire3, &atlas, &slug);
        assert!(matches!(
            act3,
            GuestShareAction::RenderedScene {
                frame_seq: 3,
                dirty_rects,
                frame_hash,
            } if dirty_rects > 0 && frame_hash == expected_hash3
        ));
    }

    #[test]
    fn host_authorizes_remote_model_twin_and_enforces_policy_gate() {
        let mut host = HostShareController::new(TRANSFER_SECRET);
        let guest = GuestShareController::new(GUEST_KEY_ID, 64, 64);

        let edit = guest.build_model_twin_edit(
            1,
            host.state().focus_epoch,
            "src/main.rs".to_string(),
            "fn main() {}".to_string(),
        );

        // Missing WRITE_FS grant is rejected without mutating state.
        let no_grant = remote_principal(2, AgentGrantFlags::READ_FS);
        assert!(matches!(
            host.handle_remote_frame(no_grant, edit.clone()),
            HostShareAction::RejectedByPolicy(_)
        ));
        assert!(host.state().buffers.is_empty());

        // Zero autonomy level is rejected without mutating state.
        let low_autonomy = remote_principal(0, AgentGrantFlags::WRITE_FS);
        assert!(matches!(
            host.handle_remote_frame(low_autonomy, edit.clone()),
            HostShareAction::RejectedByPolicy(_)
        ));
        assert!(host.state().buffers.is_empty());

        // Authorized remote peer applies buffer edit cleanly.
        let allowed = remote_principal(1, AgentGrantFlags::WRITE_FS);
        assert_eq!(
            host.handle_remote_frame(allowed, edit),
            HostShareAction::AppliedBufferEdit {
                buffer_id: "src/main.rs".to_string(),
                epoch: 1,
            }
        );
        assert_eq!(
            host.state().buffers.get("src/main.rs").map(String::as_str),
            Some("fn main() {}")
        );

        // Empty buffer_id fails reducer validation -> RejectedByPolicy.
        let bad_edit =
            guest.build_model_twin_edit(2, FocusEpoch::ZERO, "   ".to_string(), "x".to_string());
        assert!(matches!(
            host.handle_remote_frame(allowed, bad_edit),
            HostShareAction::RejectedByPolicy(_)
        ));

        // Unhandled planes on host ingress return Ignored.
        let tile = UrsdpFrame::PixelTile(PixelEscapeHatch {
            tile_x: 0,
            tile_y: 0,
            tile_size: 64,
            cas_oid: ObjectId::from_bytes(b"tile"),
        });
        assert_eq!(
            host.handle_remote_frame(allowed, tile),
            HostShareAction::Ignored
        );
    }

    #[test]
    fn host_tracks_presence_and_esc_kill_switch_revokes_remote_and_disconnects_guest() {
        let mut host = HostShareController::new(TRANSFER_SECRET);
        let mut guest = GuestShareController::new(GUEST_KEY_ID, 64, 64);
        let atlas = FontAtlas::new();
        let slug = SlugScene::new();
        let allowed = remote_principal(2, AgentGrantFlags::WRITE_FS);

        let presence = guest.build_presence([120.5, 42.0], "editor.code".to_string(), [1280, 720]);
        let act = host.handle_remote_frame(allowed, presence);
        assert!(matches!(act, HostShareAction::UpdatedPeerPresence(_)));
        assert_eq!(host.peer_presences().len(), 1);
        assert_eq!(
            host.peer_presences()
                .get(&GUEST_KEY_ID)
                .map(|p| p.focused_label.as_str()),
            Some("editor.code")
        );

        // Trigger hardware Esc kill-switch: clears presences & emits KillSwitchNotice.
        let notice = host.trigger_esc_kill_switch();
        assert!(host.kill_switch().is_revoked());
        assert!(host.peer_presences().is_empty());
        assert_eq!(
            notice,
            UrsdpFrame::KillSwitchNotice {
                revoked_at_epoch: 1
            }
        );

        // Remote peer edits and presence updates are now unconditionally rejected.
        let edit =
            guest.build_model_twin_edit(3, FocusEpoch::ZERO, "a.rs".to_string(), "1".to_string());
        assert_eq!(
            host.handle_remote_frame(allowed, edit),
            HostShareAction::RejectedByKillSwitch
        );
        let presence2 = guest.build_presence([1.0, 2.0], "pane".to_string(), [800, 600]);
        assert_eq!(
            host.handle_remote_frame(allowed, presence2),
            HostShareAction::RejectedByKillSwitch
        );

        // Hardware-local edits continue to succeed even after kill-switch activation.
        let local = Principal::local_hardware(HOST_KEY_ID, 2, AgentGrantFlags::WRITE_FS);
        let local_edit = UrsdpFrame::ModelTwin(ModelTwinDelta {
            seq: 4,
            focus_epoch: host.state().focus_epoch,
            buffer_id: "local.rs".to_string(),
            text: "local ok".to_string(),
            origin: InputOrigin::HardwareLocal,
        });
        assert_eq!(
            host.handle_remote_frame(local, local_edit),
            HostShareAction::AppliedBufferEdit {
                buffer_id: "local.rs".to_string(),
                epoch: 1,
            }
        );

        // Guest latches disconnect upon receiving KillSwitchNotice and ignores later scenes.
        assert_eq!(
            guest.apply_host_frame(notice, &atlas, &slug),
            GuestShareAction::HostKillSwitchDisconnected {
                revoked_at_epoch: 1
            }
        );
        assert!(guest.is_disconnected());

        let post_scene = host.publish_scene_frame([64, 64], &sample_scene_output(64.0, 64.0, 0xFF));
        assert_eq!(
            guest.apply_host_frame(post_scene, &atlas, &slug),
            GuestShareAction::Ignored
        );
    }

    #[test]
    fn host_transfer_capabilities_respect_focus_epoch_single_use_and_kill_switch()
    -> Result<(), SurfaceProtoError> {
        let mut host = HostShareController::new(TRANSFER_SECRET);
        let cap1 = host.mint_transfer_cap(512);

        // Oversized payload is rejected without spending the capability.
        assert_eq!(
            host.redeem_transfer_cap(&cap1, 1024),
            Err(SurfaceProtoError::PayloadExceedsCap {
                limit: 512,
                actual: 1024,
            })
        );

        // First valid redemption succeeds; replay fails.
        host.redeem_transfer_cap(&cap1, 256)?;
        assert_eq!(
            host.redeem_transfer_cap(&cap1, 256),
            Err(SurfaceProtoError::TransferAlreadyRedeemed)
        );

        // Advancing FocusEpoch invalidates previously minted capabilities.
        let cap2 = host.mint_transfer_cap(512);
        let next_epoch = host.advance_focus_epoch();
        assert_eq!(next_epoch, FocusEpoch::new(1));
        assert_eq!(
            host.redeem_transfer_cap(&cap2, 64),
            Err(SurfaceProtoError::StaleFocusEpoch {
                expected: 0,
                current: 1,
            })
        );

        // Active kill-switch blocks even fresh capabilities minted at the new epoch.
        let cap3 = host.mint_transfer_cap(512);
        let _ = host.trigger_esc_kill_switch();
        assert_eq!(
            host.redeem_transfer_cap(&cap3, 64),
            Err(SurfaceProtoError::KillSwitchActive)
        );
        Ok(())
    }

    #[test]
    fn end_to_end_live_session_bridge_host_and_guest_roundtrip() -> Result<(), SurfaceProtoError> {
        let now = Instant::now();
        let kp_host = AgilePeerKeypair::from_seed(&[0x10; 32]);
        let kp_guest = AgilePeerKeypair::from_seed(&[0x20; 32]);
        let mut sess_host = EstablishedSession {
            peer_sign_pub: kp_guest.identity().sign_pub.clone(),
            tx_key: [0xC1; 32],
            rx_key: [0xD2; 32],
            transcript_hash: [0xE3; 32],
        }
        .into_live_session(now);
        let mut sess_guest = EstablishedSession {
            peer_sign_pub: kp_host.identity().sign_pub.clone(),
            tx_key: [0xD2; 32],
            rx_key: [0xC1; 32],
            transcript_hash: [0xE3; 32],
        }
        .into_live_session(now);

        let mut host = HostShareController::new(TRANSFER_SECRET);
        let mut guest = GuestShareController::new(GUEST_KEY_ID, 32, 32);
        let atlas = FontAtlas::new();
        let slug = SlugScene::new();

        // Host seals Plane-2 scene -> Guest opens & renders.
        let scene_frame =
            host.publish_scene_frame([48, 32], &sample_scene_output(48.0, 32.0, 0xF5A9_7FFF));
        let sealed_scene = seal_ursdp_frame(&scene_frame, &mut sess_host, now)?;
        let opened_scene = open_ursdp_frame(&sealed_scene, &mut sess_guest, now)?;
        assert!(matches!(
            guest.apply_host_frame(opened_scene, &atlas, &slug),
            GuestShareAction::RenderedScene { frame_seq: 1, .. }
        ));

        // Guest seals Plane-1 edit -> Host opens & commits via PolicyGate.
        let edit_frame = guest.build_model_twin_edit(
            1,
            host.state().focus_epoch,
            "lib.rs".to_string(),
            "pub const LIVE: bool = true;".to_string(),
        );
        let sealed_edit = seal_ursdp_frame(&edit_frame, &mut sess_guest, now)?;
        let opened_edit = open_ursdp_frame(&sealed_edit, &mut sess_host, now)?;
        let principal = remote_principal(1, AgentGrantFlags::WRITE_FS);
        assert_eq!(
            host.handle_remote_frame(principal, opened_edit),
            HostShareAction::AppliedBufferEdit {
                buffer_id: "lib.rs".to_string(),
                epoch: 1,
            }
        );

        // Non-scene frames on guest ingress return Ignored.
        let non_scene = guest.build_presence([4.0, 8.0], "nav".to_string(), [48, 32]);
        assert_eq!(
            guest.apply_host_frame(non_scene, &atlas, &slug),
            GuestShareAction::Ignored
        );
        Ok(())
    }
}
