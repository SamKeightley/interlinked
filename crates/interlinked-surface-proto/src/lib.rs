//! Ring-1 Sans-I/O URSDP live-sharing surface protocol:
//! - [`planes`]: 4-plane deterministic binary protocol (`ModelTwinDelta`, `RetainedSceneMirror`,
//!   `PixelEscapeHatch`, `PresenceUpdate`, and `KillSwitchNotice`).
//! - [`security`]: Monotonic `HostKillSwitch` and keyed-BLAKE3 single-use `FocusEpoch`-bound
//!   `TransferAuthority` / `TransferCapability`.
//! - [`session_bridge`]: Priority-tagged `WireFrame` + live PQ `Session` AEAD sealing and opening.
//! - [`controller`]: 100% Sans-I/O `HostShareController` and `GuestShareController` orchestration.
//! - [`collab`]: 100% Sans-I/O encrypted collaborative chat and chunked BLAKE3 file transfer.
//! - [`collab_controller`]: 100% Sans-I/O `CollabHostController` and `CollabSenderController`
//!   orchestration over [`collab`].

#![forbid(unsafe_code)]

pub mod collab;
pub mod collab_controller;
pub mod controller;
pub mod planes;
pub mod security;
pub mod session_bridge;

pub use collab::{
    COLLAB_MAGIC, COLLAB_VERSION, CollabChatMessage, CollabEvent, CollabFrame, CollabSessionState,
    CompletedFile, FileAck, FileChunk, FileOffer, IncomingFileTransfer, MAX_ACTIVE_TRANSFERS,
    MAX_CHAT_BODY_BYTES, MAX_CHAT_CHANNEL_BYTES, MAX_CHAT_HISTORY, MAX_COLLAB_CHUNK_BYTES,
    MAX_COMPLETED_FILES, MAX_FILENAME_BYTES, build_file_chunks, open_collab_frame,
    seal_collab_frame,
};
pub use collab_controller::{CollabHostController, CollabSenderController};
pub use controller::{
    GuestShareAction, GuestShareController, HostShareAction, HostShareController,
};
pub use planes::{
    ModelTwinDelta, PixelEscapeHatch, PresenceUpdate, RetainedSceneMirror, SurfaceProtoError,
    URSDP_MAGIC, URSDP_VERSION, UrsdpFrame,
};
pub use security::{HostKillSwitch, TransferAuthority, TransferCapability};
pub use session_bridge::{open_ursdp_frame, seal_ursdp_frame};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-surface-proto"
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use drongo_cas::ObjectId;
    use interlinked_crypto::AgilePeerKeypair;
    use interlinked_dispatch::InputOrigin;
    use interlinked_mesh_auth::EstablishedSession;
    use interlinked_model::FocusEpoch;
    use mia_gpu::{DamageRect, PrimKind, UberPrimitiveInstance};
    use mia_ui::UiFrameOutput;

    use super::*;

    type UnitResult<T = ()> = Result<T, SurfaceProtoError>;

    fn sample_instances() -> (Vec<UberPrimitiveInstance>, Vec<UberPrimitiveInstance>) {
        let opaque = vec![UberPrimitiveInstance::rounded_quad(
            [0.0, 0.0, 320.0, 200.0],
            [0.0, 0.0, 320.0, 200.0],
            [0.0; 4],
            [0.0; 4],
            0x1819_26FF,
            0,
            1,
        )];
        let alpha = vec![
            UberPrimitiveInstance::rounded_quad(
                [16.0, 20.0, 140.0, 64.0],
                [0.0, 0.0, 320.0, 200.0],
                [8.0, 8.0, 8.0, 8.0],
                [1.0, 1.0, 1.0, 1.0],
                0x2427_3AFF,
                0x8AAD_F4FF,
                5,
            )
            .with_clip_radius_q8_4(32),
            UberPrimitiveInstance::drop_shadow(
                [10.0, 14.0, 152.0, 76.0],
                [0.0, 0.0, 320.0, 200.0],
                8.0,
                3.5,
                1.0,
                0x0000_0088,
                4,
            ),
            UberPrimitiveInstance::glyph(
                PrimKind::GlyphSubpixel,
                [24.0, 32.0, 10.0, 14.0],
                [0.0, 0.0, 320.0, 200.0],
                [0.01, 0.02, 0.03, 0.04],
                7,
                0xCAD3_F5FF,
                9,
            ),
        ];
        (opaque, alpha)
    }

    #[test]
    fn crate_id_matches() {
        assert_eq!(crate_id(), "interlinked-surface-proto");
    }

    #[test]
    fn all_four_planes_and_kill_switch_notice_roundtrip_deterministically() -> UnitResult {
        let (opaque, alpha) = sample_instances();
        let damage = vec![
            DamageRect::new(0, 0, 320, 200),
            DamageRect::new(16, 20, 140, 64),
        ];
        let ui_out = UiFrameOutput {
            opaque_instances: opaque,
            alpha_instances: alpha,
            damage,
            frame_fingerprint: 42,
            skipped_idle: false,
        };
        let scene = RetainedSceneMirror::from_ui_frame(42, [320, 200], &ui_out);
        assert_eq!(scene.to_ui_frame_output(), ui_out);

        let frames = [
            UrsdpFrame::ModelTwin(ModelTwinDelta {
                seq: 7,
                focus_epoch: FocusEpoch::new(3),
                buffer_id: "src/lib.rs".to_string(),
                text: "pub fn live() {}".to_string(),
                origin: InputOrigin::RemotePeer {
                    peer_key_id: [0xAB; 32],
                },
            }),
            UrsdpFrame::ModelTwin(ModelTwinDelta {
                seq: 8,
                focus_epoch: FocusEpoch::new(4),
                buffer_id: "README.md".to_string(),
                text: "local edit".to_string(),
                origin: InputOrigin::HardwareLocal,
            }),
            UrsdpFrame::RetainedScene(scene),
            UrsdpFrame::PixelTile(PixelEscapeHatch {
                tile_x: 3,
                tile_y: 5,
                tile_size: 64,
                cas_oid: ObjectId::from_bytes(b"tile-rgba8-bytes"),
            }),
            UrsdpFrame::Presence(PresenceUpdate {
                peer_key_id: [0x5C; 32],
                cursor_px: [128.5, 64.25],
                focused_label: "editor.main".to_string(),
                viewport_px: [1920, 1080],
            }),
            UrsdpFrame::KillSwitchNotice {
                revoked_at_epoch: 9,
            },
        ];

        for frame in &frames {
            let encoded = frame.encode();
            let decoded = UrsdpFrame::decode(&encoded)?;
            assert_eq!(&decoded, frame);
        }
        Ok(())
    }

    #[test]
    fn decoder_rejects_malformed_magic_version_tag_utf8_and_truncation() {
        assert_eq!(
            UrsdpFrame::decode(b"NOPE\x01\x05\x00\x00\x00\x00\x00\x00\x00\x00"),
            Err(SurfaceProtoError::InvalidMagic)
        );
        assert_eq!(
            UrsdpFrame::decode(b"URSP\x99\x05"),
            Err(SurfaceProtoError::UnsupportedVersion(0x99))
        );
        assert_eq!(
            UrsdpFrame::decode(b"URSP\x01\x7F"),
            Err(SurfaceProtoError::InvalidTag(0x7F))
        );
        assert_eq!(
            UrsdpFrame::decode(b"URSP\x01\x05\x01\x02"),
            Err(SurfaceProtoError::Truncated)
        );

        let mut bad_utf8 = UrsdpFrame::Presence(PresenceUpdate {
            peer_key_id: [1u8; 32],
            cursor_px: [1.0, 2.0],
            focused_label: "ok".to_string(),
            viewport_px: [64, 64],
        })
        .encode();
        // Overwrite "ok" bytes with invalid UTF-8 sequence.
        let label_off = 4 + 1 + 1 + 32 + 8 + 4;
        bad_utf8[label_off] = 0xFF;
        bad_utf8[label_off + 1] = 0xFE;
        assert_eq!(
            UrsdpFrame::decode(&bad_utf8),
            Err(SurfaceProtoError::InvalidUtf8)
        );
    }

    #[test]
    fn host_kill_switch_blocks_remote_while_always_permitting_hardware_local() -> UnitResult {
        let mut ks = HostKillSwitch::new();
        let remote = InputOrigin::RemotePeer {
            peer_key_id: [0x33; 32],
        };

        assert!(!ks.is_revoked());
        assert_eq!(ks.revoked_epoch(), 0);
        ks.check_remote_allowed(InputOrigin::HardwareLocal)?;
        ks.check_remote_allowed(remote)?;

        let e1 = ks.trigger_esc_kill_switch();
        assert_eq!(e1, 1);
        assert!(ks.is_revoked());
        assert_eq!(ks.revoked_epoch(), 1);
        ks.check_remote_allowed(InputOrigin::HardwareLocal)?;
        assert_eq!(
            ks.check_remote_allowed(remote),
            Err(SurfaceProtoError::KillSwitchActive)
        );

        let e2 = ks.trigger_esc_kill_switch();
        assert_eq!(e2, 2);
        assert!(ks.is_revoked());
        Ok(())
    }

    #[test]
    fn transfer_authority_enforces_single_use_epoch_cap_mac_and_kill_switch() -> UnitResult {
        let mut auth = TransferAuthority::new([0x44; 32]);
        let mut ks = HostKillSwitch::new();
        let epoch_1 = FocusEpoch::new(1);
        let epoch_2 = FocusEpoch::new(2);

        let cap = auth.mint(epoch_1, 1_024);

        // Tampered MAC is rejected without consuming the token.
        let mut forged = cap;
        forged.mac[0] ^= 0xFF;
        assert_eq!(
            auth.redeem_once(&forged, epoch_1, 64, &ks),
            Err(SurfaceProtoError::InvalidTransferMac)
        );

        // Stale epoch is rejected without consuming the token.
        assert_eq!(
            auth.redeem_once(&cap, epoch_2, 64, &ks),
            Err(SurfaceProtoError::StaleFocusEpoch {
                expected: 1,
                current: 2,
            })
        );

        // Oversized payload is rejected without consuming the token.
        assert_eq!(
            auth.redeem_once(&cap, epoch_1, 2_048, &ks),
            Err(SurfaceProtoError::PayloadExceedsCap {
                limit: 1_024,
                actual: 2_048,
            })
        );

        // First valid redemption succeeds; immediate replay is rejected.
        auth.redeem_once(&cap, epoch_1, 512, &ks)?;
        assert_eq!(
            auth.redeem_once(&cap, epoch_1, 512, &ks),
            Err(SurfaceProtoError::TransferAlreadyRedeemed)
        );

        // Active kill-switch blocks even a freshly minted capability.
        let fresh = auth.mint(epoch_2, 256);
        let _ = ks.trigger_esc_kill_switch();
        assert_eq!(
            auth.redeem_once(&fresh, epoch_2, 128, &ks),
            Err(SurfaceProtoError::KillSwitchActive)
        );
        Ok(())
    }

    #[test]
    fn session_bridge_seals_and_opens_planes_over_live_session() -> UnitResult {
        let now = Instant::now();
        let kp_a = AgilePeerKeypair::from_seed(&[0x11; 32]);
        let kp_b = AgilePeerKeypair::from_seed(&[0x22; 32]);
        let est_a = EstablishedSession {
            peer_sign_pub: kp_b.identity().sign_pub.clone(),
            tx_key: [0xA1; 32],
            rx_key: [0xB2; 32],
            transcript_hash: [0xC3; 32],
        };
        let est_b = EstablishedSession {
            peer_sign_pub: kp_a.identity().sign_pub.clone(),
            tx_key: [0xB2; 32],
            rx_key: [0xA1; 32],
            transcript_hash: [0xC3; 32],
        };
        let mut sess_a = est_a.into_live_session(now);
        let mut sess_b = est_b.into_live_session(now);

        let presence = UrsdpFrame::Presence(PresenceUpdate {
            peer_key_id: [0x77; 32],
            cursor_px: [48.0, 96.0],
            focused_label: "pane.code".to_string(),
            viewport_px: [1280, 720],
        });
        let sealed = seal_ursdp_frame(&presence, &mut sess_a, now)?;
        let opened = open_ursdp_frame(&sealed, &mut sess_b, now)?;
        assert_eq!(opened, presence);

        // Session replay guard rejects a duplicate packet.
        assert!(matches!(
            open_ursdp_frame(&sealed, &mut sess_b, now),
            Err(SurfaceProtoError::Session(_))
        ));
        Ok(())
    }
}
