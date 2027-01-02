//! Ring-2 platform adapters bridging hardware fallback, WAN CRDT relay convergence,
//! isolated microVM virtio-vsock display composition, and real OS helper subprocesses.

#![forbid(unsafe_code)]

use std::fmt;

use interlinked_helper_host::HelperError;
use interlinked_surface_proto::SurfaceProtoError;

pub mod codec_helper_worker;
pub mod gpu_fallback_shell;
pub mod live_worker_exec;
pub mod vsock_display_bridge;
pub mod wan_crdt_relay;
pub mod wan_share_session;
pub mod web_dual_place_bridge;

pub use codec_helper_worker::{CodecHelperKind, CodecJobReceipt, dispatch_codec_helper_job};
pub use gpu_fallback_shell::{
    AdaptiveFrameReceipt, AdaptiveShellBackend, DeviceFaultKind, ShellRenderTier,
};
pub use live_worker_exec::run_real_helper_probe;
pub use vsock_display_bridge::{
    GUEST_CID_MIN, GuestSurfaceMount, MAX_VSOCK_FRAME_BYTES, MicroVmCompositorSession,
    VirtioVsockDisplayBridge, VsockAddr, VsockUrsdpFrame,
};
pub use wan_crdt_relay::{CrdtModelTwinReplica, LwwStamp, WanRelayTicket};
pub use wan_share_session::{WanRelayBroker, WanShareReceipt, run_wan_relayed_dual_place_session};
pub use web_dual_place_bridge::{
    DualPlaceWebBridge, MAX_WEB_BRIDGE_REQ_BYTES, WebBridgeConfig, is_allowed_loopback_origin,
};

/// Unified error type returned by Ring-2 platform adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterError {
    InvalidRelayTicket(String),
    ReservedVsockCid {
        cid: u32,
    },
    InvalidVsockPort,
    InvalidVsockFrame(String),
    VsockFrameTooLarge {
        actual: usize,
        max: usize,
    },
    KillSwitchRevoked,
    SurfaceProto(SurfaceProtoError),
    Helper(HelperError),
    HelperBlocklisted {
        helper_id: String,
        consecutive_crashes: u32,
    },
    SubprocessSpawnFailed(String),
    SubprocessCrashed {
        helper_id: String,
        exit_code: i32,
        blocklisted: bool,
    },
    MissingHelperResponse {
        helper_id: String,
    },
    RelayIo(String),
    MeshProtocol(String),
    WebBridge(String),
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRelayTicket(msg) => write!(f, "invalid WAN relay ticket: {msg}"),
            Self::ReservedVsockCid { cid } => {
                write!(
                    f,
                    "vsock CID {cid} is reserved (guest CIDs must be >= {GUEST_CID_MIN})"
                )
            }
            Self::InvalidVsockPort => write!(f, "vsock port must be non-zero"),
            Self::InvalidVsockFrame(msg) => write!(f, "invalid vsock frame: {msg}"),
            Self::VsockFrameTooLarge { actual, max } => {
                write!(f, "vsock frame ({actual} bytes) exceeds cap ({max} bytes)")
            }
            Self::KillSwitchRevoked => write!(f, "host kill-switch revoked remote/VM display"),
            Self::SurfaceProto(err) => write!(f, "surface protocol error: {err}"),
            Self::Helper(err) => write!(f, "helper protocol error: {err}"),
            Self::HelperBlocklisted {
                helper_id,
                consecutive_crashes,
            } => write!(
                f,
                "helper '{helper_id}' is blocklisted after {consecutive_crashes} consecutive crashes"
            ),
            Self::SubprocessSpawnFailed(msg) => write!(f, "failed to spawn helper process: {msg}"),
            Self::SubprocessCrashed {
                helper_id,
                exit_code,
                blocklisted,
            } => write!(
                f,
                "helper '{helper_id}' crashed with exit code {exit_code} (blocklisted={blocklisted})"
            ),
            Self::MissingHelperResponse { helper_id } => {
                write!(f, "helper '{helper_id}' exited without a response frame")
            }
            Self::RelayIo(msg) => write!(f, "WAN relay I/O error: {msg}"),
            Self::MeshProtocol(msg) => write!(f, "mesh/URSDP session error: {msg}"),
            Self::WebBridge(msg) => write!(f, "web dual-place bridge error: {msg}"),
        }
    }
}

impl std::error::Error for AdapterError {}

impl From<SurfaceProtoError> for AdapterError {
    fn from(err: SurfaceProtoError) -> Self {
        Self::SurfaceProto(err)
    }
}

impl From<HelperError> for AdapterError {
    fn from(err: HelperError) -> Self {
        Self::Helper(err)
    }
}

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-platform-adapters"
}

#[cfg(test)]
mod tests {
    use interlinked_compositor_core::{
        CompositorOutput, CompositorScene, OffloadDecision, OffloadRejectReason, OutputId,
        OutputKind, SurfaceId, ViewId,
    };
    use interlinked_helper_host::{HelperKind, HelperSupervisor, MAX_CONSECUTIVE_CRASHES};
    use interlinked_model::FocusEpoch;
    use interlinked_surface_proto::{HostKillSwitch, RetainedSceneMirror, UrsdpFrame};
    use mia_gpu::BackendApi;
    use mia_ui::{FontAtlas, PersistentCpuSurface, SlugScene, Style, UiEngine, golden_frame_fnv1a};

    use super::*;

    type TestResult = Result<(), AdapterError>;

    #[test]
    fn crate_id_matches() {
        assert_eq!(crate_id(), "interlinked-platform-adapters");
    }

    #[test]
    fn gpu_fallback_survives_all_device_faults_same_frame_bit_exact() {
        let mut engine = UiEngine::new();
        let atlas = FontAtlas::new();
        let slug = SlugScene::default();

        let frame1 = engine.build_frame([160, 96], 1.0, |ui| {
            ui.row(Style::fill().bg(0x1E1E_2EFF), |ui| {
                ui.label("GPU Tier");
                ui.spacer();
                let _ = ui.button("OK");
            });
        });
        let frame2 = engine.build_frame([160, 96], 1.0, |ui| {
            ui.row(Style::fill().bg(0x2427_3AFF), |ui| {
                ui.label("Fallback");
                ui.spacer();
                let _ = ui.button("Recover");
            });
        });

        let mut reference_cpu = PersistentCpuSurface::new(160, 96);
        let _ = reference_cpu.render_frame(&frame1, &atlas, &slug);
        let ref_hash1 = golden_frame_fnv1a(reference_cpu.pixels_rgba8());
        let _ = reference_cpu.render_frame(&frame2, &atlas, &slug);
        let ref_hash2 = golden_frame_fnv1a(reference_cpu.pixels_rgba8());

        let mut backend = AdaptiveShellBackend::new(BackendApi::DirectX12, 160, 96);
        assert_eq!(
            backend.active_tier(),
            ShellRenderTier::HardwareGpu(BackendApi::DirectX12)
        );

        let r1 = backend.render_or_failover(&frame1, &atlas, &slug, None);
        assert_eq!(
            r1.tier_used,
            ShellRenderTier::HardwareGpu(BackendApi::DirectX12)
        );
        assert!(!r1.failed_over_this_frame);
        assert_eq!(r1.frame_hash, ref_hash1);
        assert!(r1.dirty_rects >= 1);

        let r2 = backend.render_or_failover(
            &frame2,
            &atlas,
            &slug,
            Some(DeviceFaultKind::DxgiDeviceRemoved),
        );
        assert_eq!(r2.tier_used, ShellRenderTier::CpuTierCPersistent);
        assert!(r2.failed_over_this_frame);
        assert_eq!(r2.frame_hash, ref_hash2);
        assert_eq!(
            backend.fault_history(),
            &[DeviceFaultKind::DxgiDeviceRemoved]
        );

        backend.attempt_gpu_recovery(BackendApi::Vulkan13);
        assert_eq!(
            backend.active_tier(),
            ShellRenderTier::HardwareGpu(BackendApi::Vulkan13)
        );

        for fault in [
            DeviceFaultKind::VkErrorDeviceLost,
            DeviceFaultKind::RdpSessionSwitch,
            DeviceFaultKind::MetalCompilerMismatch,
        ] {
            let receipt = backend.render_or_failover(&frame2, &atlas, &slug, Some(fault));
            assert_eq!(receipt.tier_used, ShellRenderTier::CpuTierCPersistent);
            assert!(receipt.failed_over_this_frame);
            assert_eq!(receipt.frame_hash, ref_hash2);
        }
        assert_eq!(backend.fault_history().len(), 4);
    }

    #[test]
    fn wan_relay_ticket_enforces_https_hex_and_hygiene() -> TestResult {
        let ticket = WanRelayTicket::new(
            [0xAB; 32],
            "https://relay.interlinked.example/v1",
            "interlinked/ursdp/1",
        )?;
        let encoded = ticket.encode_ticket();
        let decoded = WanRelayTicket::parse_ticket(&encoded)?;
        assert_eq!(decoded, ticket);

        let invalid_cases = [
            // Non-HTTPS relay scheme
            format!(
                "il-wan-v1|node={}|relay=http://insecure.example|alpn=il/1",
                "ab".repeat(32)
            ),
            // Whitespace / control char injection
            format!(
                "il-wan-v1|node={}|relay=https://relay.example\n|alpn=il/1",
                "ab".repeat(32)
            ),
            format!(
                "il-wan-v1|node={}|relay=https://relay.example|alpn=il 1",
                "ab".repeat(32)
            ),
            // Bad node_id hex length and non-hex characters
            "il-wan-v1|node=deadbeef|relay=https://relay.example|alpn=il/1".to_string(),
            format!(
                "il-wan-v1|node={}|relay=https://relay.example|alpn=il/1",
                "zz".repeat(32)
            ),
            // Missing host in https URL
            format!(
                "il-wan-v1|node={}|relay=https:///path|alpn=il/1",
                "ab".repeat(32)
            ),
        ];

        for raw in invalid_cases {
            assert!(matches!(
                WanRelayTicket::parse_ticket(&raw),
                Err(AdapterError::InvalidRelayTicket(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn crdt_model_twin_converges_under_reorder_duplication_and_tie_breaks() {
        let peer_a = [0x11; 32];
        let peer_b = [0x22; 32];
        let peer_c = [0x33; 32];

        let mut a = CrdtModelTwinReplica::new(peer_a);
        let mut b = CrdtModelTwinReplica::new(peer_b);
        let mut c = CrdtModelTwinReplica::new(peer_c);

        // Concurrent edits at lamport_ts = 1 on the same buffer: peer_c > peer_b > peer_a.
        let s_a1 = a.local_edit("main.rs", "from-a");
        let s_b1 = b.local_edit("main.rs", "from-b");
        let s_c1 = c.local_edit("main.rs", "from-c");
        assert!(s_c1 > s_b1 && s_b1 > s_a1);

        let s_b2 = b.local_edit("notes.md", "b-notes");
        let s_a2 = a.local_edit("notes.md", "a-notes-later");
        let s_a3 = a.local_edit("notes.md", "a-notes-final");

        let deltas = [
            ("main.rs", s_a1, "from-a"),
            ("main.rs", s_b1, "from-b"),
            ("main.rs", s_c1, "from-c"),
            ("notes.md", s_b2, "b-notes"),
            ("notes.md", s_a2, "a-notes-later"),
            ("notes.md", s_a3, "a-notes-final"),
        ];

        // Replay in forward + duplicate order on replica_fwd and reverse order on replica_rev.
        let mut replica_fwd = CrdtModelTwinReplica::new([0x44; 32]);
        for &(buf, stamp, text) in &deltas {
            let _ = replica_fwd.merge_delta(buf, stamp, text);
        }
        // Idempotent duplicate replay must return false for every already-seen/older delta.
        for &(buf, stamp, text) in &deltas {
            assert!(!replica_fwd.merge_delta(buf, stamp, text));
        }

        let mut replica_rev = CrdtModelTwinReplica::new([0x55; 32]);
        for &(buf, stamp, text) in deltas.iter().rev() {
            let _ = replica_rev.merge_delta(buf, stamp, text);
        }

        assert_eq!(replica_fwd.buffers(), replica_rev.buffers());
        assert_eq!(replica_fwd.get("main.rs"), Some((s_c1, "from-c")));
        assert_eq!(replica_fwd.get("notes.md"), Some((s_a3, "a-notes-final")));

        // Verify associativity & commutativity of full replica merges: ((a + b) + c) == (c + (b + a)).
        let mut left = a.clone();
        left.merge_replica(&b);
        left.merge_replica(&c);

        let mut ba = b;
        ba.merge_replica(&a);
        let mut right = c;
        right.merge_replica(&ba);

        assert_eq!(left.buffers(), right.buffers());
        assert_eq!(left.buffers(), replica_fwd.buffers());
    }

    #[test]
    fn vsock_frame_rejects_reserved_cids_and_oversized_payloads() -> TestResult {
        for reserved in 0..GUEST_CID_MIN {
            assert_eq!(
                VsockAddr::new_guest(reserved, 5000),
                Err(AdapterError::ReservedVsockCid { cid: reserved })
            );
        }
        assert_eq!(
            VsockAddr::new_guest(3, 0),
            Err(AdapterError::InvalidVsockPort)
        );

        let guest_addr = VsockAddr::new_guest(42, 5500)?;
        let oversized = VsockUrsdpFrame {
            vm_id: "build-vm".to_string(),
            addr: guest_addr,
            ursdp_bytes: vec![0u8; MAX_VSOCK_FRAME_BYTES],
        };
        assert!(matches!(
            oversized.encode(),
            Err(AdapterError::VsockFrameTooLarge { .. })
        ));
        Ok(())
    }

    #[test]
    fn vsock_bridge_mounts_microvm_evaluates_scanout_and_enforces_kill_switch() -> TestResult {
        let guest_addr = VsockAddr::new_guest(42, 5500)?;
        let mut scene = CompositorScene::new();
        let output_id = OutputId(1);
        scene.add_output(CompositorOutput {
            id: output_id,
            kind: OutputKind::LocalDisplay,
            size_px: [1920, 1080],
            scale_milli: 1000,
        });

        let mut bridge = VirtioVsockDisplayBridge::mount_guest_surface(
            GuestSurfaceMount {
                vm_id: "microvm-sandbox".to_string(),
                addr: guest_addr,
                output_id,
                surface_id: SurfaceId(77),
                view_id: ViewId(88),
                bounds_px: [0, 0, 1920, 1080],
                z_order: 0,
                opaque: true,
                focus_epoch: FocusEpoch::new(1),
            },
            &mut scene,
        )?;

        assert!(!bridge.chrome().can_spoof_host_chrome);
        assert!(bridge.chrome().border_px >= 2);
        assert_eq!(bridge.chrome().badge_label, "VM:microvm-sandbox");

        let mut ks = HostKillSwitch::new();
        assert_eq!(
            bridge.evaluate_scanout(&scene, &ks),
            OffloadDecision::DirectScanout { plane_id: 0 }
        );

        let mut ui = UiEngine::new();
        let ui_out = ui.build_frame([128, 64], 1.0, |b| {
            b.row(Style::fill().bg(0x1819_26FF), |b| {
                b.label("vm");
            });
        });
        let mirror = RetainedSceneMirror::from_ui_frame(1, [128, 64], &ui_out);
        let ursdp_bytes = UrsdpFrame::RetainedScene(mirror).encode();
        let frame = VsockUrsdpFrame {
            vm_id: "microvm-sandbox".to_string(),
            addr: guest_addr,
            ursdp_bytes,
        };
        let encoded = frame.encode()?;
        let decoded = VsockUrsdpFrame::decode(&encoded)?;
        assert_eq!(decoded, frame);

        let (delivered, damage) = bridge.ingest_vsock_frame(&encoded, &mut scene, &ks)?;
        assert!(matches!(delivered, UrsdpFrame::RetainedScene(_)));
        assert!(!damage.is_empty());
        assert_eq!(bridge.frames_delivered(), 1);

        let _ = ks.trigger_esc_kill_switch();
        assert_eq!(
            bridge.evaluate_scanout(&scene, &ks),
            OffloadDecision::CompositeRequired(OffloadRejectReason::KillSwitchRevoked)
        );
        assert_eq!(
            bridge.ingest_vsock_frame(&encoded, &mut scene, &ks),
            Err(AdapterError::KillSwitchRevoked)
        );
        assert!(!bridge.is_connected());
        assert!(scene.view(ViewId(88)).is_none());
        Ok(())
    }

    #[test]
    fn live_worker_exec_runs_real_subprocess_and_enforces_three_crash_blocklist() -> TestResult {
        let mut supervisor = HelperSupervisor::default();
        let helper_id = "ffmpeg-live-probe";

        // Healthy real OS child process emits chatter + valid @il-helper JSON response.
        let resp =
            run_real_helper_probe(helper_id, HelperKind::CodecHwFfmpeg, false, &mut supervisor)?;
        assert!(resp.ok);
        assert_eq!(resp.seq, 1);
        assert_eq!(resp.detail, "probe:codec-hw-ffmpeg:ok");
        assert!(!supervisor.blocklist().is_blocklisted(helper_id));

        // Three consecutive real subprocess crashes automatically trigger blocklisting.
        for attempt in 1..=MAX_CONSECUTIVE_CRASHES {
            let outcome =
                run_real_helper_probe(helper_id, HelperKind::CodecHwFfmpeg, true, &mut supervisor);
            assert_eq!(
                outcome,
                Err(AdapterError::SubprocessCrashed {
                    helper_id: helper_id.to_string(),
                    exit_code: 42,
                    blocklisted: attempt >= MAX_CONSECUTIVE_CRASHES,
                })
            );
        }
        assert!(supervisor.blocklist().is_blocklisted(helper_id));

        // Once blocklisted, further invocations are refused BEFORE spawning any child process.
        let refused =
            run_real_helper_probe(helper_id, HelperKind::CodecHwFfmpeg, false, &mut supervisor);
        assert_eq!(
            refused,
            Err(AdapterError::HelperBlocklisted {
                helper_id: helper_id.to_string(),
                consecutive_crashes: MAX_CONSECUTIVE_CRASHES,
            })
        );
        assert_eq!(
            supervisor.blocklist().crash_history(helper_id).len(),
            MAX_CONSECUTIVE_CRASHES as usize
        );
        Ok(())
    }

    #[test]
    fn wan_relayed_dual_place_session_proves_pq_parity_crdt_and_kill_switch() -> TestResult {
        let ticket = WanRelayTicket::new(
            [0xCD; 32],
            "https://relay.interlinked.example/v1",
            "interlinked/ursdp/1",
        )?;
        let receipt = run_wan_relayed_dual_place_session(&ticket)?;

        assert_eq!(receipt.ticket, ticket.encode_ticket());
        assert!(receipt.relayed_datagrams >= 8);
        assert_ne!(receipt.host_frame_hash, 0);
        assert_eq!(receipt.host_frame_hash, receipt.guest_frame_hash);
        assert!(receipt.pixel_parity);
        assert_eq!(receipt.crdt_converged_text, "wan-relayed-crdt-converged");
        assert!(receipt.kill_switch_revoked);
        assert!(receipt.guest_disconnected);
        Ok(())
    }

    #[test]
    fn microvm_compositor_session_enforces_chrome_fanout_scanout_and_esc_cutoff() -> TestResult {
        let remote_peer = [0x9A; 32];
        let mut session = MicroVmCompositorSession::new([1920, 1080], remote_peer);

        let vm_addr = VsockAddr::new_guest(12, 6000)?;
        let vm_surf =
            session.mount_vm_surface("build-vm", vm_addr, [0, 0, 1920, 1080], 10, true)?;
        let agent_surf =
            session.mount_sandboxed_agent_surface("coder-01", [0, 0, 800, 600], 2, true)?;
        let remote_surf =
            session.mount_remote_peer_surface(remote_peer, [800, 0, 640, 480], 1, true)?;
        let local_surf =
            session.mount_local_trusted_surface("workstation", [0, 600, 800, 480], 0, true)?;

        // Qubes-style tamper-proof chrome: no non-host surface can spoof host chrome.
        for surf in [vm_surf, agent_surf, remote_surf, local_surf] {
            let chrome = session.chrome_for_surface(surf);
            assert!(chrome.is_some());
            if let Some(style) = chrome {
                assert!(!style.can_spoof_host_chrome);
                assert!(style.border_px >= 2);
            }
        }

        // Unoccluded fullscreen opaque VM surface qualifies for primary plane 0 direct scanout.
        assert_eq!(
            session.evaluate_vm_scanout("build-vm"),
            OffloadDecision::DirectScanout { plane_id: 0 }
        );

        // Multi-output damage fanout reaches LocalDisplay, VirtualUrsdpPeer, and HeadlessOverview.
        let before =
            session.commit_and_fanout(agent_surf, &[mia_gpu::DamageRect::new(0, 0, 200, 100)]);
        assert!(before.contains_key(&session.local_output_id()));
        assert!(before.contains_key(&session.remote_output_id()));
        assert!(before.contains_key(&session.overview_output_id()));

        // Trigger Esc kill-switch: remote virtual output is severed instantly & VM scanout revoked.
        let epoch = session.trigger_esc_kill_switch();
        assert_eq!(epoch, 1);
        assert_eq!(
            session.evaluate_vm_scanout("build-vm"),
            OffloadDecision::CompositeRequired(OffloadRejectReason::KillSwitchRevoked)
        );
        assert!(
            session
                .scene()
                .active_views_for_output(session.remote_output_id(), session.kill_switch())
                .is_empty()
        );

        let after =
            session.commit_and_fanout(local_surf, &[mia_gpu::DamageRect::new(10, 10, 100, 80)]);
        assert!(after.contains_key(&session.local_output_id()));
        assert!(!after.contains_key(&session.remote_output_id()));
        assert!(after.contains_key(&session.overview_output_id()));
        Ok(())
    }

    #[test]
    fn codec_helper_worker_verifies_blake3_and_quarantines_after_three_crashes() -> TestResult {
        let mut supervisor = HelperSupervisor::default();

        for (kind, payload) in [
            (CodecHelperKind::InddPreview, "brochure.indd:page=1"),
            (CodecHelperKind::PdfOcr, "spec.pdf:dpi=300"),
            (CodecHelperKind::RawAudioDecode, "stem.wav:48khz-f32"),
        ] {
            let receipt = dispatch_codec_helper_job(kind, payload, false, &mut supervisor)?;
            assert_eq!(receipt.kind, kind);
            assert_eq!(receipt.helper_id, kind.helper_id());
            assert_eq!(receipt.output_blake3_hex.len(), 64);
            assert!(!receipt.quarantined);
        }

        // Simulate 3 real OS subprocess crashes on InddPreview -> automatic blocklist quarantine.
        for attempt in 1..=MAX_CONSECUTIVE_CRASHES {
            let err = dispatch_codec_helper_job(
                CodecHelperKind::InddPreview,
                "corrupt.indd",
                true,
                &mut supervisor,
            );
            assert_eq!(
                err,
                Err(AdapterError::SubprocessCrashed {
                    helper_id: CodecHelperKind::InddPreview.helper_id().to_string(),
                    exit_code: 42,
                    blocklisted: attempt >= MAX_CONSECUTIVE_CRASHES,
                })
            );
        }
        assert!(
            supervisor
                .blocklist()
                .is_blocklisted(CodecHelperKind::InddPreview.helper_id())
        );

        // Attempt #4 is refused before spawning any child process.
        let blocked = dispatch_codec_helper_job(
            CodecHelperKind::InddPreview,
            "clean-after-quarantine.indd",
            false,
            &mut supervisor,
        );
        assert_eq!(
            blocked,
            Err(AdapterError::HelperBlocklisted {
                helper_id: CodecHelperKind::InddPreview.helper_id().to_string(),
                consecutive_crashes: MAX_CONSECUTIVE_CRASHES,
            })
        );
        assert_eq!(
            supervisor
                .blocklist()
                .crash_history(CodecHelperKind::InddPreview.helper_id())
                .len(),
            MAX_CONSECUTIVE_CRASHES as usize
        );
        Ok(())
    }
}
