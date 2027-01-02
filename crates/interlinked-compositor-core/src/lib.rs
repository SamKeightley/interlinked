//! Ring-1 Sans-I/O OS Display Manager compositor core:
//! - [`domain_frame`]: Qubes/OS-display cryptographic trust-boundary window framing preventing
//!   sandboxed, remote, or micro-VM surfaces from spoofing privileged host chrome.
//! - [`surface_graph`]: Clean-room Qt `QWaylandSurface` 1-to-N multi-view scene graph with
//!   per-output damage fanout and instant [`interlinked_surface_proto::HostKillSwitch`] virtual
//!   output cutoff.
//! - [`offload`]: Clean-room GTK4 `GskOffload` direct-scanout eligibility predicate.

#![forbid(unsafe_code)]

pub mod domain_frame;
pub mod offload;
pub mod surface_graph;

pub use domain_frame::{DomainChromeStyle, TrustDomain, chrome_for_domain};
pub use offload::{OffloadDecision, OffloadRejectReason, evaluate_direct_scanout};
pub use surface_graph::{
    CompositorOutput, CompositorScene, OutputId, OutputKind, SurfaceId, SurfaceState, SurfaceView,
    ViewId,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-compositor-core"
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use interlinked_model::FocusEpoch;
    use interlinked_surface_proto::HostKillSwitch;
    use mia_gpu::DamageRect;

    use super::*;

    fn sample_surface(id: u64, domain: TrustDomain, size: [u32; 2], opaque: bool) -> SurfaceState {
        SurfaceState {
            id: SurfaceId(id),
            title: format!("surface-{id}"),
            domain,
            buffer_size_px: size,
            opaque,
            focus_epoch: FocusEpoch::new(1),
            pending_damage: Vec::new(),
        }
    }

    fn local_output(id: u32, size: [u32; 2], scale_milli: u32) -> CompositorOutput {
        CompositorOutput {
            id: OutputId(id),
            kind: OutputKind::LocalDisplay,
            size_px: size,
            scale_milli,
        }
    }

    #[test]
    fn crate_id_matches() {
        assert_eq!(crate_id(), "interlinked-compositor-core");
    }

    #[test]
    fn trust_domain_chrome_prevents_host_spoofing_and_assigns_distinct_borders() {
        let host = chrome_for_domain(&TrustDomain::HostSystem);
        assert!(host.can_spoof_host_chrome);
        assert_eq!(host.badge_label, "HOST");
        assert!(TrustDomain::HostSystem.is_host_system());
        assert!(!TrustDomain::HostSystem.requires_tamper_proof_frame());

        let non_host_domains = [
            TrustDomain::LocalTrusted,
            TrustDomain::SandboxedAgent {
                agent_id: "coder-01".to_string(),
            },
            TrustDomain::RemotePeer {
                peer_key_id: [0xAB; 32],
            },
            TrustDomain::IsolatedMicroVm {
                vm_id: "build-vm".to_string(),
            },
        ];

        let mut colors = BTreeSet::new();
        colors.insert(host.border_rgba8);
        let mut labels = BTreeSet::new();
        labels.insert(host.badge_label);

        for domain in &non_host_domains {
            assert!(!domain.is_host_system());
            assert!(domain.requires_tamper_proof_frame());
            let style = chrome_for_domain(domain);
            assert!(!style.can_spoof_host_chrome);
            assert!(style.border_px >= 2);
            assert!(!style.badge_label.is_empty());
            assert!(colors.insert(style.border_rgba8));
            assert!(labels.insert(style.badge_label));
        }

        let remote_style = chrome_for_domain(&TrustDomain::RemotePeer {
            peer_key_id: [
                0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0,
            ],
        });
        assert_eq!(remote_style.badge_label, "REMOTE:deadbeef");

        let sanitized_agent = chrome_for_domain(&TrustDomain::SandboxedAgent {
            agent_id: "\n\r\t".to_string(),
        });
        assert_eq!(sanitized_agent.badge_label, "AGENT:unnamed");

        let sanitized_vm = chrome_for_domain(&TrustDomain::IsolatedMicroVm {
            vm_id: "vm\nspoof\0host".to_string(),
        });
        assert_eq!(sanitized_vm.badge_label, "VM:vmspoofhost");
    }

    #[test]
    fn multi_view_damage_fans_out_across_local_ursdp_and_overview_outputs() {
        let mut scene = CompositorScene::new();
        let ks = HostKillSwitch::new();

        let local_id = OutputId(1);
        let remote_id = OutputId(2);
        let overview_id = OutputId(3);
        scene.add_output(local_output(1, [1920, 1080], 1000));
        scene.add_output(CompositorOutput {
            id: remote_id,
            kind: OutputKind::VirtualUrsdpPeer {
                peer_key_id: [0x55; 32],
            },
            size_px: [1280, 720],
            scale_milli: 1000,
        });
        scene.add_output(CompositorOutput {
            id: overview_id,
            kind: OutputKind::HeadlessOverview,
            size_px: [640, 360],
            scale_milli: 1000,
        });

        let mut surface = sample_surface(
            10,
            TrustDomain::SandboxedAgent {
                agent_id: "refactor-bot".to_string(),
            },
            [800, 600],
            true,
        );
        surface.pending_damage.push(DamageRect::new(0, 0, 100, 50));
        scene.create_surface(surface);

        // Attach 3 views of the SAME surface across 3 distinct outputs.
        assert!(scene.attach_view(SurfaceView {
            view_id: ViewId(101),
            surface_id: SurfaceId(10),
            output_id: local_id,
            bounds_px: [100, 200, 800, 600],
            z_order: 5,
            clipped: false,
            rotated: false,
        }));
        assert!(scene.attach_view(SurfaceView {
            view_id: ViewId(102),
            surface_id: SurfaceId(10),
            output_id: remote_id,
            bounds_px: [0, 0, 800, 600],
            z_order: 1,
            clipped: false,
            rotated: false,
        }));
        assert!(scene.attach_view(SurfaceView {
            view_id: ViewId(103),
            surface_id: SurfaceId(10),
            output_id: overview_id,
            bounds_px: [16, 16, 320, 240],
            z_order: 2,
            clipped: false,
            rotated: false,
        }));
        assert_eq!(scene.views_for_surface(SurfaceId(10)).len(), 3);

        // Pending damage (0,0,100,50) + explicit damage (100,0,100,50) coalesce zero-waste to (0,0,200,50)!
        let fanout =
            scene.commit_surface_damage(SurfaceId(10), &[DamageRect::new(100, 0, 100, 50)], &ks);

        assert_eq!(
            fanout.get(&local_id),
            Some(&vec![DamageRect::new(100, 200, 200, 50)])
        );
        assert_eq!(
            fanout.get(&remote_id),
            Some(&vec![DamageRect::new(0, 0, 200, 50)])
        );
        // Thumbnail is 0.4x (320/800 = 2/5, 240/600 = 2/5), so (0,0,200,50) maps to (16,16,80,20).
        assert_eq!(
            fanout.get(&overview_id),
            Some(&vec![DamageRect::new(16, 16, 80, 20)])
        );

        // Pending damage was drained by commit.
        assert_eq!(
            scene.surface(SurfaceId(10)).map(|s| s.pending_damage.len()),
            Some(0)
        );
    }

    #[test]
    fn host_kill_switch_instantly_disconnects_virtual_ursdp_outputs() {
        let mut scene = CompositorScene::new();
        let mut ks = HostKillSwitch::new();

        let local_id = OutputId(1);
        let remote_id = OutputId(2);
        let overview_id = OutputId(3);
        scene.add_output(local_output(1, [1920, 1080], 1000));
        scene.add_output(CompositorOutput {
            id: remote_id,
            kind: OutputKind::VirtualUrsdpPeer {
                peer_key_id: [0x99; 32],
            },
            size_px: [1920, 1080],
            scale_milli: 1000,
        });
        scene.add_output(CompositorOutput {
            id: overview_id,
            kind: OutputKind::HeadlessOverview,
            size_px: [960, 540],
            scale_milli: 1000,
        });

        scene.create_surface(sample_surface(
            7,
            TrustDomain::LocalTrusted,
            [640, 480],
            true,
        ));
        assert!(scene.attach_view(SurfaceView {
            view_id: ViewId(1),
            surface_id: SurfaceId(7),
            output_id: local_id,
            bounds_px: [0, 0, 640, 480],
            z_order: 1,
            clipped: false,
            rotated: false,
        }));
        assert!(scene.attach_view(SurfaceView {
            view_id: ViewId(2),
            surface_id: SurfaceId(7),
            output_id: remote_id,
            bounds_px: [0, 0, 640, 480],
            z_order: 1,
            clipped: false,
            rotated: false,
        }));
        assert!(scene.attach_view(SurfaceView {
            view_id: ViewId(3),
            surface_id: SurfaceId(7),
            output_id: overview_id,
            bounds_px: [0, 0, 320, 240],
            z_order: 1,
            clipped: false,
            rotated: false,
        }));

        // Before kill-switch: all three outputs are active and receive damage.
        assert_eq!(scene.active_views_for_output(remote_id, &ks).len(), 1);
        let before =
            scene.commit_surface_damage(SurfaceId(7), &[DamageRect::new(10, 10, 64, 64)], &ks);
        assert!(before.contains_key(&local_id));
        assert!(before.contains_key(&remote_id));
        assert!(before.contains_key(&overview_id));

        // Latch hardware Esc kill-switch: virtual URSDP output is instantly severed.
        let epoch = ks.trigger_esc_kill_switch();
        assert_eq!(epoch, 1);
        assert!(scene.active_views_for_output(remote_id, &ks).is_empty());
        assert_eq!(scene.active_views_for_output(local_id, &ks).len(), 1);
        assert_eq!(scene.active_views_for_output(overview_id, &ks).len(), 1);

        let after =
            scene.commit_surface_damage(SurfaceId(7), &[DamageRect::new(20, 20, 64, 64)], &ks);
        assert!(after.contains_key(&local_id));
        assert!(!after.contains_key(&remote_id));
        assert!(after.contains_key(&overview_id));
    }

    #[test]
    fn active_views_sorted_deterministically_and_occlusion_detected() {
        let mut scene = CompositorScene::new();
        let ks = HostKillSwitch::new();
        let out_id = OutputId(1);
        scene.add_output(local_output(1, [1920, 1080], 1000));
        scene.create_surface(sample_surface(
            1,
            TrustDomain::LocalTrusted,
            [400, 300],
            true,
        ));
        scene.create_surface(sample_surface(2, TrustDomain::HostSystem, [200, 200], true));

        // Dangling surface or output attachment fails closed.
        assert!(!scene.attach_view(SurfaceView {
            view_id: ViewId(999),
            surface_id: SurfaceId(404),
            output_id: out_id,
            bounds_px: [0, 0, 100, 100],
            z_order: 1,
            clipped: false,
            rotated: false,
        }));
        assert!(!scene.attach_view(SurfaceView {
            view_id: ViewId(998),
            surface_id: SurfaceId(1),
            output_id: OutputId(404),
            bounds_px: [0, 0, 100, 100],
            z_order: 1,
            clipped: false,
            rotated: false,
        }));

        assert!(scene.attach_view(SurfaceView {
            view_id: ViewId(20),
            surface_id: SurfaceId(2),
            output_id: out_id,
            bounds_px: [150, 100, 200, 200],
            z_order: 10,
            clipped: false,
            rotated: false,
        }));
        assert!(scene.attach_view(SurfaceView {
            view_id: ViewId(10),
            surface_id: SurfaceId(1),
            output_id: out_id,
            bounds_px: [0, 0, 400, 300],
            z_order: 2,
            clipped: false,
            rotated: false,
        }));

        let ordered: Vec<ViewId> = scene
            .active_views_for_output(out_id, &ks)
            .into_iter()
            .map(|v| v.view_id)
            .collect();
        assert_eq!(ordered, vec![ViewId(10), ViewId(20)]);
        assert!(scene.is_view_occluded(ViewId(10), &ks));
        assert!(!scene.is_view_occluded(ViewId(20), &ks));

        assert!(scene.detach_view(ViewId(20)).is_some());
        assert!(!scene.is_view_occluded(ViewId(10), &ks));
    }

    #[test]
    fn direct_scanout_accept_and_reject_matrix() {
        let output = local_output(1, [1920, 1080], 1000);
        let surface = sample_surface(1, TrustDomain::LocalTrusted, [1920, 1080], true);
        let view = SurfaceView {
            view_id: ViewId(1),
            surface_id: SurfaceId(1),
            output_id: OutputId(1),
            bounds_px: [0, 0, 1920, 1080],
            z_order: 0,
            clipped: false,
            rotated: false,
        };
        let ks = HostKillSwitch::new();

        // Fullscreen opaque local surface -> primary plane 0.
        assert_eq!(
            evaluate_direct_scanout(&view, &surface, &output, false, &ks),
            OffloadDecision::DirectScanout { plane_id: 0 }
        );

        // Sub-rect integer-aligned 2x-scaled local surface -> hardware overlay plane >= 1.
        let hidpi_output = local_output(1, [3840, 2160], 2000);
        let sub_surface = sample_surface(1, TrustDomain::LocalTrusted, [1280, 720], true);
        let sub_view = SurfaceView {
            bounds_px: [100, 100, 1280, 720],
            z_order: 3,
            ..view
        };
        assert_eq!(
            evaluate_direct_scanout(&sub_view, &sub_surface, &hidpi_output, false, &ks),
            OffloadDecision::DirectScanout { plane_id: 4 }
        );

        // 1. KillSwitchRevoked
        let mut revoked_ks = HostKillSwitch::new();
        let _ = revoked_ks.trigger_esc_kill_switch();
        assert_eq!(
            evaluate_direct_scanout(&view, &surface, &output, false, &revoked_ks),
            OffloadDecision::CompositeRequired(OffloadRejectReason::KillSwitchRevoked)
        );

        // 2. NonLocalOutput (both VirtualUrsdpPeer and HeadlessOverview)
        let remote_out = CompositorOutput {
            kind: OutputKind::VirtualUrsdpPeer {
                peer_key_id: [0x11; 32],
            },
            ..output
        };
        let overview_out = CompositorOutput {
            kind: OutputKind::HeadlessOverview,
            ..output
        };
        assert_eq!(
            evaluate_direct_scanout(&view, &surface, &remote_out, false, &ks),
            OffloadDecision::CompositeRequired(OffloadRejectReason::NonLocalOutput)
        );
        assert_eq!(
            evaluate_direct_scanout(&view, &surface, &overview_out, false, &ks),
            OffloadDecision::CompositeRequired(OffloadRejectReason::NonLocalOutput)
        );

        // 3. SurfaceOrOutputEmpty
        let empty_surface = SurfaceState {
            buffer_size_px: [0, 1080],
            ..surface.clone()
        };
        assert_eq!(
            evaluate_direct_scanout(&view, &empty_surface, &output, false, &ks),
            OffloadDecision::CompositeRequired(OffloadRejectReason::SurfaceOrOutputEmpty)
        );

        // 4. NotOpaque
        let translucent = SurfaceState {
            opaque: false,
            ..surface.clone()
        };
        assert_eq!(
            evaluate_direct_scanout(&view, &translucent, &output, false, &ks),
            OffloadDecision::CompositeRequired(OffloadRejectReason::NotOpaque)
        );

        // 5. Rotated
        let rotated_view = SurfaceView {
            rotated: true,
            ..view
        };
        assert_eq!(
            evaluate_direct_scanout(&rotated_view, &surface, &output, false, &ks),
            OffloadDecision::CompositeRequired(OffloadRejectReason::Rotated)
        );

        // 6. Clipped
        let clipped_view = SurfaceView {
            clipped: true,
            ..view
        };
        assert_eq!(
            evaluate_direct_scanout(&clipped_view, &surface, &output, false, &ks),
            OffloadDecision::CompositeRequired(OffloadRejectReason::Clipped)
        );

        // 7. OccludedByFrontView
        assert_eq!(
            evaluate_direct_scanout(&view, &surface, &output, true, &ks),
            OffloadDecision::CompositeRequired(OffloadRejectReason::OccludedByFrontView)
        );

        // 8. OutOfBoundsOrMisaligned (negative origin, out-of-bounds, fractional scale, scaled mismatch)
        let neg_view = SurfaceView {
            bounds_px: [-1, 0, 1920, 1080],
            ..view
        };
        let oob_view = SurfaceView {
            bounds_px: [1, 0, 1920, 1080],
            ..view
        };
        let scaled_view = SurfaceView {
            bounds_px: [0, 0, 1280, 720],
            ..view
        };
        let frac_scale_output = local_output(1, [1920, 1080], 1250);
        for (case_view, case_output) in [
            (neg_view, output),
            (oob_view, output),
            (scaled_view, output),
            (view, frac_scale_output),
        ] {
            assert_eq!(
                evaluate_direct_scanout(&case_view, &surface, &case_output, false, &ks),
                OffloadDecision::CompositeRequired(OffloadRejectReason::OutOfBoundsOrMisaligned)
            );
        }
    }
}
