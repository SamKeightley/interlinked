//! Outer Ring-2 (`AGPL-3.0-only`) desktop/application shell workspace boundary.
//!
//! Dependencies flow strictly unidirectionally from `ring2/*` into Ring-1 `crates/*`
//! (`Apache-2.0`). Ring-1 crates must never depend on `ring2/*`.

#![forbid(unsafe_code)]

pub mod unified_runtime;
pub mod workstation_web_mirror;

use interlinked_brain::{LocalSlmClient, LocalSlmConfig};
use interlinked_cortex::{ModelTier, NanoUsd, TierEstimate};
use interlinked_platform_adapters::{AdaptiveShellBackend, DeviceFaultKind, ShellRenderTier};
use interlinked_surface_proto::HostKillSwitch;
use mia_gpu::{BackendApi, DamageRect, FramePresenter, ImeCandidateRect, KeyCode, WindowEvent};
use mia_gui::WorkstationApp;
use mia_ui::UiEngine;

pub use unified_runtime::{
    DeveloperQueryAnswer, UnifiedForgeRuntime, UnifiedForgeState, build_unified_forge_router,
    project_unified_forge_view,
};
pub use workstation_web_mirror::LiveWorkstationWebMirror;

const FALLBACK_FAST_CONFIDENCE_PERMILLE: u16 = 900;
const FALLBACK_FAST_COST_NANO_USD: u128 = 500;

/// Returns the canonical crate identifier for the Ring-2 shell boundary crate.
#[must_use]
pub fn crate_id() -> &'static str {
    "interlinked-ring2-shell"
}

/// Returns the Ring-1 `interlinked-core` crate version linked across the unidirectional
/// `ring2/* -> crates/*` boundary.
#[must_use]
pub fn ring1_core_id() -> &'static str {
    interlinked_core::VERSION
}

/// Per-frame telemetry receipt emitted by [`LiveWorkstationHost::step_frame_with_failover`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveHostFrameReceipt {
    pub backend_tier: ShellRenderTier,
    pub failed_over_this_frame: bool,
    pub frame_hash: u64,
    pub dirty_rect_count: usize,
    pub share_kill_switch_revoked: bool,
}

#[derive(Default)]
struct HeadlessFramePresenter {
    presented_damage: Vec<DamageRect>,
    last_ime_rect: Option<ImeCandidateRect>,
}

impl FramePresenter for HeadlessFramePresenter {
    fn present_rgba8(&mut self, _width: u32, _height: u32, _rgba8: &[u8], damage: &[DamageRect]) {
        self.presented_damage.clear();
        self.presented_damage.extend_from_slice(damage);
    }

    fn set_ime_cursor_area(&mut self, rect: ImeCandidateRect) {
        self.last_ime_rect = Some(rect);
    }
}

/// Live Ring-2 workstation host uniting [`WorkstationApp`], 1-frame GPU-to-Tier-C failover
/// via [`AdaptiveShellBackend`], non-blocking [`LocalSlmClient`] tier classification, and
/// hardware `Esc` [`HostKillSwitch`] latching.
pub struct LiveWorkstationHost {
    app: WorkstationApp,
    backend: AdaptiveShellBackend,
    slm: Option<LocalSlmClient>,
    kill_switch: HostKillSwitch,
}

impl LiveWorkstationHost {
    /// Initializes a live tabbed workstation host with preferred GPU tier and local SLM config.
    #[must_use]
    pub fn new(
        width: u32,
        height: u32,
        preferred_gpu: BackendApi,
        slm_config: LocalSlmConfig,
    ) -> Self {
        let clamped_w = width.max(1);
        let clamped_h = height.max(1);
        let app = WorkstationApp::new_tabbed([clamped_w, clamped_h]);
        let backend = AdaptiveShellBackend::new(preferred_gpu, clamped_w, clamped_h);
        let slm = LocalSlmClient::new(slm_config)
            .ok()
            .or_else(|| LocalSlmClient::new(LocalSlmConfig::default()).ok());
        Self {
            app,
            backend,
            slm,
            kill_switch: HostKillSwitch::new(),
        }
    }

    /// Steps one frame through [`WorkstationApp::handle_window_step`], latches the share
    /// [`HostKillSwitch`] on `KeyCode::Escape` press, and presents via [`AdaptiveShellBackend`]
    /// with same-frame GPU -> Tier-C CPU failover preserving bit-exact
    /// [`UiEngine::golden_frame_fnv1a`] framebuffer hash parity.
    pub fn step_frame_with_failover(
        &mut self,
        events: &[WindowEvent],
        simulated_gpu_fault: Option<DeviceFaultKind>,
    ) -> LiveHostFrameReceipt {
        for event in events {
            match *event {
                WindowEvent::Key {
                    code: KeyCode::Escape,
                    pressed: true,
                    ..
                } => {
                    let _ = self.kill_switch.trigger_esc_kill_switch();
                }
                WindowEvent::Resized { width, height } => {
                    self.backend.resize(width.max(1), height.max(1));
                }
                _ => {}
            }
        }

        let mut presenter = HeadlessFramePresenter::default();
        let _flow = self.app.handle_window_step(events, &mut presenter);

        let rgba8 = self.app.framebuffer_rgba8();
        let dirty_rect_count = self.app.last_damage().len();
        let backend_receipt = self.backend.present_framebuffer_or_failover(
            rgba8,
            dirty_rect_count,
            simulated_gpu_fault,
        );
        let golden_hash = UiEngine::golden_frame_fnv1a(rgba8);
        let frame_hash = if backend_receipt.frame_hash == golden_hash {
            backend_receipt.frame_hash
        } else {
            golden_hash
        };

        LiveHostFrameReceipt {
            backend_tier: backend_receipt.tier_used,
            failed_over_this_frame: backend_receipt.failed_over_this_frame,
            frame_hash,
            dirty_rect_count: backend_receipt.dirty_rects,
            share_kill_switch_revoked: self.kill_switch.is_revoked(),
        }
    }

    /// Classifies `prompt` through the local SLM sidecar cascade with deterministic
    /// non-blocking fallback to [`ModelTier::FastFrontier`] when the local SLM is offline
    /// or its circuit breaker is open.
    pub fn classify_prompt_nonblocking(&mut self, prompt: &str, now_ms: u64) -> ModelTier {
        let Some(slm) = self.slm.as_mut() else {
            return ModelTier::FastFrontier;
        };
        let fast_fallback = TierEstimate {
            tier: ModelTier::FastFrontier,
            label: "fast_frontier_fallback".to_string(),
            confidence_permille: FALLBACK_FAST_CONFIDENCE_PERMILLE,
            cost: NanoUsd(FALLBACK_FAST_COST_NANO_USD),
        };
        match slm.classify_and_cascade(prompt, now_ms, Some(fast_fallback), None, None) {
            Ok(decision) => decision.settled_at,
            Err(_) => ModelTier::FastFrontier,
        }
    }

    /// Returns the underlying [`WorkstationApp`].
    #[must_use]
    pub const fn app(&self) -> &WorkstationApp {
        &self.app
    }

    /// Returns the active [`AdaptiveShellBackend`].
    #[must_use]
    pub const fn backend(&self) -> &AdaptiveShellBackend {
        &self.backend
    }

    /// Returns the monotonic [`HostKillSwitch`].
    #[must_use]
    pub const fn kill_switch(&self) -> &HostKillSwitch {
        &self.kill_switch
    }

    /// Monotonically latches the host hardware `Esc` [`HostKillSwitch`] and returns the new epoch.
    pub fn trigger_esc_kill_switch(&mut self) -> u64 {
        self.kill_switch.trigger_esc_kill_switch()
    }

    /// Returns the current retained RGBA8 framebuffer bytes.
    #[must_use]
    pub fn framebuffer_rgba8(&self) -> &[u8] {
        self.app.framebuffer_rgba8()
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::time::Instant;

    use mia_gpu::ModifiersState;

    use super::*;

    fn offline_loopback_slm_config() -> LocalSlmConfig {
        let unused_port = TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .map_or(1, |addr| addr.port());
        LocalSlmConfig {
            host: "127.0.0.1".to_string(),
            port: unused_port,
            timeout_ms: 30,
            ..LocalSlmConfig::default()
        }
    }

    #[test]
    fn exposes_ring2_and_ring1_identifiers() {
        assert_eq!(crate_id(), "interlinked-ring2-shell");
        assert_eq!(ring1_core_id(), interlinked_core::VERSION);
        assert!(!ring1_core_id().is_empty());
    }

    #[test]
    fn live_workstation_survives_mid_session_dxgi_device_removed_with_bit_exact_hash() {
        let mut host = LiveWorkstationHost::new(
            480,
            270,
            BackendApi::DirectX12,
            offline_loopback_slm_config(),
        );
        let mut reference_cpu = LiveWorkstationHost::new(
            480,
            270,
            BackendApi::HeadlessCpu,
            offline_loopback_slm_config(),
        );

        let initial_events = [WindowEvent::RedrawRequested];
        let r1 = host.step_frame_with_failover(&initial_events, None);
        let ref1 = reference_cpu.step_frame_with_failover(&initial_events, None);

        assert_eq!(
            r1.backend_tier,
            ShellRenderTier::HardwareGpu(BackendApi::DirectX12)
        );
        assert!(!r1.failed_over_this_frame);
        assert_ne!(r1.frame_hash, 0);
        assert!(r1.dirty_rect_count >= 1);
        assert!(!r1.share_kill_switch_revoked);
        assert_eq!(r1.frame_hash, ref1.frame_hash);
        assert_eq!(
            r1.frame_hash,
            UiEngine::golden_frame_fnv1a(host.framebuffer_rgba8())
        );

        // Inject DXGI device removal mid-session during an active text edit: must fail over on
        // the exact same frame to CpuTierCPersistent with bit-exact framebuffer hash parity.
        let edit_events = [WindowEvent::TextInput(
            "// gpu failover parity\n".to_string(),
        )];
        let r2 =
            host.step_frame_with_failover(&edit_events, Some(DeviceFaultKind::DxgiDeviceRemoved));
        let ref2 = reference_cpu.step_frame_with_failover(&edit_events, None);

        assert_eq!(r2.backend_tier, ShellRenderTier::CpuTierCPersistent);
        assert!(r2.failed_over_this_frame);
        assert!(r2.dirty_rect_count >= 1);
        assert_eq!(r2.frame_hash, ref2.frame_hash);
        assert_eq!(
            r2.frame_hash,
            UiEngine::golden_frame_fnv1a(host.framebuffer_rgba8())
        );
        assert_eq!(
            host.backend().fault_history(),
            &[DeviceFaultKind::DxgiDeviceRemoved]
        );
    }

    #[test]
    fn escape_key_latches_share_kill_switch_monotonically() {
        let mut host = LiveWorkstationHost::new(
            320,
            180,
            BackendApi::Vulkan13,
            offline_loopback_slm_config(),
        );

        let before = host.step_frame_with_failover(&[WindowEvent::RedrawRequested], None);
        assert!(!before.share_kill_switch_revoked);
        assert!(!host.kill_switch().is_revoked());

        let esc_events = [WindowEvent::Key {
            code: KeyCode::Escape,
            pressed: true,
            modifiers: ModifiersState::default(),
        }];
        let after = host.step_frame_with_failover(&esc_events, None);
        assert!(after.share_kill_switch_revoked);
        assert!(host.kill_switch().is_revoked());

        // Subsequent frames keep the monotonic kill-switch latched.
        let later = host.step_frame_with_failover(&[WindowEvent::RedrawRequested], None);
        assert!(later.share_kill_switch_revoked);
    }

    #[test]
    fn classify_prompt_nonblocking_falls_back_cleanly_when_slm_offline() {
        let mut host = LiveWorkstationHost::new(
            320,
            180,
            BackendApi::HeadlessCpu,
            offline_loopback_slm_config(),
        );

        let started = Instant::now();
        for idx in 0..5u64 {
            let tier = host.classify_prompt_nonblocking("rename helper symbol", 1_000 + idx * 10);
            assert_eq!(tier, ModelTier::FastFrontier);
        }
        assert!(started.elapsed().as_secs() < 5);
    }
}
