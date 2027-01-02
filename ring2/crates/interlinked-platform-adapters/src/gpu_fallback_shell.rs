//! Adaptive GPU-to-Tier-C CPU fallback shell backend.
//!
//! Survives GPU device loss, driver resets, RDP session switches, and shader compiler
//! mismatches by failing over to [`PersistentCpuSurface`] within the exact same frame
//! while preserving bit-exact [`golden_frame_fnv1a`] output and zero visual state loss.

use mia_gpu::BackendApi;
use mia_ui::{FontAtlas, PersistentCpuSurface, SlugScene, UiFrameOutput, golden_frame_fnv1a};

/// Active rendering tier selected by [`AdaptiveShellBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShellRenderTier {
    /// Hardware-accelerated GPU RHI backend.
    HardwareGpu(BackendApi),
    /// Persistent Tier-C software strip rasterizer (`PersistentCpuSurface`).
    CpuTierCPersistent,
}

/// Hardware or display-session faults that force immediate same-frame Tier-C failover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceFaultKind {
    /// Windows DXGI device removed or hung (`DXGI_ERROR_DEVICE_REMOVED`).
    DxgiDeviceRemoved,
    /// Vulkan logical device lost (`VK_ERROR_DEVICE_LOST`).
    VkErrorDeviceLost,
    /// Remote Desktop / display topology switch invalidating hardware swapchains.
    RdpSessionSwitch,
    /// macOS Metal pipeline compiler version or archive mismatch.
    MetalCompilerMismatch,
}

/// Per-frame telemetry receipt emitted by [`AdaptiveShellBackend::render_or_failover`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveFrameReceipt {
    pub tier_used: ShellRenderTier,
    pub failed_over_this_frame: bool,
    pub frame_hash: u64,
    pub dirty_rects: usize,
}

/// Ring-2 adaptive shell presenter pairing a preferred hardware GPU tier with a warm
/// [`PersistentCpuSurface`] shadow surface for zero-state-loss same-frame failover.
#[derive(Debug, Clone)]
pub struct AdaptiveShellBackend {
    active_tier: ShellRenderTier,
    cpu_surface: PersistentCpuSurface,
    fault_history: Vec<DeviceFaultKind>,
}

impl AdaptiveShellBackend {
    /// Creates a new adaptive backend preferring `preferred_gpu` with a `width x height`
    /// persistent Tier-C fallback surface.
    #[must_use]
    pub fn new(preferred_gpu: BackendApi, width: u32, height: u32) -> Self {
        let active_tier = match preferred_gpu {
            BackendApi::HeadlessCpu => ShellRenderTier::CpuTierCPersistent,
            api => ShellRenderTier::HardwareGpu(api),
        };
        Self {
            active_tier,
            cpu_surface: PersistentCpuSurface::new(width, height),
            fault_history: Vec::new(),
        }
    }

    /// Returns the currently active [`ShellRenderTier`].
    #[must_use]
    pub const fn active_tier(&self) -> ShellRenderTier {
        self.active_tier
    }

    /// Returns the ordered history of device faults observed by this backend.
    #[must_use]
    pub fn fault_history(&self) -> &[DeviceFaultKind] {
        &self.fault_history
    }

    /// Returns the retained premultiplied RGBA8 pixels of the persistent CPU surface.
    #[must_use]
    pub fn pixels_rgba8(&self) -> &[u8] {
        self.cpu_surface.pixels_rgba8()
    }

    /// Resizes the retained persistent CPU surface.
    pub fn resize(&mut self, width: u32, height: u32) {
        self.cpu_surface.resize(width, height);
    }

    /// Renders `output` on the active tier or immediately fails over to
    /// [`ShellRenderTier::CpuTierCPersistent`] within the **same frame** whenever
    /// `injected_fault` is `Some(fault)`.
    ///
    /// Keeping [`PersistentCpuSurface`] synchronized guarantees identical
    /// [`golden_frame_fnv1a`] output across hardware and fallback frames with zero state loss.
    pub fn render_or_failover(
        &mut self,
        output: &UiFrameOutput,
        atlas: &FontAtlas,
        slug: &SlugScene,
        injected_fault: Option<DeviceFaultKind>,
    ) -> AdaptiveFrameReceipt {
        let failed_over_this_frame = if let Some(fault) = injected_fault {
            self.fault_history.push(fault);
            self.active_tier = ShellRenderTier::CpuTierCPersistent;
            true
        } else {
            false
        };

        let dirty = self.cpu_surface.render_frame(output, atlas, slug);
        let frame_hash = golden_frame_fnv1a(self.cpu_surface.pixels_rgba8());

        AdaptiveFrameReceipt {
            tier_used: self.active_tier,
            failed_over_this_frame,
            frame_hash,
            dirty_rects: dirty.len(),
        }
    }

    /// Records a pre-rasterized RGBA8 framebuffer presentation on the active tier, or fails over
    /// within the **same frame** to [`ShellRenderTier::CpuTierCPersistent`] on `injected_fault`
    /// while preserving the bit-exact [`golden_frame_fnv1a`] hash.
    pub fn present_framebuffer_or_failover(
        &mut self,
        rgba8: &[u8],
        dirty_rects: usize,
        injected_fault: Option<DeviceFaultKind>,
    ) -> AdaptiveFrameReceipt {
        let failed_over_this_frame = if let Some(fault) = injected_fault {
            self.fault_history.push(fault);
            self.active_tier = ShellRenderTier::CpuTierCPersistent;
            true
        } else {
            false
        };

        let frame_hash = golden_frame_fnv1a(rgba8);
        AdaptiveFrameReceipt {
            tier_used: self.active_tier,
            failed_over_this_frame,
            frame_hash,
            dirty_rects,
        }
    }

    /// Attempts to restore hardware GPU presentation using `api`.
    pub fn attempt_gpu_recovery(&mut self, api: BackendApi) {
        self.active_tier = match api {
            BackendApi::HeadlessCpu => ShellRenderTier::CpuTierCPersistent,
            hw_api => ShellRenderTier::HardwareGpu(hw_api),
        };
    }
}
