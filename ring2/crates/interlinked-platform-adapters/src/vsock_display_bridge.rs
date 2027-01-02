//! Virtio-vsock isolated microVM display bridge into [`CompositorScene`].
//!
//! Enforces strict guest CID boundaries (`cid >= GUEST_CID_MIN`, rejecting reserved
//! hypervisor/loopback/host CIDs `0..=2`), bounded `MAX_VSOCK_FRAME_BYTES` framing,
//! tamper-proof [`TrustDomain::IsolatedMicroVm`] chrome, hardware [`evaluate_direct_scanout`]
//! evaluation, and instant [`HostKillSwitch`] disconnect.

use std::collections::BTreeMap;

use interlinked_compositor_core::{
    CompositorOutput, CompositorScene, DomainChromeStyle, OffloadDecision, OffloadRejectReason,
    OutputId, OutputKind, SurfaceId, SurfaceState, SurfaceView, TrustDomain, ViewId,
    chrome_for_domain, evaluate_direct_scanout,
};
use interlinked_model::FocusEpoch;
use interlinked_surface_proto::{HostKillSwitch, UrsdpFrame};
use mia_gpu::DamageRect;

use crate::AdapterError;

/// Minimum legal `AF_VSOCK` guest CID (`0` hypervisor, `1` loopback, `2` host are reserved).
pub const GUEST_CID_MIN: u32 = 3;

/// Maximum permitted encoded `VsockUrsdpFrame` size (`4 MiB`).
pub const MAX_VSOCK_FRAME_BYTES: usize = 4 * 1024 * 1024;

const VSOCK_FRAME_MAGIC: &[u8; 4] = b"VSDK";
const VSOCK_FRAME_VERSION: u8 = 1;
const VSOCK_HEADER_FIXED_BYTES: usize = 4 + 1 + 4 + 4 + 2 + 4;
const MAX_VM_ID_BYTES: usize = 128;

/// Validated `AF_VSOCK` guest endpoint address (`cid >= GUEST_CID_MIN`, `port > 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VsockAddr {
    pub cid: u32,
    pub port: u32,
}

impl VsockAddr {
    /// Constructs a guest-only [`VsockAddr`], rejecting reserved CIDs `0..=2` and port `0`.
    pub fn new_guest(cid: u32, port: u32) -> Result<Self, AdapterError> {
        if cid < GUEST_CID_MIN {
            return Err(AdapterError::ReservedVsockCid { cid });
        }
        if port == 0 {
            return Err(AdapterError::InvalidVsockPort);
        }
        Ok(Self { cid, port })
    }
}

/// Framed URSDP payload transported over a guest `AF_VSOCK` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockUrsdpFrame {
    pub vm_id: String,
    pub addr: VsockAddr,
    pub ursdp_bytes: Vec<u8>,
}

impl VsockUrsdpFrame {
    /// Encodes this frame into deterministic little-endian wire bytes while enforcing
    /// [`GUEST_CID_MIN`] and [`MAX_VSOCK_FRAME_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, AdapterError> {
        let _ = VsockAddr::new_guest(self.addr.cid, self.addr.port)?;
        validate_vm_id(&self.vm_id)?;

        let vm_bytes = self.vm_id.as_bytes();
        let total_len = VSOCK_HEADER_FIXED_BYTES
            .saturating_add(vm_bytes.len())
            .saturating_add(self.ursdp_bytes.len());
        if total_len > MAX_VSOCK_FRAME_BYTES {
            return Err(AdapterError::VsockFrameTooLarge {
                actual: total_len,
                max: MAX_VSOCK_FRAME_BYTES,
            });
        }

        let vm_len = u16::try_from(vm_bytes.len())
            .map_err(|_| AdapterError::InvalidVsockFrame("vm_id exceeds u16 length".to_string()))?;
        let ursdp_len = u32::try_from(self.ursdp_bytes.len()).map_err(|_| {
            AdapterError::VsockFrameTooLarge {
                actual: self.ursdp_bytes.len(),
                max: MAX_VSOCK_FRAME_BYTES,
            }
        })?;

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(VSOCK_FRAME_MAGIC);
        out.push(VSOCK_FRAME_VERSION);
        out.extend_from_slice(&self.addr.cid.to_le_bytes());
        out.extend_from_slice(&self.addr.port.to_le_bytes());
        out.extend_from_slice(&vm_len.to_le_bytes());
        out.extend_from_slice(vm_bytes);
        out.extend_from_slice(&ursdp_len.to_le_bytes());
        out.extend_from_slice(&self.ursdp_bytes);
        Ok(out)
    }

    /// Decodes wire bytes into a [`VsockUrsdpFrame`], enforcing magic, version,
    /// [`GUEST_CID_MIN`], valid UTF-8 `vm_id`, exact length, and [`MAX_VSOCK_FRAME_BYTES`].
    pub fn decode(bytes: &[u8]) -> Result<Self, AdapterError> {
        if bytes.len() > MAX_VSOCK_FRAME_BYTES {
            return Err(AdapterError::VsockFrameTooLarge {
                actual: bytes.len(),
                max: MAX_VSOCK_FRAME_BYTES,
            });
        }
        if bytes.len() < VSOCK_HEADER_FIXED_BYTES {
            return Err(AdapterError::InvalidVsockFrame(
                "truncated vsock frame header".to_string(),
            ));
        }
        if &bytes[..4] != VSOCK_FRAME_MAGIC {
            return Err(AdapterError::InvalidVsockFrame(
                "invalid vsock frame magic".to_string(),
            ));
        }
        if bytes[4] != VSOCK_FRAME_VERSION {
            return Err(AdapterError::InvalidVsockFrame(format!(
                "unsupported vsock frame version {}",
                bytes[4]
            )));
        }

        let cid = read_u32_le(bytes, 5)?;
        let port = read_u32_le(bytes, 9)?;
        let addr = VsockAddr::new_guest(cid, port)?;

        let vm_len = usize::from(read_u16_le(bytes, 13)?);
        let vm_start: usize = 15;
        let vm_end = vm_start.saturating_add(vm_len);
        let len_end = vm_end.saturating_add(4);
        if len_end > bytes.len() {
            return Err(AdapterError::InvalidVsockFrame(
                "truncated vsock vm_id or payload length".to_string(),
            ));
        }

        let vm_id = std::str::from_utf8(&bytes[vm_start..vm_end])
            .map_err(|_| AdapterError::InvalidVsockFrame("invalid UTF-8 vm_id".to_string()))?
            .to_string();
        validate_vm_id(&vm_id)?;

        let ursdp_len = usize::try_from(read_u32_le(bytes, vm_end)?)
            .map_err(|_| AdapterError::InvalidVsockFrame("payload length overflow".to_string()))?;
        let payload = &bytes[len_end..];
        if payload.len() != ursdp_len {
            return Err(AdapterError::InvalidVsockFrame(format!(
                "payload length mismatch: header={ursdp_len} actual={}",
                payload.len()
            )));
        }

        Ok(Self {
            vm_id,
            addr,
            ursdp_bytes: payload.to_vec(),
        })
    }

    /// Decodes the inner `ursdp_bytes` payload as a [`UrsdpFrame`].
    pub fn decode_ursdp(&self) -> Result<UrsdpFrame, AdapterError> {
        UrsdpFrame::decode(&self.ursdp_bytes).map_err(AdapterError::from)
    }
}

/// Configuration specifying how a microVM guest surface mounts into a [`CompositorScene`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestSurfaceMount {
    pub vm_id: String,
    pub addr: VsockAddr,
    pub output_id: OutputId,
    pub surface_id: SurfaceId,
    pub view_id: ViewId,
    pub bounds_px: [i32; 4],
    pub z_order: u32,
    pub opaque: bool,
    pub focus_epoch: FocusEpoch,
}

/// Host-side virtio-vsock bridge mounting an isolated microVM surface into [`CompositorScene`].
#[derive(Debug, Clone)]
pub struct VirtioVsockDisplayBridge {
    vm_id: String,
    addr: VsockAddr,
    output_id: OutputId,
    surface_id: SurfaceId,
    view_id: ViewId,
    chrome: DomainChromeStyle,
    connected: bool,
    frames_delivered: u64,
}

impl VirtioVsockDisplayBridge {
    /// Mounts a [`TrustDomain::IsolatedMicroVm`] guest surface and view into `scene`, verifying
    /// tamper-proof non-spoofable host chrome before accepting traffic.
    pub fn mount_guest_surface(
        mount: GuestSurfaceMount,
        scene: &mut CompositorScene,
    ) -> Result<Self, AdapterError> {
        let addr = VsockAddr::new_guest(mount.addr.cid, mount.addr.port)?;
        validate_vm_id(&mount.vm_id)?;

        let domain = TrustDomain::IsolatedMicroVm {
            vm_id: mount.vm_id.clone(),
        };
        let chrome = chrome_for_domain(&domain);
        if chrome.can_spoof_host_chrome || chrome.border_px < 2 {
            return Err(AdapterError::InvalidVsockFrame(
                "microVM trust domain failed tamper-proof chrome invariant".to_string(),
            ));
        }

        let buf_w = u32::try_from(mount.bounds_px[2]).unwrap_or(0);
        let buf_h = u32::try_from(mount.bounds_px[3]).unwrap_or(0);
        scene.create_surface(SurfaceState {
            id: mount.surface_id,
            title: format!("microvm:{}", mount.vm_id),
            domain,
            buffer_size_px: [buf_w, buf_h],
            opaque: mount.opaque,
            focus_epoch: mount.focus_epoch,
            pending_damage: Vec::new(),
        });

        let attached = scene.attach_view(SurfaceView {
            view_id: mount.view_id,
            surface_id: mount.surface_id,
            output_id: mount.output_id,
            bounds_px: mount.bounds_px,
            z_order: mount.z_order,
            clipped: false,
            rotated: false,
        });
        if !attached {
            return Err(AdapterError::InvalidVsockFrame(format!(
                "failed to attach view {:?} on output {:?}",
                mount.view_id, mount.output_id
            )));
        }

        Ok(Self {
            vm_id: mount.vm_id,
            addr,
            output_id: mount.output_id,
            surface_id: mount.surface_id,
            view_id: mount.view_id,
            chrome,
            connected: true,
            frames_delivered: 0,
        })
    }

    /// Returns the mounted microVM identifier.
    #[must_use]
    pub fn vm_id(&self) -> &str {
        &self.vm_id
    }

    /// Returns the validated guest [`VsockAddr`].
    #[must_use]
    pub const fn addr(&self) -> VsockAddr {
        self.addr
    }

    /// Returns the compositor [`SurfaceId`] bound to this microVM.
    #[must_use]
    pub const fn surface_id(&self) -> SurfaceId {
        self.surface_id
    }

    /// Returns the compositor [`ViewId`] bound to this microVM.
    #[must_use]
    pub const fn view_id(&self) -> ViewId {
        self.view_id
    }

    /// Returns the compositor [`OutputId`] presenting this microVM.
    #[must_use]
    pub const fn output_id(&self) -> OutputId {
        self.output_id
    }

    /// Returns the tamper-proof [`DomainChromeStyle`] enforced by the host compositor.
    #[must_use]
    pub const fn chrome(&self) -> &DomainChromeStyle {
        &self.chrome
    }

    /// Returns `true` while the vsock display bridge remains connected.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.connected
    }

    /// Returns the count of authenticated URSDP frames delivered into the compositor.
    #[must_use]
    pub const fn frames_delivered(&self) -> u64 {
        self.frames_delivered
    }

    /// Evaluates whether the mounted microVM view qualifies for hardware direct scanout.
    #[must_use]
    pub fn evaluate_scanout(
        &self,
        scene: &CompositorScene,
        kill_switch: &HostKillSwitch,
    ) -> OffloadDecision {
        if !self.connected || kill_switch.is_revoked() {
            return OffloadDecision::CompositeRequired(OffloadRejectReason::KillSwitchRevoked);
        }
        let (Some(view), Some(surface), Some(output)) = (
            scene.view(self.view_id),
            scene.surface(self.surface_id),
            scene.output(self.output_id),
        ) else {
            return OffloadDecision::CompositeRequired(OffloadRejectReason::SurfaceOrOutputEmpty);
        };
        let occluded = scene.is_view_occluded(self.view_id, kill_switch);
        evaluate_direct_scanout(view, surface, output, occluded, kill_switch)
    }

    /// Immediately severs the guest display bridge and detaches its view when `kill_switch`
    /// is latched. Returns `true` if the bridge is now disconnected.
    pub fn enforce_kill_switch(
        &mut self,
        scene: &mut CompositorScene,
        kill_switch: &HostKillSwitch,
    ) -> bool {
        if kill_switch.is_revoked() {
            self.disconnect(scene);
            true
        } else {
            !self.connected
        }
    }

    /// Decodes a guest [`VsockUrsdpFrame`], verifies VM/CID binding and [`HostKillSwitch`],
    /// and commits any retained-scene damage into `scene`.
    pub fn ingest_vsock_frame(
        &mut self,
        raw_frame: &[u8],
        scene: &mut CompositorScene,
        kill_switch: &HostKillSwitch,
    ) -> Result<(UrsdpFrame, Vec<DamageRect>), AdapterError> {
        if kill_switch.is_revoked() || !self.connected {
            self.disconnect(scene);
            return Err(AdapterError::KillSwitchRevoked);
        }

        let envelope = VsockUrsdpFrame::decode(raw_frame)?;
        if envelope.vm_id != self.vm_id || envelope.addr != self.addr {
            return Err(AdapterError::InvalidVsockFrame(
                "vsock frame identity does not match mounted microVM".to_string(),
            ));
        }

        let ursdp = envelope.decode_ursdp()?;
        if matches!(ursdp, UrsdpFrame::KillSwitchNotice { .. }) {
            self.disconnect(scene);
            return Err(AdapterError::KillSwitchRevoked);
        }

        let incoming_damage: Vec<DamageRect> = match &ursdp {
            UrsdpFrame::RetainedScene(mirror) => mirror.damage.clone(),
            _ => Vec::new(),
        };
        let mut fanout =
            scene.commit_surface_damage(self.surface_id, &incoming_damage, kill_switch);
        let output_damage = fanout.remove(&self.output_id).unwrap_or_default();
        self.frames_delivered = self.frames_delivered.saturating_add(1);
        Ok((ursdp, output_damage))
    }

    fn disconnect(&mut self, scene: &mut CompositorScene) {
        self.connected = false;
        let _ = scene.detach_view(self.view_id);
    }
}

fn validate_vm_id(vm_id: &str) -> Result<(), AdapterError> {
    if vm_id.is_empty() || vm_id.len() > MAX_VM_ID_BYTES {
        return Err(AdapterError::InvalidVsockFrame(
            "vm_id length out of bounds".to_string(),
        ));
    }
    if vm_id.chars().any(char::is_control) {
        return Err(AdapterError::InvalidVsockFrame(
            "vm_id must not contain control characters".to_string(),
        ));
    }
    Ok(())
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, AdapterError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| AdapterError::InvalidVsockFrame("truncated u16 field".to_string()))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| AdapterError::InvalidVsockFrame("invalid u16 slice".to_string()))?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, AdapterError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| AdapterError::InvalidVsockFrame("truncated u32 field".to_string()))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| AdapterError::InvalidVsockFrame("invalid u32 slice".to_string()))?;
    Ok(u32::from_le_bytes(arr))
}

/// Canonical output identifiers created for every [`MicroVmCompositorSession`].
const LOCAL_OUTPUT_ID: OutputId = OutputId(1);
const REMOTE_OUTPUT_ID: OutputId = OutputId(2);
const OVERVIEW_OUTPUT_ID: OutputId = OutputId(3);

/// Multi-surface, 3-output compositor session hosting concurrent `IsolatedMicroVm`,
/// `SandboxedAgent`, `RemotePeer`, and `LocalTrusted` surfaces across `LocalDisplay`,
/// `VirtualUrsdpPeer`, and `HeadlessOverview` outputs.
#[derive(Debug, Clone)]
pub struct MicroVmCompositorSession {
    scene: CompositorScene,
    kill_switch: HostKillSwitch,
    vm_bridges: BTreeMap<String, VirtioVsockDisplayBridge>,
    next_surface_id: u64,
    next_view_id: u64,
    focus_epoch: FocusEpoch,
}

impl MicroVmCompositorSession {
    /// Creates a new multi-surface compositor session with `LocalDisplay`,
    /// `VirtualUrsdpPeer`, and `HeadlessOverview` outputs.
    #[must_use]
    pub fn new(local_size: [u32; 2], remote_peer_key_id: [u8; 32]) -> Self {
        let clamped_local = [local_size[0].max(2), local_size[1].max(2)];
        let overview_size = [clamped_local[0] / 2, clamped_local[1] / 2];

        let mut scene = CompositorScene::new();
        scene.add_output(CompositorOutput {
            id: LOCAL_OUTPUT_ID,
            kind: OutputKind::LocalDisplay,
            size_px: clamped_local,
            scale_milli: 1000,
        });
        scene.add_output(CompositorOutput {
            id: REMOTE_OUTPUT_ID,
            kind: OutputKind::VirtualUrsdpPeer {
                peer_key_id: remote_peer_key_id,
            },
            size_px: clamped_local,
            scale_milli: 1000,
        });
        scene.add_output(CompositorOutput {
            id: OVERVIEW_OUTPUT_ID,
            kind: OutputKind::HeadlessOverview,
            size_px: overview_size,
            scale_milli: 1000,
        });

        Self {
            scene,
            kill_switch: HostKillSwitch::new(),
            vm_bridges: BTreeMap::new(),
            next_surface_id: 1,
            next_view_id: 1,
            focus_epoch: FocusEpoch::new(1),
        }
    }

    /// Returns the canonical `LocalDisplay` [`OutputId`].
    #[must_use]
    pub const fn local_output_id(&self) -> OutputId {
        LOCAL_OUTPUT_ID
    }

    /// Returns the canonical `VirtualUrsdpPeer` [`OutputId`].
    #[must_use]
    pub const fn remote_output_id(&self) -> OutputId {
        REMOTE_OUTPUT_ID
    }

    /// Returns the canonical `HeadlessOverview` [`OutputId`].
    #[must_use]
    pub const fn overview_output_id(&self) -> OutputId {
        OVERVIEW_OUTPUT_ID
    }

    /// Returns the underlying [`CompositorScene`].
    #[must_use]
    pub const fn scene(&self) -> &CompositorScene {
        &self.scene
    }

    /// Returns the session's monotonic [`HostKillSwitch`].
    #[must_use]
    pub const fn kill_switch(&self) -> &HostKillSwitch {
        &self.kill_switch
    }

    /// Mounts an isolated microVM surface over `AF_VSOCK` across all three compositor outputs.
    pub fn mount_vm_surface(
        &mut self,
        vm_id: impl Into<String>,
        addr: VsockAddr,
        bounds_px: [i32; 4],
        z_order: u32,
        opaque: bool,
    ) -> Result<SurfaceId, AdapterError> {
        let vm_id = vm_id.into();
        let surface_id = self.alloc_surface_id();
        let local_view_id = self.alloc_view_id();

        let bridge = VirtioVsockDisplayBridge::mount_guest_surface(
            GuestSurfaceMount {
                vm_id: vm_id.clone(),
                addr,
                output_id: LOCAL_OUTPUT_ID,
                surface_id,
                view_id: local_view_id,
                bounds_px,
                z_order,
                opaque,
                focus_epoch: self.focus_epoch,
            },
            &mut self.scene,
        )?;

        self.attach_secondary_views(surface_id, bounds_px, z_order)?;
        self.vm_bridges.insert(vm_id, bridge);
        Ok(surface_id)
    }

    /// Mounts a [`TrustDomain::SandboxedAgent`] surface across all three compositor outputs.
    pub fn mount_sandboxed_agent_surface(
        &mut self,
        agent_id: impl Into<String>,
        bounds_px: [i32; 4],
        z_order: u32,
        opaque: bool,
    ) -> Result<SurfaceId, AdapterError> {
        let agent_id = agent_id.into();
        let title = format!("agent:{agent_id}");
        self.mount_domain_surface(
            title,
            TrustDomain::SandboxedAgent { agent_id },
            bounds_px,
            z_order,
            opaque,
        )
    }

    /// Mounts a [`TrustDomain::RemotePeer`] surface across all three compositor outputs.
    pub fn mount_remote_peer_surface(
        &mut self,
        peer_key_id: [u8; 32],
        bounds_px: [i32; 4],
        z_order: u32,
        opaque: bool,
    ) -> Result<SurfaceId, AdapterError> {
        self.mount_domain_surface(
            "remote-peer".to_string(),
            TrustDomain::RemotePeer { peer_key_id },
            bounds_px,
            z_order,
            opaque,
        )
    }

    /// Mounts a [`TrustDomain::LocalTrusted`] surface across all three compositor outputs.
    pub fn mount_local_trusted_surface(
        &mut self,
        title: impl Into<String>,
        bounds_px: [i32; 4],
        z_order: u32,
        opaque: bool,
    ) -> Result<SurfaceId, AdapterError> {
        self.mount_domain_surface(
            title.into(),
            TrustDomain::LocalTrusted,
            bounds_px,
            z_order,
            opaque,
        )
    }

    /// Commits `damage` on `surface_id` and returns per-output damage fanout across all active
    /// outputs (automatically excluding `VirtualUrsdpPeer` once the kill-switch is latched).
    pub fn commit_and_fanout(
        &mut self,
        surface_id: SurfaceId,
        damage: &[DamageRect],
    ) -> BTreeMap<OutputId, Vec<DamageRect>> {
        self.scene
            .commit_surface_damage(surface_id, damage, &self.kill_switch)
    }

    /// Evaluates hardware direct-scanout eligibility for the named microVM on `LocalDisplay`.
    #[must_use]
    pub fn evaluate_vm_scanout(&self, vm_id: &str) -> OffloadDecision {
        let Some(bridge) = self.vm_bridges.get(vm_id) else {
            return OffloadDecision::CompositeRequired(OffloadRejectReason::SurfaceOrOutputEmpty);
        };
        bridge.evaluate_scanout(&self.scene, &self.kill_switch)
    }

    /// Latches the monotonic hardware `Esc` kill-switch, immediately severing the remote
    /// `VirtualUrsdpPeer` virtual output and disconnecting all mounted VM display bridges.
    pub fn trigger_esc_kill_switch(&mut self) -> u64 {
        let epoch = self.kill_switch.trigger_esc_kill_switch();
        for bridge in self.vm_bridges.values_mut() {
            let _ = bridge.enforce_kill_switch(&mut self.scene, &self.kill_switch);
        }
        epoch
    }

    /// Returns the tamper-proof [`DomainChromeStyle`] assigned to `surface_id`.
    #[must_use]
    pub fn chrome_for_surface(&self, surface_id: SurfaceId) -> Option<DomainChromeStyle> {
        self.scene
            .surface(surface_id)
            .map(|surface| chrome_for_domain(&surface.domain))
    }

    fn mount_domain_surface(
        &mut self,
        title: String,
        domain: TrustDomain,
        bounds_px: [i32; 4],
        z_order: u32,
        opaque: bool,
    ) -> Result<SurfaceId, AdapterError> {
        let chrome = chrome_for_domain(&domain);
        if !domain.is_host_system() && (chrome.can_spoof_host_chrome || chrome.border_px < 2) {
            return Err(AdapterError::InvalidVsockFrame(
                "non-host surface failed tamper-proof chrome invariant".to_string(),
            ));
        }

        let surface_id = self.alloc_surface_id();
        let buf_w = u32::try_from(bounds_px[2]).unwrap_or(0);
        let buf_h = u32::try_from(bounds_px[3]).unwrap_or(0);
        self.scene.create_surface(SurfaceState {
            id: surface_id,
            title,
            domain,
            buffer_size_px: [buf_w, buf_h],
            opaque,
            focus_epoch: self.focus_epoch,
            pending_damage: Vec::new(),
        });

        let local_view_id = self.alloc_view_id();
        if !self.scene.attach_view(SurfaceView {
            view_id: local_view_id,
            surface_id,
            output_id: LOCAL_OUTPUT_ID,
            bounds_px,
            z_order,
            clipped: false,
            rotated: false,
        }) {
            return Err(AdapterError::InvalidVsockFrame(
                "failed to attach local surface view".to_string(),
            ));
        }
        self.attach_secondary_views(surface_id, bounds_px, z_order)?;
        Ok(surface_id)
    }

    fn attach_secondary_views(
        &mut self,
        surface_id: SurfaceId,
        bounds_px: [i32; 4],
        z_order: u32,
    ) -> Result<(), AdapterError> {
        let remote_view_id = self.alloc_view_id();
        if !self.scene.attach_view(SurfaceView {
            view_id: remote_view_id,
            surface_id,
            output_id: REMOTE_OUTPUT_ID,
            bounds_px,
            z_order,
            clipped: false,
            rotated: false,
        }) {
            return Err(AdapterError::InvalidVsockFrame(
                "failed to attach VirtualUrsdpPeer view".to_string(),
            ));
        }

        let overview_view_id = self.alloc_view_id();
        let overview_bounds = [
            bounds_px[0] / 2,
            bounds_px[1] / 2,
            (bounds_px[2] / 2).max(1),
            (bounds_px[3] / 2).max(1),
        ];
        if !self.scene.attach_view(SurfaceView {
            view_id: overview_view_id,
            surface_id,
            output_id: OVERVIEW_OUTPUT_ID,
            bounds_px: overview_bounds,
            z_order,
            clipped: false,
            rotated: false,
        }) {
            return Err(AdapterError::InvalidVsockFrame(
                "failed to attach HeadlessOverview view".to_string(),
            ));
        }
        Ok(())
    }

    fn alloc_surface_id(&mut self) -> SurfaceId {
        let id = SurfaceId(self.next_surface_id);
        self.next_surface_id = self.next_surface_id.saturating_add(1);
        id
    }

    fn alloc_view_id(&mut self) -> ViewId {
        let id = ViewId(self.next_view_id);
        self.next_view_id = self.next_view_id.saturating_add(1);
        id
    }
}
