//! Virtio-vsock isolated microVM display bridge into [`CompositorScene`].
//!
//! Enforces strict guest CID boundaries (`cid >= GUEST_CID_MIN`, rejecting reserved
//! hypervisor/loopback/host CIDs `0..=2`), bounded `MAX_VSOCK_FRAME_BYTES` framing,
//! tamper-proof [`TrustDomain::IsolatedMicroVm`] chrome, hardware [`evaluate_direct_scanout`]
//! evaluation, and instant [`HostKillSwitch`] disconnect.

use interlinked_compositor_core::{
    CompositorScene, DomainChromeStyle, OffloadDecision, OffloadRejectReason, OutputId, SurfaceId,
    SurfaceState, SurfaceView, TrustDomain, ViewId, chrome_for_domain, evaluate_direct_scanout,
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
