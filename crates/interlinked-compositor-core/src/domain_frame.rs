//! Qubes/OS-display cryptographic trust-boundary window framing.
//!
//! Ensures every non-host window receives a high-contrast, tamper-proof compositor border
//! (`border_px >= 2`) and canonical trust badge so sandboxed agents, remote URSDP peers, and
//! isolated micro-VMs can never spoof privileged host security dialogs.

const MAX_BADGE_SEGMENT_CHARS: usize = 24;

/// Cryptographic trust domain owning a compositor surface.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TrustDomain {
    /// Privileged host display manager / OS security chrome.
    HostSystem,
    /// Unsandboxed local application trusted by the host workstation.
    LocalTrusted,
    /// Capability-confined autonomous or tool-executing agent process.
    SandboxedAgent { agent_id: String },
    /// Live-shared remote peer authenticated by its 32-byte public key identifier.
    RemotePeer { peer_key_id: [u8; 32] },
    /// Hardware-isolated micro-VM guest surface.
    IsolatedMicroVm { vm_id: String },
}

impl TrustDomain {
    /// Returns `true` only for [`TrustDomain::HostSystem`].
    #[must_use]
    pub const fn is_host_system(&self) -> bool {
        matches!(self, Self::HostSystem)
    }

    /// Returns `true` for every non-host domain that must carry a tamper-proof compositor frame.
    #[must_use]
    pub const fn requires_tamper_proof_frame(&self) -> bool {
        !self.is_host_system()
    }
}

/// Tamper-proof compositor-owned chrome descriptor for a [`TrustDomain`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainChromeStyle {
    /// High-contrast border color in `0xRRGG_BBAA` format.
    pub border_rgba8: u32,
    /// Border thickness in physical pixels (`>= 2` for every non-host domain).
    pub border_px: u8,
    /// Canonical compositor-drawn trust badge label.
    pub badge_label: String,
    /// Whether this domain is permitted to render privileged host security chrome.
    ///
    /// Strictly `true` ONLY for [`TrustDomain::HostSystem`].
    pub can_spoof_host_chrome: bool,
}

/// Computes the deterministic, tamper-proof [`DomainChromeStyle`] for `domain`.
///
/// `can_spoof_host_chrome` is `true` exclusively for [`TrustDomain::HostSystem`]. Every non-host
/// trust boundary receives a distinct high-contrast border (`border_px >= 2`) and sanitized badge
/// label so untrusted or remote surfaces can never spoof host security dialogs.
#[must_use]
pub fn chrome_for_domain(domain: &TrustDomain) -> DomainChromeStyle {
    match domain {
        TrustDomain::HostSystem => DomainChromeStyle {
            border_rgba8: 0x1E22_2BFF,
            border_px: 0,
            badge_label: "HOST".to_string(),
            can_spoof_host_chrome: true,
        },
        TrustDomain::LocalTrusted => DomainChromeStyle {
            border_rgba8: 0x22C5_5EFF,
            border_px: 2,
            badge_label: "LOCAL".to_string(),
            can_spoof_host_chrome: false,
        },
        TrustDomain::SandboxedAgent { agent_id } => DomainChromeStyle {
            border_rgba8: 0xF59E_0BFF,
            border_px: 3,
            badge_label: format!("AGENT:{}", sanitize_badge_segment(agent_id)),
            can_spoof_host_chrome: false,
        },
        TrustDomain::RemotePeer { peer_key_id } => DomainChromeStyle {
            border_rgba8: 0x06B6_D4FF,
            border_px: 4,
            badge_label: format!("REMOTE:{}", hex_prefix_4(peer_key_id)),
            can_spoof_host_chrome: false,
        },
        TrustDomain::IsolatedMicroVm { vm_id } => DomainChromeStyle {
            border_rgba8: 0xEF44_44FF,
            border_px: 4,
            badge_label: format!("VM:{}", sanitize_badge_segment(vm_id)),
            can_spoof_host_chrome: false,
        },
    }
}

fn sanitize_badge_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_BADGE_SEGMENT_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "unnamed".to_string()
    } else {
        trimmed.to_string()
    }
}

fn hex_prefix_4(key_id: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(8);
    for &byte in &key_id[..4] {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}
