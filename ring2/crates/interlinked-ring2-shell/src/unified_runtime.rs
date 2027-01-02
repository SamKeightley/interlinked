//! Unified Ring-2 desktop/web/microVM/brain runtime (`UnifiedForgeRuntime`).
//!
//! Composes [`LiveWorkstationHost`] (same-frame GPU -> Tier-C CPU failover),
//! [`DualPlaceWebBridge`] (loopback HTTP/1.1 + SSE shared MV-Dispatch state),
//! [`SlmDistillerService`] + [`SkillProvisioner`] (non-blocking local SLM + hybrid
//! embedded skill provisioning), and [`MicroVmCompositorSession`] (tamper-proof
//! Qubes-style trust chrome + multi-output damage fanout) behind a single atomic
//! hardware `Esc` kill-switch.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use interlinked_brain::{DistillationAnswer, LocalSlmClient, LocalSlmConfig, SlmDistillerService};
use interlinked_compositor_core::SurfaceId;
use interlinked_core::json::JsonValue;
use interlinked_cortex::{ProvisionedContext, RepoKnowledgeGraph, SkillProvisioner};
use interlinked_dispatch::{
    AgentGrantFlags, DispatchRouter, InputOrigin, Principal, RouteOutcome, RoutePolicy,
    RouteRequest, RouteStatus, ViewNode,
};
use interlinked_platform_adapters::{
    AdapterError, DeviceFaultKind, DualPlaceWebBridge, GUEST_CID_MIN, MicroVmCompositorSession,
    ShellRenderTier, VsockAddr, WebBridgeConfig,
};
use mia_gpu::{BackendApi, WindowEvent};

use crate::{LiveHostFrameReceipt, LiveWorkstationHost};

const DEFAULT_ACTIVE_TAB: &str = "1: Code";
const STUDIO_TAB_LABEL: &str = "6: Studio";
const DEFAULT_IDEA_TITLE: &str = "remote-idea";
const DEFAULT_DISTILL_MIN_OCCURRENCES: u32 = 3;
const DEFAULT_MAX_PROVISIONED_SKILLS: usize = 6;
const DEFAULT_VM_VSOCK_PORT: u32 = 6000;
const LOCAL_WORKSTATION_KEY_ID: [u8; 32] = [0x11; 32];
const LOCAL_AUTONOMY_LEVEL: u8 = 4;
const REMOTE_AUTONOMY_LEVEL: u8 = 2;

/// Pure shared MV-Dispatch model projected identically across desktop and loopback web.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedForgeState {
    pub repo_name: String,
    pub active_tab: String,
    pub ideas: Vec<String>,
    pub share_active: bool,
    pub last_frame_hash: u64,
    pub backend_tier: String,
}

/// Projects [`UnifiedForgeState`] into a deterministic, platform-agnostic [`ViewNode`] tree.
#[must_use]
pub fn project_unified_forge_view(state: &UnifiedForgeState) -> ViewNode {
    let share_label = if state.share_active {
        "share:active"
    } else {
        "share:revoked"
    };
    let share_tone = if state.share_active { "ok" } else { "danger" };
    let frame_hash_hex = format!("{:016x}", state.last_frame_hash);
    let idea_nodes: Vec<ViewNode> = state
        .ideas
        .iter()
        .map(|idea| ViewNode::Text {
            value: idea.clone(),
        })
        .collect();

    ViewNode::Container {
        id: "unified-forge-root".to_string(),
        title: format!("Interlinked Forge: {}", state.repo_name),
        children: vec![
            ViewNode::Badge {
                label: format!("tab:{}", state.active_tab),
                tone: "info".to_string(),
            },
            ViewNode::Badge {
                label: format!("tier:{}", state.backend_tier),
                tone: "neutral".to_string(),
            },
            ViewNode::Badge {
                label: share_label.to_string(),
                tone: share_tone.to_string(),
            },
            ViewNode::Text {
                value: format!(
                    "repo={} tab={} tier={} share_active={} frame_hash={frame_hash_hex}",
                    state.repo_name, state.active_tab, state.backend_tier, state.share_active
                ),
            },
            ViewNode::CanvasViewport {
                id: "forge-framebuffer".to_string(),
                width_px: 0,
                height_px: 0,
                frame_hash_hex,
            },
            ViewNode::Container {
                id: "ideas-list".to_string(),
                title: "Ideas".to_string(),
                children: idea_nodes,
            },
            ViewNode::ActionButton {
                label: "Capture Idea".to_string(),
                route: "command/capture_idea".to_string(),
                enabled: true,
            },
            ViewNode::ActionButton {
                label: "Studio Tab".to_string(),
                route: "tab/studio".to_string(),
                enabled: true,
            },
        ],
    }
}

/// Builds the canonical [`DispatchRouter`] for [`UnifiedForgeState`].
#[must_use]
pub fn build_unified_forge_router() -> DispatchRouter<UnifiedForgeState> {
    let mut router = DispatchRouter::new(project_unified_forge_view);
    let _ = router.advance_focus_epoch();
    router.register(
        "command/capture_idea",
        RoutePolicy::remote_allowed(1, AgentGrantFlags::WRITE_FS),
        handle_capture_idea,
    );
    router.register(
        "tab/studio",
        RoutePolicy::remote_allowed(1, AgentGrantFlags::NONE),
        handle_tab_studio,
    );
    router
}

fn handle_capture_idea(
    state: &mut UnifiedForgeState,
    req: &RouteRequest,
) -> Result<String, String> {
    let title = req
        .payload
        .get("title")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_IDEA_TITLE)
        .to_string();
    state.ideas.push(title.clone());
    Ok(format!(
        "captured idea '{title}' (ideas={})",
        state.ideas.len()
    ))
}

fn handle_tab_studio(state: &mut UnifiedForgeState, _req: &RouteRequest) -> Result<String, String> {
    state.active_tab = STUDIO_TAB_LABEL.to_string();
    Ok(format!("switched active tab to {STUDIO_TAB_LABEL}"))
}

/// Combined developer query response pairing local SLM distillation with budgeted skill provisioning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeveloperQueryAnswer {
    pub distillation: DistillationAnswer,
    pub provisioned: ProvisionedContext,
}

/// Live Ring-2 unified runtime integrating workstation rendering, dual-place loopback web
/// control, local SLM distillation + embedded skill provisioning, and isolated microVM
/// composition under one atomic hardware `Esc` kill-switch.
pub struct UnifiedForgeRuntime {
    host: LiveWorkstationHost,
    web_bridge: DualPlaceWebBridge<UnifiedForgeState>,
    distiller: SlmDistillerService,
    provisioner: SkillProvisioner,
    compositor: MicroVmCompositorSession,
    next_vm_cid: u32,
    next_vm_z_order: u32,
}

impl UnifiedForgeRuntime {
    /// Boots all Ring-2 runtime subsystems bound strictly to loopback for web and SLM traffic.
    pub fn start(
        repo_name: &str,
        width: u32,
        height: u32,
        preferred_gpu: BackendApi,
        slm_config: LocalSlmConfig,
        remote_peer_key_id: [u8; 32],
    ) -> Result<Self, AdapterError> {
        let slm_client = LocalSlmClient::new(slm_config.clone())
            .map_err(|err| AdapterError::WebBridge(format!("local SLM config rejected: {err}")))?;
        let host = LiveWorkstationHost::new(width, height, preferred_gpu, slm_config);
        let initial_tier = format_render_tier(host.backend().active_tier());

        let initial_state = UnifiedForgeState {
            repo_name: repo_name.to_string(),
            active_tab: DEFAULT_ACTIVE_TAB.to_string(),
            ideas: Vec::new(),
            share_active: true,
            last_frame_hash: 0,
            backend_tier: initial_tier,
        };
        let router = build_unified_forge_router();
        let shared = Arc::new(Mutex::new((initial_state, router)));

        let remote_principal = Principal::new(
            remote_peer_key_id,
            REMOTE_AUTONOMY_LEVEL,
            InputOrigin::RemotePeer {
                peer_key_id: remote_peer_key_id,
            },
            AgentGrantFlags::WRITE_FS,
        );
        let web_bridge =
            DualPlaceWebBridge::start(shared, WebBridgeConfig::loopback_default(remote_principal))?;

        let distiller = SlmDistillerService::new(slm_client);
        let provisioner = SkillProvisioner::from_embedded_catalog();
        let compositor = MicroVmCompositorSession::new([width, height], remote_peer_key_id);

        Ok(Self {
            host,
            web_bridge,
            distiller,
            provisioner,
            compositor,
            next_vm_cid: GUEST_CID_MIN,
            next_vm_z_order: 0,
        })
    }

    /// Returns the bound loopback `127.0.0.1:<port>` address of the live web bridge.
    #[must_use]
    pub fn web_addr(&self) -> SocketAddr {
        self.web_bridge.local_addr()
    }

    /// Returns a shared reference to the underlying [`LiveWorkstationHost`].
    #[must_use]
    pub const fn host(&self) -> &LiveWorkstationHost {
        &self.host
    }

    /// Steps one workstation frame with same-frame GPU -> Tier-C failover, synchronizes
    /// `last_frame_hash` and `backend_tier` into the shared dual-place web state, and
    /// atomically fans out the hardware `Esc` kill-switch if latched during this frame.
    pub fn step_host_frame(
        &mut self,
        events: &[WindowEvent],
        simulated_gpu_fault: Option<DeviceFaultKind>,
    ) -> LiveHostFrameReceipt {
        let receipt = self
            .host
            .step_frame_with_failover(events, simulated_gpu_fault);
        let tier_label = format_render_tier(receipt.backend_tier);

        if let Ok(mut guard) = self.web_bridge.shared_state().lock() {
            guard.0.last_frame_hash = receipt.frame_hash;
            guard.0.backend_tier = tier_label;
            if receipt.share_kill_switch_revoked {
                guard.0.share_active = false;
            }
        }

        if receipt.share_kill_switch_revoked
            && (!self.web_bridge.is_kill_switch_revoked()
                || !self.compositor.kill_switch().is_revoked())
        {
            let _ = self.trigger_hardware_esc_kill_switch();
        }

        receipt
    }

    /// Dispatches a local hardware action against the shared dual-place state.
    pub fn apply_local_action(&mut self, path: &str, payload: JsonValue) -> RouteOutcome {
        let local_principal = Principal::local_hardware(
            LOCAL_WORKSTATION_KEY_ID,
            LOCAL_AUTONOMY_LEVEL,
            AgentGrantFlags::WRITE_FS | AgentGrantFlags::READ_FS,
        );
        match self
            .web_bridge
            .apply_local_desktop_action(path, local_principal, payload)
        {
            Ok(outcome) => outcome,
            Err(err) => RouteOutcome {
                status: RouteStatus::DeniedPolicy(err.to_string()),
                view: ViewNode::Text {
                    value: err.to_string(),
                },
                audit_note: format!("local action '{path}' failed: {err}"),
            },
        }
    }

    /// Runs non-blocking local SLM repo distillation (with deterministic graph fallback)
    /// alongside token-budgeted embedded skill provisioning.
    pub fn answer_developer_query(
        &mut self,
        query: &str,
        touched_paths: &[String],
        graph: &RepoKnowledgeGraph,
        max_tokens: usize,
        now_ms: u64,
    ) -> DeveloperQueryAnswer {
        let distillation = self.distiller.synthesize_or_fallback(
            query,
            graph,
            max_tokens,
            DEFAULT_DISTILL_MIN_OCCURRENCES,
            now_ms,
        );
        let provisioned = self.provisioner.provision_for_task(
            query,
            touched_paths,
            Some(graph),
            max_tokens,
            DEFAULT_MAX_PROVISIONED_SKILLS,
        );
        DeveloperQueryAnswer {
            distillation,
            provisioned,
        }
    }

    /// Mounts an isolated microVM surface onto [`MicroVmCompositorSession`] with a validated
    /// guest `AF_VSOCK` CID (`>= GUEST_CID_MIN`) and tamper-proof host chrome.
    pub fn mount_vm_surface(
        &mut self,
        vm_id: &str,
        bounds_px: [i32; 4],
    ) -> Result<SurfaceId, AdapterError> {
        if self.compositor.kill_switch().is_revoked() {
            return Err(AdapterError::KillSwitchRevoked);
        }
        let addr = VsockAddr::new_guest(self.next_vm_cid, DEFAULT_VM_VSOCK_PORT)?;
        let z_order = self.next_vm_z_order;
        let surface_id = self
            .compositor
            .mount_vm_surface(vm_id, addr, bounds_px, z_order, true)?;
        self.next_vm_cid = self.next_vm_cid.saturating_add(1);
        self.next_vm_z_order = self.next_vm_z_order.saturating_add(1);
        Ok(surface_id)
    }

    /// Returns a shared reference to the [`MicroVmCompositorSession`].
    #[must_use]
    pub const fn compositor(&self) -> &MicroVmCompositorSession {
        &self.compositor
    }

    /// Returns a mutable reference to the [`MicroVmCompositorSession`].
    pub fn compositor_mut(&mut self) -> &mut MicroVmCompositorSession {
        &mut self.compositor
    }

    /// Atomically triggers the monotonic hardware `Esc` kill-switch across
    /// [`DualPlaceWebBridge`], [`MicroVmCompositorSession`], and [`LiveWorkstationHost`].
    pub fn trigger_hardware_esc_kill_switch(&mut self) -> u64 {
        let host_epoch = self.host.trigger_esc_kill_switch();
        let web_epoch = self
            .web_bridge
            .trigger_esc_kill_switch()
            .unwrap_or(host_epoch);
        let comp_epoch = self.compositor.trigger_esc_kill_switch();

        if let Ok(mut guard) = self.web_bridge.shared_state().lock() {
            guard.0.share_active = false;
        }

        host_epoch.max(web_epoch).max(comp_epoch)
    }

    /// Returns a cloned snapshot of the current shared [`UnifiedForgeState`].
    pub fn state_snapshot(&self) -> Result<UnifiedForgeState, AdapterError> {
        let shared = self.web_bridge.shared_state();
        let guard = shared
            .lock()
            .map_err(|_| AdapterError::WebBridge("unified state mutex poisoned".to_string()))?;
        Ok(guard.0.clone())
    }

    /// Stops the live loopback web bridge worker thread cleanly.
    pub fn stop(&mut self) {
        self.web_bridge.stop();
    }
}

impl Drop for UnifiedForgeRuntime {
    fn drop(&mut self) {
        self.stop();
    }
}

fn format_render_tier(tier: ShellRenderTier) -> String {
    match tier {
        ShellRenderTier::HardwareGpu(api) => format!("HardwareGpu({api:?})"),
        ShellRenderTier::CpuTierCPersistent => "CpuTierCPersistent".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::{Duration, Instant};

    use interlinked_brain::DistillationSource;
    use interlinked_compositor_core::{OffloadDecision, OffloadRejectReason};
    use interlinked_core::json::parse_json;
    use interlinked_cortex::DistilledFactKind;
    use interlinked_dispatch::view_node_to_json;
    use mia_gpu::{DamageRect, KeyCode, ModifiersState};
    use mia_ui::UiEngine;

    use super::*;

    type TestResult = Result<(), AdapterError>;

    const TEST_WIDTH: u32 = 480;
    const TEST_HEIGHT: u32 = 270;
    const REMOTE_PEER_KEY: [u8; 32] = [0xA5; 32];

    fn offline_fast_slm_config() -> LocalSlmConfig {
        LocalSlmConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            timeout_ms: 4,
            ..LocalSlmConfig::default()
        }
    }

    fn build_crypto_knowledge_graph() -> RepoKnowledgeGraph {
        let mut graph = RepoKnowledgeGraph::new();
        for epoch in 1..=3 {
            graph.ingest_fact(
                DistilledFactKind::BugRootCause,
                "crates/crypto/src/lib.rs",
                [0x19; 32],
                epoch,
                "Enforce constant-time PQC ML-KEM-768 and ML-DSA-65 signature verification in Rust crypto",
            );
        }
        graph.ingest_fact(
            DistilledFactKind::ArchitectureDecision,
            "crates/crypto/src/lib.rs",
            [0x29; 32],
            10,
            "Keep zero-dependency pure-Rust PQC hybrid key exchange under #![forbid(unsafe_code)]",
        );
        graph
    }

    fn send_http(addr: SocketAddr, request: &str) -> Result<(String, String), AdapterError> {
        let mut stream = TcpStream::connect(addr)
            .map_err(|err| AdapterError::WebBridge(format!("connect failed: {err}")))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        stream
            .write_all(request.as_bytes())
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        stream
            .flush()
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        let mut raw = String::new();
        stream
            .read_to_string(&mut raw)
            .map_err(|err| AdapterError::WebBridge(err.to_string()))?;
        let Some((head, body)) = raw.split_once("\r\n\r\n") else {
            return Err(AdapterError::WebBridge(
                "missing HTTP response header delimiter".to_string(),
            ));
        };
        Ok((head.to_string(), body.to_string()))
    }

    fn json_title_payload(title: &str) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("title".to_string(), JsonValue::Str(title.to_string()));
        JsonValue::Object(map)
    }

    fn verify_gpu_failover_parity(runtime: &mut UnifiedForgeRuntime) -> Result<u64, AdapterError> {
        let hw = runtime.step_host_frame(&[WindowEvent::RedrawRequested], None);
        assert_eq!(
            hw.backend_tier,
            ShellRenderTier::HardwareGpu(BackendApi::DirectX12)
        );
        assert!(!hw.failed_over_this_frame);
        assert_ne!(hw.frame_hash, 0);

        let failover = runtime.step_host_frame(
            &[WindowEvent::RedrawRequested],
            Some(DeviceFaultKind::DxgiDeviceRemoved),
        );
        assert_eq!(failover.backend_tier, ShellRenderTier::CpuTierCPersistent);
        assert!(failover.failed_over_this_frame);
        assert_eq!(failover.frame_hash, hw.frame_hash);
        assert_eq!(
            failover.frame_hash,
            UiEngine::golden_frame_fnv1a(runtime.host().framebuffer_rgba8())
        );

        let synced = runtime.state_snapshot()?;
        assert_eq!(synced.last_frame_hash, failover.frame_hash);
        assert_eq!(synced.backend_tier, "CpuTierCPersistent");
        Ok(failover.frame_hash)
    }

    fn verify_dual_place_web_bridge(
        runtime: &mut UnifiedForgeRuntime,
        expected_hash: u64,
    ) -> TestResult {
        let addr = runtime.web_addr();
        let host_hdr = format!("127.0.0.1:{}", addr.port());
        let expected_hash_hex = format!("{expected_hash:016x}");

        let (h_html, html_body) =
            send_http(addr, &format!("GET / HTTP/1.1\r\nHost: {host_hdr}\r\n\r\n"))?;
        assert!(h_html.starts_with("HTTP/1.1 200 OK"));
        assert!(html_body.contains("interlinked-forge"));
        assert!(html_body.contains("data-il-route=\"command/capture_idea\""));
        assert!(html_body.contains("data-il-route=\"tab/studio\""));
        assert!(html_body.contains(&expected_hash_hex));

        let (h_json, json_body) = send_http(
            addr,
            &format!("GET /view.json HTTP/1.1\r\nHost: {host_hdr}\r\n\r\n"),
        )?;
        assert!(h_json.starts_with("HTTP/1.1 200 OK"));
        let parsed_view = parse_json(&json_body)
            .map_err(|err| AdapterError::WebBridge(format!("invalid view.json: {err}")))?;
        let state_before = runtime.state_snapshot()?;
        assert_eq!(
            parsed_view,
            view_node_to_json(&project_unified_forge_view(&state_before))
        );

        let (h_sse, sse_body) = send_http(
            addr,
            &format!("GET /events HTTP/1.1\r\nHost: {host_hdr}\r\n\r\n"),
        )?;
        assert!(h_sse.starts_with("HTTP/1.1 200 OK"));
        assert!(h_sse.contains("text/event-stream"));
        assert!(sse_body.starts_with("event: view\ndata: "));
        assert!(sse_body.contains(&expected_hash_hex));

        let post_body = "{\"title\":\"web-pqc-idea\"}";
        let (h_post, post_resp) = send_http(
            addr,
            &format!(
                "POST /action/command/capture_idea HTTP/1.1\r\nHost: {host_hdr}\r\nOrigin: http://{host_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{post_body}",
                post_body.len()
            ),
        )?;
        assert!(h_post.starts_with("HTTP/1.1 200 OK"));
        assert!(post_resp.contains("web-pqc-idea"));

        let tab_outcome = runtime.apply_local_action("tab/studio", JsonValue::Null);
        assert_eq!(tab_outcome.status, RouteStatus::Ok);

        let state_after = runtime.state_snapshot()?;
        assert_eq!(state_after.ideas, vec!["web-pqc-idea".to_string()]);
        assert_eq!(state_after.active_tab, STUDIO_TAB_LABEL);

        let (h_json_after, json_after) = send_http(
            addr,
            &format!("GET /view.json HTTP/1.1\r\nHost: {host_hdr}\r\n\r\n"),
        )?;
        assert!(h_json_after.starts_with("HTTP/1.1 200 OK"));
        assert!(json_after.contains("web-pqc-idea"));
        assert!(json_after.contains(STUDIO_TAB_LABEL));
        Ok(())
    }

    fn verify_developer_query_fallback(runtime: &mut UnifiedForgeRuntime) {
        let graph = build_crypto_knowledge_graph();
        let touched = vec!["crates/crypto/src/lib.rs".to_string()];

        let started = Instant::now();
        let answer = runtime.answer_developer_query("rust crypto pqc", &touched, &graph, 600, 1000);
        let elapsed = started.elapsed();

        assert!(!answer.provisioned.skills.is_empty());
        assert!(answer.provisioned.total_tokens <= 600);
        assert_eq!(
            answer.distillation.source,
            DistillationSource::DeterministicGraphFallback
        );
        assert_eq!(answer.distillation.frontier_cost_nano_usd, 0);
        assert!(!answer.distillation.fact_ids.is_empty());
        assert!(answer.distillation.summary.contains("ML-KEM-768"));
        assert!(
            elapsed < Duration::from_secs(1),
            "offline SLM fallback must stay non-blocking, took {elapsed:?}"
        );
    }

    fn verify_microvm_compositor_before_kill(
        runtime: &mut UnifiedForgeRuntime,
    ) -> Result<SurfaceId, AdapterError> {
        let vm_surface =
            runtime.mount_vm_surface("build-vm", [0, 0, TEST_WIDTH as i32, TEST_HEIGHT as i32])?;
        let chrome = runtime.compositor().chrome_for_surface(vm_surface);
        assert!(chrome.is_some());
        if let Some(style) = chrome {
            assert!(!style.can_spoof_host_chrome);
            assert!(style.border_px >= 2);
            assert_eq!(style.badge_label, "VM:build-vm");
        }
        assert_eq!(
            runtime.compositor().evaluate_vm_scanout("build-vm"),
            OffloadDecision::DirectScanout { plane_id: 0 }
        );

        let local_id = runtime.compositor().local_output_id();
        let remote_id = runtime.compositor().remote_output_id();
        let overview_id = runtime.compositor().overview_output_id();
        let fanout = runtime
            .compositor_mut()
            .commit_and_fanout(vm_surface, &[DamageRect::new(0, 0, 128, 64)]);
        assert!(fanout.contains_key(&local_id));
        assert!(fanout.contains_key(&remote_id));
        assert!(fanout.contains_key(&overview_id));
        Ok(vm_surface)
    }

    fn verify_kill_switch_and_local_survival(runtime: &mut UnifiedForgeRuntime) -> TestResult {
        let local_surf = runtime.compositor_mut().mount_local_trusted_surface(
            "host-editor",
            [0, 0, 240, 135],
            2,
            true,
        )?;

        let epoch = runtime.trigger_hardware_esc_kill_switch();
        assert!(epoch >= 1);
        assert!(runtime.host().kill_switch().is_revoked());
        assert!(runtime.compositor().kill_switch().is_revoked());
        assert_eq!(
            runtime.compositor().evaluate_vm_scanout("build-vm"),
            OffloadDecision::CompositeRequired(OffloadRejectReason::KillSwitchRevoked)
        );

        let addr = runtime.web_addr();
        let host_hdr = format!("127.0.0.1:{}", addr.port());
        let post_body = "{\"title\":\"blocked-after-esc\"}";
        let (h_blocked, _) = send_http(
            addr,
            &format!(
                "POST /action/command/capture_idea HTTP/1.1\r\nHost: {host_hdr}\r\nOrigin: http://{host_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{post_body}",
                post_body.len()
            ),
        )?;
        assert!(h_blocked.starts_with("HTTP/1.1 403 Forbidden"));

        let local_id = runtime.compositor().local_output_id();
        let remote_id = runtime.compositor().remote_output_id();
        let fanout_after = runtime
            .compositor_mut()
            .commit_and_fanout(local_surf, &[DamageRect::new(4, 4, 64, 32)]);
        assert!(fanout_after.contains_key(&local_id));
        assert!(!fanout_after.contains_key(&remote_id));

        let local_outcome = runtime.apply_local_action(
            "command/capture_idea",
            json_title_payload("local-survives-esc"),
        );
        assert_eq!(local_outcome.status, RouteStatus::Ok);

        let final_state = runtime.state_snapshot()?;
        assert!(!final_state.share_active);
        assert_eq!(
            final_state.ideas,
            vec!["web-pqc-idea".to_string(), "local-survives-esc".to_string()]
        );
        Ok(())
    }

    #[test]
    fn unified_forge_runtime_end_to_end_proves_all_five_guarantees() -> TestResult {
        let mut runtime = UnifiedForgeRuntime::start(
            "interlinked-forge",
            TEST_WIDTH,
            TEST_HEIGHT,
            BackendApi::DirectX12,
            offline_fast_slm_config(),
            REMOTE_PEER_KEY,
        )?;

        let frame_hash = verify_gpu_failover_parity(&mut runtime)?;
        verify_dual_place_web_bridge(&mut runtime, frame_hash)?;
        verify_developer_query_fallback(&mut runtime);
        let _vm_surface = verify_microvm_compositor_before_kill(&mut runtime)?;
        verify_kill_switch_and_local_survival(&mut runtime)?;

        runtime.stop();
        Ok(())
    }

    #[test]
    fn host_escape_key_event_atomically_revokes_web_and_compositor() -> TestResult {
        let mut runtime = UnifiedForgeRuntime::start(
            "esc-key-repo",
            320,
            180,
            BackendApi::Vulkan13,
            offline_fast_slm_config(),
            REMOTE_PEER_KEY,
        )?;
        let _vm = runtime.mount_vm_surface("esc-vm", [0, 0, 320, 180])?;

        let esc = [WindowEvent::Key {
            code: KeyCode::Escape,
            pressed: true,
            modifiers: ModifiersState::default(),
        }];
        let receipt = runtime.step_host_frame(&esc, None);
        assert!(receipt.share_kill_switch_revoked);
        assert!(runtime.compositor().kill_switch().is_revoked());
        assert_eq!(
            runtime.compositor().evaluate_vm_scanout("esc-vm"),
            OffloadDecision::CompositeRequired(OffloadRejectReason::KillSwitchRevoked)
        );

        let addr = runtime.web_addr();
        let host_hdr = format!("127.0.0.1:{}", addr.port());
        let (head, _) = send_http(
            addr,
            &format!(
                "POST /action/command/capture_idea HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        )?;
        assert!(head.starts_with("HTTP/1.1 403 Forbidden"));

        let local = runtime.apply_local_action("command/capture_idea", JsonValue::Null);
        assert_eq!(local.status, RouteStatus::Ok);
        let snap = runtime.state_snapshot()?;
        assert!(!snap.share_active);
        assert_eq!(snap.ideas, vec![DEFAULT_IDEA_TITLE.to_string()]);

        runtime.stop();
        Ok(())
    }
}
