//! Live Ring-2 loopback web mirror wrapping a real 6-tab [`WorkstationApp`] behind
//! [`DualPlaceWebBridge`].
//!
//! Exposes a single shared `(WorkstationApp, DispatchRouter<WorkstationApp>)` simultaneously
//! to local `HardwareLocal` desktop dispatches and loopback `RemotePeer` HTTP/1.1 + SSE
//! clients, gated by an atomic hardware `Esc` kill-switch.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use interlinked_core::json::JsonValue;
use interlinked_dispatch::{
    AgentGrantFlags, InputOrigin, Principal, RouteOutcome, RouteStatus, ViewNode,
    render_view_document_html,
};
use interlinked_platform_adapters::{AdapterError, DualPlaceWebBridge, WebBridgeConfig};
use mia_gui::WorkstationApp;
use mia_gui::app_runner::view_projection::ROUTE_SHARE_KILL_ESC;

const LOCAL_WORKSTATION_KEY_ID: [u8; 32] = [0x11; 32];
const LOCAL_AUTONOMY_LEVEL: u8 = 4;
const REMOTE_AUTONOMY_LEVEL: u8 = 2;
const DEFAULT_EVENTS_PATH: &str = "/events";

/// Live Ring-2 loopback web mirror backing a real 6-tab [`WorkstationApp`] through
/// [`DualPlaceWebBridge`].
pub struct LiveWorkstationWebMirror {
    bridge: DualPlaceWebBridge<WorkstationApp>,
}

impl LiveWorkstationWebMirror {
    /// Boots a [`WorkstationApp::new_tabbed`] instance paired with
    /// [`WorkstationApp::build_live_dispatch_router`] behind a loopback-only
    /// [`DualPlaceWebBridge`].
    pub fn start(
        width: u32,
        height: u32,
        remote_peer_key_id: [u8; 32],
    ) -> Result<Self, AdapterError> {
        let clamped_w = width.max(1);
        let clamped_h = height.max(1);
        let app = WorkstationApp::new_tabbed([clamped_w, clamped_h]);
        let mut router = WorkstationApp::build_live_dispatch_router();
        let _ = router.advance_focus_epoch();

        let shared = Arc::new(Mutex::new((app, router)));
        let remote_principal = Principal::new(
            remote_peer_key_id,
            REMOTE_AUTONOMY_LEVEL,
            InputOrigin::RemotePeer {
                peer_key_id: remote_peer_key_id,
            },
            AgentGrantFlags::WRITE_FS,
        );
        let bridge =
            DualPlaceWebBridge::start(shared, WebBridgeConfig::loopback_default(remote_principal))?;
        Ok(Self { bridge })
    }

    /// Returns the bound loopback `127.0.0.1:<port>` address of the live web bridge.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.bridge.local_addr()
    }

    /// Dispatches a local `HardwareLocal` workstation action against the shared
    /// [`WorkstationApp`] and [`interlinked_dispatch::DispatchRouter`].
    pub fn apply_local_action(&self, path: &str, payload: JsonValue) -> RouteOutcome {
        let local_principal = Principal::local_hardware(
            LOCAL_WORKSTATION_KEY_ID,
            LOCAL_AUTONOMY_LEVEL,
            AgentGrantFlags::WRITE_FS | AgentGrantFlags::READ_FS,
        );
        match self
            .bridge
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

    /// Latches the hardware `Esc` kill-switch on both the underlying [`WorkstationApp`]
    /// and [`DualPlaceWebBridge`], immediately rejecting subsequent remote web actions
    /// with `403 Forbidden` while preserving `HardwareLocal` control.
    pub fn trigger_esc_kill_switch(&self) -> u64 {
        let _ = self.apply_local_action(ROUTE_SHARE_KILL_ESC, JsonValue::Null);
        self.bridge.trigger_esc_kill_switch().unwrap_or(1)
    }

    /// Returns `true` iff the shared [`WorkstationApp`] Command Centre PM state has
    /// unpersisted mutations (`pm_dirty`).
    #[must_use]
    pub fn is_pm_dirty(&self) -> bool {
        self.bridge
            .shared_state()
            .lock()
            .map(|guard| guard.0.is_pm_dirty())
            .unwrap_or(false)
    }

    /// Projects the current canonical [`ViewNode`] from the live shared [`WorkstationApp`].
    pub fn current_view(&self) -> Result<ViewNode, AdapterError> {
        self.bridge.current_view()
    }

    /// Renders a self-contained HTML5 SSE document for the current live [`WorkstationApp`] view.
    pub fn render_document_html(&self, page_title: &str) -> Result<String, AdapterError> {
        let view = self.current_view()?;
        Ok(render_view_document_html(
            &view,
            page_title,
            DEFAULT_EVENTS_PATH,
        ))
    }

    /// Stops the live loopback web bridge worker thread cleanly.
    pub fn stop(&mut self) {
        self.bridge.stop();
    }
}

impl Drop for LiveWorkstationWebMirror {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    use interlinked_core::json::parse_json;
    use interlinked_dispatch::{render_view_html, view_node_to_json};

    use super::*;

    type TestResult = Result<(), AdapterError>;

    const TEST_WIDTH: u32 = 1024;
    const TEST_HEIGHT: u32 = 600;
    const REMOTE_PEER_KEY: [u8; 32] = [0xC3; 32];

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

    fn http_get(addr: SocketAddr, path: &str) -> Result<(String, String), AdapterError> {
        let host = format!("127.0.0.1:{}", addr.port());
        send_http(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        )
    }

    fn http_post(
        addr: SocketAddr,
        path: &str,
        body: &str,
    ) -> Result<(String, String), AdapterError> {
        let host = format!("127.0.0.1:{}", addr.port());
        send_http(
            addr,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    }

    fn json_idea_payload(title: &str) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("title".to_string(), JsonValue::Str(title.to_string()));
        map.insert(
            "summary".to_string(),
            JsonValue::Str("Captured from local HardwareLocal desktop".to_string()),
        );
        JsonValue::Object(map)
    }

    fn assert_initial_endpoints_match_desktop(
        mirror: &LiveWorkstationWebMirror,
        addr: SocketAddr,
    ) -> TestResult {
        let desktop_view = mirror.current_view()?;
        let expected_html = render_view_html(&desktop_view);
        let expected_json = view_node_to_json(&desktop_view);

        let (h_html, body_html) = http_get(addr, "/")?;
        assert!(h_html.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(body_html, expected_html);
        assert!(body_html.contains("1: Code"));
        assert!(body_html.contains("data-il-route=\"command/capture_idea\""));
        assert!(body_html.contains("data-il-route=\"tab/studio\""));

        let (h_json, body_json) = http_get(addr, "/view.json")?;
        assert!(h_json.starts_with("HTTP/1.1 200 OK"));
        let parsed = parse_json(&body_json)
            .map_err(|err| AdapterError::WebBridge(format!("invalid view.json: {err}")))?;
        assert_eq!(parsed, expected_json);

        let (h_sse, body_sse) = http_get(addr, "/events")?;
        assert!(h_sse.starts_with("HTTP/1.1 200 OK"));
        assert!(h_sse.contains("text/event-stream"));
        assert!(body_sse.starts_with("event: view\ndata: "));
        assert!(body_sse.contains("1: Code"));
        assert!(!mirror.is_pm_dirty());

        let doc_html = mirror.render_document_html("Interlinked Workstation")?;
        assert!(doc_html.starts_with("<!DOCTYPE html>"));
        assert!(doc_html.contains("new EventSource(eventsPath)"));
        assert!(doc_html.contains("data-il-route=\"tab/studio\""));
        Ok(())
    }

    fn assert_web_mutations_sync_desktop_and_web(
        mirror: &LiveWorkstationWebMirror,
        addr: SocketAddr,
    ) -> TestResult {
        let (h_cap, body_cap) = http_post(
            addr,
            "/action/command/capture_idea",
            "{\"title\":\"Live Mirror Idea\",\"summary\":\"From loopback web\"}",
        )?;
        assert!(h_cap.starts_with("HTTP/1.1 200 OK"));
        assert!(body_cap.contains("ideas=1 items=0 focus=0/3 pm_dirty=true"));
        assert!(mirror.is_pm_dirty());

        let (h_studio, body_studio) = http_post(addr, "/action/tab/studio", "{}")?;
        assert!(h_studio.starts_with("HTTP/1.1 200 OK"));
        assert!(body_studio.contains("6: Studio"));
        assert!(body_studio.contains("pm_dirty=true"));

        let desktop_after = mirror.current_view()?;
        let desktop_html = render_view_html(&desktop_after);
        let desktop_json = view_node_to_json(&desktop_after);

        let (h_html, web_html) = http_get(addr, "/")?;
        assert!(h_html.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(web_html, desktop_html);
        assert!(web_html.contains("6: Studio"));
        assert!(web_html.contains("ideas=1 items=0 focus=0/3 pm_dirty=true"));

        let (h_json, web_json_raw) = http_get(addr, "/view.json")?;
        assert!(h_json.starts_with("HTTP/1.1 200 OK"));
        let web_json = parse_json(&web_json_raw)
            .map_err(|err| AdapterError::WebBridge(format!("invalid updated view.json: {err}")))?;
        assert_eq!(web_json, desktop_json);

        let (h_sse, web_sse) = http_get(addr, "/events")?;
        assert!(h_sse.starts_with("HTTP/1.1 200 OK"));
        assert!(web_sse.contains("6: Studio"));
        assert!(web_sse.contains("ideas=1 items=0 focus=0/3 pm_dirty=true"));
        Ok(())
    }

    fn assert_kill_switch_blocks_web_while_local_survives(
        mirror: &LiveWorkstationWebMirror,
        addr: SocketAddr,
    ) -> TestResult {
        // Remote web peer cannot invoke hardware-local-only kill switch route directly.
        let (h_remote_kill, _) = http_post(addr, "/action/share/kill_esc", "{}")?;
        assert!(h_remote_kill.starts_with("HTTP/1.1 403 Forbidden"));

        let epoch = mirror.trigger_esc_kill_switch();
        assert!(epoch >= 1);

        let (h_blocked, body_blocked) = http_post(
            addr,
            "/action/command/capture_idea",
            "{\"title\":\"Should Be Blocked\"}",
        )?;
        assert!(h_blocked.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(body_blocked.contains("forbidden"));
        assert!(body_blocked.contains("ideas=1 items=0 focus=0/3 pm_dirty=true"));

        let local_out = mirror.apply_local_action(
            "command/capture_idea",
            json_idea_payload("Local HardwareLocal Idea"),
        );
        assert_eq!(local_out.status, RouteStatus::Ok);
        assert!(mirror.is_pm_dirty());

        let local_html = render_view_html(&local_out.view);
        assert!(local_html.contains("SHARE: REVOKED"));
        assert!(local_html.contains("ideas=2 items=0 focus=0/3 pm_dirty=true"));

        let (h_after, web_after) = http_get(addr, "/view.json")?;
        assert!(h_after.starts_with("HTTP/1.1 200 OK"));
        assert!(web_after.contains("SHARE: REVOKED"));
        assert!(web_after.contains("ideas=2 items=0 focus=0/3 pm_dirty=true"));
        Ok(())
    }

    #[test]
    fn live_workstation_web_mirror_syncs_real_six_tab_app_and_enforces_esc_kill_switch()
    -> TestResult {
        let mut mirror = LiveWorkstationWebMirror::start(TEST_WIDTH, TEST_HEIGHT, REMOTE_PEER_KEY)?;
        let addr = mirror.addr();

        assert_initial_endpoints_match_desktop(&mirror, addr)?;
        assert_web_mutations_sync_desktop_and_web(&mirror, addr)?;
        assert_kill_switch_blocks_web_while_local_survives(&mirror, addr)?;

        mirror.stop();
        Ok(())
    }
}
