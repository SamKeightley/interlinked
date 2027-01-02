//! Universal [`ViewNode`] projection and declarative [`DispatchRouter`] for [`WorkstationApp`].
//!
//! Bridges the interactive desktop workstation controller with Ring-1's pure Sans-I/O
//! [`interlinked_dispatch::DispatchRouter`] so the exact same workstation model projects
//! deterministically to HTML, ASCII TUI, and canonical JSON while enforcing origin, grant,
//! autonomy, focus-epoch, and hardware `Esc` kill-switch gates.

use interlinked_core::json::JsonValue;
use interlinked_dispatch::{
    AgentGrantFlags, DispatchRouter, RoutePolicy, RouteRequest, ViewNode, render_view_html,
    render_view_tui,
};
use interlinked_pm::MAX_FOCUS_WIP;
use mia_ui::UiEngine;

use super::WorkstationApp;
use super::interactions::current_timestamp_ms;
use super::overlays::tool_tab_title;
use crate::planar_mesh::SpaceKind;

/// Canonical declarative route path switching to `1: Code`.
pub const ROUTE_TAB_CODE: &str = "tab/code";
/// Canonical declarative route path switching to `2: Drongo`.
pub const ROUTE_TAB_DRONGO: &str = "tab/drongo";
/// Canonical declarative route path switching to `3: Agent`.
pub const ROUTE_TAB_AGENT: &str = "tab/agent";
/// Canonical declarative route path switching to `4: Terminal`.
pub const ROUTE_TAB_TERMINAL: &str = "tab/terminal";
/// Canonical declarative route path switching to `5: Command`.
pub const ROUTE_TAB_COMMAND: &str = "tab/command";
/// Canonical declarative route path switching to `6: Studio`.
pub const ROUTE_TAB_STUDIO: &str = "tab/studio";
/// Canonical declarative route path capturing a new Command Centre idea.
pub const ROUTE_COMMAND_CAPTURE_IDEA: &str = "command/capture_idea";
/// Canonical declarative route path promoting the newest unpromoted Command Centre idea.
pub const ROUTE_COMMAND_PROMOTE_IDEA: &str = "command/promote_idea";
/// Canonical declarative route path toggling the top VCS unstaged/staged file.
pub const ROUTE_VCS_TOGGLE_STAGE: &str = "vcs/toggle_stage";
/// Hardware-local-only route path queueing a VCS commit for currently staged files.
pub const ROUTE_VCS_COMMIT_STAGED: &str = "vcs/commit_staged";
/// Hardware-local-only route path toggling URSDP Live Share.
pub const ROUTE_SHARE_TOGGLE: &str = "share/toggle";
/// Hardware-local-only route path triggering the hardware `Esc` kill switch.
pub const ROUTE_SHARE_KILL_ESC: &str = "share/kill_esc";

impl WorkstationApp {
    /// Projects the current [`WorkstationApp`] state into a deterministic, platform-agnostic
    /// [`ViewNode::Container`] capturing repo/tab/share chrome, VCS summary, Command Centre PM
    /// summary, `SpaceCreative` viewport summary, framebuffer `CanvasViewport`, and all 12
    /// declarative [`ViewNode::ActionButton`] routes.
    #[must_use]
    pub fn project_view_node(&self) -> ViewNode {
        let active_tab = tool_tab_title(self.focused_space());
        let (share_label, share_tone) = share_badge_spec(self);
        let vcs_summary = format!(
            "VCS: branch={} staged={} unstaged={}",
            self.vcs_branch,
            self.vcs_staged.len(),
            self.vcs_unstaged.len()
        );
        let cc_ws = self.command_controller.workspace();
        let command_summary = format!(
            "CommandCentre: ideas={} items={} focus={}/{} pm_dirty={}",
            cc_ws.ideas.ideas().len(),
            cc_ws.items.len(),
            cc_ws.focus.len(),
            MAX_FOCUS_WIP,
            self.is_pm_dirty()
        );
        let creative = &self.shell.creative;
        let origin = creative.camera_origin();
        let frame_idx = creative.playhead_frame().unwrap_or(0);
        let clean_state = if creative.is_clean() {
            "clean"
        } else {
            "dirty"
        };
        let creative_summary = format!(
            "SpaceCreative: tool={} origin=({:.1},{:.1},{:.1}) frame={} state={}",
            creative.active_tool.label(),
            origin.origin.x,
            origin.origin.y,
            origin.origin.z,
            frame_idx,
            clean_state
        );
        let frame_hash_hex = format!(
            "{:016x}",
            UiEngine::golden_frame_fnv1a(self.framebuffer_rgba8())
        );

        ViewNode::Container {
            id: "workstation-root".to_owned(),
            title: format!("{} | {active_tab}", self.repo_title),
            children: vec![
                ViewNode::Badge {
                    label: active_tab.to_owned(),
                    tone: "info".to_owned(),
                },
                ViewNode::Badge {
                    label: share_label.to_owned(),
                    tone: share_tone.to_owned(),
                },
                ViewNode::Text { value: vcs_summary },
                ViewNode::Text {
                    value: command_summary,
                },
                ViewNode::Text {
                    value: creative_summary,
                },
                ViewNode::CanvasViewport {
                    id: "workstation-canvas".to_owned(),
                    width_px: self.viewport_px[0],
                    height_px: self.viewport_px[1],
                    frame_hash_hex,
                },
                build_action_buttons_container(),
            ],
        }
    }

    /// Builds a declarative [`DispatchRouter<WorkstationApp>`] wired with
    /// [`WorkstationApp::project_view_node`] and all 12 workstation routes.
    ///
    /// - Collaborative routes (`tab/*`, `command/capture_idea`, `command/promote_idea`,
    ///   `vcs/toggle_stage`) accept `HardwareLocal` or authorized `RemotePeer` principals
    ///   carrying [`AgentGrantFlags::WRITE_FS`] and `autonomy_level >= 1`, and are blocked
    ///   automatically when the router or hardware `Esc` kill switch is revoked.
    /// - `vcs/commit_staged`, `share/toggle`, and `share/kill_esc` require `HardwareLocal`
    ///   authority.
    #[must_use]
    pub fn build_live_dispatch_router() -> DispatchRouter<Self> {
        let mut router = DispatchRouter::new(Self::project_view_node);
        let collab_policy = RoutePolicy::remote_allowed(1, AgentGrantFlags::WRITE_FS);
        let hardware_only = RoutePolicy::hardware_local(0, AgentGrantFlags::NONE);

        router.register(ROUTE_TAB_CODE, collab_policy, handle_tab_code);
        router.register(ROUTE_TAB_DRONGO, collab_policy, handle_tab_drongo);
        router.register(ROUTE_TAB_AGENT, collab_policy, handle_tab_agent);
        router.register(ROUTE_TAB_TERMINAL, collab_policy, handle_tab_terminal);
        router.register(ROUTE_TAB_COMMAND, collab_policy, handle_tab_command);
        router.register(ROUTE_TAB_STUDIO, collab_policy, handle_tab_studio);
        router.register(
            ROUTE_COMMAND_CAPTURE_IDEA,
            collab_policy,
            handle_command_capture_idea,
        );
        router.register(
            ROUTE_COMMAND_PROMOTE_IDEA,
            collab_policy,
            handle_command_promote_idea,
        );
        router.register(
            ROUTE_VCS_TOGGLE_STAGE,
            collab_policy,
            handle_vcs_toggle_stage,
        );
        router.register(
            ROUTE_VCS_COMMIT_STAGED,
            hardware_only,
            handle_vcs_commit_staged,
        );
        router.register(ROUTE_SHARE_TOGGLE, hardware_only, handle_share_toggle);
        router.register(ROUTE_SHARE_KILL_ESC, hardware_only, handle_share_kill_esc);
        router
    }

    /// Renders the projected [`ViewNode`] tree as a bordered ASCII TUI snapshot bounded to
    /// `width_cols` columns.
    #[must_use]
    pub fn render_tui_snapshot(&self, width_cols: usize) -> String {
        render_view_tui(&self.project_view_node(), width_cols)
    }

    /// Renders the projected [`ViewNode`] tree as strictly XSS-escaped semantic HTML.
    #[must_use]
    pub fn render_html_snapshot(&self) -> String {
        render_view_html(&self.project_view_node())
    }
}

const fn share_badge_spec(app: &WorkstationApp) -> (&'static str, &'static str) {
    if app.share_active {
        ("SHARE: ON", "danger")
    } else if app.share_kill_switch_revoked {
        ("SHARE: REVOKED", "warning")
    } else {
        ("SHARE: OFF", "muted")
    }
}

fn build_action_buttons_container() -> ViewNode {
    const ACTIONS: [(&str, &str); 12] = [
        ("1: Code", ROUTE_TAB_CODE),
        ("2: Drongo", ROUTE_TAB_DRONGO),
        ("3: Agent", ROUTE_TAB_AGENT),
        ("4: Terminal", ROUTE_TAB_TERMINAL),
        ("5: Command", ROUTE_TAB_COMMAND),
        ("6: Studio", ROUTE_TAB_STUDIO),
        ("Capture Idea", ROUTE_COMMAND_CAPTURE_IDEA),
        ("Promote Idea", ROUTE_COMMAND_PROMOTE_IDEA),
        ("Toggle VCS Stage", ROUTE_VCS_TOGGLE_STAGE),
        ("Commit Staged", ROUTE_VCS_COMMIT_STAGED),
        ("Toggle Share", ROUTE_SHARE_TOGGLE),
        ("Kill Share (Esc)", ROUTE_SHARE_KILL_ESC),
    ];
    let children = ACTIONS
        .iter()
        .map(|&(label, route)| ViewNode::ActionButton {
            label: label.to_owned(),
            route: route.to_owned(),
            enabled: true,
        })
        .collect();
    ViewNode::Container {
        id: "workstation-actions".to_owned(),
        title: "Actions".to_owned(),
        children,
    }
}

fn guard_remote_not_revoked(app: &WorkstationApp, req: &RouteRequest) -> Result<(), String> {
    if app.share_kill_switch_revoked && !req.principal.origin.is_hardware_local() {
        return Err("hardware Esc kill switch revoked remote peer access".to_owned());
    }
    Ok(())
}

fn switch_tab_routed(
    app: &mut WorkstationApp,
    req: &RouteRequest,
    target: SpaceKind,
) -> Result<String, String> {
    guard_remote_not_revoked(app, req)?;
    app.switch_tab(target);
    Ok(format!("switched tab -> {}", tool_tab_title(target)))
}

fn handle_tab_code(app: &mut WorkstationApp, req: &RouteRequest) -> Result<String, String> {
    switch_tab_routed(app, req, SpaceKind::Editor)
}

fn handle_tab_drongo(app: &mut WorkstationApp, req: &RouteRequest) -> Result<String, String> {
    switch_tab_routed(app, req, SpaceKind::Vcs)
}

fn handle_tab_agent(app: &mut WorkstationApp, req: &RouteRequest) -> Result<String, String> {
    switch_tab_routed(app, req, SpaceKind::Agent)
}

fn handle_tab_terminal(app: &mut WorkstationApp, req: &RouteRequest) -> Result<String, String> {
    switch_tab_routed(app, req, SpaceKind::Terminal)
}

fn handle_tab_command(app: &mut WorkstationApp, req: &RouteRequest) -> Result<String, String> {
    switch_tab_routed(app, req, SpaceKind::CommandCentre)
}

fn handle_tab_studio(app: &mut WorkstationApp, req: &RouteRequest) -> Result<String, String> {
    switch_tab_routed(app, req, SpaceKind::Creative)
}

fn handle_command_capture_idea(
    app: &mut WorkstationApp,
    req: &RouteRequest,
) -> Result<String, String> {
    guard_remote_not_revoked(app, req)?;
    let next_idx = app
        .command_controller
        .workspace()
        .ideas
        .ideas()
        .len()
        .saturating_add(1);
    let title = req
        .payload
        .get("title")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .map_or_else(
            || format!("Idea #{next_idx} ({})", app.repo_title),
            str::to_owned,
        );
    let summary = req
        .payload
        .get("summary")
        .and_then(JsonValue::as_str)
        .map_or_else(|| "Captured via DispatchRouter".to_owned(), str::to_owned);
    let tags = extract_payload_tags(&req.payload);
    let ts = req
        .payload
        .get("timestamp_ms")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u64::try_from(v).ok())
        .filter(|&v| v > 0)
        .unwrap_or_else(current_timestamp_ms);

    let id = app
        .capture_command_idea(&title, &summary, tags, ts)
        .map_err(|err| err.to_string())?;
    app.status_banner = format!("Captured {} ({title})", id.redact_for_log());
    Ok(format!("captured idea {}", id.redact_for_log()))
}

fn extract_payload_tags(payload: &JsonValue) -> Vec<String> {
    let parsed: Vec<String> = payload
        .get("tags")
        .and_then(JsonValue::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(JsonValue::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if parsed.is_empty() {
        vec!["dispatch".to_owned()]
    } else {
        parsed
    }
}

fn handle_command_promote_idea(
    app: &mut WorkstationApp,
    req: &RouteRequest,
) -> Result<String, String> {
    guard_remote_not_revoked(app, req)?;
    let work_id = app
        .promote_latest_command_idea()
        .map_err(|err| err.to_string())?;
    Ok(format!("promoted work item {}", work_id.redact_for_log()))
}

fn handle_vcs_toggle_stage(app: &mut WorkstationApp, req: &RouteRequest) -> Result<String, String> {
    guard_remote_not_revoked(app, req)?;
    match app.toggle_top_vcs_stage() {
        Some((path, true)) => Ok(format!("staged {path}")),
        Some((path, false)) => Ok(format!("unstaged {path}")),
        None => Ok("vcs working tree clean".to_owned()),
    }
}

fn handle_vcs_commit_staged(
    app: &mut WorkstationApp,
    req: &RouteRequest,
) -> Result<String, String> {
    let msg = req
        .payload
        .get("message")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || {
                if app.vcs_commit_draft.trim().is_empty() {
                    "wip: workstation snapshot".to_owned()
                } else {
                    app.vcs_commit_draft.trim().to_owned()
                }
            },
            str::to_owned,
        );
    if app.queue_vcs_commit(&msg) {
        Ok(format!("queued commit: {msg}"))
    } else {
        Err("no staged files to commit".to_owned())
    }
}

fn handle_share_toggle(app: &mut WorkstationApp, _req: &RouteRequest) -> Result<String, String> {
    let active = app.toggle_live_share();
    if active {
        Ok("URSDP Live Share enabled".to_owned())
    } else {
        Ok("URSDP Live Share disabled".to_owned())
    }
}

fn handle_share_kill_esc(app: &mut WorkstationApp, _req: &RouteRequest) -> Result<String, String> {
    if app.trigger_hardware_esc_kill_switch() {
        Ok("hardware Esc kill switch revoked active URSDP Live Share".to_owned())
    } else {
        app.share_kill_switch_revoked = true;
        app.status_banner = "HARDWARE ESC KILL SWITCH: URSDP Live Share REVOKED".to_owned();
        app.overlay_dirty = true;
        Ok("hardware Esc kill switch latched".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use interlinked_core::json::JsonValue;
    use interlinked_dispatch::{InputOrigin, Principal, RouteStatus, view_node_to_json};
    use mia_gpu::{KeyCode, ModifiersState, WindowConfig, WindowEvent, run_headless_window};

    use super::*;

    fn local_principal(level: u8, grants: AgentGrantFlags) -> Principal {
        Principal::local_hardware([0x11; 32], level, grants)
    }

    fn remote_principal(level: u8, grants: AgentGrantFlags) -> Principal {
        Principal::new(
            [0x22; 32],
            level,
            InputOrigin::RemotePeer {
                peer_key_id: [0x99; 32],
            },
            grants,
        )
    }

    fn run_headless_step(app: &mut WorkstationApp, title: &str, batches: &[Vec<WindowEvent>]) {
        let [width, height] = app.viewport_px;
        let _ = run_headless_window(
            WindowConfig {
                title: title.to_owned(),
                width,
                height,
                max_frames: None,
            },
            batches,
            |events, presenter, _| app.handle_window_step(events, presenter),
        );
    }

    fn assert_projection_snapshots(app: &WorkstationApp, projected_view: &ViewNode) {
        let html = app.render_html_snapshot();
        let tui = app.render_tui_snapshot(96);
        let json_text = view_node_to_json(projected_view).to_compact_string();

        for needle in [
            "6: Studio",
            "ideas=1 items=0 focus=0/3 pm_dirty=true",
            "data-il-route=\"tab/studio\"",
            "data-il-route=\"command/capture_idea\"",
            "data-il-route=\"share/kill_esc\"",
            "width=\"1024\" height=\"600\"",
        ] {
            assert!(html.contains(needle), "missing HTML needle: {needle}");
        }
        assert!(tui.contains("6: Studio"));
        assert!(tui.contains("ideas=1 items=0 focus=0/3 pm_dirty=true"));
        assert!(tui.lines().all(|line| line.chars().count() <= 96));

        for needle in [
            "\"6: Studio\"",
            "ideas=1 items=0 focus=0/3 pm_dirty=true",
            "\"share/kill_esc\"",
            "\"canvas_viewport\"",
        ] {
            assert!(json_text.contains(needle), "missing JSON needle: {needle}");
        }
    }

    fn assert_pm_dirty_cycle(app: &mut WorkstationApp) {
        assert!(app.is_pm_dirty());
        assert!(app.take_pm_dirty());
        assert!(!app.is_pm_dirty());
    }

    #[test]
    fn remote_dispatch_captures_idea_switches_to_studio_and_updates_html_tui_json() {
        let mut app = WorkstationApp::new_tabbed([1024, 600]);
        let mut router = WorkstationApp::build_live_dispatch_router();
        let epoch = router.advance_focus_epoch();

        assert_eq!(router.route_paths().len(), 12);
        assert!(!app.is_pm_dirty());

        let remote = remote_principal(2, AgentGrantFlags::WRITE_FS);
        let mut payload_map = BTreeMap::new();
        payload_map.insert(
            "title".to_owned(),
            JsonValue::Str("Universal Projection Sync".to_owned()),
        );
        payload_map.insert(
            "summary".to_owned(),
            JsonValue::Str("Verify remote idea capture".to_owned()),
        );

        let cap_out = router.dispatch(
            &mut app,
            RouteRequest {
                path: ROUTE_COMMAND_CAPTURE_IDEA.to_owned(),
                principal: remote,
                focus_epoch: epoch,
                payload: JsonValue::Object(payload_map),
            },
        );
        assert_eq!(cap_out.status, RouteStatus::Ok);
        assert!(app.is_pm_dirty());
        assert_eq!(app.command_controller.workspace().ideas.ideas().len(), 1);

        let tab_out = router.dispatch(
            &mut app,
            RouteRequest {
                path: ROUTE_TAB_STUDIO.to_owned(),
                principal: remote,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert_eq!(tab_out.status, RouteStatus::Ok);
        assert_eq!(app.focused_space(), SpaceKind::Creative);

        assert_projection_snapshots(&app, &tab_out.view);
    }

    #[test]
    fn share_kill_esc_requires_hardware_local_and_blocks_remote_while_local_keeps_working() {
        let mut app = WorkstationApp::new_tabbed([960, 540]);
        let mut router = WorkstationApp::build_live_dispatch_router();
        let epoch = router.advance_focus_epoch();

        let local = local_principal(3, AgentGrantFlags::WRITE_FS);
        let remote = remote_principal(4, AgentGrantFlags::WRITE_FS);

        // Enable Live Share via HardwareLocal route.
        let toggle_out = router.dispatch(
            &mut app,
            RouteRequest {
                path: ROUTE_SHARE_TOGGLE.to_owned(),
                principal: local,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert_eq!(toggle_out.status, RouteStatus::Ok);
        assert!(app.share_active);
        assert!(app.render_html_snapshot().contains("SHARE: ON"));

        // RemotePeer MUST be denied on share/kill_esc and share/toggle.
        let remote_kill = router.dispatch(
            &mut app,
            RouteRequest {
                path: ROUTE_SHARE_KILL_ESC.to_owned(),
                principal: remote,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert!(matches!(remote_kill.status, RouteStatus::DeniedPolicy(_)));
        assert!(app.share_active);
        assert!(!app.share_kill_switch_revoked);

        // HardwareLocal invokes share/kill_esc AND latches router kill switch.
        let local_kill = router.dispatch(
            &mut app,
            RouteRequest {
                path: ROUTE_SHARE_KILL_ESC.to_owned(),
                principal: local,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert_eq!(local_kill.status, RouteStatus::Ok);
        assert!(!app.share_active);
        assert!(app.share_kill_switch_revoked);
        assert!(app.render_html_snapshot().contains("SHARE: REVOKED"));

        // Even before router.trigger_kill_switch(), app-level hardware Esc revocation blocks remote.
        let remote_after_app_esc = router.dispatch(
            &mut app,
            RouteRequest {
                path: ROUTE_COMMAND_CAPTURE_IDEA.to_owned(),
                principal: remote,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert!(matches!(
            remote_after_app_esc.status,
            RouteStatus::DeniedPolicy(_)
        ));
        assert_eq!(app.command_controller.workspace().ideas.ideas().len(), 0);

        // Latch router kill switch too -> RejectedKillSwitch for RemotePeer.
        router.trigger_kill_switch();
        let remote_blocked = router.dispatch(
            &mut app,
            RouteRequest {
                path: ROUTE_COMMAND_CAPTURE_IDEA.to_owned(),
                principal: remote,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert_eq!(remote_blocked.status, RouteStatus::RejectedKillSwitch);
        assert_eq!(app.command_controller.workspace().ideas.ideas().len(), 0);

        // HardwareLocal continues working after kill switch latches!
        let local_capture = router.dispatch(
            &mut app,
            RouteRequest {
                path: ROUTE_COMMAND_CAPTURE_IDEA.to_owned(),
                principal: local,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert_eq!(local_capture.status, RouteStatus::Ok);
        assert_eq!(app.command_controller.workspace().ideas.ideas().len(), 1);
        assert!(app.is_pm_dirty());
    }

    #[test]
    fn pm_dirty_sets_on_command_centre_mutations_and_ctrl_s_then_resets_on_take() {
        let ctrl = ModifiersState {
            ctrl: true,
            ..ModifiersState::default()
        };
        let mut app = WorkstationApp::new_tabbed([800, 480]);
        assert!(!app.is_pm_dirty());
        assert!(!app.take_pm_dirty());

        // 1. capture_command_idea sets pm_dirty.
        assert!(
            app.capture_command_idea("Idea A", "desc", vec![], 5_000)
                .is_ok()
        );
        assert_pm_dirty_cycle(&mut app);

        // 2. promote_latest_command_idea sets pm_dirty.
        let promoted = app.promote_latest_command_idea();
        assert!(promoted.is_ok());
        assert_pm_dirty_cycle(&mut app);

        // 3. toggle_latest_command_focus sets pm_dirty.
        assert!(app.toggle_latest_command_focus().is_ok());
        assert_pm_dirty_cycle(&mut app);

        // 4. toggle_command_focus_item sets pm_dirty.
        if let Ok(ref wi_id) = promoted {
            assert!(app.toggle_command_focus_item(wi_id).is_ok());
            assert_pm_dirty_cycle(&mut app);
        }

        // 5. Ctrl+S on SpaceKind::CommandCentre marks pm_dirty.
        app.switch_tab(SpaceKind::CommandCentre);
        run_headless_step(
            &mut app,
            "cc-ctrl-s",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('s'),
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_pm_dirty_cycle(&mut app);
    }

    #[test]
    fn vcs_commit_staged_route_requires_hardware_local_and_queues_commit() {
        use super::super::PendingVcsAction;

        let mut app = WorkstationApp::new_tabbed([960, 540]);
        app.set_vcs_chrome(
            "main",
            vec!["main".to_owned()],
            vec!["origin/main".to_owned()],
            Vec::new(),
            vec!["src/lib.rs".to_owned()],
        );
        let mut router = WorkstationApp::build_live_dispatch_router();
        let epoch = router.advance_focus_epoch();

        let html = app.render_html_snapshot();
        assert!(html.contains("Commit Staged"));
        assert!(html.contains("data-il-route=\"vcs/commit_staged\""));

        let remote = remote_principal(4, AgentGrantFlags::WRITE_FS);
        let remote_out = router.dispatch(
            &mut app,
            RouteRequest {
                path: ROUTE_VCS_COMMIT_STAGED.to_owned(),
                principal: remote,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert!(matches!(remote_out.status, RouteStatus::DeniedPolicy(_)));
        assert_eq!(app.take_pending_vcs_action(), None);

        let local = local_principal(0, AgentGrantFlags::NONE);
        let mut payload_map = BTreeMap::new();
        payload_map.insert(
            "message".to_owned(),
            JsonValue::Str("feat(vcs): hardware local commit".to_owned()),
        );
        let local_out = router.dispatch(
            &mut app,
            RouteRequest {
                path: ROUTE_VCS_COMMIT_STAGED.to_owned(),
                principal: local,
                focus_epoch: epoch,
                payload: JsonValue::Object(payload_map),
            },
        );
        assert_eq!(local_out.status, RouteStatus::Ok);
        assert_eq!(
            app.take_pending_vcs_action(),
            Some(PendingVcsAction::CommitStaged {
                message: "feat(vcs): hardware local commit".to_owned(),
            })
        );
    }
}
