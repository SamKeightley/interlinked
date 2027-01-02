//! Interactive keyboard and pointer handlers for `SpaceCommandCentre`, `SpaceVcs`,
//! and `SpaceCreative` on [`WorkstationApp`].

use std::time::{SystemTime, UNIX_EPOCH};

use interlinked_core::PrefixedId;
use interlinked_core::prefixed_id::MAX_TIMESTAMP_MS;
use interlinked_pm::{MAX_FOCUS_WIP, PmError};
use mia_gpu::{KeyCode, ModifiersState};

use super::{PendingVcsAction, WorkstationApp};
use crate::planar_mesh::{AreaId, RegionSlot, SpaceKind};
use crate::rna_notifier::{Notifier, NotifierAction, NotifierMask};

impl WorkstationApp {
    /// Promotes the newest unpromoted idea in [`Self::command_controller`] to a
    /// [`interlinked_pm::WorkItem`], emits [`NotifierMask::ND_COMMAND_CENTRE`],
    /// and updates [`Self::status_banner`].
    pub fn promote_latest_command_idea(&mut self) -> Result<PrefixedId, PmError> {
        let latest_unpromoted = self
            .command_controller
            .workspace()
            .ideas
            .ideas()
            .iter()
            .rev()
            .find(|(_, card)| card.promoted_work_item.is_none())
            .map(|(id, _)| id.clone());
        let Some(idea_id) = latest_unpromoted else {
            return Err(PmError::IdeaNotFound);
        };
        let work_id = self
            .command_controller
            .promote_idea(&idea_id, current_timestamp_ms())?;
        self.mark_pm_dirty();
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_COMMAND_CENTRE,
            action: NotifierAction::Edited,
            target: None,
        });
        self.status_banner = format!(
            "Promoted {} -> {}",
            idea_id.redact_for_log(),
            work_id.redact_for_log()
        );
        self.overlay_dirty = true;
        Ok(work_id)
    }

    /// Toggles focus on the newest work item in [`Self::command_controller`]
    /// (honoring [`MAX_FOCUS_WIP`]), emits [`NotifierMask::ND_COMMAND_CENTRE`],
    /// and updates [`Self::status_banner`].
    pub fn toggle_latest_command_focus(&mut self) -> Result<(PrefixedId, bool), PmError> {
        let latest_wi = self
            .command_controller
            .workspace()
            .items
            .keys()
            .next_back()
            .cloned();
        let Some(wi_id) = latest_wi else {
            return Err(PmError::WorkItemNotFound);
        };
        let focused = self.toggle_command_focus_item(&wi_id)?;
        self.mark_pm_dirty();
        let wip = self.command_controller.workspace().focus.len();
        let verb = if focused { "Focused" } else { "Unfocused" };
        self.status_banner = format!(
            "{verb} {} (Focus WIP {wip}/{MAX_FOCUS_WIP})",
            wi_id.redact_for_log()
        );
        Ok((wi_id, focused))
    }

    /// Drains and returns the most recently queued [`PendingVcsAction`] for host execution.
    pub fn take_pending_vcs_action(&mut self) -> Option<PendingVcsAction> {
        self.pending_vcs_action.take()
    }

    /// Queues a [`PendingVcsAction::CommitStaged`] when at least one file is staged in
    /// [`Self::vcs_staged`] and `message` has non-empty trimmed content.
    pub fn queue_vcs_commit(&mut self, message: &str) -> bool {
        let trimmed = message.trim();
        if self.vcs_staged.is_empty() {
            self.status_banner = "VCS commit skipped (no staged files)".to_owned();
            self.overlay_dirty = true;
            return false;
        }
        if trimmed.is_empty() {
            self.status_banner = "VCS commit skipped (empty commit message)".to_owned();
            self.overlay_dirty = true;
            return false;
        }
        let commit_msg = trimmed.to_owned();
        self.pending_vcs_action = Some(PendingVcsAction::CommitStaged {
            message: commit_msg.clone(),
        });
        self.status_banner = format!(
            "Queued VCS commit ({} staged): {commit_msg}",
            self.vcs_staged.len()
        );
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_VCS,
            action: NotifierAction::PropertyMutated,
            target: None,
        });
        self.overlay_dirty = true;
        true
    }

    /// Moves the top entry from [`Self::vcs_unstaged`] into [`Self::vcs_staged`]
    /// (returning `Some((path, true))`), or when `vcs_unstaged` is empty moves
    /// the top entry from [`Self::vcs_staged`] back into [`Self::vcs_unstaged`]
    /// (returning `Some((path, false))`), queues the corresponding [`PendingVcsAction`],
    /// emits [`NotifierMask::ND_VCS`], and marks the overlay dirty.
    pub fn toggle_top_vcs_stage(&mut self) -> Option<(String, bool)> {
        let toggled = if !self.vcs_unstaged.is_empty() {
            let path = self.vcs_unstaged.remove(0);
            self.vcs_staged.push(path.clone());
            Some((path, true))
        } else if !self.vcs_staged.is_empty() {
            let path = self.vcs_staged.remove(0);
            self.vcs_unstaged.push(path.clone());
            Some((path, false))
        } else {
            None
        };

        if let Some((ref path, staged)) = toggled {
            self.pending_vcs_action = Some(if staged {
                PendingVcsAction::StagePath(path.clone())
            } else {
                PendingVcsAction::UnstagePath(path.clone())
            });
            let verb = if staged { "Staged" } else { "Unstaged" };
            self.status_banner = format!(
                "{verb} {path} (staged: {}, unstaged: {})",
                self.vcs_staged.len(),
                self.vcs_unstaged.len()
            );
            self.shell.emit_notifier(Notifier {
                mask: NotifierMask::ND_VCS,
                action: NotifierAction::PropertyMutated,
                target: None,
            });
            self.overlay_dirty = true;
        } else {
            self.status_banner = "VCS working tree clean (nothing to stage)".to_owned();
            self.overlay_dirty = true;
        }

        toggled
    }

    pub(super) fn try_handle_space_ctrl_chord(
        &mut self,
        code: KeyCode,
        modifiers: ModifiersState,
    ) -> bool {
        if self.show_quick_ask_hud || !modifiers.ctrl || modifiers.alt {
            return false;
        }
        match self.focused_space() {
            SpaceKind::Vcs => {
                if modifiers.shift && matches!(code, KeyCode::Char('s' | 'S')) {
                    let _ = self.toggle_top_vcs_stage();
                    return true;
                }
                if !modifiers.shift && code == KeyCode::Enter {
                    let msg = if self.vcs_commit_draft.trim().is_empty() {
                        "wip: workstation snapshot".to_owned()
                    } else {
                        self.vcs_commit_draft.clone()
                    };
                    let _ = self.queue_vcs_commit(&msg);
                    return true;
                }
                false
            }
            SpaceKind::CommandCentre if !modifiers.shift => self.handle_command_centre_ctrl(code),
            _ => false,
        }
    }

    fn handle_command_centre_ctrl(&mut self, code: KeyCode) -> bool {
        match code {
            KeyCode::Char('n' | 'N') => {
                let idx = self
                    .command_controller
                    .workspace()
                    .ideas
                    .ideas()
                    .len()
                    .saturating_add(1);
                let ts = current_timestamp_ms();
                let title = format!("Idea #{idx} ({})", self.repo_title);
                let summary = format!("Captured at {ts}ms");
                match self.capture_command_idea(
                    &title,
                    &summary,
                    vec!["command-centre".to_owned()],
                    ts,
                ) {
                    Ok(id) => {
                        self.status_banner = format!("Captured {} ({title})", id.redact_for_log());
                    }
                    Err(err) => {
                        self.status_banner = format!("Capture idea failed: {err}");
                        self.overlay_dirty = true;
                    }
                }
                true
            }
            KeyCode::Char('p' | 'P') => {
                if let Err(err) = self.promote_latest_command_idea() {
                    self.status_banner = format!("Promote idea skipped: {err}");
                    self.overlay_dirty = true;
                }
                true
            }
            KeyCode::Char('f' | 'F') => {
                if let Err(err) = self.toggle_latest_command_focus() {
                    self.status_banner = format!("Focus toggle blocked: {err}");
                    self.shell.emit_notifier(Notifier {
                        mask: NotifierMask::ND_COMMAND_CENTRE,
                        action: NotifierAction::PropertyMutated,
                        target: None,
                    });
                    self.overlay_dirty = true;
                }
                true
            }
            _ => false,
        }
    }

    pub(super) fn try_begin_creative_drag(&mut self, area_id: AreaId, x: f32, y: f32) {
        let Some(area) = self.shell.mesh.area(area_id) else {
            self.creative_drag_anchor = None;
            return;
        };
        if area.active_space() != SpaceKind::Creative {
            self.creative_drag_anchor = None;
            return;
        }
        let ix = x.round() as i32;
        let iy = y.round() as i32;
        let [mx, my, mw, mh] = area.region(RegionSlot::Main).rect_px;
        let in_main = ix >= mx && ix < mx + mw && iy >= my && iy < my + mh;
        self.creative_drag_anchor = in_main.then_some([x, y]);
    }

    pub(super) fn try_update_creative_drag(&mut self, x: f32, y: f32) -> bool {
        let Some(anchor) = self.creative_drag_anchor else {
            return false;
        };
        if !self.pointer_down || self.focused_space() != SpaceKind::Creative {
            self.creative_drag_anchor = None;
            return false;
        }
        let dx = x - anchor[0];
        let dy = y - anchor[1];
        self.creative_drag_anchor = Some([x, y]);
        if dx.abs() <= f32::EPSILON && dy.abs() <= f32::EPSILON {
            return true;
        }
        self.shell
            .creative
            .apply_nudge(f64::from(dx), f64::from(dy));
        let (ox, oy) = self.shell.creative.canvas_offset();
        self.shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_CREATIVE,
            action: NotifierAction::Edited,
            target: None,
        });
        self.status_banner = format!("Studio drag -> ({ox:.1}, {oy:.1})");
        self.overlay_dirty = true;
        true
    }
}

pub(super) fn current_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_000, |dur| {
            u64::try_from(dur.as_millis())
                .unwrap_or(MAX_TIMESTAMP_MS)
                .min(MAX_TIMESTAMP_MS)
        })
}

#[cfg(test)]
mod tests {
    use interlinked_crypto::blake3_hash;
    use mia_gpu::{
        KeyCode, ModifiersState, MouseButton, WindowConfig, WindowEvent, run_headless_window,
    };

    use super::*;

    fn run_step(app: &mut WorkstationApp, title: &str, batches: &[Vec<WindowEvent>]) {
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

    #[test]
    fn command_centre_ctrl_n_p_f_workflow_mutates_controller_and_updates_overlay() {
        let ctrl = ModifiersState {
            ctrl: true,
            ..ModifiersState::default()
        };
        let mut app = WorkstationApp::new_tabbed([1024, 600]);
        app.switch_tab(SpaceKind::CommandCentre);
        run_step(&mut app, "cc-init", &[vec![WindowEvent::RedrawRequested]]);
        let hash_initial = blake3_hash(app.framebuffer_rgba8());

        // 1. Ctrl+N captures a new idea and updates rendered overlay.
        run_step(
            &mut app,
            "cc-ctrl-n",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('n'),
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(app.command_controller.workspace().ideas.ideas().len(), 1);
        assert_eq!(app.command_controller.workspace().items.len(), 0);
        let hash_after_n = blake3_hash(app.framebuffer_rgba8());
        assert_ne!(hash_after_n, hash_initial);

        // 2. Ctrl+P promotes the newest unpromoted idea into a WorkItem.
        run_step(
            &mut app,
            "cc-ctrl-p",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('p'),
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(app.command_controller.workspace().items.len(), 1);
        assert_eq!(app.command_controller.workspace().focus.len(), 0);
        let hash_after_p = blake3_hash(app.framebuffer_rgba8());
        assert_ne!(hash_after_p, hash_after_n);

        // 3. Ctrl+F toggles focus on the latest work item (0 -> 1 -> 0).
        run_step(
            &mut app,
            "cc-ctrl-f-on",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('f'),
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(app.command_controller.workspace().focus.len(), 1);
        let hash_after_f = blake3_hash(app.framebuffer_rgba8());
        assert_ne!(hash_after_f, hash_after_p);

        run_step(
            &mut app,
            "cc-ctrl-f-off",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('f'),
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(app.command_controller.workspace().focus.len(), 0);

        // 4. Verify MAX_FOCUS_WIP = 3 is honored via Ctrl+N -> Ctrl+P -> Ctrl+F loop.
        for _ in 0..MAX_FOCUS_WIP {
            run_step(
                &mut app,
                "cc-fill-wip",
                &[vec![
                    WindowEvent::Key {
                        code: KeyCode::Char('n'),
                        pressed: true,
                        modifiers: ctrl,
                    },
                    WindowEvent::Key {
                        code: KeyCode::Char('p'),
                        pressed: true,
                        modifiers: ctrl,
                    },
                    WindowEvent::Key {
                        code: KeyCode::Char('f'),
                        pressed: true,
                        modifiers: ctrl,
                    },
                ]],
            );
        }
        assert_eq!(
            app.command_controller.workspace().focus.len(),
            MAX_FOCUS_WIP
        );

        // Adding a 4th work item and pressing Ctrl+F is blocked by MAX_FOCUS_WIP = 3.
        run_step(
            &mut app,
            "cc-wip-blocked",
            &[vec![
                WindowEvent::Key {
                    code: KeyCode::Char('n'),
                    pressed: true,
                    modifiers: ctrl,
                },
                WindowEvent::Key {
                    code: KeyCode::Char('p'),
                    pressed: true,
                    modifiers: ctrl,
                },
                WindowEvent::Key {
                    code: KeyCode::Char('f'),
                    pressed: true,
                    modifiers: ctrl,
                },
            ]],
        );
        assert_eq!(
            app.command_controller.workspace().focus.len(),
            MAX_FOCUS_WIP
        );
        assert!(app.status_banner.contains("blocked"));
    }

    #[test]
    fn vcs_ctrl_shift_s_toggles_staging_between_unstaged_and_staged() {
        let ctrl_shift = ModifiersState {
            ctrl: true,
            shift: true,
            ..ModifiersState::default()
        };
        let mut app = WorkstationApp::new_tabbed([1024, 600]);
        app.switch_tab(SpaceKind::Vcs);
        app.set_vcs_chrome(
            "main",
            vec!["main".to_owned()],
            vec!["origin/main".to_owned()],
            vec!["src/alpha.rs".to_owned(), "src/beta.rs".to_owned()],
            Vec::new(),
        );
        run_step(&mut app, "vcs-init", &[vec![WindowEvent::RedrawRequested]]);
        let hash_initial = blake3_hash(app.framebuffer_rgba8());

        // First Ctrl+Shift+S stages src/alpha.rs.
        run_step(
            &mut app,
            "vcs-stage-1",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('S'),
                pressed: true,
                modifiers: ctrl_shift,
            }]],
        );
        assert_eq!(app.vcs_unstaged, vec!["src/beta.rs"]);
        assert_eq!(app.vcs_staged, vec!["src/alpha.rs"]);
        assert_ne!(blake3_hash(app.framebuffer_rgba8()), hash_initial);

        // Second Ctrl+Shift+S stages src/beta.rs.
        run_step(
            &mut app,
            "vcs-stage-2",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('S'),
                pressed: true,
                modifiers: ctrl_shift,
            }]],
        );
        assert!(app.vcs_unstaged.is_empty());
        assert_eq!(app.vcs_staged, vec!["src/alpha.rs", "src/beta.rs"]);

        // Third Ctrl+Shift+S (with vcs_unstaged empty) unstages src/alpha.rs.
        run_step(
            &mut app,
            "vcs-unstage-1",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('S'),
                pressed: true,
                modifiers: ctrl_shift,
            }]],
        );
        assert_eq!(app.vcs_unstaged, vec!["src/alpha.rs"]);
        assert_eq!(app.vcs_staged, vec!["src/beta.rs"]);

        // Direct helper check returns exact (path, staged) tuple and queues PendingVcsAction.
        assert_eq!(
            app.take_pending_vcs_action(),
            Some(PendingVcsAction::UnstagePath("src/alpha.rs".to_owned()))
        );
        assert_eq!(app.take_pending_vcs_action(), None);
        assert_eq!(
            app.toggle_top_vcs_stage(),
            Some(("src/alpha.rs".to_owned(), true))
        );
        assert_eq!(
            app.take_pending_vcs_action(),
            Some(PendingVcsAction::StagePath("src/alpha.rs".to_owned()))
        );
    }

    #[test]
    fn vcs_ctrl_enter_queues_commit_staged_with_draft_or_default_message() {
        let ctrl = ModifiersState {
            ctrl: true,
            ..ModifiersState::default()
        };
        let mut app = WorkstationApp::new_tabbed([1024, 600]);
        app.switch_tab(SpaceKind::Vcs);
        app.set_vcs_chrome(
            "main",
            vec!["main".to_owned()],
            vec!["origin/main".to_owned()],
            vec!["src/alpha.rs".to_owned()],
            Vec::new(),
        );

        // No staged files -> Ctrl+Enter must NOT queue a commit.
        run_step(
            &mut app,
            "vcs-commit-empty-staged",
            &[vec![WindowEvent::Key {
                code: KeyCode::Enter,
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(app.take_pending_vcs_action(), None);
        assert!(!app.queue_vcs_commit("feat: ignored without staged files"));

        // Stage top file -> verify StagePath queued, then Ctrl+Enter with empty draft uses default.
        assert_eq!(
            app.toggle_top_vcs_stage(),
            Some(("src/alpha.rs".to_owned(), true))
        );
        assert_eq!(
            app.take_pending_vcs_action(),
            Some(PendingVcsAction::StagePath("src/alpha.rs".to_owned()))
        );
        run_step(
            &mut app,
            "vcs-commit-default",
            &[vec![WindowEvent::Key {
                code: KeyCode::Enter,
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(
            app.take_pending_vcs_action(),
            Some(PendingVcsAction::CommitStaged {
                message: "wip: workstation snapshot".to_owned(),
            })
        );

        // Non-empty vcs_commit_draft is used on Ctrl+Enter.
        app.vcs_commit_draft = "  feat(vcs): queue staged commit  ".to_owned();
        run_step(
            &mut app,
            "vcs-commit-draft",
            &[vec![WindowEvent::Key {
                code: KeyCode::Enter,
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(
            app.take_pending_vcs_action(),
            Some(PendingVcsAction::CommitStaged {
                message: "feat(vcs): queue staged commit".to_owned(),
            })
        );
        assert!(!app.queue_vcs_commit("   "));
        assert_eq!(app.take_pending_vcs_action(), None);
    }

    #[test]
    fn creative_pointer_drag_coalesces_strokes_and_ctrl_z_undoes_to_origin() {
        let ctrl = ModifiersState {
            ctrl: true,
            ..ModifiersState::default()
        };
        let mut app = WorkstationApp::new_tabbed([1280, 720]);
        app.switch_tab(SpaceKind::Creative);
        run_step(
            &mut app,
            "creative-init",
            &[vec![WindowEvent::RedrawRequested]],
        );

        let main_rect = app
            .shell
            .mesh
            .area(app.focused_area)
            .map_or([300, 100, 600, 400], |a| a.region(RegionSlot::Main).rect_px);
        let start_x = (main_rect[0] + main_rect[2] / 2) as f32;
        let start_y = (main_rect[1] + main_rect[3] / 2) as f32;

        // Press inside Main region, drag twice, release, then move again (must be ignored).
        run_step(
            &mut app,
            "creative-drag",
            &[vec![
                WindowEvent::PointerButton {
                    button: MouseButton::Left,
                    pressed: true,
                    x: start_x,
                    y: start_y,
                },
                WindowEvent::PointerMoved {
                    x: start_x + 12.5,
                    y: start_y + 5.0,
                },
                WindowEvent::PointerMoved {
                    x: start_x + 20.0,
                    y: start_y + 15.0,
                },
                WindowEvent::PointerButton {
                    button: MouseButton::Left,
                    pressed: false,
                    x: start_x + 20.0,
                    y: start_y + 15.0,
                },
                WindowEvent::PointerMoved {
                    x: start_x + 90.0,
                    y: start_y + 90.0,
                },
            ]],
        );

        assert_eq!(app.shell.creative.canvas_offset(), (20.0, 15.0));
        assert_eq!(app.shell.creative.history().len(), 1);
        assert!(app.creative_drag_anchor.is_none());
        assert!(!app.shell.creative.is_clean());

        // Ctrl+Z undoes the entire coalesced drag stroke back to origin (0.0, 0.0).
        run_step(
            &mut app,
            "creative-undo",
            &[vec![WindowEvent::Key {
                code: KeyCode::Char('z'),
                pressed: true,
                modifiers: ctrl,
            }]],
        );
        assert_eq!(app.shell.creative.canvas_offset(), (0.0, 0.0));
        assert!(app.shell.creative.is_clean());
    }
}
