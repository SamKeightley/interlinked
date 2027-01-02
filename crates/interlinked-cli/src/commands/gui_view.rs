#![forbid(unsafe_code)]
//! Helper module for `interlinked gui`: `--off-root` PM workspace store resolution and
//! atomic auto-persistence, plus read-only universal TUI (`--view-tui`) and semantic HTML
//! (`--view-html`) snapshot rendering.

#[cfg(feature = "mia-gui")]
use std::fs;
#[cfg(feature = "mia-gui")]
use std::path::{Path, PathBuf};

#[cfg(feature = "mia-gui")]
use interlinked_core::json::{JsonValue, parse_json};
#[cfg(feature = "mia-gui")]
use interlinked_core::off_root::resolve_agent_data_dir;
#[cfg(feature = "mia-gui")]
use interlinked_core::util::atomic_write_lf;

#[cfg(feature = "mia-gui")]
use super::gui_cmd::GuiTabChoice;
#[cfg(feature = "mia-gui")]
use super::protocol_spine::j_obj;

#[cfg(feature = "mia-gui")]
const PM_STORE_FILE: &str = "pm.json";
#[cfg(feature = "mia-gui")]
pub(super) const DEFAULT_TUI_VIEW_COLS: usize = 96;

#[cfg(feature = "mia-gui")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GuiViewFormat {
    Tui,
    Html,
}

#[cfg(feature = "mia-gui")]
impl GuiViewFormat {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Tui => "tui",
            Self::Html => "html",
        }
    }
}

#[cfg(feature = "mia-gui")]
pub(super) fn resolve_gui_pm_store_path(
    root: &Path,
    off_root: bool,
    home_override: Option<&Path>,
) -> PathBuf {
    let (_, data_dir) = resolve_agent_data_dir(root, off_root, home_override);
    data_dir.join(PM_STORE_FILE)
}

#[cfg(feature = "mia-gui")]
pub(super) fn try_load_persisted_pm_at(pm_path: &Path) -> Option<interlinked_pm::ProjectWorkspace> {
    if !pm_path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(pm_path).ok()?;
    let val = parse_json(&raw).ok()?;
    interlinked_pm::ProjectWorkspace::from_json(&val).ok()
}

#[cfg(feature = "mia-gui")]
pub(super) fn persist_pm_if_dirty(
    app: &mut mia_gui::WorkstationApp,
    pm_path: &Path,
) -> Result<bool, String> {
    if !app.take_pm_dirty() {
        return Ok(false);
    }
    let serialized = app
        .command_controller
        .workspace()
        .to_json()
        .to_pretty_string();
    atomic_write_lf(pm_path, &serialized).map_err(|e| {
        format!(
            "failed persisting PM workspace '{}': {e}",
            pm_path.display()
        )
    })?;
    Ok(true)
}

#[cfg(feature = "mia-gui")]
pub(super) fn render_view_export(
    app: &mia_gui::WorkstationApp,
    format: GuiViewFormat,
    tab: GuiTabChoice,
    off_root: bool,
    pm_hydrated: bool,
) -> (String, JsonValue) {
    let view = match format {
        GuiViewFormat::Tui => app.render_tui_snapshot(DEFAULT_TUI_VIEW_COLS),
        GuiViewFormat::Html => app.render_html_snapshot(),
    };
    let json = j_obj([
        ("ok", JsonValue::Bool(true)),
        ("featureEnabled", JsonValue::Bool(true)),
        ("activeTab", JsonValue::Str(tab.label().to_string())),
        ("spaceCount", JsonValue::Int(6)),
        ("offRoot", JsonValue::Bool(off_root)),
        ("pmHydrated", JsonValue::Bool(pm_hydrated)),
        ("viewFormat", JsonValue::Str(format.as_str().to_string())),
        ("view", JsonValue::Str(view.clone())),
    ]);
    (view, json)
}

#[cfg(all(test, feature = "mia-gui"))]
mod tests {
    use std::env;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::commands::gui_cmd::{
        GuiTabChoice, hydrate_tabbed_workstation_app_with_options, run_gui_with_home,
    };

    static GUI_VIEW_SEQ: AtomicU64 = AtomicU64::new(0);

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn temp_pair(tag: &str) -> Result<(PathBuf, PathBuf), String> {
        let seq = GUI_VIEW_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = env::temp_dir().join(format!(
            "interlinked-cli-gui-view-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let home = base.join("home");
        fs::create_dir_all(repo.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&home).map_err(|e| e.to_string())?;
        fs::write(repo.join("src/main.rs"), "fn main() {}\n").map_err(|e| e.to_string())?;
        Ok((repo, home))
    }

    #[test]
    fn gui_view_tui_and_html_render_readonly_snapshots_with_json_envelope() -> Result<(), String> {
        let (repo, home) = temp_pair("views")?;
        let target = repo.to_string_lossy().to_string();

        let hydrated = hydrate_tabbed_workstation_app_with_options(
            &repo,
            960,
            540,
            GuiTabChoice::Studio,
            true,
            Some(&home),
        );
        assert!(!hydrated.pm_hydrated);

        let (tui, tui_json) = render_view_export(
            &hydrated.app,
            GuiViewFormat::Tui,
            GuiTabChoice::Studio,
            true,
            hydrated.pm_hydrated,
        );
        assert!(tui.contains("6: Studio"));
        assert!(
            tui.lines()
                .all(|line| line.chars().count() <= DEFAULT_TUI_VIEW_COLS)
        );
        assert_eq!(
            tui_json.get("activeTab").and_then(JsonValue::as_str),
            Some("6: Studio")
        );
        assert_eq!(
            tui_json.get("spaceCount").and_then(JsonValue::as_i64),
            Some(6)
        );
        assert_eq!(
            tui_json.get("viewFormat").and_then(JsonValue::as_str),
            Some("tui")
        );
        assert_eq!(
            tui_json.get("view").and_then(JsonValue::as_str),
            Some(tui.as_str())
        );

        let (html, html_json) = render_view_export(
            &hydrated.app,
            GuiViewFormat::Html,
            GuiTabChoice::Studio,
            true,
            hydrated.pm_hydrated,
        );
        assert!(html.contains("6: Studio"));
        assert!(html.contains("data-il-route=\"tab/studio\""));
        assert_eq!(
            html_json.get("viewFormat").and_then(JsonValue::as_str),
            Some("html")
        );
        assert_eq!(
            html_json.get("spaceCount").and_then(JsonValue::as_i64),
            Some(6)
        );

        // CLI execution remains strictly read-only for both raw and --json.
        assert_eq!(
            run_gui_with_home(
                &s(&[
                    "--target",
                    &target,
                    "--tab",
                    "studio",
                    "--off-root",
                    "--view-tui"
                ]),
                Some(&home),
            ),
            0
        );
        assert_eq!(
            run_gui_with_home(
                &s(&[
                    "--target",
                    &target,
                    "--tab",
                    "command",
                    "--off-root",
                    "--view-html",
                    "--json",
                ]),
                Some(&home),
            ),
            0
        );
        assert!(!repo.join(".agents").exists());
        assert!(!hydrated.pm_store_path.exists());

        if let Some(parent) = repo.parent() {
            let _ = fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn gui_off_root_persists_dirty_pm_workspace_and_rehydrates_cleanly() -> Result<(), String> {
        let (repo, home) = temp_pair("off-root-pm")?;

        let mut first = hydrate_tabbed_workstation_app_with_options(
            &repo,
            800,
            480,
            GuiTabChoice::Command,
            true,
            Some(&home),
        );
        assert!(!first.pm_hydrated);
        assert!(first.pm_store_path.starts_with(&home));
        assert!(!persist_pm_if_dirty(&mut first.app, &first.pm_store_path)?);
        assert!(!first.pm_store_path.exists());

        // Mutate Command Centre PM state (marks pm_dirty = true) and persist atomically.
        let _ = first
            .app
            .capture_command_idea(
                "Off-Root Auto-Persist",
                "Persisted automatically on pm_dirty",
                vec!["gui".to_string()],
                1_710_000_000_000,
            )
            .map_err(|e| e.to_string())?;
        assert!(first.app.is_pm_dirty());
        assert!(persist_pm_if_dirty(&mut first.app, &first.pm_store_path)?);
        assert!(!first.app.is_pm_dirty());
        assert!(first.pm_store_path.is_file());
        assert!(!repo.join(".agents").exists());

        // Re-hydrating with --off-root loads the persisted PM workspace into both shell & controller.
        let second = hydrate_tabbed_workstation_app_with_options(
            &repo,
            800,
            480,
            GuiTabChoice::Command,
            true,
            Some(&home),
        );
        assert!(second.pm_hydrated);
        assert_eq!(
            second
                .app
                .command_controller
                .workspace()
                .ideas
                .ideas()
                .len(),
            1
        );
        let html = second.app.render_html_snapshot();
        assert!(html.contains("ideas=1 items=0 focus=0/3 pm_dirty=false"));

        if let Some(parent) = repo.parent() {
            let _ = fs::remove_dir_all(parent);
        }
        Ok(())
    }
}
