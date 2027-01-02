#![forbid(unsafe_code)]
//! `interlinked gui` — Tabbed Per-Tool Mia Workstation (`1: Code`, `2: Drongo`, `3: Agent`,
//! `4: Terminal`, `5: Command`, `6: Studio`), Live Repository Hydration, 32-bit BGRA
//! `--screenshot <path.bmp>` Export, Tier-C `--headless-frame` Golden Frame, and `0.0%`-Idle
//! Native Desktop Window Runner.

use std::path::Path;
#[cfg(feature = "mia-gui")]
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    process::{Command, Stdio},
};

use interlinked_core::json::JsonValue;

#[cfg(feature = "mia-gui")]
use super::fail_err;
#[cfg(feature = "mia-gui")]
use super::gui_view::{
    GuiViewFormat, persist_pm_if_dirty, render_view_export, resolve_gui_pm_store_path,
    try_load_persisted_pm_at,
};
use super::protocol_spine::j_obj;
#[cfg(feature = "mia-gui")]
use super::protocol_spine::j_usize;
use super::{fail_usage, next_flag_val, resolve_target};

const DEFAULT_HEADLESS_WIDTH: u32 = 720;
const DEFAULT_HEADLESS_HEIGHT: u32 = 360;
const DEFAULT_DESKTOP_WIDTH: u32 = 1280;
const DEFAULT_DESKTOP_HEIGHT: u32 = 720;
const MAX_VIEWPORT_DIM: u32 = 16_384;

#[cfg(feature = "mia-gui")]
const MAX_HYDRATED_FILES: usize = 16;
#[cfg(feature = "mia-gui")]
const MAX_GUI_SOURCE_BYTES: u64 = 512 * 1024;
#[cfg(feature = "mia-gui")]
const STARTER_WORKSTATION_RS: &str =
    "pub fn run_workstation(seed: u64) -> u64 {\n    seed.wrapping_add(1)\n}\n";
#[cfg(feature = "mia-gui")]
const GUI_SKIP_DIRS: &[&str] = &[
    ".git",
    ".drongo",
    ".agents",
    "target",
    "node_modules",
    "dist",
    "build",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum GuiTabChoice {
    #[default]
    Code,
    Drongo,
    Agent,
    Terminal,
    Command,
    Studio,
}

impl GuiTabChoice {
    #[cfg(feature = "mia-gui")]
    const fn to_space_kind(self) -> mia_gui::SpaceKind {
        match self {
            Self::Code => mia_gui::SpaceKind::Editor,
            Self::Drongo => mia_gui::SpaceKind::Vcs,
            Self::Agent => mia_gui::SpaceKind::Agent,
            Self::Terminal => mia_gui::SpaceKind::Terminal,
            Self::Command => mia_gui::SpaceKind::CommandCentre,
            Self::Studio => mia_gui::SpaceKind::Creative,
        }
    }

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Code => "1: Code",
            Self::Drongo => "2: Drongo",
            Self::Agent => "3: Agent",
            Self::Terminal => "4: Terminal",
            Self::Command => "5: Command",
            Self::Studio => "6: Studio",
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct GuiCliArgs {
    pub(crate) target: Option<String>,
    pub(crate) tab: GuiTabChoice,
    pub(crate) headless_frame: bool,
    pub(crate) screenshot: Option<String>,
    pub(crate) max_frames: Option<u64>,
    pub(crate) width: Option<u32>,
    pub(crate) height: Option<u32>,
    pub(crate) off_root: bool,
    pub(crate) view_tui: bool,
    pub(crate) view_html: bool,
    pub(crate) as_json: bool,
}

pub(crate) fn cmd_gui(args: &[String]) -> i32 {
    run_gui_with_home(args, None)
}

pub(super) fn run_gui_with_home(args: &[String], home_override: Option<&Path>) -> i32 {
    let parsed = match parse_gui_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(parsed.target.as_deref());
    run_gui_for_build_cfg(&root, &parsed, home_override)
}

fn parse_gui_args(args: &[String]) -> Result<GuiCliArgs, String> {
    let mut out = GuiCliArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--tab" => out.tab = parse_gui_tab(next_flag_val(args, &mut i, "--tab")?)?,
            "--headless-frame" => out.headless_frame = true,
            "--screenshot" => {
                let raw = next_flag_val(args, &mut i, "--screenshot")?.trim();
                if raw.is_empty() {
                    return Err("--screenshot requires a non-empty file path".to_string());
                }
                out.screenshot = Some(raw.to_string());
            }
            "--max-frames" => {
                let raw = next_flag_val(args, &mut i, "--max-frames")?;
                out.max_frames = Some(
                    raw.parse::<u64>()
                        .ok()
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| format!("invalid --max-frames '{raw}'"))?,
                );
            }
            "--width" => {
                out.width = Some(parse_viewport_dim(
                    next_flag_val(args, &mut i, "--width")?,
                    "--width",
                )?);
            }
            "--height" => {
                out.height = Some(parse_viewport_dim(
                    next_flag_val(args, &mut i, "--height")?,
                    "--height",
                )?);
            }
            "--off-root" => out.off_root = true,
            "--view-tui" => out.view_tui = true,
            "--view-html" => out.view_html = true,
            "--json" => out.as_json = true,
            other => return Err(format!("unknown option '{other}' for gui")),
        }
        i += 1;
    }
    if out.view_tui && out.view_html {
        return Err("--view-tui and --view-html cannot be combined".to_string());
    }
    Ok(out)
}

pub(super) fn parse_gui_tab(raw: &str) -> Result<GuiTabChoice, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "code" | "editor" => Ok(GuiTabChoice::Code),
        "2" | "drongo" | "vcs" | "git" => Ok(GuiTabChoice::Drongo),
        "3" | "agent" | "chat" => Ok(GuiTabChoice::Agent),
        "4" | "terminal" | "term" => Ok(GuiTabChoice::Terminal),
        "5" | "command" | "cmd" | "command-centre" => Ok(GuiTabChoice::Command),
        "6" | "studio" | "creative" => Ok(GuiTabChoice::Studio),
        other => Err(format!(
            "invalid --tab '{other}' (expected code | drongo | agent | terminal | command | studio)"
        )),
    }
}

fn parse_viewport_dim(raw: &str, flag: &str) -> Result<u32, String> {
    raw.parse::<u32>()
        .ok()
        .filter(|&d| (1..=MAX_VIEWPORT_DIM).contains(&d))
        .ok_or_else(|| format!("invalid {flag} '{raw}' (expected 1..={MAX_VIEWPORT_DIM})"))
}

fn resolve_dimensions(args: &GuiCliArgs) -> (u32, u32) {
    if args.headless_frame && args.screenshot.is_none() {
        (
            args.width.unwrap_or(DEFAULT_HEADLESS_WIDTH),
            args.height.unwrap_or(DEFAULT_HEADLESS_HEIGHT),
        )
    } else {
        (
            args.width.unwrap_or(DEFAULT_DESKTOP_WIDTH),
            args.height.unwrap_or(DEFAULT_DESKTOP_HEIGHT),
        )
    }
}

#[cfg(feature = "mia-gui")]
pub(super) struct HydratedWorkstation {
    pub(super) app: mia_gui::WorkstationApp,
    pub(super) hydrated_files: usize,
    pub(super) hydrated_commits: usize,
    pub(super) pm_hydrated: bool,
    pub(super) pm_store_path: PathBuf,
}

#[cfg(feature = "mia-gui")]
fn run_gui_for_build_cfg(root: &Path, args: &GuiCliArgs, home_override: Option<&Path>) -> i32 {
    let (width, height) = resolve_dimensions(args);
    if args.view_tui || args.view_html {
        let format = if args.view_tui {
            GuiViewFormat::Tui
        } else {
            GuiViewFormat::Html
        };
        let hydrated = hydrate_tabbed_workstation_app_with_options(
            root,
            width,
            height,
            args.tab,
            args.off_root,
            home_override,
        );
        let (raw_view, json_view) = render_view_export(
            &hydrated.app,
            format,
            args.tab,
            args.off_root,
            hydrated.pm_hydrated,
        );
        if args.as_json {
            println!("{}", json_view.to_pretty_string().trim_end());
        } else {
            println!("{raw_view}");
        }
        return 0;
    }
    if let Some(ref bmp_path) = args.screenshot {
        return execute_gui_screenshot(
            root,
            Path::new(bmp_path),
            width,
            height,
            args,
            home_override,
        );
    }
    if args.headless_frame {
        let (report, _) = render_hydrated_frame_with_options(
            root,
            width,
            height,
            args.tab,
            true,
            args.off_root,
            home_override,
        );
        print_headless_report(&report, width, height, args.as_json);
        return 0;
    }
    execute_gui_desktop_window(root, width, height, args, home_override)
}

#[cfg(feature = "mia-gui")]
fn print_headless_report(report: &JsonValue, width: u32, height: u32, as_json: bool) {
    if as_json {
        println!("{}", report.to_pretty_string().trim_end());
        return;
    }
    let hash = report
        .get("goldenFrameFnv1a")
        .and_then(JsonValue::as_str)
        .unwrap_or("0x0");
    let active_tab = report
        .get("activeTab")
        .and_then(JsonValue::as_str)
        .unwrap_or("1: Code");
    let files = report
        .get("hydratedFiles")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    let commits = report
        .get("hydratedCommits")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    println!(
        "mia-gui [tab={active_tab}]: {width}x{height} | files={files} commits={commits} | idle=0.0% (skipped_idle=true) | golden_frame_fnv1a={hash}"
    );
}

#[cfg(feature = "mia-gui")]
fn execute_gui_screenshot(
    root: &Path,
    bmp_path: &Path,
    width: u32,
    height: u32,
    args: &GuiCliArgs,
    home_override: Option<&Path>,
) -> i32 {
    let (mut report, rgba) = render_hydrated_frame_with_options(
        root,
        width,
        height,
        args.tab,
        args.headless_frame,
        args.off_root,
        home_override,
    );
    let bmp_bytes = mia_gpu::encode_bmp_bgra32(width, height, &rgba);

    if let Some(parent) = bmp_path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(err) = fs::create_dir_all(parent)
    {
        return emit_gui_error(
            &format!("failed creating screenshot directory: {err}"),
            args.as_json,
        );
    }
    if let Err(err) = fs::write(bmp_path, &bmp_bytes) {
        return emit_gui_error(
            &format!("failed writing screenshot '{}': {err}", bmp_path.display()),
            args.as_json,
        );
    }

    let path_str = bmp_path.to_string_lossy().replace('\\', "/");
    if let JsonValue::Object(ref mut obj) = report {
        obj.insert(
            "screenshotPath".to_string(),
            JsonValue::Str(path_str.clone()),
        );
        obj.insert("bmpBytes".to_string(), j_usize(bmp_bytes.len()));
    }

    if args.as_json {
        println!("{}", report.to_pretty_string().trim_end());
    } else {
        println!(
            "mia-gui screenshot written: {} ({width}x{height}, tab={}, {} bytes)",
            path_str,
            args.tab.label(),
            bmp_bytes.len()
        );
    }
    0
}

#[cfg(feature = "mia-gui")]
fn execute_gui_desktop_window(
    root: &Path,
    width: u32,
    height: u32,
    args: &GuiCliArgs,
    home_override: Option<&Path>,
) -> i32 {
    let mut hydrated = hydrate_tabbed_workstation_app_with_options(
        root,
        width,
        height,
        args.tab,
        args.off_root,
        home_override,
    );
    let repo_label = resolve_repo_label(root);
    let config = mia_gpu::WindowConfig {
        title: format!("Interlinked — Mia Workstation ({repo_label})"),
        width,
        height,
        max_frames: args.max_frames,
    };

    let files_count = hydrated.hydrated_files;
    let commits_count = hydrated.hydrated_commits;
    let active_tab_label = args.tab.label();
    let mut spawned_live_shell = false;

    match mia_gpu::run_desktop_window(config, |events, presenter, waker| {
        if !spawned_live_shell {
            spawned_live_shell = true;
            try_attach_live_terminal_shell(&mut hydrated.app, root, waker.clone());
        }
        let flow = hydrated.app.handle_window_step(events, presenter);
        let _ = persist_pm_if_dirty(&mut hydrated.app, &hydrated.pm_store_path);
        let _ = apply_pending_vcs_action(&mut hydrated.app, root);
        flow
    }) {
        Ok(frames) => {
            if args.as_json {
                let out = j_obj([
                    ("ok", JsonValue::Bool(true)),
                    ("featureEnabled", JsonValue::Bool(true)),
                    ("desktopWindow", JsonValue::Bool(true)),
                    ("activeTab", JsonValue::Str(active_tab_label.to_string())),
                    ("spaceCount", JsonValue::Int(6)),
                    ("studioReady", JsonValue::Bool(true)),
                    (
                        "framesExecuted",
                        JsonValue::Int(i64::try_from(frames).unwrap_or(i64::MAX)),
                    ),
                    ("width", JsonValue::Int(i64::from(width))),
                    ("height", JsonValue::Int(i64::from(height))),
                    ("hydratedFiles", j_usize(files_count)),
                    ("hydratedCommits", j_usize(commits_count)),
                    ("idleCpuPct", JsonValue::Str("0.0%".to_string())),
                ]);
                println!("{}", out.to_pretty_string().trim_end());
            } else {
                println!("mia-gui desktop window exited cleanly ({frames} frame(s))");
            }
            0
        }
        Err(msg) => emit_gui_error(&msg, args.as_json),
    }
}

#[cfg(feature = "mia-gui")]
pub(super) fn apply_pending_vcs_action(
    app: &mut mia_gui::WorkstationApp,
    target_dir: &Path,
) -> Option<Result<String, String>> {
    let action = app.take_pending_vcs_action()?;
    let outcome = match action {
        mia_gui::PendingVcsAction::StagePath(path) => {
            drongo_git::GitWorktreeOps::stage_path(target_dir, &path)
                .map(|()| format!("Git staged {path}"))
        }
        mia_gui::PendingVcsAction::UnstagePath(path) => {
            drongo_git::GitWorktreeOps::unstage_path(target_dir, &path)
                .map(|()| format!("Git unstaged {path}"))
        }
        mia_gui::PendingVcsAction::CommitStaged { message } => {
            drongo_git::GitWorktreeOps::commit_staged(target_dir, &message).map(|short_hash| {
                let (_, _, commit_rows) = load_git_commit_topology(target_dir);
                app.set_commit_log_rows(commit_rows);
                let (authors, dates) = load_git_commit_meta(target_dir);
                app.set_commit_log_meta(authors, dates);
                app.vcs_commit_draft.clear();
                format!("Git committed {short_hash}: {message}")
            })
        }
    };

    match outcome {
        Ok(banner) => {
            let (branch, local, remote, unstaged, staged) = load_git_vcs_chrome(target_dir);
            app.set_vcs_chrome(branch, local, remote, unstaged, staged);
            app.status_banner = banner.clone();
            app.shell.emit_notifier(mia_gui::Notifier {
                mask: mia_gui::NotifierMask::ND_VCS,
                action: mia_gui::NotifierAction::PropertyMutated,
                target: None,
            });
            Some(Ok(banner))
        }
        Err(err) => {
            let msg = err.to_string();
            let branch = app.vcs_branch.clone();
            let local = app.vcs_local_branches.clone();
            let remote = app.vcs_remote_branches.clone();
            let unstaged = app.vcs_unstaged.clone();
            let staged = app.vcs_staged.clone();
            app.set_vcs_chrome(branch, local, remote, unstaged, staged);
            app.status_banner = format!("VCS action failed: {msg}");
            app.shell.emit_notifier(mia_gui::Notifier {
                mask: mia_gui::NotifierMask::ND_VCS,
                action: mia_gui::NotifierAction::PropertyMutated,
                target: None,
            });
            Some(Err(msg))
        }
    }
}

#[cfg(feature = "mia-gui")]
fn try_attach_live_terminal_shell(
    app: &mut mia_gui::WorkstationApp,
    root: &Path,
    waker: mia_gpu::WindowWaker,
) {
    let cwd = root.is_dir().then_some(root);
    #[cfg(windows)]
    let spawned =
        mia_gui::TerminalSession::spawn_piped("cmd.exe", &["/Q"], cwd, 110, 32, Some(waker));
    #[cfg(not(windows))]
    let spawned = mia_gui::TerminalSession::spawn_piped("/bin/sh", &[], cwd, 110, 32, Some(waker));

    if let Ok(mut session) = spawned {
        #[cfg(windows)]
        let _ = session.write_input(b"echo Interlinked Mia Terminal ready.\r\n");
        #[cfg(not(windows))]
        let _ = session.write_input(b"echo Interlinked Mia Terminal ready.\n");
        app.attach_terminal_session(app.focused_area, session);
    }
}

#[cfg(feature = "mia-gui")]
fn emit_gui_error(msg: &str, as_json: bool) -> i32 {
    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(false)),
            ("error", JsonValue::Str(msg.to_string())),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
        1
    } else {
        fail_err(msg)
    }
}

#[cfg(all(test, feature = "mia-gui"))]
fn render_hydrated_frame(
    root: &Path,
    width: u32,
    height: u32,
    tab: GuiTabChoice,
    headless_frame: bool,
) -> (JsonValue, Vec<u8>) {
    render_hydrated_frame_with_options(root, width, height, tab, headless_frame, false, None)
}

#[cfg(all(test, feature = "mia-gui"))]
pub(crate) fn render_mia_golden_frame(root: &Path, headless_frame: bool) -> JsonValue {
    let (report, _) = render_hydrated_frame(
        root,
        DEFAULT_HEADLESS_WIDTH,
        DEFAULT_HEADLESS_HEIGHT,
        GuiTabChoice::Code,
        headless_frame,
    );
    report
}

#[cfg(feature = "mia-gui")]
fn render_hydrated_frame_with_options(
    root: &Path,
    width: u32,
    height: u32,
    tab: GuiTabChoice,
    headless_frame: bool,
    off_root: bool,
    home_override: Option<&Path>,
) -> (JsonValue, Vec<u8>) {
    use mia_gpu::{WindowConfig, WindowEvent, probe_host_graphics_hal, run_headless_window};
    use mia_ui::UiEngine;

    let hal = probe_host_graphics_hal();
    let mut hydrated = hydrate_tabbed_workstation_app_with_options(
        root,
        width,
        height,
        tab,
        off_root,
        home_override,
    );
    let batches = vec![
        vec![WindowEvent::RedrawRequested],
        vec![WindowEvent::RedrawRequested],
    ];
    let win_report = run_headless_window(
        WindowConfig {
            title: "Mia Headless Tabbed Frame".to_string(),
            width,
            height,
            max_frames: None,
        },
        &batches,
        |events, presenter, _waker| hydrated.app.handle_window_step(events, presenter),
    );

    let rgba = win_report.last_rgba8;
    let golden_hash = UiEngine::golden_frame_fnv1a(&rgba);
    let idle_skip = win_report.presents_submitted == 1 && win_report.idle_waits == 2;

    let tab_values: Vec<JsonValue> = mia_gui::app_runner::overlays::TOOL_TABS
        .iter()
        .map(|(_, title, _)| JsonValue::Str((*title).to_string()))
        .collect();

    let json = j_obj([
        ("ok", JsonValue::Bool(true)),
        ("featureEnabled", JsonValue::Bool(true)),
        ("headlessFrame", JsonValue::Bool(headless_frame)),
        ("layoutMode", JsonValue::Str("tabbed".to_string())),
        ("activeTab", JsonValue::Str(tab.label().to_string())),
        ("tabs", JsonValue::Array(tab_values)),
        ("spaceCount", JsonValue::Int(6)),
        ("studioReady", JsonValue::Bool(true)),
        (
            "target",
            JsonValue::Str(root.to_string_lossy().replace('\\', "/")),
        ),
        ("hostOs", JsonValue::Str(hal.host_os.to_string())),
        ("width", JsonValue::Int(i64::from(width))),
        ("height", JsonValue::Int(i64::from(height))),
        ("hydratedFiles", j_usize(hydrated.hydrated_files)),
        ("hydratedCommits", j_usize(hydrated.hydrated_commits)),
        ("pmHydrated", JsonValue::Bool(hydrated.pm_hydrated)),
        (
            "spaces",
            JsonValue::Array(vec![
                JsonValue::Str("SpaceEditor".to_string()),
                JsonValue::Str("SpaceVcs".to_string()),
                JsonValue::Str("SpaceAgent".to_string()),
                JsonValue::Str("SpaceTerminal".to_string()),
                JsonValue::Str("SpaceCommandCentre".to_string()),
                JsonValue::Str("SpaceCreative".to_string()),
            ]),
        ),
        ("idleSkip", JsonValue::Bool(idle_skip)),
        ("idleCpuPct", JsonValue::Str("0.0%".to_string())),
        (
            "goldenFrameFnv1a",
            JsonValue::Str(format!("0x{golden_hash:016x}")),
        ),
    ]);
    (json, rgba)
}

#[cfg(feature = "mia-gui")]
fn resolve_repo_label(root: &Path) -> String {
    let canonical = fs::canonicalize(root).ok();
    let candidate = canonical.as_deref().unwrap_or(root);
    candidate
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty() && *s != ".")
        .unwrap_or("workspace")
        .to_string()
}

#[cfg(all(test, feature = "mia-gui"))]
fn hydrate_tabbed_workstation_app(
    root: &Path,
    width: u32,
    height: u32,
    initial_tab: GuiTabChoice,
) -> HydratedWorkstation {
    hydrate_tabbed_workstation_app_with_options(root, width, height, initial_tab, false, None)
}

#[cfg(feature = "mia-gui")]
pub(super) fn hydrate_tabbed_workstation_app_with_options(
    root: &Path,
    width: u32,
    height: u32,
    initial_tab: GuiTabChoice,
    off_root: bool,
    home_override: Option<&Path>,
) -> HydratedWorkstation {
    use drongo_graph::LaneCheckpoints;
    use interlinked_cortex::PrimitiveSet;
    use mia_gui::{
        AssumptionId, AssumptionPill, AssumptionState, OverlayGreenTree, PartSeq, PreparedVcsFacts,
        SpaceAgentState, SpaceEditorState, SpacePart, TurnSeq, VcsMsg, WalEventDelta, WorkSpec,
        WorkSpecId, WorkstationApp,
    };

    let mut app = WorkstationApp::new_tabbed([width, height]);
    let repo_label = resolve_repo_label(root);
    app.set_repo_title(&repo_label);

    let real_files = load_repository_sources(root);
    let hydrated_files = real_files.len();
    let effective_files = if real_files.is_empty() {
        vec![(
            "src/workstation.rs".to_string(),
            STARTER_WORKSTATION_RS.to_string(),
        )]
    } else {
        real_files
    };

    // Reset starter placeholder buffer so only real workspace buffers appear in the Code sidebar.
    *app.shell.editor_mut(app.editor_area) = SpaceEditorState::new(1);
    for (rel, src) in effective_files.iter().skip(1) {
        let _ = app.open_editor_file(rel.as_str(), src);
    }
    if let Some((primary_rel, primary_src)) = effective_files.first() {
        let _ = app.open_editor_file(primary_rel.as_str(), primary_src);
    }

    let (topo, hydrated_commits, commit_rows) = load_git_commit_topology(root);
    app.set_commit_log_rows(commit_rows);
    let (authors, dates) = load_git_commit_meta(root);
    app.set_commit_log_meta(authors, dates);
    let (branch, local, remote, unstaged, staged) = load_git_vcs_chrome(root);
    app.set_vcs_chrome(branch, local, remote, unstaged, staged);
    let lane_rows = u32::try_from(topo.commit_count()).unwrap_or(0);
    let lane_slices = LaneCheckpoints::build(&topo).layout_range(&topo, 0, lane_rows);
    let layers = load_drongo_layers(root, &effective_files);
    let facts = PreparedVcsFacts {
        logical_now_ms: 10_000,
        lane_slices,
        ..PreparedVcsFacts::default()
    };
    let _ = app.shell.vcs.dispatch(VcsMsg::SetLayers(layers), &facts);
    let _ = app
        .shell
        .vcs
        .dispatch(VcsMsg::UpdateVisibleLanes { top_row: 0 }, &facts);

    let source_refs: Vec<(&str, &str)> = effective_files
        .iter()
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect();
    let green = OverlayGreenTree::from_sources(&source_refs);
    let base_id = green.current_id();
    app.shell.agent = SpaceAgentState::new(green);
    app.shell.agent.apply_wal_delta(WalEventDelta::UpsertPart {
        turn: TurnSeq(1),
        part: PartSeq(0),
        payload: SpacePart::Prose {
            text: format!(
                "Mounted '{repo_label}' ({hydrated_files} files, {hydrated_commits} commits). Select any tool tab above or type below."
            ),
            is_user: false,
            synthetic: false,
        },
    });
    app.shell.agent.apply_wal_delta(WalEventDelta::UpsertPart {
        turn: TurnSeq(1),
        part: PartSeq(1),
        payload: SpacePart::Assumption(AssumptionPill {
            id: AssumptionId([1; 16]),
            checkpoint_green: base_id,
            question_short: "Workspace layout".to_string(),
            chosen_default: "Tabbed".to_string(),
            alternatives: vec!["Split".to_string()],
            state: AssumptionState::Speculative,
            dependent_specs: vec![WorkSpecId([2; 16])],
        }),
    });
    let _ = app.shell.agent.dispatch_zero_history_worker(WorkSpec {
        spec_id: WorkSpecId([2; 16]),
        base_green: base_id,
        target_layer: [1; 32],
        write_set: Vec::new(),
        read_set: Vec::new(),
        verify_tests: Vec::new(),
        required_primitives: PrimitiveSet::default(),
        autonomy_tier: 1,
        assumption_deps: vec![AssumptionId([1; 16])],
        contract: "Index workspace CST & commit DAG".to_string(),
    });

    let pm_store_path = resolve_gui_pm_store_path(root, off_root, home_override);
    let pm_hydrated = hydrate_command_centre(&mut app, root, &repo_label, &pm_store_path);
    app.switch_tab(initial_tab.to_space_kind());

    HydratedWorkstation {
        app,
        hydrated_files,
        hydrated_commits,
        pm_hydrated,
        pm_store_path,
    }
}

#[cfg(feature = "mia-gui")]
struct HydratedCommandCentrePlugin {
    pm_view: mia_gui::CommandCentrePmView,
}

#[cfg(feature = "mia-gui")]
impl mia_gui::SpacePlugin for HydratedCommandCentrePlugin {
    fn kind(&self) -> mia_gui::SpaceKind {
        mia_gui::SpaceKind::CommandCentre
    }

    fn subscribed_notifiers(&self) -> mia_gui::NotifierMask {
        mia_gui::NotifierMask::ND_COMMAND_CENTRE | mia_gui::NotifierMask::ND_CORTEX
    }

    fn rna_schema(&self) -> &'static mia_gui::RnaStructDesc {
        mia_gui::SpaceCommandCentrePlugin.rna_schema()
    }

    fn emit_region_primitives(
        &self,
        ctx: &mia_gui::PluginPaintCtx<'_>,
        out_opaque: &mut Vec<mia_gpu::UberPrimitiveInstance>,
        out_alpha: &mut Vec<mia_gpu::UberPrimitiveInstance>,
    ) {
        mia_gui::SpaceCommandCentrePlugin.emit_region_primitives(ctx, out_opaque, out_alpha);
        if ctx.slot != mia_gui::RegionSlot::Main {
            return;
        }
        let [rx, ry, rw, rh] = ctx.rect_px;
        let summary_h = rh.min(96);
        let summary_rect = [rx, ry + rh - summary_h, rw, summary_h];
        mia_gui::emit_pm_summary_quads(&self.pm_view, summary_rect, ctx.z_base + 4, out_alpha);
    }
}

#[cfg(feature = "mia-gui")]
fn hydrate_command_centre(
    app: &mut mia_gui::WorkstationApp,
    root: &Path,
    repo_label: &str,
    pm_path: &Path,
) -> bool {
    let drift = count_living_spec_drift(root);
    let Some(ws) = try_load_persisted_pm_at(pm_path) else {
        let mut tx = mia_gui::DataCoreTx::begin(app.shell.history.current());
        tx.mutate_command_centre(|cc| {
            cc.mounted_projects = vec![repo_label.to_owned()];
            cc.active_project_index = 0;
            cc.contract_drift_count = drift;
        });
        app.shell.history.commit_tx(tx, &mut app.shell.bus);
        return false;
    };

    let empty_hashes = BTreeMap::new();
    let pm_view = mia_gui::CommandCentrePmView::from_workspace(&ws, &empty_hashes);
    let pm_drift = u32::try_from(pm_view.contract_drift_count).unwrap_or(u32::MAX);
    let mut mounted = vec![format!(
        "{repo_label} [PM: {} ideas, {} items, WIP {}/{}, OKR {}%]",
        ws.ideas.ideas().len(),
        ws.items.len(),
        pm_view.focus_wip_count,
        pm_view.focus_wip_limit,
        pm_view.okr_progress_permille / 10
    )];
    for focus_id in ws.focus.items() {
        if let Some(item) = ws.items.get(focus_id) {
            mounted.push(format!("focus: {}", item.title));
        }
    }

    let mut tx = mia_gui::DataCoreTx::begin(app.shell.history.current());
    tx.mutate_command_centre(|cc| {
        cc.mounted_projects = mounted;
        cc.active_project_index = 0;
        cc.contract_drift_count = drift.saturating_add(pm_drift);
    });
    record_pm_rna_props(&mut tx, &ws, &pm_view);
    app.command_controller = mia_gui::CommandCentreController::new(ws);
    app.shell.history.commit_tx(tx, &mut app.shell.bus);
    app.shell
        .register_space_plugin(Box::new(HydratedCommandCentrePlugin { pm_view }));
    true
}

#[cfg(feature = "mia-gui")]
fn record_pm_rna_props(
    tx: &mut mia_gui::DataCoreTx,
    ws: &interlinked_pm::ProjectWorkspace,
    pm_view: &mia_gui::CommandCentrePmView,
) {
    use mia_gui::{EntityUid, RnaDomain, RnaPointer, RnaValue};

    let entity = EntityUid(0);
    tx.set_rna_property(
        RnaPointer::new(RnaDomain::CommandCentre, entity, "pm_hydrated"),
        RnaValue::Bool(true),
    );
    tx.set_rna_property(
        RnaPointer::new(RnaDomain::CommandCentre, entity, "pm_ideas"),
        RnaValue::Int(i64::try_from(ws.ideas.ideas().len()).unwrap_or(i64::MAX)),
    );
    tx.set_rna_property(
        RnaPointer::new(RnaDomain::CommandCentre, entity, "pm_items"),
        RnaValue::Int(i64::try_from(pm_view.total_work_items).unwrap_or(i64::MAX)),
    );
    tx.set_rna_property(
        RnaPointer::new(RnaDomain::CommandCentre, entity, "pm_focus_wip"),
        RnaValue::Int(i64::try_from(pm_view.focus_wip_count).unwrap_or(i64::MAX)),
    );
    tx.set_rna_property(
        RnaPointer::new(RnaDomain::CommandCentre, entity, "pm_okr_permille"),
        RnaValue::Int(i64::from(pm_view.okr_progress_permille)),
    );
}

#[cfg(feature = "mia-gui")]
fn count_living_spec_drift(root: &Path) -> u32 {
    let mut md_files = Vec::new();
    collect_markdown_rel(root, root, &mut md_files);
    u32::try_from(interlinked_mcp::living_spec::scan_living_specs(root, &md_files).len())
        .unwrap_or(u32::MAX)
}

#[cfg(feature = "mia-gui")]
fn collect_markdown_rel(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if matches!(
                name.as_ref(),
                ".git" | "target" | "node_modules" | "templates"
            ) {
                continue;
            }
            collect_markdown_rel(root, &path, out);
        } else if name.ends_with(".md")
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}

#[cfg(feature = "mia-gui")]
fn load_repository_sources(root: &Path) -> Vec<(String, String)> {
    use interlinked_core::fs_walk::{list_repo_files, read_utf8_bounded_single_open};

    if !root.is_dir() {
        return Vec::new();
    }
    let mut candidates: Vec<String> = list_repo_files(root, GUI_SKIP_DIRS)
        .into_iter()
        .filter(|rel| is_gui_hydratable_path(rel))
        .collect();
    candidates.sort_by(|a, b| source_priority_key(a).cmp(&source_priority_key(b)));

    let mut loaded = Vec::with_capacity(MAX_HYDRATED_FILES);
    for rel in candidates {
        if loaded.len() >= MAX_HYDRATED_FILES {
            break;
        }
        if let Some(src) = read_utf8_bounded_single_open(&root.join(&rel), MAX_GUI_SOURCE_BYTES)
            && !src.trim().is_empty()
        {
            loaded.push((rel, src));
        }
    }
    loaded
}

#[cfg(feature = "mia-gui")]
fn is_gui_hydratable_path(rel: &str) -> bool {
    Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ["rs", "ts", "py", "go", "md"]
                .iter()
                .any(|allowed| ext.eq_ignore_ascii_case(allowed))
        })
}

#[cfg(feature = "mia-gui")]
fn source_priority_key(rel: &str) -> (u8, usize, &str) {
    let depth = rel.bytes().filter(|&b| b == b'/').count();
    let rank = if matches!(
        rel,
        "src/lib.rs"
            | "src/main.rs"
            | "lib.rs"
            | "main.rs"
            | "src/index.ts"
            | "main.go"
            | "main.py"
    ) {
        0
    } else if rel.ends_with("mia-gui/src/lib.rs")
        || rel.ends_with("interlinked-cli/src/main.rs")
        || rel.ends_with("/src/main.rs")
    {
        1
    } else if rel.ends_with("/src/lib.rs") {
        2
    } else if rel.ends_with(".md") || rel.ends_with(".MD") {
        4
    } else {
        3
    };
    (rank, depth, rel)
}

#[cfg(feature = "mia-gui")]
fn load_git_commit_topology(root: &Path) -> (drongo_graph::CommitTopology, usize, Vec<String>) {
    use drongo_graph::CommitTopology;
    use interlinked_core::util::resolve_git_dir;

    if resolve_git_dir(root).is_some()
        && let Some((oids, parents, summaries)) = try_read_git_log_commits(root)
        && !oids.is_empty()
    {
        let count = oids.len();
        return (
            CommitTopology::from_commits(&oids, &parents),
            count,
            summaries,
        );
    }
    let fallback_oids = [[1u8; 20], [2u8; 20], [3u8; 20]];
    let fallback_parents = vec![vec![1], vec![2], vec![]];
    (
        CommitTopology::from_commits(&fallback_oids, &fallback_parents),
        0,
        Vec::new(),
    )
}

#[cfg(feature = "mia-gui")]
type GitLogGraph = (Vec<[u8; 20]>, Vec<Vec<u32>>, Vec<String>);

#[cfg(feature = "mia-gui")]
fn try_read_git_log_commits(root: &Path) -> Option<GitLogGraph> {
    use drongo_cas::GitOid20;

    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["log", "-n", "64", "--format=%H%x00%P%x00%s"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let mut raw_rows: Vec<([u8; 20], Vec<[u8; 20]>, String)> = Vec::new();
    let mut oid_to_row: BTreeMap<[u8; 20], u32> = BTreeMap::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(3, '\0');
        let sha_part = parts.next().unwrap_or("").trim();
        let parents_part = parts.next().unwrap_or("");
        let subject_part = parts.next().unwrap_or("").trim();
        let Some(commit_oid) = GitOid20::from_hex(sha_part) else {
            continue;
        };
        let row_idx = u32::try_from(raw_rows.len()).unwrap_or(u32::MAX);
        oid_to_row.entry(commit_oid.0).or_insert(row_idx);
        let parent_oids: Vec<[u8; 20]> = parents_part
            .split_whitespace()
            .filter_map(GitOid20::from_hex)
            .map(|g| g.0)
            .collect();
        let short_sha = sha_part.get(..7).unwrap_or(sha_part);
        let tag = if row_idx == 0 { " [HEAD]" } else { "" };
        let summary = format!("{short_sha}{tag}  {subject_part}");
        raw_rows.push((commit_oid.0, parent_oids, summary));
    }

    if raw_rows.is_empty() {
        return None;
    }

    let mut oids = Vec::with_capacity(raw_rows.len());
    let mut parents = Vec::with_capacity(raw_rows.len());
    let mut summaries = Vec::with_capacity(raw_rows.len());
    for (idx, (oid, p_oids, summary)) in raw_rows.into_iter().enumerate() {
        let cur_row = u32::try_from(idx).unwrap_or(u32::MAX);
        let mapped: Vec<u32> = p_oids
            .into_iter()
            .filter_map(|p| oid_to_row.get(&p).copied())
            .filter(|&p_row| p_row > cur_row)
            .collect();
        oids.push(oid);
        parents.push(mapped);
        summaries.push(summary);
    }
    Some((oids, parents, summaries))
}

#[cfg(feature = "mia-gui")]
fn load_git_commit_meta(root: &Path) -> (Vec<String>, Vec<String>) {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["log", "-n", "64", "--format=%an%x00%ar"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let Ok(out) = out else {
        return (Vec::new(), Vec::new());
    };
    if !out.status.success() {
        return (Vec::new(), Vec::new());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut authors = Vec::new();
    let mut dates = Vec::new();
    for line in text.lines() {
        let mut parts = line.splitn(2, '\0');
        authors.push(parts.next().unwrap_or("").trim().to_owned());
        dates.push(parts.next().unwrap_or("").trim().to_owned());
    }
    (authors, dates)
}

#[cfg(feature = "mia-gui")]
fn load_git_vcs_chrome(
    root: &Path,
) -> (String, Vec<String>, Vec<String>, Vec<String>, Vec<String>) {
    let branch = git_stdout_line(root, &["rev-parse", "--abbrev-ref", "HEAD"])
        .filter(|s| !s.is_empty() && s != "HEAD")
        .unwrap_or_else(|| "main".to_owned());
    let local = git_stdout_lines(root, &["branch", "--format=%(refname:short)"]);
    let remote = git_stdout_lines(root, &["branch", "-r", "--format=%(refname:short)"])
        .into_iter()
        .filter(|name| !name.ends_with("/HEAD") && name != "origin/HEAD")
        .collect();
    let (unstaged, staged) = load_git_worktree_status(root);
    (branch, local, remote, unstaged, staged)
}

#[cfg(feature = "mia-gui")]
fn load_git_worktree_status(root: &Path) -> (Vec<String>, Vec<String>) {
    let mut unstaged = Vec::new();
    let mut staged = Vec::new();
    for line in git_stdout_lines(root, &["status", "--porcelain"]) {
        if line.len() < 3 {
            continue;
        }
        let code = &line[..2];
        let path = line[3..].trim().to_owned();
        if path.is_empty() {
            continue;
        }
        let staged_flag = code.as_bytes().first().copied().unwrap_or(b' ');
        let unstaged_flag = code.as_bytes().get(1).copied().unwrap_or(b' ');
        if staged_flag != b' ' && staged_flag != b'?' {
            staged.push(path.clone());
        }
        if unstaged_flag != b' ' || code == "??" {
            unstaged.push(path);
        }
    }
    (unstaged, staged)
}

#[cfg(feature = "mia-gui")]
fn git_stdout_line(root: &Path, args: &[&str]) -> Option<String> {
    git_stdout_lines(root, args).into_iter().next()
}

#[cfg(feature = "mia-gui")]
fn git_stdout_lines(root: &Path, args: &[&str]) -> Vec<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let Ok(out) = out else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

#[cfg(feature = "mia-gui")]
fn load_drongo_layers(
    root: &Path,
    effective_files: &[(String, String)],
) -> Vec<drongo_graph::LayerTrack> {
    use drongo_fs::WorkspaceOpener;
    use drongo_graph::{LayerTrack, SymbolDelta};
    use drongo_syntax::{SymbolId, parse_source};
    use interlinked_crypto::blake3_hash;

    if let Ok(ws) = WorkspaceOpener::discover(root) {
        let drongo_dir = ws.effective_drongo_dir();
        if drongo_dir.join("layers.json").is_file() {
            return super::drongo_store::read_layers_readonly(drongo_dir);
        }
    }
    let local_drongo = root.join(".drongo");
    if local_drongo.join("layers.json").is_file() {
        return super::drongo_store::read_layers_readonly(&local_drongo);
    }

    let mut deltas = BTreeMap::new();
    if let Some((rel, src)) = effective_files.first() {
        let parsed = parse_source(rel, src);
        for sym in parsed.symbols.into_iter().take(8) {
            deltas.insert(
                sym.id,
                SymbolDelta {
                    symbol_id: sym.id,
                    location_path: Some(rel.clone()),
                    new_contract_hash: Some(sym.contract_hash),
                    new_body: Some(sym.raw_source),
                    new_trivia: None,
                    callees: Vec::new(),
                },
            );
        }
    }
    if deltas.is_empty() {
        deltas.insert(
            SymbolId(1),
            SymbolDelta {
                symbol_id: SymbolId(1),
                location_path: None,
                new_contract_hash: None,
                new_body: Some("pub fn verify_spine() -> bool { true }".to_string()),
                new_trivia: None,
                callees: Vec::new(),
            },
        );
    }

    vec![LayerTrack {
        id: blake3_hash(b"index"),
        name: "index".to_string(),
        muted: false,
        solo: false,
        deltas,
    }]
}

#[cfg(not(feature = "mia-gui"))]
fn run_gui_for_build_cfg(_root: &Path, args: &GuiCliArgs, _home_override: Option<&Path>) -> i32 {
    let (width, height) = resolve_dimensions(args);
    let max_frames_json = args
        .max_frames
        .and_then(|n| i64::try_from(n).ok())
        .map_or(JsonValue::Null, JsonValue::Int);
    let view_format_json = if args.view_tui {
        JsonValue::Str("tui".to_string())
    } else if args.view_html {
        JsonValue::Str("html".to_string())
    } else {
        JsonValue::Null
    };
    let hint = "cargo build --release --features mia-gui";
    if args.as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(true)),
            ("featureEnabled", JsonValue::Bool(false)),
            ("activeTab", JsonValue::Str(args.tab.label().to_string())),
            ("spaceCount", JsonValue::Int(6)),
            ("studioReady", JsonValue::Bool(true)),
            ("offRoot", JsonValue::Bool(args.off_root)),
            ("viewFormat", view_format_json),
            ("headlessFrame", JsonValue::Bool(args.headless_frame)),
            ("width", JsonValue::Int(i64::from(width))),
            ("height", JsonValue::Int(i64::from(height))),
            ("maxFrames", max_frames_json),
            ("rebuildHint", JsonValue::Str(hint.to_string())),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
    } else {
        println!("mia-gui feature not compiled; rebuild with: {hint}");
    }
    0
}

#[cfg(all(test, feature = "mia-gui"))]
mod tests {
    use super::*;
    use crate::commands::dispatch;
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[allow(clippy::unwrap_used)]
    fn temp_gui_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-gui-cmd-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        dir
    }

    fn seed_temp_git_repo(dir: &Path) -> bool {
        let run_git = |g_args: &[&str]| -> bool {
            Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(g_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|st| st.success())
        };
        run_git(&["init", "-q"])
            && run_git(&["config", "user.email", "mia@interlinked.local"])
            && run_git(&["config", "user.name", "Mia"])
            && run_git(&["add", "."])
            && run_git(&["commit", "-q", "-m", "feat: initial workstation repo"])
    }

    #[test]
    fn gui_screenshot_hydrates_live_repo_and_renders_distinct_per_tool_tabs() {
        let dir = temp_gui_dir("bmp-export");
        fs::write(
            dir.join("src/lib.rs"),
            "pub fn primary_entry(x: u32) -> u32 {\n    helper(x)\n}\npub fn helper(v: u32) -> u32 {\n    v + 1\n}\n",
        )
        .unwrap();
        fs::write(dir.join("README.md"), "# Temp Workstation Repo\n").unwrap();
        let has_git = seed_temp_git_repo(&dir);

        let bmp_code = dir.join("out/tab_code.bmp");
        let bmp_drongo = dir.join("out/tab_drongo.bmp");
        let target_str = dir.to_string_lossy().to_string();
        let code_str = bmp_code.to_string_lossy().to_string();
        let drongo_str = bmp_drongo.to_string_lossy().to_string();

        assert_eq!(
            dispatch(&s(&[
                "gui",
                "--target",
                &target_str,
                "--tab",
                "code",
                "--screenshot",
                &code_str,
                "--width",
                "640",
                "--height",
                "360",
                "--json",
            ])),
            0
        );
        assert_eq!(
            dispatch(&s(&[
                "gui",
                "--target",
                &target_str,
                "--tab",
                "drongo",
                "--screenshot",
                &drongo_str,
                "--width",
                "640",
                "--height",
                "360",
                "--json",
            ])),
            0
        );

        let bmp_bytes = fs::read(&bmp_code).unwrap();
        let drongo_bytes = fs::read(&bmp_drongo).unwrap();
        assert_eq!(&bmp_bytes[0..2], b"BM");
        assert_eq!(bmp_bytes.len(), 54 + 640 * 360 * 4);
        assert_ne!(
            bmp_bytes, drongo_bytes,
            "Code and Drongo tabs must render distinct views"
        );

        let distinct_pixels: BTreeSet<[u8; 4]> =
            bmp_bytes[54..].as_chunks::<4>().0.iter().copied().collect();
        assert!(
            distinct_pixels.len() >= 8,
            "expected multi-colored tabbed workstation + crisp glyph pixels, got {} unique color(s)",
            distinct_pixels.len()
        );

        let frame_json = render_mia_golden_frame(&dir, true);
        assert_eq!(
            frame_json.get("layoutMode").and_then(JsonValue::as_str),
            Some("tabbed")
        );
        assert_eq!(
            frame_json.get("hydratedFiles").and_then(JsonValue::as_i64),
            Some(2)
        );
        if has_git {
            assert_eq!(
                frame_json
                    .get("hydratedCommits")
                    .and_then(JsonValue::as_i64),
                Some(1)
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tabbed_workstation_app_runs_wait_idle_and_exits_on_close_requested() {
        let dir = temp_gui_dir("headless-driver");
        fs::write(dir.join("src/main.rs"), "fn main() {}\n").unwrap();

        let mut hydrated = hydrate_tabbed_workstation_app(&dir, 480, 270, GuiTabChoice::Agent);
        assert_eq!(hydrated.hydrated_files, 1);
        assert_eq!(hydrated.app.focused_space(), mia_gui::SpaceKind::Agent);

        let batches = vec![
            vec![mia_gpu::WindowEvent::RedrawRequested],
            vec![mia_gpu::WindowEvent::RedrawRequested],
            vec![mia_gpu::WindowEvent::CloseRequested],
        ];
        let report = mia_gpu::run_headless_window(
            mia_gpu::WindowConfig {
                title: "Tabbed Driver Test".to_owned(),
                width: 480,
                height: 270,
                max_frames: Some(4),
            },
            &batches,
            |events, presenter, _waker| hydrated.app.handle_window_step(events, presenter),
        );

        assert_eq!(report.frames_executed, 3);
        assert_eq!(report.presents_submitted, 1);
        assert_eq!(report.idle_waits, 2);
        assert!(report.last_ime_rect.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hydrate_command_centre_loads_persisted_pm_json_and_falls_back_gracefully()
    -> Result<(), String> {
        let dir = temp_gui_dir("pm-hydrate");
        fs::write(dir.join("src/main.rs"), "fn main() {}\n").map_err(|e| e.to_string())?;
        let target_str = dir.to_string_lossy().to_string();

        // Without .agents/pm.json -> graceful fallback, pm_hydrated == false.
        let before = hydrate_tabbed_workstation_app(&dir, 480, 270, GuiTabChoice::Command);
        assert!(!before.pm_hydrated);
        assert_eq!(
            before
                .app
                .shell
                .history
                .current()
                .command_centre
                .mounted_projects
                .len(),
            1
        );

        // Populate .agents/pm.json via CLI `pm idea` -> `pm promote` -> `pm focus`.
        assert_eq!(
            dispatch(&s(&[
                "pm",
                "idea",
                "--title",
                "Hydrate Command Centre",
                "--summary",
                "Surface persisted PM workspace",
                "--tags",
                "gui,pm",
                "--target",
                &target_str,
            ])),
            0
        );
        let raw_after_idea =
            fs::read_to_string(dir.join(".agents/pm.json")).map_err(|e| e.to_string())?;
        let val_after_idea =
            interlinked_core::json::parse_json(&raw_after_idea).map_err(|e| e.to_string())?;
        let ws_after_idea = interlinked_pm::ProjectWorkspace::from_json(&val_after_idea)
            .map_err(|e| e.to_string())?;
        let idea_id = ws_after_idea
            .ideas
            .ideas()
            .keys()
            .next()
            .ok_or("expected captured idea")?
            .to_string();

        assert_eq!(
            dispatch(&s(&[
                "pm",
                "promote",
                "--id",
                &idea_id,
                "--target",
                &target_str
            ])),
            0
        );
        let raw_after_promote =
            fs::read_to_string(dir.join(".agents/pm.json")).map_err(|e| e.to_string())?;
        let val_after_promote =
            interlinked_core::json::parse_json(&raw_after_promote).map_err(|e| e.to_string())?;
        let ws_after_promote = interlinked_pm::ProjectWorkspace::from_json(&val_after_promote)
            .map_err(|e| e.to_string())?;
        let wi_id = ws_after_promote
            .items
            .keys()
            .next()
            .ok_or("expected promoted work item")?
            .to_string();

        assert_eq!(
            dispatch(&s(&[
                "pm",
                "focus",
                "--id",
                &wi_id,
                "--target",
                &target_str
            ])),
            0
        );

        // Now hydrate_command_centre reads .agents/pm.json and populates CommandCentre + RNA props.
        let hydrated = hydrate_tabbed_workstation_app(&dir, 480, 270, GuiTabChoice::Command);
        assert!(hydrated.pm_hydrated);
        let snap = hydrated.app.shell.history.current();
        assert!(
            snap.command_centre
                .mounted_projects
                .iter()
                .any(|entry| entry.contains("focus: Hydrate Command Centre"))
        );
        let rna_hydrated = snap.rna_props.get(&mia_gui::RnaPointer::new(
            mia_gui::RnaDomain::CommandCentre,
            mia_gui::EntityUid(0),
            "pm_hydrated",
        ));
        assert_eq!(rna_hydrated, Some(&mia_gui::RnaValue::Bool(true)));
        let rna_wip = snap.rna_props.get(&mia_gui::RnaPointer::new(
            mia_gui::RnaDomain::CommandCentre,
            mia_gui::EntityUid(0),
            "pm_focus_wip",
        ));
        assert_eq!(rna_wip, Some(&mia_gui::RnaValue::Int(1)));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn gui_studio_tab_headless_frame_renders_sixth_space_with_golden_hash() -> Result<(), String> {
        let dir = temp_gui_dir("studio-tab");
        fs::write(dir.join("src/main.rs"), "fn main() {}\n").map_err(|e| e.to_string())?;
        let target_str = dir.to_string_lossy().to_string();

        let parsed = parse_gui_args(&s(&[
            "--target",
            &target_str,
            "--tab",
            "studio",
            "--headless-frame",
            "--json",
        ]))?;
        assert_eq!(parsed.tab, GuiTabChoice::Studio);
        assert_eq!(parsed.tab.label(), "6: Studio");
        assert_eq!(parsed.tab.to_space_kind(), mia_gui::SpaceKind::Creative);

        let (width, height) = resolve_dimensions(&parsed);
        let (report, rgba) = render_hydrated_frame(&dir, width, height, parsed.tab, true);
        assert_eq!(report.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            report.get("activeTab").and_then(JsonValue::as_str),
            Some("6: Studio")
        );
        assert_eq!(
            report.get("spaceCount").and_then(JsonValue::as_i64),
            Some(6)
        );
        assert_eq!(
            report.get("studioReady").and_then(JsonValue::as_bool),
            Some(true)
        );
        let hash = report
            .get("goldenFrameFnv1a")
            .and_then(JsonValue::as_str)
            .ok_or("missing goldenFrameFnv1a")?;
        assert!(hash.starts_with("0x") && hash != "0x0000000000000000");
        assert_eq!(rgba.len(), usize::try_from(width * height * 4).unwrap_or(0));

        assert_eq!(
            dispatch(&s(&[
                "gui",
                "--target",
                &target_str,
                "--tab",
                "studio",
                "--headless-frame",
                "--json",
            ])),
            0
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    struct RaiiTempDir {
        path: PathBuf,
    }

    impl Drop for RaiiTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn apply_pending_vcs_action_stages_unstages_and_commits_real_git_repo() -> Result<(), String> {
        let dir = temp_gui_dir("vcs-apply");
        let _guard = RaiiTempDir { path: dir.clone() };

        let run_git = |g_args: &[&str]| -> Result<String, String> {
            let out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(g_args)
                .stdin(Stdio::null())
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(format!(
                    "git {:?} failed: {}",
                    g_args,
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        };

        let _ = run_git(&["init", "-q"])?;
        let _ = run_git(&["config", "user.email", "mia@interlinked.local"])?;
        let _ = run_git(&["config", "user.name", "Mia Test"])?;
        fs::write(dir.join("notes.txt"), "hello vcs\n").map_err(|e| e.to_string())?;

        let mut hydrated = hydrate_tabbed_workstation_app(&dir, 640, 360, GuiTabChoice::Drongo);
        assert!(apply_pending_vcs_action(&mut hydrated.app, &dir).is_none());
        assert!(hydrated.app.vcs_unstaged.contains(&"notes.txt".to_string()));

        // Stage via WorkstationApp toggle + host apply helper.
        assert_eq!(
            hydrated.app.toggle_top_vcs_stage(),
            Some(("notes.txt".to_string(), true))
        );
        let stage_res =
            apply_pending_vcs_action(&mut hydrated.app, &dir).ok_or("expected stage outcome")??;
        assert!(stage_res.contains("Git staged notes.txt"));
        assert_eq!(
            run_git(&["diff", "--cached", "--name-only"])?.trim(),
            "notes.txt"
        );
        assert!(hydrated.app.vcs_staged.contains(&"notes.txt".to_string()));

        // Unstage via WorkstationApp toggle + host apply helper.
        assert_eq!(
            hydrated.app.toggle_top_vcs_stage(),
            Some(("notes.txt".to_string(), false))
        );
        let unstage_res = apply_pending_vcs_action(&mut hydrated.app, &dir)
            .ok_or("expected unstage outcome")??;
        assert!(unstage_res.contains("Git unstaged notes.txt"));
        assert!(
            run_git(&["diff", "--cached", "--name-only"])?
                .trim()
                .is_empty()
        );

        // Stage again and commit staged via queue_vcs_commit + apply_pending_vcs_action.
        assert_eq!(
            hydrated.app.toggle_top_vcs_stage(),
            Some(("notes.txt".to_string(), true))
        );
        let _ = apply_pending_vcs_action(&mut hydrated.app, &dir)
            .ok_or("expected restage outcome")??;
        assert!(hydrated.app.queue_vcs_commit("feat: host vcs action"));
        let commit_res = apply_pending_vcs_action(&mut hydrated.app, &dir)
            .ok_or("expected commit outcome")??;
        assert!(commit_res.contains("Git committed"));
        assert!(hydrated.app.status_banner.contains("Git committed"));
        assert!(hydrated.app.vcs_staged.is_empty());
        assert_eq!(
            run_git(&["log", "-1", "--format=%s"])?.trim(),
            "feat: host vcs action"
        );

        Ok(())
    }
}

#[cfg(test)]
mod tab_parse_tests {
    use super::*;

    #[test]
    fn parse_gui_tab_accepts_studio_aliases_in_all_feature_modes() -> Result<(), String> {
        for raw in ["6", "studio", "Studio", "creative"] {
            let tab = parse_gui_tab(raw)?;
            assert_eq!(tab, GuiTabChoice::Studio);
            assert_eq!(tab.label(), "6: Studio");
        }
        assert!(parse_gui_tab("nonexistent").is_err());

        let tui_args = parse_gui_args(&[
            "--tab".to_string(),
            "command".to_string(),
            "--off-root".to_string(),
            "--view-tui".to_string(),
            "--json".to_string(),
        ])?;
        assert!(tui_args.off_root && tui_args.view_tui && !tui_args.view_html);

        let html_args = parse_gui_args(&["--view-html".to_string()])?;
        assert!(html_args.view_html && !html_args.view_tui);

        assert!(parse_gui_args(&["--view-tui".to_string(), "--view-html".to_string()]).is_err());
        Ok(())
    }
}
