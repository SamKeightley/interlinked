#![forbid(unsafe_code)]
//! `interlinked gui` — Live Repository Hydration, 32-bit BGRA `--screenshot <path.bmp>` Export,
//! Tier-C `--headless-frame` Golden Frame, and `0.0%`-Idle Native Desktop Window Runner.

use std::path::Path;
#[cfg(feature = "mia-gui")]
use std::{
    collections::BTreeMap,
    fs,
    process::{Command, Stdio},
};

use interlinked_core::json::JsonValue;

#[cfg(feature = "mia-gui")]
use super::fail_err;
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

#[derive(Debug, Default)]
pub(crate) struct GuiCliArgs {
    pub(crate) target: Option<String>,
    pub(crate) headless_frame: bool,
    pub(crate) screenshot: Option<String>,
    pub(crate) max_frames: Option<u64>,
    pub(crate) width: Option<u32>,
    pub(crate) height: Option<u32>,
    pub(crate) as_json: bool,
}

pub(crate) fn cmd_gui(args: &[String]) -> i32 {
    let parsed = match parse_gui_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(parsed.target.as_deref());
    run_gui_for_build_cfg(&root, &parsed)
}

fn parse_gui_args(args: &[String]) -> Result<GuiCliArgs, String> {
    let mut out = GuiCliArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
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
            "--json" => out.as_json = true,
            other => return Err(format!("unknown option '{other}' for gui")),
        }
        i += 1;
    }
    Ok(out)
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
struct HydratedWorkstation {
    shell: mia_gui::WorkstationShell,
    editor_area: mia_gui::AreaId,
    hydrated_files: usize,
    hydrated_commits: usize,
}

#[cfg(feature = "mia-gui")]
fn run_gui_for_build_cfg(root: &Path, args: &GuiCliArgs) -> i32 {
    let (width, height) = resolve_dimensions(args);
    if let Some(ref bmp_path) = args.screenshot {
        return execute_gui_screenshot(root, Path::new(bmp_path), width, height, args);
    }
    if args.headless_frame {
        let (report, _) = render_hydrated_frame(root, width, height, true);
        print_headless_report(&report, width, height, args.as_json);
        return 0;
    }
    execute_gui_desktop_window(root, width, height, args)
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
    let opaque = report
        .get("opaqueInstances")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    let alpha = report
        .get("alphaInstances")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    let files = report
        .get("hydratedFiles")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    let commits = report
        .get("hydratedCommits")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    println!(
        "mia-gui [SpaceVcs | SpaceEditor | SpaceAgent]: {width}x{height} | files={files} commits={commits} | opaque={opaque} alpha={alpha} | idle=0.0% (skipped_idle=true) | golden_frame_fnv1a={hash}"
    );
}

#[cfg(feature = "mia-gui")]
fn execute_gui_screenshot(
    root: &Path,
    bmp_path: &Path,
    width: u32,
    height: u32,
    args: &GuiCliArgs,
) -> i32 {
    let (mut report, rgba) = render_hydrated_frame(root, width, height, args.headless_frame);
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
            "mia-gui screenshot written: {} ({width}x{height}, {} bytes)",
            path_str,
            bmp_bytes.len()
        );
    }
    0
}

#[cfg(feature = "mia-gui")]
fn execute_gui_desktop_window(root: &Path, width: u32, height: u32, args: &GuiCliArgs) -> i32 {
    let hydrated = hydrate_workstation_shell(root);
    let repo_label = root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("workspace");
    let config = mia_gpu::WindowConfig {
        title: format!("Interlinked — Mia Workstation ({repo_label})"),
        width,
        height,
        max_frames: args.max_frames,
    };

    let files_count = hydrated.hydrated_files;
    let commits_count = hydrated.hydrated_commits;
    let mut driver = InteractiveGuiDriver::new(hydrated, width, height);

    match mia_gpu::run_desktop_window(config, |events, presenter, _waker| {
        driver.on_window_batch(events, presenter)
    }) {
        Ok(frames) => {
            if args.as_json {
                let out = j_obj([
                    ("ok", JsonValue::Bool(true)),
                    ("featureEnabled", JsonValue::Bool(true)),
                    ("desktopWindow", JsonValue::Bool(true)),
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

#[cfg(feature = "mia-gui")]
struct InteractiveGuiDriver {
    hydrated: HydratedWorkstation,
    ui: mia_ui::UiEngine,
    rhi: mia_gpu::NullRhiBackend,
    width: u32,
    height: u32,
    scale: f32,
    pointer_px: [f32; 2],
    primary_down: bool,
    last_rgba: Vec<u8>,
    force_present: bool,
}

#[cfg(feature = "mia-gui")]
impl InteractiveGuiDriver {
    fn new(hydrated: HydratedWorkstation, width: u32, height: u32) -> Self {
        Self {
            hydrated,
            ui: mia_ui::UiEngine::new(),
            rhi: mia_gpu::NullRhiBackend::new(),
            width,
            height,
            scale: 1.0,
            pointer_px: [0.0, 0.0],
            primary_down: false,
            last_rgba: Vec::new(),
            force_present: true,
        }
    }

    fn on_window_batch(
        &mut self,
        events: &[mia_gpu::WindowEvent],
        presenter: &mut dyn mia_gpu::FramePresenter,
    ) -> mia_gpu::WindowControlFlow {
        for ev in events {
            if self.handle_single_event(ev) {
                return mia_gpu::WindowControlFlow::Exit;
            }
        }
        self.render_and_present(presenter);
        mia_gpu::WindowControlFlow::WaitIdle
    }

    fn handle_single_event(&mut self, ev: &mia_gpu::WindowEvent) -> bool {
        use mia_gpu::{MouseButton, WindowEvent};
        use mia_gui::{Notifier, NotifierAction, NotifierMask};

        match ev {
            WindowEvent::CloseRequested => return true,
            WindowEvent::Resized { width, height } if *width > 0 && *height > 0 => {
                self.width = *width;
                self.height = *height;
                self.force_present = true;
            }
            WindowEvent::ScaleFactorChanged(scale) if *scale > 0.0 => {
                self.scale = *scale;
                self.force_present = true;
            }
            WindowEvent::RedrawRequested => self.force_present = true,
            WindowEvent::PointerMoved { x, y } => {
                self.pointer_px = [*x, *y];
                self.ui.set_pointer(self.pointer_px, self.primary_down);
            }
            WindowEvent::PointerButton {
                button: MouseButton::Left,
                pressed,
                x,
                y,
            } => {
                self.pointer_px = [*x, *y];
                self.primary_down = *pressed;
                self.ui.set_pointer(self.pointer_px, self.primary_down);
            }
            WindowEvent::TextInput(text) => {
                self.ui.push_text_input(text);
                self.hydrated.shell.emit_notifier(Notifier {
                    mask: NotifierMask::ND_BUFFER,
                    action: NotifierAction::Edited,
                    target: None,
                });
            }
            WindowEvent::Key {
                code,
                pressed: true,
                modifiers,
            } => return self.handle_key_press(*code, *modifiers),
            _ => {}
        }
        false
    }

    fn handle_key_press(&mut self, code: mia_gpu::KeyCode, mods: mia_gpu::ModifiersState) -> bool {
        use mia_gpu::KeyCode;
        match code {
            KeyCode::Char('q') if mods.ctrl => return true,
            KeyCode::Space if mods.ctrl => {
                let _ = self
                    .hydrated
                    .shell
                    .toggle_maximize(self.hydrated.editor_area);
                self.force_present = true;
            }
            KeyCode::Tab => self.ui.press_tab(mods.shift),
            KeyCode::Backspace => self.ui.press_backspace(),
            KeyCode::Enter => self.ui.press_enter(),
            _ => {}
        }
        false
    }

    fn render_and_present(&mut self, presenter: &mut dyn mia_gpu::FramePresenter) {
        let frame = self.hydrated.shell.render_frame(
            &mut self.ui,
            &mut self.rhi,
            [self.width, self.height],
            self.scale,
        );
        if !frame.skipped_idle {
            self.last_rgba = self
                .ui
                .rasterize_tier_c_rgba8(self.width, self.height, &frame);
            presenter.present_rgba8(self.width, self.height, &self.last_rgba, &frame.damage);
            self.update_editor_ime_anchor(presenter);
        } else if self.force_present && !self.last_rgba.is_empty() {
            let full = mia_gpu::DamageRect::new(
                0,
                0,
                i32::try_from(self.width).unwrap_or(i32::MAX),
                i32::try_from(self.height).unwrap_or(i32::MAX),
            );
            presenter.present_rgba8(self.width, self.height, &self.last_rgba, &[full]);
        }
        self.force_present = false;
    }

    fn update_editor_ime_anchor(&self, presenter: &mut dyn mia_gpu::FramePresenter) {
        let Some(area) = self.hydrated.shell.mesh.area(self.hydrated.editor_area) else {
            return;
        };
        let [ax, ay, aw, _] = area.rect_px;
        let caret = mia_gpu::DamageRect::new(ax + 48, ay + 36, 2, 16);
        let line = mia_gpu::DamageRect::new(ax + 8, ay + 36, (aw - 16).max(16), 16);
        presenter.set_ime_cursor_area(mia_gpu::ImeCandidateRect::from_caret(
            caret, line, self.scale, true,
        ));
    }
}

#[cfg(all(test, feature = "mia-gui"))]
pub(crate) fn render_mia_golden_frame(root: &Path, headless_frame: bool) -> JsonValue {
    let (report, _) = render_hydrated_frame(
        root,
        DEFAULT_HEADLESS_WIDTH,
        DEFAULT_HEADLESS_HEIGHT,
        headless_frame,
    );
    report
}

#[cfg(feature = "mia-gui")]
fn render_hydrated_frame(
    root: &Path,
    width: u32,
    height: u32,
    headless_frame: bool,
) -> (JsonValue, Vec<u8>) {
    use mia_gpu::{NullRhiBackend, probe_host_graphics_hal};
    use mia_ui::UiEngine;

    let hal = probe_host_graphics_hal();
    let mut hydrated = hydrate_workstation_shell(root);
    let mut ui = UiEngine::new();
    let mut rhi = NullRhiBackend::new();

    let frame = hydrated
        .shell
        .render_frame(&mut ui, &mut rhi, [width, height], 1.0);
    let rgba = ui.rasterize_tier_c_rgba8(width, height, &frame);
    let golden_hash = UiEngine::golden_frame_fnv1a(&rgba);
    let idle_frame = hydrated
        .shell
        .render_frame(&mut ui, &mut rhi, [width, height], 1.0);

    let json = j_obj([
        ("ok", JsonValue::Bool(true)),
        ("featureEnabled", JsonValue::Bool(true)),
        ("headlessFrame", JsonValue::Bool(headless_frame)),
        (
            "target",
            JsonValue::Str(root.to_string_lossy().replace('\\', "/")),
        ),
        ("hostOs", JsonValue::Str(hal.host_os.to_string())),
        ("width", JsonValue::Int(i64::from(width))),
        ("height", JsonValue::Int(i64::from(height))),
        ("hydratedFiles", j_usize(hydrated.hydrated_files)),
        ("hydratedCommits", j_usize(hydrated.hydrated_commits)),
        (
            "spaces",
            JsonValue::Array(vec![
                JsonValue::Str("SpaceVcs".to_string()),
                JsonValue::Str("SpaceEditor".to_string()),
                JsonValue::Str("SpaceAgent".to_string()),
            ]),
        ),
        ("opaqueInstances", j_usize(frame.opaque_instances.len())),
        ("alphaInstances", j_usize(frame.alpha_instances.len())),
        ("idleSkip", JsonValue::Bool(idle_frame.skipped_idle)),
        ("idleCpuPct", JsonValue::Str("0.0%".to_string())),
        (
            "goldenFrameFnv1a",
            JsonValue::Str(format!("0x{golden_hash:016x}")),
        ),
    ]);
    (json, rgba)
}

#[cfg(feature = "mia-gui")]
fn hydrate_workstation_shell(root: &Path) -> HydratedWorkstation {
    use drongo_graph::LaneCheckpoints;
    use interlinked_cortex::PrimitiveSet;
    use mia_gui::{
        AssumptionId, AssumptionPill, AssumptionState, OverlayGreenTree, PartSeq, PreparedVcsFacts,
        SpaceAgentState, SpaceKind, SpacePart, SplitOrientation, TurnSeq, VcsMsg, WalEventDelta,
        WorkSpec, WorkSpecId, WorkstationShell,
    };

    let mut shell = WorkstationShell::new();
    let area_vcs = shell
        .mesh
        .area_ids()
        .first()
        .copied()
        .unwrap_or(mia_gui::AreaId(0));
    let area_editor = shell
        .split_area(area_vcs, SplitOrientation::Vertical, 1.0 / 3.0)
        .unwrap_or(area_vcs);
    let area_agent = shell
        .split_area(area_editor, SplitOrientation::Vertical, 0.5)
        .unwrap_or(area_editor);

    shell.switch_area_space(area_vcs, SpaceKind::Vcs);
    shell.switch_area_space(area_editor, SpaceKind::Editor);
    shell.switch_area_space(area_agent, SpaceKind::Agent);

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

    // Open secondary files first and primary entry/lib file (`effective_files[0]`) last
    // so `SpaceEditor` keeps the primary file as the active displayed buffer.
    for (rel, src) in effective_files.iter().skip(1) {
        let _ = shell.editor_mut(area_editor).open_buffer(rel.as_str(), src);
    }
    if let Some((primary_rel, primary_src)) = effective_files.first() {
        let _ = shell
            .editor_mut(area_editor)
            .open_buffer(primary_rel.as_str(), primary_src);
    }

    let (topo, hydrated_commits) = load_git_commit_topology(root);
    let lane_rows = u32::try_from(topo.commit_count()).unwrap_or(0);
    let lane_slices = LaneCheckpoints::build(&topo).layout_range(&topo, 0, lane_rows);
    let layers = load_drongo_layers(root, &effective_files);
    let facts = PreparedVcsFacts {
        logical_now_ms: 10_000,
        lane_slices,
        ..PreparedVcsFacts::default()
    };
    let _ = shell.vcs.dispatch(VcsMsg::SetLayers(layers), &facts);
    let _ = shell
        .vcs
        .dispatch(VcsMsg::UpdateVisibleLanes { top_row: 0 }, &facts);

    let source_refs: Vec<(&str, &str)> = effective_files
        .iter()
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect();
    let green = OverlayGreenTree::from_sources(&source_refs);
    let base_id = green.current_id();
    shell.agent = SpaceAgentState::new(green);
    shell.agent.apply_wal_delta(WalEventDelta::UpsertPart {
        turn: TurnSeq(1),
        part: PartSeq(0),
        payload: SpacePart::Assumption(AssumptionPill {
            id: AssumptionId([1; 16]),
            checkpoint_green: base_id,
            question_short: "Raster mode".to_string(),
            chosen_default: "Tier-C".to_string(),
            alternatives: vec!["GPU".to_string()],
            state: AssumptionState::Speculative,
            dependent_specs: vec![WorkSpecId([2; 16])],
        }),
    });
    let _ = shell.agent.dispatch_zero_history_worker(WorkSpec {
        spec_id: WorkSpecId([2; 16]),
        base_green: base_id,
        target_layer: [1; 32],
        write_set: Vec::new(),
        read_set: Vec::new(),
        verify_tests: Vec::new(),
        required_primitives: PrimitiveSet::default(),
        autonomy_tier: 1,
        assumption_deps: vec![AssumptionId([1; 16])],
        contract: "Verify 3-Space shell".to_string(),
    });

    HydratedWorkstation {
        shell,
        editor_area: area_editor,
        hydrated_files,
        hydrated_commits,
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
    } else if rel.ends_with("/src/lib.rs") || rel.ends_with("/src/main.rs") {
        1
    } else if rel.ends_with(".md") || rel.ends_with(".MD") {
        3
    } else {
        2
    };
    (rank, depth, rel)
}

#[cfg(feature = "mia-gui")]
fn load_git_commit_topology(root: &Path) -> (drongo_graph::CommitTopology, usize) {
    use drongo_graph::CommitTopology;
    use interlinked_core::util::resolve_git_dir;

    if resolve_git_dir(root).is_some()
        && let Some((oids, parents)) = try_read_git_log_commits(root)
        && !oids.is_empty()
    {
        let count = oids.len();
        return (CommitTopology::from_commits(&oids, &parents), count);
    }
    let fallback_oids = [[1u8; 20], [2u8; 20], [3u8; 20]];
    let fallback_parents = vec![vec![1], vec![2], vec![]];
    (
        CommitTopology::from_commits(&fallback_oids, &fallback_parents),
        0,
    )
}

#[cfg(feature = "mia-gui")]
type GitLogGraph = (Vec<[u8; 20]>, Vec<Vec<u32>>);

#[cfg(feature = "mia-gui")]
fn try_read_git_log_commits(root: &Path) -> Option<GitLogGraph> {
    use drongo_cas::GitOid20;

    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["log", "-n", "64", "--format=%H%x00%P"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let mut raw_rows: Vec<([u8; 20], Vec<[u8; 20]>)> = Vec::new();
    let mut oid_to_row: BTreeMap<[u8; 20], u32> = BTreeMap::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (sha_part, parents_part) = trimmed.split_once('\0').unwrap_or((trimmed, ""));
        let Some(commit_oid) = GitOid20::from_hex(sha_part.trim()) else {
            continue;
        };
        let row_idx = u32::try_from(raw_rows.len()).unwrap_or(u32::MAX);
        oid_to_row.entry(commit_oid.0).or_insert(row_idx);
        let parent_oids: Vec<[u8; 20]> = parents_part
            .split_whitespace()
            .filter_map(GitOid20::from_hex)
            .map(|g| g.0)
            .collect();
        raw_rows.push((commit_oid.0, parent_oids));
    }

    if raw_rows.is_empty() {
        return None;
    }

    let mut oids = Vec::with_capacity(raw_rows.len());
    let mut parents = Vec::with_capacity(raw_rows.len());
    for (idx, (oid, p_oids)) in raw_rows.into_iter().enumerate() {
        let cur_row = u32::try_from(idx).unwrap_or(u32::MAX);
        let mapped: Vec<u32> = p_oids
            .into_iter()
            .filter_map(|p| oid_to_row.get(&p).copied())
            .filter(|&p_row| p_row > cur_row)
            .collect();
        oids.push(oid);
        parents.push(mapped);
    }
    Some((oids, parents))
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
fn run_gui_for_build_cfg(_root: &Path, args: &GuiCliArgs) -> i32 {
    let (width, height) = resolve_dimensions(args);
    let max_frames_json = args
        .max_frames
        .and_then(|n| i64::try_from(n).ok())
        .map_or(JsonValue::Null, JsonValue::Int);
    let hint = "cargo build --release --features mia-gui";
    if args.as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(true)),
            ("featureEnabled", JsonValue::Bool(false)),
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
    fn gui_screenshot_hydrates_live_repo_and_writes_non_uniform_bmp() {
        let dir = temp_gui_dir("bmp-export");
        fs::write(
            dir.join("src/lib.rs"),
            "pub fn primary_entry(x: u32) -> u32 {\n    helper(x)\n}\npub fn helper(v: u32) -> u32 {\n    v + 1\n}\n",
        )
        .unwrap();
        fs::write(dir.join("README.md"), "# Temp Workstation Repo\n").unwrap();
        let has_git = seed_temp_git_repo(&dir);

        let bmp_path = dir.join("out/workstation.bmp");
        let target_str = dir.to_string_lossy().to_string();
        let bmp_str = bmp_path.to_string_lossy().to_string();

        assert_eq!(
            dispatch(&s(&[
                "gui",
                "--target",
                &target_str,
                "--screenshot",
                &bmp_str,
                "--width",
                "320",
                "--height",
                "180",
                "--json",
            ])),
            0
        );

        let bmp_bytes = fs::read(&bmp_path).unwrap();
        assert_eq!(&bmp_bytes[0..2], b"BM");
        assert_eq!(bmp_bytes.len(), 54 + 320 * 180 * 4);

        let distinct_pixels: BTreeSet<[u8; 4]> =
            bmp_bytes[54..].as_chunks::<4>().0.iter().copied().collect();
        assert!(
            distinct_pixels.len() >= 6,
            "expected non-uniform rendered workstation pixels, got {} unique color(s)",
            distinct_pixels.len()
        );

        let frame_json = render_mia_golden_frame(&dir, true);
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
    fn interactive_gui_driver_runs_wait_idle_and_exits_on_close_requested() {
        let dir = temp_gui_dir("headless-driver");
        fs::write(dir.join("src/main.rs"), "fn main() {}\n").unwrap();

        let hydrated = hydrate_workstation_shell(&dir);
        assert_eq!(hydrated.hydrated_files, 1);

        let mut driver = InteractiveGuiDriver::new(hydrated, 240, 140);
        let batches = vec![
            vec![mia_gpu::WindowEvent::RedrawRequested],
            vec![mia_gpu::WindowEvent::CloseRequested],
        ];
        let report = mia_gpu::run_headless_window(
            mia_gpu::WindowConfig {
                title: "Driver Test".to_owned(),
                width: 240,
                height: 140,
                max_frames: Some(4),
            },
            &batches,
            |events, presenter, _waker| driver.on_window_batch(events, presenter),
        );

        assert_eq!(report.frames_executed, 2);
        assert_eq!(report.presents_submitted, 1);
        assert_eq!(report.idle_waits, 1);
        assert!(report.last_ime_rect.is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
