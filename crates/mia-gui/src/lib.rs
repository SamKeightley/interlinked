//! Blender 6-layer planar `ScrVert`/`ScrEdge`/`ScrArea` GUI workstation shell, `DNA/RNA`,
//! 64-bit `NotifierMask`, 5-tier `Operator` calculus, and clean-room `SpaceEditor`,
//! `SpaceTerminal`, `SpaceVcs`, `SpaceAgent` (+ Phase-7 `SpaceCommandCentre` seam).

#![forbid(unsafe_code)]

pub mod app_runner;
pub mod mv_bridge;
pub mod operator;
pub mod planar_mesh;
pub mod rna_notifier;
pub mod shell;
pub mod space_agent;
pub mod space_command_centre;
pub mod space_creative;
pub mod space_editor;
pub mod space_terminal;
pub mod space_vcs;

pub use app_runner::{PendingVcsAction, SplitterDragState, WorkstationApp};
pub use mv_bridge::WorkstationDispatchBridge;
pub use operator::{
    DispatchTrace, EvalContext, InputEvent, KeyChord, KeyCode, KeyMods, LastOperationRecord,
    OpFlags, OpStatus, Operator, OperatorDescriptor, OperatorRegistry, PollResult, RedoError,
    SpatialGizmoTarget,
};
pub use planar_mesh::{
    ARegion, ActionZone, ActionZoneKind, AreaId, EdgeId, PlanarScreenMesh, RegionSlot, ScrArea,
    ScrEdge, ScrVert, ScreenOverrideMode, SpaceInstance, SpaceKind, SpaceSlot, SpaceViewState,
    SplitOrientation, VertId,
};
pub use rna_notifier::{
    AgentDnaRecord, BufferDnaRecord, CommandCentreDnaRecord, DataCoreHistory, DataCoreSnapshot,
    DataCoreTx, EntityUid, Notifier, NotifierAction, NotifierBus, NotifierMask, RnaDefault,
    RnaDomain, RnaPointer, RnaPropBag, RnaPropFlags, RnaPropType, RnaPropertyDesc, RnaStructDesc,
    RnaValue, VcsDnaRecord,
};
pub use shell::{PluginPaintCtx, SpacePlugin, WorkstationShell};
pub use space_agent::{
    AdvisorCheckpointTrigger, AdvisorReviewCheckpoint, AgentDispatchError, AgentMode, AssumptionId,
    AssumptionOverrideReceipt, AssumptionPill, AssumptionState, CompactionCircuitBreaker,
    DEFAULT_PROVIDER_CACHE_TTL_MS, DrongoAgentTool, GreenSnapshotId, OverlayGreenTree,
    PRUNE_MIN_SAVINGS_TOKENS, PartSeq, PrefixSafePromptEnvelope, QueuedToolCall,
    QuickAskEphemeralReceipt, SpaceAgentState, SpacePart, SymbolWritePrecondition, ToolAbortReason,
    ToolConcurrencyClass, ToolExecutionBatch, ToolLifecycle, ToolRank, TurnSeq, WalEventDelta,
    WorkSpec, WorkSpecId, WorkerTypestate, ZeroHistoryWorker, contains_unsafe_code_token,
    fold_tool_lifecycle, partition_tool_batches,
};
pub use space_command_centre::{
    CommandCentreController, CommandCentrePmView, CommandCentreSeamPlugin,
    SpaceCommandCentrePlugin, emit_pm_summary_quads,
};
pub use space_creative::{CreativeStrokeTx, CreativeStudioTool, CreativeViewportState};
pub use space_editor::{
    CallConeSlotKey, ColumnarProjector, ConeExcerpt, DiagSeverity, DiagnosticSpan,
    EditRouteOutcome, EditorSelection, LspRequestAnchor, ScrollPin, SelectionSet, SkinProfile,
    SpaceEditorState, TriviaSidecar, UnderlineSegment, Utf16Pos, Utf16Range,
    reconcile_lsp_utf16_response, segment_diagnostic_underlines,
};
pub use space_terminal::{
    FairMutex, FairMutexGuard, GridCell, RenderableGridSnapshot, SpaceTerminalState,
    TERMINAL_RING_CAPACITY, TerminalGrid, TerminalSession, Vt500Parser, VtState,
};
pub use space_vcs::{
    DEFAULT_WARM_REPO_BUDGET, EMFILE_COOLDOWN_MS, LaneDagRenderConfig, MovePortal,
    PreparedVcsFacts, SuperpositionCard, UnbraidPrSlice, VCS_BRANCH_COL_PX, VCS_GRAPH_COL_PX,
    VCS_GRAPH_HEADER_PX, VCS_WIP_ROW_PX, VcsEffect, VcsMsg, VcsState, VcsStore, WarmRepoCache,
    detect_move_portals, emit_lane_dag_quads, reduce as reduce_vcs, vcs_graph_viewport,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "mia-gui"
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use drongo_graph::{CommitTopology, LaneCheckpoints, LayerTrack, SymbolDelta};
    use drongo_syntax::SymbolId;
    use interlinked_cortex::PrimitiveSet;
    use interlinked_crypto::{blake3_hash, sha256_bytes};
    use mia_gpu::{BackendApi, DamageRect, NullRhiBackend, RhiBackend, UberPrimitiveInstance};
    use mia_ui::{SlugScene, UiEngine, UiFrameOutput, is_glyph_primitive};

    use super::*;

    #[derive(Default)]
    struct CountingRhi {
        submissions: u64,
        last_opaque_count: usize,
        last_alpha_count: usize,
        last_damage: Vec<DamageRect>,
    }

    impl RhiBackend for CountingRhi {
        fn api(&self) -> BackendApi {
            BackendApi::HeadlessCpu
        }

        fn submit_instances(
            &mut self,
            opaque_front_to_back: &[UberPrimitiveInstance],
            alpha_back_to_front: &[UberPrimitiveInstance],
            damage: &[DamageRect],
        ) -> u64 {
            // Confirm NullRhiBackend is also exported & usable as an RhiBackend type in Ring 2.
            let _type_witness: Option<NullRhiBackend> = None;
            self.submissions += 1;
            self.last_opaque_count = opaque_front_to_back.len();
            self.last_alpha_count = alpha_back_to_front.len();
            self.last_damage = damage.to_vec();
            self.submissions
        }
    }

    fn build_three_way_workstation() -> WorkstationShell {
        let mut shell = WorkstationShell::new();
        let left_vcs = shell.mesh.area_ids()[0];
        let mid_editor = shell
            .split_area(left_vcs, SplitOrientation::Vertical, 1.0 / 3.0)
            .unwrap();
        let right_agent = shell
            .split_area(mid_editor, SplitOrientation::Vertical, 0.5)
            .unwrap();

        shell.switch_area_space(left_vcs, SpaceKind::Vcs);
        shell.switch_area_space(mid_editor, SpaceKind::Editor);
        shell.switch_area_space(right_agent, SpaceKind::Agent);

        // 1. Populate SpaceVcs (topological LaneCheckpoints + DAW Layers)
        let oids = [[1u8; 20], [2u8; 20], [3u8; 20], [4u8; 20]];
        let parents = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let topo = CommitTopology::from_commits(&oids, &parents);
        let cp = LaneCheckpoints::build(&topo);
        let lane_slices = cp.layout_range(&topo, 0, 4);
        let mut deltas = BTreeMap::new();
        deltas.insert(
            SymbolId(10),
            SymbolDelta {
                symbol_id: SymbolId(10),
                location_path: None,
                new_contract_hash: None,
                new_body: Some("pub fn verify_ledger() -> bool { true }".to_string()),
                new_trivia: None,
                callees: Vec::new(),
            },
        );
        let track = LayerTrack {
            id: blake3_hash(b"track-0"),
            name: "index".to_string(),
            muted: false,
            solo: false,
            deltas,
        };
        let facts = PreparedVcsFacts {
            logical_now_ms: 10_000,
            lane_slices,
            ..PreparedVcsFacts::default()
        };
        let _ = shell.vcs.dispatch(VcsMsg::SetLayers(vec![track]), &facts);
        let _ = shell
            .vcs
            .dispatch(VcsMsg::UpdateVisibleLanes { top_row: 0 }, &facts);

        // 2. Populate SpaceEditor (Rust CST buffer)
        let _ = shell.editor_mut(mid_editor).open_buffer(
            "src/forge.rs",
            "pub fn run_forge(seed: u64) -> u64 {\n    // deterministic core\n    seed.wrapping_add(1)\n}\n",
        );

        // 3. Populate SpaceAgent (AssumptionPill + <=150-token WorkSpec swimlane)
        let green_tree = OverlayGreenTree::from_sources(&[(
            "src/forge.rs",
            "pub fn run_forge(seed: u64) -> u64 { seed + 1 }\n",
        )]);
        let base_green = green_tree.current_id();
        shell.agent = SpaceAgentState::new(green_tree);
        shell.agent.apply_wal_delta(WalEventDelta::UpsertPart {
            turn: TurnSeq(1),
            part: PartSeq(0),
            payload: SpacePart::Assumption(AssumptionPill {
                id: AssumptionId([3; 16]),
                checkpoint_green: base_green,
                question_short: "Overflow policy".to_string(),
                chosen_default: "wrapping".to_string(),
                alternatives: vec!["saturating".to_string()],
                state: AssumptionState::Speculative,
                dependent_specs: vec![WorkSpecId([4; 16])],
            }),
        });
        shell
            .agent
            .dispatch_zero_history_worker(WorkSpec {
                spec_id: WorkSpecId([4; 16]),
                base_green,
                target_layer: [1; 32],
                write_set: Vec::new(),
                read_set: Vec::new(),
                verify_tests: Vec::new(),
                required_primitives: PrimitiveSet::default(),
                autonomy_tier: 1,
                assumption_deps: vec![AssumptionId([3; 16])],
                contract: "Harden arithmetic".to_string(),
            })
            .unwrap();

        shell
    }

    #[test]
    fn three_way_split_vcs_editor_agent_tier_c_golden_frame_and_scoped_notifiers() {
        assert_eq!(crate_id(), "mia-gui");

        let mut shell_a = build_three_way_workstation();
        let mut ui_a = UiEngine::new();
        let mut rhi_a = CountingRhi::default();

        let width = 720u32;
        let height = 360u32;
        let frame1 = shell_a.render_frame(&mut ui_a, &mut rhi_a, [width, height], 1.0);
        assert!(!frame1.skipped_idle);
        assert!(!frame1.opaque_instances.is_empty());
        assert!(!frame1.alpha_instances.is_empty());
        assert_ne!(frame1.frame_fingerprint, 0);
        assert_eq!(rhi_a.submissions, 1);

        // Verify SHL-01 zero-seam shared-vertex tiling across [SpaceVcs | SpaceEditor | SpaceAgent]!
        let ids = shell_a.mesh.visible_area_ids();
        assert_eq!(ids.len(), 3);
        let a_vcs = shell_a.mesh.area(ids[0]).unwrap();
        let a_ed = shell_a.mesh.area(ids[1]).unwrap();
        let a_ag = shell_a.mesh.area(ids[2]).unwrap();
        assert_eq!(a_vcs.active_space(), SpaceKind::Vcs);
        assert_eq!(a_ed.active_space(), SpaceKind::Editor);
        assert_eq!(a_ag.active_space(), SpaceKind::Agent);
        assert_eq!(a_vcs.right_px(), a_ed.left_px());
        assert_eq!(a_ed.right_px(), a_ag.left_px());

        // Rasterize through mia-ui's Tier-C CPU strip rasterizer and compute deterministic golden hash!
        let rgba_a = ui_a.rasterize_tier_c_rgba8(width, height, &frame1);
        assert_eq!(rgba_a.len(), (width as usize) * (height as usize) * 4);
        assert!(rgba_a.iter().any(|&byte| byte != 0));
        let golden_a = UiEngine::golden_frame_fnv1a(&rgba_a);
        assert_ne!(golden_a, 0);

        // Determinism check: a second fresh shell + UiEngine renders the exact same golden hash!
        let mut shell_b = build_three_way_workstation();
        let mut ui_b = UiEngine::new();
        let mut rhi_b = CountingRhi::default();
        let frame_b = shell_b.render_frame(&mut ui_b, &mut rhi_b, [width, height], 1.0);
        let rgba_b = ui_b.rasterize_tier_c_rgba8(width, height, &frame_b);
        let golden_b = UiEngine::golden_frame_fnv1a(&rgba_b);
        assert_eq!(frame1.frame_fingerprint, frame_b.frame_fingerprint);
        assert_eq!(golden_a, golden_b);

        verify_idle_and_scoped_agent_notifier(
            &mut shell_a,
            &mut ui_a,
            &mut rhi_a,
            &ids,
            [width, height],
        );
    }

    fn verify_idle_and_scoped_agent_notifier(
        shell_a: &mut WorkstationShell,
        ui_a: &mut UiEngine,
        rhi_a: &mut CountingRhi,
        ids: &[AreaId],
        vp: [u32; 2],
    ) {
        // UIG-01 0.0% idle frame skip: rendering again with zero dirty notifiers skips RHI submit!
        let idle_frame = shell_a.render_frame(ui_a, rhi_a, vp, 1.0);
        assert!(idle_frame.skipped_idle);
        assert_eq!(rhi_a.submissions, 1);

        // Scoped 64-bit NotifierMask: ND_AGENT dirties ONLY the SpaceAgent pane (ids[2]),
        // leaving SpaceVcs (ids[0]) and SpaceEditor (ids[1]) DirtyMask::is_clean()!
        let agent_rect = shell_a.mesh.area(ids[2]).unwrap().rect_px;
        shell_a.emit_notifier(Notifier {
            mask: NotifierMask::ND_AGENT,
            action: NotifierAction::StreamDelta,
            target: None,
        });
        shell_a.route_pending_notifiers();
        assert!(shell_a.area_dirty_mask(ids[0]).is_clean());
        assert!(shell_a.area_dirty_mask(ids[1]).is_clean());
        assert!(!shell_a.area_dirty_mask(ids[2]).is_clean());

        let partial_frame = shell_a.render_frame(ui_a, rhi_a, vp, 1.0);
        assert!(!partial_frame.skipped_idle);
        assert_eq!(rhi_a.submissions, 2);
        assert_eq!(
            partial_frame.damage,
            vec![DamageRect {
                x: agent_rect[0],
                y: agent_rect[1],
                w: agent_rect[2],
                h: agent_rect[3],
            }]
        );
    }

    #[test]
    fn phase7_command_centre_plugin_seam_registers_and_renders_without_shell_refactor() {
        let mut shell = WorkstationShell::new();
        let root = shell.mesh.area_ids()[0];

        let mut tx = DataCoreTx::begin(shell.history.current());
        tx.mutate_command_centre(|cc| {
            cc.mounted_projects = vec![
                "interlinked".to_string(),
                "monorok".to_string(),
                "vellum".to_string(),
            ];
            cc.active_project_index = 1;
        });
        shell.history.commit_tx(tx, &mut shell.bus);

        shell.switch_area_space(root, SpaceKind::CommandCentre);
        let mut ui = UiEngine::new();
        let mut rhi = CountingRhi::default();
        let out = shell.render_frame(&mut ui, &mut rhi, [480, 320], 1.0);
        assert!(!out.skipped_idle);
        let rgba = ui.rasterize_tier_c_rgba8(480, 320, &out);
        assert_ne!(UiEngine::golden_frame_fnv1a(&rgba), 0);
    }

    fn seed_single_space_shell(kind: SpaceKind) -> WorkstationShell {
        let mut shell = build_three_way_workstation();
        let areas = shell.mesh.area_ids();
        let root = areas[0];
        let _ = shell.join_areas(root, areas[1]);
        let _ = shell.join_areas(root, areas[2]);
        shell.switch_area_space(root, kind);

        if kind == SpaceKind::Editor {
            let _ = shell.editor_mut(root).open_buffer(
                "src/glyph_verify.rs",
                "pub fn verify_glyphs(x: u32) -> u32 {\n    // crisp FontAtlas shaping\n    x.wrapping_add(7)\n}\n",
            );
        } else if kind == SpaceKind::Terminal {
            shell
                .terminal_mut(root)
                .feed_pty_bytes(b"\x1b[1;32;44mOK\x1b[0m cargo test -p mia-gui\r\nPASS 42/42\r\n");
        }
        shell
    }

    fn build_four_space_workstation() -> WorkstationShell {
        let mut shell = build_three_way_workstation();
        let ids = shell.mesh.area_ids();
        let term_area = shell
            .split_area(ids[2], SplitOrientation::Horizontal, 0.5)
            .unwrap();
        shell.switch_area_space(term_area, SpaceKind::Terminal);
        shell.terminal_mut(term_area).feed_pty_bytes(
            b"\x1b[1;33m$ mia-forge status\x1b[0m\r\n1:CODE 2:DRONGO 3:AGENT 4:TERM\r\n",
        );
        shell
    }

    fn count_glyphs_in_rect(instances: &[UberPrimitiveInstance], rect: [i32; 4]) -> usize {
        let [rx, ry, rw, rh] = [
            rect[0] as f32,
            rect[1] as f32,
            rect[2] as f32,
            rect[3] as f32,
        ];
        instances
            .iter()
            .filter(|inst| {
                is_glyph_primitive(inst)
                    && inst.bounds_px[0] + inst.bounds_px[2] > rx
                    && inst.bounds_px[0] < rx + rw
                    && inst.bounds_px[1] + inst.bounds_px[3] > ry
                    && inst.bounds_px[1] < ry + rh
            })
            .count()
    }

    fn count_diff_pixels_in_rect(
        rgba_full: &[u8],
        rgba_quads_only: &[u8],
        stride_w: u32,
        rect: [i32; 4],
    ) -> usize {
        let [x0, y0, rw, rh] = rect;
        let mut diff = 0usize;
        for py in y0.max(0)..(y0 + rh).max(0) {
            for px in x0.max(0)..(x0 + rw).max(0) {
                let off = ((py as usize) * (stride_w as usize) + (px as usize)) * 4;
                if rgba_full.get(off..off + 4) != rgba_quads_only.get(off..off + 4) {
                    diff += 1;
                }
            }
        }
        diff
    }

    fn strip_glyph_primitives(frame: &UiFrameOutput) -> UiFrameOutput {
        UiFrameOutput {
            opaque_instances: frame.opaque_instances.clone(),
            alpha_instances: frame
                .alpha_instances
                .iter()
                .copied()
                .filter(|inst| !is_glyph_primitive(inst))
                .collect(),
            damage: frame.damage.clone(),
            frame_fingerprint: frame.frame_fingerprint,
            skipped_idle: frame.skipped_idle,
        }
    }

    #[test]
    fn every_space_emits_shaped_glyphs_and_tier_c_rasterizer_matches_blake3_sha256_golden_digest() {
        let (w, h) = (640u32, 360u32);
        let slug = SlugScene::new();

        for kind in [
            SpaceKind::Editor,
            SpaceKind::Vcs,
            SpaceKind::Agent,
            SpaceKind::Terminal,
        ] {
            let mut shell = seed_single_space_shell(kind);
            let mut ui = UiEngine::new();
            let mut rhi = CountingRhi::default();
            let frame = shell.render_frame(&mut ui, &mut rhi, [w, h], 1.0);

            let total_glyphs = frame
                .alpha_instances
                .iter()
                .filter(|i| is_glyph_primitive(i))
                .count();
            assert!(total_glyphs > 0, "expected >0 glyphs for {kind:?}");

            let root_id = shell.mesh.visible_area_ids()[0];
            let main_rect = shell
                .mesh
                .area(root_id)
                .unwrap()
                .regions
                .iter()
                .find(|r| r.slot == RegionSlot::Main)
                .unwrap()
                .rect_px;
            let pane_glyphs = count_glyphs_in_rect(&frame.alpha_instances, main_rect);
            assert!(
                pane_glyphs > 0,
                "expected >0 main-region glyphs in {kind:?}"
            );
            let top_chrome_glyphs = count_glyphs_in_rect(&frame.alpha_instances, [0, 0, 640, 28]);
            let bottom_chrome_glyphs =
                count_glyphs_in_rect(&frame.alpha_instances, [0, 338, 640, 22]);
            assert!(top_chrome_glyphs > 0 && bottom_chrome_glyphs > 0);

            // Rasterize via mia_ui::raster_tier_c and prove non-background glyph pixels exist!
            let rgba_full =
                mia_ui::raster_tier_c::rasterize_frame_rgba8(w, h, &frame, ui.font_atlas(), &slug);
            let quads_only = strip_glyph_primitives(&frame);
            let rgba_bg = mia_ui::raster_tier_c::rasterize_frame_rgba8(
                w,
                h,
                &quads_only,
                ui.font_atlas(),
                &slug,
            );
            let glyph_pixels_in_pane =
                count_diff_pixels_in_rect(&rgba_full, &rgba_bg, w, main_rect);
            assert!(
                glyph_pixels_in_pane > 20,
                "expected crisp non-background glyph pixels in {kind:?}, got {glyph_pixels_in_pane}"
            );
        }

        verify_agent_mode_switch_and_four_space_golden_determinism();
    }

    fn verify_agent_mode_switch_and_four_space_golden_determinism() {
        let (w, h) = (800u32, 480u32);
        let slug = SlugScene::new();

        // Verify SpaceAgent shell overlay updates between DIVERGE L0 and CONVERGE.
        let mut ag_shell = seed_single_space_shell(SpaceKind::Agent);
        let mut ag_ui = UiEngine::new();
        let mut ag_rhi = CountingRhi::default();
        let diverge_frame = ag_shell.render_frame(&mut ag_ui, &mut ag_rhi, [640, 360], 1.0);
        let diverge_b3 = blake3_hash(&ag_ui.rasterize_tier_c_rgba8(640, 360, &diverge_frame));

        ag_shell.agent.mode = AgentMode::ConvergeExecute;
        ag_shell.emit_notifier(Notifier {
            mask: NotifierMask::ND_WORKSPACE,
            action: NotifierAction::WorkspaceLayout,
            target: None,
        });
        let converge_frame = ag_shell.render_frame(&mut ag_ui, &mut ag_rhi, [640, 360], 1.0);
        let converge_b3 = blake3_hash(&ag_ui.rasterize_tier_c_rgba8(640, 360, &converge_frame));
        assert_ne!(diverge_b3, converge_b3);

        // Verify 4-Space simultaneous workstation produces bit-exact BLAKE3 & SHA-256 across runs!
        let mut shell_1 = build_four_space_workstation();
        let mut ui_1 = UiEngine::new();
        let mut rhi_1 = CountingRhi::default();
        let out_1 = shell_1.render_frame(&mut ui_1, &mut rhi_1, [w, h], 1.0);
        for aid in shell_1.mesh.visible_area_ids() {
            let area = shell_1.mesh.area(aid).unwrap();
            let main_rect = area
                .regions
                .iter()
                .find(|r| r.slot == RegionSlot::Main)
                .unwrap()
                .rect_px;
            assert!(count_glyphs_in_rect(&out_1.alpha_instances, main_rect) > 0);
        }
        let rgba_1 =
            mia_ui::raster_tier_c::rasterize_frame_rgba8(w, h, &out_1, ui_1.font_atlas(), &slug);
        let b3_1 = blake3_hash(&rgba_1);
        let sha_1 = sha256_bytes(&rgba_1);
        let fnv_1 = mia_ui::raster_tier_c::golden_frame_fnv1a(&rgba_1);

        let mut shell_2 = build_four_space_workstation();
        let mut ui_2 = UiEngine::new();
        let mut rhi_2 = CountingRhi::default();
        let out_2 = shell_2.render_frame(&mut ui_2, &mut rhi_2, [w, h], 1.0);
        let rgba_2 =
            mia_ui::raster_tier_c::rasterize_frame_rgba8(w, h, &out_2, ui_2.font_atlas(), &slug);

        assert_eq!(out_1.frame_fingerprint, out_2.frame_fingerprint);
        assert_eq!(b3_1, blake3_hash(&rgba_2));
        assert_eq!(sha_1, sha256_bytes(&rgba_2));
        assert_eq!(fnv_1, mia_ui::raster_tier_c::golden_frame_fnv1a(&rgba_2));
    }

    #[test]
    fn workstation_app_persistent_surface_bit_exact_and_idle_preserves_framebuffer() {
        use mia_gpu::{WindowConfig, WindowEvent, run_headless_window};

        let mut app_a = WorkstationApp::new_three_space([480, 270]);
        let mut app_b = WorkstationApp::new_three_space([480, 270]);

        let initial = vec![vec![WindowEvent::RedrawRequested]];
        let report_a = run_headless_window(
            WindowConfig {
                title: "persistent-a".to_owned(),
                width: 480,
                height: 270,
                max_frames: None,
            },
            &initial,
            |events, presenter, _| app_a.handle_window_step(events, presenter),
        );
        let _ = run_headless_window(
            WindowConfig {
                title: "persistent-b".to_owned(),
                width: 480,
                height: 270,
                max_frames: None,
            },
            &initial,
            |events, presenter, _| app_b.handle_window_step(events, presenter),
        );

        assert_eq!(report_a.presents_submitted, 1);
        assert!(!app_a.last_damage().is_empty());
        assert_eq!(app_a.framebuffer_rgba8(), app_a.last_rgba8());
        let first_hash = blake3_hash(app_a.framebuffer_rgba8());
        assert_eq!(first_hash, blake3_hash(app_b.framebuffer_rgba8()));

        // Idle frame: 0 presents, 0 dirty rects, bit-identical framebuffer bytes.
        let idle_report = run_headless_window(
            WindowConfig {
                title: "persistent-idle".to_owned(),
                width: 480,
                height: 270,
                max_frames: None,
            },
            &initial,
            |events, presenter, _| app_a.handle_window_step(events, presenter),
        );
        assert_eq!(idle_report.presents_submitted, 0);
        assert!(app_a.last_damage().is_empty());
        assert_eq!(blake3_hash(app_a.framebuffer_rgba8()), first_hash);

        // Incremental edit on persistent surface matches a fresh full-frame paint bit-for-bit.
        let edit_batch = vec![vec![WindowEvent::TextInput("// persistent\n".to_owned())]];
        let inc_report = run_headless_window(
            WindowConfig {
                title: "persistent-inc".to_owned(),
                width: 480,
                height: 270,
                max_frames: None,
            },
            &edit_batch,
            |events, presenter, _| app_a.handle_window_step(events, presenter),
        );
        assert_eq!(inc_report.presents_submitted, 1);
        assert!(!app_a.last_damage().is_empty());
        assert_ne!(blake3_hash(app_a.framebuffer_rgba8()), first_hash);

        let mut app_ref = WorkstationApp::new_three_space([480, 270]);
        let _ = run_headless_window(
            WindowConfig {
                title: "persistent-ref".to_owned(),
                width: 480,
                height: 270,
                max_frames: None,
            },
            &edit_batch,
            |events, presenter, _| app_ref.handle_window_step(events, presenter),
        );
        assert_eq!(
            blake3_hash(app_a.framebuffer_rgba8()),
            blake3_hash(app_ref.framebuffer_rgba8())
        );
    }

    #[test]
    fn workstation_app_focus_area_change_advances_epoch_and_rejects_stale_clipboard() {
        use interlinked_dispatch::DispatchError;
        use mia_gpu::{MouseButton, WindowConfig, WindowEvent, run_headless_window};

        let mut app = WorkstationApp::new_three_space([720, 360]);
        let initial_epoch = app.dispatch_bridge.focus_epoch();
        assert_eq!(app.focused_area, app.editor_area);
        assert!(
            app.dispatch_bridge
                .dispatch_clipboard_transfer(initial_epoch, 32)
                .is_ok()
        );

        // Click inside the left SpaceVcs pane to change focused_area -> vcs_area.
        let click_vcs = vec![
            vec![WindowEvent::RedrawRequested],
            vec![
                WindowEvent::PointerButton {
                    button: MouseButton::Left,
                    pressed: true,
                    x: 40.0,
                    y: 180.0,
                },
                WindowEvent::PointerButton {
                    button: MouseButton::Left,
                    pressed: false,
                    x: 40.0,
                    y: 180.0,
                },
            ],
        ];
        let _ = run_headless_window(
            WindowConfig {
                title: "focus-epoch".to_owned(),
                width: 720,
                height: 360,
                max_frames: None,
            },
            &click_vcs,
            |events, presenter, _| app.handle_window_step(events, presenter),
        );

        assert_eq!(app.focused_area, app.vcs_area);
        let new_epoch = app.dispatch_bridge.focus_epoch();
        assert!(new_epoch.raw() > initial_epoch.raw());
        assert_eq!(
            app.dispatch_bridge
                .dispatch_clipboard_transfer(initial_epoch, 32),
            Err(DispatchError::StaleFocusEpoch {
                expected: initial_epoch.raw(),
                current: new_epoch.raw(),
            })
        );
        assert!(
            app.dispatch_bridge
                .dispatch_clipboard_transfer(new_epoch, 32)
                .is_ok()
        );
    }

    #[test]
    fn all_six_tabs_render_distinct_non_zero_golden_hashes_and_fit_720px() {
        use std::collections::BTreeSet;

        use mia_gpu::{WindowConfig, WindowEvent, run_headless_window};

        use crate::app_runner::overlays::{TOOL_TABS, tab_button_rect_px};

        // Confirm all 6 tab rectangles fit cleanly inside a 720px viewport without clipping.
        let (top_h, _, _) = WorkstationShell::bar_layout_px([720, 360], 1.0);
        assert_eq!(TOOL_TABS.len(), 6);
        let mut prev_right = 0i32;
        for idx in 0..TOOL_TABS.len() {
            let [rx, _ry, rw, _rh] = tab_button_rect_px(idx, top_h, 1.0);
            assert!(rx >= prev_right);
            assert!(rx + rw <= 720);
            prev_right = rx + rw;
        }

        let mut app = WorkstationApp::new_tabbed([720, 360]);
        let mut hashes = BTreeSet::new();
        for &(kind, _label, _accent) in &TOOL_TABS {
            app.switch_tab(kind);
            let redraw = vec![vec![WindowEvent::RedrawRequested]];
            let report = run_headless_window(
                WindowConfig {
                    title: format!("tab-golden-{kind:?}"),
                    width: 720,
                    height: 360,
                    max_frames: None,
                },
                &redraw,
                |events, presenter, _| app.handle_window_step(events, presenter),
            );
            assert_eq!(report.presents_submitted, 1);
            let fnv = UiEngine::golden_frame_fnv1a(app.framebuffer_rgba8());
            assert_ne!(fnv, 0, "expected non-zero golden hash for {kind:?}");
            assert!(
                hashes.insert(fnv),
                "expected distinct golden hash for {kind:?}"
            );
        }
        assert_eq!(hashes.len(), 6);
    }

    #[test]
    fn creative_space_shortcuts_and_hardware_esc_share_kill_switch_work() {
        use mia_gpu::{KeyCode, ModifiersState, WindowConfig, WindowEvent, run_headless_window};

        let none = ModifiersState::default();
        let ctrl = ModifiersState { ctrl: true, ..none };
        let mut app = WorkstationApp::new_tabbed([1280, 720]);

        // 1. Ctrl+6 switches to SpaceKind::Creative (6: Studio), then exercise all shortcuts.
        let creative_steps = vec![
            vec![WindowEvent::Key {
                code: KeyCode::Char('6'),
                pressed: true,
                modifiers: ctrl,
            }],
            vec![
                WindowEvent::Key {
                    code: KeyCode::Right,
                    pressed: true,
                    modifiers: none,
                },
                WindowEvent::Key {
                    code: KeyCode::Down,
                    pressed: true,
                    modifiers: none,
                },
            ],
            vec![WindowEvent::Key {
                code: KeyCode::Char('z'),
                pressed: true,
                modifiers: ctrl,
            }],
            vec![WindowEvent::Key {
                code: KeyCode::Char('y'),
                pressed: true,
                modifiers: ctrl,
            }],
            vec![
                WindowEvent::Key {
                    code: KeyCode::Char(']'),
                    pressed: true,
                    modifiers: none,
                },
                WindowEvent::Key {
                    code: KeyCode::Char(']'),
                    pressed: true,
                    modifiers: none,
                },
                WindowEvent::Key {
                    code: KeyCode::Char('['),
                    pressed: true,
                    modifiers: none,
                },
            ],
            vec![
                WindowEvent::Key {
                    code: KeyCode::Char('s'),
                    pressed: true,
                    modifiers: ctrl,
                },
                WindowEvent::Key {
                    code: KeyCode::Tab,
                    pressed: true,
                    modifiers: none,
                },
            ],
        ];
        let _ = run_headless_window(
            WindowConfig {
                title: "creative-shortcuts".to_owned(),
                width: 1280,
                height: 720,
                max_frames: None,
            },
            &creative_steps,
            |events, presenter, _| app.handle_window_step(events, presenter),
        );

        assert_eq!(app.focused_space(), SpaceKind::Creative);
        assert_eq!(app.shell.creative.canvas_offset(), (2.0, 2.0));
        assert_eq!(app.shell.creative.playhead_frame(), Some(1));
        assert!(app.shell.creative.is_clean());
        assert_eq!(
            app.shell.creative.active_tool,
            CreativeStudioTool::ColorCmsProof
        );
        let hash_before_share = blake3_hash(app.framebuffer_rgba8());

        // 2. Live URSDP Share toggle + hardware Esc kill switch revokes immediately.
        assert!(app.toggle_live_share());
        assert!(app.share_active);
        assert!(!app.share_kill_switch_revoked);
        let _ = run_headless_window(
            WindowConfig {
                title: "share-on".to_owned(),
                width: 1280,
                height: 720,
                max_frames: None,
            },
            &[vec![WindowEvent::RedrawRequested]],
            |events, presenter, _| app.handle_window_step(events, presenter),
        );
        let hash_share_on = blake3_hash(app.framebuffer_rgba8());
        assert_ne!(hash_share_on, hash_before_share);

        let esc_step = vec![vec![WindowEvent::Key {
            code: KeyCode::Escape,
            pressed: true,
            modifiers: none,
        }]];
        let esc_report = run_headless_window(
            WindowConfig {
                title: "share-kill".to_owned(),
                width: 1280,
                height: 720,
                max_frames: None,
            },
            &esc_step,
            |events, presenter, _| app.handle_window_step(events, presenter),
        );
        assert_eq!(esc_report.presents_submitted, 1);
        assert!(!app.share_active);
        assert!(app.share_kill_switch_revoked);
        assert!(app.status_banner.contains("REVOKED"));
        let hash_share_revoked = blake3_hash(app.framebuffer_rgba8());
        assert_ne!(hash_share_revoked, hash_share_on);

        // 3. CommandCentreController helpers mutate & emit ND_COMMAND_CENTRE.
        let idea_res = app.capture_command_idea(
            "Studio Launch",
            "Wire 6th tab",
            vec!["studio".to_owned()],
            1_000,
        );
        assert!(idea_res.is_ok());
        assert!(!app.shell.bus.is_empty());
    }
}
