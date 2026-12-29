//! Blender 6-layer planar `ScrVert`/`ScrEdge`/`ScrArea` GUI workstation shell, `DNA/RNA`,
//! 64-bit `NotifierMask`, 5-tier `Operator` calculus, and clean-room `SpaceEditor`,
//! `SpaceTerminal`, `SpaceVcs`, `SpaceAgent` (+ Phase-7 `SpaceCommandCentre` seam).

#![forbid(unsafe_code)]

pub mod app_runner;
pub mod operator;
pub mod planar_mesh;
pub mod rna_notifier;
pub mod shell;
pub mod space_agent;
pub mod space_editor;
pub mod space_terminal;
pub mod space_vcs;

pub use app_runner::{SplitterDragState, WorkstationApp};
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
pub use shell::{CommandCentreSeamPlugin, PluginPaintCtx, SpacePlugin, WorkstationShell};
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
    PreparedVcsFacts, SuperpositionCard, UnbraidPrSlice, VcsEffect, VcsMsg, VcsState, VcsStore,
    WarmRepoCache, detect_move_portals, emit_lane_dag_quads, reduce as reduce_vcs,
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
    use interlinked_crypto::blake3_hash;
    use mia_gpu::{BackendApi, DamageRect, NullRhiBackend, RhiBackend, UberPrimitiveInstance};
    use mia_ui::UiEngine;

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
}
