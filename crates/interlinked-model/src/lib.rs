//! Ring-1 Sans-I/O data-model primitives for Interlinked:
//! - [`schema`]: Phantom-typed `EntityId<T>`, `EntityUid`, `NotifierMask`, `FocusEpoch`,
//!   `RNA` introspection tables, and Django-inspired `SchemaMigrationDag`.
//! - [`time`]: ArtCraft `craft-time` universal rational timebase (`254_016_000_000` ticks/sec).
//! - [`item_model`]: Clean-room Qt `QAbstractItemModel` and zero-copy composable proxy pipeline.
//! - [`history`]: Coalescable undo/redo history with `clean_epoch` save barrier, `MergedToNoOp`,
//!   nested `MacroTxGuard`, and F9 redo pop.
//! - [`derived`]: Lazy push-dirty / pull-evaluate `DerivedGraph`, `RangeIntervalIndex`, and
//!   iterative Tarjan `find_sccs()`.

#![forbid(unsafe_code)]

pub mod derived;
pub mod history;
pub mod item_model;
mod migration;
mod range_index;
pub mod schema;
pub mod time;

pub use derived::{
    CellId, DerivedError, DerivedGraph, EvalContext, RangeIntervalIndex, RangeKey, find_sccs,
};
pub use history::{CoalescableTx, CoalescedHistory, MacroTxGuard, MergeOutcome};
pub use item_model::{
    FilterProxy, IdentityDecoratorProxy, ItemModel, ModelDelta, ModelRowId, RoleMask, RoleSink,
    RoleValue, SortProxy, VecItemModel,
};
pub use schema::{
    EntityId, EntityUid, FocusEpoch, MigrationError, MigrationStep, NotifierMask, RnaDefault,
    RnaDomain, RnaPointer, RnaPropBag, RnaPropFlags, RnaPropType, RnaPropertyDesc, RnaStructDesc,
    RnaValue, SchemaMigrationDag,
};
pub use time::{FrameRate, TICKS_PER_SECOND, Tick};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-model"
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use drongo_cas::ObjectId;

    use super::*;

    struct BufferTag;

    #[test]
    fn crate_id_matches() {
        assert_eq!(crate_id(), "interlinked-model");
    }

    #[test]
    fn schema_identity_notifier_focus_and_rna() -> Result<(), &'static str> {
        let typed = EntityId::<BufferTag>::new(42);
        let uid = typed.to_uid();
        assert_eq!(uid, EntityUid(42));
        assert_eq!(EntityId::<BufferTag>::from_uid(uid), typed);

        let mask = NotifierMask::ND_BUFFER.union(NotifierMask::ND_VCS);
        assert!(!mask.is_empty());
        assert!(NotifierMask::EMPTY.is_empty());
        assert!(mask.intersects(NotifierMask::ND_VCS));
        assert!(!mask.intersects(NotifierMask::ND_TERMINAL));

        let mut epoch = FocusEpoch::ZERO;
        let e1 = epoch.next();
        let e2 = epoch.next();
        assert!(FocusEpoch::matches(e2, epoch));
        assert!(!FocusEpoch::matches(e1, epoch));

        let ptr = RnaPointer::new(RnaDomain::Buffer, uid, "tab_width");
        let uri = ptr.to_uri();
        assert_eq!(uri, "rna://buffer/42/tab_width");
        assert_eq!(RnaPointer::parse_uri(&uri), Some(ptr));

        static PROPS: [RnaPropertyDesc; 2] = [
            RnaPropertyDesc {
                id: "tab_width",
                label: "Tab Width",
                prop_type: RnaPropType::Int,
                default: RnaDefault::Int(4),
                flags: RnaPropFlags::PERSISTENT,
                notifier: NotifierMask::ND_BUFFER,
            },
            RnaPropertyDesc {
                id: "blob",
                label: "Blob",
                prop_type: RnaPropType::Object,
                default: RnaDefault::Object(ObjectId([0u8; 32])),
                flags: RnaPropFlags::READ_ONLY,
                notifier: NotifierMask::ND_VCS,
            },
        ];
        static DESC: RnaStructDesc = RnaStructDesc {
            id: "buffer_settings",
            domain: RnaDomain::Buffer,
            properties: &PROPS,
        };

        let mut bag = RnaPropBag::new();
        let tab_desc = DESC.find_property("tab_width").ok_or("missing prop")?;
        assert_eq!(bag.get_or_default(tab_desc), RnaValue::Int(4));
        bag.set("tab_width", RnaValue::Int(2));
        bag.set("blob", RnaValue::Object(ObjectId::from_bytes(b"hello")));
        assert!(bag.validate_against(&DESC));
        bag.set("tab_width", RnaValue::Bool(true));
        assert!(!bag.validate_against(&DESC));
        Ok(())
    }

    #[test]
    fn schema_migration_dag_topo_plan_and_cycle() -> Result<(), MigrationError> {
        let mut dag = SchemaMigrationDag::new();
        dag.add_step(MigrationStep::new("0001_init", Vec::<&str>::new(), "init"))?;
        dag.add_step(MigrationStep::new("0002_users", ["0001_init"], "users"))?;
        dag.add_step(MigrationStep::new("0003_roles", ["0001_init"], "roles"))?;
        dag.add_step(MigrationStep::new(
            "0004_acl",
            ["0002_users", "0003_roles"],
            "acl",
        ))?;

        let topo = dag.topological_sort()?;
        assert_eq!(
            topo,
            vec!["0001_init", "0002_users", "0003_roles", "0004_acl"]
        );

        let plan = dag.plan_forward(Some("0002_users"), "0004_acl")?;
        assert_eq!(plan, vec!["0003_roles", "0004_acl"]);
        assert_eq!(
            dag.plan_forward(Some("0004_acl"), "0004_acl")?,
            Vec::<String>::new()
        );

        let mut cyclic = SchemaMigrationDag::new();
        cyclic.add_step(MigrationStep::new("a", ["b"], "a"))?;
        cyclic.add_step(MigrationStep::new("b", ["a"], "b"))?;
        assert!(matches!(
            cyclic.topological_sort(),
            Err(MigrationError::CycleDetected(_))
        ));
        Ok(())
    }

    #[test]
    fn time_exact_divisibility_broadcast_fps_and_audio_rates() {
        let all_fps = [
            FrameRate::FPS_23_976,
            FrameRate::FPS_24,
            FrameRate::FPS_25,
            FrameRate::FPS_29_97,
            FrameRate::FPS_30,
            FrameRate::FPS_59_94,
            FrameRate::FPS_60,
            FrameRate::FPS_120,
        ];
        for fps in all_fps {
            let tpf = fps.ticks_per_frame_exact();
            assert!(tpf.is_some());
            for frame in [-1000, -1, 0, 1, 24, 1001, 86_400] {
                let tick = Tick::from_frames(frame, fps);
                assert!(tick.is_some());
                if let Some(t) = tick {
                    assert_eq!(t.to_frame_floor(fps), Some(frame));
                }
            }
        }

        let audio_rates = [8_000u32, 22_050, 44_100, 48_000, 88_200, 96_000, 192_000];
        for rate in audio_rates {
            assert_eq!(TICKS_PER_SECOND % i64::from(rate), 0);
            for samples in [-48_000, -1, 0, 1, 1024, i64::from(rate)] {
                let tick = Tick::from_audio_samples(samples, rate);
                assert!(tick.is_some());
                if let Some(t) = tick {
                    assert_eq!(t.to_audio_samples_floor(rate), Some(samples));
                }
            }
        }

        let half_sec = Tick::from_rational(1, 2);
        assert_eq!(half_sec, Some(Tick(TICKS_PER_SECOND / 2)));
        if let Some(t) = half_sec {
            assert_eq!(t.to_rational_floor(1, 1), Some(0));
            assert_eq!(t.to_rational_round(1, 1), Some(1));
            assert_eq!(t.to_rational_floor(1_000, 1), Some(500));
        }
    }

    #[test]
    fn item_model_composable_proxy_pipeline() {
        let mut base = VecItemModel::new(2, |item: &(String, i64), col, mask, sink| {
            if col == 0 && mask.contains(RoleMask::DISPLAY) {
                sink.set(RoleMask::DISPLAY, RoleValue::Text(item.0.clone()));
            }
            if mask.contains(RoleMask::SORT_KEY) {
                sink.set(RoleMask::SORT_KEY, RoleValue::Int(item.1));
            }
        })
        .with_page_size(2);

        base.push(("gamma".to_string(), 30));
        base.push(("alpha".to_string(), 10));
        base.push(("beta".to_string(), 20));
        base.push(("zero".to_string(), 0));

        assert_eq!(base.row_count(), 2);
        assert!(base.can_fetch_more());

        let filtered = FilterProxy::new(base, |m, row| {
            let mut sink = RoleSink::new();
            m.fetch_roles(row, 0, RoleMask::SORT_KEY, &mut sink);
            sink.get(RoleMask::SORT_KEY)
                .and_then(RoleValue::as_int)
                .is_some_and(|v| v > 0)
        });
        let sorted = SortProxy::new(filtered, |m, a, b| {
            let mut sa = RoleSink::new();
            let mut sb = RoleSink::new();
            m.fetch_roles(a, 0, RoleMask::SORT_KEY, &mut sa);
            m.fetch_roles(b, 0, RoleMask::SORT_KEY, &mut sb);
            let va = sa.get(RoleMask::SORT_KEY).and_then(RoleValue::as_int);
            let vb = sb.get(RoleMask::SORT_KEY).and_then(RoleValue::as_int);
            va.cmp(&vb)
        });
        let mut decorated = IdentityDecoratorProxy::new(sorted, |_m, _row, _col, mask, sink| {
            if mask.contains(RoleMask::TOOLTIP) {
                sink.set(RoleMask::TOOLTIP, RoleValue::Text("decorated".to_string()));
            }
        });

        assert_eq!(decorated.row_count(), 2);
        assert!(decorated.can_fetch_more());
        let added = decorated.fetch_more();
        assert_eq!(added, 1);
        assert_eq!(decorated.row_count(), 3);
        assert!(!decorated.can_fetch_more());

        let mut sink = RoleSink::new();
        let mut names = Vec::new();
        for row in 0..decorated.row_count() {
            sink.clear();
            decorated.fetch_roles(row, 0, RoleMask::DISPLAY | RoleMask::TOOLTIP, &mut sink);
            if let Some(name) = sink.get(RoleMask::DISPLAY).and_then(RoleValue::as_str) {
                names.push(name.to_string());
            }
            assert_eq!(
                sink.get(RoleMask::TOOLTIP).and_then(RoleValue::as_str),
                Some("decorated")
            );
        }
        assert_eq!(names, vec!["alpha", "beta", "gamma"]);
        let delta = ModelDelta::DataChanged {
            start: 0,
            count: 3,
            roles: RoleMask::DISPLAY,
        };
        assert_ne!(delta, ModelDelta::LayoutChanged);
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct AddTx {
        delta: i64,
    }

    impl CoalescableTx<i64> for AddTx {
        fn apply(&mut self, state: &mut i64) {
            *state += self.delta;
        }

        fn undo(&mut self, state: &mut i64) {
            *state -= self.delta;
        }

        fn merge_with(&mut self, next: &Self) -> MergeOutcome {
            let combined = self.delta + next.delta;
            if combined == 0 {
                MergeOutcome::MergedToNoOp
            } else {
                self.delta = combined;
                MergeOutcome::Merged
            }
        }
    }

    #[test]
    fn history_coalesce_save_barrier_and_noop() {
        let mut state = 0i64;
        let mut hist = CoalescedHistory::<i64, AddTx>::new();
        assert!(hist.is_clean());

        hist.push(&mut state, AddTx { delta: 5 });
        hist.push(&mut state, AddTx { delta: 3 });
        assert_eq!(state, 8);
        assert_eq!(hist.len(), 1);
        assert!(!hist.is_clean());

        // MergedToNoOp cancels out and restores clean state!
        hist.push(&mut state, AddTx { delta: -8 });
        assert_eq!(state, 0);
        assert_eq!(hist.len(), 0);
        assert!(hist.is_clean());

        // Save barrier refuses merge across clean_epoch.
        hist.push(&mut state, AddTx { delta: 10 });
        hist.mark_clean();
        assert!(hist.is_clean());
        hist.push(&mut state, AddTx { delta: 2 });
        assert_eq!(state, 12);
        assert_eq!(hist.len(), 2);
        assert!(!hist.is_clean());
        assert!(hist.undo(&mut state));
        assert_eq!(state, 10);
        assert!(hist.is_clean());
    }

    #[test]
    fn history_f9_redo_and_nested_macro_guard() {
        let mut state = 0i64;
        let mut hist = CoalescedHistory::<i64, AddTx>::new();
        hist.push(&mut state, AddTx { delta: 10 });
        hist.mark_clean();
        hist.push(&mut state, AddTx { delta: 2 });
        assert_eq!(state, 12);

        // F9 pop_for_f9_redo tweaks top transaction.
        let popped = hist.pop_for_f9_redo(&mut state);
        assert_eq!(popped, Some(AddTx { delta: 2 }));
        assert_eq!(state, 10);
        hist.push(&mut state, AddTx { delta: 7 });
        assert_eq!(state, 17);

        // Nested MacroTxGuard commits as one atomic undo step.
        {
            let mut outer = hist.macro_guard("outer");
            outer.push(&mut state, AddTx { delta: 1 });
            {
                let mut inner = outer.nested("inner");
                inner.push(&mut state, AddTx { delta: 4 });
            }
        }
        assert_eq!(state, 22);
        assert!(hist.undo(&mut state));
        assert_eq!(state, 17);
        assert!(hist.redo(&mut state));
        assert_eq!(state, 22);
    }

    #[test]
    fn derived_graph_lazy_and_batched_updates() -> Result<(), DerivedError> {
        let mut g = DerivedGraph::<i64>::new();
        let a = g.add_source(2);
        let b = g.add_source(3);
        let sum = g.add_derived(move |ctx| Ok(ctx.get(a)? + ctx.get(b)?));
        let doubled = g.add_derived(move |ctx| Ok(ctx.get(sum)? * 2));

        // Lazy: zero evaluations until get().
        assert_eq!(g.eval_count(sum), Some(0));
        assert_eq!(g.eval_count(doubled), Some(0));
        assert_eq!(g.get(doubled)?, 10);
        assert_eq!(g.eval_count(sum), Some(1));
        assert_eq!(g.eval_count(doubled), Some(1));

        // Cached pull does not re-evaluate.
        assert_eq!(g.get(doubled)?, 10);
        assert_eq!(g.eval_count(doubled), Some(1));

        // Same-value source set does not dirty dependents.
        assert!(!g.set_source(a, 2)?);
        assert_eq!(g.is_dirty(doubled), Some(false));

        // Batched update dirties once and evaluates lazily on pull.
        g.begin_update_group();
        assert!(g.set_source(a, 10)?);
        assert!(g.set_source(b, 5)?);
        assert_eq!(g.is_dirty(doubled), Some(false));
        g.end_update_group();
        assert_eq!(g.is_dirty(doubled), Some(true));
        assert_eq!(g.get(doubled)?, 30);
        assert_eq!(g.eval_count(sum), Some(2));
        assert_eq!(g.eval_count(doubled), Some(2));
        Ok(())
    }

    #[test]
    fn range_interval_index_and_tarjan_sccs() {
        let a = CellId(0);
        let sum = CellId(2);
        let doubled = CellId(3);

        // RangeIntervalIndex O(log n + k) overlap query.
        let mut index = RangeIntervalIndex::new();
        index.insert(RangeKey::new(0, 1, 100_000), sum);
        index.insert(RangeKey::new(0, 50, 60), doubled);
        index.insert(RangeKey::new(0, 200_000, 300_000), a);
        assert_eq!(index.query_point(0, 55), vec![sum, doubled]);
        assert_eq!(index.query_overlapping(0, 99_999, 150_000), vec![sum]);
        assert!(index.remove(RangeKey::new(0, 50, 60), doubled));
        assert_eq!(index.query_point(0, 55), vec![sum]);

        // Iterative Tarjan SCC cycle detection.
        let mut adj = BTreeMap::new();
        adj.insert(CellId(0), vec![CellId(1)]);
        adj.insert(CellId(1), vec![CellId(2)]);
        adj.insert(CellId(2), vec![CellId(0)]);
        adj.insert(CellId(3), vec![CellId(2)]);
        let sccs = find_sccs(&adj);
        assert!(sccs.iter().any(|c| c.len() == 3));
    }
}
