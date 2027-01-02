//! Ring-1 Sans-I/O project management and idea collation engine for Interlinked:
//! - [`ideas`]: Ideon-inspired idea capture, upvoting, deterministic tag clustering,
//!   and promotion into tracked work items.
//! - [`work`]: Plane-inspired cycles, modules, work items, and symbol contract drift
//!   detection, paired with Leantime OKRs and a low-WIP neurodivergent [`FocusQueue`].
//! - [`blocks`]: AppFlowy-inspired block documents and a zero-copy [`WorkItemModel`]
//!   adapter for `interlinked-model` `FilterProxy` and `SortProxy` Kanban/Table boards.
//! - [`persist`]: Sans-I/O lossless JSON persistence for [`ProjectWorkspace`] and [`BlockDoc`].

#![forbid(unsafe_code)]

pub mod blocks;
pub mod ideas;
pub mod persist;
pub mod work;

pub use blocks::{
    Block, BlockDoc, BlockId, BlockKind, ROLE_CYCLE, ROLE_MODULE, ROLE_PRIORITY, ROLE_STATE,
    ROLE_TITLE, WorkItemModel, work_item_state_label,
};
pub use ideas::{IdeaBoard, IdeaCard, IdeaCluster, PmError};
pub use work::{
    Cycle, FocusQueue, GoalOkr, MAX_FOCUS_WIP, Module, ProjectWorkspace, SymbolLink, WorkItem,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-pm"
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use interlinked_core::PrefixedId;
    use interlinked_cortex::WorkItemState;
    use interlinked_model::{FilterProxy, ItemModel, RoleSink, RoleValue, SortProxy};

    use super::*;

    fn make_id(prefix: &str, ts: u64, byte: u8) -> Result<PrefixedId, PmError> {
        PrefixedId::from_parts(prefix, ts, [byte; 10])
            .map_err(|err| PmError::InvalidId(err.to_string()))
    }

    fn make_item(
        id: PrefixedId,
        title: &str,
        state: WorkItemState,
        priority: u8,
        cycle: Option<&str>,
        module: Option<&str>,
        goal: Option<&str>,
    ) -> WorkItem {
        WorkItem {
            id,
            title: title.to_string(),
            state,
            cycle_id: cycle.map(str::to_string),
            module_id: module.map(str::to_string),
            goal_id: goal.map(str::to_string),
            priority,
            symbol_links: Vec::new(),
        }
    }

    #[test]
    fn crate_id_matches() {
        assert_eq!(crate_id(), "interlinked-pm");
    }

    #[test]
    fn idea_capture_voting_and_deterministic_clustering() -> Result<(), PmError> {
        let mut board = IdeaBoard::new();
        let id1 = make_id("idea", 1_000, 1)?;
        let id2 = make_id("idea", 2_000, 2)?;
        let id3 = make_id("idea", 3_000, 3)?;

        board.capture_idea(
            id1.clone(),
            "Zero-copy Kanban",
            "Project work items via FilterProxy + SortProxy",
            vec![
                "ui".to_string(),
                "perf".to_string(),
                " ui ".to_string(),
                String::new(),
            ],
        )?;
        board.capture_idea(
            id2.clone(),
            "Focus WIP Guard",
            "Limit active neurodivergent focus queue to 3",
            vec!["ux".to_string(), "ui".to_string()],
        )?;
        board.capture_idea(
            id3.clone(),
            "Contract Drift Alerts",
            "Detect symbol hash divergence on work items",
            vec!["perf".to_string(), "alpha".to_string()],
        )?;

        assert_eq!(
            board.capture_idea(id1.clone(), "Dup", "Dup", Vec::new()),
            Err(PmError::DuplicateEntry(id1.to_string()))
        );
        assert_eq!(board.upvote(&id1)?, 1);
        assert_eq!(board.upvote(&id1)?, 2);
        assert_eq!(board.upvote(&id2)?, 1);
        assert_eq!(board.upvote(&id3)?, 1);
        assert_eq!(
            board.upvote(&make_id("idea", 9_999, 9)?),
            Err(PmError::IdeaNotFound)
        );

        let clusters = board.cluster_by_shared_tags();
        // perf: id1(2) + id3(1) = 3; ui: id1(2) + id2(1) = 3 -> tie breaks by tag asc ("perf" < "ui")
        // alpha: id3(1) = 1; ux: id2(1) = 1 -> tie breaks by tag asc ("alpha" < "ux")
        let tags: Vec<(&str, u32)> = clusters
            .iter()
            .map(|c| (c.tag.as_str(), c.total_votes))
            .collect();
        assert_eq!(tags, vec![("perf", 3), ("ui", 3), ("alpha", 1), ("ux", 1)]);
        assert_eq!(clusters[0].idea_ids, vec![id1.clone(), id3]);
        assert_eq!(clusters[1].idea_ids, vec![id1, id2]);
        Ok(())
    }

    #[test]
    fn idea_promotion_links_work_item_and_blocks_duplicates() -> Result<(), PmError> {
        let mut board = IdeaBoard::new();
        let idea_id = make_id("idea", 1_500, 1)?;
        let work_id = make_id("wi", 4_000, 4)?;
        let second_work_id = make_id("wi", 4_001, 5)?;

        board.capture_idea(
            idea_id.clone(),
            "Zero-copy Kanban",
            "Board projection",
            vec!["ui".to_string()],
        )?;
        let promoted = board.promote_to_work_item(&idea_id, work_id.clone())?;
        assert_eq!(promoted.id, work_id);
        assert_eq!(promoted.title, "Zero-copy Kanban");
        assert_eq!(promoted.state, WorkItemState::NotStarted);
        assert_eq!(
            board
                .ideas()
                .get(&idea_id)
                .and_then(|c| c.promoted_work_item.clone()),
            Some(work_id)
        );
        assert!(matches!(
            board.promote_to_work_item(&idea_id, second_work_id),
            Err(PmError::DuplicateEntry(_))
        ));
        Ok(())
    }

    #[test]
    fn focus_queue_enforces_max_wip_three() -> Result<(), PmError> {
        let mut queue = FocusQueue::new();
        assert!(queue.is_empty());
        assert!(!queue.is_full());
        assert_eq!(MAX_FOCUS_WIP, 3);

        let w1 = make_id("wi", 100, 1)?;
        let w2 = make_id("wi", 200, 2)?;
        let w3 = make_id("wi", 300, 3)?;
        let w4 = make_id("wi", 400, 4)?;

        queue.push(w1.clone())?;
        assert_eq!(
            queue.push(w1.clone()),
            Err(PmError::DuplicateEntry(w1.to_string()))
        );
        queue.push(w2.clone())?;
        queue.push(w3.clone())?;
        assert_eq!(queue.len(), 3);
        assert!(queue.is_full());
        assert_eq!(
            queue.push(w4.clone()),
            Err(PmError::FocusQueueFull { limit: 3 })
        );

        assert!(queue.complete(&w2));
        assert!(!queue.complete(&w2));
        assert!(!queue.is_full());
        queue.push(w4.clone())?;
        assert!(queue.is_full());
        assert_eq!(queue.items(), &[w1, w3, w4]);
        Ok(())
    }

    #[test]
    fn workspace_validates_plane_work_item_states() -> Result<(), PmError> {
        let mut ws = ProjectWorkspace::new();
        let idea_id = make_id("idea", 500, 10)?;
        let wi1 = make_id("wi", 600, 11)?;
        let missing = make_id("wi", 700, 12)?;

        ws.ideas.capture_idea(
            idea_id.clone(),
            "Ship PM",
            "Core engine",
            vec!["pm".to_string()],
        )?;
        assert_eq!(ws.promote_idea(&idea_id, wi1.clone())?.title, "Ship PM");

        let blank_wait = WorkItemState::Waiting {
            unblock_event: "   ".to_string(),
        };
        assert!(matches!(
            ws.transition_state(&wi1, blank_wait),
            Err(PmError::InvalidWorkItemState(_))
        ));

        let multi_q = WorkItemState::NeedsAnswer {
            question: "Should we do A? Or B?".to_string(),
            recommendation: "Choose A".to_string(),
        };
        assert!(matches!(
            ws.transition_state(&wi1, multi_q),
            Err(PmError::InvalidWorkItemState(_))
        ));

        ws.transition_state(
            &wi1,
            WorkItemState::NeedsAnswer {
                question: "Should we enable zero-copy proxy sorting?".to_string(),
                recommendation: "Yes, compose FilterProxy and SortProxy".to_string(),
            },
        )?;
        assert_eq!(
            ws.transition_state(&missing, WorkItemState::Working),
            Err(PmError::WorkItemNotFound)
        );
        Ok(())
    }

    #[test]
    fn workspace_detects_symbol_contract_drift() -> Result<(), PmError> {
        let mut ws = ProjectWorkspace::new();
        ws.add_cycle(Cycle {
            id: "cyc-1".to_string(),
            name: "Wave G".to_string(),
            start_epoch: 1_700_000_000,
            end_epoch: 1_701_209_600,
        })?;
        ws.add_module(Module {
            id: "mod-pm".to_string(),
            name: "PM Engine".to_string(),
        })?;

        let wi1 = make_id("wi", 600, 11)?;
        let wi2 = make_id("wi", 700, 12)?;

        let mut item1 = make_item(
            wi1.clone(),
            "Ship PM",
            WorkItemState::Working,
            1,
            Some("cyc-1"),
            Some("mod-pm"),
            None,
        );
        item1.symbol_links.push(SymbolLink {
            path: "src/work.rs".to_string(),
            symbol_name: "ProjectWorkspace::transition_state".to_string(),
            contract_hash: [0xAA; 32],
        });
        ws.upsert_item(item1)?;

        let mut item2 = make_item(
            wi2.clone(),
            "Stable API",
            WorkItemState::Working,
            2,
            Some("cyc-1"),
            Some("mod-pm"),
            None,
        );
        item2.symbol_links.push(SymbolLink {
            path: "src/ideas.rs".to_string(),
            symbol_name: "IdeaBoard::upvote".to_string(),
            contract_hash: [0xBB; 32],
        });
        item2.symbol_links.push(SymbolLink {
            path: "src/blocks.rs".to_string(),
            symbol_name: "removed_fn".to_string(),
            contract_hash: [0xCC; 32],
        });
        ws.upsert_item(item2)?;

        let mut current_hashes = BTreeMap::new();
        current_hashes.insert(
            (
                "src/work.rs".to_string(),
                "ProjectWorkspace::transition_state".to_string(),
            ),
            [0x11; 32],
        );
        current_hashes.insert(
            ("src/ideas.rs".to_string(), "IdeaBoard::upvote".to_string()),
            [0xBB; 32],
        );

        let drift = ws.detect_contract_drift(&current_hashes);
        assert_eq!(
            drift,
            vec![
                (
                    wi1,
                    "src/work.rs::ProjectWorkspace::transition_state".to_string()
                ),
                (wi2, "src/blocks.rs::removed_fn".to_string()),
            ]
        );
        Ok(())
    }

    #[test]
    fn okr_permille_and_workspace_rollup() -> Result<(), PmError> {
        let zero_goal = GoalOkr {
            id: "g-zero".to_string(),
            title: "Unbounded".to_string(),
            target_units: 0,
            completed_units: 5,
        };
        assert_eq!(zero_goal.progress_permille(), 0);

        let capped_goal = GoalOkr {
            id: "g-cap".to_string(),
            title: "Overflow-safe".to_string(),
            target_units: u32::MAX,
            completed_units: u32::MAX,
        };
        assert_eq!(capped_goal.progress_permille(), 1_000);

        let mut ws = ProjectWorkspace::new();
        ws.add_goal(GoalOkr {
            id: "okr-1".to_string(),
            title: "Deliver Ring-1 PM".to_string(),
            target_units: 10,
            completed_units: 4,
        })?;
        assert_eq!(ws.okr_rollup_permille("unknown"), 0);
        assert_eq!(ws.okr_rollup_permille("okr-1"), 400);

        let w1 = make_id("wi", 1_000, 1)?;
        let w2 = make_id("wi", 2_000, 2)?;
        ws.upsert_item(make_item(
            w1,
            "Task A",
            WorkItemState::Merged,
            1,
            None,
            None,
            Some("okr-1"),
        ))?;
        ws.upsert_item(make_item(
            w2,
            "Task B",
            WorkItemState::Working,
            2,
            None,
            None,
            Some("okr-1"),
        ))?;
        assert_eq!(ws.okr_rollup_permille("okr-1"), 450);
        Ok(())
    }

    #[test]
    fn block_doc_todos_and_symbol_refs() {
        let mut doc = BlockDoc::new();
        let h1 = doc.push_block(BlockKind::Heading {
            level: 1,
            text: "Architecture".to_string(),
        });
        let todo_id = doc.push_block(BlockKind::Todo {
            text: "Verify Ring-1 purity".to_string(),
            done: false,
        });
        doc.push_block(BlockKind::Paragraph("Sans-I/O PM engine.".to_string()));
        doc.push_block(BlockKind::Code {
            lang: "rust".to_string(),
            source: "assert_eq!(MAX_FOCUS_WIP, 3);".to_string(),
        });
        doc.push_block(BlockKind::Callout("Zero third-party deps".to_string()));
        let sym = SymbolLink {
            path: "src/work.rs".to_string(),
            symbol_name: "FocusQueue::push".to_string(),
            contract_hash: [7u8; 32],
        };
        doc.push_block(BlockKind::SymbolRef(sym.clone()));

        assert_eq!(doc.blocks().len(), 6);
        assert_eq!(doc.toggle_todo(h1), None);
        assert_eq!(doc.toggle_todo(BlockId(999)), None);
        assert_eq!(doc.toggle_todo(todo_id), Some(true));
        assert_eq!(doc.toggle_todo(todo_id), Some(false));
        assert_eq!(doc.referenced_symbols(), vec![&sym]);
    }

    #[test]
    fn work_item_model_filter_and_sort_proxy_kanban_projection() -> Result<(), PmError> {
        let mut model = WorkItemModel::new();
        let k1 = model.push(make_item(
            make_id("wi", 10, 1)?,
            "Low priority active",
            WorkItemState::Working,
            3,
            Some("cyc-1"),
            Some("mod-ui"),
            None,
        ));
        let k2 = model.push(make_item(
            make_id("wi", 20, 2)?,
            "Merged item",
            WorkItemState::Merged,
            0,
            Some("cyc-1"),
            Some("mod-core"),
            None,
        ));
        let k3 = model.push(make_item(
            make_id("wi", 30, 3)?,
            "Urgent active",
            WorkItemState::Working,
            1,
            Some("cyc-1"),
            Some("mod-pm"),
            None,
        ));
        let _k4 = model.push(make_item(
            make_id("wi", 40, 4)?,
            "Other cycle active",
            WorkItemState::Working,
            0,
            Some("cyc-2"),
            None,
            None,
        ));
        assert_ne!(k1, k2);
        assert_eq!(model.column_count(), 5);

        let filtered = FilterProxy::new(model, |src, row| {
            let mut sink = RoleSink::new();
            src.fetch_roles(row, 0, ROLE_STATE | ROLE_CYCLE, &mut sink);
            let is_working = sink.get(ROLE_STATE).and_then(RoleValue::as_str) == Some("working");
            let in_cycle = sink.get(ROLE_CYCLE).and_then(RoleValue::as_str) == Some("cyc-1");
            is_working && in_cycle
        });

        let sorted = SortProxy::new(filtered, |src, a, b| {
            let mut sa = RoleSink::new();
            let mut sb = RoleSink::new();
            src.fetch_roles(a, 0, ROLE_PRIORITY, &mut sa);
            src.fetch_roles(b, 0, ROLE_PRIORITY, &mut sb);
            let pa = sa.get(ROLE_PRIORITY).and_then(RoleValue::as_int);
            let pb = sb.get(ROLE_PRIORITY).and_then(RoleValue::as_int);
            pa.cmp(&pb)
        });

        assert_eq!(sorted.row_count(), 2);
        assert_eq!(sorted.row_key(0), Some(k3));
        assert_eq!(sorted.row_key(1), Some(k1));

        let mut sink = RoleSink::new();
        sorted.fetch_roles(
            0,
            0,
            ROLE_TITLE | ROLE_STATE | ROLE_PRIORITY | ROLE_CYCLE | ROLE_MODULE,
            &mut sink,
        );
        assert_eq!(
            sink.get(ROLE_TITLE).and_then(RoleValue::as_str),
            Some("Urgent active")
        );
        assert_eq!(
            sink.get(ROLE_STATE).and_then(RoleValue::as_str),
            Some("working")
        );
        assert_eq!(sink.get(ROLE_PRIORITY).and_then(RoleValue::as_int), Some(1));
        assert_eq!(
            sink.get(ROLE_CYCLE).and_then(RoleValue::as_str),
            Some("cyc-1")
        );
        assert_eq!(
            sink.get(ROLE_MODULE).and_then(RoleValue::as_str),
            Some("mod-pm")
        );
        Ok(())
    }
}
