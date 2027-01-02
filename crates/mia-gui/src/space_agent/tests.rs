use drongo_syntax::parse_source;
use interlinked_crypto::AgilePeerKeypair;
use interlinked_identity::{AgentGrant, AgentGrantSpec, MAX_AGENT_GRANT_TTL_MS};

use super::*;

#[test]
fn monotonic_wal_chronology_commutative_tool_rank_and_compaction_circuit_breaker() {
    let mut agent = SpaceAgentState::new(OverlayGreenTree::default());
    agent.pin_preserve_directive("Never weaken #![forbid(unsafe_code)].");

    for idx in 1..=12u64 {
        let t = TurnSeq(idx);
        agent.apply_wal_delta(WalEventDelta::UpsertPart {
            turn: t,
            part: PartSeq(0),
            payload: SpacePart::Prose {
                text: format!("user-{idx}"),
                is_user: true,
                synthetic: false,
            },
        });
        agent.apply_wal_delta(WalEventDelta::FoldToolLifecycle {
            turn: t,
            part: PartSeq(1),
            call_id: format!("call-{idx}"),
            tool_name: "semantic_graph".to_string(),
            incoming: ToolLifecycle::Completed {
                input_json: "{}".to_string(),
                output: "token_payload ".repeat(2_000),
                cas_spill_oid: None,
                compacted: false,
            },
        });
    }

    agent.apply_wal_delta(WalEventDelta::FoldToolLifecycle {
        turn: TurnSeq(1),
        part: PartSeq(1),
        call_id: "call-1".to_string(),
        tool_name: "semantic_graph".to_string(),
        incoming: ToolLifecycle::Pending {
            raw_json: "{}".to_string(),
        },
    });
    assert!(matches!(
        agent.transcript_parts().get(&(TurnSeq(1), PartSeq(1))),
        Some(SpacePart::ToolCall {
            lifecycle: ToolLifecycle::Completed { .. },
            ..
        })
    ));

    let pruned = agent.prune_old_tool_outputs();
    assert!(pruned >= 1);
    assert!(matches!(
        agent.transcript_parts().get(&(TurnSeq(1), PartSeq(1))),
        Some(SpacePart::ToolCall {
            lifecycle: ToolLifecycle::Completed {
                output,
                cas_spill_oid: Some(_),
                compacted: true,
                ..
            },
            ..
        }) if output == CLEARED_TOOL_OUTPUT_PLACEHOLDER
    ));
    assert!(matches!(
        agent.transcript_parts().get(&(TurnSeq(12), PartSeq(1))),
        Some(SpacePart::ToolCall {
            lifecycle: ToolLifecycle::Completed {
                compacted: false,
                ..
            },
            ..
        })
    ));

    agent
        .insert_compaction_boundary(TurnSeq(13), "summary-1".to_string(), 190_000, 150_000)
        .unwrap();
    agent
        .insert_compaction_boundary(TurnSeq(14), "summary-2".to_string(), 185_000, 150_000)
        .unwrap();
    assert!(agent.circuit_breaker.tripped);
    assert_eq!(
        agent.insert_compaction_boundary(TurnSeq(15), "summary-3".to_string(), 180_000, 150_000),
        Err(AgentDispatchError::CompactionCircuitTripped)
    );
    let Some(SpacePart::CompactionBoundary {
        pinned_preserve_directives,
        ..
    }) = agent.transcript_parts().get(&(TurnSeq(14), PartSeq(0)))
    else {
        panic!("expected CompactionBoundary");
    };
    assert_eq!(
        pinned_preserve_directives,
        &vec!["Never weaken #![forbid(unsafe_code)].".to_string()]
    );
}

#[test]
fn prefix_cache_invariance_batch_partitioning_workspec_gate_pq_grant_and_assumption_rewind() {
    let src = "\
pub fn calc_fee(x: u64) -> u64 { x + 1 }
pub fn independent_job(y: u64) -> u64 { y * 2 }
pub fn test_calc_fee() { assert_eq!(calc_fee(1), 2); }
";
    let tree = OverlayGreenTree::from_sources(&[("src/fee.rs", src)]);
    let checkpoint_green = tree.current_id();
    let parsed = parse_source("src/fee.rs", src);
    let fee_sym = &parsed.symbols[0];
    let indep_sym = &parsed.symbols[1];
    let test_sym = &parsed.symbols[2];

    let mut agent = SpaceAgentState::new(tree);

    let env_diverge = agent.build_prompt_envelope("map blast radius");
    assert_eq!(
        agent.execute_architect_tool(&DrongoAgentTool::PatchSymbol {
            base_snapshot: checkpoint_green,
            symbol_id: fee_sym.id,
            new_source: "pub fn calc_fee(x: u64) -> u64 { x + 5 }".to_string(),
        }),
        Err(AgentDispatchError::L0ReadOnlyModeDenied)
    );
    agent.mode = AgentMode::ConvergeExecute;
    let env_converge = agent.build_prompt_envelope("execute plan");
    assert_eq!(
        env_diverge.prefix_cache_fingerprint(),
        env_converge.prefix_cache_fingerprint()
    );

    let batches = partition_tool_batches(vec![
        QueuedToolCall {
            call_id: "r1".to_string(),
            tool: DrongoAgentTool::QuerySymbol {
                symbol_id: fee_sym.id,
                full_body: false,
            },
        },
        QueuedToolCall {
            call_id: "r2".to_string(),
            tool: DrongoAgentTool::SemanticGraph {
                symbol_id: fee_sym.id,
            },
        },
        QueuedToolCall {
            call_id: "m1".to_string(),
            tool: DrongoAgentTool::PatchSymbol {
                base_snapshot: checkpoint_green,
                symbol_id: fee_sym.id,
                new_source: String::new(),
            },
        },
        QueuedToolCall {
            call_id: "r3".to_string(),
            tool: DrongoAgentTool::QuerySymbol {
                symbol_id: indep_sym.id,
                full_body: true,
            },
        },
    ]);
    assert_eq!(batches.len(), 3);
    assert_eq!(batches[0].calls.len(), 2);
    assert_eq!(batches[0].class, ToolConcurrencyClass::ReadOnlyParallel);
    assert_eq!(batches[1].calls.len(), 1);
    assert_eq!(batches[1].class, ToolConcurrencyClass::ExclusiveMutating);
    assert_eq!(batches[2].calls.len(), 1);

    let bloated_spec = WorkSpec {
        spec_id: WorkSpecId([9; 16]),
        base_green: checkpoint_green,
        target_layer: [0; 32],
        write_set: Vec::new(),
        read_set: Vec::new(),
        verify_tests: Vec::new(),
        required_primitives: PrimitiveSet::default(),
        autonomy_tier: 1,
        assumption_deps: Vec::new(),
        contract: "word ".repeat(180),
    };
    assert!(matches!(
        agent.dispatch_zero_history_worker(bloated_spec),
        Err(AgentDispatchError::WorkSpecTokenBudgetExceeded { .. })
    ));

    let spec_a_id = WorkSpecId([1; 16]);
    let spec_b_id = WorkSpecId([2; 16]);
    let pill_id = AssumptionId([7; 16]);
    agent.apply_wal_delta(WalEventDelta::UpsertPart {
        turn: TurnSeq(1),
        part: PartSeq(0),
        payload: SpacePart::Assumption(AssumptionPill {
            id: pill_id,
            checkpoint_green,
            question_short: "Fee rounding".to_string(),
            chosen_default: "ceil".to_string(),
            alternatives: vec!["floor".to_string()],
            state: AssumptionState::Speculative,
            dependent_specs: vec![spec_a_id],
        }),
    });

    agent
        .dispatch_zero_history_worker(WorkSpec {
            spec_id: spec_a_id,
            base_green: checkpoint_green,
            target_layer: [1; 32],
            write_set: vec![SymbolWritePrecondition {
                symbol: fee_sym.id,
                expected_contract_hash: fee_sym.contract_hash,
                observed_body_hash: Some(fee_sym.body_hash),
            }],
            read_set: vec![fee_sym.id],
            verify_tests: vec![test_sym.id],
            required_primitives: PrimitiveSet::default(),
            autonomy_tier: 1,
            assumption_deps: vec![pill_id],
            contract: "Add 10 bps fee".to_string(),
        })
        .unwrap();

    agent
        .dispatch_zero_history_worker(WorkSpec {
            spec_id: spec_b_id,
            base_green: checkpoint_green,
            target_layer: [1; 32],
            write_set: vec![SymbolWritePrecondition {
                symbol: indep_sym.id,
                expected_contract_hash: indep_sym.contract_hash,
                observed_body_hash: Some(indep_sym.body_hash),
            }],
            read_set: Vec::new(),
            verify_tests: Vec::new(),
            required_primitives: PrimitiveSet::default(),
            autonomy_tier: 1,
            assumption_deps: Vec::new(),
            contract: "Triple job".to_string(),
        })
        .unwrap();

    verify_worker_typestate_and_assumption_rewind(
        &mut agent,
        checkpoint_green,
        (spec_a_id, spec_b_id),
        pill_id,
        (fee_sym.id, indep_sym.id, test_sym.id),
    );
}

fn verify_worker_typestate_and_assumption_rewind(
    agent: &mut SpaceAgentState,
    checkpoint_green: GreenSnapshotId,
    specs: (WorkSpecId, WorkSpecId),
    pill_id: AssumptionId,
    syms: (SymbolId, SymbolId, SymbolId),
) {
    let (spec_a_id, spec_b_id) = specs;
    let (fee_id, indep_id, test_id) = syms;
    {
        let w_a = agent.worker_mut(&spec_a_id).unwrap();
        assert!(!w_a.zero_history_prompt.contains("user-"));
        assert_eq!(
            w_a.execute_tool(&DrongoAgentTool::PatchSymbol {
                base_snapshot: checkpoint_green,
                symbol_id: fee_id,
                new_source: "pub fn calc_fee(x: u64) -> u64 { x + 10 }".to_string(),
            }),
            Err(AgentDispatchError::WriteLockedInAwaitingRed(fee_id))
        );
        w_a.record_red_witness([0xAA; 32]);
        assert_eq!(
            w_a.execute_tool(&DrongoAgentTool::PatchSymbol {
                base_snapshot: checkpoint_green,
                symbol_id: test_id,
                new_source: "pub fn test_calc_fee() {}".to_string(),
            }),
            Err(AgentDispatchError::VerifyTestsFrozenReadOnly(test_id))
        );
        w_a.execute_tool(&DrongoAgentTool::PatchSymbol {
            base_snapshot: checkpoint_green,
            symbol_id: fee_id,
            new_source: "pub fn calc_fee(x: u64) -> u64 { x + 10 }".to_string(),
        })
        .unwrap();
    }
    {
        let w_b = agent.worker_mut(&spec_b_id).unwrap();
        w_b.execute_tool(&DrongoAgentTool::PatchSymbol {
            base_snapshot: checkpoint_green,
            symbol_id: indep_id,
            new_source: "pub fn independent_job(y: u64) -> u64 { y * 3 }".to_string(),
        })
        .unwrap();
    }

    let receipt = agent.override_assumption(pill_id, "floor").unwrap();
    assert_eq!(receipt.rewound_specs, vec![spec_a_id]);
    assert_eq!(receipt.untouched_specs, vec![spec_b_id]);
    assert_eq!(
        agent.worker(&spec_a_id).unwrap().overlay.current_id(),
        checkpoint_green
    );
    assert_ne!(
        agent.worker(&spec_b_id).unwrap().overlay.current_id(),
        checkpoint_green
    );

    let dev_kp = AgilePeerKeypair::from_seed(&[0x31; 32]);
    let worker_kp = AgilePeerKeypair::from_seed(&[0x42; 32]);
    let grant = AgentGrant::issue(
        AgentGrantSpec {
            grant_id: [5; 16],
            issuer_device_key: dev_kp.identity().key_id,
            agent_pk: worker_kp.identity().sign_pub.clone(),
            issued_at_ms: 1_000,
            expires_at_ms: 1_000 + MAX_AGENT_GRANT_TTL_MS,
            base_green: checkpoint_green.0,
            allowed_layer: [1; 32],
            write_set: vec![indep_id.0],
            forbid_frozen_wire: true,
        },
        &dev_kp,
    )
    .unwrap();
    let new_b_green = agent.worker(&spec_b_id).unwrap().overlay.current_id();
    let attestation = PatchAttestation::sign(
        grant,
        vec![(indep_id.0, false)],
        None,
        [0x77; 32],
        new_b_green.0,
        &worker_kp,
    );
    let merged_id = agent
        .verify_and_merge_worker_overlay(spec_b_id, &dev_kp.identity().sign_pub, attestation, 5_000)
        .unwrap();
    assert_eq!(merged_id, new_b_green);
    assert!(
        agent
            .main_tree
            .reconstruct_file("src/fee.rs")
            .unwrap()
            .contains("y * 3")
    );
}
