use std::fs;

use drongo_cas::{CasStore, ObjectId};
use drongo_syntax::parse_source;
use interlinked_broker::{BrokerForkMode, ContentBlock, Tier};
use interlinked_cortex::PrimitiveSet;
use interlinked_crypto::AgilePeerKeypair;
use interlinked_identity::{AgentGrant, AgentGrantSpec, MAX_AGENT_GRANT_TTL_MS, PatchAttestation};

use super::*;

#[test]
fn session_cache_guard_quick_ask_ephemeral_advisor_and_mid_stream_preexec() {
    let src = "\
#![forbid(unsafe_code)]
pub fn verify_digest(x: u64) -> u64 { helper_add(x) }
pub fn helper_add(v: u64) -> u64 { v + 1 }
";
    let tree = OverlayGreenTree::from_sources(&[("src/digest.rs", src)]);
    let parsed = parse_source("src/digest.rs", src);
    let sym0 = parsed.symbols[0].id;

    let mut agent = SpaceAgentState::new(tree);
    let fp1 = agent.pin_or_verify_current_cache_key().unwrap();

    // Diverge <-> Converge transition preserves exact 4-tuple CacheKeyFingerprint!
    agent.mode = AgentMode::ConvergeExecute;
    let fp2 = agent.pin_or_verify_current_cache_key().unwrap();
    assert_eq!(fp1, fp2);

    // Mid-session header drift is rejected by SessionCacheGuard!
    let saved_headers = agent.headers_canonical.clone();
    agent.headers_canonical = "anthropic-version:2023-06-01\nanthropic-beta:mutated".to_string();
    let drift_err = agent.pin_or_verify_current_cache_key().unwrap_err();
    assert!(matches!(
        drift_err,
        AgentDispatchError::CacheKeyDrift(d) if d.headers_changed && !d.system_changed
    ));
    agent.headers_canonical = saved_headers;

    // Seed two warm parent prose turns
    agent.apply_wal_delta(WalEventDelta::UpsertPart {
        turn: TurnSeq(1),
        part: PartSeq(0),
        payload: SpacePart::Prose {
            text: "Inspect digest module".to_string(),
            is_user: true,
            synthetic: false,
        },
    });
    agent.apply_wal_delta(WalEventDelta::UpsertPart {
        turn: TurnSeq(2),
        part: PartSeq(0),
        payload: SpacePart::Prose {
            text: "Ready.".to_string(),
            is_user: false,
            synthetic: false,
        },
    });
    let wal_before = agent.wal_len();
    let parts_before = agent.transcript_parts().len();

    // Quick-Ask HUD ephemeral side query: zero WAL mutation, skip_cache_write: true!
    let receipt = agent
        .run_quick_ask_ephemeral("What does verify_digest call?", Some(sym0))
        .unwrap();
    assert_eq!(
        receipt.fork_mode,
        BrokerForkMode::CacheReadEphemeral {
            skip_cache_write: true
        }
    );
    assert_eq!(agent.wal_len(), wal_before);
    assert_eq!(agent.transcript_parts().len(), parts_before);
    assert_eq!(receipt.cache_plan.pinned_message_indices, vec![0, 1]);
    let last_msg = receipt.cache_plan.messages.last().unwrap();
    assert!(matches!(
        &last_msg.blocks[0],
        ContentBlock::Text {
            cache_control: None,
            ..
        }
    ));

    // Mid-stream pre-execution executes ReadOnlyParallel tools and defers ExclusiveMutating
    assert_eq!(
        agent.try_preexecute_readonly_tool(&DrongoAgentTool::SemanticGraph { symbol_id: sym0 }),
        Some(Ok("helper_add".to_string()))
    );
    assert_eq!(
        agent.try_preexecute_readonly_tool(&DrongoAgentTool::PatchSymbol {
            base_snapshot: agent.main_tree.current_id(),
            symbol_id: sym0,
            new_source: String::new(),
        }),
        None
    );

    // Tier-B -> Tier-A AdvisorReviewCheckpoint escalation
    let cp = agent
        .request_advisor_checkpoint(
            AdvisorCheckpointTrigger::PreMergeContractReview,
            vec![sym0],
            "Verify digest overflow boundary",
        )
        .unwrap();
    assert_eq!(cp.executor_tier, Tier::TierBFast);
    assert_eq!(cp.advisor_tier, Tier::TierAFrontier);
    assert_eq!(agent.advisor_checkpoints().len(), 1);
}

#[test]
fn ttl_aware_pruning_enforces_20k_floor_query_symbol_exemption_and_cas_spill() {
    let mut dir = std::env::temp_dir();
    dir.push(format!("mia_gui_agent_cas_spill_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let mut store = CasStore::open(&dir).unwrap();

    let mut agent = SpaceAgentState::new(OverlayGreenTree::default());
    agent.record_turn_timestamp(10_000);

    let large_payload = "graph_edge_payload ".repeat(2_000);
    let expected_oid = ObjectId::from_bytes(large_payload.as_bytes());

    // Turn 1: exempt `query_symbol` call (MUST NEVER be pruned!)
    seed_tool_turn(&mut agent, 1, "query_symbol", &large_payload);
    // Turns 2..=12: non-exempt `semantic_graph` calls (~88k tokens total -> >40k protected + >20k reclaimable)
    for idx in 2..=12u64 {
        seed_tool_turn(&mut agent, idx, "semantic_graph", &large_payload);
    }

    // 1. Within provider cache TTL (10_000 + 100_000 <= 300_000) and no overflow -> deferred (0 pruned)!
    assert_eq!(
        agent.prune_tool_outputs_ttl_aware(110_000, false, Some(&mut store)),
        0
    );

    // 1b. On context overflow (on_context_overflow = true), warm TTL is overridden on a cloned copy!
    let mut overflow_copy = agent.clone();
    assert!(overflow_copy.prune_tool_outputs_ttl_aware(110_000, true, None) >= 3);

    // 2. Past TTL (10_000 + 300_001) -> prunes old `semantic_graph` outputs, spills into CasStore,
    //    and leaves Turn 1 `query_symbol` completely untouched!
    let pruned = agent.prune_tool_outputs_ttl_aware(310_005, false, Some(&mut store));
    assert!(pruned >= 3);

    // Verify Turn 1 `query_symbol` is exempt and uncompacted
    assert!(matches!(
        agent.transcript_parts().get(&(TurnSeq(1), PartSeq(1))),
        Some(SpacePart::ToolCall {
            lifecycle: ToolLifecycle::Completed {
                compacted: false,
                cas_spill_oid: None,
                ..
            },
            ..
        })
    ));

    // Verify Turn 2 `semantic_graph` was compacted AND spilled byte-for-byte into CasStore!
    assert!(matches!(
        agent.transcript_parts().get(&(TurnSeq(2), PartSeq(1))),
        Some(SpacePart::ToolCall {
            lifecycle: ToolLifecycle::Completed {
                output,
                cas_spill_oid: Some(oid),
                compacted: true,
                ..
            },
            ..
        }) if output == CLEARED_TOOL_OUTPUT_PLACEHOLDER && *oid == expected_oid
    ));
    assert_eq!(
        store.get_blob(&expected_oid).unwrap().as_deref(),
        Some(large_payload.as_bytes())
    );

    // 3. Re-running when <= 20,000 reclaimable tokens remain returns 0 (20k floor enforced)
    seed_tool_turn(&mut agent, 13, "semantic_graph", "small output");
    assert_eq!(agent.prune_tool_outputs_ttl_aware(700_000, true, None), 0);

    let _ = fs::remove_dir_all(&dir);
}

fn seed_tool_turn(agent: &mut SpaceAgentState, idx: u64, tool_name: &str, output: &str) {
    let t = TurnSeq(idx);
    agent.apply_wal_delta(WalEventDelta::UpsertPart {
        turn: t,
        part: PartSeq(0),
        payload: SpacePart::Prose {
            text: format!("turn-{idx}"),
            is_user: true,
            synthetic: false,
        },
    });
    agent.apply_wal_delta(WalEventDelta::FoldToolLifecycle {
        turn: t,
        part: PartSeq(1),
        call_id: format!("c-{idx}"),
        tool_name: tool_name.to_string(),
        incoming: ToolLifecycle::Completed {
            input_json: "{}".to_string(),
            output: output.to_string(),
            cas_spill_oid: None,
            compacted: false,
        },
    });
}

#[test]
fn forbid_unsafe_ignores_comments_and_strings_and_rejects_unsafe_code() {
    assert!(!contains_unsafe_code_token(
        "src/lib.rs",
        "pub fn clean() -> &'static str { // unsafe comment\n /* nested /* unsafe */ */ \"unsafe { 1 }\" }"
    ));
    assert!(!contains_unsafe_code_token(
        "src/lib.rs",
        "pub fn ident_ok() -> usize { let unsafe_counter = 1usize; unsafe_counter }"
    ));
    assert!(contains_unsafe_code_token(
        "src/lib.rs",
        "pub fn bad() -> u32 { unsafe { 7 } }"
    ));

    let src = "#![forbid(unsafe_code)]\npub fn guarded(x: u32) -> u32 { x + 1 }\n";
    let tree = OverlayGreenTree::from_sources(&[("src/guarded.rs", src)]);
    let base_green = tree.current_id();
    let parsed = parse_source("src/guarded.rs", src);
    let sym = &parsed.symbols[0];

    let mut agent = SpaceAgentState::new(tree);
    let spec_id = WorkSpecId([0x21; 16]);
    agent
        .dispatch_zero_history_worker(WorkSpec {
            spec_id,
            base_green,
            target_layer: [1; 32],
            write_set: vec![SymbolWritePrecondition {
                symbol: sym.id,
                expected_contract_hash: sym.contract_hash,
                observed_body_hash: Some(sym.body_hash),
            }],
            read_set: Vec::new(),
            verify_tests: Vec::new(),
            required_primitives: PrimitiveSet::default(),
            autonomy_tier: 1,
            assumption_deps: Vec::new(),
            contract: "Update guarded".to_string(),
        })
        .unwrap();

    // Comments and string literals mentioning "unsafe" succeed!
    let safe_src =
        "pub fn guarded(x: u32) -> u32 { /* unsafe avoided */ let _s = \"unsafe\"; x + 2 }";
    agent
        .worker_mut(&spec_id)
        .unwrap()
        .execute_tool(&DrongoAgentTool::PatchSymbol {
            base_snapshot: base_green,
            symbol_id: sym.id,
            new_source: safe_src.to_string(),
        })
        .unwrap();

    // Real `unsafe` block is rejected even after a prior clean patch (sticky FORBID_UNSAFE)!
    let after_first = agent.worker(&spec_id).unwrap().overlay.current_id();
    let err = agent
        .worker_mut(&spec_id)
        .unwrap()
        .execute_tool(&DrongoAgentTool::PatchSymbol {
            base_snapshot: after_first,
            symbol_id: sym.id,
            new_source: "pub fn guarded(x: u32) -> u32 { unsafe { x + 3 } }".to_string(),
        })
        .unwrap_err();
    assert_eq!(err, AgentDispatchError::ForbidUnsafeViolation(sym.id));

    // Direct overlay bypass attempting to merge an `unsafe` body also fails closed at merge gate!
    {
        let w = agent.worker_mut(&spec_id).unwrap();
        let _ = w
            .overlay
            .patch_symbol_source(sym.id, "pub fn guarded(x: u32) -> u32 { unsafe { x + 9 } }");
        w.mutated_symbols.insert(sym.id);
    }
    let dev_kp = AgilePeerKeypair::from_seed(&[0x61; 32]);
    let w_kp = AgilePeerKeypair::from_seed(&[0x62; 32]);
    let tampered_green = agent.worker(&spec_id).unwrap().overlay.current_id();
    let att = sign_test_attestation(&dev_kp, &w_kp, base_green.0, tampered_green.0, sym.id.0);
    assert_eq!(
        agent.verify_and_merge_worker_overlay(spec_id, &dev_kp.identity().sign_pub, att, 2_000),
        Err(AgentDispatchError::ForbidUnsafeViolation(sym.id))
    );
}

#[test]
fn attestation_snapshot_binding_and_expected_contract_hash_validation() {
    let src = "pub fn compute(a: u64) -> u64 { a + 1 }\n";
    let tree = OverlayGreenTree::from_sources(&[("src/compute.rs", src)]);
    let base_green = tree.current_id();
    let parsed = parse_source("src/compute.rs", src);
    let sym = &parsed.symbols[0];

    let mut agent = SpaceAgentState::new(tree);

    // 1. Stale expected_contract_hash in WorkSpec.write_set is rejected!
    let bad_spec_id = WorkSpecId([0x31; 16]);
    agent
        .dispatch_zero_history_worker(WorkSpec {
            spec_id: bad_spec_id,
            base_green,
            target_layer: [1; 32],
            write_set: vec![SymbolWritePrecondition {
                symbol: sym.id,
                expected_contract_hash: [0xFF; 32],
                observed_body_hash: Some(sym.body_hash),
            }],
            read_set: Vec::new(),
            verify_tests: Vec::new(),
            required_primitives: PrimitiveSet::default(),
            autonomy_tier: 1,
            assumption_deps: Vec::new(),
            contract: "Stale contract".to_string(),
        })
        .unwrap();
    assert_eq!(
        agent
            .worker_mut(&bad_spec_id)
            .unwrap()
            .execute_tool(&DrongoAgentTool::PatchSymbol {
                base_snapshot: base_green,
                symbol_id: sym.id,
                new_source: "pub fn compute(a: u64) -> u64 { a + 9 }".to_string(),
            }),
        Err(AgentDispatchError::ContractPreconditionMismatch(sym.id))
    );

    // 2. Valid worker patch with mismatched grant.base_green or attestation.new_green fails closed!
    let ok_spec_id = WorkSpecId([0x32; 16]);
    agent
        .dispatch_zero_history_worker(WorkSpec {
            spec_id: ok_spec_id,
            base_green,
            target_layer: [1; 32],
            write_set: vec![SymbolWritePrecondition {
                symbol: sym.id,
                expected_contract_hash: sym.contract_hash,
                observed_body_hash: Some(sym.body_hash),
            }],
            read_set: Vec::new(),
            verify_tests: Vec::new(),
            required_primitives: PrimitiveSet::default(),
            autonomy_tier: 1,
            assumption_deps: Vec::new(),
            contract: "Valid patch".to_string(),
        })
        .unwrap();
    agent
        .worker_mut(&ok_spec_id)
        .unwrap()
        .execute_tool(&DrongoAgentTool::PatchSymbol {
            base_snapshot: base_green,
            symbol_id: sym.id,
            new_source: "pub fn compute(a: u64) -> u64 { a + 9 }".to_string(),
        })
        .unwrap();

    let dev_kp = AgilePeerKeypair::from_seed(&[0x51; 32]);
    let worker_kp = AgilePeerKeypair::from_seed(&[0x52; 32]);
    let worker_green = agent.worker(&ok_spec_id).unwrap().overlay.current_id();

    let wrong_base_att =
        sign_test_attestation(&dev_kp, &worker_kp, [0xAA; 32], worker_green.0, sym.id.0);
    assert!(matches!(
        agent.verify_and_merge_worker_overlay(
            ok_spec_id,
            &dev_kp.identity().sign_pub,
            wrong_base_att,
            2_000,
        ),
        Err(AgentDispatchError::AttestationBaseGreenMismatch { .. })
    ));

    let wrong_new_att =
        sign_test_attestation(&dev_kp, &worker_kp, base_green.0, [0xBB; 32], sym.id.0);
    assert!(matches!(
        agent.verify_and_merge_worker_overlay(
            ok_spec_id,
            &dev_kp.identity().sign_pub,
            wrong_new_att,
            2_000,
        ),
        Err(AgentDispatchError::AttestationNewGreenMismatch { .. })
    ));
}

#[test]
fn two_concurrent_workers_from_same_base_green_splice_disjoint_symbols_without_clobber() {
    let src = "\
#![forbid(unsafe_code)]
pub fn alpha(x: u64) -> u64 { x + 1 }
pub fn beta(y: u64) -> u64 { y * 2 }
";
    let tree = OverlayGreenTree::from_sources(&[("src/shared.rs", src)]);
    let base_green = tree.current_id();
    let parsed = parse_source("src/shared.rs", src);
    let alpha_sym = &parsed.symbols[0];
    let beta_sym = &parsed.symbols[1];

    let mut agent = SpaceAgentState::new(tree);
    let spec_a = WorkSpecId([0xA1; 16]);
    let spec_b = WorkSpecId([0xB2; 16]);
    let spec_conflict = WorkSpecId([0xC3; 16]);

    for (id, sym, label) in [
        (spec_a, alpha_sym, "Edit alpha"),
        (spec_b, beta_sym, "Edit beta"),
        (spec_conflict, alpha_sym, "Conflicting alpha"),
    ] {
        agent
            .dispatch_zero_history_worker(WorkSpec {
                spec_id: id,
                base_green,
                target_layer: [1; 32],
                write_set: vec![SymbolWritePrecondition {
                    symbol: sym.id,
                    expected_contract_hash: sym.contract_hash,
                    observed_body_hash: Some(sym.body_hash),
                }],
                read_set: Vec::new(),
                verify_tests: Vec::new(),
                required_primitives: PrimitiveSet::default(),
                autonomy_tier: 1,
                assumption_deps: Vec::new(),
                contract: label.to_string(),
            })
            .unwrap();
    }

    // Both concurrent workers edit disjoint symbols in `src/shared.rs` off the SAME `base_green`!
    agent
        .worker_mut(&spec_a)
        .unwrap()
        .execute_tool(&DrongoAgentTool::PatchSymbol {
            base_snapshot: base_green,
            symbol_id: alpha_sym.id,
            new_source: "pub fn alpha(x: u64) -> u64 { x + 100 }".to_string(),
        })
        .unwrap();
    agent
        .worker_mut(&spec_b)
        .unwrap()
        .execute_tool(&DrongoAgentTool::PatchSymbol {
            base_snapshot: base_green,
            symbol_id: beta_sym.id,
            new_source: "pub fn beta(y: u64) -> u64 { y * 9 }".to_string(),
        })
        .unwrap();
    agent
        .worker_mut(&spec_conflict)
        .unwrap()
        .execute_tool(&DrongoAgentTool::PatchSymbol {
            base_snapshot: base_green,
            symbol_id: alpha_sym.id,
            new_source: "pub fn alpha(x: u64) -> u64 { x + 999 }".to_string(),
        })
        .unwrap();

    let dev_kp = AgilePeerKeypair::from_seed(&[0x71; 32]);
    let w_kp = AgilePeerKeypair::from_seed(&[0x72; 32]);

    // Merge Worker A first
    let green_a = agent.worker(&spec_a).unwrap().overlay.current_id();
    let att_a = sign_test_attestation(&dev_kp, &w_kp, base_green.0, green_a.0, alpha_sym.id.0);
    let merged_a = agent
        .verify_and_merge_worker_overlay(spec_a, &dev_kp.identity().sign_pub, att_a, 3_000)
        .unwrap();
    assert_eq!(merged_a, green_a);

    // Merge Worker B second (main_tree has advanced past base_green -> disjoint CST splice!)
    let green_b = agent.worker(&spec_b).unwrap().overlay.current_id();
    let att_b = sign_test_attestation(&dev_kp, &w_kp, base_green.0, green_b.0, beta_sym.id.0);
    let merged_ab = agent
        .verify_and_merge_worker_overlay(spec_b, &dev_kp.identity().sign_pub, att_b, 3_500)
        .unwrap();
    assert_ne!(merged_ab, merged_a);
    assert_ne!(merged_ab, green_b);

    let reconstructed = agent.main_tree.reconstruct_file("src/shared.rs").unwrap();
    assert!(
        reconstructed.contains("x + 100"),
        "Worker A edit must survive"
    );
    assert!(
        reconstructed.contains("y * 9"),
        "Worker B edit must survive"
    );

    // Conflicting concurrent edit to already-modified `alpha` fails closed without clobbering!
    let green_c = agent.worker(&spec_conflict).unwrap().overlay.current_id();
    let att_c = sign_test_attestation(&dev_kp, &w_kp, base_green.0, green_c.0, alpha_sym.id.0);
    assert_eq!(
        agent.verify_and_merge_worker_overlay(
            spec_conflict,
            &dev_kp.identity().sign_pub,
            att_c,
            4_000,
        ),
        Err(AgentDispatchError::ConcurrentBodyHashConflict(alpha_sym.id))
    );
}

fn sign_test_attestation(
    dev_kp: &AgilePeerKeypair,
    worker_kp: &AgilePeerKeypair,
    base_green: [u8; 32],
    new_green: [u8; 32],
    sym_id: u128,
) -> PatchAttestation {
    let grant = AgentGrant::issue(
        AgentGrantSpec {
            grant_id: [0x11; 16],
            issuer_device_key: dev_kp.identity().key_id,
            agent_pk: worker_kp.identity().sign_pub.clone(),
            issued_at_ms: 1_000,
            expires_at_ms: 1_000 + MAX_AGENT_GRANT_TTL_MS,
            base_green,
            allowed_layer: [1; 32],
            write_set: vec![sym_id],
            forbid_frozen_wire: true,
        },
        dev_kp,
    )
    .unwrap();
    PatchAttestation::sign(
        grant,
        vec![(sym_id, false)],
        None,
        [0x44; 32],
        new_green,
        worker_kp,
    )
}
