use interlinked_core::json::parse_json;

use super::*;

fn hash_byte(b: u8) -> [u8; 32] {
    [b; 32]
}

#[test]
fn fact_kind_round_trips_str_and_parse() {
    let kinds = [
        DistilledFactKind::SymbolContract,
        DistilledFactKind::ArchitectureDecision,
        DistilledFactKind::ConversationLesson,
        DistilledFactKind::BugRootCause,
        DistilledFactKind::HotFilePattern,
    ];
    for kind in kinds {
        assert_eq!(DistilledFactKind::parse(kind.as_str()), Some(kind));
        assert_eq!(kind.to_string(), kind.as_str());
    }
    assert_eq!(
        DistilledFactKind::parse("Bug-Root-Cause"),
        Some(DistilledFactKind::BugRootCause)
    );
    assert_eq!(
        DistilledFactKind::parse("HotFilePattern"),
        Some(DistilledFactKind::HotFilePattern)
    );
    assert_eq!(DistilledFactKind::parse("unknown_kind"), None);
}

#[test]
fn simhash_512_is_deterministic_and_separates_related_from_unrelated_text() {
    let a = simhash_512("Validate JWT signature expiry claims in auth middleware");
    let a_repeat = simhash_512("Validate JWT signature expiry claims in auth middleware");
    let near = simhash_512("Validate JWT signature expiry claims in auth verifier");
    let unrelated = simhash_512("WGSL shader uniform alignment buffer stride 16 bytes");

    assert_eq!(a, a_repeat);
    assert_eq!(hamming_similarity_512(&a, &a_repeat), 512);

    let sim_near = hamming_similarity_512(&a, &near);
    let sim_unrelated = hamming_similarity_512(&a, &unrelated);
    assert!(
        sim_near > sim_unrelated + 40,
        "expected near ({sim_near}) >> unrelated ({sim_unrelated})"
    );
    assert_eq!(simhash_512("   "), [0u64; 8]);
}

#[test]
fn ingest_deduplicates_active_facts_and_increments_occurrences() {
    let mut graph = RepoKnowledgeGraph::new();
    assert!(graph.is_empty());

    let id1 = graph.ingest_fact(
        DistilledFactKind::BugRootCause,
        "./crates\\auth\\src\\jwt.rs",
        hash_byte(0x11),
        1_000,
        "  Reject expired JWT tokens before claim parsing  ",
    );
    let id2 = graph.ingest_fact(
        DistilledFactKind::BugRootCause,
        "crates/auth/src/jwt.rs",
        hash_byte(0x11),
        1_050,
        "Reject expired JWT tokens before claim parsing",
    );
    let id3 = graph.ingest_fact(
        DistilledFactKind::ConversationLesson,
        "crates/auth/src/jwt.rs",
        hash_byte(0x11),
        1_060,
        "Reject expired JWT tokens before claim parsing",
    );

    assert_eq!(id1, id2);
    assert_ne!(id1, id3);
    assert_eq!(graph.len(), 2);
    assert_eq!(graph.active_count(), 2);
    assert_eq!(graph.quarantined_count(), 0);
    assert_eq!(graph.facts()[0].occurrences, 2);
    assert_eq!(graph.facts()[1].occurrences, 1);
    assert!(graph.facts()[0].token_estimate > 0);
}

#[test]
fn bi_temporal_drift_quarantines_stale_facts_and_excludes_them_from_queries() {
    let mut graph = RepoKnowledgeGraph::new();
    let old_id = graph.ingest_fact(
        DistilledFactKind::SymbolContract,
        "crates/auth/src/token.rs",
        hash_byte(0xaa),
        100,
        "verify_token returns static session lease without rotation",
    );
    let other_id = graph.ingest_fact(
        DistilledFactKind::SymbolContract,
        "crates/auth/src/session.rs",
        hash_byte(0xbb),
        100,
        "session store persists token revocation epochs",
    );

    // Same merkle hash causes zero drift quarantines.
    assert_eq!(
        graph.mark_path_drifted("crates/auth/src/token.rs", hash_byte(0xaa), 200),
        0
    );
    assert_eq!(graph.active_count(), 2);

    // Changed merkle hash quarantines only the drifted path's stale facts.
    assert_eq!(
        graph.mark_path_drifted("crates/auth/src/token.rs", hash_byte(0xcc), 250),
        1
    );
    assert_eq!(graph.active_count(), 1);
    assert_eq!(graph.quarantined_count(), 1);
    assert_eq!(graph.facts()[0].valid_until_epoch, Some(250));

    // Re-ingesting updated contract creates a new active fact.
    let fresh_id = graph.ingest_fact(
        DistilledFactKind::SymbolContract,
        "crates/auth/src/token.rs",
        hash_byte(0xcc),
        260,
        "verify_token enforces key rotation epoch checks",
    );
    assert_ne!(old_id, fresh_id);

    let hits = graph.query_hybrid("verify_token session lease rotation", 10, 500);
    assert!(hits.iter().all(|h| h.fact_id != old_id));
    assert!(hits.iter().any(|h| h.fact_id == fresh_id));
    assert!(hits.iter().any(|h| h.fact_id == other_id));
}

#[test]
fn hybrid_query_ranks_deterministically_and_enforces_token_budget() {
    let mut graph = RepoKnowledgeGraph::new();
    let best_id = graph.ingest_fact(
        DistilledFactKind::ArchitectureDecision,
        "crates/interlinked-cortex/src/repo_learner.rs",
        hash_byte(1),
        10,
        "Use 512-bit SimHash Hamming similarity for hybrid retrieval",
    );
    let medium_id = graph.ingest_fact(
        DistilledFactKind::HotFilePattern,
        "crates/interlinked-cortex/src/token_budget.rs",
        hash_byte(2),
        11,
        "Conservative BPE token budget enforcement for retrieval cards",
    );
    let _noise_id = graph.ingest_fact(
        DistilledFactKind::BugRootCause,
        "crates/mia-gpu/src/pipeline.rs",
        hash_byte(3),
        12,
        "Clamp viewport scissor rectangle to framebuffer dimensions",
    );

    let all_hits = graph.query_hybrid("SimHash hybrid retrieval repo learner", 10, 1_000);
    assert_eq!(all_hits.len(), 3);
    assert_eq!(all_hits[0].fact_id, best_id);
    assert_eq!(all_hits[1].fact_id, medium_id);
    assert!(all_hits[0].score > all_hits[1].score);
    assert!(all_hits[1].score > all_hits[2].score);

    // Tight budget packs strictly within max_token_budget.
    let tight_budget = all_hits[0].token_estimate + 1;
    let budgeted = graph.query_hybrid("SimHash hybrid retrieval repo learner", 10, tight_budget);
    let total_tokens: usize = budgeted.iter().map(|h| h.token_estimate).sum();
    assert!(total_tokens <= tight_budget);
    assert_eq!(budgeted.len(), 1);
    assert_eq!(budgeted[0].fact_id, best_id);

    assert!(graph.query_hybrid("SimHash", 0, 500).is_empty());
    assert!(graph.query_hybrid("SimHash", 5, 0).is_empty());
}

#[test]
fn hybrid_query_breaks_ties_by_ascending_fact_id_and_skips_oversized_hits() {
    let mut graph = RepoKnowledgeGraph::new();
    let id_a = graph.ingest_fact(
        DistilledFactKind::ConversationLesson,
        "crates/a/mod.rs",
        hash_byte(10),
        1,
        "short note",
    );
    let id_b = graph.ingest_fact(
        DistilledFactKind::BugRootCause,
        "crates/a/mod.rs",
        hash_byte(11),
        2,
        "short note",
    );

    // Empty query gives identical score=0 for both facts; tie-breaker must order ascending fact_id.
    let tied = graph.query_hybrid("", 10, 1_000);
    assert_eq!(tied.len(), 2);
    assert_eq!(tied[0].score, 0);
    assert_eq!(tied[1].score, 0);
    assert!(tied[0].fact_id < tied[1].fact_id);
    assert!(tied.iter().any(|h| h.fact_id == id_a));
    assert!(tied.iter().any(|h| h.fact_id == id_b));

    // Oversized top hit is skipped so a smaller active fact still fits within budget.
    let long_summary = "SimHash retrieval ".repeat(20);
    let _big = graph.ingest_fact(
        DistilledFactKind::ArchitectureDecision,
        "crates/big/mod.rs",
        hash_byte(12),
        3,
        &long_summary,
    );
    let small = graph.ingest_fact(
        DistilledFactKind::HotFilePattern,
        "crates/small/mod.rs",
        hash_byte(13),
        4,
        "SimHash retrieval",
    );
    let small_tokens = graph
        .facts()
        .iter()
        .find(|f| f.fact_id == small)
        .map_or(0, |f| f.token_estimate);
    let packed = graph.query_hybrid("SimHash retrieval", 5, small_tokens);
    assert_eq!(packed.len(), 1);
    assert_eq!(packed[0].fact_id, small);
}

#[test]
fn suggest_skill_distillations_surfaces_only_active_repeated_graduatable_kinds() {
    let mut graph = RepoKnowledgeGraph::new();

    for epoch in 1..=3 {
        graph.ingest_fact(
            DistilledFactKind::BugRootCause,
            "crates/net/src/tls.rs",
            hash_byte(0x01),
            epoch,
            "Verify certificate SAN hostname before handshake completion",
        );
        graph.ingest_fact(
            DistilledFactKind::SymbolContract,
            "crates/net/src/tls.rs",
            hash_byte(0x01),
            epoch,
            "SymbolContract should never graduate as a skill candidate",
        );
    }

    for epoch in 10..=14 {
        graph.ingest_fact(
            DistilledFactKind::ConversationLesson,
            "crates/cli/src/main.rs",
            hash_byte(0x02),
            epoch,
            "Use PowerShell semicolons instead of POSIX && chaining",
        );
    }

    for epoch in 20..=23 {
        graph.ingest_fact(
            DistilledFactKind::HotFilePattern,
            "crates/core/src/json.rs",
            hash_byte(0x03),
            epoch,
            "Preserve unknown keys on schema forward-compatible merges",
        );
    }
    // Quarantine HotFilePattern fact so it should no longer be suggested.
    assert_eq!(
        graph.mark_path_drifted("crates/core/src/json.rs", hash_byte(0x04), 30),
        1
    );

    let suggestions = graph.suggest_skill_distillations(3);
    assert_eq!(suggestions.len(), 2);
    assert_eq!(suggestions[0].kind, DistilledFactKind::ConversationLesson);
    assert_eq!(suggestions[0].occurrences, 5);
    assert!(suggestions[0].estimated_tokens > 0);
    assert_eq!(suggestions[1].kind, DistilledFactKind::BugRootCause);
    assert_eq!(suggestions[1].occurrences, 3);
    assert!(suggestions[1].distilled_rule.contains("Gate ["));
}

#[test]
fn json_round_trip_preserves_all_fields_and_rejects_corrupt_schema() -> Result<(), CortexError> {
    let mut graph = RepoKnowledgeGraph::new();
    graph.ingest_fact(
        DistilledFactKind::ArchitectureDecision,
        "crates/cortex/src/lib.rs",
        hash_byte(0xde),
        u64::MAX,
        "Maintain zero external dependencies across workspace",
    );
    graph.ingest_fact(
        DistilledFactKind::HotFilePattern,
        "crates/cortex/src/store.rs",
        hash_byte(0xad),
        500,
        "Keep 64-byte ILCX header deterministic little-endian",
    );
    graph.mark_path_drifted("crates/cortex/src/store.rs", hash_byte(0xef), 600);

    let serialized = graph.to_json().to_pretty_string();
    let parsed = parse_json(&serialized)?;
    let restored = RepoKnowledgeGraph::from_json(&parsed)?;
    assert_eq!(restored, graph);

    let bad_version = parse_json(r#"{"schema_version": 99, "facts": []}"#)?;
    assert!(RepoKnowledgeGraph::from_json(&bad_version).is_err());

    let bad_hex = parse_json(
        r#"{"schema_version": 1, "facts": [{
            "fact_id": "f1",
            "kind": "bug_root_cause",
            "subject_path": "a.rs",
            "merkle_hash": "zzzz",
            "created_epoch": 1,
            "valid_until_epoch": null,
            "summary": "bad",
            "token_estimate": 2,
            "occurrences": 1,
            "signature_bits": ["0000000000000000","0000000000000000","0000000000000000","0000000000000000","0000000000000000","0000000000000000","0000000000000000","0000000000000000"]
        }]}"#,
    )?;
    assert!(RepoKnowledgeGraph::from_json(&bad_hex).is_err());

    Ok(())
}

#[test]
fn distill_condensed_skills_emits_valid_frontmatter_slug_description_and_token_budget() {
    let mut graph = RepoKnowledgeGraph::new();
    for epoch in 1..=3 {
        graph.ingest_fact(
            DistilledFactKind::BugRootCause,
            "crates/auth/src/auth_flow.rs",
            hash_byte(0x21),
            epoch,
            "Validate JWT audience and expiry before issuing session cookie",
        );
        graph.ingest_fact(
            DistilledFactKind::ConversationLesson,
            "crates/auth/src/auth_flow.rs",
            hash_byte(0x21),
            epoch,
            "Reject unsigned alg=none headers during token decoding",
        );
    }

    let max_tokens = 90usize;
    let skills = graph.distill_condensed_skills(2, max_tokens);
    assert_eq!(skills.len(), 1);

    let skill = &skills[0];
    assert!(skill.name.starts_with("distilled-"));
    assert!(
        skill
            .name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    );
    assert!(!skill.name.ends_with('-'));
    assert!(skill.description.chars().count() <= 160);
    assert!(skill.estimated_tokens <= max_tokens);
    assert_eq!(skill.estimated_tokens, estimate_bpe_tokens(&skill.markdown));
    assert!(skill.source_fact_count >= 1);
    assert!(skill.markdown.starts_with("---\nname: "));
    assert!(skill.markdown.contains("\ndescription: "));
    assert!(skill.markdown.contains("\n---\n\n# "));
    assert!(skill.markdown.contains("\n- "));

    // Threshold above any fact occurrence returns empty.
    assert!(graph.distill_condensed_skills(10, 200).is_empty());

    // Min occurrences = 1 works even on SymbolContract-only graphs via fallback.
    let mut sym_only = RepoKnowledgeGraph::new();
    sym_only.ingest_fact(
        DistilledFactKind::SymbolContract,
        "src/router.rs",
        hash_byte(0x33),
        1,
        "Symbols [route_request, validate_header]",
    );
    let fallback_skills = sym_only.distill_condensed_skills(1, 120);
    assert_eq!(fallback_skills.len(), 1);
    assert!(fallback_skills[0].estimated_tokens <= 120);
    assert!(fallback_skills[0].description.chars().count() <= 160);
}

#[test]
fn incremental_sync_files_skips_unchanged_updates_modified_drifts_deleted_and_round_trips()
-> Result<(), CortexError> {
    let mut graph = RepoKnowledgeGraph::new();
    let initial_files = vec![
        (
            "src/auth.rs".to_string(),
            "pub fn verify_jwt() {}\n// TODO: enforce rotation\n".to_string(),
        ),
        (
            "README.md".to_string(),
            "# Auth Service\nCore architecture overview.\n".to_string(),
        ),
    ];

    let first = graph.incremental_sync_files(1, &initial_files);
    assert_eq!(
        first,
        IncrementalSyncStats {
            unchanged: 0,
            updated: 2,
            drifted_removed: 0,
        }
    );
    assert_eq!(graph.file_fingerprints().len(), 2);
    let active_after_first = graph.active_count();
    assert!(active_after_first >= 3);

    // Identical files on second sync must be skipped cleanly.
    let second = graph.incremental_sync_files(2, &initial_files);
    assert_eq!(
        second,
        IncrementalSyncStats {
            unchanged: 2,
            updated: 0,
            drifted_removed: 0,
        }
    );
    assert_eq!(graph.active_count(), active_after_first);
    assert_eq!(graph.quarantined_count(), 0);

    // Modify src/auth.rs and delete README.md.
    let third_files = vec![(
        "src/auth.rs".to_string(),
        "pub fn verify_jwt_v2() {}\npub fn rotate_key() {}\n".to_string(),
    )];
    let third = graph.incremental_sync_files(3, &third_files);
    assert_eq!(
        third,
        IncrementalSyncStats {
            unchanged: 0,
            updated: 1,
            drifted_removed: 1,
        }
    );
    assert_eq!(graph.file_fingerprints().len(), 1);
    assert!(graph.file_fingerprints().contains_key("src/auth.rs"));
    assert!(!graph.file_fingerprints().contains_key("README.md"));
    assert!(graph.quarantined_count() >= 3);

    let hits = graph.query_hybrid("verify_jwt_v2 rotate_key", 10, 500);
    assert!(hits.iter().any(|h| h.summary.contains("verify_jwt_v2")));
    assert!(hits.iter().all(|h| h.subject_path != "README.md"));

    // JSON round-trip preserves file_fingerprints and allows unchanged skip after reload.
    let raw = graph.to_json().to_pretty_string();
    let parsed = parse_json(&raw)?;
    let mut restored = RepoKnowledgeGraph::from_json(&parsed)?;
    assert_eq!(restored, graph);

    let after_reload = restored.incremental_sync_files(4, &third_files);
    assert_eq!(
        after_reload,
        IncrementalSyncStats {
            unchanged: 1,
            updated: 0,
            drifted_removed: 0,
        }
    );

    // Older JSON without file_fingerprints remains backwards-compatible.
    let legacy_json = parse_json(r#"{"schema_version": 1, "facts": []}"#)?;
    let legacy = RepoKnowledgeGraph::from_json(&legacy_json)?;
    assert!(legacy.file_fingerprints().is_empty());

    Ok(())
}

#[test]
fn ingest_conversation_turn_redacts_all_secrets_and_classifies_cues() {
    let mut graph = RepoKnowledgeGraph::new();
    let aws = format!("AKIA{}", "1234567890ABCDEF");
    let gh = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2");
    let oai = format!("sk-proj-{}", "AbCdEfGhIjKlMnOpQrSt12");
    let pem = format!("-----BEGIN {}-----", "RSA PRIVATE KEY");
    let transcript = format!(
        "- Root cause: leaked {gh} and {aws} in debug middleware\n\
         - Decision: isolate signing behind {pem} hardware enclave boundary\n\
         - Lesson: never log {oai} in trace spans\n"
    );

    let ids =
        graph.ingest_conversation_turn(42, "crates/auth/src/lib.rs", hash_byte(0x7a), &transcript);
    assert_eq!(ids.len(), 3);
    assert_eq!(graph.active_count(), 3);

    let kinds: Vec<DistilledFactKind> = graph.facts().iter().map(|f| f.kind).collect();
    assert_eq!(
        kinds,
        vec![
            DistilledFactKind::BugRootCause,
            DistilledFactKind::ArchitectureDecision,
            DistilledFactKind::ConversationLesson,
        ]
    );

    for fact in graph.facts() {
        assert!(
            interlinked_core::secrets::scan_secrets(&fact.summary).is_empty(),
            "secret leaked into graph fact: {}",
            fact.summary
        );
        assert!(!fact.summary.contains(&aws));
        assert!(!fact.summary.contains(&gh));
        assert!(!fact.summary.contains(&oai));
        assert!(!fact.summary.contains("RSA PRIVATE KEY"));
        assert!(fact.summary.contains("[REDACTED_SECRET]"));
    }

    // Fallback summary when no explicit cue lines appear.
    let fallback_ids = graph.ingest_conversation_turn(
        43,
        "crates/auth/src/session.rs",
        hash_byte(0x7b),
        "Session cookies use HttpOnly and SameSite strict flags",
    );
    assert_eq!(fallback_ids.len(), 1);
    assert_eq!(
        graph.facts().last().map(|f| f.kind),
        Some(DistilledFactKind::ConversationLesson)
    );
}

#[test]
fn ingest_commit_lesson_classifies_commits_redacts_secrets_and_caps_paths_at_four() {
    let mut graph = RepoKnowledgeGraph::new();
    let slack = format!("xoxb-{}", "1234567890-abcdef123456");
    let many_paths = vec![
        "crates/net/src/a.rs".to_string(),
        "crates/net/src/b.rs".to_string(),
        "crates/net/src/c.rs".to_string(),
        "crates/net/src/d.rs".to_string(),
        "crates/net/src/e.rs".to_string(),
    ];

    let fix_ids = graph.ingest_commit_lesson(
        100,
        "fix(net): guard replay window against expired nonces",
        &many_paths,
        &format!("Scrubbed leaked token {slack} from error diagnostics"),
    );
    assert_eq!(fix_ids.len(), 4);
    for fact in graph.facts() {
        assert_eq!(fact.kind, DistilledFactKind::BugRootCause);
        assert!(interlinked_core::secrets::scan_secrets(&fact.summary).is_empty());
        assert!(!fact.summary.contains(&slack));
        assert!(fact.summary.contains("[REDACTED_SECRET]"));
    }
    assert!(
        graph
            .facts()
            .iter()
            .all(|f| f.subject_path != "crates/net/src/e.rs")
    );

    let arch_ids = graph.ingest_commit_lesson(
        101,
        "feat(cortex): introduce dynamic skill provisioner",
        &["crates/interlinked-cortex/src/skill_provisioner.rs".to_string()],
        "Rank embedded catalog skills using hybrid lexical, path, and SimHash scoring",
    );
    assert_eq!(arch_ids.len(), 1);
    assert_eq!(
        graph.facts().last().map(|f| f.kind),
        Some(DistilledFactKind::ArchitectureDecision)
    );

    let refactor_ids = graph.ingest_commit_lesson(
        102,
        "refactor(mcp): extract tool schema helpers",
        &["crates/interlinked-mcp/src/server/tools.rs".to_string()],
        "Split helper builders to stay under max file lines",
    );
    assert_eq!(refactor_ids.len(), 1);
    assert_eq!(
        graph.facts().last().map(|f| f.kind),
        Some(DistilledFactKind::HotFilePattern)
    );
}

#[test]
fn ingest_git_log_batch_redacts_secrets_reinforces_and_tracks_monotonic_epochs() {
    let mut graph = RepoKnowledgeGraph::new();
    let aws = format!("AKIA{}", "1234567890ABCDEF");
    let gh = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2");

    let commits = vec![
        GitCommitInput {
            subject: "fix(crypto): enforce constant-time ML-KEM rejection".to_string(),
            changed_paths: vec![
                "crates/crypto/src/kem.rs".to_string(),
                "crates/crypto/src/lib.rs".to_string(),
            ],
            summary: format!("Scrubbed leaked {aws} before returning decapsulation error"),
        },
        GitCommitInput {
            subject: "fix(crypto): enforce constant-time ML-KEM rejection".to_string(),
            changed_paths: vec!["crates/crypto/src/kem.rs".to_string()],
            summary: format!("Scrubbed leaked {aws} before returning decapsulation error"),
        },
        GitCommitInput {
            subject: "feat(auth): validate session rotation epoch".to_string(),
            changed_paths: vec!["crates/auth/src/session.rs".to_string()],
            summary: format!("Blocked token {gh} in diagnostic trace logs"),
        },
    ];

    let total_recorded = graph.ingest_git_log_batch(500, &commits);
    assert_eq!(total_recorded, 4);
    assert_eq!(graph.active_count(), 3);

    let kem_fact = graph
        .facts()
        .iter()
        .find(|f| f.subject_path == "crates/crypto/src/kem.rs");
    assert!(kem_fact.is_some());
    if let Some(f) = kem_fact {
        assert_eq!(f.created_epoch, 500);
        assert_eq!(f.occurrences, 2);
        assert_eq!(f.kind, DistilledFactKind::BugRootCause);
    }

    let auth_fact = graph
        .facts()
        .iter()
        .find(|f| f.subject_path == "crates/auth/src/session.rs");
    assert!(auth_fact.is_some());
    if let Some(f) = auth_fact {
        assert_eq!(f.created_epoch, 502);
        assert_eq!(f.kind, DistilledFactKind::ArchitectureDecision);
    }

    for fact in graph.facts() {
        assert!(
            interlinked_core::secrets::scan_secrets(&fact.summary).is_empty(),
            "secret leaked in batch commit fact: {}",
            fact.summary
        );
        assert!(!fact.summary.contains(&aws));
        assert!(!fact.summary.contains(&gh));
        assert!(fact.summary.contains("[REDACTED_SECRET]"));
    }
}

#[test]
fn provision_with_skills_combines_embedded_distilled_skills_and_facts_within_budget() {
    use crate::skill_provisioner::SkillProvisioner;

    let mut graph = RepoKnowledgeGraph::new();
    let commits = vec![
        GitCommitInput {
            subject: "fix(crypto): verify ML-KEM ciphertext rejection".to_string(),
            changed_paths: vec!["crates/crypto/src/kem.rs".to_string()],
            summary: "Always reject tampered ML-KEM ciphertexts in constant time".to_string(),
        },
        GitCommitInput {
            subject: "fix(crypto): verify ML-KEM ciphertext rejection".to_string(),
            changed_paths: vec!["crates/crypto/src/kem.rs".to_string()],
            summary: "Always reject tampered ML-KEM ciphertexts in constant time".to_string(),
        },
    ];
    let recorded = graph.ingest_git_log_batch(10, &commits);
    assert_eq!(recorded, 2);

    let base_provisioner = SkillProvisioner::from_embedded_catalog();
    let base_count = base_provisioner.skill_count();
    assert!(base_count > 50);

    let budget = 1_200usize;
    let ctx = graph.provision_with_skills(
        "rust crypto pqc ML-KEM",
        &["crates/crypto/src/kem.rs".to_string()],
        &base_provisioner,
        budget,
        5,
    );

    assert_eq!(base_provisioner.skill_count(), base_count);
    assert!(ctx.total_tokens <= budget);
    assert_eq!(ctx.max_tokens, budget);
    assert!(ctx.skills.len() <= 5);
    assert!(
        ctx.skills.iter().any(|s| s.source == "condensed"),
        "expected distilled condensed skill in provisioned bundle"
    );
    assert!(
        ctx.skills
            .iter()
            .any(|s| s.source.starts_with("templates/")),
        "expected embedded catalog skill in provisioned bundle"
    );
    assert!(
        ctx.facts.iter().any(|f| f.summary.contains("ML-KEM")),
        "expected repo knowledge fact in provisioned bundle"
    );
}
