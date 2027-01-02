use crate::repo_learner::{CondensedSkillArtifact, DistilledFactKind, RepoKnowledgeGraph};

use super::*;

#[test]
fn embedded_catalog_loads_over_fifty_skills_without_disk_io() {
    let provisioner = SkillProvisioner::from_embedded_catalog();
    assert!(
        provisioner.skill_count() > 50,
        "expected > 50 embedded skills, got {}",
        provisioner.skill_count()
    );

    let ctx = provisioner.provision_for_task("rust", &[], None, 1_200, 5);
    assert!(ctx.skills.len() <= 5);
    assert!(ctx.total_tokens <= 1_200);
    assert!(ctx.skills.len() < provisioner.skill_count());
}

#[test]
fn query_and_path_affinity_rank_crypto_and_rust_skills_at_top_within_budget() {
    let provisioner = SkillProvisioner::from_embedded_catalog();
    let paths = vec!["crates/crypto/src/lib.rs".to_string()];

    let ctx = provisioner.provision_for_task("rust crypto pqc", &paths, None, 1_200, 5);
    assert!(!ctx.skills.is_empty());
    assert!(ctx.skills.len() <= 5);
    assert!(ctx.total_tokens <= 1_200);

    let top_two: Vec<&str> = ctx.skills.iter().take(2).map(|s| s.id.as_str()).collect();
    assert!(
        top_two.contains(&"protocol-audit"),
        "expected protocol-audit in top 2, got {top_two:?}"
    );
    assert!(
        top_two.contains(&"unsafe-review"),
        "expected unsafe-review in top 2, got {top_two:?}"
    );

    // Scores must be monotonically non-increasing, with ascending id tie-break.
    for pair in ctx.skills.windows(2) {
        assert!(
            pair[0].score > pair[1].score
                || (pair[0].score == pair[1].score && pair[0].id <= pair[1].id)
        );
    }

    // Re-running with identical inputs must be bit-for-bit deterministic.
    let ctx_repeat = provisioner.provision_for_task("rust crypto pqc", &paths, None, 1_200, 5);
    assert_eq!(ctx, ctx_repeat);
}

#[test]
fn tight_token_budget_drops_overflowing_skills_and_tracks_dropped_count() {
    let provisioner = SkillProvisioner::from_embedded_catalog();
    let paths = vec!["crates/crypto/src/lib.rs".to_string()];

    let generous = provisioner.provision_for_task("rust crypto pqc", &paths, None, 2_000, 5);
    assert!(generous.skills.len() >= 3);
    let tight_budget = generous.skills[0].estimated_tokens + 5;

    let tight = provisioner.provision_for_task("rust crypto pqc", &paths, None, tight_budget, 5);
    assert!(tight.total_tokens <= tight_budget);
    assert!(tight.skills.len() < generous.skills.len());
    assert!(tight.dropped_for_budget > 0);

    let zero_budget = provisioner.provision_for_task("rust crypto pqc", &paths, None, 0, 5);
    assert!(zero_budget.skills.is_empty());
    assert!(zero_budget.facts.is_empty());
    assert_eq!(zero_budget.total_tokens, 0);
    assert_eq!(zero_budget.dropped_for_budget, 5);
}

#[test]
fn with_condensed_skills_and_repo_graph_facts_integrate_within_budget() {
    let mut graph = RepoKnowledgeGraph::new();
    for epoch in 1..=3 {
        graph.ingest_fact(
            DistilledFactKind::BugRootCause,
            "crates/crypto/src/pqc_kem.rs",
            [0x55; 32],
            epoch,
            "Enforce constant-time decapsulation rejection for ML-KEM-768 ciphertexts",
        );
    }
    let condensed = graph.distill_condensed_skills(2, 240);
    assert_eq!(condensed.len(), 1);
    let condensed_id = condensed[0].name.clone();

    let base = SkillProvisioner::from_embedded_catalog();
    let base_count = base.skill_count();
    let provisioner = base.with_condensed_skills(condensed);
    assert_eq!(provisioner.skill_count(), base_count + 1);

    let paths = vec!["crates/crypto/src/pqc_kem.rs".to_string()];
    let ctx = provisioner.provision_for_task(
        "ML-KEM-768 constant-time decapsulation pqc",
        &paths,
        Some(&graph),
        1_200,
        5,
    );

    assert!(ctx.total_tokens <= 1_200);
    assert!(
        ctx.skills
            .iter()
            .any(|s| s.id == condensed_id && s.source == "condensed"),
        "expected condensed skill '{condensed_id}' in provisioned skills"
    );
    assert!(
        ctx.facts.iter().any(|f| f.summary.contains("ML-KEM-768")),
        "expected relevant RepoKnowledgeGraph fact in provisioned context"
    );

    let recomputed_tokens: usize = ctx.skills.iter().map(|s| s.estimated_tokens).sum::<usize>()
        + ctx.facts.iter().map(|f| f.token_estimate).sum::<usize>();
    assert_eq!(ctx.total_tokens, recomputed_tokens);
}

#[test]
fn from_entries_supports_deterministic_tie_breaking_and_condensed_replacement() {
    let entries = vec![
        CatalogSkillEntry {
            id: "zeta-skill".to_string(),
            scope: "custom".to_string(),
            description: "Deterministic check".to_string(),
            path_hints: vec!["**/*.rs".to_string()],
            content: "Check invariant alpha".to_string(),
            estimated_tokens: 10,
        },
        CatalogSkillEntry {
            id: "alpha-skill".to_string(),
            scope: "custom".to_string(),
            description: "Deterministic check".to_string(),
            path_hints: vec!["**/*.rs".to_string()],
            content: "Check invariant alpha".to_string(),
            estimated_tokens: 10,
        },
    ];
    let provisioner = SkillProvisioner::from_entries(entries);
    let ctx = provisioner.provision_for_task("alpha", &[], None, 500, 5);
    assert_eq!(ctx.skills.len(), 2);
    assert_eq!(ctx.skills[0].id, "alpha-skill");
    assert_eq!(ctx.skills[1].id, "zeta-skill");

    let replacement = CondensedSkillArtifact {
        name: "alpha-skill".to_string(),
        title: "Alpha".to_string(),
        description: "Updated condensed alpha".to_string(),
        markdown: "---\nname: alpha-skill\ndescription: Updated condensed alpha\n---\n\n# Alpha\n- Always verify alpha\n".to_string(),
        estimated_tokens: 20,
        source_fact_count: 2,
    };
    let updated = provisioner.with_condensed_skills(vec![replacement]);
    assert_eq!(updated.skill_count(), 2);
    let ctx2 = updated.provision_for_task("alpha", &[], None, 500, 2);
    assert_eq!(ctx2.skills[0].id, "alpha-skill");
    assert_eq!(ctx2.skills[0].source, "condensed");
}
