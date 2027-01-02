//! Deterministic Tier-1/2/3 harness task planner (`build_harness_plan`).
//!
//! Scales workflow ceremony non-coercively to task blast radius and detected risk surfaces,
//! emitting falsifiable verification gates and token-budgeted [`ProvisionedContext`].

use std::collections::BTreeSet;

use crate::repo_learner::RepoKnowledgeGraph;
use crate::skill_provisioner::{ProvisionedContext, SkillProvisioner};

/// Non-coercive workflow rigor tier assigned to an engineering task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskTier {
    Tier1Localized,
    Tier2MultiModule,
    Tier3HighAssurance,
}

impl TaskTier {
    /// Returns the canonical kebab-case identifier for this task tier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Tier1Localized => "tier-1-localized",
            Self::Tier2MultiModule => "tier-2-multi-module",
            Self::Tier3HighAssurance => "tier-3-high-assurance",
        }
    }
}

/// High-impact engineering risk surface detected from task prompts and touched paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskSurface {
    Crypto,
    AuthBoundary,
    SandboxOrFfi,
    StorageOrMigration,
    Concurrency,
    ParserOrCodec,
    PublicApi,
}

impl RiskSurface {
    /// Returns the canonical kebab-case identifier for this risk surface.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Crypto => "crypto",
            Self::AuthBoundary => "auth-boundary",
            Self::SandboxOrFfi => "sandbox-or-ffi",
            Self::StorageOrMigration => "storage-or-migration",
            Self::Concurrency => "concurrency",
            Self::ParserOrCodec => "parser-or-codec",
            Self::PublicApi => "public-api",
        }
    }

    #[must_use]
    const fn is_tier3_trigger(self) -> bool {
        matches!(
            self,
            Self::Crypto | Self::AuthBoundary | Self::SandboxOrFfi | Self::StorageOrMigration
        )
    }
}

/// Falsifiable command-backed verification gate emitted for a task plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationGate {
    pub id: String,
    pub command: String,
    pub reason: String,
}

/// Complete deterministic harness plan combining tier classification, active risk surfaces,
/// tailored steps, verification gates, and token-budgeted context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessTaskPlan {
    pub task: String,
    pub tier: TaskTier,
    pub risk_surfaces: Vec<RiskSurface>,
    pub recommended_steps: Vec<String>,
    pub verification_gates: Vec<VerificationGate>,
    pub context: ProvisionedContext,
}

#[derive(Debug, Default)]
struct NormalizedSignals {
    words: BTreeSet<String>,
    compounds: BTreeSet<String>,
}

/// Builds a deterministic Tier-1/2/3 harness task plan from a prompt, touched paths,
/// optional [`RepoKnowledgeGraph`], and [`SkillProvisioner`] strictly within `max_tokens`.
#[must_use]
pub fn build_harness_plan(
    task_prompt: &str,
    touched_paths: &[String],
    graph: Option<&RepoKnowledgeGraph>,
    provisioner: &SkillProvisioner,
    max_tokens: usize,
    max_skills: usize,
) -> HarnessTaskPlan {
    let signals = collect_signals(task_prompt, touched_paths);
    let risk_surfaces = detect_risk_surfaces(&signals);
    let tier = classify_tier(touched_paths, &risk_surfaces, &signals);
    let recommended_steps = build_recommended_steps(tier, &risk_surfaces);
    let verification_gates = build_verification_gates(tier, &risk_surfaces);
    let context = match graph {
        Some(repo_graph) => repo_graph.provision_with_skills(
            task_prompt,
            touched_paths,
            provisioner,
            max_tokens,
            max_skills,
        ),
        None => {
            provisioner.provision_for_task(task_prompt, touched_paths, None, max_tokens, max_skills)
        }
    };

    HarnessTaskPlan {
        task: task_prompt.trim().to_string(),
        tier,
        risk_surfaces,
        recommended_steps,
        verification_gates,
        context,
    }
}

fn collect_signals(task_prompt: &str, touched_paths: &[String]) -> NormalizedSignals {
    let mut signals = NormalizedSignals::default();
    ingest_text_signals(&mut signals, task_prompt);
    for path in touched_paths {
        ingest_text_signals(&mut signals, path);
    }
    signals
}

fn ingest_text_signals(signals: &mut NormalizedSignals, text: &str) {
    let mut raw_compounds = Vec::new();
    let mut current_compound = String::new();

    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            current_compound.push(if ch == '_' {
                '-'
            } else {
                ch.to_ascii_lowercase()
            });
        } else if !current_compound.is_empty() {
            raw_compounds.push(std::mem::take(&mut current_compound));
        }
    }
    if !current_compound.is_empty() {
        raw_compounds.push(current_compound);
    }

    for compound in &raw_compounds {
        let trimmed = compound.trim_matches('-');
        if !trimmed.is_empty() {
            signals.compounds.insert(trimmed.to_string());
        }
    }

    let ordered_words = extract_ordered_words(text);
    for pair in ordered_words.windows(2) {
        signals.compounds.insert(format!("{}-{}", pair[0], pair[1]));
    }
    for word in ordered_words {
        signals.words.insert(word);
    }
}

fn extract_ordered_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;

    for ch in text.chars() {
        if !ch.is_ascii_alphanumeric() {
            flush_word(&mut words, &mut current);
            prev_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower {
            flush_word(&mut words, &mut current);
        }
        prev_lower = ch.is_ascii_lowercase();
        current.push(ch.to_ascii_lowercase());
    }
    flush_word(&mut words, &mut current);
    words
}

fn flush_word(words: &mut Vec<String>, current: &mut String) {
    if !current.is_empty() {
        words.push(std::mem::take(current));
    }
}

fn detect_risk_surfaces(signals: &NormalizedSignals) -> Vec<RiskSurface> {
    let mut detected = BTreeSet::new();
    if matches_crypto(signals) {
        detected.insert(RiskSurface::Crypto);
    }
    if matches_auth_boundary(signals) {
        detected.insert(RiskSurface::AuthBoundary);
    }
    if matches_sandbox_or_ffi(signals) {
        detected.insert(RiskSurface::SandboxOrFfi);
    }
    if matches_storage_or_migration(signals) {
        detected.insert(RiskSurface::StorageOrMigration);
    }
    if matches_concurrency(signals) {
        detected.insert(RiskSurface::Concurrency);
    }
    if matches_parser_or_codec(signals) {
        detected.insert(RiskSurface::ParserOrCodec);
    }
    if matches_public_api(signals) {
        detected.insert(RiskSurface::PublicApi);
    }
    detected.into_iter().collect()
}

fn has_exact_word(signals: &NormalizedSignals, candidates: &[&str]) -> bool {
    candidates.iter().any(|kw| signals.words.contains(*kw))
}

fn has_word_prefix(signals: &NormalizedSignals, prefixes: &[&str]) -> bool {
    signals
        .words
        .iter()
        .any(|w| prefixes.iter().any(|p| w.starts_with(p)))
}

fn has_compound(signals: &NormalizedSignals, compounds: &[&str]) -> bool {
    compounds.iter().any(|c| signals.compounds.contains(*c))
}

fn matches_crypto(signals: &NormalizedSignals) -> bool {
    has_exact_word(
        signals,
        &[
            "pqc", "aead", "sha256", "blake3", "tls", "mtls", "key", "keys", "keygen", "keypair",
            "keystore", "mlkem", "mldsa", "slhdsa",
        ],
    ) || has_word_prefix(signals, &["crypto", "cipher", "signature"])
        || has_compound(
            signals,
            &["ml-kem", "ml-dsa", "slh-dsa", "sha-256", "blake-3"],
        )
}

fn matches_auth_boundary(signals: &NormalizedSignals) -> bool {
    has_exact_word(
        signals,
        &[
            "auth",
            "jwt",
            "jwts",
            "token",
            "tokens",
            "policy",
            "policies",
            "rbac",
            "killswitch",
        ],
    ) || has_word_prefix(
        signals,
        &[
            "authn",
            "authz",
            "authenticat",
            "authoriz",
            "oauth",
            "permission",
            "grant",
        ],
    ) || has_compound(signals, &["kill-switch"])
}

fn matches_sandbox_or_ffi(signals: &NormalizedSignals) -> bool {
    has_exact_word(
        signals,
        &[
            "unsafe",
            "ffi",
            "seccomp",
            "landlock",
            "seatbelt",
            "dpapi",
            "appcontainer",
            "hal",
            "vsock",
        ],
    ) || has_word_prefix(signals, &["sandbox"])
        || has_compound(signals, &["app-container"])
}

fn matches_storage_or_migration(signals: &NormalizedSignals) -> bool {
    has_exact_word(
        signals,
        &[
            "sql", "wal", "cas", "index", "indexes", "indexed", "indexing",
        ],
    ) || has_word_prefix(signals, &["migration", "schema", "persist", "database"])
}

fn matches_concurrency(signals: &NormalizedSignals) -> bool {
    has_exact_word(
        signals,
        &[
            "lock", "locks", "locked", "locking", "deadlock", "rwlock", "async", "udp", "race",
            "races", "crdt", "crdts",
        ],
    ) || has_word_prefix(signals, &["mutex", "atomic", "thread", "relay"])
}

fn matches_parser_or_codec(signals: &NormalizedSignals) -> bool {
    has_exact_word(
        signals,
        &["indd", "pdf", "svg", "xml", "json", "jsonl", "toml", "zlib"],
    ) || has_word_prefix(signals, &["parser", "codec", "fuzz", "deflate"])
}

fn matches_public_api(signals: &NormalizedSignals) -> bool {
    has_exact_word(
        signals,
        &["cli", "mcp", "api", "apis", "public", "breaking"],
    ) || has_word_prefix(signals, &["schema", "contract"])
}

fn matches_tier2_keywords(signals: &NormalizedSignals) -> bool {
    has_word_prefix(
        signals,
        &["refactor", "architect", "protocol", "integrat", "migrat"],
    )
}

fn classify_tier(
    touched_paths: &[String],
    risk_surfaces: &[RiskSurface],
    signals: &NormalizedSignals,
) -> TaskTier {
    let has_high_risk = risk_surfaces.iter().any(|s| s.is_tier3_trigger());
    if has_high_risk || touched_paths.len() >= 5 || risk_surfaces.len() >= 2 {
        return TaskTier::Tier3HighAssurance;
    }

    if touched_paths.len() >= 2 || !risk_surfaces.is_empty() || matches_tier2_keywords(signals) {
        return TaskTier::Tier2MultiModule;
    }

    TaskTier::Tier1Localized
}

fn build_recommended_steps(tier: TaskTier, risk_surfaces: &[RiskSurface]) -> Vec<String> {
    let mut steps: Vec<String> = match tier {
        TaskTier::Tier1Localized => vec![
            "Inspect the localized target file(s) and confirm minimal blast radius.".to_string(),
            "Apply the targeted edit without expanding scope or unnecessary ceremony.".to_string(),
            "Run focused unit tests and formatting checks on the touched package.".to_string(),
        ],
        TaskTier::Tier2MultiModule => vec![
            "Map module boundaries, callers, and shared interfaces across touched files before editing."
                .to_string(),
            "Add or update unit and integration tests covering cross-module contracts.".to_string(),
            "Implement changes incrementally while preserving existing invariants.".to_string(),
            "Run workspace formatting, strict clippy, and targeted crate test suites.".to_string(),
        ],
        TaskTier::Tier3HighAssurance => vec![
            "Lock scope, threat model, invariants, and non-goals before editing code.".to_string(),
            "Audit trust boundaries, error handling, and fail-closed paths across touched components."
                .to_string(),
            "Write negative, boundary, and regression tests proving invariants fail closed."
                .to_string(),
            "Implement with minimal blast radius, avoiding unbounded allocations or silent fallbacks."
                .to_string(),
            "Run full formatting, strict clippy, workspace tests, and domain verification gates."
                .to_string(),
        ],
    };

    for &surface in risk_surfaces {
        steps.push(surface_step(surface).to_string());
    }
    steps
}

const fn surface_step(surface: RiskSurface) -> &'static str {
    match surface {
        RiskSurface::Crypto => {
            "Verify constant-time comparisons, secret zeroization, and cryptographic KAT vectors."
        }
        RiskSurface::AuthBoundary => {
            "Verify fail-closed authorization, least-privilege defaults, and negative policy tests."
        }
        RiskSurface::SandboxOrFfi => {
            "Audit OS sandbox confinement, FFI boundary lifetimes, and unsafe-code quarantine."
        }
        RiskSurface::StorageOrMigration => {
            "Validate schema round-trip compatibility, idempotent migrations, and corrupt-input recovery."
        }
        RiskSurface::Concurrency => {
            "Audit lock ordering, atomic memory orderings, and race-free state transitions."
        }
        RiskSurface::ParserOrCodec => {
            "Test malformed, truncated, and adversarial inputs with strict resource and depth bounds."
        }
        RiskSurface::PublicApi => {
            "Verify backward compatibility, CLI/MCP schema parity, and documentation alignment."
        }
    }
}

fn build_verification_gates(
    tier: TaskTier,
    risk_surfaces: &[RiskSurface],
) -> Vec<VerificationGate> {
    let mut gates = Vec::new();
    let mut seen_ids = BTreeSet::new();

    match tier {
        TaskTier::Tier1Localized => {
            push_gate(
                &mut gates,
                &mut seen_ids,
                "format-check",
                "cargo fmt --all -- --check",
                "Confirm formatting parity across localized edits.",
            );
            push_gate(
                &mut gates,
                &mut seen_ids,
                "targeted-test",
                "cargo test",
                "Verify localized fix passes focused tests without regression.",
            );
        }
        TaskTier::Tier2MultiModule => {
            push_gate(
                &mut gates,
                &mut seen_ids,
                "format-check",
                "cargo fmt --all -- --check",
                "Confirm formatting parity across modified modules.",
            );
            push_gate(
                &mut gates,
                &mut seen_ids,
                "clippy-strict",
                "cargo clippy --workspace --all-targets -- -D warnings",
                "Enforce zero warnings and strict lint compliance across touched modules.",
            );
            push_gate(
                &mut gates,
                &mut seen_ids,
                "workspace-test",
                "cargo test --workspace",
                "Verify cross-module integration and regression tests pass.",
            );
        }
        TaskTier::Tier3HighAssurance => {
            push_gate(
                &mut gates,
                &mut seen_ids,
                "format-check",
                "cargo fmt --all -- --check",
                "Confirm formatting parity across high-assurance changes.",
            );
            push_gate(
                &mut gates,
                &mut seen_ids,
                "clippy-strict",
                "cargo clippy --workspace --all-targets -- -D warnings",
                "Enforce zero warnings, no panics/unwraps, and strict lint compliance.",
            );
            push_gate(
                &mut gates,
                &mut seen_ids,
                "workspace-test",
                "cargo test --workspace",
                "Execute full workspace test suite covering invariants and regressions.",
            );
            push_gate(
                &mut gates,
                &mut seen_ids,
                "kit-verify",
                "interlinked verify",
                "Confirm harness integrity, line budgets, relative links, and security invariants.",
            );
        }
    }

    for &surface in risk_surfaces {
        let (id, command, reason) = surface_gate(surface);
        push_gate(&mut gates, &mut seen_ids, id, command, reason);
    }

    gates
}

fn push_gate(
    gates: &mut Vec<VerificationGate>,
    seen_ids: &mut BTreeSet<String>,
    id: &str,
    command: &str,
    reason: &str,
) {
    if seen_ids.insert(id.to_string()) {
        gates.push(VerificationGate {
            id: id.to_string(),
            command: command.to_string(),
            reason: reason.to_string(),
        });
    }
}

const fn surface_gate(surface: RiskSurface) -> (&'static str, &'static str, &'static str) {
    match surface {
        RiskSurface::Crypto => (
            "crypto-vectors",
            "cargo test crypto",
            "Run cryptographic KAT vectors, constant-time checks, and secret-zeroization tests.",
        ),
        RiskSurface::AuthBoundary => (
            "auth-policy-audit",
            "cargo test policy",
            "Verify fail-closed authorization boundaries, token validation, and deny rules.",
        ),
        RiskSurface::SandboxOrFfi => (
            "sandbox-confinement",
            "cargo test sandbox",
            "Verify OS sandbox confinement, FFI boundary safety, and environment scrubbing.",
        ),
        RiskSurface::StorageOrMigration => (
            "storage-migration-check",
            "cargo test migration",
            "Verify schema round-trip serialization, migration idempotency, and corrupt-data handling.",
        ),
        RiskSurface::Concurrency => (
            "concurrency-stress",
            "cargo test -- --test-threads=4",
            "Exercise concurrent paths under multi-threaded execution to surface races or deadlocks.",
        ),
        RiskSurface::ParserOrCodec => (
            "parser-malformed-inputs",
            "cargo test parse",
            "Verify parser/codec resilience against malformed, truncated, and oversized inputs.",
        ),
        RiskSurface::PublicApi => (
            "public-api-contract",
            "cargo test --doc",
            "Verify public API contracts, schema compatibility, and runnable documentation examples.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo_learner::DistilledFactKind;

    #[test]
    fn classifies_tier1_localized_typo_fix_with_light_ceremony() {
        let provisioner = SkillProvisioner::from_embedded_catalog();
        let plan = build_harness_plan(
            "Fix typo in README walkthrough",
            &["README.md".to_string()],
            None,
            &provisioner,
            600,
            3,
        );

        assert_eq!(plan.tier, TaskTier::Tier1Localized);
        assert_eq!(plan.tier.as_str(), "tier-1-localized");
        assert!(plan.risk_surfaces.is_empty());
        assert_eq!(plan.recommended_steps.len(), 3);
        assert_eq!(plan.verification_gates.len(), 2);
        assert_eq!(plan.verification_gates[0].id, "format-check");
        assert_eq!(plan.verification_gates[1].id, "targeted-test");
        assert!(plan.context.total_tokens <= 600);
        assert!(plan.context.skills.len() <= 3);
    }

    #[test]
    fn classifies_tier2_multi_file_feature_and_refactor_keywords() {
        let provisioner = SkillProvisioner::from_embedded_catalog();
        let multi_file = build_harness_plan(
            "Add helper formatting utilities across renderer modules",
            &["src/fmt.rs".to_string(), "src/render.rs".to_string()],
            None,
            &provisioner,
            800,
            4,
        );
        assert_eq!(multi_file.tier, TaskTier::Tier2MultiModule);
        assert_eq!(multi_file.tier.as_str(), "tier-2-multi-module");
        assert!(multi_file.risk_surfaces.is_empty());
        assert!(
            multi_file
                .verification_gates
                .iter()
                .any(|g| g.id == "clippy-strict")
        );
        assert!(multi_file.context.total_tokens <= 800);

        let single_refactor = build_harness_plan(
            "Refactor internal loop scheduler",
            &["src/loop.rs".to_string()],
            None,
            &provisioner,
            500,
            2,
        );
        assert_eq!(single_refactor.tier, TaskTier::Tier2MultiModule);

        let single_surface = build_harness_plan(
            "Fix JSON parser edge case",
            &["src/parser.rs".to_string()],
            None,
            &provisioner,
            500,
            2,
        );
        assert_eq!(single_surface.tier, TaskTier::Tier2MultiModule);
        assert_eq!(
            single_surface.risk_surfaces,
            vec![RiskSurface::ParserOrCodec]
        );
        assert!(
            single_surface
                .verification_gates
                .iter()
                .any(|g| g.id == "parser-malformed-inputs")
        );
    }

    #[test]
    fn classifies_tier3_crypto_and_sandbox_dedups_surfaces_and_enforces_token_budget() {
        let provisioner = SkillProvisioner::from_embedded_catalog();
        let mut graph = RepoKnowledgeGraph::new();
        for epoch in 1..=3 {
            graph.ingest_fact(
                DistilledFactKind::BugRootCause,
                "crates/crypto/src/ml_kem.rs",
                [0x42; 32],
                epoch,
                "Verify constant-time ML-KEM rejection on tampered ciphertext",
            );
        }

        let plan = build_harness_plan(
            "Harden ML-KEM crypto key encapsulation and sandbox seccomp policy with ML-KEM tests",
            &[
                "crates/crypto/src/ml_kem.rs".to_string(),
                "crates/sandbox/src/seccomp.rs".to_string(),
            ],
            Some(&graph),
            &provisioner,
            700,
            4,
        );

        assert_eq!(plan.tier, TaskTier::Tier3HighAssurance);
        assert_eq!(plan.tier.as_str(), "tier-3-high-assurance");
        assert_eq!(
            plan.risk_surfaces,
            vec![
                RiskSurface::Crypto,
                RiskSurface::AuthBoundary,
                RiskSurface::SandboxOrFfi,
            ]
        );

        let gate_ids: Vec<&str> = plan
            .verification_gates
            .iter()
            .map(|g| g.id.as_str())
            .collect();
        for expected in [
            "kit-verify",
            "crypto-vectors",
            "auth-policy-audit",
            "sandbox-confinement",
        ] {
            assert!(gate_ids.contains(&expected));
        }

        assert!(plan.context.total_tokens <= 700);
        assert_eq!(plan.context.max_tokens, 700);
        assert!(plan.context.skills.len() <= 4);
        assert!(
            plan.context
                .facts
                .iter()
                .any(|f| f.summary.contains("ML-KEM"))
        );
        assert!(plan.context.skills.iter().any(|s| s.source == "condensed"));
    }

    #[test]
    fn risk_surface_string_identifiers_are_canonical() {
        let expected = [
            (RiskSurface::Crypto, "crypto"),
            (RiskSurface::AuthBoundary, "auth-boundary"),
            (RiskSurface::SandboxOrFfi, "sandbox-or-ffi"),
            (RiskSurface::StorageOrMigration, "storage-or-migration"),
            (RiskSurface::Concurrency, "concurrency"),
            (RiskSurface::ParserOrCodec, "parser-or-codec"),
            (RiskSurface::PublicApi, "public-api"),
        ];
        for (surface, label) in expected {
            assert_eq!(surface.as_str(), label);
        }
    }

    #[test]
    fn escalates_to_tier3_on_five_touched_paths_or_two_non_critical_surfaces() {
        let provisioner = SkillProvisioner::from_embedded_catalog();
        let five_paths: Vec<String> = (1..=5).map(|i| format!("src/mod_{i}.rs")).collect();
        let broad = build_harness_plan(
            "Rename internal helpers",
            &five_paths,
            None,
            &provisioner,
            400,
            2,
        );
        assert_eq!(broad.tier, TaskTier::Tier3HighAssurance);
        assert!(broad.context.total_tokens <= 400);

        let two_surfaces = build_harness_plan(
            "Add concurrent mutex guard around MCP JSON codec",
            &["src/wire.rs".to_string()],
            None,
            &provisioner,
            350,
            2,
        );
        assert_eq!(two_surfaces.tier, TaskTier::Tier3HighAssurance);
        assert_eq!(
            two_surfaces.risk_surfaces,
            vec![
                RiskSurface::Concurrency,
                RiskSurface::ParserOrCodec,
                RiskSurface::PublicApi,
            ]
        );
        assert!(two_surfaces.context.total_tokens <= 350);
    }

    #[test]
    fn avoids_substring_false_positives_for_short_keywords() {
        let provisioner = SkillProvisioner::from_embedded_catalog();
        let plan = build_harness_plan(
            "Update author bio and keyboard walk helper case half client",
            &["docs/walkthrough.md".to_string()],
            None,
            &provisioner,
            300,
            2,
        );
        assert_eq!(plan.tier, TaskTier::Tier1Localized);
        assert!(plan.risk_surfaces.is_empty());
    }
}
