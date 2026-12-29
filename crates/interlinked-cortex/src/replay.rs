//! Hippocampal Topological Commit Replay Engine (`SPECIFICATION.md` Section 2.3).
//!
//! Streams topological commits in memory using `drongo_syntax::parse_source`, skips pure
//! `TriviaSidecar` formatting sweeps (`body_hash` invariant), runs SZZ `fix:`/`hotfix:`/`revert:`
//! hindsight window `W` fault attribution (`r_t = 0`), updates [`ConnascenceGraph`] &
//! [`LinUcbBandit`], intersects surviving state with live `HEAD` `SymbolId`s, and measures
//! **Prequential (Test-Then-Train) Accuracy Lift**.

use std::collections::{BTreeMap, BTreeSet};

use drongo_graph::ShadowCapsule;
use drongo_syntax::{ParsedFile, SymbolId, SymbolNode, parse_source, reconcile_symbol_ids};
use interlinked_crypto::blake3_hash;

use crate::bandit::{LinUcbBandit, Q64_ONE, encode_context_features};
use crate::compositional_sec::{proof_cache_key, summarize_symbol_security};
use crate::connascence::{ConnascenceGraph, path_hash64};
use crate::live_sec_analyzer::analyze_live_edit;
use crate::primitives_dag::{PrimitiveCode, PrimitiveSet};
use crate::store::{CortexSnapshot, FactKind};

const BASELINE_CLEAN_PRIMITIVE: PrimitiveCode = PrimitiveCode(0x0300);
const PREQUENTIAL_CLEAN_THRESHOLD: f64 = 0.35;

/// Single commit frame fed into [`replay_commit_stream`].
#[derive(Debug, Clone)]
pub struct ReplayCommit {
    pub oid: [u8; 20],
    pub author: String,
    pub unix_ms: u64,
    pub message: String,
    /// Modified files in this commit: `(rel_path, Some(new_source))` or `(rel_path, None)` on delete.
    pub changed_files: Vec<(String, Option<String>)>,
}

/// Configuration for [`replay_commit_stream`].
#[derive(Debug, Clone, Copy)]
pub struct ReplayConfig {
    /// Forward causal hindsight window `W` (`C_{t+1..=t+W}`) for SZZ fault attribution.
    pub hindsight_window: usize,
    /// Whether (`--dream`) to distill top live high-regret SZZ episodes into [`ShadowCapsule`]s.
    pub synthesize_dream_capsules: bool,
    /// Ceiling on synthesized [`ShadowCapsule`]s (`25..=50` default `32`).
    pub max_dream_capsules: usize,
}

impl Default for ReplayConfig {
    fn default() -> Self {
        Self {
            hindsight_window: 16,
            synthesize_dream_capsules: true,
            max_dream_capsules: 32,
        }
    }
}

/// Prequential test-then-train telemetry emitted by [`replay_commit_stream`].
#[derive(Debug, Clone, PartialEq)]
pub struct PrequentialReplayMetrics {
    pub total_commits: usize,
    pub evaluated_commits: usize,
    pub skipped_trivia_commits: usize,
    pub szz_fault_inducing_commits: usize,
    pub early_window_accuracy: f64,
    pub late_window_accuracy: f64,
    pub prequential_lift: f64,
    pub live_head_symbols: usize,
    pub dream_capsules: Vec<ShadowCapsule>,
}

/// Complete materialized output of topological commit replay.
#[derive(Debug, Clone)]
pub struct ReplayOutcome {
    pub metrics: PrequentialReplayMetrics,
    pub bandit: LinUcbBandit,
    pub connascence: ConnascenceGraph,
    pub live_symbols: Vec<(String, SymbolNode)>,
    pub snapshot: CortexSnapshot,
}

struct ParsedCommitDelta {
    is_trivia_only: bool,
    is_fix_commit: bool,
    touched_paths: Vec<String>,
    mutated_symbols: Vec<(String, SymbolNode)>,
    primary_module: String,
    primary_primitive: PrimitiveCode,
    hazard_tags: Vec<String>,
}

/// Returns `true` when `message` carries a Conventional Commit SZZ bugfix, hotfix, or revert prefix.
#[must_use]
pub fn is_szz_fault_fix_message(message: &str) -> bool {
    let lower = message.trim_start().to_ascii_lowercase();
    lower.starts_with("fix:")
        || lower.starts_with("fix(")
        || lower.starts_with("hotfix:")
        || lower.starts_with("hotfix(")
        || lower.starts_with("revert:")
        || lower.starts_with("revert(")
        || lower.starts_with("revert \"")
}

/// Replays topological commit stream `commits` from root to `HEAD`, running SZZ hindsight
/// attribution, skipping pure `TriviaSidecar` sweeps, updating [`LinUcbBandit`] and
/// [`ConnascenceGraph`], intersecting with `HEAD` live [`SymbolId`]s, and measuring prequential lift.
#[must_use]
pub fn replay_commit_stream(commits: &[ReplayCommit], cfg: ReplayConfig) -> ReplayOutcome {
    let (deltas, final_tree) = parse_all_commit_deltas(commits);
    let live_head_map = collect_live_head_symbols(&final_tree);
    let live_head_ids: BTreeSet<SymbolId> = live_head_map.keys().copied().collect();

    let mut bandit = LinUcbBandit::new();
    let mut module_bandits: BTreeMap<(u64, PrimitiveCode), (PrimitiveSet, LinUcbBandit)> =
        BTreeMap::new();
    let mut connascence = ConnascenceGraph::new();
    let mut skipped_trivia_commits = 0usize;
    let mut szz_fault_inducing_commits = 0usize;
    let mut prequential_hits: Vec<bool> = Vec::new();
    let mut regret_episodes: Vec<ShadowCapsule> = Vec::new();

    let window = cfg.hindsight_window.max(1);

    for (t, commit) in commits.iter().enumerate() {
        let delta = &deltas[t];
        if delta.is_trivia_only {
            skipped_trivia_commits += 1;
            continue;
        }

        let tag_refs: Vec<&str> = delta.hazard_tags.iter().map(String::as_str).collect();
        let features =
            encode_context_features(&delta.primary_module, delta.primary_primitive, &tag_refs);

        // Step 1: Strictly forward-time causal prediction using t - 1 weights
        let predicted_clean = bandit.mean_reward(&features) >= PREQUENTIAL_CLEAN_THRESHOLD;

        // Step 2: Hindsight Window Oracle C_{t+1 ..= min(N-1, t + W)}
        let szz_fix_idx = if delta.is_fix_commit {
            None
        } else {
            find_szz_fixing_commit(t, window, &deltas)
        };
        let actual_clean = szz_fix_idx.is_none();

        if !delta.is_fix_commit {
            prequential_hits.push(predicted_clean == actual_clean);
        }

        let reward_q64 = if let Some(fix_k) = szz_fix_idx {
            szz_fault_inducing_commits += 1;
            if cfg.synthesize_dream_capsules {
                collect_live_dream_capsules(
                    commit,
                    &commits[fix_k],
                    delta,
                    &deltas[fix_k],
                    &live_head_ids,
                    &mut regret_episodes,
                );
            }
            0_i128
        } else {
            bandit.decay_commit_epoch();
            Q64_ONE
        };

        // Step 3: Train step at t
        if !delta.is_fix_commit {
            train_bandits_on_commit(
                &mut bandit,
                &mut module_bandits,
                delta,
                &features,
                reward_q64,
            );
        }
        record_commit_connascence(&mut connascence, commits, &deltas, t);
    }

    regret_episodes.truncate(cfg.max_dream_capsules);
    let (early_acc, late_acc) = compute_window_accuracies(&prequential_hits);
    let live_symbols: Vec<(String, SymbolNode)> = live_head_map.into_values().collect();
    let head_oid = compute_head_digest(commits);

    let snapshot = build_replay_snapshot(
        head_oid,
        bandit.epoch,
        module_bandits,
        &connascence,
        &regret_episodes,
        &live_symbols,
    );

    let metrics = PrequentialReplayMetrics {
        total_commits: commits.len(),
        evaluated_commits: prequential_hits.len(),
        skipped_trivia_commits,
        szz_fault_inducing_commits,
        early_window_accuracy: early_acc,
        late_window_accuracy: late_acc,
        prequential_lift: late_acc - early_acc,
        live_head_symbols: live_symbols.len(),
        dream_capsules: regret_episodes,
    };

    ReplayOutcome {
        metrics,
        bandit,
        connascence,
        live_symbols,
        snapshot,
    }
}

fn train_bandits_on_commit(
    global: &mut LinUcbBandit,
    scoped_map: &mut BTreeMap<(u64, PrimitiveCode), (PrimitiveSet, LinUcbBandit)>,
    delta: &ParsedCommitDelta,
    features: &[i128; crate::bandit::DIM],
    reward_q64: i128,
) {
    global.observe(features, reward_q64);
    let mod_key = (path_hash64(&delta.primary_module), delta.primary_primitive);
    let scoped = scoped_map
        .entry(mod_key)
        .or_insert_with(|| (PrimitiveSet::EMPTY, LinUcbBandit::new()));
    if reward_q64 > 0 {
        scoped.1.decay_commit_epoch();
    }
    scoped.1.observe(features, reward_q64);
}

fn record_commit_connascence(
    connascence: &mut ConnascenceGraph,
    commits: &[ReplayCommit],
    deltas: &[ParsedCommitDelta],
    t: usize,
) {
    let delta = &deltas[t];
    connascence.record_cochange_commit(&delta.touched_paths);
    if let Some(next_commit) = commits.get(t + 1)
        && let Some(next_delta) = deltas.get(t + 1)
        && !next_delta.is_trivia_only
        && next_commit.author == commits[t].author
    {
        connascence.record_forgotten_twin_followup(&delta.touched_paths, &next_delta.touched_paths);
    }
}

fn parse_all_commit_deltas(
    commits: &[ReplayCommit],
) -> (Vec<ParsedCommitDelta>, BTreeMap<String, ParsedFile>) {
    let mut tree: BTreeMap<String, ParsedFile> = BTreeMap::new();
    let mut deltas = Vec::with_capacity(commits.len());
    for commit in commits {
        deltas.push(parse_single_commit_delta(commit, &mut tree));
    }
    (deltas, tree)
}

fn parse_single_commit_delta(
    commit: &ReplayCommit,
    tree: &mut BTreeMap<String, ParsedFile>,
) -> ParsedCommitDelta {
    let mut all_files_trivia_only = !commit.changed_files.is_empty();
    let mut touched_paths = Vec::new();
    let mut mutated_symbols = Vec::new();
    let mut first_hazard: Option<(String, PrimitiveCode, Vec<String>)> = None;

    for (raw_path, opt_src) in &commit.changed_files {
        let norm_path = raw_path.replace('\\', "/");
        let Some(src) = opt_src else {
            all_files_trivia_only = false;
            tree.remove(&norm_path);
            touched_paths.push(norm_path);
            continue;
        };

        let new_parsed = parse_and_reconcile_file(&norm_path, src, tree.get(&norm_path));
        let file_trivia_only = tree
            .get(&norm_path)
            .is_some_and(|old_p| is_pure_trivia_edit(old_p, &new_parsed));
        if !file_trivia_only {
            all_files_trivia_only = false;
            collect_changed_symbols(
                &norm_path,
                tree.get(&norm_path),
                &new_parsed,
                &mut mutated_symbols,
            );
            maybe_capture_first_hazard(&norm_path, src, &mut first_hazard);
        }

        touched_paths.push(norm_path.clone());
        tree.insert(norm_path, new_parsed);
    }

    let (primary_module, primary_primitive, hazard_tags) = first_hazard.unwrap_or_else(|| {
        let m = touched_paths
            .first()
            .cloned()
            .unwrap_or_else(|| "root".to_string());
        (
            m,
            BASELINE_CLEAN_PRIMITIVE,
            vec!["BASELINE:CLEAN".to_string()],
        )
    });

    ParsedCommitDelta {
        is_trivia_only: all_files_trivia_only,
        is_fix_commit: is_szz_fault_fix_message(&commit.message),
        touched_paths,
        mutated_symbols,
        primary_module,
        primary_primitive,
        hazard_tags,
    }
}

fn parse_and_reconcile_file(
    norm_path: &str,
    src: &str,
    old_opt: Option<&ParsedFile>,
) -> ParsedFile {
    let mut new_batch = vec![(norm_path.to_string(), parse_source(norm_path, src))];
    if let Some(old_parsed) = old_opt {
        let old_slice = vec![(norm_path.to_string(), old_parsed.clone())];
        reconcile_symbol_ids(&old_slice, &mut new_batch);
    }
    new_batch
        .pop()
        .map(|(_, p)| p)
        .unwrap_or_else(|| parse_source(norm_path, src))
}

fn maybe_capture_first_hazard(
    norm_path: &str,
    src: &str,
    first_hazard: &mut Option<(String, PrimitiveCode, Vec<String>)>,
) {
    if first_hazard.is_some() {
        return;
    }
    let sec_hits = analyze_live_edit(norm_path, src);
    if let Some(first) = sec_hits.first() {
        let prim = first.primitive;
        let tags = sec_hits.iter().map(|d| d.rule_id.clone()).collect();
        *first_hazard = Some((norm_path.to_string(), prim, tags));
    }
}

fn is_pure_trivia_edit(old_p: &ParsedFile, new_p: &ParsedFile) -> bool {
    if old_p.symbols.is_empty() || old_p.symbols.len() != new_p.symbols.len() {
        return false;
    }
    old_p
        .symbols
        .iter()
        .zip(new_p.symbols.iter())
        .all(|(a, b)| {
            a.id == b.id && a.contract_hash == b.contract_hash && a.body_hash == b.body_hash
        })
}

fn collect_changed_symbols(
    path: &str,
    old_opt: Option<&ParsedFile>,
    new_p: &ParsedFile,
    out: &mut Vec<(String, SymbolNode)>,
) {
    let mut old_by_id = BTreeMap::new();
    if let Some(old_p) = old_opt {
        for sym in &old_p.symbols {
            old_by_id.insert(sym.id, (sym.contract_hash, sym.body_hash));
        }
    }
    for sym in &new_p.symbols {
        let unchanged = old_by_id
            .get(&sym.id)
            .is_some_and(|&(ch, bh)| ch == sym.contract_hash && bh == sym.body_hash);
        if !unchanged {
            out.push((path.to_string(), sym.clone()));
        }
    }
}

fn find_szz_fixing_commit(t: usize, window: usize, deltas: &[ParsedCommitDelta]) -> Option<usize> {
    let candidate = &deltas[t];
    if candidate.mutated_symbols.is_empty() {
        return None;
    }
    let mutated_ids: BTreeSet<SymbolId> = candidate
        .mutated_symbols
        .iter()
        .map(|(_, s)| s.id)
        .collect();

    let end = (t + window).min(deltas.len().saturating_sub(1));
    for (k, future) in deltas.iter().enumerate().take(end + 1).skip(t + 1) {
        if !future.is_fix_commit || future.is_trivia_only {
            continue;
        }
        let overlaps = future
            .mutated_symbols
            .iter()
            .any(|(_, s)| mutated_ids.contains(&s.id));
        if overlaps {
            return Some(k);
        }
    }
    None
}

fn collect_live_dream_capsules(
    bad_commit: &ReplayCommit,
    fix_commit: &ReplayCommit,
    bad_delta: &ParsedCommitDelta,
    fix_delta: &ParsedCommitDelta,
    live_head_ids: &BTreeSet<SymbolId>,
    out: &mut Vec<ShadowCapsule>,
) {
    let fixed_ids: BTreeSet<SymbolId> = fix_delta
        .mutated_symbols
        .iter()
        .map(|(_, s)| s.id)
        .collect();
    let green_root = blake3_hash(&fix_commit.oid);

    for (_, bad_sym) in &bad_delta.mutated_symbols {
        if !fixed_ids.contains(&bad_sym.id) || !live_head_ids.contains(&bad_sym.id) {
            continue;
        }
        let already = out
            .iter()
            .any(|c| c.symbol_id == bad_sym.id && c.bad_body_hash == bad_sym.body_hash);
        if !already {
            out.push(ShadowCapsule {
                symbol_id: bad_sym.id,
                contract_hash: bad_sym.contract_hash,
                bad_body_hash: bad_sym.body_hash,
                green_root,
                unix_ms: fix_commit.unix_ms,
                note: format!(
                    "SZZ fault on '{}' ({}) fixed by: {}",
                    bad_sym.name,
                    bad_commit.message.lines().next().unwrap_or(""),
                    fix_commit.message.lines().next().unwrap_or("")
                ),
            });
        }
    }
}

fn collect_live_head_symbols(
    tree: &BTreeMap<String, ParsedFile>,
) -> BTreeMap<SymbolId, (String, SymbolNode)> {
    let mut map = BTreeMap::new();
    for (path, parsed) in tree {
        for sym in &parsed.symbols {
            map.insert(sym.id, (path.clone(), sym.clone()));
        }
    }
    map
}

fn compute_window_accuracies(hits: &[bool]) -> (f64, f64) {
    if hits.is_empty() {
        return (0.0, 0.0);
    }
    let mid = (hits.len() / 2).max(1);
    let early_slice = &hits[..mid];
    let late_slice = if hits.len() > mid { &hits[mid..] } else { hits };
    let early = early_slice.iter().filter(|&&h| h).count() as f64 / (early_slice.len() as f64);
    let late = late_slice.iter().filter(|&&h| h).count() as f64 / (late_slice.len() as f64);
    (early, late)
}

fn compute_head_digest(commits: &[ReplayCommit]) -> [u8; 32] {
    match commits.last() {
        Some(last) => blake3_hash(&last.oid),
        None => [0u8; 32],
    }
}

fn build_replay_snapshot(
    head_oid: [u8; 32],
    epoch: u64,
    module_bandits: BTreeMap<(u64, PrimitiveCode), (PrimitiveSet, LinUcbBandit)>,
    connascence: &ConnascenceGraph,
    dream_capsules: &[ShadowCapsule],
    live_symbols: &[(String, SymbolNode)],
) -> CortexSnapshot {
    let mut snap = CortexSnapshot::new(head_oid, epoch);
    snap.bandits = module_bandits;
    snap.connascence = connascence.to_table_entries();
    snap.shadows = dream_capsules
        .iter()
        .cloned()
        .map(|c| (FactKind::DeadEnd, c))
        .collect();
    for (_, sym) in live_symbols {
        let sec = summarize_symbol_security(sym);
        let p_key = proof_cache_key(&sym.body_hash, &[]);
        snap.security_summaries.push((sec, p_key));
    }
    snap
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_commit(seq: u8, msg: &str, files: Vec<(&str, Option<&str>)>) -> ReplayCommit {
        ReplayCommit {
            oid: [seq; 20],
            author: "dev@interlinked.local".to_string(),
            unix_ms: 1_700_000_000_000 + u64::from(seq) * 1000,
            message: msg.to_string(),
            changed_files: files
                .into_iter()
                .map(|(p, s)| (p.to_string(), s.map(str::to_string)))
                .collect(),
        }
    }

    #[test]
    #[allow(clippy::vec_init_then_push)]
    fn skips_trivia_sweeps_attributes_szz_faults_filters_dead_symbols_and_lifts_accuracy() {
        let mut history = Vec::new();

        // Early commits: mix of clean commits, pure trivia sweeps, and SZZ-fixed RSA bugs
        history.push(mk_commit(
            1,
            "feat(math): add clean solver v1",
            vec![(
                "src/math.rs",
                Some("pub fn solve(x: i32) -> i32 { x + 1 }\n"),
            )],
        ));
        // Pure TriviaSidecar comment-only sweep on src/math.rs -> must be skipped!
        history.push(mk_commit(
            2,
            "style(math): add doc comment trivia",
            vec![(
                "src/math.rs",
                Some("// Pure trivia comment\npub fn solve(x: i32) -> i32 { x + 1 }\n"),
            )],
        ));

        // Fault-inducing commit on live symbol `mint_session` followed by SZZ `fix:`
        history.push(mk_commit(
            3,
            "feat(auth): initial keygen",
            vec![(
                "src/auth.rs",
                Some("pub fn mint_session() { let _k = RsaPrivateKey::new(&mut rng, 2048); }\n"),
            )],
        ));
        history.push(mk_commit(
            4,
            "fix(auth): migrate mint_session to PQ hybrid AgilePeerKeypair",
            vec![(
                "src/auth.rs",
                Some("pub fn mint_session() { let _k = AgilePeerKeypair::from_seed(&[0; 32]); }\n"),
            )],
        ));

        // Fault-inducing commit on temporary symbol that gets deleted before HEAD
        history.push(mk_commit(
            5,
            "feat(temp): ephemeral leaky helper",
            vec![(
                "src/temp.rs",
                Some("pub fn temp_op() { let _k = RsaPrivateKey::new(&mut rng, 2048); }\n"),
            )],
        ));
        history.push(mk_commit(
            6,
            "hotfix(temp): patch temp_op",
            vec![("src/temp.rs", Some("pub fn temp_op() {}\n"))],
        ));
        history.push(mk_commit(
            7,
            "chore(temp): remove obsolete temp module",
            vec![("src/temp.rs", None)],
        ));

        // Subsequent stream of clean + buggy/fixed commits demonstrating prequential lift
        for step in 0..8u8 {
            let seq_base = 10 + step * 3;
            let body = format!(
                "pub fn solve(x: i32) -> i32 {{ x + {} }}\n",
                i32::from(step) + 2
            );
            history.push(mk_commit(
                seq_base,
                "feat(math): refine clean solver",
                vec![
                    ("src/math.rs", Some(&body)),
                    ("src/math_dto.rs", Some(&body)),
                ],
            ));
            history.push(mk_commit(
                seq_base + 1,
                "feat(auth): risky classical experiment",
                vec![(
                    "src/auth.rs",
                    Some(
                        "pub fn mint_session() { let _k = RsaPrivateKey::new(&mut rng, 2048); }\n",
                    ),
                )],
            ));
            history.push(mk_commit(
                seq_base + 2,
                "fix(auth): restore hybrid PQ mint_session",
                vec![(
                    "src/auth.rs",
                    Some("pub fn mint_session() { let _k = AgilePeerKeypair::from_seed(&[1; 32]); }\n"),
                )],
            ));
        }

        let outcome = replay_commit_stream(&history, ReplayConfig::default());
        assert_eq!(outcome.metrics.skipped_trivia_commits, 1);
        assert!(outcome.metrics.szz_fault_inducing_commits >= 9);
        assert!(
            outcome.metrics.prequential_lift > 0.0,
            "expected positive prequential lift, early={} late={}",
            outcome.metrics.early_window_accuracy,
            outcome.metrics.late_window_accuracy
        );
        assert!(outcome.metrics.late_window_accuracy >= 0.85);

        // Deleted `src/temp.rs` symbol must NOT survive into live_symbols or dream_capsules
        assert!(
            outcome
                .live_symbols
                .iter()
                .all(|(path, _)| path != "src/temp.rs")
        );
        assert!(!outcome.metrics.dream_capsules.is_empty());
        assert!(
            outcome
                .metrics
                .dream_capsules
                .iter()
                .all(|c| c.note.contains("mint_session"))
        );

        // Co-change twin edge between src/math.rs and src/math_dto.rs learned
        assert!(
            !outcome
                .connascence
                .predict_twins("src/math.rs", 100, 3)
                .is_empty()
        );
    }
}
