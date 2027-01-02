//! v22 Gate, Stage-3 `.ast` VM, PQC/Audio-Haptic PreTool enforcement, PostTool
//! `SessionTypestate` red->green + `DoomLocked` strike automation, and Horizon-2 Stop scrutiny.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use drongo_syntax::{SymbolId, parse_source};
use interlinked_core::config::{AutonomyLevel, StopGateMode};
use interlinked_core::fs_walk::read_utf8_bounded_single_open;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::receipt::{RECEIPT_REL_PATH, Receipt};
use interlinked_core::util::atomic_write_lf;
use interlinked_cortex::{
    RepoKnowledgeGraph, check_multi_task_verification_gate, summarize_symbol_security,
    verify_call_cone_scrutiny,
};
use interlinked_crypto::blake3_hash;
use interlinked_gates::{
    AstGateOutcome, AstGateRule, AstPredicate, GateSeverity, STATE_REL_PATH, SessionPhase,
    SessionTypestate, evaluate_ast_gate, scan_multisensory_hazards, scan_pqc_hazards,
};
use interlinked_jit::scan_domain_and_epoch_hazards;
use interlinked_mcp::tasks::{TaskItem, load_tasks};
use interlinked_policy::Decision;

const AST_GATES_REL_PATH: &str = ".agents/ast-gates.json";
const REPO_KNOWLEDGE_REL_PATH: &str = ".agents/repo_knowledge.json";
const MAX_SCRUTINY_FILE_BYTES: u64 = 1024 * 1024;

/// Structured veto returned by Stage-3 `.ast`, PQC, or Audio/Haptic PreTool gates.
pub(crate) struct V22GateVeto {
    pub(crate) decision: Decision,
    pub(crate) level: AutonomyLevel,
    pub(crate) matched_rule: String,
    pub(crate) reason: String,
    pub(crate) detail: String,
}

/// Evaluates Stage-3 `.ast` gates (`.agents/ast-gates.json`), Critical PQC hazards (`0x19`),
/// and real-time audio/haptic callback purity (`0x12`/`0x13`) on PreTool candidate edits.
pub(crate) fn evaluate_pre_tool_v22_gates(
    target: &Path,
    level: AutonomyLevel,
    stop_gate: StopGateMode,
    edit_paths: &[String],
    candidate_code: Option<&str>,
) -> Option<V22GateVeto> {
    let code = candidate_code?;
    if edit_paths.is_empty() || code.trim().is_empty() {
        return None;
    }

    let rules = load_repo_ast_gates(target);

    for path in edit_paths {
        let live_contracts = collect_live_symbol_contracts(target, path, code);
        for rule in &rules {
            if let AstGateOutcome::Violated { diagnostic, line } =
                evaluate_ast_gate(rule, path, code, &live_contracts)
            {
                let rid = rule.rule_id_str();
                return Some(V22GateVeto {
                    decision: Decision::Deny,
                    level,
                    matched_rule: format!("ast-gate:{rid}"),
                    reason: format!("[Stage-3 {rid}] {path}:{line}: {diagnostic}"),
                    detail: format!("ast-gate:{rid}:{path}"),
                });
            }
        }

        if stop_gate == StopGateMode::Enforce
            && let Some(veto) = check_critical_static_hazards(level, path, code)
        {
            return Some(veto);
        }
    }
    None
}

fn check_critical_static_hazards(
    level: AutonomyLevel,
    path: &str,
    code: &str,
) -> Option<V22GateVeto> {
    for hit in scan_pqc_hazards(path, code) {
        if hit.severity == GateSeverity::Critical {
            return Some(V22GateVeto {
                decision: Decision::Deny,
                level,
                matched_rule: format!("pqc-gate:{}", hit.rule_id),
                reason: format!("[PQC {}] {path}:{}: {}", hit.rule_id, hit.line, hit.message),
                detail: format!("pqc:{}:{path}", hit.rule_id),
            });
        }
    }
    for hit in scan_multisensory_hazards(path, code) {
        if hit.severity == GateSeverity::Critical {
            return Some(V22GateVeto {
                decision: Decision::Deny,
                level,
                matched_rule: format!("rt-gate:{}", hit.rule_id),
                reason: format!("[RT {}] {path}:{}: {}", hit.rule_id, hit.line, hit.message),
                detail: format!("rt:{}:{path}", hit.rule_id),
            });
        }
    }
    None
}

/// Appends domain/stale-epoch hazard cards (`JIT:VIBE-AUTHZ-RLS`, `JIT:RN-NEW-ARCH`, etc.)
/// up to the strict Top-2 card budget (`CYB-05`).
pub(crate) fn append_domain_epoch_cards(
    file_path: Option<&str>,
    code: &str,
    rendered: &mut String,
    card_ids: &mut Vec<String>,
) {
    if card_ids.len() >= 2 {
        return;
    }
    let hits = scan_domain_and_epoch_hazards(file_path, code);
    for card in hits {
        if card_ids.len() >= 2 {
            break;
        }
        if card_ids.iter().any(|existing| existing == card.tag) {
            continue;
        }
        if rendered.is_empty() {
            rendered.push_str("[interlinked:jit]\n");
        }
        rendered.push_str(&format!("[{}]\n", card.tag));
        for line in card.payload {
            rendered.push_str(&format!("- {line}\n"));
        }
        card_ids.push(card.tag.to_string());
    }
}

/// Advances persisted `.agents/.state.json` on PostTool shell/test execution:
/// - Non-zero test runner exit during `AwaitingRed` automatically unlocks `AwaitingGreen`!
/// - Repeated identical command/test failure fingerprints trip `DoomLocked` after `>= 3` strikes!
pub(crate) fn update_typestate_after_command(
    target: &Path,
    command: Option<&str>,
    stderr: Option<&str>,
    exit_code: Option<i64>,
) -> Option<String> {
    if !target.join(STATE_REL_PATH).is_file() {
        return None;
    }
    let cmd = command?;
    let mut ts = SessionTypestate::load_from_repo(target).ok()?;
    if ts.phase == SessionPhase::Stateless {
        return None;
    }

    let failed = exit_code.is_some_and(|c| c != 0)
        || (exit_code.is_none() && stderr.is_some_and(|s| !s.trim().is_empty()));
    let passed = exit_code == Some(0);

    // 1. AwaitingRed -> AwaitingGreen automatic red-witness transition
    if ts.phase == SessionPhase::AwaitingRed
        && failed
        && looks_like_test_command(cmd)
        && ts.transition_to_green(true).is_ok()
    {
        let _ = ts.save_to_repo(target);
        return Some(
            "[interlinked:typestate] Observed failing Red test witness; transitioned AwaitingRed -> AwaitingGreen (test files locked)."
                .to_string(),
        );
    }

    // 2. DOOM_LOOP_BREAKER strike tracking on command outcomes
    if failed || passed {
        let fp = fnv1a_64(stderr.unwrap_or(cmd).trim().as_bytes());
        let prev = ts.phase;
        ts.record_gate_outcome(!failed, fp, None);
        let _ = ts.save_to_repo(target);
        if prev != SessionPhase::DoomLocked && ts.phase == SessionPhase::DoomLocked {
            return Some(
                "[interlinked:doom-loop] >= 3 identical failure strikes tripped DoomLocked; submit >= 4-line bisection hypothesis before editing src/."
                    .to_string(),
            );
        }
    }
    None
}

/// Non-blocking PostTool drift invalidation for `.agents/repo_knowledge.json`.
///
/// Immediately returns `0` without touching disk if `.agents/repo_knowledge.json` does not exist.
/// When present, marks edited relative paths as drifted and atomically writes back only if one or
/// more active facts were newly quarantined.
pub(crate) fn mark_repo_knowledge_drifted_if_present(
    target: &Path,
    edited_paths: &[String],
) -> usize {
    if edited_paths.is_empty() {
        return 0;
    }
    let store_path = target.join(REPO_KNOWLEDGE_REL_PATH);
    if !store_path.is_file() {
        return 0;
    }
    let Ok(raw) = fs::read_to_string(&store_path) else {
        return 0;
    };
    let Ok(val) = parse_json(&raw) else {
        return 0;
    };
    let Ok(mut graph) = RepoKnowledgeGraph::from_json(&val) else {
        return 0;
    };

    let next_epoch = graph
        .facts()
        .iter()
        .map(|f| f.created_epoch.max(f.valid_until_epoch.unwrap_or(0)))
        .max()
        .unwrap_or(0)
        .saturating_add(1)
        .max(1);

    let mut total_drifted = 0usize;
    for raw_path in edited_paths {
        let Some(rel) = normalize_edited_rel_path(target, raw_path) else {
            continue;
        };
        let full = target.join(&rel);
        let new_merkle = match read_utf8_bounded_single_open(&full, MAX_SCRUTINY_FILE_BYTES) {
            Some(text) => blake3_hash(text.as_bytes()),
            None => blake3_hash(
                format!("__interlinked_post_tool_drift__:{rel}:{next_epoch}").as_bytes(),
            ),
        };
        let drifted = graph.mark_path_drifted(&rel, new_merkle, next_epoch);
        total_drifted = total_drifted.saturating_add(drifted);
    }

    if total_drifted > 0 {
        let _ = atomic_write_lf(&store_path, &graph.to_json().to_pretty_string());
    }
    total_drifted
}

fn normalize_edited_rel_path(target: &Path, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    let rel_str = if p.is_absolute() {
        if let Ok(stripped) = p.strip_prefix(target) {
            stripped.to_string_lossy().to_string()
        } else if let Ok(canon_target) = target.canonicalize()
            && let Ok(stripped) = p.strip_prefix(&canon_target)
        {
            stripped.to_string_lossy().to_string()
        } else {
            return None;
        }
    } else {
        trimmed.to_string()
    };
    let normalized = rel_str
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    (!normalized.is_empty()).then_some(normalized)
}

/// Evaluates Horizon-2 6-axis compositional `SectionScrutiny` across dirty source paths
/// and the 3-task Coordinator loop-exit verification gate on `Stop`.
pub(crate) fn collect_horizon2_stop_violations(
    target: &Path,
    dirty_paths: &[String],
) -> Vec<String> {
    let mut out = collect_symbol_scrutiny_violations(target, dirty_paths);
    if let Some(gate_violation) = check_coordinator_stop_verification_gate(target) {
        out.push(gate_violation);
    }
    out
}

fn collect_symbol_scrutiny_violations(target: &Path, dirty_paths: &[String]) -> Vec<String> {
    let mut entries = Vec::new();
    for rel in dirty_paths.iter().take(24) {
        if !is_code_path(rel) {
            continue;
        }
        let full = target.join(rel);
        let Some(src) = read_utf8_bounded_single_open(&full, MAX_SCRUTINY_FILE_BYTES) else {
            continue;
        };
        let parsed = parse_source(rel, &src);
        for sym in &parsed.symbols {
            entries.push((
                summarize_symbol_security(sym),
                sym.body_hash,
                sym.contract_hash,
                sym.callees.clone(),
            ));
        }
    }
    if entries.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (idx, (caller_sum, body_hash, _, callee_names)) in entries.iter().enumerate() {
        let mut callees = Vec::new();
        for (j, (cand_sum, _, cand_contract, _)) in entries.iter().enumerate() {
            if idx != j
                && callee_names
                    .iter()
                    .any(|name| name == &cand_sum.symbol_name)
            {
                callees.push((cand_sum, *cand_contract));
            }
        }
        let report = verify_call_cone_scrutiny(caller_sum, body_hash, &callees);
        for v in report.violations {
            out.push(format!(
                "[Horizon-2 {:?} {}] {}: {}",
                v.axis, v.primitive, caller_sum.symbol_name, v.message
            ));
        }
    }
    out
}

fn check_coordinator_stop_verification_gate(target: &Path) -> Option<String> {
    let tasks = load_tasks(target).ok()?;
    if tasks.is_empty() {
        return None;
    }

    let mut done_unverified_count = 0usize;
    let mut has_task_verification = false;
    for task in &tasks {
        let verified = task_has_verification_evidence(task);
        if task.status == "done" {
            if verified {
                has_task_verification = true;
            } else {
                done_unverified_count += 1;
            }
        } else if task
            .evidence
            .as_deref()
            .is_some_and(mentions_verification_keyword)
        {
            has_task_verification = true;
        }
    }

    let has_verification = has_task_verification || receipt_has_verification_allow(target);
    check_multi_task_verification_gate(done_unverified_count, has_verification)
}

fn task_has_verification_evidence(task: &TaskItem) -> bool {
    mentions_verification_keyword(&task.title)
        || task
            .evidence
            .as_deref()
            .is_some_and(mentions_verification_keyword)
}

fn receipt_has_verification_allow(target: &Path) -> bool {
    let path = target.join(RECEIPT_REL_PATH);
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(receipt) = Receipt::from_json_str(&raw) else {
        return false;
    };
    receipt.recent_events.iter().any(|ev| {
        ev.decision.eq_ignore_ascii_case("allow")
            && (ev.event.eq_ignore_ascii_case("verify")
                || ev.event.eq_ignore_ascii_case("stop")
                || mentions_verification_keyword(&ev.detail))
    })
}

fn mentions_verification_keyword(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["verify", "test", "clippy", "check"]
        .iter()
        .any(|kw| lower.contains(kw))
}

fn load_repo_ast_gates(target: &Path) -> Vec<AstGateRule> {
    let path = target.join(AST_GATES_REL_PATH);
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(val) = parse_json(&raw) else {
        return Vec::new();
    };
    let Some(arr) = val
        .get("rules")
        .or(Some(&val))
        .and_then(JsonValue::as_array)
    else {
        return Vec::new();
    };
    arr.iter().filter_map(parse_ast_gate_rule_json).collect()
}

fn parse_ast_gate_rule_json(item: &JsonValue) -> Option<AstGateRule> {
    let id = item.get("id").and_then(JsonValue::as_str)?;
    let glob = item.get("glob").and_then(JsonValue::as_str).unwrap_or("**");
    let diag = item
        .get("diagnostic")
        .and_then(JsonValue::as_str)
        .unwrap_or("violated graduated AST gate");
    let prim = item
        .get("primitiveCode")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(0);
    let mut predicates = Vec::new();
    if let Some(tok) = item.get("forbidSyntaxToken").and_then(JsonValue::as_str) {
        predicates.push(AstPredicate::ForbidSyntaxToken(tok.to_string()));
    }
    if let Some(call) = item.get("forbidCallIdent").and_then(JsonValue::as_str) {
        predicates.push(AstPredicate::ForbidCallIdent(call.to_string()));
    }
    if let Some(max_p) = item
        .get("maxPositionalParams")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u8::try_from(v).ok())
    {
        predicates.push(AstPredicate::MaxPositionalParams(max_p));
    }
    if predicates.is_empty() {
        return None;
    }
    let anchor_contracts = parse_anchor_contracts_json(item);
    Some(AstGateRule {
        rule_id: AstGateRule::encode_rule_id(id),
        primitive_code: prim,
        scope_path_glob: glob.to_string(),
        anchor_contracts,
        predicates,
        diagnostic_template: diag.to_string(),
    })
}

fn collect_live_symbol_contracts(
    target: &Path,
    rel_path: &str,
    candidate_code: &str,
) -> BTreeMap<u128, [u8; 32]> {
    let mut contracts = BTreeMap::new();
    let disk_path = target.join(rel_path);
    if let Some(existing) = read_utf8_bounded_single_open(&disk_path, MAX_SCRUTINY_FILE_BYTES) {
        for sym in parse_source(rel_path, &existing).symbols {
            contracts.insert(sym.id.0, sym.contract_hash);
        }
    }
    for sym in parse_source(rel_path, candidate_code).symbols {
        contracts.insert(sym.id.0, sym.contract_hash);
    }
    contracts
}

fn parse_anchor_contracts_json(item: &JsonValue) -> Vec<(u128, [u8; 32])> {
    let Some(arr) = item.get("anchorContracts").and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    let mut anchors = Vec::new();
    for entry in arr {
        let Some(sym_hex) = entry.get("symbolId").and_then(JsonValue::as_str) else {
            continue;
        };
        let Some(hash_hex) = entry.get("contractHash").and_then(JsonValue::as_str) else {
            continue;
        };
        if let (Some(sym_id), Some(hash)) = (SymbolId::from_hex(sym_hex), decode_hex32(hash_hex)) {
            anchors.push((sym_id.0, hash));
        }
    }
    anchors
}

fn decode_hex32(raw: &str) -> Option<[u8; 32]> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn looks_like_test_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    lower.contains("cargo test")
        || lower.contains("pytest")
        || lower.contains("go test")
        || lower.contains("npm test")
        || lower.contains("bun test")
        || lower.contains("vitest")
        || lower.contains("jest")
}

fn is_code_path(rel: &str) -> bool {
    matches!(
        rel.rsplit('.').next().unwrap_or(""),
        "rs" | "ts" | "tsx" | "js" | "py" | "go" | "c" | "cpp"
    )
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use interlinked_mcp::tasks::{add_task, done_task, done_task_with_evidence};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static HOOKS_V22_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_repo(tag: &str) -> PathBuf {
        let seq = HOOKS_V22_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-hooks-v22-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".agents")).unwrap();
        dir
    }

    #[test]
    fn coordinator_stop_gate_blocks_3_unverified_done_tasks_until_verified() {
        let dir = temp_repo("coord-3task");

        // 2 done tasks without verification: below 3-task threshold -> allowed.
        add_task(&dir, "t1", "Implement shard A", vec![], vec![]).unwrap();
        add_task(&dir, "t2", "Implement shard B", vec![], vec![]).unwrap();
        done_task(&dir, "t1").unwrap();
        done_task(&dir, "t2").unwrap();
        assert!(collect_horizon2_stop_violations(&dir, &[]).is_empty());

        // 3rd done task without verification evidence -> triggers Coordinator Verification Gate!
        add_task(&dir, "t3", "Implement shard C", vec![], vec![]).unwrap();
        done_task(&dir, "t3").unwrap();
        let violations = collect_horizon2_stop_violations(&dir, &[]);
        assert_eq!(violations.len(), 1);
        assert!(
            violations[0].contains("[Coordinator Verification Gate]"),
            "unexpected violation: {:?}",
            violations
        );

        // Recording a verification task with test/clippy evidence clears the gate.
        add_task(&dir, "t4", "Fan-in integration", vec![], vec![]).unwrap();
        done_task_with_evidence(
            &dir,
            "t4",
            Some("cargo clippy && cargo test ok".to_string()),
        )
        .unwrap();
        assert!(collect_horizon2_stop_violations(&dir, &[]).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn coordinator_stop_gate_accepts_receipt_stop_or_verify_allow_event() {
        let dir = temp_repo("coord-receipt");
        for idx in 1..=3 {
            let tid = format!("s{idx}");
            add_task(&dir, &tid, "Refactor module", vec![], vec![]).unwrap();
            done_task(&dir, &tid).unwrap();
        }
        assert_eq!(collect_horizon2_stop_violations(&dir, &[]).len(), 1);

        let mut receipt = Receipt::default();
        receipt.record_event("claude", "Stop", "allow", "independent pass", &[]);
        receipt.save(&dir).unwrap();

        assert!(collect_horizon2_stop_violations(&dir, &[]).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stage3_ast_gate_enforces_live_anchor_and_quarantines_drifted_signature() {
        let dir = temp_repo("ast-anchor");
        let path = "src/audio.rs";
        let live_src = "pub fn render_block(frames: usize) {\n    let _ = Vec::new();\n}\n";
        let parsed = parse_source(path, live_src);
        let sym = parsed
            .symbols
            .iter()
            .find(|s| s.name == "render_block")
            .unwrap();
        let mut hash_hex = String::with_capacity(64);
        for b in sym.contract_hash {
            hash_hex.push_str(&format!("{b:02x}"));
        }

        let gates_json = format!(
            "{{\"rules\":[{{\"id\":\"GATE-RT-01\",\"glob\":\"src/**\",\"forbidCallIdent\":\"Vec::new\",\"diagnostic\":\"forbid heap alloc in audio callback\",\"anchorContracts\":[{{\"symbolId\":\"{}\",\"contractHash\":\"{hash_hex}\"}}]}}]}}",
            sym.id.to_hex()
        );
        fs::write(dir.join(".agents/ast-gates.json"), gates_json).unwrap();

        // Matching live contract -> Stage-3 gate MUST fire Deny veto.
        let veto = evaluate_pre_tool_v22_gates(
            &dir,
            AutonomyLevel::L2Standard,
            StopGateMode::Advisory,
            &[path.to_string()],
            Some(live_src),
        );
        assert!(veto.is_some());
        assert_eq!(veto.unwrap().matched_rule, "ast-gate:GATE-RT-01");

        // Signature drift -> Stage-3 rule auto-quarantines (QuarantinedStaleAnchor -> None).
        let drifted_src =
            "pub fn render_block(frames: usize, rate: u32) {\n    let _ = Vec::new();\n}\n";
        let quarantined = evaluate_pre_tool_v22_gates(
            &dir,
            AutonomyLevel::L2Standard,
            StopGateMode::Advisory,
            &[path.to_string()],
            Some(drifted_src),
        );
        assert!(quarantined.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn post_tool_drift_never_creates_store_when_absent_and_drifts_edited_paths_when_present()
    -> Result<(), String> {
        let dir = temp_repo("knowledge-drift");
        let store_path = dir.join(REPO_KNOWLEDGE_REL_PATH);

        // 1. Absent .agents/repo_knowledge.json -> returns 0 and never creates the file.
        assert_eq!(
            mark_repo_knowledge_drifted_if_present(&dir, &["src/auth.rs".to_string()]),
            0
        );
        assert!(!store_path.exists());

        // 2. Seed .agents/repo_knowledge.json with two tracked files.
        fs::create_dir_all(dir.join("src")).map_err(|e| e.to_string())?;
        fs::write(
            dir.join("src/auth.rs"),
            "pub fn auth_v1() -> bool { true }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            dir.join("src/keep.rs"),
            "pub fn keep_v1() -> bool { true }\n",
        )
        .map_err(|e| e.to_string())?;

        let mut graph = RepoKnowledgeGraph::new();
        let _ = graph.incremental_sync_files(
            1,
            &[
                (
                    "src/auth.rs".to_string(),
                    "pub fn auth_v1() -> bool { true }\n".to_string(),
                ),
                (
                    "src/keep.rs".to_string(),
                    "pub fn keep_v1() -> bool { true }\n".to_string(),
                ),
            ],
        );
        atomic_write_lf(&store_path, &graph.to_json().to_pretty_string())
            .map_err(|e| e.to_string())?;

        // Modify src/auth.rs on disk and run drift invalidation.
        fs::write(
            dir.join("src/auth.rs"),
            "pub fn auth_v2() -> bool { false }\n",
        )
        .map_err(|e| e.to_string())?;
        let drifted = mark_repo_knowledge_drifted_if_present(&dir, &["src/auth.rs".to_string()]);
        assert!(drifted >= 1);

        let reloaded_raw = fs::read_to_string(&store_path).map_err(|e| e.to_string())?;
        let reloaded_val = parse_json(&reloaded_raw).map_err(|e| e.to_string())?;
        let reloaded = RepoKnowledgeGraph::from_json(&reloaded_val).map_err(|e| e.to_string())?;
        assert_eq!(reloaded.quarantined_count(), drifted);
        assert!(
            reloaded
                .facts()
                .iter()
                .any(|f| f.subject_path == "src/keep.rs" && f.valid_until_epoch.is_none())
        );
        assert!(
            reloaded
                .facts()
                .iter()
                .filter(|f| f.subject_path == "src/auth.rs")
                .all(|f| f.valid_until_epoch.is_some())
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
