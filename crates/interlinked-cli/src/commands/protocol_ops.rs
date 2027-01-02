#![forbid(unsafe_code)]
//! Protocol Spine runtime services: `daemon` workspace-multiplexed IPC router (plus re-exports for
//! `bridge` and `gui`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use drongo_cas::ObjectId;
use drongo_fs::WorkspaceOpener;
use drongo_mesh::{DEFAULT_INTENT_LEASE_TTL_SECS, MAX_INTENT_LEASE_TTL_SECS, SemanticIntentLease};
use drongo_syntax::{
    Language, ParsedFile, SymbolCaps, SymbolId, SymbolNode, TokenKind, lex_spans, parse_source,
};
use interlinked_broker::{CredentialVault, QuotaLedger, REDACTED_LITERAL};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::util::canonicalize_confined;
use interlinked_cortex::{PrimitivesDag, analyze_live_edit, summarize_symbol_security};
use interlinked_crypto::{AgilePeerKeypair, blake3_hash};
use interlinked_identity::{
    CollabDag, CollabKind, CollabNode, HlcTimestamp, MAX_AGENT_GRANT_TTL_MS,
};

pub(crate) use super::bridge_cmd::cmd_bridge;
use super::daemon_server::{DEFAULT_DAEMON_ADDR, run_daemon_call_cmd, run_daemon_serve_cmd};
use super::protocol_spine::{hex_lower, j_obj, j_usize, jsonrpc_error, jsonrpc_result};
use super::{fail_err, fail_usage, next_flag_val, resolve_target};

pub(crate) struct DaemonState {
    pub(crate) mounted_workspaces: BTreeMap<String, String>,
    pub(crate) active_leases: BTreeMap<u128, (String, SemanticIntentLease)>,
    pub(crate) collab_dag: CollabDag,
    pub(crate) collab_hlc: HlcTimestamp,
    pub(crate) quota_ledger: QuotaLedger,
    pub(crate) vault: CredentialVault,
    pub(crate) shutdown_requested: bool,
}

impl DaemonState {
    pub(crate) fn new() -> Self {
        Self {
            mounted_workspaces: BTreeMap::new(),
            active_leases: BTreeMap::new(),
            collab_dag: CollabDag::new(),
            collab_hlc: HlcTimestamp::default(),
            quota_ledger: QuotaLedger::new(),
            vault: CredentialVault::new(),
            shutdown_requested: false,
        }
    }
}

#[derive(Default)]
struct DaemonCliArgs {
    action: Option<String>,
    target: Option<String>,
    ipc_raw: Option<String>,
    addr: Option<String>,
    max_requests: Option<usize>,
    as_json: bool,
}

pub(crate) fn cmd_daemon(args: &[String]) -> i32 {
    let parsed = match parse_daemon_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let Some(act) = parsed.action.as_deref() else {
        return fail_usage("daemon requires subcommand: status|ping|run-once|serve|call");
    };
    let root = resolve_target(parsed.target.as_deref());
    let addr = parsed.addr.as_deref().unwrap_or(DEFAULT_DAEMON_ADDR);
    match act {
        "serve" => run_daemon_serve_cmd(&root, addr, parsed.max_requests, parsed.as_json),
        "call" => run_daemon_call_cmd(addr, parsed.ipc_raw.as_deref(), parsed.as_json),
        _ => execute_daemon_action(act, &root, parsed.ipc_raw.as_deref(), parsed.as_json),
    }
}

fn parse_daemon_args(args: &[String]) -> Result<DaemonCliArgs, String> {
    let mut out = DaemonCliArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--ipc" => out.ipc_raw = Some(next_flag_val(args, &mut i, "--ipc")?.to_string()),
            "--addr" => {
                let raw = next_flag_val(args, &mut i, "--addr")?.trim();
                if raw.is_empty() {
                    return Err("--addr requires a non-empty host:port".to_string());
                }
                out.addr = Some(raw.to_string());
            }
            "--max-requests" => {
                let raw = next_flag_val(args, &mut i, "--max-requests")?;
                out.max_requests = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --max-requests '{raw}'"))?,
                );
            }
            "--json" => out.as_json = true,
            other if !other.starts_with('-') && out.action.is_none() => {
                out.action = Some(other.to_string());
            }
            other => return Err(format!("unknown option '{other}' for daemon")),
        }
        i += 1;
    }
    Ok(out)
}

fn execute_daemon_action(action: &str, root: &Path, ipc_raw: Option<&str>, as_json: bool) -> i32 {
    let mut state = DaemonState::new();
    match action {
        "status" => {
            let _ = state.quota_ledger.pinned_endpoint("default");
            let methods = [
                "workspace/mount",
                "cortex/query_symbol",
                "drongo/claim_lease",
                "drongo/submit_ast_patch",
                "collab/append",
                "daemon/ping",
                "daemon/shutdown",
            ]
            .into_iter()
            .map(|s| JsonValue::Str(s.to_string()))
            .collect();
            let out = j_obj([
                ("ok", JsonValue::Bool(true)),
                ("state", JsonValue::Str("ready".to_string())),
                ("mountedWorkspaces", j_usize(state.mounted_workspaces.len())),
                ("collabNodes", j_usize(state.collab_dag.len())),
                ("vaultEntries", j_usize(state.vault.len())),
                (
                    "vaultRedaction",
                    JsonValue::Str(REDACTED_LITERAL.to_string()),
                ),
                ("methods", JsonValue::Array(methods)),
            ]);
            print_json_or_line(&out, as_json, "daemon status: ready");
            0
        }
        "ping" => {
            let out = j_obj([
                ("ok", JsonValue::Bool(true)),
                ("pong", JsonValue::Bool(true)),
            ]);
            print_json_or_line(&out, as_json, "daemon ping: pong");
            0
        }
        "run-once" => {
            let frame = match ipc_raw {
                Some(raw) => match parse_json(raw) {
                    Ok(v) => v,
                    Err(e) => return fail_err(&format!("invalid --ipc JSON: {e}")),
                },
                None => build_default_mount_ipc(root),
            };
            let resp = handle_daemon_ipc_frame(&mut state, &frame);
            print_json_or_line(&resp, as_json, "daemon run-once: ok");
            0
        }
        other => fail_usage(&format!("unknown daemon subcommand '{other}'")),
    }
}

pub(crate) fn build_default_mount_ipc(root: &Path) -> JsonValue {
    j_obj([
        ("jsonrpc", JsonValue::Str("2.0".to_string())),
        ("id", JsonValue::Int(1)),
        ("method", JsonValue::Str("workspace/mount".to_string())),
        (
            "params",
            j_obj([(
                "path",
                JsonValue::Str(root.to_string_lossy().replace('\\', "/")),
            )]),
        ),
    ])
}

/// Pure testable workspace-multiplexed daemon IPC frame router.
pub(crate) fn handle_daemon_ipc_frame(state: &mut DaemonState, req: &JsonValue) -> JsonValue {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(JsonValue::as_str).unwrap_or("");
    let params = req.get("params");

    let outcome = match method {
        "workspace/mount" => daemon_mount_workspace(state, params),
        "cortex/query_symbol" => daemon_query_symbol(params),
        "drongo/claim_lease" => daemon_claim_lease(state, params),
        "drongo/submit_ast_patch" => daemon_submit_ast_patch(state, params),
        "collab/append" => daemon_collab_append(state, params),
        "daemon/ping" => Ok(j_obj([
            ("pong", JsonValue::Bool(true)),
            ("mountedWorkspaces", j_usize(state.mounted_workspaces.len())),
            ("activeLeases", j_usize(state.active_leases.len())),
            ("collabNodes", j_usize(state.collab_dag.len())),
        ])),
        "daemon/shutdown" => {
            state.shutdown_requested = true;
            Ok(j_obj([
                ("shuttingDown", JsonValue::Bool(true)),
                ("mountedWorkspaces", j_usize(state.mounted_workspaces.len())),
                ("collabNodes", j_usize(state.collab_dag.len())),
            ]))
        }
        _ => Err((-32601, format!("Unknown daemon IPC method '{method}'"))),
    };

    match outcome {
        Ok(res) => jsonrpc_result(id, res),
        Err((code, msg)) => jsonrpc_error(id, code, &msg),
    }
}

fn daemon_mount_workspace(
    state: &mut DaemonState,
    params: Option<&JsonValue>,
) -> Result<JsonValue, (i64, String)> {
    let path_str = params
        .and_then(|p| p.get("path"))
        .and_then(JsonValue::as_str)
        .unwrap_or(".");
    let mode = match WorkspaceOpener::discover(Path::new(path_str)) {
        Ok(_) => "drongo-discovered",
        Err(_) => "plain-directory",
    };
    let prim_count = PrimitivesDag::load_embedded().map(|d| d.len()).unwrap_or(0);
    let ws_id = hex_lower(&blake3_hash(path_str.as_bytes()))[..16].to_string();
    state
        .mounted_workspaces
        .insert(ws_id.clone(), path_str.to_string());

    Ok(j_obj([
        ("mounted", JsonValue::Bool(true)),
        ("workspaceId", JsonValue::Str(ws_id)),
        ("mode", JsonValue::Str(mode.to_string())),
        ("primitivesLoaded", j_usize(prim_count)),
    ]))
}

fn daemon_query_symbol(params: Option<&JsonValue>) -> Result<JsonValue, (i64, String)> {
    let path = params
        .and_then(|p| p.get("path"))
        .and_then(JsonValue::as_str)
        .unwrap_or("src/lib.rs");
    let source = params
        .and_then(|p| p.get("source"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let target_name = params
        .and_then(|p| p.get("symbol"))
        .and_then(JsonValue::as_str);

    let parsed = parse_source(path, source);
    let chosen = match target_name {
        Some(n) => parsed.symbols.iter().find(|s| s.name == n),
        None => parsed.symbols.first(),
    };
    let Some(sym) = chosen else {
        return Err((-32004, "Symbol not found".to_string()));
    };
    let sec = summarize_symbol_security(sym);
    Ok(j_obj([
        ("symbolId", JsonValue::Str(sym.id.to_hex())),
        ("name", JsonValue::Str(sym.name.clone())),
        (
            "contractHash",
            JsonValue::Str(hex_lower(&sym.contract_hash)),
        ),
        ("bodyHash", JsonValue::Str(hex_lower(&sym.body_hash))),
        (
            "cbomOids",
            JsonValue::Array(sec.cbom_oids.into_iter().map(JsonValue::Str).collect()),
        ),
    ]))
}

fn current_unix_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(1);
    u64::try_from(millis).unwrap_or(u64::MAX).max(1)
}

const fn lease_expires_at_ms(lease: &SemanticIntentLease) -> u64 {
    lease
        .issued_at_ms
        .saturating_add((lease.ttl_secs as u64).saturating_mul(1_000))
}

fn daemon_claim_lease(
    state: &mut DaemonState,
    params: Option<&JsonValue>,
) -> Result<JsonValue, (i64, String)> {
    let sym_hex = params
        .and_then(|p| p.get("symbolId"))
        .and_then(JsonValue::as_str)
        .unwrap_or("00000000000000000000000000000001");
    let owner = params
        .and_then(|p| p.get("owner"))
        .and_then(JsonValue::as_str)
        .unwrap_or("agent");
    let sym_id = SymbolId::from_hex(sym_hex).unwrap_or(SymbolId(1));

    let now_ms = params
        .and_then(|p| p.get("nowMs"))
        .and_then(JsonValue::as_i64)
        .and_then(|n| u64::try_from(n).ok())
        .filter(|&n| n > 0)
        .unwrap_or_else(current_unix_ms);
    let requested_ttl = params
        .and_then(|p| p.get("ttlSecs"))
        .and_then(JsonValue::as_i64)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&n| n >= 1)
        .map_or(DEFAULT_INTENT_LEASE_TTL_SECS, |n| {
            n.min(MAX_INTENT_LEASE_TTL_SECS)
        });

    state
        .active_leases
        .retain(|_, (_, existing)| lease_expires_at_ms(existing) > now_ms);

    if let Some((holder, existing)) = state.active_leases.get(&sym_id.0)
        && lease_expires_at_ms(existing) > now_ms
        && holder != owner
    {
        return Err((-32009, format!("Symbol lease already held by '{holder}'")));
    }

    let seed = blake3_hash(owner.as_bytes());
    let kp = AgilePeerKeypair::from_seed(&seed);
    let lease = SemanticIntentLease::sign(
        vec![sym_id.0],
        now_ms,
        requested_ttl,
        format!("lease:{owner}"),
        &kp,
    );
    let ttl_secs = i64::from(lease.ttl_secs);
    let expires_ms = i64::try_from(lease_expires_at_ms(&lease)).unwrap_or(i64::MAX);
    let issued_ms = i64::try_from(lease.issued_at_ms).unwrap_or(i64::MAX);
    state
        .active_leases
        .insert(sym_id.0, (owner.to_string(), lease));

    Ok(j_obj([
        ("leased", JsonValue::Bool(true)),
        ("symbolId", JsonValue::Str(sym_id.to_hex())),
        ("ttlSecs", JsonValue::Int(ttl_secs)),
        ("issuedAtMs", JsonValue::Int(issued_ms)),
        ("expiresAtMs", JsonValue::Int(expires_ms)),
    ]))
}

fn daemon_collab_append(
    state: &mut DaemonState,
    params: Option<&JsonValue>,
) -> Result<JsonValue, (i64, String)> {
    let author = params
        .and_then(|p| p.get("author"))
        .and_then(JsonValue::as_str)
        .unwrap_or("agent");
    let kind_str = params
        .and_then(|p| p.get("kind"))
        .and_then(JsonValue::as_str)
        .unwrap_or("discussion");
    let kind = parse_collab_kind(kind_str)?;
    let body_str = params
        .and_then(|p| {
            p.get("body")
                .or_else(|| p.get("message"))
                .or_else(|| p.get("content"))
        })
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let parents = parse_collab_parents(params)?;
    let bound_symbols = parse_collab_bound_symbols(params)?;
    let authorize_author = params
        .and_then(|p| p.get("authorizeAuthor"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);

    let seed = blake3_hash(author.as_bytes());
    let kp = AgilePeerKeypair::from_seed(&seed);
    if authorize_author {
        state
            .collab_dag
            .authorize_signer(kp.identity().key_id, kp.identity().sign_pub.clone());
    }

    let now_ms = current_unix_ms();
    let next_hlc = state.collab_hlc.tick_local(now_ms);
    let node = CollabNode::create_signed(
        parents,
        next_hlc,
        kind,
        bound_symbols,
        body_str.as_bytes().to_vec(),
        &kp,
    );
    let node_id_hex = hex_lower(&node.node_id);
    let sig_hex = hex_lower(node.signature.as_bytes());
    let author_did = node.author_did.clone();

    let inserted = state
        .collab_dag
        .insert_verified(node)
        .map_err(|err| (-32010, err.to_string()))?;
    state.collab_hlc = next_hlc;

    Ok(j_obj([
        ("appended", JsonValue::Bool(inserted)),
        ("nodeId", JsonValue::Str(node_id_hex)),
        ("authorDid", JsonValue::Str(author_did)),
        ("kind", JsonValue::Str(collab_kind_str(kind).to_string())),
        (
            "hlcWallMs",
            JsonValue::Int(i64::try_from(next_hlc.wall_ms).unwrap_or(i64::MAX)),
        ),
        ("hlcLogical", JsonValue::Int(i64::from(next_hlc.logical))),
        ("dagNodes", j_usize(state.collab_dag.len())),
        ("signatureHex", JsonValue::Str(sig_hex)),
    ]))
}

fn parse_collab_kind(raw: &str) -> Result<CollabKind, (i64, String)> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "discussion" => Ok(CollabKind::Discussion),
        "issue" => Ok(CollabKind::Issue),
        "decision_pin" | "decision-pin" | "decisionpin" => Ok(CollabKind::DecisionPin),
        "adr" => Ok(CollabKind::Adr),
        "work_spec" | "work-spec" | "workspec" => Ok(CollabKind::WorkSpec),
        "review_verdict" | "review-verdict" | "reviewverdict" => Ok(CollabKind::ReviewVerdict),
        other => Err((-32602, format!("Invalid collab kind '{other}'"))),
    }
}

const fn collab_kind_str(kind: CollabKind) -> &'static str {
    match kind {
        CollabKind::Discussion => "discussion",
        CollabKind::Issue => "issue",
        CollabKind::DecisionPin => "decision_pin",
        CollabKind::Adr => "adr",
        CollabKind::WorkSpec => "work_spec",
        CollabKind::ReviewVerdict => "review_verdict",
    }
}

fn parse_collab_parents(params: Option<&JsonValue>) -> Result<Vec<[u8; 32]>, (i64, String)> {
    let Some(arr) = params
        .and_then(|p| p.get("parents"))
        .and_then(JsonValue::as_array)
    else {
        return Ok(Vec::new());
    };
    let mut parents = Vec::with_capacity(arr.len());
    for item in arr {
        let oid = item
            .as_str()
            .and_then(ObjectId::from_hex)
            .ok_or_else(|| (-32602, "Invalid 64-hex parent nodeId".to_string()))?;
        parents.push(oid.0);
    }
    Ok(parents)
}

type BoundSymbolContract = (u128, [u8; 32]);

fn parse_collab_bound_symbols(
    params: Option<&JsonValue>,
) -> Result<Vec<BoundSymbolContract>, (i64, String)> {
    let Some(arr) = params
        .and_then(|p| p.get("boundSymbols"))
        .and_then(JsonValue::as_array)
    else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let sym = item
            .get("symbolId")
            .and_then(JsonValue::as_str)
            .and_then(SymbolId::from_hex)
            .ok_or_else(|| (-32602, "Invalid 32-hex boundSymbols.symbolId".to_string()))?;
        let ch = item
            .get("contractHash")
            .and_then(JsonValue::as_str)
            .and_then(ObjectId::from_hex)
            .ok_or_else(|| {
                (
                    -32602,
                    "Invalid 64-hex boundSymbols.contractHash".to_string(),
                )
            })?;
        out.push((sym.0, ch.0));
    }
    Ok(out)
}

fn daemon_submit_ast_patch(
    state: &DaemonState,
    params: Option<&JsonValue>,
) -> Result<JsonValue, (i64, String)> {
    let path = params
        .and_then(|p| p.get("path"))
        .and_then(JsonValue::as_str)
        .unwrap_or("src/lib.rs");
    let source = params
        .and_then(|p| p.get("source"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let prev_src = resolve_previous_patch_source(state, params, path);

    let lang = Language::detect(path, source);
    let parsed = parse_source(path, source);
    enforce_drg02_patch_guards(lang, source, &parsed, prev_src.as_deref(), path)?;

    let frozen_count = parsed
        .symbols
        .iter()
        .filter(|s| s.caps.contains(SymbolCaps::FROZEN_WIRE))
        .count();
    let diags = analyze_live_edit(path, source);
    let ttl_ms = i64::try_from(MAX_AGENT_GRANT_TTL_MS).unwrap_or(0);

    Ok(j_obj([
        ("accepted", JsonValue::Bool(diags.is_empty())),
        ("symbolCount", j_usize(parsed.symbols.len())),
        ("frozenWireSymbols", j_usize(frozen_count)),
        ("maxGrantTtlMs", JsonValue::Int(ttl_ms)),
        (
            "diagnostics",
            JsonValue::Array(diags.iter().map(|d| d.to_json()).collect()),
        ),
    ]))
}

fn resolve_previous_patch_source(
    state: &DaemonState,
    params: Option<&JsonValue>,
    rel_path: &str,
) -> Option<String> {
    if let Some(inline_prev) = params
        .and_then(|p| p.get("previousSource").or_else(|| p.get("previous_source")))
        .and_then(JsonValue::as_str)
    {
        return Some(inline_prev.to_string());
    }
    if let Some(ws_id) = params
        .and_then(|p| p.get("workspaceId"))
        .and_then(JsonValue::as_str)
        && let Some(ws_root) = state.mounted_workspaces.get(ws_id)
    {
        return read_confined_workspace_file(Path::new(ws_root), rel_path);
    }
    for ws_root in state.mounted_workspaces.values() {
        if let Some(disk_src) = read_confined_workspace_file(Path::new(ws_root), rel_path) {
            return Some(disk_src);
        }
    }
    None
}

fn read_confined_workspace_file(ws_root: &Path, rel_path: &str) -> Option<String> {
    let confined = canonicalize_confined(ws_root, Path::new(rel_path)).ok()?;
    fs::read_to_string(confined).ok()
}

fn enforce_drg02_patch_guards(
    lang: Language,
    new_source: &str,
    new_parsed: &ParsedFile,
    prev_source: Option<&str>,
    rel_path: &str,
) -> Result<(), (i64, String)> {
    for sym in &new_parsed.symbols {
        if sym.caps.contains(SymbolCaps::FORBID_UNSAFE)
            && contains_unsafe_token(lang, &sym.raw_source)
        {
            return Err((
                -32022,
                format!(
                    "DRG-02 violation on '{}': symbol carries FORBID_UNSAFE; unsafe token is forbidden",
                    sym.name
                ),
            ));
        }
    }

    let Some(prev_src) = prev_source else {
        return Ok(());
    };
    let prev_parsed = parse_source(rel_path, prev_src);
    if prev_parsed.leading_trivia.contains("forbid(unsafe_code)")
        && contains_unsafe_token(lang, new_source)
    {
        return Err((
            -32022,
            "DRG-02 violation: file carries FORBID_UNSAFE; unsafe token or allow(unsafe_code) is forbidden"
                .to_string(),
        ));
    }

    for old_sym in &prev_parsed.symbols {
        verify_symbol_against_previous(lang, old_sym, &new_parsed.symbols)?;
    }
    Ok(())
}

fn verify_symbol_against_previous(
    lang: Language,
    old_sym: &SymbolNode,
    new_symbols: &[SymbolNode],
) -> Result<(), (i64, String)> {
    let matched = new_symbols
        .iter()
        .find(|s| s.parent_scope == old_sym.parent_scope && s.name == old_sym.name);

    if old_sym.caps.contains(SymbolCaps::FROZEN_WIRE) {
        let valid = matched.is_some_and(|new_sym| {
            new_sym.contract_hash == old_sym.contract_hash
                && new_sym.caps.contains(SymbolCaps::FROZEN_WIRE)
        });
        if !valid {
            return Err((
                -32022,
                format!(
                    "DRG-02 violation on '{}': symbol carries FROZEN_WIRE; contract_hash mutation is forbidden",
                    old_sym.name
                ),
            ));
        }
    }

    if old_sym.caps.contains(SymbolCaps::FORBID_UNSAFE)
        && let Some(new_sym) = matched
        && (!new_sym.caps.contains(SymbolCaps::FORBID_UNSAFE)
            || contains_unsafe_token(lang, &new_sym.raw_source))
    {
        return Err((
            -32022,
            format!(
                "DRG-02 violation on '{}': symbol carries FORBID_UNSAFE; unsafe token is forbidden",
                old_sym.name
            ),
        ));
    }
    Ok(())
}

fn contains_unsafe_token(lang: Language, src: &str) -> bool {
    if src.contains("allow(unsafe_code)") {
        return true;
    }
    lex_spans(lang, src)
        .into_iter()
        .any(|span| span.kind == TokenKind::Ident && span.slice(src) == "unsafe")
}

fn print_json_or_line(val: &JsonValue, as_json: bool, line: &str) {
    if as_json {
        println!("{}", val.to_pretty_string().trim_end());
    } else {
        println!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::gui_cmd::cmd_gui;
    #[cfg(feature = "mia-gui")]
    use crate::commands::gui_cmd::render_mia_golden_frame;

    #[test]
    fn daemon_ipc_bridge_and_gui_headless_frame_execute_deterministically() {
        let mut daemon = DaemonState::new();
        let mount_resp =
            handle_daemon_ipc_frame(&mut daemon, &build_default_mount_ipc(Path::new(".")));
        assert!(mount_resp.to_compact_string().contains("\"mounted\":true"));

        let query = parse_json(
            r#"{"jsonrpc":"2.0","id":2,"method":"cortex/query_symbol","params":{"path":"src/k.rs","source":"pub fn k() { blake3_hash(b\"a\"); }","symbol":"k"}}"#,
        )
        .unwrap();
        assert!(
            handle_daemon_ipc_frame(&mut daemon, &query)
                .to_compact_string()
                .contains("contractHash")
        );

        let lease_req = parse_json(
            r#"{"jsonrpc":"2.0","id":3,"method":"drongo/claim_lease","params":{"symbolId":"00000000000000000000000000000007","owner":"w1"}}"#,
        )
        .unwrap();
        assert!(
            handle_daemon_ipc_frame(&mut daemon, &lease_req)
                .to_compact_string()
                .contains("\"leased\":true")
        );

        let patch_req = parse_json(
            r#"{"jsonrpc":"2.0","id":4,"method":"drongo/submit_ast_patch","params":{"path":"src/p.rs","source":"pub fn clean() -> u8 { 1 }\n"}}"#,
        )
        .unwrap();
        assert!(
            handle_daemon_ipc_frame(&mut daemon, &patch_req)
                .to_compact_string()
                .contains("\"accepted\":true")
        );

        let ping_req = parse_json(r#"{"jsonrpc":"2.0","id":5,"method":"daemon/ping"}"#).unwrap();
        assert!(
            handle_daemon_ipc_frame(&mut daemon, &ping_req)
                .to_compact_string()
                .contains("\"pong\":true")
        );

        assert_eq!(cmd_bridge(&["status".to_string(), "--json".to_string()]), 0);
        assert_eq!(
            cmd_bridge(&["pin-info".to_string(), "--json".to_string()]),
            0
        );
        assert_eq!(
            cmd_gui(&["--headless-frame".to_string(), "--json".to_string()]),
            0
        );

        #[cfg(feature = "mia-gui")]
        {
            let f1 = render_mia_golden_frame(Path::new("."), true);
            let f2 = render_mia_golden_frame(Path::new("."), true);
            assert_eq!(f1.get("idleSkip").and_then(JsonValue::as_bool), Some(true));
            assert_eq!(
                f1.get("idleCpuPct").and_then(JsonValue::as_str),
                Some("0.0%")
            );
            assert_eq!(f1.get("goldenFrameFnv1a"), f2.get("goldenFrameFnv1a"));
        }
    }

    #[test]
    fn daemon_lease_expiry_collab_append_and_drg02_guards_enforce_invariants() {
        let mut daemon = DaemonState::new();

        let claim1 = parse_json(
            r#"{"jsonrpc":"2.0","id":10,"method":"drongo/claim_lease","params":{"symbolId":"00000000000000000000000000000009","owner":"w1","ttlSecs":5}}"#,
        )
        .unwrap();
        let resp1 = handle_daemon_ipc_frame(&mut daemon, &claim1);
        let res1 = resp1.get("result").unwrap();
        let issued = res1.get("issuedAtMs").and_then(JsonValue::as_i64).unwrap();
        let expires = res1.get("expiresAtMs").and_then(JsonValue::as_i64).unwrap();
        assert!(issued > 1_700_000_000_000 && expires == issued + 5_000);

        let conflict = parse_json(&format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"drongo/claim_lease","params":{{"symbolId":"00000000000000000000000000000009","owner":"w2","nowMs":{}}}}}"#,
            expires - 1
        ))
        .unwrap();
        assert!(
            handle_daemon_ipc_frame(&mut daemon, &conflict)
                .get("error")
                .is_some()
        );

        let after_expiry = parse_json(&format!(
            r#"{{"jsonrpc":"2.0","id":12,"method":"drongo/claim_lease","params":{{"symbolId":"00000000000000000000000000000009","owner":"w2","nowMs":{expires}}}}}"#
        ))
        .unwrap();
        assert!(
            handle_daemon_ipc_frame(&mut daemon, &after_expiry)
                .to_compact_string()
                .contains("\"leased\":true")
        );

        verify_collab_and_drg02(&mut daemon);
    }

    fn verify_collab_and_drg02(daemon: &mut DaemonState) {
        let collab1 = parse_json(
            r#"{"jsonrpc":"2.0","id":13,"method":"collab/append","params":{"author":"alice","kind":"adr","body":"ADR-01: Freeze wire ABI"}}"#,
        )
        .unwrap();
        let c_resp1 = handle_daemon_ipc_frame(daemon, &collab1);
        let node1_hex = c_resp1
            .get("result")
            .and_then(|r| r.get("nodeId"))
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_string();
        assert_eq!(daemon.collab_dag.len(), 1);
        assert_eq!(node1_hex.len(), 64);

        let collab_unauth = parse_json(
            r#"{"jsonrpc":"2.0","id":14,"method":"collab/append","params":{"author":"mallory","authorizeAuthor":false,"body":"forged"}}"#,
        )
        .unwrap();
        assert!(
            handle_daemon_ipc_frame(daemon, &collab_unauth)
                .get("error")
                .is_some()
        );

        let frozen_drift = parse_json(
            r##"{"jsonrpc":"2.0","id":15,"method":"drongo/submit_ast_patch","params":{"path":"src/wire.rs","previousSource":"#[frozen_wire]\npub fn encode(x: u32) -> u32 { x }\n","source":"#[frozen_wire]\npub fn encode(x: u64) -> u64 { x }\n"}}"##,
        )
        .unwrap();
        assert!(
            handle_daemon_ipc_frame(daemon, &frozen_drift)
                .to_compact_string()
                .contains("FROZEN_WIRE")
        );

        let ws_dir =
            std::env::temp_dir().join(format!("interlinked-daemon-drg02-{}", std::process::id()));
        let _ = fs::remove_dir_all(&ws_dir);
        fs::create_dir_all(ws_dir.join("src")).unwrap();
        fs::write(
            ws_dir.join("src/mounted_wire.rs"),
            "#[frozen_wire]\npub fn frame_v1(a: u16) -> u16 { a }\n",
        )
        .unwrap();
        let _ = handle_daemon_ipc_frame(daemon, &build_default_mount_ipc(&ws_dir));
        let mounted_drift = parse_json(
            r##"{"jsonrpc":"2.0","id":17,"method":"drongo/submit_ast_patch","params":{"path":"src/mounted_wire.rs","source":"#[frozen_wire]\npub fn frame_v1(a: u32) -> u32 { a }\n"}}"##,
        )
        .unwrap();
        assert!(
            handle_daemon_ipc_frame(daemon, &mounted_drift)
                .to_compact_string()
                .contains("FROZEN_WIRE")
        );
        let _ = fs::remove_dir_all(&ws_dir);

        let unsafe_patch = parse_json(
            r##"{"jsonrpc":"2.0","id":16,"method":"drongo/submit_ast_patch","params":{"path":"src/safe.rs","source":"#![forbid(unsafe_code)]\npub fn bad() { unsafe { let _ = 1; } }\n"}}"##,
        )
        .unwrap();
        assert!(
            handle_daemon_ipc_frame(daemon, &unsafe_patch)
                .to_compact_string()
                .contains("FORBID_UNSAFE")
        );
    }
}
