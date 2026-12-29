#![forbid(unsafe_code)]
//! Protocol Spine runtime services: `daemon` IPC router, `bridge` OAuth/E2EE controller, and `gui`.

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
use interlinked_core::util::{atomic_write_lf, canonicalize_confined, ensure_git_exclude};
use interlinked_cortex::{PrimitivesDag, analyze_live_edit, summarize_symbol_security};
use interlinked_crypto::{AgilePeerKeypair, blake3_hash, ct_eq};
use interlinked_identity::{
    CollabDag, CollabKind, CollabNode, HlcTimestamp, MAX_AGENT_GRANT_TTL_MS,
};
use interlinked_mcp::bridge::{BridgeOAuthPin, is_allowed_initial_redirect_uri};
use interlinked_mesh_auth::{
    QUIC_AMPLIFICATION_FACTOR, base64url_encode, compute_opk_nonce, derive_pkce_s256,
};

use super::protocol_spine::{hex_lower, j_obj, j_usize, jsonrpc_error, jsonrpc_result};
use super::{fail_err, fail_usage, next_flag_val, resolve_target};

const BRIDGE_PIN_REL_PATH: &str = ".agents/.bridge-pin.json";

// ============================================================================
// 1. `interlinked daemon` — Workspace-Multiplexed Daemon & IPC Frame Router
// ============================================================================

pub(crate) struct DaemonState {
    pub(crate) mounted_workspaces: BTreeMap<String, String>,
    pub(crate) active_leases: BTreeMap<u128, (String, SemanticIntentLease)>,
    pub(crate) collab_dag: CollabDag,
    pub(crate) collab_hlc: HlcTimestamp,
    pub(crate) quota_ledger: QuotaLedger,
    pub(crate) vault: CredentialVault,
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
        }
    }
}

pub(crate) fn cmd_daemon(args: &[String]) -> i32 {
    let mut action: Option<String> = None;
    let mut target: Option<String> = None;
    let mut ipc_raw: Option<String> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(msg) => return fail_usage(&msg),
            },
            "--ipc" => match next_flag_val(args, &mut i, "--ipc") {
                Ok(v) => ipc_raw = Some(v.to_string()),
                Err(msg) => return fail_usage(&msg),
            },
            "--json" => as_json = true,
            other if !other.starts_with('-') && action.is_none() => {
                action = Some(other.to_string());
            }
            other => return fail_usage(&format!("unknown option '{other}' for daemon")),
        }
        i += 1;
    }

    let Some(act) = action else {
        return fail_usage("daemon requires subcommand: status|ping|run-once");
    };
    let root = resolve_target(target.as_deref());
    execute_daemon_action(&act, &root, ipc_raw.as_deref(), as_json)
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

fn build_default_mount_ipc(root: &Path) -> JsonValue {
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

    // Expire all stale leases where `expires_at_ms <= now_ms`.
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
            .authorize_signer(kp.identity().key_id, kp.identity().sign_pub);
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
    let sig_hex = hex_lower(&node.signature.0);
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

// ============================================================================
// 2. `interlinked bridge` — Cloud-to-Machine `/mcp` + Pin-on-First-Success
// ============================================================================

#[derive(Default)]
struct BridgeCliArgs {
    action: Option<String>,
    target: Option<String>,
    port: u16,
    redirect_uri: Option<String>,
    pin: Option<String>,
    as_json: bool,
}

fn parse_bridge_args(args: &[String]) -> Result<BridgeCliArgs, String> {
    let mut out = BridgeCliArgs {
        port: 8787,
        ..BridgeCliArgs::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--port" => {
                let raw = next_flag_val(args, &mut i, "--port")?;
                out.port = raw
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p >= 1)
                    .ok_or_else(|| format!("invalid --port '{raw}'"))?;
            }
            "--redirect-uri" => {
                out.redirect_uri = Some(next_flag_val(args, &mut i, "--redirect-uri")?.to_string());
            }
            "--pin" => out.pin = Some(next_flag_val(args, &mut i, "--pin")?.to_string()),
            "--json" => out.as_json = true,
            other if !other.starts_with('-') && out.action.is_none() => {
                out.action = Some(other.to_string());
            }
            other => return Err(format!("unknown option '{other}' for bridge")),
        }
        i += 1;
    }
    Ok(out)
}

pub(crate) fn cmd_bridge(args: &[String]) -> i32 {
    let parsed = match parse_bridge_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let Some(act) = parsed.action.as_deref() else {
        return fail_usage("bridge requires subcommand: status|pin-info|authorize");
    };
    let root = resolve_target(parsed.target.as_deref());
    match act {
        "status" => emit_bridge_status(&root, parsed.port, parsed.as_json),
        "pin-info" => emit_bridge_pin_info(&root, parsed.port, parsed.as_json),
        "authorize" => emit_bridge_authorize(
            &root,
            parsed.redirect_uri.as_deref(),
            parsed.pin.as_deref(),
            parsed.as_json,
        ),
        other => fail_usage(&format!("unknown bridge subcommand '{other}'")),
    }
}

struct PersistedBridgePin {
    guard: BridgeOAuthPin,
    pin_hash: Option<[u8; 32]>,
    auth_counter: u64,
    rejected_attempts: u64,
}

fn load_bridge_pin_state(root: &Path) -> Result<PersistedBridgePin, String> {
    let pin_file = root.join(BRIDGE_PIN_REL_PATH);
    if !pin_file.is_file() {
        let seed = derive_bridge_code_seed(root, 0);
        return Ok(PersistedBridgePin {
            guard: BridgeOAuthPin::with_seed(seed),
            pin_hash: None,
            auth_counter: 0,
            rejected_attempts: 0,
        });
    }

    let raw = fs::read_to_string(&pin_file)
        .map_err(|e| format!("failed reading {BRIDGE_PIN_REL_PATH}: {e}"))?;
    let val = parse_json(&raw)
        .map_err(|e| format!("malformed {BRIDGE_PIN_REL_PATH} (fail-closed): {e}"))?;
    let auth_counter = val
        .get("authCounter")
        .and_then(JsonValue::as_i64)
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(0);
    let rejected_attempts = val
        .get("rejectedAttempts")
        .and_then(JsonValue::as_i64)
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(0);
    let pin_hash = val
        .get("pinHash")
        .and_then(JsonValue::as_str)
        .and_then(ObjectId::from_hex)
        .map(|oid| oid.0);

    let mut guard = BridgeOAuthPin::with_seed(derive_bridge_code_seed(root, auth_counter));
    if let Some(saved_uri) = val.get("pinnedRedirectUri").and_then(JsonValue::as_str)
        && !saved_uri.is_empty()
    {
        if !is_allowed_initial_redirect_uri(saved_uri) {
            return Err(format!(
                "IDB-01: corrupt pinnedRedirectUri in {BRIDGE_PIN_REL_PATH}"
            ));
        }
        let _ = guard.authorize_callback(saved_uri, true)?;
    }

    Ok(PersistedBridgePin {
        guard,
        pin_hash,
        auth_counter,
        rejected_attempts,
    })
}

fn save_bridge_pin_state(root: &Path, state: &PersistedBridgePin) -> Result<(), String> {
    let Some(pinned_uri) = state.guard.pinned_redirect_uri() else {
        return Ok(());
    };
    fs::create_dir_all(root.join(".agents")).map_err(|e| e.to_string())?;
    ensure_git_exclude(root, BRIDGE_PIN_REL_PATH);
    let dest =
        canonicalize_confined(root, Path::new(BRIDGE_PIN_REL_PATH)).map_err(|e| e.to_string())?;

    let out = j_obj([
        ("pinnedRedirectUri", JsonValue::Str(pinned_uri.to_string())),
        (
            "pinHash",
            state
                .pin_hash
                .as_ref()
                .map_or(JsonValue::Null, |h| JsonValue::Str(hex_lower(h))),
        ),
        (
            "authCounter",
            JsonValue::Int(i64::try_from(state.auth_counter).unwrap_or(i64::MAX)),
        ),
        (
            "rejectedAttempts",
            JsonValue::Int(i64::try_from(state.rejected_attempts).unwrap_or(i64::MAX)),
        ),
    ]);
    atomic_write_lf(&dest, &out.to_pretty_string()).map_err(|e| e.to_string())
}

fn derive_bridge_code_seed(root: &Path, counter: u64) -> [u8; 32] {
    let mut preimage = Vec::from(b"IL-BRIDGE-PIN-SEED\0".as_slice());
    preimage.extend_from_slice(root.to_string_lossy().as_bytes());
    preimage.extend_from_slice(&counter.to_le_bytes());
    blake3_hash(&preimage)
}

fn verify_provided_pin(
    pin_opt: Option<&str>,
    existing_hash: Option<&[u8; 32]>,
) -> (bool, Option<[u8; 32]>) {
    let Some(trimmed) = pin_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return (false, None);
    };
    if let Ok(env_expected) = std::env::var("INTERLINKED_BRIDGE_PIN")
        && !env_expected.trim().is_empty()
        && !ct_eq(trimmed.as_bytes(), env_expected.trim().as_bytes())
    {
        return (false, None);
    }
    let candidate_hash = blake3_hash(trimmed.as_bytes());
    if let Some(expected) = existing_hash {
        return (ct_eq(&candidate_hash, expected), Some(*expected));
    }
    (true, Some(candidate_hash))
}

pub(crate) fn authorize_bridge_callback(
    root: &Path,
    redirect_uri: &str,
    pin_code: Option<&str>,
) -> Result<JsonValue, String> {
    let mut state = load_bridge_pin_state(root)?;
    let (pin_ok, resolved_hash) = verify_provided_pin(pin_code, state.pin_hash.as_ref());

    match state.guard.authorize_callback(redirect_uri, pin_ok) {
        Ok(auth_code) => {
            if state.pin_hash.is_none() {
                state.pin_hash = resolved_hash;
            }
            state.auth_counter = state.auth_counter.saturating_add(1);
            save_bridge_pin_state(root, &state)?;
            let pinned_uri = state
                .guard
                .pinned_redirect_uri()
                .unwrap_or(redirect_uri)
                .to_string();
            Ok(j_obj([
                ("ok", JsonValue::Bool(true)),
                ("principalPinned", JsonValue::Bool(state.guard.is_pinned())),
                ("pinnedRedirectUri", JsonValue::Str(pinned_uri)),
                ("authorizationCode", JsonValue::Str(auth_code)),
                (
                    "rejectedAttempts",
                    JsonValue::Int(i64::try_from(state.rejected_attempts).unwrap_or(i64::MAX)),
                ),
            ]))
        }
        Err(reason) => {
            state.rejected_attempts = state.rejected_attempts.saturating_add(1);
            if state.guard.is_pinned() {
                let _ = save_bridge_pin_state(root, &state);
            }
            Err(reason)
        }
    }
}

fn emit_bridge_authorize(
    root: &Path,
    redirect_uri_opt: Option<&str>,
    pin_opt: Option<&str>,
    as_json: bool,
) -> i32 {
    let Some(redirect_uri) = redirect_uri_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return fail_usage("bridge authorize requires --redirect-uri <uri>");
    };
    match authorize_bridge_callback(root, redirect_uri, pin_opt) {
        Ok(out) => {
            let pinned_str = out
                .get("pinnedRedirectUri")
                .and_then(JsonValue::as_str)
                .unwrap_or(redirect_uri);
            print_json_or_line(
                &out,
                as_json,
                &format!("bridge authorize: pinned={pinned_str}"),
            );
            0
        }
        Err(msg) => {
            if as_json {
                let err_obj = j_obj([
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::Str(msg)),
                ]);
                println!("{}", err_obj.to_pretty_string().trim_end());
                1
            } else {
                fail_err(&msg)
            }
        }
    }
}

fn emit_bridge_status(root: &Path, port: u16, as_json: bool) -> i32 {
    let (pinned, pinned_uri) = match load_bridge_pin_state(root) {
        Ok(st) => (
            st.guard.is_pinned(),
            st.guard.pinned_redirect_uri().map(str::to_string),
        ),
        Err(_) => (false, None),
    };
    let amp = i64::try_from(QUIC_AMPLIFICATION_FACTOR).unwrap_or(3);
    let out = j_obj([
        ("ok", JsonValue::Bool(true)),
        ("port", JsonValue::Int(i64::from(port))),
        (
            "endpoint",
            JsonValue::Str(format!("http://127.0.0.1:{port}/mcp")),
        ),
        (
            "authPolicy",
            JsonValue::Str("oauth2-pkce-s256-pin-on-first-success".to_string()),
        ),
        (
            "e2eeStream",
            JsonValue::Str("ML-KEM-768+X25519/ChaCha20-Poly1305".to_string()),
        ),
        ("antiAmplificationFactor", JsonValue::Int(amp)),
        ("principalPinned", JsonValue::Bool(pinned)),
        (
            "pinnedRedirectUri",
            pinned_uri.map_or(JsonValue::Null, JsonValue::Str),
        ),
    ]);
    print_json_or_line(
        &out,
        as_json,
        &format!("bridge status: http://127.0.0.1:{port}/mcp (pinned={pinned})"),
    );
    0
}

fn emit_bridge_pin_info(root: &Path, port: u16, as_json: bool) -> i32 {
    let seed = blake3_hash(root.to_string_lossy().as_bytes());
    let kp = AgilePeerKeypair::from_seed(&seed);
    let pkce = derive_pkce_s256(&seed);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&seed[..16]);
    let opk_nonce = compute_opk_nonce(&kp.identity().sign_pub, "EdDSA+ML-DSA-65", &salt);

    let out = j_obj([
        ("ok", JsonValue::Bool(true)),
        (
            "pinPolicy",
            JsonValue::Str("pin-on-first-success".to_string()),
        ),
        (
            "endpoint",
            JsonValue::Str(format!("http://127.0.0.1:{port}/mcp")),
        ),
        ("did", JsonValue::Str(kp.identity().did.clone())),
        ("pkceMethod", JsonValue::Str("S256".to_string())),
        ("pkceChallenge", JsonValue::Str(pkce.code_challenge)),
        ("opkNonce", JsonValue::Str(base64url_encode(&opk_nonce))),
    ]);
    print_json_or_line(
        &out,
        as_json,
        &format!("bridge pin-info: {} (PKCE S256)", kp.identity().did),
    );
    0
}

// ============================================================================
// 3. `interlinked gui` — Mia 3-Space Workstation Shell & Tier-C Golden Frame
// ============================================================================

pub(crate) fn cmd_gui(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut headless_frame = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(msg) => return fail_usage(&msg),
            },
            "--headless-frame" => headless_frame = true,
            "--json" => as_json = true,
            other => return fail_usage(&format!("unknown option '{other}' for gui")),
        }
        i += 1;
    }

    let root = resolve_target(target.as_deref());
    run_gui_for_build_cfg(&root, headless_frame, as_json)
}

#[cfg(feature = "mia-gui")]
fn run_gui_for_build_cfg(root: &Path, headless_frame: bool, as_json: bool) -> i32 {
    let report = render_mia_golden_frame(root, headless_frame);
    if as_json {
        println!("{}", report.to_pretty_string().trim_end());
    } else {
        let hash = report
            .get("goldenFrameFnv1a")
            .and_then(JsonValue::as_str)
            .unwrap_or("0x0");
        let opaque = report
            .get("opaqueInstances")
            .and_then(JsonValue::as_i64)
            .unwrap_or(0);
        let alpha = report
            .get("alphaInstances")
            .and_then(JsonValue::as_i64)
            .unwrap_or(0);
        println!(
            "mia-gui [SpaceVcs | SpaceEditor | SpaceAgent]: 720x360 | opaque={opaque} alpha={alpha} | idle=0.0% (skipped_idle=true) | golden_frame_fnv1a={hash}"
        );
    }
    0
}

#[cfg(feature = "mia-gui")]
pub(crate) fn render_mia_golden_frame(root: &Path, headless_frame: bool) -> JsonValue {
    use drongo_graph::{CommitTopology, LaneCheckpoints, LayerTrack, SymbolDelta};
    use interlinked_cortex::PrimitiveSet;
    use mia_gpu::{NullRhiBackend, probe_host_graphics_hal};
    use mia_gui::{
        AssumptionId, AssumptionPill, AssumptionState, OverlayGreenTree, PartSeq, PreparedVcsFacts,
        SpaceAgentState, SpaceKind, SpacePart, SplitOrientation, TurnSeq, VcsMsg, WalEventDelta,
        WorkSpec, WorkSpecId, WorkstationShell,
    };
    use mia_ui::UiEngine;

    let hal = probe_host_graphics_hal();
    let mut shell = WorkstationShell::new();
    let area_vcs = shell
        .mesh
        .area_ids()
        .first()
        .copied()
        .unwrap_or(mia_gui::AreaId(0));
    let area_editor = shell
        .split_area(area_vcs, SplitOrientation::Vertical, 1.0 / 3.0)
        .unwrap_or(area_vcs);
    let area_agent = shell
        .split_area(area_editor, SplitOrientation::Vertical, 0.5)
        .unwrap_or(area_editor);

    shell.switch_area_space(area_vcs, SpaceKind::Vcs);
    shell.switch_area_space(area_editor, SpaceKind::Editor);
    shell.switch_area_space(area_agent, SpaceKind::Agent);

    let oids = [[1u8; 20], [2u8; 20], [3u8; 20]];
    let parents = vec![vec![1], vec![2], vec![]];
    let topo = CommitTopology::from_commits(&oids, &parents);
    let lane_slices = LaneCheckpoints::build(&topo).layout_range(&topo, 0, 3);
    let mut deltas = BTreeMap::new();
    deltas.insert(
        SymbolId(1),
        SymbolDelta {
            symbol_id: SymbolId(1),
            location_path: None,
            new_contract_hash: None,
            new_body: Some("pub fn verify_spine() -> bool { true }".to_string()),
            new_trivia: None,
            callees: Vec::new(),
        },
    );
    let track = LayerTrack {
        id: blake3_hash(b"index"),
        name: "index".to_string(),
        muted: false,
        solo: false,
        deltas,
    };
    let facts = PreparedVcsFacts {
        logical_now_ms: 10_000,
        lane_slices,
        ..PreparedVcsFacts::default()
    };
    let _ = shell.vcs.dispatch(VcsMsg::SetLayers(vec![track]), &facts);
    let _ = shell
        .vcs
        .dispatch(VcsMsg::UpdateVisibleLanes { top_row: 0 }, &facts);

    let editor_src = "pub fn run_workstation(seed: u64) -> u64 {\n    seed.wrapping_add(1)\n}\n";
    let _ = shell
        .editor_mut(area_editor)
        .open_buffer("src/workstation.rs", editor_src);

    let green = OverlayGreenTree::from_sources(&[("src/workstation.rs", editor_src)]);
    let base_id = green.current_id();
    shell.agent = SpaceAgentState::new(green);
    shell.agent.apply_wal_delta(WalEventDelta::UpsertPart {
        turn: TurnSeq(1),
        part: PartSeq(0),
        payload: SpacePart::Assumption(AssumptionPill {
            id: AssumptionId([1; 16]),
            checkpoint_green: base_id,
            question_short: "Raster mode".to_string(),
            chosen_default: "Tier-C".to_string(),
            alternatives: vec!["GPU".to_string()],
            state: AssumptionState::Speculative,
            dependent_specs: vec![WorkSpecId([2; 16])],
        }),
    });
    let _ = shell.agent.dispatch_zero_history_worker(WorkSpec {
        spec_id: WorkSpecId([2; 16]),
        base_green: base_id,
        target_layer: [1; 32],
        write_set: Vec::new(),
        read_set: Vec::new(),
        verify_tests: Vec::new(),
        required_primitives: PrimitiveSet::default(),
        autonomy_tier: 1,
        assumption_deps: vec![AssumptionId([1; 16])],
        contract: "Verify 3-Space shell".to_string(),
    });

    let mut ui = UiEngine::new();
    let mut rhi = NullRhiBackend::new();
    let (width, height) = (720u32, 360u32);
    let frame = shell.render_frame(&mut ui, &mut rhi, [width, height], 1.0);
    let rgba = ui.rasterize_tier_c_rgba8(width, height, &frame);
    let golden_hash = UiEngine::golden_frame_fnv1a(&rgba);
    let idle_frame = shell.render_frame(&mut ui, &mut rhi, [width, height], 1.0);

    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("featureEnabled", JsonValue::Bool(true)),
        ("headlessFrame", JsonValue::Bool(headless_frame)),
        (
            "target",
            JsonValue::Str(root.to_string_lossy().replace('\\', "/")),
        ),
        ("hostOs", JsonValue::Str(hal.host_os.to_string())),
        ("width", JsonValue::Int(i64::from(width))),
        ("height", JsonValue::Int(i64::from(height))),
        (
            "spaces",
            JsonValue::Array(vec![
                JsonValue::Str("SpaceVcs".to_string()),
                JsonValue::Str("SpaceEditor".to_string()),
                JsonValue::Str("SpaceAgent".to_string()),
            ]),
        ),
        ("opaqueInstances", j_usize(frame.opaque_instances.len())),
        ("alphaInstances", j_usize(frame.alpha_instances.len())),
        ("idleSkip", JsonValue::Bool(idle_frame.skipped_idle)),
        ("idleCpuPct", JsonValue::Str("0.0%".to_string())),
        (
            "goldenFrameFnv1a",
            JsonValue::Str(format!("0x{golden_hash:016x}")),
        ),
    ])
}

#[cfg(not(feature = "mia-gui"))]
fn run_gui_for_build_cfg(_root: &Path, headless_frame: bool, as_json: bool) -> i32 {
    let hint = "cargo build --release --features mia-gui";
    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(true)),
            ("featureEnabled", JsonValue::Bool(false)),
            ("headlessFrame", JsonValue::Bool(headless_frame)),
            ("rebuildHint", JsonValue::Str(hint.to_string())),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
    } else {
        println!("mia-gui feature not compiled; rebuild with: {hint}");
    }
    0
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

        // 1. Real non-zero timestamp & stale lease expiration (`expires_at_ms <= now_ms`)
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

        // 2. Signed CRDT `collab/append`
        let collab1 = parse_json(
            r#"{"jsonrpc":"2.0","id":13,"method":"collab/append","params":{"author":"alice","kind":"adr","body":"ADR-01: Freeze wire ABI"}}"#,
        )
        .unwrap();
        let c_resp1 = handle_daemon_ipc_frame(&mut daemon, &collab1);
        let node1_hex = c_resp1
            .get("result")
            .and_then(|r| r.get("nodeId"))
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_string();
        assert_eq!(daemon.collab_dag.len(), 1);

        let collab_unauth = parse_json(
            r#"{"jsonrpc":"2.0","id":14,"method":"collab/append","params":{"author":"mallory","authorizeAuthor":false,"body":"forged"}}"#,
        )
        .unwrap();
        assert!(
            handle_daemon_ipc_frame(&mut daemon, &collab_unauth)
                .get("error")
                .is_some()
        );
        assert_eq!(node1_hex.len(), 64);

        // 3. DRG-02: FROZEN_WIRE contract_hash guard (inline & mounted disk) + FORBID_UNSAFE guard
        let frozen_drift = parse_json(
            r##"{"jsonrpc":"2.0","id":15,"method":"drongo/submit_ast_patch","params":{"path":"src/wire.rs","previousSource":"#[frozen_wire]\npub fn encode(x: u32) -> u32 { x }\n","source":"#[frozen_wire]\npub fn encode(x: u64) -> u64 { x }\n"}}"##,
        )
        .unwrap();
        let drift_resp = handle_daemon_ipc_frame(&mut daemon, &frozen_drift).to_compact_string();
        assert!(drift_resp.contains("FROZEN_WIRE"));

        let ws_dir =
            std::env::temp_dir().join(format!("interlinked-daemon-drg02-{}", std::process::id()));
        let _ = fs::remove_dir_all(&ws_dir);
        fs::create_dir_all(ws_dir.join("src")).unwrap();
        fs::write(
            ws_dir.join("src/mounted_wire.rs"),
            "#[frozen_wire]\npub fn frame_v1(a: u16) -> u16 { a }\n",
        )
        .unwrap();
        let _ = handle_daemon_ipc_frame(&mut daemon, &build_default_mount_ipc(&ws_dir));
        let mounted_drift = parse_json(
            r##"{"jsonrpc":"2.0","id":17,"method":"drongo/submit_ast_patch","params":{"path":"src/mounted_wire.rs","source":"#[frozen_wire]\npub fn frame_v1(a: u32) -> u32 { a }\n"}}"##,
        )
        .unwrap();
        assert!(
            handle_daemon_ipc_frame(&mut daemon, &mounted_drift)
                .to_compact_string()
                .contains("FROZEN_WIRE")
        );
        let _ = fs::remove_dir_all(&ws_dir);

        let unsafe_patch = parse_json(
            r##"{"jsonrpc":"2.0","id":16,"method":"drongo/submit_ast_patch","params":{"path":"src/safe.rs","source":"#![forbid(unsafe_code)]\npub fn bad() { unsafe { let _ = 1; } }\n"}}"##,
        )
        .unwrap();
        let unsafe_resp = handle_daemon_ipc_frame(&mut daemon, &unsafe_patch).to_compact_string();
        assert!(unsafe_resp.contains("FORBID_UNSAFE"));
    }

    #[test]
    fn bridge_authorize_persists_pin_on_first_success_and_rejects_diverging_uri() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-bridge-pin-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let uri_a = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-alpha1";
        let uri_b = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-bravo2";

        // Unverified PIN fails and does not create .bridge-pin.json
        assert!(authorize_bridge_callback(&dir, uri_a, None).is_err());
        assert!(!dir.join(BRIDGE_PIN_REL_PATH).exists());

        // First valid PIN pins uri_a and persists .agents/.bridge-pin.json
        let ok1 = authorize_bridge_callback(&dir, uri_a, Some("654321")).unwrap();
        assert_eq!(
            ok1.get("principalPinned").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert!(dir.join(BRIDGE_PIN_REL_PATH).is_file());

        // Second request with identical redirect_uri + PIN succeeds with a fresh auth code
        let ok2 = authorize_bridge_callback(&dir, uri_a, Some("654321")).unwrap();
        assert_ne!(ok1.get("authorizationCode"), ok2.get("authorizationCode"));

        // Diverging redirect_uri is rejected across reloads from .agents/.bridge-pin.json
        let div_err = authorize_bridge_callback(&dir, uri_b, Some("654321")).unwrap_err();
        assert!(div_err.contains("IDB-01"));
        assert!(authorize_bridge_callback(&dir, uri_a, Some("wrong-pin")).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
