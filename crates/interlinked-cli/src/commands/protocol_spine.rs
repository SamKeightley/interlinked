#![forbid(unsafe_code)]
//! Protocol Spine: `lsp` Language Server + unified re-exports (`acp-proxy`, `daemon`, `bridge`, `gui`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use drongo_syntax::{ParsedFile, SymbolNode, parse_source};
use interlinked_core::hotspot_scanner::{lexical_branch_density, score_hotspot};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::util::{canonicalize_confined, resolve_git_common_dir};
use interlinked_cortex::{
    CortexSnapshot, FactKind, RelationalSecuritySummary, RepoKnowledgeGraph, SecSeverity,
    analyze_live_edit, path_hash64, summarize_symbol_security, verify_call_cone_scrutiny,
};

pub(crate) use super::acp_proxy::cmd_acp_proxy;
pub(crate) use super::gui_cmd::cmd_gui;
pub(crate) use super::protocol_ops::{cmd_bridge, cmd_daemon};
use super::{fail_usage, next_flag_val, resolve_target};

const MAX_LSP_FRAME_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn j_obj<const N: usize>(entries: [(&str, JsonValue); N]) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

pub(super) fn j_usize(n: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

pub(super) fn jsonrpc_result(id: Option<JsonValue>, result: JsonValue) -> JsonValue {
    j_obj([
        ("jsonrpc", JsonValue::Str("2.0".to_string())),
        ("id", id.unwrap_or(JsonValue::Null)),
        ("result", result),
    ])
}

pub(super) fn jsonrpc_error(id: Option<JsonValue>, code: i64, message: &str) -> JsonValue {
    let err = j_obj([
        ("code", JsonValue::Int(code)),
        ("message", JsonValue::Str(message.to_string())),
    ]);
    j_obj([
        ("jsonrpc", JsonValue::Str("2.0".to_string())),
        ("id", id.unwrap_or(JsonValue::Null)),
        ("error", err),
    ])
}

pub(super) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

pub(crate) struct LspDocEntry {
    pub(crate) rel_path: String,
    pub(crate) text: String,
    pub(crate) parsed: ParsedFile,
}

pub(crate) struct LspServerState {
    pub(crate) root: PathBuf,
    pub(crate) open_docs: BTreeMap<String, LspDocEntry>,
    pub(crate) shutdown_requested: bool,
    pub(crate) should_exit: bool,
}

impl LspServerState {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self {
            root,
            open_docs: BTreeMap::new(),
            shutdown_requested: false,
            should_exit: false,
        }
    }
}

pub(crate) fn cmd_lsp(args: &[String]) -> i32 {
    let mut target: Option<String> = None;
    let mut once = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => match next_flag_val(args, &mut i, "--target") {
                Ok(v) => target = Some(v.to_string()),
                Err(msg) => return fail_usage(&msg),
            },
            "--once" => once = true,
            other => return fail_usage(&format!("unknown option '{other}' for lsp")),
        }
        i += 1;
    }

    let mut state = LspServerState::new(resolve_target(target.as_deref()));
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    while !state.should_exit {
        let Some(frame) = read_lsp_frame(&mut reader) else {
            break;
        };
        let outbound = match parse_json(&frame) {
            Ok(msg) => handle_lsp_message(&mut state, &msg),
            Err(err) => vec![jsonrpc_error(None, -32700, &err.to_string())],
        };
        for resp in outbound {
            if write_lsp_frame(&mut writer, &resp).is_err() {
                return 1;
            }
        }
        if once {
            break;
        }
    }
    if state.should_exit && !state.shutdown_requested {
        1
    } else {
        0
    }
}

fn read_lsp_frame<R: BufRead>(reader: &mut R) -> Option<String> {
    let mut content_len: Option<usize> = None;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 {
            return None;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = val.trim().parse::<usize>().ok();
        }
    }
    let len = content_len.filter(|&l| l <= MAX_LSP_FRAME_BYTES)?;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

fn write_lsp_frame<W: Write>(writer: &mut W, payload: &JsonValue) -> io::Result<()> {
    let body = payload.to_compact_string();
    write!(writer, "Content-Length: {}\r\n\r\n{body}", body.len())?;
    writer.flush()
}

/// Pure, side-effect-free JSON-RPC 2.0 LSP message handler.
pub(crate) fn handle_lsp_message(state: &mut LspServerState, msg: &JsonValue) -> Vec<JsonValue> {
    let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("");
    let id = msg.get("id").cloned();
    let params = msg.get("params");

    match method {
        "initialize" => vec![jsonrpc_result(id, build_lsp_init_result())],
        "initialized" => Vec::new(),
        "shutdown" => {
            state.shutdown_requested = true;
            vec![jsonrpc_result(id, JsonValue::Null)]
        }
        "exit" => {
            state.should_exit = true;
            Vec::new()
        }
        "textDocument/didOpen" => handle_lsp_did_open(state, params),
        "textDocument/didChange" => handle_lsp_did_change(state, params),
        "textDocument/didSave" => handle_lsp_did_save(state, params),
        "textDocument/hover" => vec![jsonrpc_result(id, handle_lsp_hover(state, params))],
        _ => match id {
            Some(req_id) => vec![jsonrpc_error(Some(req_id), -32601, "Method not found")],
            None => Vec::new(),
        },
    }
}

fn build_lsp_init_result() -> JsonValue {
    let save_opts = j_obj([("includeText", JsonValue::Bool(true))]);
    let sync = j_obj([
        ("openClose", JsonValue::Bool(true)),
        ("change", JsonValue::Int(1)),
        ("save", save_opts),
    ]);
    let caps = j_obj([
        ("textDocumentSync", sync),
        ("hoverProvider", JsonValue::Bool(true)),
    ]);
    let info = j_obj([
        ("name", JsonValue::Str("interlinked-lsp".to_string())),
        (
            "version",
            JsonValue::Str(interlinked_core::VERSION.to_string()),
        ),
    ]);
    j_obj([("capabilities", caps), ("serverInfo", info)])
}

fn handle_lsp_did_open(state: &mut LspServerState, params: Option<&JsonValue>) -> Vec<JsonValue> {
    let Some(td) = params.and_then(|p| p.get("textDocument")) else {
        return Vec::new();
    };
    let uri = td.get("uri").and_then(JsonValue::as_str).unwrap_or("");
    let text = td.get("text").and_then(JsonValue::as_str).unwrap_or("");
    update_doc_and_publish(state, uri, text, false)
}

fn handle_lsp_did_change(state: &mut LspServerState, params: Option<&JsonValue>) -> Vec<JsonValue> {
    let Some(p) = params else {
        return Vec::new();
    };
    let uri = p
        .get("textDocument")
        .and_then(|t| t.get("uri"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let latest_text = p
        .get("contentChanges")
        .and_then(JsonValue::as_array)
        .and_then(|arr| arr.last())
        .and_then(|c| c.get("text"))
        .and_then(JsonValue::as_str);
    let Some(text) = latest_text else {
        return Vec::new();
    };
    update_doc_and_publish(state, uri, text, false)
}

fn handle_lsp_did_save(state: &mut LspServerState, params: Option<&JsonValue>) -> Vec<JsonValue> {
    let Some(p) = params else {
        return Vec::new();
    };
    let uri = p
        .get("textDocument")
        .and_then(|t| t.get("uri"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let text = p
        .get("text")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .or_else(|| state.open_docs.get(uri).map(|d| d.text.clone()))
        .unwrap_or_default();
    update_doc_and_publish(state, uri, &text, true)
}

fn update_doc_and_publish(
    state: &mut LspServerState,
    uri: &str,
    text: &str,
    include_horizon2: bool,
) -> Vec<JsonValue> {
    if uri.is_empty() {
        return Vec::new();
    }
    let rel_path = uri_to_rel_path(uri, &state.root);
    let parsed = parse_source(&rel_path, text);
    let mut diags: Vec<JsonValue> = analyze_live_edit(&rel_path, text)
        .into_iter()
        .map(|d| {
            let sev = match d.severity {
                SecSeverity::Critical | SecSeverity::High => 1,
                SecSeverity::Medium => 2,
            };
            make_lsp_diagnostic(d.line.saturating_sub(1), sev, &d.rule_id, &d.message)
        })
        .collect();

    if include_horizon2 {
        append_horizon2_diagnostics(text, &parsed, &mut diags);
    }

    state.open_docs.insert(
        uri.to_string(),
        LspDocEntry {
            rel_path,
            text: text.to_string(),
            parsed,
        },
    );

    let notif_params = j_obj([
        ("uri", JsonValue::Str(uri.to_string())),
        ("diagnostics", JsonValue::Array(diags)),
    ]);
    vec![j_obj([
        ("jsonrpc", JsonValue::Str("2.0".to_string())),
        (
            "method",
            JsonValue::Str("textDocument/publishDiagnostics".to_string()),
        ),
        ("params", notif_params),
    ])]
}

fn append_horizon2_diagnostics(text: &str, parsed: &ParsedFile, out: &mut Vec<JsonValue>) {
    let summaries: Vec<(&SymbolNode, RelationalSecuritySummary)> = parsed
        .symbols
        .iter()
        .map(|sym| (sym, summarize_symbol_security(sym)))
        .collect();

    for (caller_node, caller_sum) in &summaries {
        let callees: Vec<(&RelationalSecuritySummary, [u8; 32])> = caller_node
            .callees
            .iter()
            .filter_map(|cname| {
                summaries
                    .iter()
                    .find(|(n, _)| &n.name == cname)
                    .map(|(n, s)| (s, n.contract_hash))
            })
            .collect();
        let scrutiny = verify_call_cone_scrutiny(caller_sum, &caller_node.body_hash, &callees);
        let line0 = byte_offset_to_line(text, caller_node.byte_range.0);
        for v in scrutiny.violations {
            let code = format!("H2:{}", v.primitive);
            out.push(make_lsp_diagnostic(line0, 2, &code, &v.message));
        }
    }
}

fn make_lsp_diagnostic(line0: usize, severity: i64, code: &str, message: &str) -> JsonValue {
    let ln = i64::try_from(line0).unwrap_or(0);
    let range = j_obj([
        (
            "start",
            j_obj([
                ("line", JsonValue::Int(ln)),
                ("character", JsonValue::Int(0)),
            ]),
        ),
        (
            "end",
            j_obj([
                ("line", JsonValue::Int(ln)),
                ("character", JsonValue::Int(80)),
            ]),
        ),
    ]);
    j_obj([
        ("range", range),
        ("severity", JsonValue::Int(severity)),
        ("code", JsonValue::Str(code.to_string())),
        ("source", JsonValue::Str("interlinked-cortex".to_string())),
        ("message", JsonValue::Str(message.to_string())),
    ])
}

fn handle_lsp_hover(state: &LspServerState, params: Option<&JsonValue>) -> JsonValue {
    let Some(p) = params else {
        return JsonValue::Null;
    };
    let uri = p
        .get("textDocument")
        .and_then(|t| t.get("uri"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let line0 = p
        .get("position")
        .and_then(|pos| pos.get("line"))
        .and_then(JsonValue::as_i64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);

    let fallback;
    let doc = if let Some(existing) = state.open_docs.get(uri) {
        existing
    } else if let Some(loaded) = load_doc_from_disk(&state.root, uri) {
        fallback = loaded;
        &fallback
    } else {
        return JsonValue::Null;
    };

    let Some(sym) = find_symbol_at_line(&doc.text, &doc.parsed, line0) else {
        return JsonValue::Null;
    };
    build_symbol_hover_json(&state.root, &doc.rel_path, sym)
}

fn load_doc_from_disk(root: &Path, uri: &str) -> Option<LspDocEntry> {
    let rel = uri_to_rel_path(uri, root);
    let full = canonicalize_confined(root, Path::new(&rel)).ok()?;
    let text = fs::read_to_string(full).ok()?;
    let parsed = parse_source(&rel, &text);
    Some(LspDocEntry {
        rel_path: rel,
        text,
        parsed,
    })
}

fn find_symbol_at_line<'a>(
    text: &str,
    parsed: &'a ParsedFile,
    target_line0: usize,
) -> Option<&'a SymbolNode> {
    for sym in &parsed.symbols {
        let start_line = byte_offset_to_line(text, sym.byte_range.0);
        let end_line = byte_offset_to_line(text, sym.byte_range.1);
        if target_line0 >= start_line && target_line0 <= end_line {
            return Some(sym);
        }
    }
    parsed.symbols.first()
}

fn build_symbol_hover_json(root: &Path, rel_path: &str, sym: &SymbolNode) -> JsonValue {
    let branches = lexical_branch_density(&sym.raw_source);
    let hotspot = score_hotspot(1, 0, branches.max(1));
    let diags = analyze_live_edit(rel_path, &sym.raw_source);
    let prim_list = if diags.is_empty() {
        "0x0300 (clean-baseline)".to_string()
    } else {
        diags
            .iter()
            .map(|d| d.primitive.to_hex_string())
            .collect::<Vec<_>>()
            .join(", ")
    };

    let mut markdown = format!(
        "### `{}` (`SymbolId` `{}`)\n\
         - **ContractHash:** `{}`\n\
         - **BodyHash:** `{}`\n\
         - **Hotspot Score:** `{hotspot:.3}` (branches={branches})\n\
         - **Active Primitives:** `{prim_list}`",
        sym.name,
        sym.id.to_hex(),
        hex_lower(&sym.contract_hash),
        hex_lower(&sym.body_hash),
    );
    append_cortex_hover_context(root, rel_path, sym, &mut markdown);
    append_repo_knowledge_hover_context(root, rel_path, sym, &mut markdown);

    j_obj([(
        "contents",
        j_obj([
            ("kind", JsonValue::Str("markdown".to_string())),
            ("value", JsonValue::Str(markdown)),
        ]),
    )])
}

const LSP_KNOWLEDGE_HOVER_MAX_HITS: usize = 2;
const LSP_KNOWLEDGE_HOVER_MAX_TOKENS: usize = 160;

fn append_repo_knowledge_hover_context(
    root: &Path,
    rel_path: &str,
    sym: &SymbolNode,
    markdown: &mut String,
) {
    let knowledge_path = root.join(".agents").join("repo_knowledge.json");
    if !knowledge_path.is_file() {
        return;
    }
    let Ok(raw) = fs::read_to_string(&knowledge_path) else {
        return;
    };
    let Ok(val) = parse_json(&raw) else {
        return;
    };
    let Ok(graph) = RepoKnowledgeGraph::from_json(&val) else {
        return;
    };

    let query = format!("{rel_path} {}", sym.name);
    let hits = graph.query_hybrid(
        &query,
        LSP_KNOWLEDGE_HOVER_MAX_HITS,
        LSP_KNOWLEDGE_HOVER_MAX_TOKENS,
    );
    if hits.is_empty() {
        return;
    }

    markdown.push_str("\n- **Repo Knowledge:**");
    for hit in hits {
        markdown.push_str(&format!(
            "\n  - `[{}]` `{}`: {}",
            hit.kind.as_str(),
            hit.subject_path,
            hit.summary
        ));
    }
}

fn append_cortex_hover_context(
    root: &Path,
    rel_path: &str,
    sym: &SymbolNode,
    markdown: &mut String,
) {
    let cortex_path = resolve_git_common_dir(root)
        .map(|d| d.join("interlinked").join("cortex.bin"))
        .unwrap_or_else(|| root.join(".agents").join("cortex.bin"));
    let Ok(snapshot) = CortexSnapshot::load_from_path(&cortex_path) else {
        return;
    };

    let mut shadows = snapshot
        .shadows
        .iter()
        .filter(|(_, cap)| cap.symbol_id == sym.id)
        .take(2)
        .peekable();
    if shadows.peek().is_some() {
        markdown.push_str("\n- **Cortex Memory:**");
        for (kind, cap) in shadows {
            let tag = match kind {
                FactKind::Invariant => "Invariant",
                FactKind::DeadEnd => "DeadEnd",
                FactKind::PerfBaseline => "PerfBaseline",
                FactKind::ContractDrift => "ContractDrift",
                FactKind::ValidatedPattern => "ValidatedPattern",
            };
            markdown.push_str(&format!("\n  - `[{tag}]` {}", cap.note));
        }
    }

    let src_hash = path_hash64(rel_path);
    let twin_count = snapshot
        .connascence
        .iter()
        .filter(|edge| edge.src_hash == src_hash)
        .count();
    if twin_count > 0 {
        markdown.push_str(&format!(
            "\n- **Co-Change Twins:** `{twin_count}` tracked neighbor(s) (epoch={})",
            snapshot.commit_epoch
        ));
    }
}

fn byte_offset_to_line(text: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(text.len());
    text.as_bytes()[..clamped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
}

fn uri_to_rel_path(uri: &str, root: &Path) -> String {
    let stripped = uri
        .strip_prefix("file:///")
        .or_else(|| uri.strip_prefix("file://"))
        .unwrap_or(uri);
    let slash_norm = stripped.replace('\\', "/");
    let root_norm = root.to_string_lossy().replace('\\', "/");
    let root_trimmed = root_norm.trim_start_matches('/').trim_end_matches('/');
    if !root_trimmed.is_empty()
        && let Some(after) = slash_norm
            .trim_start_matches('/')
            .strip_prefix(root_trimmed)
    {
        let rel = after.trim_start_matches('/');
        if !rel.is_empty() {
            return rel.to_string();
        }
    }
    slash_norm.trim_start_matches('/').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsp_handles_lifecycle_live_sec_diagnostics_and_symbol_hover() {
        let mut state = LspServerState::new(PathBuf::from("."));

        let init =
            parse_json(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#).unwrap();
        let init_out = handle_lsp_message(&mut state, &init);
        assert_eq!(init_out.len(), 1);
        assert!(init_out[0].to_compact_string().contains("hoverProvider"));

        let open = parse_json(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///src/auth.rs","text":"pub fn bad() {\n    let _k = RsaPrivateKey::new(&mut rng, 2048);\n}\n"}}}"#,
        )
        .unwrap();
        let open_out = handle_lsp_message(&mut state, &open);
        assert_eq!(open_out.len(), 1);
        assert!(
            open_out[0]
                .to_compact_string()
                .contains("pqc-classical-only-keygen")
        );

        let hover = parse_json(
            r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///src/auth.rs"},"position":{"line":0,"character":7}}}"#,
        )
        .unwrap();
        let hover_str = handle_lsp_message(&mut state, &hover)[0].to_compact_string();
        assert!(hover_str.contains("ContractHash"));
        assert!(hover_str.contains("BodyHash"));
        assert!(hover_str.contains("Hotspot Score"));

        let save = parse_json(
            r#"{"jsonrpc":"2.0","method":"textDocument/didSave","params":{"textDocument":{"uri":"file:///src/auth.rs"}}}"#,
        )
        .unwrap();
        assert_eq!(handle_lsp_message(&mut state, &save).len(), 1);

        let shut = parse_json(r#"{"jsonrpc":"2.0","id":3,"method":"shutdown"}"#).unwrap();
        let _ = handle_lsp_message(&mut state, &shut);
        assert!(state.shutdown_requested);
        let exit = parse_json(r#"{"jsonrpc":"2.0","method":"exit"}"#).unwrap();
        let _ = handle_lsp_message(&mut state, &exit);
        assert!(state.should_exit);
    }

    #[test]
    fn lsp_hover_surfaces_cortex_shadow_capsules() {
        let dir = std::env::temp_dir().join(format!(
            "interlinked-lsp-cortex-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".agents")).unwrap();

        let src = "pub fn verify_token(tok: &str) -> bool {\n    !tok.is_empty()\n}\n";
        let parsed = parse_source("src/auth.rs", src);
        let sym = &parsed.symbols[0];

        let mut snap = CortexSnapshot::new([0x11u8; 32], 7);
        snap.shadows.push((
            FactKind::DeadEnd,
            drongo_graph::ShadowCapsule {
                symbol_id: sym.id,
                contract_hash: sym.contract_hash,
                bad_body_hash: sym.body_hash,
                green_root: [0x22u8; 32],
                unix_ms: 1_700_000_000_000,
                note: "Avoid non-constant-time token compare".to_string(),
            },
        ));
        snap.save_to_path(&dir.join(".agents/cortex.bin")).unwrap();

        let mut state = LspServerState::new(dir.clone());
        let open = parse_json(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///src/auth.rs","text":"{}"}}}}}}"#,
            src.replace('\n', "\\n")
        ))
        .unwrap();
        let _ = handle_lsp_message(&mut state, &open);

        let hover = parse_json(
            r#"{"jsonrpc":"2.0","id":9,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///src/auth.rs"},"position":{"line":0,"character":7}}}"#,
        )
        .unwrap();
        let out = handle_lsp_message(&mut state, &hover)[0].to_compact_string();
        assert!(out.contains("Cortex Memory"));
        assert!(out.contains("Avoid non-constant-time token compare"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lsp_hover_appends_repo_knowledge_when_present_and_skips_when_absent() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!(
            "interlinked-lsp-knowledge-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".agents")).map_err(|e| e.to_string())?;

        let src = "pub fn verify_session_token(tok: &str) -> bool {\n    !tok.is_empty()\n}\n";
        let open = parse_json(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///src/auth.rs","text":"{}"}}}}}}"#,
            src.replace('\n', "\\n")
        ))
        .map_err(|e| e.to_string())?;
        let hover = parse_json(
            r#"{"jsonrpc":"2.0","id":11,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///src/auth.rs"},"position":{"line":0,"character":7}}}"#,
        )
        .map_err(|e| e.to_string())?;

        // 1. Without .agents/repo_knowledge.json: clean hover, zero writes, no knowledge section.
        let mut state = LspServerState::new(dir.clone());
        let _ = handle_lsp_message(&mut state, &open);
        let before = handle_lsp_message(&mut state, &hover)[0].to_compact_string();
        assert!(!before.contains("Repo Knowledge"));
        assert!(!dir.join(".agents/repo_knowledge.json").exists());

        // 2. With .agents/repo_knowledge.json: top-2 active facts bounded to <= 160 tokens appear.
        let mut graph = RepoKnowledgeGraph::new();
        graph.ingest_fact(
            interlinked_cortex::DistilledFactKind::BugRootCause,
            "src/auth.rs",
            [0x11; 32],
            1,
            "verify_session_token must reject empty bearer tokens",
        );
        graph.ingest_fact(
            interlinked_cortex::DistilledFactKind::ConversationLesson,
            "src/auth.rs",
            [0x11; 32],
            1,
            "Keep verify_session_token constant-time on HMAC compare",
        );
        graph.ingest_fact(
            interlinked_cortex::DistilledFactKind::HotFilePattern,
            "src/auth.rs",
            [0x11; 32],
            1,
            "Third lower-ranked note should be capped by top-2 limit",
        );
        let knowledge_path = dir.join(".agents/repo_knowledge.json");
        let serialized = graph.to_json().to_pretty_string();
        fs::write(&knowledge_path, &serialized).map_err(|e| e.to_string())?;

        let after_resp = &handle_lsp_message(&mut state, &hover)[0];
        let md = after_resp
            .get("result")
            .and_then(|r| r.get("contents"))
            .and_then(|c| c.get("value"))
            .and_then(JsonValue::as_str)
            .ok_or("missing hover markdown value")?;
        assert!(md.contains("Repo Knowledge"));
        let knowledge_section = md
            .split("- **Repo Knowledge:**")
            .nth(1)
            .ok_or("missing Repo Knowledge section")?;
        let bullet_count = knowledge_section
            .lines()
            .filter(|l| l.trim_start().starts_with("- `["))
            .count();
        assert_eq!(bullet_count, 2);
        // Verify hover remained strictly read-only on disk.
        let disk_after = fs::read_to_string(&knowledge_path).map_err(|e| e.to_string())?;
        assert_eq!(disk_after, serialized);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
