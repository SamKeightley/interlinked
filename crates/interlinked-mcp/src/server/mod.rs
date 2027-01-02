//! Read-only MCP JSON-RPC 2.0 server supporting stdio (`Content-Length` + NDJSON)
//! and stateless cloud-agent queries (`2025-06-18` / `2025-03-26` / `2024-11-05`).
//!
//! Exposes 19 ambient + 7 deferred deterministic tools, curated `interlinked://` resources, and
//! 4 high-signal workflow prompts backed by the compiled-in/live `Registry`.

mod diff_oracle;
mod framing;
mod knowledge;
mod plan_tool;
mod progressive;
mod prompts;
mod provision;
mod resources;
mod tools;

pub use progressive::{
    EVIDENCE_URI_PREFIX, EvidenceSpillStore, MAX_INLINE_MCP_RESPONSE_BYTES, ProgressiveGateway,
    SpillOutcome, ToolsetId,
};

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::registry::Registry;

pub(crate) use framing::{
    DEFAULT_MCP_PROTOCOL_VERSION, negotiate_protocol_version, rpc_error_value,
};

use framing::{read_next_frame, rpc_error, rpc_ok, write_frame};
use progressive::{
    GatewayToolDispatch, dispatch_meta_tool, handle_evidence_read, is_evidence_read_request,
    maybe_spill_rpc_response,
};
use prompts::{build_prompts_list, handle_prompts_get};
use resources::{build_resources_list, handle_resources_read};
use tools::{build_deferred_tools, build_tools_list, handle_tools_call};

/// Dispatches a single MCP JSON-RPC 2.0 request object and returns `Some(response)`
/// for requests or `None` for notifications such as `notifications/initialized`.
pub fn handle_rpc_request(
    req: &JsonValue,
    repo_root: &Path,
    registry: &Registry,
) -> Option<JsonValue> {
    let id = req.get("id").cloned();
    let Some(method) = req.get("method").and_then(JsonValue::as_str) else {
        if req.get("result").is_some() || req.get("error").is_some() {
            return None;
        }
        return id.map(|req_id| rpc_error(req_id, -32600, "Invalid Request: missing method"));
    };

    if method == "notifications/initialized"
        || (id.is_none() && method.starts_with("notifications/"))
    {
        return None;
    }

    let req_id = id?;
    let params = req.get("params");

    match method {
        "initialize" => Some(rpc_ok(req_id, build_initialize_result(params))),
        "ping" => Some(rpc_ok(req_id, JsonValue::object())),
        "tools/list" => Some(rpc_ok(req_id, resolve_tools_list(params))),
        "tools/call" => Some(handle_tools_call(req_id, params, repo_root, registry)),
        "resources/list" => Some(rpc_ok(req_id, build_resources_list(registry))),
        "resources/read" => Some(handle_resources_read(req_id, params, registry)),
        "prompts/list" => Some(rpc_ok(req_id, build_prompts_list())),
        "prompts/get" => Some(handle_prompts_get(req_id, params, registry)),
        _ => Some(rpc_error(
            req_id,
            -32601,
            &format!("Method not found: {method}"),
        )),
    }
}

/// Dispatches a single MCP JSON-RPC 2.0 request through the progressive gateway and
/// bounded 80 KiB evidence spill store, falling back to `handle_rpc_request` for
/// standard requests.
pub fn handle_rpc_request_with_gateway(
    req: &JsonValue,
    repo_root: &Path,
    registry: &Registry,
    gateway: &mut ProgressiveGateway,
    spill_store: &mut EvidenceSpillStore,
) -> Option<JsonValue> {
    let id = req.get("id").cloned();
    let Some(method) = req.get("method").and_then(JsonValue::as_str) else {
        return handle_rpc_request(req, repo_root, registry);
    };

    if method == "notifications/initialized"
        || (id.is_none() && method.starts_with("notifications/"))
    {
        return None;
    }

    let req_id = id?;
    let params = req.get("params");

    match method {
        "tools/list" => Some(rpc_ok(req_id, resolve_tools_list(params))),
        "tools/call" => Some(dispatch_gateway_tools_call(
            req_id,
            params,
            repo_root,
            registry,
            gateway,
            spill_store,
        )),
        "resources/read" if is_evidence_read_request(params) => {
            Some(handle_evidence_read(req_id, params, spill_store))
        }
        _ => handle_rpc_request(req, repo_root, registry),
    }
}

fn resolve_tools_list(params: Option<&JsonValue>) -> JsonValue {
    let compact = params
        .and_then(|p| p.get("compact"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    if compact {
        ProgressiveGateway::build_compact_tools_list()
    } else {
        build_tools_list()
    }
}

pub(super) fn build_full_tool_catalog() -> JsonValue {
    let mut all = build_tools_list()
        .get("tools")
        .and_then(JsonValue::as_array)
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    all.extend(build_deferred_tools());
    let mut result = BTreeMap::new();
    result.insert("tools".to_string(), JsonValue::Array(all));
    JsonValue::Object(result)
}

fn dispatch_gateway_tools_call(
    req_id: JsonValue,
    params: Option<&JsonValue>,
    repo_root: &Path,
    registry: &Registry,
    gateway: &mut ProgressiveGateway,
    spill_store: &mut EvidenceSpillStore,
) -> JsonValue {
    let full_catalog = build_full_tool_catalog();
    match dispatch_meta_tool(&req_id, params, &full_catalog, gateway) {
        GatewayToolDispatch::Handled(resp) => resp,
        GatewayToolDispatch::Forward {
            inner_name,
            inner_params,
        } => {
            let resp = handle_tools_call(req_id, Some(&inner_params), repo_root, registry);
            maybe_spill_rpc_response(resp, &inner_name, spill_store)
        }
        GatewayToolDispatch::Passthrough(tool_name) => {
            let resp = handle_tools_call(req_id, params, repo_root, registry);
            maybe_spill_rpc_response(resp, &tool_name, spill_store)
        }
    }
}

/// Runs the MCP server loop over standard input and standard output, transparently
/// supporting both `Content-Length: N\r\n\r\n<body>` and NDJSON line framing.
pub fn serve_stdio(repo_root: &Path, registry: &Registry) -> Result<(), CoreError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve_io(
        BufReader::new(stdin.lock()),
        stdout.lock(),
        repo_root,
        registry,
    )
}

/// Runs the MCP server loop over stdio in compact progressive-gateway mode (4-tool
/// meta-catalog + dynamic toolsets + 80 KiB `interlinked://evidence/` spill store).
pub fn serve_stdio_compact(repo_root: &Path, registry: &Registry) -> Result<(), CoreError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve_io_compact(
        BufReader::new(stdin.lock()),
        stdout.lock(),
        repo_root,
        registry,
    )
}

/// Runs the compact progressive-gateway MCP loop over arbitrary reader/writer streams.
pub fn serve_io_compact<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    repo_root: &Path,
    registry: &Registry,
) -> Result<(), CoreError> {
    let mut gateway = ProgressiveGateway::new();
    let mut spill_store = EvidenceSpillStore::new();
    while let Some((framing, payload)) = read_next_frame(&mut reader)? {
        let response = match parse_json(&payload) {
            Ok(mut req) => {
                if req.get("method").and_then(JsonValue::as_str) == Some("tools/list")
                    && let Some(obj) = req.as_object_mut()
                {
                    let params = obj
                        .entry("params".to_string())
                        .or_insert_with(JsonValue::object);
                    if let Some(p_obj) = params.as_object_mut() {
                        p_obj
                            .entry("compact".to_string())
                            .or_insert(JsonValue::Bool(true));
                    }
                }
                handle_rpc_request_with_gateway(
                    &req,
                    repo_root,
                    registry,
                    &mut gateway,
                    &mut spill_store,
                )
            }
            Err(err) => Some(rpc_error(
                JsonValue::Null,
                -32700,
                &format!("Parse error: {err}"),
            )),
        };

        if let Some(resp) = response {
            write_frame(&mut writer, framing, &resp)?;
        }
    }
    Ok(())
}

/// Runs the MCP server loop over arbitrary buffered reader/writer streams.
pub fn serve_io<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    repo_root: &Path,
    registry: &Registry,
) -> Result<(), CoreError> {
    while let Some((framing, payload)) = read_next_frame(&mut reader)? {
        let response = match parse_json(&payload) {
            Ok(req) => handle_rpc_request(&req, repo_root, registry),
            Err(err) => Some(rpc_error(
                JsonValue::Null,
                -32700,
                &format!("Parse error: {err}"),
            )),
        };

        if let Some(resp) = response {
            write_frame(&mut writer, framing, &resp)?;
        }
    }
    Ok(())
}

fn build_initialize_result(params: Option<&JsonValue>) -> JsonValue {
    let requested = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(JsonValue::as_str);
    let negotiated = negotiate_protocol_version(requested);

    let mut tools_cap = BTreeMap::new();
    tools_cap.insert("listChanged".to_string(), JsonValue::Bool(false));

    let mut resources_cap = BTreeMap::new();
    resources_cap.insert("subscribe".to_string(), JsonValue::Bool(false));
    resources_cap.insert("listChanged".to_string(), JsonValue::Bool(false));

    let mut prompts_cap = BTreeMap::new();
    prompts_cap.insert("listChanged".to_string(), JsonValue::Bool(false));

    let mut caps = BTreeMap::new();
    caps.insert("tools".to_string(), JsonValue::Object(tools_cap));
    caps.insert("resources".to_string(), JsonValue::Object(resources_cap));
    caps.insert("prompts".to_string(), JsonValue::Object(prompts_cap));

    let mut server_info = BTreeMap::new();
    server_info.insert(
        "name".to_string(),
        JsonValue::Str("interlinked".to_string()),
    );
    server_info.insert(
        "version".to_string(),
        JsonValue::Str(interlinked_core::VERSION.to_string()),
    );

    let mut result = BTreeMap::new();
    result.insert(
        "protocolVersion".to_string(),
        JsonValue::Str(negotiated.to_string()),
    );
    result.insert("capabilities".to_string(), JsonValue::Object(caps));
    result.insert("serverInfo".to_string(), JsonValue::Object(server_info));
    JsonValue::Object(result)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use interlinked_core::config::RepoConfig;
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-mcp-server-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn test_registry() -> Registry {
        Registry::with_live_root(PathBuf::from("/nonexistent-interlinked-mcp-test-registry"))
    }

    fn make_call(id: i64, name: &str, args: JsonValue) -> JsonValue {
        let mut params = BTreeMap::new();
        params.insert("name".to_string(), JsonValue::Str(name.to_string()));
        params.insert("arguments".to_string(), args);

        let mut req = BTreeMap::new();
        req.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
        req.insert("id".to_string(), JsonValue::Int(id));
        req.insert(
            "method".to_string(),
            JsonValue::Str("tools/call".to_string()),
        );
        req.insert("params".to_string(), JsonValue::Object(params));
        JsonValue::Object(req)
    }

    fn call_structured(dir: &Path, reg: &Registry, name: &str, args_json: &str) -> JsonValue {
        let args = parse_json(args_json).unwrap();
        let resp = handle_rpc_request(&make_call(1, name, args), dir, reg).unwrap();
        assert_eq!(
            resp.get("result").unwrap().get("isError"),
            Some(&JsonValue::Bool(false))
        );
        resp.get("result")
            .unwrap()
            .get("structuredContent")
            .unwrap()
            .clone()
    }

    fn seed_demo_repo(root: &Path) {
        RepoConfig {
            packs: vec!["rust".to_string()],
            ..RepoConfig::default()
        }
        .save(root)
        .unwrap();
        fs::write(root.join("AGENTS.md"), "# Demo\n").unwrap();
        fs::write(root.join(".gitattributes"), "* text=auto eol=lf\n").unwrap();
        fs::create_dir_all(root.join(".agents/skills/orient-codebase")).unwrap();
        fs::write(root.join(".agents/INDEX.md"), "# Index\n").unwrap();
        fs::write(
            root.join(".agents/skills/orient-codebase/SKILL.md"),
            "---\nname: orient-codebase\ndescription: Orient.\n---\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/core.rs"), "pub fn compute_hash() {}\n").unwrap();
        fs::write(
            root.join("src/app.rs"),
            "pub fn run() { compute_hash(); }\n",
        )
        .unwrap();
    }

    #[test]
    fn handles_initialize_protocol_negotiation_notification_and_tools_list() {
        let dir = TempDir::new("init");
        let reg = test_registry();

        let init_req =
            parse_json(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#).unwrap();
        let init_resp = handle_rpc_request(&init_req, dir.path(), &reg).unwrap();
        assert_eq!(
            init_resp
                .get("result")
                .and_then(|r| r.get("protocolVersion"))
                .and_then(JsonValue::as_str),
            Some("2024-11-05")
        );

        for (sent, expected) in [
            ("2025-06-18", "2025-06-18"),
            ("2025-03-26", "2025-03-26"),
            ("2026-01-15", "2025-06-18"),
        ] {
            assert_eq!(negotiate_protocol_version(Some(sent)), expected);
        }

        let notif =
            parse_json(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).unwrap();
        assert!(handle_rpc_request(&notif, dir.path(), &reg).is_none());

        let list_req = parse_json(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap();
        let list_resp = handle_rpc_request(&list_req, dir.path(), &reg).unwrap();
        assert_eq!(
            list_resp
                .get("result")
                .and_then(|r| r.get("tools"))
                .and_then(JsonValue::as_array)
                .unwrap()
                .len(),
            19
        );
        let (catalog_tokens, max_desc_tokens) = tools::measure_tool_catalog_bpe_tokens();
        assert!(max_desc_tokens <= 180);
        assert!(catalog_tokens <= 3_000);
    }

    #[test]
    fn dispatches_repo_health_map_impact_and_autonomy_tools() {
        let dir = TempDir::new("tools-a");
        let reg = test_registry();
        seed_demo_repo(dir.path());

        let st = call_structured(dir.path(), &reg, "interlinked_status", "{}");
        assert_eq!(st.get("configured"), Some(&JsonValue::Bool(true)));

        let ver = call_structured(dir.path(), &reg, "interlinked_verify", "{}");
        assert_eq!(ver.get("ok"), Some(&JsonValue::Bool(true)));

        let doc = call_structured(dir.path(), &reg, "interlinked_doctor", "{}");
        assert_eq!(doc.get("grade"), Some(&JsonValue::Str("A".to_string())));

        let mp = call_structured(dir.path(), &reg, "interlinked_map", r#"{"max_files":5}"#);
        assert_eq!(mp.get("count"), Some(&JsonValue::Int(2)));

        let imp = call_structured(
            dir.path(),
            &reg,
            "interlinked_impact",
            r#"{"files":["src/core.rs"]}"#,
        );
        assert_eq!(
            imp.get("dependents").unwrap().as_array().unwrap(),
            &[JsonValue::Str("src/app.rs".to_string())]
        );

        let sim = call_structured(
            dir.path(),
            &reg,
            "interlinked_autonomy_simulate",
            r#"{"command":"cargo test"}"#,
        );
        assert_eq!(
            sim.get("decision"),
            Some(&JsonValue::Str("allow".to_string()))
        );
    }

    #[test]
    fn dispatches_registry_receipt_distill_matrix_scan_and_catalog_tools() {
        let dir = TempDir::new("tools-b");
        let reg = test_registry();
        seed_demo_repo(dir.path());

        let rule = call_structured(
            dir.path(),
            &reg,
            "interlinked_get_rule",
            r#"{"pack":"rust"}"#,
        );
        assert!(!rule.get("files").unwrap().as_array().unwrap().is_empty());

        let packs = call_structured(dir.path(), &reg, "interlinked_list_packs", "{}");
        assert_eq!(packs.get("jitCards").unwrap().as_array().unwrap().len(), 13);

        let _ = call_structured(dir.path(), &reg, "interlinked_receipt", "{}");
        let _ = call_structured(dir.path(), &reg, "interlinked_distill", "{}");

        let mat = call_structured(
            dir.path(),
            &reg,
            "interlinked_matrix",
            r#"{"parameters":{"os":["linux","windows"],"tls":[true,false]},"strength":2}"#,
        );
        assert_eq!(mat.get("ok"), Some(&JsonValue::Bool(true)));

        let sc_clean = call_structured(dir.path(), &reg, "interlinked_scan_skills", "{}");
        assert_eq!(sc_clean.get("ok"), Some(&JsonValue::Bool(true)));

        let cat = call_structured(dir.path(), &reg, "interlinked_catalog", "{}");
        assert_eq!(cat.get("stackCount"), Some(&JsonValue::Int(19)));
        assert_eq!(cat.get("domainCount"), Some(&JsonValue::Int(44)));

        let contract = call_structured(
            dir.path(),
            &reg,
            "interlinked_query_symbol_contract",
            r#"{"path":"src/core.rs","symbol":"compute_hash"}"#,
        );
        assert_eq!(contract.get("symbolCount"), Some(&JsonValue::Int(1)));

        let shard = call_structured(
            dir.path(),
            &reg,
            "interlinked_get_shard",
            r#"{"path":"src/core.rs","symbol":"compute_hash"}"#,
        );
        assert_eq!(
            shard
                .get("shard")
                .and_then(|s| s.get("name"))
                .and_then(JsonValue::as_str),
            Some("compute_hash")
        );

        let trans = call_structured(
            dir.path(),
            &reg,
            "interlinked_transition",
            r#"{"phase":"framing"}"#,
        );
        assert_eq!(
            trans.get("phase"),
            Some(&JsonValue::Str("framing".to_string()))
        );

        let patch_preview = call_structured(
            dir.path(),
            &reg,
            "interlinked_submit_ast_patch",
            r#"{"path":"src/core.rs","target":"compute_hash","replacement":"pub fn compute_hash() { let _ = 1; }","write":false}"#,
        );
        assert_eq!(
            patch_preview.get("bodyChanged"),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(patch_preview.get("written"), Some(&JsonValue::Bool(false)));

        let ochiai = call_structured(
            dir.path(),
            &reg,
            "interlinked_fault_localize",
            r#"{"runs":[{"test_name":"t1","passed":false,"touched_symbols":["src/core.rs::compute_hash"]},{"test_name":"t2","passed":true,"touched_symbols":["src/app.rs::run"]}]}"#,
        );
        assert_eq!(ochiai.get("failedRuns"), Some(&JsonValue::Int(1)));

        let search = call_structured(
            dir.path(),
            &reg,
            "interlinked_tool_search",
            r#"{"query":"select:interlinked_read_file,interlinked_transition"}"#,
        );
        assert_eq!(search.get("matchCount"), Some(&JsonValue::Int(2)));

        let rf = call_structured(
            dir.path(),
            &reg,
            "interlinked_read_file",
            r#"{"path":"src/core.rs"}"#,
        );
        assert_eq!(rf.get("ok"), Some(&JsonValue::Bool(true)));

        let ef = call_structured(
            dir.path(),
            &reg,
            "interlinked_edit_file",
            r#"{"path":"src/core.rs","old_string":"pub fn compute_hash() {}","new_string":"pub fn compute_hash() { let _x = 7; }"}"#,
        );
        assert_eq!(ef.get("written"), Some(&JsonValue::Bool(true)));

        let tr = call_structured(
            dir.path(),
            &reg,
            "interlinked_transition",
            r#"{"to":"diverge","min_candidates":2}"#,
        );
        assert_eq!(tr.get("phase").and_then(JsonValue::as_str), Some("diverge"));
    }

    #[test]
    fn check_diff_detects_secrets_placeholders_and_multifile_hazards() {
        let dir = TempDir::new("check-diff");
        let reg = test_registry();

        let aws_key = concat!("AKIA", "0123456789ABCDEF");
        let gh_pat1 = concat!("ghp_", "1234567890abcdef12345");
        let gh_pat2 = concat!("github_pat_", "11ABCDEF01234567890123");
        let oai_key = concat!("sk-proj-", "1234567890abcdef");
        let ant_key = concat!("sk-ant-", "api03-1234567890");
        let pem_header = concat!("-----BEGIN", " RSA PRIVATE KEY-----");
        let multi_diff = format!(
            "diff --git a/README.md b/README.md\n\
             --- a/README.md\n\
             +++ b/README.md\n\
             @@ -1 +1,8 @@\n\
             +placeholder = {{{{PROJECT_NAME}}}}\n\
             +aws = {aws_key}\n\
             +gh1 = {gh_pat1}\n\
             +gh2 = {gh_pat2}\n\
             +oai = {oai_key}\n\
             +ant = {ant_key}\n\
             +pem = {pem_header}\n\
             diff --git a/scripts/run.py b/scripts/run.py\n\
             --- a/scripts/run.py\n\
             +++ b/scripts/run.py\n\
             @@ -0,0 +1 @@\n\
             +subprocess.run(cmd, shell=True)\n"
        );

        let mut args = BTreeMap::new();
        args.insert("diff".to_string(), JsonValue::Str(multi_diff));
        let resp = handle_rpc_request(
            &make_call(99, "interlinked_check_diff", JsonValue::Object(args)),
            dir.path(),
            &reg,
        )
        .unwrap();
        let sc = resp
            .get("result")
            .unwrap()
            .get("structuredContent")
            .unwrap();
        assert_eq!(sc.get("ok"), Some(&JsonValue::Bool(false)));
        assert_eq!(
            sc.get("unresolvedPlaceholders")
                .unwrap()
                .as_array()
                .unwrap(),
            &[JsonValue::Str("{{PROJECT_NAME}}".to_string())]
        );
        assert_eq!(
            sc.get("secretFindings").unwrap().as_array().unwrap().len(),
            6
        );
        assert!(sc.get("cardCount").and_then(JsonValue::as_i64).unwrap() >= 1);
    }

    #[test]
    fn exposes_curated_resources_and_workflow_prompts() {
        let dir = TempDir::new("res-prompts");
        let reg = test_registry();

        let res_list = handle_rpc_request(
            &parse_json(r#"{"jsonrpc":"2.0","id":1,"method":"resources/list"}"#).unwrap(),
            dir.path(),
            &reg,
        )
        .unwrap();
        assert!(
            res_list
                .get("result")
                .and_then(|r| r.get("resources"))
                .and_then(JsonValue::as_array)
                .unwrap()
                .len()
                >= 50
        );

        for uri in [
            "interlinked://manifest",
            "interlinked://theories/frontier-theories",
            "interlinked://rules/security",
            "interlinked://skills/review-change",
            "interlinked://stacks/rust",
            "interlinked://domains/ai-and-agent-systems",
        ] {
            let req = parse_json(&format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{{"uri":"{uri}"}}}}"#
            ))
            .unwrap();
            assert!(
                handle_rpc_request(&req, dir.path(), &reg)
                    .unwrap()
                    .get("result")
                    .is_some()
            );
        }

        let prompt_get = handle_rpc_request(
            &parse_json(
                r#"{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"interlinked_architect","arguments":{"goal":"Server","stack":"rust","domain":"api-design"}}}"#,
            )
            .unwrap(),
            dir.path(),
            &reg,
        )
        .unwrap();
        assert!(prompt_get.get("result").is_some());
    }

    #[test]
    fn serve_io_framing_and_error_handling_work_cleanly() {
        let dir = TempDir::new("framing");
        let reg = test_registry();

        let body1 = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let body2 = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
        let wire = format!(
            "Content-Length: {}\r\n\r\n{}{}\n",
            body1.len(),
            body1,
            body2
        );

        let mut out = Vec::new();
        serve_io(Cursor::new(wire.as_bytes()), &mut out, dir.path(), &reg).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.starts_with("Content-Length: "));
        assert!(rendered.contains(r#""id":2"#));

        fs::create_dir_all(dir.path().join(".agents")).unwrap();
        fs::write(dir.path().join(".agents/interlinked.toml"), "bad = line").unwrap();
        let sim = make_call(
            13,
            "interlinked_autonomy_simulate",
            parse_json(r#"{"command":"git status"}"#).unwrap(),
        );
        let resp = handle_rpc_request(&sim, dir.path(), &reg).unwrap();
        assert_eq!(
            resp.get("result")
                .unwrap()
                .get("structuredContent")
                .unwrap()
                .get("decision"),
            Some(&JsonValue::Str("deny".to_string()))
        );
    }
}
