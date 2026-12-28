//! Read-only MCP JSON-RPC 2.0 server supporting both `Content-Length` framing
//! and NDJSON line-by-line framing over stdio.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::config::RepoConfig;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::receipt::Receipt;
use interlinked_core::registry::Registry;

use crate::{distill, doctor, map, verify};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAP_MAX_FILES: usize = 50;
const MAX_MAP_MAX_FILES: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    ContentLength,
    Ndjson,
}

/// Dispatches a single MCP JSON-RPC 2.0 request object and returns `Some(response)`
/// for requests or `None` for notifications such as `notifications/initialized`.
pub fn handle_rpc_request(
    req: &JsonValue,
    repo_root: &Path,
    registry: &Registry,
) -> Option<JsonValue> {
    let id = req.get("id").cloned();
    let Some(method) = req.get("method").and_then(JsonValue::as_str) else {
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
        "initialize" => Some(rpc_ok(req_id, build_initialize_result())),
        "ping" => Some(rpc_ok(req_id, JsonValue::object())),
        "tools/list" => Some(rpc_ok(req_id, build_tools_list())),
        "tools/call" => Some(handle_tools_call(req_id, params, repo_root, registry)),
        _ => Some(rpc_error(
            req_id,
            -32601,
            &format!("Method not found: {method}"),
        )),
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

fn read_next_frame<R: BufRead>(reader: &mut R) -> Result<Option<(Framing, String)>, CoreError> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(len_opt) = parse_content_length_header(trimmed) {
            let mut content_len = len_opt;
            let mut hdr = String::new();
            loop {
                hdr.clear();
                let hn = reader.read_line(&mut hdr)?;
                if hn == 0 {
                    return Err(CoreError::InvalidJson(
                        "unexpected EOF inside Content-Length headers".to_string(),
                    ));
                }
                let htrim = hdr.trim();
                if htrim.is_empty() {
                    break;
                }
                if content_len.is_none()
                    && let Some(parsed) = parse_content_length_header(htrim)
                {
                    content_len = parsed;
                }
            }

            let Some(len) = content_len else {
                return Err(CoreError::InvalidJson(
                    "invalid Content-Length header value".to_string(),
                ));
            };
            if len > MAX_FRAME_BYTES {
                return Err(CoreError::InvalidJson(format!(
                    "frame size {len} exceeds maximum {MAX_FRAME_BYTES}"
                )));
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body)?;
            let text = String::from_utf8(body)
                .map_err(|_| CoreError::InvalidJson("non-UTF-8 MCP frame body".to_string()))?;
            return Ok(Some((Framing::ContentLength, text)));
        }

        return Ok(Some((Framing::Ndjson, trimmed.to_string())));
    }
}

fn parse_content_length_header(line: &str) -> Option<Option<usize>> {
    let (name, val) = line.split_once(':')?;
    if name.trim().eq_ignore_ascii_case("content-length") {
        Some(val.trim().parse::<usize>().ok())
    } else {
        None
    }
}

fn write_frame<W: Write>(
    writer: &mut W,
    framing: Framing,
    resp: &JsonValue,
) -> Result<(), CoreError> {
    let body = resp.to_compact_string();
    match framing {
        Framing::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
        }
        Framing::Ndjson => {
            writeln!(writer, "{body}")?;
        }
    }
    writer.flush()?;
    Ok(())
}

fn build_initialize_result() -> JsonValue {
    let mut tools_cap = BTreeMap::new();
    tools_cap.insert("listChanged".to_string(), JsonValue::Bool(false));

    let mut caps = BTreeMap::new();
    caps.insert("tools".to_string(), JsonValue::Object(tools_cap));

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
        JsonValue::Str(MCP_PROTOCOL_VERSION.to_string()),
    );
    result.insert("capabilities".to_string(), JsonValue::Object(caps));
    result.insert("serverInfo".to_string(), JsonValue::Object(server_info));
    JsonValue::Object(result)
}

fn build_tools_list() -> JsonValue {
    let tools = vec![
        tool_spec(
            "interlinked_status",
            "Return repository interlinked configuration, version, and host sandbox capabilities.",
            empty_schema(),
        ),
        tool_spec(
            "interlinked_verify",
            "Verify AGENTS.md line budget, unresolved placeholders, case-exact relative links, and pack security checks.",
            empty_schema(),
        ),
        tool_spec(
            "interlinked_doctor",
            "Run repository harness health scoring (0-100, grade A-F) and diagnostics.",
            empty_schema(),
        ),
        tool_spec(
            "interlinked_map",
            "Build a PageRank-ranked polyglot symbol map of the repository.",
            object_schema(
                &[(
                    "max_files",
                    "integer",
                    "Maximum number of files to return (default 50).",
                )],
                &[],
            ),
        ),
        tool_spec(
            "interlinked_impact",
            "Compute dependent source files and affected tests for a list of changed relative file paths.",
            impact_schema(),
        ),
        tool_spec(
            "interlinked_autonomy_simulate",
            "Dry-run a shell command against the repository autonomy policy, homograph guard, and hard-deny rules.",
            object_schema(
                &[("command", "string", "Shell command string to evaluate.")],
                &["command"],
            ),
        ),
        tool_spec(
            "interlinked_get_rule",
            "Fetch a rule, template, or pack rule set from the interlinked registry by path or pack id.",
            object_schema(
                &[
                    ("path", "string", "Registry relative path or rule name."),
                    (
                        "pack",
                        "string",
                        "Stack or domain pack id from manifest.json.",
                    ),
                ],
                &[],
            ),
        ),
        tool_spec(
            "interlinked_list_packs",
            "List all available stack packs, domain packs, and JIT micro-cards from the registry.",
            empty_schema(),
        ),
        tool_spec(
            "interlinked_receipt",
            "Read the repository Proof-of-Use telemetry receipt (.agents/.receipt.json).",
            empty_schema(),
        ),
        tool_spec(
            "interlinked_distill",
            "Distill receipt telemetry into allow-rate metrics, hot/cold JIT cards, and recommendations.",
            empty_schema(),
        ),
        tool_spec(
            "interlinked_matrix",
            "Generate a deterministic IPOG t-way combinatorial covering array (strength 1..=3) guaranteeing 100% t-tuple coverage.",
            matrix_schema(),
        ),
    ];

    let mut result = BTreeMap::new();
    result.insert("tools".to_string(), JsonValue::Array(tools));
    JsonValue::Object(result)
}

fn handle_tools_call(
    req_id: JsonValue,
    params: Option<&JsonValue>,
    repo_root: &Path,
    registry: &Registry,
) -> JsonValue {
    let Some(name) = params
        .and_then(|p| p.get("name"))
        .and_then(JsonValue::as_str)
    else {
        return rpc_error(req_id, -32602, "Invalid params: missing tool 'name'");
    };
    let args = params.and_then(|p| p.get("arguments"));

    let outcome = match name {
        "interlinked_status" => Ok(tool_status(repo_root, registry)),
        "interlinked_verify" => Ok(tool_verify(repo_root)),
        "interlinked_doctor" => Ok(doctor::run_doctor(repo_root).to_json()),
        "interlinked_map" => Ok(tool_map(repo_root, args)),
        "interlinked_impact" => Ok(tool_impact(repo_root, args)),
        "interlinked_autonomy_simulate" => tool_autonomy_simulate(repo_root, args),
        "interlinked_get_rule" => tool_get_rule(registry, args),
        "interlinked_list_packs" => Ok(tool_list_packs(registry)),
        "interlinked_receipt" => Ok(Receipt::load(repo_root).to_json()),
        "interlinked_distill" => Ok(distill::run_distill(repo_root).to_json()),
        "interlinked_matrix" => tool_matrix(args),
        _ => {
            return rpc_error(req_id, -32602, &format!("Unknown tool: {name}"));
        }
    };

    match outcome {
        Ok(payload) => rpc_ok(req_id, wrap_tool_result(payload, false)),
        Err(msg) => {
            let mut err_obj = BTreeMap::new();
            err_obj.insert("error".to_string(), JsonValue::Str(msg));
            rpc_ok(req_id, wrap_tool_result(JsonValue::Object(err_obj), true))
        }
    }
}

fn tool_status(repo_root: &Path, registry: &Registry) -> JsonValue {
    let caps = interlinked_sandbox::platform_capabilities();
    let mut caps_obj = BTreeMap::new();
    caps_obj.insert("os".to_string(), JsonValue::Str(caps.os.to_string()));
    caps_obj.insert(
        "backend".to_string(),
        JsonValue::Str(caps.backend.to_string()),
    );
    caps_obj.insert(
        "kernelFsIsolation".to_string(),
        JsonValue::Bool(caps.kernel_fs_isolation),
    );
    caps_obj.insert(
        "processTreeKill".to_string(),
        JsonValue::Bool(caps.process_tree_kill),
    );
    caps_obj.insert(
        "secretEnvScrub".to_string(),
        JsonValue::Bool(caps.secret_env_scrub),
    );

    let mut root = BTreeMap::new();
    root.insert(
        "version".to_string(),
        JsonValue::Str(interlinked_core::VERSION.to_string()),
    );
    root.insert(
        "manifestVersion".to_string(),
        JsonValue::Str(registry.manifest_version()),
    );
    root.insert(
        "sandboxCapabilities".to_string(),
        JsonValue::Object(caps_obj),
    );

    match RepoConfig::load_opt(repo_root) {
        Ok(Some(cfg)) => {
            let planned_gates = interlinked_gates::plan_gates(&cfg)
                .into_iter()
                .map(|(_, rel_path, _)| JsonValue::Str(rel_path))
                .collect();
            root.insert("configured".to_string(), JsonValue::Bool(true));
            root.insert("config".to_string(), config_to_json(&cfg));
            root.insert("plannedGates".to_string(), JsonValue::Array(planned_gates));
        }
        Ok(None) => {
            let cfg = RepoConfig::default();
            let planned_gates = interlinked_gates::plan_gates(&cfg)
                .into_iter()
                .map(|(_, rel_path, _)| JsonValue::Str(rel_path))
                .collect();
            root.insert("configured".to_string(), JsonValue::Bool(false));
            root.insert("config".to_string(), config_to_json(&cfg));
            root.insert("plannedGates".to_string(), JsonValue::Array(planned_gates));
        }
        Err(err) => {
            root.insert("configured".to_string(), JsonValue::Bool(false));
            root.insert("configError".to_string(), JsonValue::Str(err.to_string()));
        }
    }

    JsonValue::Object(root)
}

fn tool_verify(repo_root: &Path) -> JsonValue {
    match RepoConfig::load_or_default(repo_root) {
        Ok(cfg) => verify::run_verify(repo_root, &cfg).to_json(),
        Err(err) => verify::VerifyReport {
            ok: false,
            agents_lines: 0,
            errors: vec![format!("Malformed config (fail-closed): {err}")],
            warnings: Vec::new(),
            scanned_files: 0,
        }
        .to_json(),
    }
}

fn tool_map(repo_root: &Path, args: Option<&JsonValue>) -> JsonValue {
    let max_files = args
        .and_then(|a| a.get("max_files"))
        .and_then(JsonValue::as_i64)
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.clamp(1, MAX_MAP_MAX_FILES))
        .unwrap_or(DEFAULT_MAP_MAX_FILES);

    let (files, topology) = map::build_repo_map_with_topology(repo_root, max_files);
    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert(
        "count".to_string(),
        JsonValue::Int(i64::try_from(files.len()).unwrap_or(i64::MAX)),
    );
    root.insert(
        "files".to_string(),
        JsonValue::Array(files.iter().map(map::FileSymbols::to_json).collect()),
    );
    root.insert("topology".to_string(), topology.to_json());
    JsonValue::Object(root)
}

fn tool_matrix(args: Option<&JsonValue>) -> Result<JsonValue, String> {
    use interlinked_core::covering_array::{
        DEFAULT_SEED, DEFAULT_STRENGTH, generate_covering_array, parse_matrix_spec,
    };

    let Some(args_obj) = args else {
        return Err("Missing arguments object for interlinked_matrix.".to_string());
    };
    let spec_val = args_obj
        .get("parameters")
        .or_else(|| args_obj.get("spec"))
        .unwrap_or(args_obj);

    let parsed_from_str;
    let effective_spec = if let Some(raw_json) = spec_val.as_str() {
        parsed_from_str = parse_json(raw_json).map_err(|e| e.to_string())?;
        &parsed_from_str
    } else {
        spec_val
    };

    let params = parse_matrix_spec(effective_spec).map_err(|e| e.to_string())?;
    let strength = match args_obj.get("strength") {
        Some(v) => v
            .as_i64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| "Invalid 'strength': expected integer in 1..=3.".to_string())?,
        None => DEFAULT_STRENGTH,
    };
    let seed = match args_obj.get("seed") {
        Some(v) => v
            .as_i64()
            .and_then(|n| u64::try_from(n).ok())
            .ok_or_else(|| "Invalid 'seed': expected non-negative 64-bit integer.".to_string())?,
        None => DEFAULT_SEED,
    };

    let array = generate_covering_array(params, strength, seed).map_err(|e| e.to_string())?;
    Ok(array.to_json())
}

fn tool_impact(repo_root: &Path, args: Option<&JsonValue>) -> JsonValue {
    let changed: Vec<String> = args
        .and_then(|a| a.get("files"))
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    map::compute_impact(repo_root, &changed).to_json()
}

fn tool_autonomy_simulate(repo_root: &Path, args: Option<&JsonValue>) -> Result<JsonValue, String> {
    let Some(cmd) = args
        .and_then(|a| a.get("command"))
        .and_then(JsonValue::as_str)
    else {
        return Err("Missing required string argument 'command'.".to_string());
    };

    let cfg = match RepoConfig::load_or_default(repo_root) {
        Ok(c) => c,
        Err(err) => {
            let mut fail = BTreeMap::new();
            fail.insert("command".to_string(), JsonValue::Str(cmd.to_string()));
            fail.insert("decision".to_string(), JsonValue::Str("deny".to_string()));
            fail.insert(
                "matchedRule".to_string(),
                JsonValue::Str("malformed-config".to_string()),
            );
            fail.insert(
                "reason".to_string(),
                JsonValue::Str(format!("Malformed config (fail-closed): {err}")),
            );
            return Ok(JsonValue::Object(fail));
        }
    };

    let eval = interlinked_policy::evaluate_command(&cfg, cmd);
    let mut root = BTreeMap::new();
    root.insert("command".to_string(), JsonValue::Str(cmd.to_string()));
    root.insert(
        "decision".to_string(),
        JsonValue::Str(eval.decision.as_str().to_string()),
    );
    root.insert(
        "level".to_string(),
        JsonValue::Int(i64::from(eval.level.as_u8())),
    );
    root.insert(
        "profile".to_string(),
        JsonValue::Str(eval.level.profile_name().to_string()),
    );
    root.insert(
        "families".to_string(),
        JsonValue::Array(eval.families.into_iter().map(JsonValue::Str).collect()),
    );
    root.insert("matchedRule".to_string(), JsonValue::Str(eval.matched_rule));
    root.insert("reason".to_string(), JsonValue::Str(eval.reason));
    root.insert(
        "homographWarning".to_string(),
        match eval.homograph_warning {
            Some(w) => JsonValue::Str(w),
            None => JsonValue::Null,
        },
    );
    root.insert(
        "controlPlaneHit".to_string(),
        match eval.control_plane_hit {
            Some(hit) => JsonValue::Str(hit),
            None => JsonValue::Null,
        },
    );
    Ok(JsonValue::Object(root))
}

fn tool_get_rule(registry: &Registry, args: Option<&JsonValue>) -> Result<JsonValue, String> {
    let path_arg = args.and_then(|a| a.get("path")).and_then(JsonValue::as_str);
    let pack_arg = args.and_then(|a| a.get("pack")).and_then(JsonValue::as_str);

    if let Some(raw_path) = path_arg {
        let candidates = [
            raw_path.to_string(),
            format!("templates/core/.agents/rules/{raw_path}"),
            format!("templates/core/.agents/rules/{raw_path}.md"),
            format!("templates/stacks/{raw_path}/rules/{raw_path}.md"),
            format!("templates/domains/{raw_path}/rules/{raw_path}.md"),
        ];
        for cand in &candidates {
            if let Some(content) = registry.get_file(cand) {
                let mut root = BTreeMap::new();
                root.insert("path".to_string(), JsonValue::Str(cand.clone()));
                root.insert("content".to_string(), JsonValue::Str(content));
                return Ok(JsonValue::Object(root));
            }
        }
        return Err(format!("Rule path '{raw_path}' not found in registry."));
    }

    if let Some(pack_id) = pack_arg {
        if let Some(bundle) = load_pack_rules(registry, pack_id) {
            return Ok(bundle);
        }
        return Err(format!("Pack '{pack_id}' not found in registry."));
    }

    Err("Provide either 'path' or 'pack' argument.".to_string())
}

fn load_pack_rules(registry: &Registry, pack_id: &str) -> Option<JsonValue> {
    let manifest = registry.manifest_json().ok()?;
    let mut pack_manifest_path: Option<String> = None;

    for section in ["packs", "domains"] {
        if let Some(arr) = manifest.get(section).and_then(JsonValue::as_array) {
            for item in arr {
                if item.get("id").and_then(JsonValue::as_str) == Some(pack_id) {
                    pack_manifest_path = item
                        .get("manifest")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    break;
                }
            }
        }
        if pack_manifest_path.is_some() {
            break;
        }
    }

    let manifest_rel = pack_manifest_path?;
    let pack_raw = registry.get_file(&manifest_rel)?;
    let pack_json = parse_json(&pack_raw).ok()?;
    let mut files_out = Vec::new();

    if let Some(files) = pack_json.get("files").and_then(JsonValue::as_array) {
        for entry in files {
            let Some(src) = entry.get("source").and_then(JsonValue::as_str) else {
                continue;
            };
            let target = entry
                .get("target")
                .and_then(JsonValue::as_str)
                .unwrap_or(src);
            if let Some(content) = registry.get_file(src) {
                let mut fobj = BTreeMap::new();
                fobj.insert("source".to_string(), JsonValue::Str(src.to_string()));
                fobj.insert("target".to_string(), JsonValue::Str(target.to_string()));
                fobj.insert("content".to_string(), JsonValue::Str(content));
                files_out.push(JsonValue::Object(fobj));
            }
        }
    }

    let mut root = BTreeMap::new();
    root.insert("pack".to_string(), JsonValue::Str(pack_id.to_string()));
    root.insert("manifest".to_string(), JsonValue::Str(manifest_rel));
    root.insert("files".to_string(), JsonValue::Array(files_out));
    Some(JsonValue::Object(root))
}

fn tool_list_packs(registry: &Registry) -> JsonValue {
    let packs = registry
        .list_catalog_ids("packs")
        .into_iter()
        .map(JsonValue::Str)
        .collect();
    let domains = registry
        .list_catalog_ids("domains")
        .into_iter()
        .map(JsonValue::Str)
        .collect();
    let jit_cards = interlinked_jit::list_all_cards()
        .iter()
        .map(|card| {
            let mut item = BTreeMap::new();
            item.insert("id".to_string(), JsonValue::Str(card.id.to_string()));
            item.insert("title".to_string(), JsonValue::Str(card.title.to_string()));
            item.insert(
                "trigger".to_string(),
                JsonValue::Str(card.trigger.to_string()),
            );
            JsonValue::Object(item)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert("packs".to_string(), JsonValue::Array(packs));
    root.insert("domains".to_string(), JsonValue::Array(domains));
    root.insert("jitCards".to_string(), JsonValue::Array(jit_cards));
    JsonValue::Object(root)
}

fn config_to_json(cfg: &RepoConfig) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("version".to_string(), JsonValue::Str(cfg.version.clone()));
    m.insert(
        "packs".to_string(),
        JsonValue::Array(cfg.packs.iter().cloned().map(JsonValue::Str).collect()),
    );
    m.insert(
        "domains".to_string(),
        JsonValue::Array(cfg.domains.iter().cloned().map(JsonValue::Str).collect()),
    );
    m.insert(
        "level".to_string(),
        JsonValue::Int(i64::from(cfg.level.as_u8())),
    );
    m.insert(
        "profile".to_string(),
        JsonValue::Str(cfg.level.profile_name().to_string()),
    );
    m.insert(
        "stopGate".to_string(),
        JsonValue::Str(cfg.stop_gate.as_str().to_string()),
    );
    m.insert(
        "sandbox".to_string(),
        JsonValue::Str(cfg.sandbox.as_str().to_string()),
    );
    m.insert("jitEnabled".to_string(), JsonValue::Bool(cfg.jit_enabled));
    m.insert(
        "maxAgentLines".to_string(),
        JsonValue::Int(i64::try_from(cfg.max_agent_lines).unwrap_or(i64::MAX)),
    );
    m.insert(
        "timeoutSecs".to_string(),
        JsonValue::Int(i64::try_from(cfg.timeout_secs).unwrap_or(i64::MAX)),
    );
    JsonValue::Object(m)
}

fn wrap_tool_result(payload: JsonValue, is_error: bool) -> JsonValue {
    let mut text_block = BTreeMap::new();
    text_block.insert("type".to_string(), JsonValue::Str("text".to_string()));
    text_block.insert(
        "text".to_string(),
        JsonValue::Str(payload.to_compact_string()),
    );

    let mut result = BTreeMap::new();
    result.insert(
        "content".to_string(),
        JsonValue::Array(vec![JsonValue::Object(text_block)]),
    );
    result.insert("structuredContent".to_string(), payload);
    result.insert("isError".to_string(), JsonValue::Bool(is_error));
    JsonValue::Object(result)
}

fn rpc_ok(id: JsonValue, result: JsonValue) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
    root.insert("id".to_string(), id);
    root.insert("result".to_string(), result);
    JsonValue::Object(root)
}

fn rpc_error(id: JsonValue, code: i64, message: &str) -> JsonValue {
    let mut err = BTreeMap::new();
    err.insert("code".to_string(), JsonValue::Int(code));
    err.insert("message".to_string(), JsonValue::Str(message.to_string()));

    let mut root = BTreeMap::new();
    root.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
    root.insert("id".to_string(), id);
    root.insert("error".to_string(), JsonValue::Object(err));
    JsonValue::Object(root)
}

fn tool_spec(name: &str, description: &str, input_schema: JsonValue) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("name".to_string(), JsonValue::Str(name.to_string()));
    m.insert(
        "description".to_string(),
        JsonValue::Str(description.to_string()),
    );
    m.insert("inputSchema".to_string(), input_schema);
    JsonValue::Object(m)
}

fn empty_schema() -> JsonValue {
    object_schema(&[], &[])
}

fn object_schema(props: &[(&str, &str, &str)], required: &[&str]) -> JsonValue {
    let mut prop_map = BTreeMap::new();
    for &(name, ty, desc) in props {
        let mut p = BTreeMap::new();
        p.insert("type".to_string(), JsonValue::Str(ty.to_string()));
        p.insert("description".to_string(), JsonValue::Str(desc.to_string()));
        prop_map.insert(name.to_string(), JsonValue::Object(p));
    }

    let mut schema = BTreeMap::new();
    schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
    schema.insert("properties".to_string(), JsonValue::Object(prop_map));
    if !required.is_empty() {
        schema.insert(
            "required".to_string(),
            JsonValue::Array(
                required
                    .iter()
                    .map(|r| JsonValue::Str((*r).to_string()))
                    .collect(),
            ),
        );
    }
    JsonValue::Object(schema)
}

fn impact_schema() -> JsonValue {
    let mut items = BTreeMap::new();
    items.insert("type".to_string(), JsonValue::Str("string".to_string()));

    let mut files_prop = BTreeMap::new();
    files_prop.insert("type".to_string(), JsonValue::Str("array".to_string()));
    files_prop.insert("items".to_string(), JsonValue::Object(items));
    files_prop.insert(
        "description".to_string(),
        JsonValue::Str("Changed relative file paths.".to_string()),
    );

    let mut props = BTreeMap::new();
    props.insert("files".to_string(), JsonValue::Object(files_prop));

    let mut schema = BTreeMap::new();
    schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
    schema.insert("properties".to_string(), JsonValue::Object(props));
    schema.insert(
        "required".to_string(),
        JsonValue::Array(vec![JsonValue::Str("files".to_string())]),
    );
    JsonValue::Object(schema)
}

fn matrix_schema() -> JsonValue {
    object_schema(
        &[
            (
                "parameters",
                "object",
                "Object mapping parameter names (1..=16) to non-empty value arrays (1..=12 values each).",
            ),
            (
                "strength",
                "integer",
                "Combinatorial interaction strength t in 1..=3 (default 2 pairwise).",
            ),
            (
                "seed",
                "integer",
                "Optional SplitMix64 seed for deterministic tie-breaking.",
            ),
        ],
        &["parameters"],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn handles_initialize_notification_and_tools_list() {
        let dir = TempDir::new("init");
        let reg = test_registry();

        let init_req =
            parse_json(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#).unwrap();
        let init_resp = handle_rpc_request(&init_req, dir.path(), &reg).unwrap();
        assert_eq!(
            init_resp
                .get("result")
                .and_then(|r| r.get("serverInfo"))
                .and_then(|s| s.get("name"))
                .and_then(JsonValue::as_str),
            Some("interlinked")
        );

        let notif =
            parse_json(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).unwrap();
        assert!(handle_rpc_request(&notif, dir.path(), &reg).is_none());

        let list_req = parse_json(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap();
        let list_resp = handle_rpc_request(&list_req, dir.path(), &reg).unwrap();
        let tools = list_resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(tools.len(), 11);
    }

    #[test]
    fn dispatches_all_eleven_read_only_tools_successfully() {
        let dir = TempDir::new("tools");
        let reg = test_registry();

        RepoConfig {
            packs: vec!["rust".to_string()],
            ..RepoConfig::default()
        }
        .save(dir.path())
        .unwrap();
        fs::write(dir.path().join("AGENTS.md"), "# Demo\n").unwrap();
        fs::write(dir.path().join(".gitattributes"), "* text=auto eol=lf\n").unwrap();
        fs::create_dir_all(dir.path().join(".agents/skills/orient-codebase")).unwrap();
        fs::write(dir.path().join(".agents/INDEX.md"), "# Index\n").unwrap();
        fs::write(
            dir.path().join(".agents/skills/orient-codebase/SKILL.md"),
            "---\nname: orient-codebase\ndescription: Orient.\n---\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/core.rs"), "pub fn compute_hash() {}\n").unwrap();
        fs::write(
            dir.path().join("src/app.rs"),
            "pub fn run() { compute_hash(); }\n",
        )
        .unwrap();

        // 1. status
        let r1 = handle_rpc_request(
            &make_call(1, "interlinked_status", JsonValue::object()),
            dir.path(),
            &reg,
        )
        .unwrap();
        assert_eq!(
            r1.get("result").unwrap().get("isError"),
            Some(&JsonValue::Bool(false))
        );
        assert_eq!(
            r1.get("result")
                .unwrap()
                .get("structuredContent")
                .unwrap()
                .get("configured"),
            Some(&JsonValue::Bool(true))
        );

        // 2. verify
        let r2 = handle_rpc_request(
            &make_call(2, "interlinked_verify", JsonValue::object()),
            dir.path(),
            &reg,
        )
        .unwrap();
        assert_eq!(
            r2.get("result")
                .unwrap()
                .get("structuredContent")
                .unwrap()
                .get("ok"),
            Some(&JsonValue::Bool(true))
        );

        // 3. doctor
        let r3 = handle_rpc_request(
            &make_call(3, "interlinked_doctor", JsonValue::object()),
            dir.path(),
            &reg,
        )
        .unwrap();
        assert_eq!(
            r3.get("result")
                .unwrap()
                .get("structuredContent")
                .unwrap()
                .get("grade"),
            Some(&JsonValue::Str("A".to_string()))
        );

        // 4. map
        let r4 = handle_rpc_request(
            &make_call(
                4,
                "interlinked_map",
                parse_json(r#"{"max_files":5}"#).unwrap(),
            ),
            dir.path(),
            &reg,
        )
        .unwrap();
        let sc4 = r4.get("result").unwrap().get("structuredContent").unwrap();
        assert_eq!(sc4.get("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(sc4.get("count"), Some(&JsonValue::Int(2)));
        assert!(
            sc4.get("topology")
                .and_then(|t| t.get("treewidthUpperBound"))
                .is_some()
        );

        // 5. impact
        let r5 = handle_rpc_request(
            &make_call(
                5,
                "interlinked_impact",
                parse_json(r#"{"files":["src/core.rs"]}"#).unwrap(),
            ),
            dir.path(),
            &reg,
        )
        .unwrap();
        let deps = r5
            .get("result")
            .unwrap()
            .get("structuredContent")
            .unwrap()
            .get("dependents")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(deps, &[JsonValue::Str("src/app.rs".to_string())]);

        // 6. autonomy_simulate
        let r6 = handle_rpc_request(
            &make_call(
                6,
                "interlinked_autonomy_simulate",
                parse_json(r#"{"command":"cargo test"}"#).unwrap(),
            ),
            dir.path(),
            &reg,
        )
        .unwrap();
        assert_eq!(
            r6.get("result")
                .unwrap()
                .get("structuredContent")
                .unwrap()
                .get("decision"),
            Some(&JsonValue::Str("allow".to_string()))
        );

        // 7. get_rule (by pack and by path)
        let r7_pack = handle_rpc_request(
            &make_call(
                7,
                "interlinked_get_rule",
                parse_json(r#"{"pack":"rust"}"#).unwrap(),
            ),
            dir.path(),
            &reg,
        )
        .unwrap();
        assert_eq!(
            r7_pack.get("result").unwrap().get("isError"),
            Some(&JsonValue::Bool(false))
        );
        let pack_files = r7_pack
            .get("result")
            .unwrap()
            .get("structuredContent")
            .unwrap()
            .get("files")
            .unwrap()
            .as_array()
            .unwrap();
        assert!(!pack_files.is_empty());

        let r7_path = handle_rpc_request(
            &make_call(
                70,
                "interlinked_get_rule",
                parse_json(r#"{"path":"templates/stacks/rust/rules/rust.md"}"#).unwrap(),
            ),
            dir.path(),
            &reg,
        )
        .unwrap();
        assert_eq!(
            r7_path.get("result").unwrap().get("isError"),
            Some(&JsonValue::Bool(false))
        );

        // 8. list_packs
        let r8 = handle_rpc_request(
            &make_call(8, "interlinked_list_packs", JsonValue::object()),
            dir.path(),
            &reg,
        )
        .unwrap();
        let sc8 = r8.get("result").unwrap().get("structuredContent").unwrap();
        assert!(
            sc8.get("packs")
                .unwrap()
                .as_array()
                .unwrap()
                .contains(&JsonValue::Str("rust".to_string()))
        );
        assert_eq!(sc8.get("jitCards").unwrap().as_array().unwrap().len(), 13);

        // 9. receipt
        let r9 = handle_rpc_request(
            &make_call(9, "interlinked_receipt", JsonValue::object()),
            dir.path(),
            &reg,
        )
        .unwrap();
        assert_eq!(
            r9.get("result").unwrap().get("isError"),
            Some(&JsonValue::Bool(false))
        );

        // 10. distill
        let r10 = handle_rpc_request(
            &make_call(10, "interlinked_distill", JsonValue::object()),
            dir.path(),
            &reg,
        )
        .unwrap();
        assert_eq!(
            r10.get("result").unwrap().get("isError"),
            Some(&JsonValue::Bool(false))
        );

        // 11. matrix
        let r11 = handle_rpc_request(
            &make_call(
                11,
                "interlinked_matrix",
                parse_json(
                    r#"{"parameters":{"os":["linux","windows"],"arch":["x64","arm64"],"tls":[true,false]},"strength":2}"#,
                )
                .unwrap(),
            ),
            dir.path(),
            &reg,
        )
        .unwrap();
        assert_eq!(
            r11.get("result").unwrap().get("isError"),
            Some(&JsonValue::Bool(false))
        );
        let sc11 = r11.get("result").unwrap().get("structuredContent").unwrap();
        assert_eq!(sc11.get("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(sc11.get("coveredTuples"), sc11.get("totalTuples"));
    }

    #[test]
    fn serve_io_supports_both_content_length_and_ndjson_framing() {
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
        assert!(rendered.contains(r#""id":1"#));
        assert!(rendered.contains(r#""id":2"#));
        assert!(rendered.ends_with('\n'));
    }

    #[test]
    fn handles_rpc_errors_and_fail_closed_autonomy_simulation() {
        let dir = TempDir::new("rpc-errors");
        let reg = test_registry();

        // Unknown method -> -32601
        let unknown_method =
            parse_json(r#"{"jsonrpc":"2.0","id":10,"method":"nope/method"}"#).unwrap();
        let resp = handle_rpc_request(&unknown_method, dir.path(), &reg).unwrap();
        assert_eq!(
            resp.get("error").unwrap().get("code"),
            Some(&JsonValue::Int(-32601))
        );

        // Unknown tool -> -32602
        let unknown_tool = make_call(11, "interlinked_nonexistent", JsonValue::object());
        let resp = handle_rpc_request(&unknown_tool, dir.path(), &reg).unwrap();
        assert_eq!(
            resp.get("error").unwrap().get("code"),
            Some(&JsonValue::Int(-32602))
        );

        // Missing rule returns isError: true
        let missing_rule = make_call(
            12,
            "interlinked_get_rule",
            parse_json(r#"{"path":"does/not/exist.md"}"#).unwrap(),
        );
        let resp = handle_rpc_request(&missing_rule, dir.path(), &reg).unwrap();
        assert_eq!(
            resp.get("result").unwrap().get("isError"),
            Some(&JsonValue::Bool(true))
        );

        // Malformed config -> autonomy_simulate fails closed with deny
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

        // Invalid JSON over serve_io returns parse error -32700 without crashing
        let mut out = Vec::new();
        serve_io(
            Cursor::new(b"{not-valid-json\n"),
            &mut out,
            dir.path(),
            &reg,
        )
        .unwrap();
        let out_str = String::from_utf8(out).unwrap();
        assert!(out_str.contains("-32700"));
    }
}
