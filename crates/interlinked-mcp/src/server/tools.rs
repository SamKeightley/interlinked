//! MCP Tools (`tools/list` & `tools/call` — 19 ambient + 7 deferred deterministic tools).

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::config::RepoConfig;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::receipt::Receipt;
use interlinked_core::registry::Registry;
use interlinked_core::util::canonicalize_confined;
#[cfg(test)]
use interlinked_cortex::token_budget::estimate_bpe_tokens;

use crate::action_tools::{
    ActionToolError, interlinked_edit_file, interlinked_get_shard as interlinked_get_cortex_shard,
    interlinked_read_file, interlinked_transition as interlinked_transition_action,
    search_and_hydrate_tools,
};
use crate::drongo_tools::{
    DrongoToolError, interlinked_fault_localize,
    interlinked_get_shard as interlinked_get_cst_shard, interlinked_hotspots,
    interlinked_query_symbol_contract, interlinked_submit_ast_patch,
    interlinked_transition as interlinked_transition_typestate,
};
use crate::{distill, doctor, map, scan, verify};

use super::diff_oracle::{ToolCallError, tool_check_diff};
use super::framing::{pack_description_from_item, rpc_error, rpc_ok};
use super::knowledge::tool_knowledge;
use super::plan_tool::tool_plan_task;
use super::provision::tool_provision_skills;

const DEFAULT_MAP_MAX_FILES: usize = 50;
const MAX_MAP_MAX_FILES: usize = 500;

pub(super) fn build_tools_list() -> JsonValue {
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
        tool_spec(
            "interlinked_check_diff",
            "Stateless preflight check on a unified diff or snippet for 13 JIT hazard micro-cards, {{UPPER_SNAKE_CASE}} placeholders, and secret prefixes.",
            object_schema(
                &[
                    ("diff", "string", "Unified diff text to evaluate."),
                    (
                        "content",
                        "string",
                        "Raw snippet when unified diff is unavailable.",
                    ),
                    (
                        "path",
                        "string",
                        "Virtual file path for language matching (default snippet.rs).",
                    ),
                ],
                &[],
            ),
        ),
        tool_spec(
            "interlinked_scan_skills",
            "Scan inline skill/rule Markdown or a confined repo path for BiDi Unicode, pipe-to-shell, prompt injection, encoded exec, and exfil.",
            object_schema(
                &[
                    ("content", "string", "Optional inline snippet to scan."),
                    (
                        "path",
                        "string",
                        "Optional confined repo path to scan (default '.').",
                    ),
                ],
                &[],
            ),
        ),
        tool_spec(
            "interlinked_catalog",
            "Browse and filter the interlinked catalog (19 stack packs, 44 domain packs, 23 presets, core files, and shims).",
            object_schema(
                &[
                    (
                        "section",
                        "string",
                        "Section: all (default), packs, domains, presets, core, or shims.",
                    ),
                    (
                        "query",
                        "string",
                        "Optional case-insensitive substring filter.",
                    ),
                ],
                &[],
            ),
        ),
        tool_spec_annotated(
            "interlinked_hotspots",
            "Rank repository hotspot files by git churn, bugfix density, and branch complexity.",
            object_schema(
                &[
                    ("days", "integer", "History window in days (default 90)."),
                    ("limit", "integer", "Max hotspots to return (default 20)."),
                ],
                &[],
            ),
            true,
            false,
        ),
        tool_spec_annotated(
            "interlinked_fault_localize",
            "Rank suspicious symbols from pass/fail test spectra using Bayesian Ochiai SBFL.",
            fault_localize_schema(),
            true,
            false,
        ),
        tool_spec_annotated(
            "interlinked_query_symbol_contract",
            "Extract Drongo CST symbol contracts (SymbolId, kind, hashes, caps, callees) without bodies.",
            object_schema(
                &[
                    ("path", "string", "Confined repo-relative source path."),
                    (
                        "symbol",
                        "string",
                        "Optional SymbolId hex, Parent::name, or name filter.",
                    ),
                ],
                &["path"],
            ),
            true,
            false,
        ),
        tool_spec_annotated(
            "interlinked_submit_ast_patch",
            "Splice a symbol replacement by SymbolId or name under DRG-01/02, autonomy policy, and typestate guards.",
            object_schema(
                &[
                    ("path", "string", "Confined repo-relative source path."),
                    (
                        "target",
                        "string",
                        "Target SymbolId hex, Parent::name, or unique name.",
                    ),
                    ("replacement", "string", "Replacement declaration source."),
                    (
                        "expected_body_hash",
                        "string",
                        "Optional 64-hex BodyHash precondition.",
                    ),
                    (
                        "write",
                        "boolean",
                        "Persist atomically if policy/typestate allows (default false).",
                    ),
                ],
                &["path", "target", "replacement"],
            ),
            false,
            false,
        ),
        tool_spec_annotated(
            "interlinked_tool_search",
            "Search and hydrate deferred MCP action tool schemas (interlinked_read_file, interlinked_edit_file, interlinked_get_shard, interlinked_transition) by keyword or 'select:name'.",
            object_schema(
                &[
                    ("query", "string", "Search query or 'select:tool_a,tool_b'."),
                    (
                        "limit",
                        "integer",
                        "Max tool schemas to hydrate (default 5).",
                    ),
                ],
                &["query"],
            ),
            true,
            false,
        ),
    ];

    let mut result = BTreeMap::new();
    result.insert("tools".to_string(), JsonValue::Array(tools));
    JsonValue::Object(result)
}

pub(super) fn build_deferred_tools() -> Vec<JsonValue> {
    vec![
        deferred_tool_spec_annotated(
            "interlinked_read_file",
            "Read a confined repository file with pre-stat UNC/FIFO blocking and session FILE_UNCHANGED_STUB deduplication.",
            object_schema(
                &[
                    ("path", "string", "Confined repository-relative file path."),
                    ("offset", "integer", "1-indexed start line (default 1)."),
                    ("limit", "integer", "Max lines to return (default 500)."),
                ],
                &["path"],
            ),
            true,
            false,
        ),
        deferred_tool_spec_annotated(
            "interlinked_edit_file",
            "Splice a unique string edit with read-before-edit BLAKE3 mtime-mismatch fallback, curly-quote preservation, and cache-preserving write.",
            object_schema(
                &[
                    ("path", "string", "Confined repository-relative file path."),
                    ("old_string", "string", "Unique target text to replace."),
                    ("new_string", "string", "Replacement text."),
                    (
                        "expected_blake3",
                        "string",
                        "Optional stateless 64-hex BLAKE3 guard.",
                    ),
                ],
                &["path", "old_string", "new_string"],
            ),
            false,
            false,
        ),
        deferred_tool_spec_annotated(
            "interlinked_get_shard",
            "Load a <= 800-token Cortex specialization/pillar/rule shard by 'shard' id, or surgical CST symbol shard by 'path' + 'symbol'.",
            object_schema(
                &[
                    (
                        "shard",
                        "string",
                        "Specialization slug, pillar id, or registry path.",
                    ),
                    ("path", "string", "Confined repo-relative source path."),
                    (
                        "symbol",
                        "string",
                        "Target SymbolId hex, Parent::name, or symbol name.",
                    ),
                    (
                        "include_callees",
                        "boolean",
                        "Include in-file callee contracts (default false).",
                    ),
                ],
                &[],
            ),
            true,
            false,
        ),
        deferred_tool_spec_annotated(
            "interlinked_transition",
            "Execute a receipted Curry-Howard SessionTypestate phase transition (.agents/.state.json), AntiVibeMatrix update, or reset_to_red.",
            object_schema(
                &[
                    (
                        "to",
                        "string",
                        "Target phase: framing, awaiting-red, awaiting-green, mutation-verify, verified, refactor-pure, diverge, log-candidate, converge, bisect-unlock.",
                    ),
                    (
                        "phase",
                        "string",
                        "Target SessionPhase (framing, awaiting-red, awaiting-green, mutation-verify, verified, refactor-pure, diverge, converge, stateless).",
                    ),
                    (
                        "anti_vibe",
                        "object",
                        "4-cell matrix (piiClass, residency, tenantRlsBinding, storeComplianceGate).",
                    ),
                    ("reason", "string", "Optional transition reason."),
                    (
                        "reset_to_red",
                        "string",
                        "Audited reason to clear test locks and reset to awaiting-red.",
                    ),
                    (
                        "candidate",
                        "string",
                        "Candidate summary for log-candidate.",
                    ),
                    (
                        "red_test_failed",
                        "boolean",
                        "Confirm failing red test before awaiting-green.",
                    ),
                    (
                        "all_tests_green",
                        "boolean",
                        "Confirm green tests before mutation-verify.",
                    ),
                    (
                        "surviving_mutants",
                        "integer",
                        "Surviving diff mutants count (0 for verified).",
                    ),
                ],
                &[],
            ),
            false,
            false,
        ),
        deferred_tool_spec_annotated(
            "interlinked_knowledge",
            "Read-only hybrid query, condensed SKILL.md distillation preview, and optional dynamic skill provisioning over RepoKnowledgeGraph (.agents/repo_knowledge.json or bounded in-memory scan).",
            knowledge_schema(),
            true,
            false,
        ),
        deferred_tool_spec_annotated(
            "interlinked_provision_skills",
            "Dynamically rank and pack top embedded + condensed skills and RepoKnowledgeGraph facts for a task strictly within a BPE token budget.",
            provision_skills_schema(),
            true,
            false,
        ),
        deferred_tool_spec_annotated(
            "interlinked_plan_task",
            "Classify a task into Tier-1/2/3 rigor, detect risk surfaces, emit verification gates, and provision token-budgeted skills and repo facts.",
            plan_task_schema(),
            true,
            false,
        ),
    ]
}

pub(super) fn handle_tools_call(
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

    let outcome: Result<JsonValue, ToolCallError> = match name {
        "interlinked_status" => Ok(tool_status(repo_root, registry)),
        "interlinked_verify" => Ok(tool_verify(repo_root)),
        "interlinked_doctor" => Ok(doctor::run_doctor(repo_root).to_json()),
        "interlinked_map" => Ok(tool_map(repo_root, args)),
        "interlinked_impact" => Ok(tool_impact(repo_root, args)),
        "interlinked_autonomy_simulate" => {
            tool_autonomy_simulate(repo_root, args).map_err(ToolCallError::Execution)
        }
        "interlinked_get_rule" => tool_get_rule(registry, args).map_err(ToolCallError::Execution),
        "interlinked_list_packs" => Ok(tool_list_packs(registry)),
        "interlinked_receipt" => Ok(Receipt::load(repo_root).to_json()),
        "interlinked_distill" => Ok(distill::run_distill(repo_root).to_json()),
        "interlinked_matrix" => tool_matrix(args).map_err(ToolCallError::Execution),
        "interlinked_check_diff" => tool_check_diff(repo_root, args),
        "interlinked_scan_skills" => {
            tool_scan_skills(repo_root, args).map_err(ToolCallError::Execution)
        }
        "interlinked_catalog" => tool_catalog(registry, args),
        "interlinked_hotspots" => {
            interlinked_hotspots(repo_root, args).map_err(map_drongo_tool_err)
        }
        "interlinked_fault_localize" => {
            interlinked_fault_localize(args).map_err(map_drongo_tool_err)
        }
        "interlinked_query_symbol_contract" => {
            interlinked_query_symbol_contract(repo_root, args).map_err(map_drongo_tool_err)
        }
        "interlinked_submit_ast_patch" => {
            interlinked_submit_ast_patch(repo_root, args).map_err(map_drongo_tool_err)
        }
        "interlinked_tool_search" => {
            let mut all = build_tools_list()
                .get("tools")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::to_vec)
                .unwrap_or_default();
            all.extend(build_deferred_tools());
            search_and_hydrate_tools(&all, args).map_err(map_action_tool_err)
        }
        "interlinked_read_file" => {
            interlinked_read_file(repo_root, args).map_err(map_action_tool_err)
        }
        "interlinked_edit_file" => {
            interlinked_edit_file(repo_root, args).map_err(map_action_tool_err)
        }
        "interlinked_get_shard" => {
            let has_cst_args =
                args.is_some_and(|a| a.get("path").is_some() || a.get("symbol").is_some());
            let has_cortex_shard = args
                .and_then(|a| a.get("shard"))
                .and_then(JsonValue::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if has_cst_args && !has_cortex_shard {
                interlinked_get_cst_shard(repo_root, args).map_err(map_drongo_tool_err)
            } else {
                interlinked_get_cortex_shard(registry, args).map_err(map_action_tool_err)
            }
        }
        "interlinked_transition" => {
            if args.is_some_and(|a| a.get("to").is_some()) {
                interlinked_transition_action(repo_root, args).map_err(map_action_tool_err)
            } else {
                interlinked_transition_typestate(repo_root, args).map_err(map_drongo_tool_err)
            }
        }
        "interlinked_knowledge" => tool_knowledge(repo_root, args),
        "interlinked_provision_skills" => tool_provision_skills(repo_root, args),
        "interlinked_plan_task" => tool_plan_task(repo_root, args),
        _ => return rpc_error(req_id, -32602, &format!("Unknown tool: {name}")),
    };

    match outcome {
        Ok(payload) => rpc_ok(req_id, wrap_tool_result(payload, false)),
        Err(ToolCallError::InvalidParams(msg)) => rpc_error(req_id, -32602, &msg),
        Err(ToolCallError::Execution(msg)) => {
            let mut err_obj = BTreeMap::new();
            err_obj.insert("error".to_string(), JsonValue::Str(msg));
            rpc_ok(req_id, wrap_tool_result(JsonValue::Object(err_obj), true))
        }
    }
}

fn tool_scan_skills(repo_root: &Path, args: Option<&JsonValue>) -> Result<JsonValue, String> {
    let content_arg = args
        .and_then(|a| a.get("content"))
        .and_then(JsonValue::as_str);
    let path_arg = args
        .and_then(|a| a.get("path"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(content) = content_arg {
        let virtual_name = path_arg.unwrap_or("inline.md");
        return Ok(scan::scan_text(virtual_name, content).to_json());
    }

    let rel_str = path_arg.unwrap_or(".");
    let confined =
        canonicalize_confined(repo_root, Path::new(rel_str)).map_err(|e| e.to_string())?;
    let report = scan::scan_path(&confined).map_err(|e| e.to_string())?;
    Ok(report.to_json())
}

fn tool_catalog(registry: &Registry, args: Option<&JsonValue>) -> Result<JsonValue, ToolCallError> {
    let raw_section = args
        .and_then(|a| a.get("section"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all")
        .to_ascii_lowercase();

    let section = match raw_section.as_str() {
        "all" => "all",
        "packs" | "stacks" => "packs",
        "domains" => "domains",
        "presets" => "presets",
        "core" => "core",
        "shims" => "shims",
        other => {
            return Err(ToolCallError::InvalidParams(format!(
                "Invalid 'section' '{other}': expected one of all, packs, domains, presets, core, shims."
            )));
        }
    };

    let query = args
        .and_then(|a| a.get("query"))
        .and_then(JsonValue::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let manifest = registry
        .manifest_json()
        .map_err(|e| ToolCallError::Execution(e.to_string()))?;
    let q_ref = query.as_deref();

    let packs_out = if matches!(section, "all" | "packs") {
        collect_catalog_packs(registry, &manifest, "packs", true, q_ref)
    } else {
        Vec::new()
    };
    let domains_out = if matches!(section, "all" | "domains") {
        collect_catalog_packs(registry, &manifest, "domains", false, q_ref)
    } else {
        Vec::new()
    };
    let presets_out = if matches!(section, "all" | "presets") {
        collect_catalog_presets(&manifest, q_ref)
    } else {
        Vec::new()
    };
    let core_out = if matches!(section, "all" | "core") {
        collect_catalog_entries(
            &manifest,
            "core",
            &["id", "source", "target", "purpose"],
            q_ref,
        )
    } else {
        Vec::new()
    };
    let shims_out = if matches!(section, "all" | "shims") {
        collect_catalog_entries(
            &manifest,
            "shims",
            &["id", "agent", "target", "notes"],
            q_ref,
        )
    } else {
        Vec::new()
    };

    Ok(build_catalog_response(
        registry,
        section,
        packs_out,
        domains_out,
        presets_out,
        core_out,
        shims_out,
    ))
}

fn matches_catalog_query(query: Option<&str>, fields: &[&str]) -> bool {
    let Some(q) = query else {
        return true;
    };
    fields.iter().any(|f| f.to_ascii_lowercase().contains(q))
}

fn collect_catalog_packs(
    registry: &Registry,
    manifest: &JsonValue,
    key: &str,
    include_detect: bool,
    query: Option<&str>,
) -> Vec<JsonValue> {
    let Some(arr) = manifest.get(key).and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let id = item.get("id").and_then(JsonValue::as_str).unwrap_or("");
        let name = item.get("name").and_then(JsonValue::as_str).unwrap_or("");
        let manifest_rel = item
            .get("manifest")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let desc = pack_description_from_item(registry, item).unwrap_or_default();
        let detect_joined = if include_detect {
            join_str_array(item.get("detectFiles"))
        } else {
            String::new()
        };

        if matches_catalog_query(query, &[id, name, &desc, &detect_joined]) {
            let mut entry = BTreeMap::new();
            entry.insert("id".to_string(), JsonValue::Str(id.to_string()));
            entry.insert("name".to_string(), JsonValue::Str(name.to_string()));
            entry.insert(
                "manifest".to_string(),
                JsonValue::Str(manifest_rel.to_string()),
            );
            if !desc.is_empty() {
                entry.insert("description".to_string(), JsonValue::Str(desc));
            }
            if include_detect && let Some(df) = item.get("detectFiles") {
                entry.insert("detectFiles".to_string(), df.clone());
            }
            out.push(JsonValue::Object(entry));
        }
    }
    out
}

fn collect_catalog_presets(manifest: &JsonValue, query: Option<&str>) -> Vec<JsonValue> {
    let Some(obj) = manifest.get("presets").and_then(JsonValue::as_object) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (preset_id, val) in obj {
        let desc = val
            .get("description")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let doms_joined = join_str_array(val.get("domains"));
        if matches_catalog_query(query, &[preset_id.as_str(), desc, &doms_joined]) {
            let mut entry = BTreeMap::new();
            entry.insert("id".to_string(), JsonValue::Str(preset_id.clone()));
            entry.insert("description".to_string(), JsonValue::Str(desc.to_string()));
            if let Some(doms) = val.get("domains") {
                entry.insert("domains".to_string(), doms.clone());
            }
            out.push(JsonValue::Object(entry));
        }
    }
    out
}

fn collect_catalog_entries(
    manifest: &JsonValue,
    key: &str,
    field_keys: &[&str],
    query: Option<&str>,
) -> Vec<JsonValue> {
    let Some(arr) = manifest.get(key).and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let vals: Vec<&str> = field_keys
            .iter()
            .map(|k| item.get(k).and_then(JsonValue::as_str).unwrap_or(""))
            .collect();
        if matches_catalog_query(query, &vals) {
            out.push(item.clone());
        }
    }
    out
}

fn join_str_array(val: Option<&JsonValue>) -> String {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default()
}

fn build_catalog_response(
    registry: &Registry,
    section: &str,
    packs_out: Vec<JsonValue>,
    domains_out: Vec<JsonValue>,
    presets_out: Vec<JsonValue>,
    core_out: Vec<JsonValue>,
    shims_out: Vec<JsonValue>,
) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert(
        "version".to_string(),
        JsonValue::Str(registry.manifest_version()),
    );
    root.insert("section".to_string(), JsonValue::Str(section.to_string()));
    root.insert(
        "stackCount".to_string(),
        JsonValue::Int(i64::try_from(packs_out.len()).unwrap_or(0)),
    );
    root.insert(
        "domainCount".to_string(),
        JsonValue::Int(i64::try_from(domains_out.len()).unwrap_or(0)),
    );
    root.insert(
        "presetCount".to_string(),
        JsonValue::Int(i64::try_from(presets_out.len()).unwrap_or(0)),
    );
    root.insert(
        "coreCount".to_string(),
        JsonValue::Int(i64::try_from(core_out.len()).unwrap_or(0)),
    );
    root.insert(
        "shimCount".to_string(),
        JsonValue::Int(i64::try_from(shims_out.len()).unwrap_or(0)),
    );
    root.insert("packs".to_string(), JsonValue::Array(packs_out));
    root.insert("domains".to_string(), JsonValue::Array(domains_out));
    root.insert("presets".to_string(), JsonValue::Array(presets_out));
    root.insert("core".to_string(), JsonValue::Array(core_out));
    root.insert("shims".to_string(), JsonValue::Array(shims_out));
    JsonValue::Object(root)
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
        Ok(Some(cfg)) => insert_configured_status(&mut root, &cfg, true),
        Ok(None) => insert_configured_status(&mut root, &RepoConfig::default(), false),
        Err(err) => {
            root.insert("configured".to_string(), JsonValue::Bool(false));
            root.insert("configError".to_string(), JsonValue::Str(err.to_string()));
        }
    }

    JsonValue::Object(root)
}

fn insert_configured_status(
    root: &mut BTreeMap<String, JsonValue>,
    cfg: &RepoConfig,
    configured: bool,
) {
    let planned_gates = interlinked_gates::plan_gates(cfg)
        .into_iter()
        .map(|(_, rel_path, _)| JsonValue::Str(rel_path))
        .collect();
    root.insert("configured".to_string(), JsonValue::Bool(configured));
    root.insert("config".to_string(), config_to_json(cfg));
    root.insert("plannedGates".to_string(), JsonValue::Array(planned_gates));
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
    Ok(eval.to_json(cmd))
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
    let manifest_rel = find_pack_manifest_path(&manifest, pack_id)?;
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

fn find_pack_manifest_path(manifest: &JsonValue, pack_id: &str) -> Option<String> {
    for section in ["packs", "domains"] {
        if let Some(arr) = manifest.get(section).and_then(JsonValue::as_array) {
            for item in arr {
                if item.get("id").and_then(JsonValue::as_str) == Some(pack_id) {
                    return item
                        .get("manifest")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                }
            }
        }
    }
    None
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

fn tool_spec_annotated(
    name: &str,
    description: &str,
    input_schema: JsonValue,
    read_only_hint: bool,
    destructive_hint: bool,
) -> JsonValue {
    let mut ann = BTreeMap::new();
    ann.insert("readOnlyHint".to_string(), JsonValue::Bool(read_only_hint));
    ann.insert(
        "destructiveHint".to_string(),
        JsonValue::Bool(destructive_hint),
    );

    let mut m = BTreeMap::new();
    m.insert("name".to_string(), JsonValue::Str(name.to_string()));
    m.insert(
        "description".to_string(),
        JsonValue::Str(description.to_string()),
    );
    m.insert("inputSchema".to_string(), input_schema);
    m.insert("annotations".to_string(), JsonValue::Object(ann));
    JsonValue::Object(m)
}

fn deferred_tool_spec_annotated(
    name: &str,
    description: &str,
    input_schema: JsonValue,
    read_only_hint: bool,
    destructive_hint: bool,
) -> JsonValue {
    let mut ann = BTreeMap::new();
    ann.insert("readOnlyHint".to_string(), JsonValue::Bool(read_only_hint));
    ann.insert(
        "destructiveHint".to_string(),
        JsonValue::Bool(destructive_hint),
    );

    let mut m = BTreeMap::new();
    m.insert("name".to_string(), JsonValue::Str(name.to_string()));
    m.insert(
        "description".to_string(),
        JsonValue::Str(description.to_string()),
    );
    m.insert("defer_loading".to_string(), JsonValue::Bool(true));
    m.insert("inputSchema".to_string(), input_schema);
    m.insert("annotations".to_string(), JsonValue::Object(ann));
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

fn fault_localize_schema() -> JsonValue {
    let mut run_item = BTreeMap::new();
    run_item.insert("type".to_string(), JsonValue::Str("object".to_string()));

    let mut runs_prop = BTreeMap::new();
    runs_prop.insert("type".to_string(), JsonValue::Str("array".to_string()));
    runs_prop.insert("items".to_string(), JsonValue::Object(run_item));
    runs_prop.insert(
        "description".to_string(),
        JsonValue::Str("Test runs with test_name, passed, and touched_symbols.".to_string()),
    );

    let mut top_k_prop = BTreeMap::new();
    top_k_prop.insert("type".to_string(), JsonValue::Str("integer".to_string()));
    top_k_prop.insert(
        "description".to_string(),
        JsonValue::Str("Max ranked suspects to return (default 10).".to_string()),
    );

    let mut priors_prop = BTreeMap::new();
    priors_prop.insert("type".to_string(), JsonValue::Str("object".to_string()));
    priors_prop.insert(
        "description".to_string(),
        JsonValue::Str("Optional symbol-to-prior weight map in [0, 1].".to_string()),
    );

    let mut props = BTreeMap::new();
    props.insert("runs".to_string(), JsonValue::Object(runs_prop));
    props.insert("top_k".to_string(), JsonValue::Object(top_k_prop));
    props.insert("priors".to_string(), JsonValue::Object(priors_prop));

    let mut schema = BTreeMap::new();
    schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
    schema.insert("properties".to_string(), JsonValue::Object(props));
    schema.insert(
        "required".to_string(),
        JsonValue::Array(vec![JsonValue::Str("runs".to_string())]),
    );
    JsonValue::Object(schema)
}

fn knowledge_schema() -> JsonValue {
    let mut schema = object_schema(
        &[
            (
                "target",
                "string",
                "Optional confined repo-relative directory path (default '.').",
            ),
            (
                "query",
                "string",
                "Optional hybrid retrieval query over active repository facts.",
            ),
            (
                "max_tokens",
                "integer",
                "Maximum BPE token budget for hits and skill previews (default 600).",
            ),
            (
                "distill_preview",
                "boolean",
                "Include condensed SKILL.md artifacts when true (default false).",
            ),
            (
                "min_occurrences",
                "integer",
                "Minimum occurrence threshold for skill distillation (default 2).",
            ),
            (
                "include_provisioned_skills",
                "boolean",
                "Attach ranked embedded + condensed skills within max_tokens when true (default false).",
            ),
            (
                "max_skills",
                "integer",
                "Maximum skills to provision when include_provisioned_skills is true (default 4).",
            ),
        ],
        &[],
    );

    let mut path_item = BTreeMap::new();
    path_item.insert("type".to_string(), JsonValue::Str("string".to_string()));
    let mut paths_prop = BTreeMap::new();
    paths_prop.insert("type".to_string(), JsonValue::Str("array".to_string()));
    paths_prop.insert("items".to_string(), JsonValue::Object(path_item));
    paths_prop.insert(
        "description".to_string(),
        JsonValue::Str(
            "Optional touched repository-relative file paths for skill provisioning.".to_string(),
        ),
    );

    if let JsonValue::Object(ref mut obj) = schema
        && let Some(JsonValue::Object(props)) = obj.get_mut("properties")
    {
        props.insert("paths".to_string(), JsonValue::Object(paths_prop));
    }
    schema
}

fn provision_skills_schema() -> JsonValue {
    let mut path_item = BTreeMap::new();
    path_item.insert("type".to_string(), JsonValue::Str("string".to_string()));

    let mut paths_prop = BTreeMap::new();
    paths_prop.insert("type".to_string(), JsonValue::Str("array".to_string()));
    paths_prop.insert("items".to_string(), JsonValue::Object(path_item));
    paths_prop.insert(
        "description".to_string(),
        JsonValue::Str("Optional touched repository-relative file paths for ranking.".to_string()),
    );

    let mut query_prop = BTreeMap::new();
    query_prop.insert("type".to_string(), JsonValue::Str("string".to_string()));
    query_prop.insert(
        "description".to_string(),
        JsonValue::Str("Task prompt or keywords used to rank skills and facts.".to_string()),
    );

    let mut target_prop = BTreeMap::new();
    target_prop.insert("type".to_string(), JsonValue::Str("string".to_string()));
    target_prop.insert(
        "description".to_string(),
        JsonValue::Str("Optional confined repo-relative directory path (default '.').".to_string()),
    );

    let mut max_tokens_prop = BTreeMap::new();
    max_tokens_prop.insert("type".to_string(), JsonValue::Str("integer".to_string()));
    max_tokens_prop.insert(
        "description".to_string(),
        JsonValue::Str("Maximum BPE token budget (default 1200).".to_string()),
    );

    let mut max_skills_prop = BTreeMap::new();
    max_skills_prop.insert("type".to_string(), JsonValue::Str("integer".to_string()));
    max_skills_prop.insert(
        "description".to_string(),
        JsonValue::Str("Maximum skills to provision (default 5).".to_string()),
    );

    let mut props = BTreeMap::new();
    props.insert("query".to_string(), JsonValue::Object(query_prop));
    props.insert("paths".to_string(), JsonValue::Object(paths_prop));
    props.insert("target".to_string(), JsonValue::Object(target_prop));
    props.insert("max_tokens".to_string(), JsonValue::Object(max_tokens_prop));
    props.insert("max_skills".to_string(), JsonValue::Object(max_skills_prop));

    let mut schema = BTreeMap::new();
    schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
    schema.insert("properties".to_string(), JsonValue::Object(props));
    JsonValue::Object(schema)
}

fn plan_task_schema() -> JsonValue {
    let mut path_item = BTreeMap::new();
    path_item.insert("type".to_string(), JsonValue::Str("string".to_string()));

    let mut paths_prop = BTreeMap::new();
    paths_prop.insert("type".to_string(), JsonValue::Str("array".to_string()));
    paths_prop.insert("items".to_string(), JsonValue::Object(path_item));
    paths_prop.insert(
        "description".to_string(),
        JsonValue::Str("Optional touched repository-relative file paths.".to_string()),
    );

    let mut task_prop = BTreeMap::new();
    task_prop.insert("type".to_string(), JsonValue::Str("string".to_string()));
    task_prop.insert(
        "description".to_string(),
        JsonValue::Str("Required non-empty engineering task description.".to_string()),
    );

    let mut target_prop = BTreeMap::new();
    target_prop.insert("type".to_string(), JsonValue::Str("string".to_string()));
    target_prop.insert(
        "description".to_string(),
        JsonValue::Str("Optional confined repo-relative directory path (default '.').".to_string()),
    );

    let mut max_tokens_prop = BTreeMap::new();
    max_tokens_prop.insert("type".to_string(), JsonValue::Str("integer".to_string()));
    max_tokens_prop.insert(
        "description".to_string(),
        JsonValue::Str(
            "Maximum BPE token budget for provisioned context (default 1200).".to_string(),
        ),
    );

    let mut max_skills_prop = BTreeMap::new();
    max_skills_prop.insert("type".to_string(), JsonValue::Str("integer".to_string()));
    max_skills_prop.insert(
        "description".to_string(),
        JsonValue::Str("Maximum skills to provision (default 5).".to_string()),
    );

    let mut props = BTreeMap::new();
    props.insert("task".to_string(), JsonValue::Object(task_prop));
    props.insert("paths".to_string(), JsonValue::Object(paths_prop));
    props.insert("target".to_string(), JsonValue::Object(target_prop));
    props.insert("max_tokens".to_string(), JsonValue::Object(max_tokens_prop));
    props.insert("max_skills".to_string(), JsonValue::Object(max_skills_prop));

    let mut schema = BTreeMap::new();
    schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
    schema.insert("properties".to_string(), JsonValue::Object(props));
    schema.insert(
        "required".to_string(),
        JsonValue::Array(vec![JsonValue::Str("task".to_string())]),
    );
    JsonValue::Object(schema)
}

fn map_drongo_tool_err(err: DrongoToolError) -> ToolCallError {
    match err {
        DrongoToolError::InvalidParams(msg) => ToolCallError::InvalidParams(msg),
        DrongoToolError::Execution(msg) => ToolCallError::Execution(msg),
    }
}

fn map_action_tool_err(err: ActionToolError) -> ToolCallError {
    match err {
        ActionToolError::InvalidParams(msg) => ToolCallError::InvalidParams(msg),
        ActionToolError::Execution(msg) => ToolCallError::Execution(msg),
    }
}

/// Measures the conservative BPE token footprint of the registered MCP tool catalog:
/// `(total_wire_tokens, max_single_description_tokens)`.
#[cfg(test)]
pub(super) fn measure_tool_catalog_bpe_tokens() -> (usize, usize) {
    let catalog = build_tools_list();
    let total_wire = estimate_bpe_tokens(&catalog.to_compact_string());
    let max_desc = catalog
        .get("tools")
        .and_then(JsonValue::as_array)
        .map_or(0, |tools| {
            tools
                .iter()
                .filter_map(|t| t.get("description").and_then(JsonValue::as_str))
                .map(estimate_bpe_tokens)
                .max()
                .unwrap_or(0)
        });
    (total_wire, max_desc)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const EXPECTED_TOOL_COUNT: usize = 19;
    const EXPECTED_DEFERRED_TOOL_COUNT: usize = 7;
    const MCP_CATALOG_AMBIENT_TOKEN_CEILING: usize = 3_000;
    const MCP_PER_TOOL_DESCRIPTION_CEILING: usize = 180;

    #[test]
    fn mcp_tool_catalog_enforces_ambient_bpe_token_ceiling() {
        let catalog = build_tools_list();
        let tools = catalog.get("tools").and_then(JsonValue::as_array).unwrap();
        assert_eq!(tools.len(), EXPECTED_TOOL_COUNT);

        let mut combined_schema_and_desc_tokens = 0usize;
        for tool in tools {
            let name = tool.get("name").and_then(JsonValue::as_str).unwrap();
            let desc = tool.get("description").and_then(JsonValue::as_str).unwrap();
            let schema = tool.get("inputSchema").unwrap();

            let desc_tokens = estimate_bpe_tokens(desc);
            assert!(
                desc_tokens <= MCP_PER_TOOL_DESCRIPTION_CEILING,
                "tool '{name}' description estimated at {desc_tokens} BPE tokens (exceeds {MCP_PER_TOOL_DESCRIPTION_CEILING})"
            );

            combined_schema_and_desc_tokens += estimate_bpe_tokens(name)
                + desc_tokens
                + estimate_bpe_tokens(&schema.to_compact_string());
        }

        let (full_wire_tokens, max_desc_tokens) = measure_tool_catalog_bpe_tokens();
        assert!(max_desc_tokens <= MCP_PER_TOOL_DESCRIPTION_CEILING);
        assert!(
            combined_schema_and_desc_tokens <= MCP_CATALOG_AMBIENT_TOKEN_CEILING,
            "combined MCP tool descriptions/schemas estimated at {combined_schema_and_desc_tokens} tokens (exceeds {MCP_CATALOG_AMBIENT_TOKEN_CEILING})"
        );
        assert!(
            full_wire_tokens <= MCP_CATALOG_AMBIENT_TOKEN_CEILING,
            "serialized tools/list catalog estimated at {full_wire_tokens} tokens (exceeds {MCP_CATALOG_AMBIENT_TOKEN_CEILING})"
        );

        check_tool_annotations(tools, "interlinked_query_symbol_contract", true, false);
        check_tool_annotations(tools, "interlinked_submit_ast_patch", false, false);
        check_tool_annotations(tools, "interlinked_tool_search", true, false);

        let deferred = build_deferred_tools();
        assert_eq!(deferred.len(), EXPECTED_DEFERRED_TOOL_COUNT);
        for d in &deferred {
            assert_eq!(d.get("defer_loading"), Some(&JsonValue::Bool(true)));
        }
        check_tool_annotations(&deferred, "interlinked_read_file", true, false);
        check_tool_annotations(&deferred, "interlinked_edit_file", false, false);
        check_tool_annotations(&deferred, "interlinked_get_shard", true, false);
        check_tool_annotations(&deferred, "interlinked_transition", false, false);
        check_tool_annotations(&deferred, "interlinked_knowledge", true, false);
        check_tool_annotations(&deferred, "interlinked_provision_skills", true, false);
        check_tool_annotations(&deferred, "interlinked_plan_task", true, false);
    }

    fn check_tool_annotations(
        tools: &[JsonValue],
        name: &str,
        expected_ro: bool,
        expected_destructive: bool,
    ) {
        let tool = tools
            .iter()
            .find(|t| t.get("name").and_then(JsonValue::as_str) == Some(name))
            .unwrap();
        let ann = tool.get("annotations").unwrap();
        assert_eq!(ann.get("readOnlyHint"), Some(&JsonValue::Bool(expected_ro)));
        assert_eq!(
            ann.get("destructiveHint"),
            Some(&JsonValue::Bool(expected_destructive))
        );
    }
}
