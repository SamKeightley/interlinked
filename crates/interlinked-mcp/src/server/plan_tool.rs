//! Read-only deferred `interlinked_plan_task` MCP tool backed by
//! `interlinked-cortex::build_harness_plan` and optional `.agents/repo_knowledge.json`.

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::json::JsonValue;
use interlinked_cortex::{
    HarnessTaskPlan, ProvisionedContext, SkillProvisioner, VerificationGate, build_harness_plan,
};

use super::diff_oracle::ToolCallError;
use super::knowledge::{hit_to_json, resolve_confined_target_dir, usize_to_json};
use super::provision::{load_cached_graph_opt, provisioned_skill_to_json};

const DEFAULT_MAX_TOKENS: usize = 1_200;
const MAX_ALLOWED_TOKENS: usize = 16_384;
const DEFAULT_MAX_SKILLS: usize = 5;
const MAX_ALLOWED_SKILLS: usize = 25;

struct PlanTaskArgs {
    task: String,
    paths: Vec<String>,
    target: String,
    max_tokens: usize,
    max_skills: usize,
}

pub(super) fn tool_plan_task(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<JsonValue, ToolCallError> {
    let parsed = parse_plan_task_args(args)?;
    let target_dir = resolve_confined_target_dir(repo_root, &parsed.target)?;
    let graph = load_cached_graph_opt(&target_dir)?;

    let provisioner = SkillProvisioner::from_embedded_catalog();
    let plan = build_harness_plan(
        &parsed.task,
        &parsed.paths,
        graph.as_ref(),
        &provisioner,
        parsed.max_tokens,
        parsed.max_skills,
    );

    Ok(plan_to_json(&plan))
}

fn parse_plan_task_args(args: Option<&JsonValue>) -> Result<PlanTaskArgs, ToolCallError> {
    let task = parse_required_task(args)?;
    let paths = parse_optional_paths(args)?;
    let target = parse_optional_target(args)?;
    let max_tokens = parse_max_tokens(args)?;
    let max_skills = parse_max_skills(args)?;

    Ok(PlanTaskArgs {
        task,
        paths,
        target,
        max_tokens,
        max_skills,
    })
}

fn parse_required_task(args: Option<&JsonValue>) -> Result<String, ToolCallError> {
    let raw = args
        .and_then(|a| a.get("task"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolCallError::InvalidParams("Missing required non-empty string 'task'.".to_string())
        })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ToolCallError::InvalidParams(
            "Invalid 'task': must be a non-empty string.".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_optional_paths(args: Option<&JsonValue>) -> Result<Vec<String>, ToolCallError> {
    match args.and_then(|a| a.get("paths")) {
        None | Some(JsonValue::Null) => Ok(Vec::new()),
        Some(val) => {
            let arr = val.as_array().ok_or_else(|| {
                ToolCallError::InvalidParams(
                    "Invalid 'paths': expected array of strings.".to_string(),
                )
            })?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    ToolCallError::InvalidParams(
                        "Invalid 'paths': every entry must be a string.".to_string(),
                    )
                })?;
                out.push(s.to_string());
            }
            Ok(out)
        }
    }
}

fn parse_optional_target(args: Option<&JsonValue>) -> Result<String, ToolCallError> {
    match args.and_then(|a| a.get("target")) {
        None | Some(JsonValue::Null) => Ok(".".to_string()),
        Some(val) => {
            let raw = val.as_str().ok_or_else(|| {
                ToolCallError::InvalidParams("Invalid 'target': expected string path.".to_string())
            })?;
            let trimmed = raw.trim();
            Ok(if trimmed.is_empty() {
                ".".to_string()
            } else {
                trimmed.to_string()
            })
        }
    }
}

fn parse_max_tokens(args: Option<&JsonValue>) -> Result<usize, ToolCallError> {
    match args.and_then(|a| a.get("max_tokens")) {
        None | Some(JsonValue::Null) => Ok(DEFAULT_MAX_TOKENS),
        Some(val) => val
            .as_i64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n >= 1)
            .map(|n| n.min(MAX_ALLOWED_TOKENS))
            .ok_or_else(|| {
                ToolCallError::InvalidParams(
                    "Invalid 'max_tokens': expected integer >= 1.".to_string(),
                )
            }),
    }
}

fn parse_max_skills(args: Option<&JsonValue>) -> Result<usize, ToolCallError> {
    match args.and_then(|a| a.get("max_skills")) {
        None | Some(JsonValue::Null) => Ok(DEFAULT_MAX_SKILLS),
        Some(val) => val
            .as_i64()
            .and_then(|n| usize::try_from(n).ok())
            .map(|n| n.min(MAX_ALLOWED_SKILLS))
            .ok_or_else(|| {
                ToolCallError::InvalidParams(
                    "Invalid 'max_skills': expected non-negative integer.".to_string(),
                )
            }),
    }
}

fn plan_to_json(plan: &HarnessTaskPlan) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("task".to_string(), JsonValue::Str(plan.task.clone()));
    root.insert(
        "tier".to_string(),
        JsonValue::Str(plan.tier.as_str().to_string()),
    );
    root.insert(
        "risk_surfaces".to_string(),
        JsonValue::Array(
            plan.risk_surfaces
                .iter()
                .map(|rs| JsonValue::Str(rs.as_str().to_string()))
                .collect(),
        ),
    );
    root.insert(
        "recommended_steps".to_string(),
        JsonValue::Array(
            plan.recommended_steps
                .iter()
                .cloned()
                .map(JsonValue::Str)
                .collect(),
        ),
    );
    root.insert(
        "verification_gates".to_string(),
        JsonValue::Array(plan.verification_gates.iter().map(gate_to_json).collect()),
    );
    root.insert("context".to_string(), context_to_json(&plan.context));
    JsonValue::Object(root)
}

fn gate_to_json(gate: &VerificationGate) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("id".to_string(), JsonValue::Str(gate.id.clone()));
    obj.insert("command".to_string(), JsonValue::Str(gate.command.clone()));
    obj.insert("reason".to_string(), JsonValue::Str(gate.reason.clone()));
    JsonValue::Object(obj)
}

fn context_to_json(ctx: &ProvisionedContext) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("query".to_string(), JsonValue::Str(ctx.query.clone()));
    obj.insert(
        "skills".to_string(),
        JsonValue::Array(ctx.skills.iter().map(provisioned_skill_to_json).collect()),
    );
    obj.insert(
        "facts".to_string(),
        JsonValue::Array(ctx.facts.iter().map(hit_to_json).collect()),
    );
    obj.insert("total_tokens".to_string(), usize_to_json(ctx.total_tokens));
    obj.insert("max_tokens".to_string(), usize_to_json(ctx.max_tokens));
    obj.insert(
        "dropped_for_budget".to_string(),
        usize_to_json(ctx.dropped_for_budget),
    );
    JsonValue::Object(obj)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use interlinked_core::json::parse_json;
    use interlinked_core::registry::Registry;
    use interlinked_cortex::{DistilledFactKind, RepoKnowledgeGraph};

    use super::*;
    use crate::server::{
        EvidenceSpillStore, ProgressiveGateway, handle_rpc_request, handle_rpc_request_with_gateway,
    };

    static PLAN_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRepo {
        path: PathBuf,
    }

    impl TempRepo {
        fn new(label: &str) -> Result<Self, String> {
            let seq = PLAN_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-mcp-plan-{label}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).map_err(|e| format!("create temp dir: {e}"))?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn test_registry() -> Registry {
        Registry::with_live_root(PathBuf::from("/nonexistent-interlinked-plan-reg"))
    }

    fn build_tool_call(id: i64, name: &str, args_json: &str) -> Result<JsonValue, String> {
        let args = parse_json(args_json).map_err(|e| format!("parse args: {e}"))?;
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
        Ok(JsonValue::Object(req))
    }

    fn extract_structured(resp: &JsonValue) -> Result<&JsonValue, String> {
        let result = resp
            .get("result")
            .ok_or_else(|| format!("missing result in response: {}", resp.to_compact_string()))?;
        if result.get("isError") != Some(&JsonValue::Bool(false)) {
            return Err(format!(
                "tool returned error: {}",
                result.to_compact_string()
            ));
        }
        result
            .get("structuredContent")
            .ok_or_else(|| "missing structuredContent".to_string())
    }

    #[test]
    fn direct_tools_call_plans_tier1_and_tier3_tasks_with_cached_graph() -> Result<(), String> {
        let dir = TempRepo::new("direct")?;
        let reg = test_registry();

        let mut graph = RepoKnowledgeGraph::new();
        for epoch in 1..=3 {
            graph.ingest_fact(
                DistilledFactKind::BugRootCause,
                "crates/crypto/src/ml_kem.rs",
                [0x55; 32],
                epoch,
                "Enforce constant-time ML-KEM decapsulation rejection on malformed ciphertexts",
            );
        }

        let agents_dir = dir.path().join(".agents");
        fs::create_dir_all(&agents_dir).map_err(|e| format!("mkdir .agents: {e}"))?;
        fs::write(
            agents_dir.join("repo_knowledge.json"),
            graph.to_json().to_pretty_string(),
        )
        .map_err(|e| format!("write cache: {e}"))?;

        let tier1_req = build_tool_call(
            1,
            "interlinked_plan_task",
            r#"{"task":"Fix typo in docs README","paths":["README.md"],"max_tokens":500,"max_skills":2}"#,
        )?;
        let tier1_resp = handle_rpc_request(&tier1_req, dir.path(), &reg)
            .ok_or_else(|| "expected JSON-RPC response".to_string())?;
        let tier1_sc = extract_structured(&tier1_resp)?;
        assert_eq!(
            tier1_sc.get("tier"),
            Some(&JsonValue::Str("tier-1-localized".to_string()))
        );
        assert_eq!(
            tier1_sc
                .get("risk_surfaces")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(0)
        );

        let tier3_req = build_tool_call(
            2,
            "interlinked_plan_task",
            r#"{"task":"Harden ML-KEM crypto key path and sandbox seccomp policy","paths":["crates/crypto/src/ml_kem.rs","crates/sandbox/src/seccomp.rs"],"max_tokens":950,"max_skills":4}"#,
        )?;
        let tier3_resp = handle_rpc_request(&tier3_req, dir.path(), &reg)
            .ok_or_else(|| "expected JSON-RPC response".to_string())?;
        let tier3_sc = extract_structured(&tier3_resp)?;

        assert_eq!(
            tier3_sc.get("tier"),
            Some(&JsonValue::Str("tier-3-high-assurance".to_string()))
        );
        let surfaces = tier3_sc
            .get("risk_surfaces")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing risk_surfaces".to_string())?;
        assert!(surfaces.contains(&JsonValue::Str("crypto".to_string())));
        assert!(surfaces.contains(&JsonValue::Str("auth-boundary".to_string())));
        assert!(surfaces.contains(&JsonValue::Str("sandbox-or-ffi".to_string())));

        let gates = tier3_sc
            .get("verification_gates")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing verification_gates".to_string())?;
        assert!(
            gates
                .iter()
                .any(|g| g.get("id").and_then(JsonValue::as_str) == Some("crypto-vectors"))
        );

        let ctx = tier3_sc
            .get("context")
            .ok_or_else(|| "missing context".to_string())?;
        let total_tokens = ctx
            .get("total_tokens")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing total_tokens".to_string())?;
        assert!(total_tokens <= 950);

        let facts = ctx
            .get("facts")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing facts".to_string())?;
        assert!(facts.iter().any(|f| {
            f.get("summary")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("ML-KEM"))
        }));

        // Empty task and path traversal targets must fail closed with JSON-RPC errors.
        let empty_task = build_tool_call(3, "interlinked_plan_task", r#"{"task":"   "}"#)?;
        let empty_resp = handle_rpc_request(&empty_task, dir.path(), &reg)
            .ok_or_else(|| "expected empty task error".to_string())?;
        assert!(empty_resp.get("error").is_some());

        let escape_req = build_tool_call(
            4,
            "interlinked_plan_task",
            r#"{"task":"Check status","target":"../outside-repo"}"#,
        )?;
        let escape_resp = handle_rpc_request(&escape_req, dir.path(), &reg)
            .ok_or_else(|| "expected escape error".to_string())?;
        assert!(escape_resp.get("error").is_some());

        Ok(())
    }

    #[test]
    fn compact_gateway_discovers_and_executes_plan_task_without_growing_ambient_list()
    -> Result<(), String> {
        let dir = TempRepo::new("gateway")?;
        let reg = test_registry();
        let mut gw = ProgressiveGateway::new();
        let mut spill = EvidenceSpillStore::new();

        // Ambient default tools/list remains strictly 19 tools.
        let list_req = parse_json(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .map_err(|e| format!("parse tools/list: {e}"))?;
        let list_resp =
            handle_rpc_request_with_gateway(&list_req, dir.path(), &reg, &mut gw, &mut spill)
                .ok_or_else(|| "expected tools/list response".to_string())?;
        let ambient_len = list_resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len)
            .ok_or_else(|| "missing tools array".to_string())?;
        assert_eq!(ambient_len, 19);

        // Compact gateway tools/list remains strictly 4 tools.
        let compact_req = parse_json(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"compact":true}}"#,
        )
        .map_err(|e| format!("parse compact tools/list: {e}"))?;
        let compact_resp =
            handle_rpc_request_with_gateway(&compact_req, dir.path(), &reg, &mut gw, &mut spill)
                .ok_or_else(|| "expected compact tools/list response".to_string())?;
        let compact_len = compact_resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len)
            .ok_or_else(|| "missing compact tools array".to_string())?;
        assert_eq!(compact_len, 4);

        // Discover via interlinked_search_tools.
        let search_req = build_tool_call(
            3,
            "interlinked_search_tools",
            r#"{"query":"plan task verification gates","limit":5}"#,
        )?;
        let search_resp =
            handle_rpc_request_with_gateway(&search_req, dir.path(), &reg, &mut gw, &mut spill)
                .ok_or_else(|| "expected search response".to_string())?;
        let search_sc = extract_structured(&search_resp)?;
        let matches = search_sc
            .get("matches")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing matches array".to_string())?;
        assert!(
            matches
                .iter()
                .any(|m| m.get("name").and_then(JsonValue::as_str)
                    == Some("interlinked_plan_task")),
            "expected interlinked_search_tools to discover interlinked_plan_task"
        );

        // Execute via interlinked_call_tool without any cached .agents/repo_knowledge.json.
        let call_req = build_tool_call(
            4,
            "interlinked_call_tool",
            r#"{"name":"interlinked_plan_task","arguments":{"task":"Refactor multi-module router","paths":["src/a.rs","src/b.rs"],"max_tokens":800,"max_skills":3}}"#,
        )?;
        let call_resp =
            handle_rpc_request_with_gateway(&call_req, dir.path(), &reg, &mut gw, &mut spill)
                .ok_or_else(|| "expected call response".to_string())?;
        let sc = extract_structured(&call_resp)?;

        assert_eq!(
            sc.get("tier"),
            Some(&JsonValue::Str("tier-2-multi-module".to_string()))
        );
        let steps = sc
            .get("recommended_steps")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing recommended_steps".to_string())?;
        assert!(!steps.is_empty());

        let total_tokens = sc
            .get("context")
            .and_then(|c| c.get("total_tokens"))
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing context.total_tokens".to_string())?;
        assert!(total_tokens <= 800);
        assert!(
            !dir.path().join(".agents/repo_knowledge.json").exists(),
            "interlinked_plan_task must remain strictly read-only"
        );

        Ok(())
    }
}
