//! Read-only deferred `interlinked_provision_skills` MCP tool backed by
//! `interlinked-cortex::SkillProvisioner` and optional `.agents/repo_knowledge.json`.

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::fs_walk::read_utf8_bounded_single_open;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_cortex::{ProvisionedSkill, RepoKnowledgeGraph, SkillProvisioner};

use super::diff_oracle::ToolCallError;
use super::knowledge::{
    REPO_KNOWLEDGE_REL, hit_to_json, resolve_confined_target_dir, usize_to_json,
};

const DEFAULT_MAX_TOKENS: usize = 1_200;
const MAX_ALLOWED_TOKENS: usize = 16_384;
const DEFAULT_MAX_SKILLS: usize = 5;
const MAX_ALLOWED_SKILLS: usize = 25;
const MAX_CACHE_FILE_BYTES: u64 = 8 * 1024 * 1024;
const CONDENSED_MIN_OCCURRENCES: u32 = 2;
const CONDENSED_SKILL_TOKEN_CAP: usize = 320;

struct ProvisionArgs {
    query: String,
    paths: Vec<String>,
    target: String,
    max_tokens: usize,
    max_skills: usize,
}

pub(super) fn tool_provision_skills(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<JsonValue, ToolCallError> {
    let parsed = parse_provision_args(args)?;
    let target_dir = resolve_confined_target_dir(repo_root, &parsed.target)?;
    let graph = load_cached_graph_opt(&target_dir)?;

    let mut provisioner = SkillProvisioner::from_embedded_catalog();
    if let Some(ref repo_graph) = graph {
        let condensed_cap = parsed.max_tokens.clamp(64, CONDENSED_SKILL_TOKEN_CAP);
        let condensed =
            repo_graph.distill_condensed_skills(CONDENSED_MIN_OCCURRENCES, condensed_cap);
        provisioner = provisioner.with_condensed_skills(condensed);
    }

    let catalog_skill_count = provisioner.skill_count();
    let ctx = provisioner.provision_for_task(
        &parsed.query,
        &parsed.paths,
        graph.as_ref(),
        parsed.max_tokens,
        parsed.max_skills,
    );

    let mut root = BTreeMap::new();
    root.insert("query".to_string(), JsonValue::Str(ctx.query));
    root.insert(
        "catalog_skill_count".to_string(),
        usize_to_json(catalog_skill_count),
    );
    root.insert(
        "skills".to_string(),
        JsonValue::Array(ctx.skills.iter().map(provisioned_skill_to_json).collect()),
    );
    root.insert(
        "facts".to_string(),
        JsonValue::Array(ctx.facts.iter().map(hit_to_json).collect()),
    );
    root.insert("total_tokens".to_string(), usize_to_json(ctx.total_tokens));
    root.insert("max_tokens".to_string(), usize_to_json(ctx.max_tokens));
    root.insert(
        "dropped_for_budget".to_string(),
        usize_to_json(ctx.dropped_for_budget),
    );
    Ok(JsonValue::Object(root))
}

fn parse_provision_args(args: Option<&JsonValue>) -> Result<ProvisionArgs, ToolCallError> {
    let query = match args.and_then(|a| a.get("query")) {
        None | Some(JsonValue::Null) => String::new(),
        Some(val) => val
            .as_str()
            .ok_or_else(|| {
                ToolCallError::InvalidParams("Invalid 'query': expected string.".to_string())
            })?
            .to_string(),
    };

    let paths = match args.and_then(|a| a.get("paths")) {
        None | Some(JsonValue::Null) => Vec::new(),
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
            out
        }
    };

    let target = match args.and_then(|a| a.get("target")) {
        None | Some(JsonValue::Null) => ".".to_string(),
        Some(val) => {
            let raw = val.as_str().ok_or_else(|| {
                ToolCallError::InvalidParams("Invalid 'target': expected string path.".to_string())
            })?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                ".".to_string()
            } else {
                trimmed.to_string()
            }
        }
    };

    let max_tokens = match args.and_then(|a| a.get("max_tokens")) {
        None | Some(JsonValue::Null) => DEFAULT_MAX_TOKENS,
        Some(val) => val
            .as_i64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n >= 1)
            .map(|n| n.min(MAX_ALLOWED_TOKENS))
            .ok_or_else(|| {
                ToolCallError::InvalidParams(
                    "Invalid 'max_tokens': expected integer >= 1.".to_string(),
                )
            })?,
    };

    let max_skills = match args.and_then(|a| a.get("max_skills")) {
        None | Some(JsonValue::Null) => DEFAULT_MAX_SKILLS,
        Some(val) => val
            .as_i64()
            .and_then(|n| usize::try_from(n).ok())
            .map(|n| n.min(MAX_ALLOWED_SKILLS))
            .ok_or_else(|| {
                ToolCallError::InvalidParams(
                    "Invalid 'max_skills': expected non-negative integer.".to_string(),
                )
            })?,
    };

    Ok(ProvisionArgs {
        query,
        paths,
        target,
        max_tokens,
        max_skills,
    })
}

pub(super) fn load_cached_graph_opt(
    target_dir: &Path,
) -> Result<Option<RepoKnowledgeGraph>, ToolCallError> {
    let cache_path = target_dir.join(REPO_KNOWLEDGE_REL);
    if !cache_path.is_file() {
        return Ok(None);
    }
    let raw =
        read_utf8_bounded_single_open(&cache_path, MAX_CACHE_FILE_BYTES).ok_or_else(|| {
            ToolCallError::Execution(format!(
                "Unable to read cached knowledge graph '{REPO_KNOWLEDGE_REL}'."
            ))
        })?;
    let parsed = parse_json(&raw).map_err(|e| {
        ToolCallError::Execution(format!("Invalid JSON in '{REPO_KNOWLEDGE_REL}': {e}"))
    })?;
    let graph = RepoKnowledgeGraph::from_json(&parsed).map_err(|e| {
        ToolCallError::Execution(format!(
            "Invalid RepoKnowledgeGraph in '{REPO_KNOWLEDGE_REL}': {e}"
        ))
    })?;
    Ok(Some(graph))
}

pub(super) fn provisioned_skill_to_json(skill: &ProvisionedSkill) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("id".to_string(), JsonValue::Str(skill.id.clone()));
    obj.insert("source".to_string(), JsonValue::Str(skill.source.clone()));
    obj.insert("score".to_string(), JsonValue::Int(i64::from(skill.score)));
    obj.insert(
        "description".to_string(),
        JsonValue::Str(skill.description.clone()),
    );
    obj.insert("excerpt".to_string(), JsonValue::Str(skill.excerpt.clone()));
    obj.insert(
        "estimated_tokens".to_string(),
        usize_to_json(skill.estimated_tokens),
    );
    JsonValue::Object(obj)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use interlinked_core::registry::Registry;
    use interlinked_cortex::DistilledFactKind;

    use super::*;
    use crate::server::{
        EvidenceSpillStore, ProgressiveGateway, handle_rpc_request, handle_rpc_request_with_gateway,
    };

    static PROVISION_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRepo {
        path: PathBuf,
    }

    impl TempRepo {
        fn new(label: &str) -> Result<Self, String> {
            let seq = PROVISION_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-mcp-provision-{label}-{}-{seq}",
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
        Registry::with_live_root(PathBuf::from("/nonexistent-interlinked-provision-reg"))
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
    fn direct_tools_call_provisions_embedded_and_condensed_skills_within_budget()
    -> Result<(), String> {
        let dir = TempRepo::new("direct")?;
        let reg = test_registry();

        let mut graph = RepoKnowledgeGraph::new();
        for epoch in 1..=3 {
            graph.ingest_fact(
                DistilledFactKind::BugRootCause,
                "crates/crypto/src/kem.rs",
                [0x33; 32],
                epoch,
                "Verify ML-KEM constant-time rejection path on tampered ciphertext",
            );
        }

        let agents_dir = dir.path().join(".agents");
        fs::create_dir_all(&agents_dir).map_err(|e| format!("mkdir .agents: {e}"))?;
        fs::write(
            agents_dir.join("repo_knowledge.json"),
            graph.to_json().to_pretty_string(),
        )
        .map_err(|e| format!("write cache: {e}"))?;

        let req = build_tool_call(
            1,
            "interlinked_provision_skills",
            r#"{"query":"rust crypto pqc ML-KEM","paths":["crates/crypto/src/kem.rs"],"max_tokens":1200,"max_skills":5}"#,
        )?;
        let resp = handle_rpc_request(&req, dir.path(), &reg)
            .ok_or_else(|| "expected JSON-RPC response".to_string())?;
        let sc = extract_structured(&resp)?;

        let catalog_count = sc
            .get("catalog_skill_count")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing catalog_skill_count".to_string())?;
        assert!(catalog_count > 50);

        let total_tokens = sc
            .get("total_tokens")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing total_tokens".to_string())?;
        assert!(total_tokens <= 1_200);
        assert_eq!(sc.get("max_tokens"), Some(&JsonValue::Int(1_200)));

        let skills = sc
            .get("skills")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing skills array".to_string())?;
        assert!(!skills.is_empty());
        assert!(skills.len() <= 5);
        assert!(
            skills
                .iter()
                .any(|s| s.get("source").and_then(JsonValue::as_str) == Some("condensed")),
            "expected condensed repo skill from .agents/repo_knowledge.json"
        );

        let facts = sc
            .get("facts")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing facts array".to_string())?;
        assert!(facts.iter().any(|f| {
            f.get("summary")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("ML-KEM"))
        }));

        // Path traversal target must be rejected cleanly.
        let escape_req = build_tool_call(
            2,
            "interlinked_provision_skills",
            r#"{"query":"rust","target":"../outside-repo"}"#,
        )?;
        let escape_resp = handle_rpc_request(&escape_req, dir.path(), &reg)
            .ok_or_else(|| "expected escape error response".to_string())?;
        assert!(escape_resp.get("error").is_some());

        Ok(())
    }

    #[test]
    fn compact_gateway_discovers_and_invokes_provision_skills_without_cache() -> Result<(), String>
    {
        let dir = TempRepo::new("gateway")?;
        let reg = test_registry();
        let mut gw = ProgressiveGateway::new();
        let mut spill = EvidenceSpillStore::new();

        // Ambient default tools/list remains 19 tools.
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

        // Discover via interlinked_search_tools.
        let search_req = build_tool_call(
            2,
            "interlinked_search_tools",
            r#"{"query":"provision skills","limit":5}"#,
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
                    == Some("interlinked_provision_skills")),
            "expected interlinked_search_tools to discover interlinked_provision_skills"
        );

        // Execute via interlinked_call_tool when no .agents/repo_knowledge.json exists.
        let call_req = build_tool_call(
            3,
            "interlinked_call_tool",
            r#"{"name":"interlinked_provision_skills","arguments":{"query":"rust crypto pqc","paths":["crates/crypto/src/lib.rs"],"max_tokens":900,"max_skills":4}}"#,
        )?;
        let call_resp =
            handle_rpc_request_with_gateway(&call_req, dir.path(), &reg, &mut gw, &mut spill)
                .ok_or_else(|| "expected call response".to_string())?;
        let sc = extract_structured(&call_resp)?;

        let skills = sc
            .get("skills")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing skills array".to_string())?;
        assert!(!skills.is_empty());
        assert!(skills.len() <= 4);
        assert!(
            skills
                .iter()
                .any(|s| s.get("id").and_then(JsonValue::as_str) == Some("protocol-audit"))
        );
        let total_tokens = sc
            .get("total_tokens")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing total_tokens".to_string())?;
        assert!(total_tokens <= 900);
        assert!(
            !dir.path().join(".agents/repo_knowledge.json").exists(),
            "interlinked_provision_skills must remain strictly read-only"
        );

        Ok(())
    }
}
