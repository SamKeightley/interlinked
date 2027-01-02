//! Read-only `interlinked_knowledge` MCP tool backed by `interlinked-cortex::RepoKnowledgeGraph`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use interlinked_core::fs_walk::{list_repo_files, read_utf8_bounded_single_open};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::util::canonicalize_confined;
use interlinked_cortex::{
    CondensedSkillArtifact, RepoKnowledgeGraph, RetrievalHit, SkillProvisioner,
};

use super::diff_oracle::ToolCallError;
use super::provision::provisioned_skill_to_json;

const DEFAULT_MAX_TOKENS: usize = 600;
const MAX_ALLOWED_TOKENS: usize = 16_384;
const DEFAULT_MIN_OCCURRENCES: u32 = 2;
const DEFAULT_MAX_SKILLS: usize = 4;
const MAX_ALLOWED_SKILLS: usize = 25;
const MAX_QUERY_HITS: usize = 24;
const MAX_CACHE_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SCAN_FILES: usize = 64;
const MAX_SCAN_FILE_BYTES: u64 = 64 * 1024;
pub(super) const REPO_KNOWLEDGE_REL: &str = ".agents/repo_knowledge.json";

const SCAN_SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "__pycache__",
    ".next",
    "coverage",
];

struct KnowledgeArgs {
    target: String,
    query: String,
    max_tokens: usize,
    distill_preview: bool,
    min_occurrences: u32,
    include_provisioned_skills: bool,
    paths: Vec<String>,
    max_skills: usize,
}

pub(super) fn tool_knowledge(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<JsonValue, ToolCallError> {
    let parsed = parse_knowledge_args(args)?;
    let target_dir = resolve_confined_target_dir(repo_root, &parsed.target)?;
    let (graph, loaded_from_cache) = load_or_scan_graph_read_only(&target_dir)?;

    let hits = graph.query_hybrid(&parsed.query, MAX_QUERY_HITS, parsed.max_tokens);
    let hit_tokens: usize = hits.iter().map(|h| h.token_estimate).sum();

    let mut root = BTreeMap::new();
    root.insert(
        "loaded_from_cache".to_string(),
        JsonValue::Bool(loaded_from_cache),
    );
    root.insert(
        "active_facts".to_string(),
        usize_to_json(graph.active_count()),
    );
    root.insert(
        "quarantined_facts".to_string(),
        usize_to_json(graph.quarantined_count()),
    );
    root.insert("max_tokens".to_string(), usize_to_json(parsed.max_tokens));
    root.insert("hit_tokens".to_string(), usize_to_json(hit_tokens));
    root.insert(
        "hits".to_string(),
        JsonValue::Array(hits.iter().map(hit_to_json).collect()),
    );

    if parsed.distill_preview {
        let skills = graph.distill_condensed_skills(parsed.min_occurrences, parsed.max_tokens);
        root.insert(
            "condensed_skills".to_string(),
            JsonValue::Array(skills.iter().map(skill_to_json).collect()),
        );
    }

    if parsed.include_provisioned_skills {
        let provisioner = SkillProvisioner::from_embedded_catalog();
        let catalog_skill_count = provisioner.skill_count();
        let ctx = graph.provision_with_skills(
            &parsed.query,
            &parsed.paths,
            &provisioner,
            parsed.max_tokens,
            parsed.max_skills,
        );
        let mut prov_obj = BTreeMap::new();
        prov_obj.insert(
            "skills".to_string(),
            JsonValue::Array(ctx.skills.iter().map(provisioned_skill_to_json).collect()),
        );
        prov_obj.insert("total_tokens".to_string(), usize_to_json(ctx.total_tokens));
        prov_obj.insert(
            "dropped_for_budget".to_string(),
            usize_to_json(ctx.dropped_for_budget),
        );
        prov_obj.insert(
            "catalog_skill_count".to_string(),
            usize_to_json(catalog_skill_count),
        );
        root.insert(
            "provisioned_skills".to_string(),
            JsonValue::Object(prov_obj),
        );
    }

    Ok(JsonValue::Object(root))
}

fn parse_knowledge_args(args: Option<&JsonValue>) -> Result<KnowledgeArgs, ToolCallError> {
    let target = parse_target_arg(args)?;
    let query = parse_optional_str(args, "query")?;
    let max_tokens =
        parse_bounded_positive_usize(args, "max_tokens", DEFAULT_MAX_TOKENS, MAX_ALLOWED_TOKENS)?;
    let distill_preview = parse_optional_bool(args, "distill_preview", false)?;
    let min_occurrences = parse_positive_u32(args, "min_occurrences", DEFAULT_MIN_OCCURRENCES)?;
    let include_provisioned_skills =
        parse_optional_bool(args, "include_provisioned_skills", false)?;
    let paths = parse_paths_arg(args)?;
    let max_skills =
        parse_bounded_non_neg_usize(args, "max_skills", DEFAULT_MAX_SKILLS, MAX_ALLOWED_SKILLS)?;

    Ok(KnowledgeArgs {
        target,
        query,
        max_tokens,
        distill_preview,
        min_occurrences,
        include_provisioned_skills,
        paths,
        max_skills,
    })
}

fn parse_target_arg(args: Option<&JsonValue>) -> Result<String, ToolCallError> {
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

fn parse_optional_str(args: Option<&JsonValue>, key: &str) -> Result<String, ToolCallError> {
    match args.and_then(|a| a.get(key)) {
        None | Some(JsonValue::Null) => Ok(String::new()),
        Some(val) => val.as_str().map(str::to_string).ok_or_else(|| {
            ToolCallError::InvalidParams(format!("Invalid '{key}': expected string."))
        }),
    }
}

fn parse_optional_bool(
    args: Option<&JsonValue>,
    key: &str,
    default: bool,
) -> Result<bool, ToolCallError> {
    match args.and_then(|a| a.get(key)) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(val) => val.as_bool().ok_or_else(|| {
            ToolCallError::InvalidParams(format!("Invalid '{key}': expected boolean."))
        }),
    }
}

fn parse_bounded_positive_usize(
    args: Option<&JsonValue>,
    key: &str,
    default: usize,
    max_val: usize,
) -> Result<usize, ToolCallError> {
    match args.and_then(|a| a.get(key)) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(val) => val
            .as_i64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n >= 1)
            .map(|n| n.min(max_val))
            .ok_or_else(|| {
                ToolCallError::InvalidParams(format!("Invalid '{key}': expected integer >= 1."))
            }),
    }
}

fn parse_bounded_non_neg_usize(
    args: Option<&JsonValue>,
    key: &str,
    default: usize,
    max_val: usize,
) -> Result<usize, ToolCallError> {
    match args.and_then(|a| a.get(key)) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(val) => val
            .as_i64()
            .and_then(|n| usize::try_from(n).ok())
            .map(|n| n.min(max_val))
            .ok_or_else(|| {
                ToolCallError::InvalidParams(format!(
                    "Invalid '{key}': expected non-negative integer."
                ))
            }),
    }
}

fn parse_positive_u32(
    args: Option<&JsonValue>,
    key: &str,
    default: u32,
) -> Result<u32, ToolCallError> {
    match args.and_then(|a| a.get(key)) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(val) => val
            .as_i64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n >= 1)
            .ok_or_else(|| {
                ToolCallError::InvalidParams(format!("Invalid '{key}': expected integer >= 1."))
            }),
    }
}

fn parse_paths_arg(args: Option<&JsonValue>) -> Result<Vec<String>, ToolCallError> {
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

pub(super) fn resolve_confined_target_dir(
    repo_root: &Path,
    raw_target: &str,
) -> Result<PathBuf, ToolCallError> {
    let lower = raw_target.to_ascii_lowercase();
    if raw_target.starts_with(r"\\")
        || raw_target.starts_with("//")
        || lower.starts_with(r"\\?\unc\")
        || lower.starts_with("//?/unc/")
    {
        return Err(ToolCallError::InvalidParams(
            "Blocked UNC network path for 'target'.".to_string(),
        ));
    }

    let confined = canonicalize_confined(repo_root, Path::new(raw_target))
        .map_err(|e| ToolCallError::InvalidParams(format!("Invalid 'target': {e}")))?;
    if !confined.is_dir() {
        return Err(ToolCallError::Execution(format!(
            "Target directory '{}' does not exist or is not a directory.",
            raw_target
        )));
    }
    Ok(confined)
}

fn load_or_scan_graph_read_only(
    target_dir: &Path,
) -> Result<(RepoKnowledgeGraph, bool), ToolCallError> {
    let cache_path = target_dir.join(REPO_KNOWLEDGE_REL);
    if cache_path.is_file() {
        let raw =
            read_utf8_bounded_single_open(&cache_path, MAX_CACHE_FILE_BYTES).ok_or_else(|| {
                ToolCallError::Execution(format!(
                    "Unable to read cached knowledge graph '{}'.",
                    REPO_KNOWLEDGE_REL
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
        return Ok((graph, true));
    }

    let mut graph = RepoKnowledgeGraph::new();
    let files = collect_bounded_source_files(target_dir);
    let _ = graph.incremental_sync_files(1, &files);
    Ok((graph, false))
}

fn collect_bounded_source_files(target_dir: &Path) -> Vec<(String, String)> {
    let all_files = list_repo_files(target_dir, SCAN_SKIP_DIRS);
    let mut collected = Vec::new();

    for rel in all_files {
        if collected.len() >= MAX_SCAN_FILES {
            break;
        }
        if !is_scannable_knowledge_file(&rel) {
            continue;
        }
        let full = target_dir.join(&rel);
        if let Some(content) = read_utf8_bounded_single_open(&full, MAX_SCAN_FILE_BYTES) {
            collected.push((rel, content));
        }
    }
    collected
}

fn is_scannable_knowledge_file(rel: &str) -> bool {
    const EXTS: &[&str] = &[".rs", ".ts", ".tsx", ".py", ".md"];
    EXTS.iter().any(|ext| rel.ends_with(ext))
}

pub(super) fn hit_to_json(hit: &RetrievalHit) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("fact_id".to_string(), JsonValue::Str(hit.fact_id.clone()));
    obj.insert(
        "kind".to_string(),
        JsonValue::Str(hit.kind.as_str().to_string()),
    );
    obj.insert(
        "subject_path".to_string(),
        JsonValue::Str(hit.subject_path.clone()),
    );
    obj.insert("summary".to_string(), JsonValue::Str(hit.summary.clone()));
    obj.insert(
        "score".to_string(),
        JsonValue::Int(i64::try_from(hit.score).unwrap_or(i64::MAX)),
    );
    obj.insert(
        "token_estimate".to_string(),
        usize_to_json(hit.token_estimate),
    );
    JsonValue::Object(obj)
}

fn skill_to_json(skill: &CondensedSkillArtifact) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("name".to_string(), JsonValue::Str(skill.name.clone()));
    obj.insert("title".to_string(), JsonValue::Str(skill.title.clone()));
    obj.insert(
        "description".to_string(),
        JsonValue::Str(skill.description.clone()),
    );
    obj.insert(
        "markdown".to_string(),
        JsonValue::Str(skill.markdown.clone()),
    );
    obj.insert(
        "estimated_tokens".to_string(),
        usize_to_json(skill.estimated_tokens),
    );
    obj.insert(
        "source_fact_count".to_string(),
        usize_to_json(skill.source_fact_count),
    );
    JsonValue::Object(obj)
}

pub(super) fn usize_to_json(value: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(value).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use interlinked_core::registry::Registry;
    use interlinked_cortex::DistilledFactKind;

    use super::*;
    use crate::server::{
        EvidenceSpillStore, ProgressiveGateway, handle_rpc_request, handle_rpc_request_with_gateway,
    };

    static KNOWLEDGE_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRepo {
        path: PathBuf,
    }

    impl TempRepo {
        fn new(label: &str) -> Result<Self, String> {
            let seq = KNOWLEDGE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-mcp-knowledge-{label}-{}-{seq}",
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
        Registry::with_live_root(PathBuf::from("/nonexistent-interlinked-knowledge-reg"))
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
    fn direct_tools_call_reads_persisted_cache_and_distills_skills() -> Result<(), String> {
        let dir = TempRepo::new("cached")?;
        let reg = test_registry();

        let mut graph = RepoKnowledgeGraph::new();
        for epoch in 1..=3 {
            graph.ingest_fact(
                DistilledFactKind::BugRootCause,
                "src/auth_flow.rs",
                [0x42; 32],
                epoch,
                "Verify JWT expiration and issuer claim before authorizing request",
            );
        }
        graph.ingest_fact(
            DistilledFactKind::ArchitectureDecision,
            "README.md",
            [0x19; 32],
            1,
            "All MCP knowledge endpoints remain strictly read-only",
        );

        let agents_dir = dir.path().join(".agents");
        fs::create_dir_all(&agents_dir).map_err(|e| format!("mkdir .agents: {e}"))?;
        fs::write(
            agents_dir.join("repo_knowledge.json"),
            graph.to_json().to_pretty_string(),
        )
        .map_err(|e| format!("write cache: {e}"))?;

        let req = build_tool_call(
            1,
            "interlinked_knowledge",
            r#"{"query":"JWT expiration issuer","max_tokens":200,"distill_preview":true,"min_occurrences":2}"#,
        )?;
        let resp = handle_rpc_request(&req, dir.path(), &reg)
            .ok_or_else(|| "expected JSON-RPC response".to_string())?;
        let sc = extract_structured(&resp)?;

        assert_eq!(sc.get("loaded_from_cache"), Some(&JsonValue::Bool(true)));
        assert_eq!(sc.get("active_facts"), Some(&JsonValue::Int(2)));

        let hits = sc
            .get("hits")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing hits array".to_string())?;
        assert!(!hits.is_empty());
        assert!(
            hits[0]
                .get("summary")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("JWT expiration"))
        );

        let hit_tokens = sc
            .get("hit_tokens")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing hit_tokens".to_string())?;
        assert!(hit_tokens <= 200);

        let skills = sc
            .get("condensed_skills")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing condensed_skills".to_string())?;
        assert_eq!(skills.len(), 1);
        let skill_desc = skills[0]
            .get("description")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "missing skill description".to_string())?;
        assert!(skill_desc.chars().count() <= 160);
        let skill_tokens = skills[0]
            .get("estimated_tokens")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing skill estimated_tokens".to_string())?;
        assert!(skill_tokens <= 200);

        Ok(())
    }

    #[test]
    fn compact_gateway_discovers_and_executes_knowledge_tool_read_only() -> Result<(), String> {
        let dir = TempRepo::new("gateway-scan")?;
        let reg = test_registry();
        let mut gw = ProgressiveGateway::new();
        let mut spill = EvidenceSpillStore::new();

        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).map_err(|e| format!("mkdir src: {e}"))?;
        fs::write(
            src_dir.join("ledger.rs"),
            "pub fn reconcile_ledger() {}\n// TODO: verify idempotent replay\n// TODO: check nonce window\n",
        )
        .map_err(|e| format!("write ledger.rs: {e}"))?;
        fs::write(
            dir.path().join("README.md"),
            "# Ledger Service\nDeterministic read-only knowledge projection.\n",
        )
        .map_err(|e| format!("write README.md: {e}"))?;

        // Discover via interlinked_search_tools (compact gateway alias) AND interlinked_find_tools.
        for (req_id, tool_name) in [
            (1, "interlinked_search_tools"),
            (2, "interlinked_find_tools"),
        ] {
            let search_req = build_tool_call(
                req_id,
                tool_name,
                r#"{"query":"knowledge distill","limit":5}"#,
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
                        == Some("interlinked_knowledge")),
                "expected {tool_name} to discover interlinked_knowledge"
            );
        }

        // Execute via interlinked_call_tool in-memory without writing .agents/repo_knowledge.json.
        let call_req = build_tool_call(
            3,
            "interlinked_call_tool",
            r#"{"name":"interlinked_knowledge","arguments":{"query":"reconcile_ledger","max_tokens":300,"distill_preview":true,"min_occurrences":1}}"#,
        )?;
        let call_resp =
            handle_rpc_request_with_gateway(&call_req, dir.path(), &reg, &mut gw, &mut spill)
                .ok_or_else(|| "expected call response".to_string())?;
        let sc = extract_structured(&call_resp)?;

        assert_eq!(sc.get("loaded_from_cache"), Some(&JsonValue::Bool(false)));
        let active_facts = sc
            .get("active_facts")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing active_facts".to_string())?;
        assert!(active_facts >= 2);
        assert!(
            !dir.path().join(".agents/repo_knowledge.json").exists(),
            "interlinked_knowledge must remain strictly read-only"
        );

        let hits = sc
            .get("hits")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing hits".to_string())?;
        assert!(hits.iter().any(|h| {
            h.get("summary")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("reconcile_ledger"))
        }));
        let skills = sc
            .get("condensed_skills")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing condensed_skills".to_string())?;
        assert!(!skills.is_empty());

        // Path traversal target must be rejected cleanly.
        let escape_req = build_tool_call(
            4,
            "interlinked_knowledge",
            r#"{"target":"../outside-repo"}"#,
        )?;
        let escape_resp = handle_rpc_request(&escape_req, dir.path(), &reg)
            .ok_or_else(|| "expected escape error response".to_string())?;
        assert!(escape_resp.get("error").is_some());

        Ok(())
    }

    #[test]
    fn knowledge_tool_with_include_provisioned_skills_returns_hits_and_ranked_skills_within_budget()
    -> Result<(), String> {
        let dir = TempRepo::new("unified-provision")?;
        let reg = test_registry();

        let mut graph = RepoKnowledgeGraph::new();
        for epoch in 1..=3 {
            graph.ingest_fact(
                DistilledFactKind::BugRootCause,
                "crates/crypto/src/kem.rs",
                [0x55; 32],
                epoch,
                "Enforce constant-time ML-KEM rejection path for tampered ciphertexts",
            );
        }
        graph.ingest_fact(
            DistilledFactKind::ArchitectureDecision,
            "crates/crypto/src/lib.rs",
            [0x66; 32],
            4,
            "Use pure Rust ML-KEM and ML-DSA primitives with zero unsafe code",
        );

        let agents_dir = dir.path().join(".agents");
        fs::create_dir_all(&agents_dir).map_err(|e| format!("mkdir .agents: {e}"))?;
        fs::write(
            agents_dir.join("repo_knowledge.json"),
            graph.to_json().to_pretty_string(),
        )
        .map_err(|e| format!("write cache: {e}"))?;

        let req = build_tool_call(
            1,
            "interlinked_knowledge",
            r#"{"query":"rust crypto pqc ML-KEM","paths":["crates/crypto/src/kem.rs"],"max_tokens":1100,"include_provisioned_skills":true,"max_skills":4}"#,
        )?;
        let resp = handle_rpc_request(&req, dir.path(), &reg)
            .ok_or_else(|| "expected JSON-RPC response".to_string())?;
        let sc = extract_structured(&resp)?;

        assert_eq!(sc.get("loaded_from_cache"), Some(&JsonValue::Bool(true)));
        let hits = sc
            .get("hits")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing hits array".to_string())?;
        assert!(hits.iter().any(|h| {
            h.get("summary")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("ML-KEM"))
        }));
        let hit_tokens = sc
            .get("hit_tokens")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing hit_tokens".to_string())?;
        assert!(hit_tokens <= 1_100);

        let prov = sc
            .get("provisioned_skills")
            .ok_or_else(|| "missing provisioned_skills object".to_string())?;
        let catalog_count = prov
            .get("catalog_skill_count")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing catalog_skill_count".to_string())?;
        assert!(catalog_count > 50);

        let total_tokens = prov
            .get("total_tokens")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing provisioned total_tokens".to_string())?;
        assert!(total_tokens <= 1_100);
        assert!(
            prov.get("dropped_for_budget")
                .and_then(JsonValue::as_i64)
                .is_some_and(|n| n >= 0)
        );

        let skills = prov
            .get("skills")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "missing provisioned skills array".to_string())?;
        assert!(!skills.is_empty());
        assert!(skills.len() <= 4);
        assert!(
            skills
                .iter()
                .any(|s| s.get("source").and_then(JsonValue::as_str) == Some("condensed")),
            "expected condensed distilled skill in provisioned_skills"
        );
        assert!(
            skills.iter().any(|s| {
                s.get("source")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|src| src.starts_with("templates/"))
            }),
            "expected embedded catalog skill in provisioned_skills"
        );

        // Default include_provisioned_skills=false omits provisioned_skills.
        let default_req = build_tool_call(
            2,
            "interlinked_knowledge",
            r#"{"query":"ML-KEM","max_tokens":400}"#,
        )?;
        let default_resp = handle_rpc_request(&default_req, dir.path(), &reg)
            .ok_or_else(|| "expected default JSON-RPC response".to_string())?;
        let default_sc = extract_structured(&default_resp)?;
        assert!(default_sc.get("provisioned_skills").is_none());

        Ok(())
    }
}
