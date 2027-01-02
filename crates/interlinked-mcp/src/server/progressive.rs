//! Progressive MCP Gateway (4-tool compact meta-catalog) and 80 KiB bounded FIFO
//! evidence spill store (`interlinked://evidence/<seq>-<tool>`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use interlinked_core::json::JsonValue;

use super::framing::{rpc_error, rpc_ok};

/// Maximum inline MCP tool response text payload before spilling to `interlinked://evidence/`.
pub const MAX_INLINE_MCP_RESPONSE_BYTES: usize = 80 * 1024;

/// URI prefix for spilled oversized MCP tool responses readable via `resources/read`.
pub const EVIDENCE_URI_PREFIX: &str = "interlinked://evidence/";

const DEFAULT_MAX_SPILL_ENTRIES: usize = 64;
const DEFAULT_MAX_SPILL_TOTAL_BYTES: usize = 8 * 1024 * 1024;
const SPILL_PREVIEW_MAX_BYTES: usize = 1024;
const MAX_SANITIZED_TOOL_SEGMENT_LEN: usize = 48;
const DEFAULT_FIND_LIMIT: usize = 10;
const MAX_FIND_LIMIT: usize = 50;

/// Logical grouping of MCP tools for progressive discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToolsetId {
    Core,
    Security,
    Drongo,
    Cortex,
    Catalog,
    Eval,
}

impl ToolsetId {
    /// Returns the canonical lowercase string identifier for this toolset.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Security => "security",
            Self::Drongo => "drongo",
            Self::Cortex => "cortex",
            Self::Catalog => "catalog",
            Self::Eval => "eval",
        }
    }

    /// Parses a toolset identifier case-insensitively.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "core" => Some(Self::Core),
            "security" => Some(Self::Security),
            "drongo" => Some(Self::Drongo),
            "cortex" => Some(Self::Cortex),
            "catalog" => Some(Self::Catalog),
            "eval" => Some(Self::Eval),
            _ => None,
        }
    }

    /// Returns all toolsets in deterministic order.
    pub const fn all() -> &'static [Self] {
        &[
            Self::Core,
            Self::Security,
            Self::Drongo,
            Self::Cortex,
            Self::Catalog,
            Self::Eval,
        ]
    }

    /// Classifies an MCP tool name into its owning `ToolsetId`.
    pub fn classify_tool_name(name: &str) -> Self {
        match name {
            "interlinked_autonomy_simulate"
            | "interlinked_check_diff"
            | "interlinked_scan_skills" => Self::Security,
            "interlinked_hotspots"
            | "interlinked_fault_localize"
            | "interlinked_query_symbol_contract"
            | "interlinked_submit_ast_patch" => Self::Drongo,
            "interlinked_get_shard"
            | "interlinked_transition"
            | "interlinked_knowledge"
            | "interlinked_provision_skills"
            | "interlinked_plan_task" => Self::Cortex,
            "interlinked_get_rule" | "interlinked_list_packs" | "interlinked_catalog" => {
                Self::Catalog
            }
            "interlinked_receipt" | "interlinked_distill" | "interlinked_matrix" => Self::Eval,
            _ => Self::Core,
        }
    }
}

/// Stateful progressive-disclosure MCP gateway tracking enabled toolsets.
#[derive(Debug, Clone)]
pub struct ProgressiveGateway {
    enabled: BTreeSet<ToolsetId>,
}

impl Default for ProgressiveGateway {
    fn default() -> Self {
        Self::new()
    }
}

impl ProgressiveGateway {
    /// Creates a gateway with only `ToolsetId::Core` enabled.
    pub fn new() -> Self {
        let mut enabled = BTreeSet::new();
        enabled.insert(ToolsetId::Core);
        Self { enabled }
    }

    /// Returns whether `toolset` is currently enabled.
    pub fn is_enabled(&self, toolset: ToolsetId) -> bool {
        self.enabled.contains(&toolset)
    }

    /// Returns the enabled toolsets in deterministic sorted order.
    pub fn enabled_toolsets(&self) -> &BTreeSet<ToolsetId> {
        &self.enabled
    }

    /// Builds the 4-tool compact meta-catalog serialized strictly under 2,500 bytes.
    pub fn build_compact_tools_list() -> JsonValue {
        let tools = vec![
            compact_tool_spec(
                "interlinked_list_toolsets",
                "List toolset groups, tool counts, and enabled status.",
                compact_object_schema(&[], &[]),
            ),
            compact_tool_spec(
                "interlinked_find_tools",
                "Search full tool catalog by keywords over names and descriptions.",
                compact_object_schema(
                    &[
                        ("query", "string", "Search query tokens."),
                        ("limit", "integer", "Max matches (default 10)."),
                    ],
                    &["query"],
                ),
            ),
            compact_tool_spec(
                "interlinked_describe_tool",
                "Return full inputSchema and metadata for one tool by exact name.",
                compact_object_schema(&[("name", "string", "Exact tool name.")], &["name"]),
            ),
            compact_tool_spec(
                "interlinked_call_tool",
                "Invoke a tool by name; payloads >80KiB spill to interlinked://evidence/.",
                compact_object_schema(
                    &[
                        ("name", "string", "Target tool name."),
                        ("arguments", "object", "Target tool arguments."),
                    ],
                    &["name"],
                ),
            ),
        ];

        let mut root = BTreeMap::new();
        root.insert("tools".to_string(), JsonValue::Array(tools));
        JsonValue::Object(root)
    }

    /// Summarizes every toolset with its enabled status, tool count, and tool names.
    pub fn list_toolsets(&self, full_catalog: &JsonValue) -> JsonValue {
        let mut grouped: BTreeMap<ToolsetId, Vec<String>> = BTreeMap::new();
        let mut total_tools = 0usize;

        if let Some(tools) = full_catalog.get("tools").and_then(JsonValue::as_array) {
            for tool in tools {
                let Some(name) = tool.get("name").and_then(JsonValue::as_str) else {
                    continue;
                };
                let ts = ToolsetId::classify_tool_name(name);
                grouped.entry(ts).or_default().push(name.to_string());
                total_tools += 1;
            }
        }

        let mut toolsets = Vec::with_capacity(ToolsetId::all().len());
        for &ts in ToolsetId::all() {
            let names = grouped.remove(&ts).unwrap_or_default();
            let mut entry = BTreeMap::new();
            entry.insert("id".to_string(), JsonValue::Str(ts.as_str().to_string()));
            entry.insert(
                "enabled".to_string(),
                JsonValue::Bool(self.enabled.contains(&ts)),
            );
            entry.insert(
                "toolCount".to_string(),
                JsonValue::Int(i64::try_from(names.len()).unwrap_or(i64::MAX)),
            );
            entry.insert(
                "tools".to_string(),
                JsonValue::Array(names.into_iter().map(JsonValue::Str).collect()),
            );
            toolsets.push(JsonValue::Object(entry));
        }

        let mut root = BTreeMap::new();
        root.insert(
            "enabledCount".to_string(),
            JsonValue::Int(i64::try_from(self.enabled.len()).unwrap_or(i64::MAX)),
        );
        root.insert(
            "totalTools".to_string(),
            JsonValue::Int(i64::try_from(total_tools).unwrap_or(i64::MAX)),
        );
        root.insert("toolsets".to_string(), JsonValue::Array(toolsets));
        JsonValue::Object(root)
    }

    /// Enables `toolset`. Returns `true` if newly enabled, `false` if already enabled.
    pub fn enable_toolset(&mut self, toolset: ToolsetId) -> bool {
        self.enabled.insert(toolset)
    }

    /// Performs case-insensitive token scoring over tool names and descriptions.
    pub fn find_tools(&self, full_catalog: &JsonValue, query: &str, limit: usize) -> JsonValue {
        let query_lower = query.trim().to_ascii_lowercase();
        let tokens = tokenize_ascii(&query_lower);
        let mut ranked = collect_ranked_tools(full_catalog, &query_lower, &tokens, &self.enabled);
        ranked.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.name.cmp(&b.name)));
        ranked.truncate(limit);

        let match_count = ranked.len();
        let matches = ranked.into_iter().map(RankedTool::into_json).collect();

        let mut root = BTreeMap::new();
        root.insert("query".to_string(), JsonValue::Str(query.to_string()));
        root.insert(
            "matchCount".to_string(),
            JsonValue::Int(i64::try_from(match_count).unwrap_or(i64::MAX)),
        );
        root.insert("matches".to_string(), JsonValue::Array(matches));
        JsonValue::Object(root)
    }

    /// Returns the full tool schema and metadata for `name`, enriched with toolset status.
    pub fn describe_tool(&self, full_catalog: &JsonValue, name: &str) -> Option<JsonValue> {
        let tools = full_catalog.get("tools").and_then(JsonValue::as_array)?;
        let found = tools
            .iter()
            .find(|t| t.get("name").and_then(JsonValue::as_str) == Some(name))?;
        let mut described = found.clone();
        if let Some(obj) = described.as_object_mut() {
            let ts = ToolsetId::classify_tool_name(name);
            obj.insert(
                "toolset".to_string(),
                JsonValue::Str(ts.as_str().to_string()),
            );
            obj.insert("enabled".to_string(), JsonValue::Bool(self.is_enabled(ts)));
        }
        Some(described)
    }
}

/// Outcome of evaluating an MCP tool response against the inline byte budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpillOutcome {
    /// Payload fits within the inline byte threshold.
    Inline(String),
    /// Payload exceeded the threshold and was spilled to `uri`.
    Spilled {
        uri: String,
        total_bytes: usize,
        preview: String,
    },
}

/// Bounded FIFO ring store holding oversized MCP tool response payloads.
#[derive(Debug, Clone)]
pub struct EvidenceSpillStore {
    max_entries: usize,
    max_total_bytes: usize,
    inline_threshold_bytes: usize,
    next_seq: u64,
    total_bytes: usize,
    order: VecDeque<String>,
    entries: BTreeMap<String, String>,
}

impl Default for EvidenceSpillStore {
    fn default() -> Self {
        Self::new()
    }
}

impl EvidenceSpillStore {
    /// Creates a spill store with default limits (64 entries, 8 MiB total, 80 KiB inline cap).
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_MAX_SPILL_ENTRIES,
            DEFAULT_MAX_SPILL_TOTAL_BYTES,
            MAX_INLINE_MCP_RESPONSE_BYTES,
        )
    }

    /// Creates a spill store with explicit entry, total-byte, and inline-threshold limits.
    pub fn with_limits(
        max_entries: usize,
        max_total_bytes: usize,
        inline_threshold_bytes: usize,
    ) -> Self {
        Self {
            max_entries,
            max_total_bytes,
            inline_threshold_bytes,
            next_seq: 1,
            total_bytes: 0,
            order: VecDeque::new(),
            entries: BTreeMap::new(),
        }
    }

    /// Returns the configured inline byte threshold.
    pub fn inline_threshold_bytes(&self) -> usize {
        self.inline_threshold_bytes
    }

    /// Returns the total bytes currently stored across retained evidence entries.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns the number of currently retained evidence entries.
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Returns `true` when no evidence entries are stored.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Spills `payload` into the FIFO ring if `payload.len() > inline_threshold_bytes`.
    pub fn spill_if_oversized(&mut self, tool_name: &str, payload: String) -> SpillOutcome {
        if payload.len() <= self.inline_threshold_bytes {
            return SpillOutcome::Inline(payload);
        }

        let total_bytes = payload.len();
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let sanitized = sanitize_tool_segment(tool_name);
        let uri = format!("{EVIDENCE_URI_PREFIX}{seq}-{sanitized}");
        let preview = build_utf8_preview(&payload, SPILL_PREVIEW_MAX_BYTES);

        self.evict_for_incoming(total_bytes);
        if self.max_entries > 0 && total_bytes <= self.max_total_bytes {
            self.total_bytes = self.total_bytes.saturating_add(total_bytes);
            self.order.push_back(uri.clone());
            self.entries.insert(uri.clone(), payload);
        }

        SpillOutcome::Spilled {
            uri,
            total_bytes,
            preview,
        }
    }

    /// Reads a previously spilled payload verbatim by URI.
    pub fn read_evidence(&self, uri: &str) -> Option<&str> {
        self.entries.get(uri).map(String::as_str)
    }

    /// Lists retained evidence URIs in oldest-to-newest FIFO order.
    pub fn list_uris(&self) -> Vec<String> {
        self.order.iter().cloned().collect()
    }

    fn evict_for_incoming(&mut self, incoming_bytes: usize) {
        while !self.order.is_empty() {
            let over_entries = self.max_entries == 0 || self.order.len() >= self.max_entries;
            let over_bytes = self.total_bytes.saturating_add(incoming_bytes) > self.max_total_bytes;
            if !over_entries && !over_bytes {
                break;
            }
            if let Some(oldest_uri) = self.order.pop_front()
                && let Some(removed) = self.entries.remove(&oldest_uri)
            {
                self.total_bytes = self.total_bytes.saturating_sub(removed.len());
            }
        }
    }
}

pub(super) enum GatewayToolDispatch {
    Handled(JsonValue),
    Forward {
        inner_name: String,
        inner_params: JsonValue,
    },
    Passthrough(String),
}

pub(super) fn dispatch_meta_tool(
    req_id: &JsonValue,
    params: Option<&JsonValue>,
    full_catalog: &JsonValue,
    gateway: &mut ProgressiveGateway,
) -> GatewayToolDispatch {
    let Some(name) = params
        .and_then(|p| p.get("name"))
        .and_then(JsonValue::as_str)
    else {
        return GatewayToolDispatch::Handled(rpc_error(
            req_id.clone(),
            -32602,
            "Invalid params: missing tool 'name'",
        ));
    };
    let args = params.and_then(|p| p.get("arguments"));

    match name {
        "interlinked_list_toolsets" => {
            let payload = gateway.list_toolsets(full_catalog);
            GatewayToolDispatch::Handled(rpc_ok(
                req_id.clone(),
                wrap_gateway_tool_result(payload, false),
            ))
        }
        "interlinked_enable_toolset" => {
            GatewayToolDispatch::Handled(handle_enable_toolset_call(req_id, args, gateway))
        }
        "interlinked_find_tools" | "interlinked_search_tools" => GatewayToolDispatch::Handled(
            handle_find_tools_call(req_id, args, full_catalog, gateway),
        ),
        "interlinked_describe_tool" => GatewayToolDispatch::Handled(handle_describe_tool_call(
            req_id,
            args,
            full_catalog,
            gateway,
        )),
        "interlinked_call_tool" => handle_call_tool_meta(req_id, args, full_catalog, gateway),
        _ => GatewayToolDispatch::Passthrough(name.to_string()),
    }
}

pub(super) fn is_evidence_read_request(params: Option<&JsonValue>) -> bool {
    params
        .and_then(|p| p.get("uri"))
        .and_then(JsonValue::as_str)
        .is_some_and(|uri| uri.starts_with(EVIDENCE_URI_PREFIX))
}

pub(super) fn handle_evidence_read(
    req_id: JsonValue,
    params: Option<&JsonValue>,
    spill_store: &EvidenceSpillStore,
) -> JsonValue {
    let Some(uri) = params
        .and_then(|p| p.get("uri"))
        .and_then(JsonValue::as_str)
    else {
        return rpc_error(req_id, -32602, "Invalid params: missing string 'uri'");
    };
    let Some(text) = spill_store.read_evidence(uri) else {
        return rpc_error(
            req_id,
            -32602,
            &format!("Invalid params: unknown or evicted evidence URI '{uri}'"),
        );
    };

    let mime_type = if text.starts_with('{') || text.starts_with('[') {
        "application/json"
    } else {
        "text/plain"
    };

    let mut item = BTreeMap::new();
    item.insert("uri".to_string(), JsonValue::Str(uri.to_string()));
    item.insert(
        "mimeType".to_string(),
        JsonValue::Str(mime_type.to_string()),
    );
    item.insert("text".to_string(), JsonValue::Str(text.to_string()));

    let mut result = BTreeMap::new();
    result.insert(
        "contents".to_string(),
        JsonValue::Array(vec![JsonValue::Object(item)]),
    );
    rpc_ok(req_id, JsonValue::Object(result))
}

pub(super) fn maybe_spill_rpc_response(
    resp: JsonValue,
    tool_name: &str,
    spill_store: &mut EvidenceSpillStore,
) -> JsonValue {
    let Some(result) = resp.get("result") else {
        return resp;
    };
    let Some(text) = first_text_block(result) else {
        return resp;
    };
    if text.len() <= spill_store.inline_threshold_bytes() {
        return resp;
    }

    let is_error = result
        .get("isError")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let outcome = spill_store.spill_if_oversized(tool_name, text.to_string());
    let SpillOutcome::Spilled {
        uri,
        total_bytes,
        preview,
    } = outcome
    else {
        return resp;
    };

    let mut spill_obj = BTreeMap::new();
    spill_obj.insert("spilled".to_string(), JsonValue::Bool(true));
    spill_obj.insert("uri".to_string(), JsonValue::Str(uri));
    spill_obj.insert("tool".to_string(), JsonValue::Str(tool_name.to_string()));
    spill_obj.insert(
        "totalBytes".to_string(),
        JsonValue::Int(i64::try_from(total_bytes).unwrap_or(i64::MAX)),
    );
    spill_obj.insert("preview".to_string(), JsonValue::Str(preview));

    let req_id = resp.get("id").cloned().unwrap_or(JsonValue::Null);
    rpc_ok(
        req_id,
        wrap_gateway_tool_result(JsonValue::Object(spill_obj), is_error),
    )
}

fn handle_enable_toolset_call(
    req_id: &JsonValue,
    args: Option<&JsonValue>,
    gateway: &mut ProgressiveGateway,
) -> JsonValue {
    let raw = args
        .and_then(|a| a.get("toolset").or_else(|| a.get("id")))
        .and_then(JsonValue::as_str);
    let Some(raw_ts) = raw else {
        return rpc_error(
            req_id.clone(),
            -32602,
            "Invalid params: missing string 'toolset'",
        );
    };
    let Some(ts) = ToolsetId::parse(raw_ts) else {
        return rpc_error(
            req_id.clone(),
            -32602,
            &format!("Invalid params: unknown toolset '{raw_ts}'"),
        );
    };

    let newly_enabled = gateway.enable_toolset(ts);
    let enabled_list = gateway
        .enabled_toolsets()
        .iter()
        .map(|id| JsonValue::Str(id.as_str().to_string()))
        .collect();

    let mut payload = BTreeMap::new();
    payload.insert(
        "toolset".to_string(),
        JsonValue::Str(ts.as_str().to_string()),
    );
    payload.insert("newlyEnabled".to_string(), JsonValue::Bool(newly_enabled));
    payload.insert("enabled".to_string(), JsonValue::Bool(true));
    payload.insert(
        "enabledToolsets".to_string(),
        JsonValue::Array(enabled_list),
    );
    rpc_ok(
        req_id.clone(),
        wrap_gateway_tool_result(JsonValue::Object(payload), false),
    )
}

fn handle_find_tools_call(
    req_id: &JsonValue,
    args: Option<&JsonValue>,
    full_catalog: &JsonValue,
    gateway: &ProgressiveGateway,
) -> JsonValue {
    let Some(query) = args
        .and_then(|a| a.get("query"))
        .and_then(JsonValue::as_str)
    else {
        return rpc_error(
            req_id.clone(),
            -32602,
            "Invalid params: missing string 'query'",
        );
    };
    let limit = args
        .and_then(|a| a.get("limit"))
        .and_then(JsonValue::as_i64)
        .and_then(|v| usize::try_from(v).ok())
        .map_or(DEFAULT_FIND_LIMIT, |n| n.clamp(1, MAX_FIND_LIMIT));

    let payload = gateway.find_tools(full_catalog, query, limit);
    rpc_ok(req_id.clone(), wrap_gateway_tool_result(payload, false))
}

fn handle_describe_tool_call(
    req_id: &JsonValue,
    args: Option<&JsonValue>,
    full_catalog: &JsonValue,
    gateway: &ProgressiveGateway,
) -> JsonValue {
    let Some(target) = args.and_then(|a| a.get("name")).and_then(JsonValue::as_str) else {
        return rpc_error(
            req_id.clone(),
            -32602,
            "Invalid params: missing string 'name'",
        );
    };
    match gateway.describe_tool(full_catalog, target) {
        Some(spec) => rpc_ok(req_id.clone(), wrap_gateway_tool_result(spec, false)),
        None => rpc_error(req_id.clone(), -32602, &format!("Unknown tool: {target}")),
    }
}

fn handle_call_tool_meta(
    req_id: &JsonValue,
    args: Option<&JsonValue>,
    full_catalog: &JsonValue,
    gateway: &mut ProgressiveGateway,
) -> GatewayToolDispatch {
    let Some(inner_name) = args.and_then(|a| a.get("name")).and_then(JsonValue::as_str) else {
        return GatewayToolDispatch::Handled(rpc_error(
            req_id.clone(),
            -32602,
            "Invalid params: missing string 'name'",
        ));
    };
    if inner_name == "interlinked_call_tool" {
        return GatewayToolDispatch::Handled(rpc_error(
            req_id.clone(),
            -32602,
            "Invalid params: recursive interlinked_call_tool is not allowed",
        ));
    }
    let inner_args = match args.and_then(|a| a.get("arguments")) {
        Some(val) if val.as_object().is_some() => val.clone(),
        Some(_) => {
            return GatewayToolDispatch::Handled(rpc_error(
                req_id.clone(),
                -32602,
                "Invalid params: 'arguments' must be an object",
            ));
        }
        None => JsonValue::object(),
    };

    let mut inner_params = BTreeMap::new();
    inner_params.insert("name".to_string(), JsonValue::Str(inner_name.to_string()));
    inner_params.insert("arguments".to_string(), inner_args);
    let inner_params_val = JsonValue::Object(inner_params);

    if matches!(
        inner_name,
        "interlinked_list_toolsets"
            | "interlinked_enable_toolset"
            | "interlinked_find_tools"
            | "interlinked_search_tools"
            | "interlinked_describe_tool"
    ) {
        return dispatch_meta_tool(req_id, Some(&inner_params_val), full_catalog, gateway);
    }

    GatewayToolDispatch::Forward {
        inner_name: inner_name.to_string(),
        inner_params: inner_params_val,
    }
}

fn first_text_block(result: &JsonValue) -> Option<&str> {
    result
        .get("content")
        .and_then(JsonValue::as_array)
        .and_then(|items| items.first())
        .and_then(|first| first.get("text"))
        .and_then(JsonValue::as_str)
}

fn wrap_gateway_tool_result(payload: JsonValue, is_error: bool) -> JsonValue {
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

struct RankedTool {
    name: String,
    toolset: ToolsetId,
    enabled: bool,
    score: i64,
    description: String,
}

impl RankedTool {
    fn into_json(self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("name".to_string(), JsonValue::Str(self.name));
        obj.insert(
            "toolset".to_string(),
            JsonValue::Str(self.toolset.as_str().to_string()),
        );
        obj.insert("enabled".to_string(), JsonValue::Bool(self.enabled));
        obj.insert("score".to_string(), JsonValue::Int(self.score));
        obj.insert("description".to_string(), JsonValue::Str(self.description));
        JsonValue::Object(obj)
    }
}

fn collect_ranked_tools(
    full_catalog: &JsonValue,
    query_lower: &str,
    tokens: &[String],
    enabled: &BTreeSet<ToolsetId>,
) -> Vec<RankedTool> {
    let Some(tools) = full_catalog.get("tools").and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for tool in tools {
        let Some(name) = tool.get("name").and_then(JsonValue::as_str) else {
            continue;
        };
        let description = tool
            .get("description")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let toolset = ToolsetId::classify_tool_name(name);
        let is_enabled = enabled.contains(&toolset);
        let score = score_tool(name, description, query_lower, tokens, is_enabled);
        if score > 0 {
            out.push(RankedTool {
                name: name.to_string(),
                toolset,
                enabled: is_enabled,
                score,
                description: description.to_string(),
            });
        }
    }
    out
}

fn score_tool(
    name: &str,
    description: &str,
    query_lower: &str,
    tokens: &[String],
    enabled: bool,
) -> i64 {
    if tokens.is_empty() {
        return if enabled { 2 } else { 1 };
    }
    let name_lower = name.to_ascii_lowercase();
    let desc_lower = description.to_ascii_lowercase();
    let name_tokens = tokenize_ascii(&name_lower);

    let mut score = 0i64;
    if name_lower == query_lower {
        score += 100;
    } else if !query_lower.is_empty() && name_lower.contains(query_lower) {
        score += 40;
    }

    for tok in tokens {
        if name_tokens.iter().any(|nt| nt == tok) {
            score += 20;
        } else if name_lower.contains(tok.as_str()) {
            score += 12;
        }
        if desc_lower.contains(tok.as_str()) {
            score += 5;
        }
    }

    if score > 0 && enabled {
        score += 1;
    }
    score
}

fn tokenize_ascii(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(str::to_string)
        .collect()
}

fn sanitize_tool_segment(tool_name: &str) -> String {
    let mut out = String::with_capacity(tool_name.len().min(MAX_SANITIZED_TOOL_SEGMENT_LEN));
    for ch in tool_name.chars() {
        if out.len() >= MAX_SANITIZED_TOOL_SEGMENT_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "tool".to_string()
    } else {
        out
    }
}

fn build_utf8_preview(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut preview = String::with_capacity(end + 3);
    preview.push_str(&text[..end]);
    preview.push_str("...");
    preview
}

fn compact_tool_spec(name: &str, description: &str, input_schema: JsonValue) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("name".to_string(), JsonValue::Str(name.to_string()));
    m.insert(
        "description".to_string(),
        JsonValue::Str(description.to_string()),
    );
    m.insert("inputSchema".to_string(), input_schema);
    JsonValue::Object(m)
}

fn compact_object_schema(props: &[(&str, &str, &str)], required: &[&str]) -> JsonValue {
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::server::{
        build_full_tool_catalog, handle_rpc_request, handle_rpc_request_with_gateway,
    };
    use interlinked_core::json::parse_json;
    use interlinked_core::registry::Registry;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempRepo {
        path: PathBuf,
    }

    impl TempRepo {
        fn new(label: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-mcp-prog-{label}-{}-{id}",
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

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn test_registry() -> Registry {
        Registry::with_live_root(PathBuf::from("/nonexistent-interlinked-prog-test-reg"))
    }

    fn rpc_tool_call(id: i64, name: &str, args_json: &str) -> JsonValue {
        let args = parse_json(args_json).unwrap();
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

    fn structured_result(resp: &JsonValue) -> &JsonValue {
        let res = resp.get("result").unwrap();
        assert_eq!(res.get("isError"), Some(&JsonValue::Bool(false)));
        res.get("structuredContent").unwrap()
    }

    #[test]
    fn compact_four_tool_catalog_is_strictly_under_2500_bytes() {
        let compact = ProgressiveGateway::build_compact_tools_list();
        let serialized = compact.to_compact_string();
        assert!(
            serialized.len() < 2_500,
            "compact catalog is {} bytes (must be < 2500)",
            serialized.len()
        );

        let tools = compact.get("tools").and_then(JsonValue::as_array).unwrap();
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(JsonValue::as_str))
            .collect();
        assert_eq!(
            names,
            vec![
                "interlinked_list_toolsets",
                "interlinked_find_tools",
                "interlinked_describe_tool",
                "interlinked_call_tool",
            ]
        );
    }

    #[test]
    fn tools_list_compact_flag_switches_catalog_without_regressing_default() {
        let dir = TempRepo::new("compact-flag");
        let reg = test_registry();

        let default_req = parse_json(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
        let default_resp = handle_rpc_request(&default_req, dir.path(), &reg).unwrap();
        let default_tools = default_resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(default_tools.len(), 19);

        let compact_req = parse_json(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"compact":true}}"#,
        )
        .unwrap();
        let compact_resp = handle_rpc_request(&compact_req, dir.path(), &reg).unwrap();
        let compact_tools = compact_resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(compact_tools.len(), 4);
    }

    #[test]
    fn toolset_id_parse_and_classification_cover_all_groups() {
        assert_eq!(ToolsetId::all().len(), 6);
        for &ts in ToolsetId::all() {
            assert_eq!(ToolsetId::parse(ts.as_str()), Some(ts));
            assert_eq!(ToolsetId::parse(&ts.as_str().to_uppercase()), Some(ts));
        }
        assert_eq!(ToolsetId::parse("unknown"), None);
        assert_eq!(
            ToolsetId::classify_tool_name("interlinked_status"),
            ToolsetId::Core
        );
        assert_eq!(
            ToolsetId::classify_tool_name("interlinked_check_diff"),
            ToolsetId::Security
        );
        assert_eq!(
            ToolsetId::classify_tool_name("interlinked_hotspots"),
            ToolsetId::Drongo
        );
        assert_eq!(
            ToolsetId::classify_tool_name("interlinked_get_shard"),
            ToolsetId::Cortex
        );
        assert_eq!(
            ToolsetId::classify_tool_name("interlinked_knowledge"),
            ToolsetId::Cortex
        );
        assert_eq!(
            ToolsetId::classify_tool_name("interlinked_provision_skills"),
            ToolsetId::Cortex
        );
        assert_eq!(
            ToolsetId::classify_tool_name("interlinked_plan_task"),
            ToolsetId::Cortex
        );
        assert_eq!(
            ToolsetId::classify_tool_name("interlinked_list_packs"),
            ToolsetId::Catalog
        );
        assert_eq!(
            ToolsetId::classify_tool_name("interlinked_matrix"),
            ToolsetId::Eval
        );
    }

    #[test]
    fn gateway_meta_tools_and_forwarding_work_end_to_end() {
        let dir = TempRepo::new("gateway-e2e");
        let reg = test_registry();
        let mut gw = ProgressiveGateway::new();
        let mut spill = EvidenceSpillStore::new();

        let list_resp = handle_rpc_request_with_gateway(
            &rpc_tool_call(1, "interlinked_list_toolsets", "{}"),
            dir.path(),
            &reg,
            &mut gw,
            &mut spill,
        )
        .unwrap();
        let list_sc = structured_result(&list_resp);
        assert_eq!(list_sc.get("enabledCount"), Some(&JsonValue::Int(1)));
        assert_eq!(list_sc.get("totalTools"), Some(&JsonValue::Int(26)));

        let en1 = handle_rpc_request_with_gateway(
            &rpc_tool_call(2, "interlinked_enable_toolset", r#"{"toolset":"drongo"}"#),
            dir.path(),
            &reg,
            &mut gw,
            &mut spill,
        )
        .unwrap();
        assert_eq!(
            structured_result(&en1).get("newlyEnabled"),
            Some(&JsonValue::Bool(true))
        );

        let en2 = handle_rpc_request_with_gateway(
            &rpc_tool_call(3, "interlinked_enable_toolset", r#"{"toolset":"drongo"}"#),
            dir.path(),
            &reg,
            &mut gw,
            &mut spill,
        )
        .unwrap();
        assert_eq!(
            structured_result(&en2).get("newlyEnabled"),
            Some(&JsonValue::Bool(false))
        );

        let find_resp = handle_rpc_request_with_gateway(
            &rpc_tool_call(
                4,
                "interlinked_find_tools",
                r#"{"query":"ochiai fault","limit":5}"#,
            ),
            dir.path(),
            &reg,
            &mut gw,
            &mut spill,
        )
        .unwrap();
        let first_match = structured_result(&find_resp)
            .get("matches")
            .and_then(JsonValue::as_array)
            .unwrap()
            .first()
            .unwrap();
        assert_eq!(
            first_match.get("name").and_then(JsonValue::as_str),
            Some("interlinked_fault_localize")
        );

        let desc_resp = handle_rpc_request_with_gateway(
            &rpc_tool_call(
                5,
                "interlinked_describe_tool",
                r#"{"name":"interlinked_matrix"}"#,
            ),
            dir.path(),
            &reg,
            &mut gw,
            &mut spill,
        )
        .unwrap();
        let desc_sc = structured_result(&desc_resp);
        assert_eq!(
            desc_sc.get("name").and_then(JsonValue::as_str),
            Some("interlinked_matrix")
        );
        assert!(desc_sc.get("inputSchema").is_some());

        let fwd_resp = handle_rpc_request_with_gateway(
            &rpc_tool_call(
                6,
                "interlinked_call_tool",
                r#"{"name":"interlinked_status","arguments":{}}"#,
            ),
            dir.path(),
            &reg,
            &mut gw,
            &mut spill,
        )
        .unwrap();
        let fwd_sc = structured_result(&fwd_resp);
        assert!(fwd_sc.get("version").is_some());
    }

    #[test]
    fn oversized_over_80kb_response_spills_and_reads_back_verbatim() {
        let dir = TempRepo::new("spill-80k");
        let reg = test_registry();
        let mut gw = ProgressiveGateway::new();
        let mut spill = EvidenceSpillStore::new();

        let big_line = "x".repeat(450);
        let big_content = (0..220)
            .map(|i| format!("line-{i:03}-{big_line}\n"))
            .collect::<String>();
        assert!(big_content.len() > MAX_INLINE_MCP_RESPONSE_BYTES);
        fs::write(dir.path().join("big.txt"), &big_content).unwrap();

        let call_req = rpc_tool_call(
            10,
            "interlinked_call_tool",
            r#"{"name":"interlinked_read_file","arguments":{"path":"big.txt","offset":1,"limit":300}}"#,
        );
        let resp =
            handle_rpc_request_with_gateway(&call_req, dir.path(), &reg, &mut gw, &mut spill)
                .unwrap();
        let sc = structured_result(&resp);
        assert_eq!(sc.get("spilled"), Some(&JsonValue::Bool(true)));
        let uri = sc.get("uri").and_then(JsonValue::as_str).unwrap();
        assert!(uri.starts_with(EVIDENCE_URI_PREFIX));
        let total_bytes = sc.get("totalBytes").and_then(JsonValue::as_i64).unwrap();
        assert!(usize::try_from(total_bytes).unwrap() > MAX_INLINE_MCP_RESPONSE_BYTES);
        assert!(resp.to_compact_string().len() < 4_096);

        let read_req = parse_json(&format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"resources/read","params":{{"uri":"{uri}"}}}}"#
        ))
        .unwrap();
        let read_resp =
            handle_rpc_request_with_gateway(&read_req, dir.path(), &reg, &mut gw, &mut spill)
                .unwrap();
        let restored = read_resp
            .get("result")
            .and_then(|r| r.get("contents"))
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("text"))
            .and_then(JsonValue::as_str)
            .unwrap();
        assert_eq!(restored.len(), usize::try_from(total_bytes).unwrap());
        assert!(restored.contains("line-000-"));
        assert!(restored.contains("line-219-"));
        assert_eq!(spill.read_evidence(uri), Some(restored));
    }

    #[test]
    fn fifo_eviction_honors_max_entries_and_max_total_bytes() {
        let mut entry_capped = EvidenceSpillStore::with_limits(2, 10_000, 10);
        let SpillOutcome::Spilled { uri: u1, .. } =
            entry_capped.spill_if_oversized("tool/a", "a".repeat(50))
        else {
            panic!("expected spill 1");
        };
        let SpillOutcome::Spilled { uri: u2, .. } =
            entry_capped.spill_if_oversized("tool:b", "b".repeat(50))
        else {
            panic!("expected spill 2");
        };
        let SpillOutcome::Spilled { uri: u3, .. } =
            entry_capped.spill_if_oversized("tool c", "c".repeat(50))
        else {
            panic!("expected spill 3");
        };
        assert_eq!(entry_capped.list_uris(), vec![u2.clone(), u3.clone()]);
        assert_eq!(entry_capped.read_evidence(&u1), None);
        assert_eq!(
            entry_capped.read_evidence(&u2),
            Some("b".repeat(50).as_str())
        );
        assert_eq!(
            entry_capped.read_evidence(&u3),
            Some("c".repeat(50).as_str())
        );

        let mut byte_capped = EvidenceSpillStore::with_limits(10, 120, 10);
        let SpillOutcome::Spilled { uri: b1, .. } =
            byte_capped.spill_if_oversized("t1", "1".repeat(50))
        else {
            panic!("expected byte spill 1");
        };
        let SpillOutcome::Spilled { uri: b2, .. } =
            byte_capped.spill_if_oversized("t2", "2".repeat(50))
        else {
            panic!("expected byte spill 2");
        };
        let SpillOutcome::Spilled { uri: b3, .. } =
            byte_capped.spill_if_oversized("t3", "3".repeat(50))
        else {
            panic!("expected byte spill 3");
        };
        assert_eq!(byte_capped.read_evidence(&b1), None);
        assert_eq!(byte_capped.list_uris(), vec![b2, b3]);
        assert_eq!(byte_capped.total_bytes(), 100);
        assert!(byte_capped.total_bytes() <= 120);

        assert_eq!(
            byte_capped.spill_if_oversized("small", "tiny".to_string()),
            SpillOutcome::Inline("tiny".to_string())
        );
    }

    #[test]
    fn direct_gateway_api_and_multibyte_preview_are_utf8_safe() {
        let gw = ProgressiveGateway::new();
        let catalog = build_full_tool_catalog();
        assert!(
            gw.describe_tool(&catalog, "interlinked_read_file")
                .is_some()
        );
        assert!(gw.describe_tool(&catalog, "no_such_tool").is_none());

        let emoji_payload = "\u{1F680}".repeat(400);
        let mut store = EvidenceSpillStore::with_limits(4, 10_000, 100);
        let SpillOutcome::Spilled {
            uri,
            total_bytes,
            preview,
        } = store.spill_if_oversized("utf8_tool", emoji_payload.clone())
        else {
            panic!("expected UTF-8 spill");
        };
        assert_eq!(total_bytes, emoji_payload.len());
        assert!(preview.ends_with("..."));
        assert!(preview.len() <= SPILL_PREVIEW_MAX_BYTES + 3);
        assert_eq!(store.read_evidence(&uri), Some(emoji_payload.as_str()));
    }

    #[test]
    fn gateway_handles_error_paths_and_standard_fallbacks_cleanly() {
        let dir = TempRepo::new("gateway-fallback");
        let reg = test_registry();
        let mut gw = ProgressiveGateway::new();
        let mut spill = EvidenceSpillStore::new();

        let ping_req = parse_json(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).unwrap();
        let ping_resp =
            handle_rpc_request_with_gateway(&ping_req, dir.path(), &reg, &mut gw, &mut spill)
                .unwrap();
        assert!(ping_resp.get("result").is_some());

        let manifest_req = parse_json(
            r#"{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"interlinked://manifest"}}"#,
        )
        .unwrap();
        let manifest_resp =
            handle_rpc_request_with_gateway(&manifest_req, dir.path(), &reg, &mut gw, &mut spill)
                .unwrap();
        assert!(manifest_resp.get("result").is_some());

        let missing_ev = parse_json(
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"interlinked://evidence/999-missing"}}"#,
        )
        .unwrap();
        let missing_resp =
            handle_rpc_request_with_gateway(&missing_ev, dir.path(), &reg, &mut gw, &mut spill)
                .unwrap();
        assert!(missing_resp.get("error").is_some());

        let rec_resp = handle_rpc_request_with_gateway(
            &rpc_tool_call(
                4,
                "interlinked_call_tool",
                r#"{"name":"interlinked_call_tool","arguments":{}}"#,
            ),
            dir.path(),
            &reg,
            &mut gw,
            &mut spill,
        )
        .unwrap();
        assert!(rec_resp.get("error").is_some());

        let bad_ts = handle_rpc_request_with_gateway(
            &rpc_tool_call(5, "interlinked_enable_toolset", r#"{"toolset":"nope"}"#),
            dir.path(),
            &reg,
            &mut gw,
            &mut spill,
        )
        .unwrap();
        assert!(bad_ts.get("error").is_some());
    }
}
