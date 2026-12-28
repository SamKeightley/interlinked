//! MCP Prompts (`prompts/list` & `prompts/get` — 4 high-signal workflow prompts).

use std::collections::BTreeMap;

use interlinked_core::json::JsonValue;
use interlinked_core::registry::Registry;

use super::framing::{is_safe_segment, read_pack_markdown, rpc_error, rpc_ok};

fn prompt_arg(name: &str, description: &str, required: bool) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("name".to_string(), JsonValue::Str(name.to_string()));
    m.insert(
        "description".to_string(),
        JsonValue::Str(description.to_string()),
    );
    m.insert("required".to_string(), JsonValue::Bool(required));
    JsonValue::Object(m)
}

fn prompt_descriptor(name: &str, description: &str, args: Vec<JsonValue>) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("name".to_string(), JsonValue::Str(name.to_string()));
    m.insert(
        "description".to_string(),
        JsonValue::Str(description.to_string()),
    );
    m.insert("arguments".to_string(), JsonValue::Array(args));
    JsonValue::Object(m)
}

pub(super) fn build_prompts_list() -> JsonValue {
    let prompts = vec![
        prompt_descriptor(
            "interlinked_review",
            "Structured code review workflow combining review-change skill guidelines with optional domain pack rules and diff target.",
            vec![
                prompt_arg("diff", "Optional unified diff or snippet to review.", false),
                prompt_arg(
                    "domain",
                    "Optional interlinked domain pack id (e.g. 'crypto-and-protocols' or 'api-design').",
                    false,
                ),
            ],
        ),
        prompt_descriptor(
            "interlinked_audit",
            "Convergent security & fault audit workflow combining convergent-audit skill, OWASP ASVS 5.0 security rules, and optional domain pack rules.",
            vec![
                prompt_arg(
                    "scope",
                    "Optional module, path, or threat-boundary scope to audit.",
                    false,
                ),
                prompt_arg(
                    "domain",
                    "Optional interlinked domain pack id (e.g. 'ai-and-agent-systems').",
                    false,
                ),
            ],
        ),
        prompt_descriptor(
            "interlinked_spec",
            "Lean 1-page feature specification workflow combining spec-feature skill and core engineering deep-module principles.",
            vec![prompt_arg(
                "goal",
                "Optional feature goal or problem statement to specify.",
                false,
            )],
        ),
        prompt_descriptor(
            "interlinked_architect",
            "Architecture & interface design workflow combining core engineering, agent-legibility laws, and optional stack/domain pack rules.",
            vec![
                prompt_arg(
                    "goal",
                    "Optional system or module goal to architect.",
                    false,
                ),
                prompt_arg(
                    "stack",
                    "Optional stack pack id (e.g. 'rust', 'typescript-node', 'python', 'go').",
                    false,
                ),
                prompt_arg(
                    "domain",
                    "Optional domain pack id (e.g. 'concurrency-and-resilience').",
                    false,
                ),
            ],
        ),
    ];

    let mut result = BTreeMap::new();
    result.insert("prompts".to_string(), JsonValue::Array(prompts));
    JsonValue::Object(result)
}

pub(super) fn handle_prompts_get(
    req_id: JsonValue,
    params: Option<&JsonValue>,
    registry: &Registry,
) -> JsonValue {
    let Some(name) = params
        .and_then(|p| p.get("name"))
        .and_then(JsonValue::as_str)
    else {
        return rpc_error(req_id, -32602, "Invalid params: missing prompt 'name'");
    };
    let args = params.and_then(|p| p.get("arguments"));

    let domain_section = match load_optional_pack_arg(registry, args, "domain", "domains", "domain")
    {
        Ok(sec) => sec,
        Err(msg) => return rpc_error(req_id, -32602, &msg),
    };
    let stack_section = match load_optional_pack_arg(registry, args, "stack", "stacks", "stack") {
        Ok(sec) => sec,
        Err(msg) => return rpc_error(req_id, -32602, &msg),
    };

    let (description, prompt_text) = match name {
        "interlinked_review" => render_review_prompt(registry, args, domain_section),
        "interlinked_audit" => render_audit_prompt(registry, args, domain_section),
        "interlinked_spec" => render_spec_prompt(registry, args),
        "interlinked_architect" => {
            render_architect_prompt(registry, args, stack_section, domain_section)
        }
        _ => return rpc_error(req_id, -32602, &format!("Unknown prompt: {name}")),
    };

    wrap_prompt_response(req_id, description, prompt_text)
}

fn str_arg<'a>(args: Option<&'a JsonValue>, key: &str) -> Option<&'a str> {
    args.and_then(|a| a.get(key))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn load_optional_pack_arg<'a>(
    registry: &Registry,
    args: Option<&'a JsonValue>,
    arg_key: &str,
    kind_dir: &str,
    label: &str,
) -> Result<Option<(&'a str, String)>, String> {
    let Some(pack_id) = str_arg(args, arg_key) else {
        return Ok(None);
    };
    if !is_safe_segment(pack_id) {
        return Err(format!("Invalid params: malformed '{arg_key}' id"));
    }
    let Some(rule_md) = read_pack_markdown(registry, kind_dir, pack_id) else {
        return Err(format!("Invalid params: unknown {label} pack '{pack_id}'"));
    };
    Ok(Some((pack_id, rule_md)))
}

fn render_review_prompt(
    registry: &Registry,
    args: Option<&JsonValue>,
    domain_section: Option<(&str, String)>,
) -> (&'static str, String) {
    let skill = registry
        .get_file("templates/core/.agents/skills/review-change/SKILL.md")
        .unwrap_or_default();
    let mut body = format!(
        "Execute a disciplined code review following the interlinked `review-change` workflow.\n\n{skill}"
    );
    if let Some((dom_id, dom_md)) = domain_section {
        body.push_str(&format!("\n\n## Domain Rules (`{dom_id}`)\n\n{dom_md}"));
    }
    if let Some(diff) = str_arg(args, "diff") {
        body.push_str(&format!(
            "\n\n## Target Diff to Review\n\n```diff\n{diff}\n```\n\nClassify findings by severity (Blocker, High, Medium, Nit), verify spec fit, blast radius, and negative/adversarial test parity."
        ));
    } else {
        body.push_str(
            "\n\n## Review Instructions\n\nInspect the active diff or PR changes, classify findings by severity (Blocker, High, Medium, Nit), and verify spec fit, tests, and documentation parity without drive-by rewrites.",
        );
    }
    ("interlinked code review workflow", body)
}

fn render_audit_prompt(
    registry: &Registry,
    args: Option<&JsonValue>,
    domain_section: Option<(&str, String)>,
) -> (&'static str, String) {
    let skill = registry
        .get_file("templates/core/.agents/skills/convergent-audit/SKILL.md")
        .unwrap_or_default();
    let sec = registry
        .get_file("templates/core/.agents/rules/security.md")
        .unwrap_or_default();
    let mut body = format!(
        "Execute a bounded, quote-first convergent security and fault audit.\n\n{skill}\n\n## Core Security Baseline\n\n{sec}"
    );
    if let Some((dom_id, dom_md)) = domain_section {
        body.push_str(&format!("\n\n## Domain Rules (`{dom_id}`)\n\n{dom_md}"));
    }
    if let Some(scope) = str_arg(args, "scope") {
        body.push_str(&format!("\n\n## Audit Scope\n\n{scope}"));
    }
    (
        "interlinked convergent security & fault audit workflow",
        body,
    )
}

fn render_spec_prompt(registry: &Registry, args: Option<&JsonValue>) -> (&'static str, String) {
    let skill = registry
        .get_file("templates/core/.agents/skills/spec-feature/SKILL.md")
        .unwrap_or_default();
    let eng = registry
        .get_file("templates/core/.agents/rules/engineering.md")
        .unwrap_or_default();
    let mut body = format!(
        "Author a lean 1-page feature specification with Given/When/Then acceptance criteria and a Walking-Skeleton slice.\n\n{skill}\n\n## Engineering Principles\n\n{eng}"
    );
    if let Some(goal) = str_arg(args, "goal") {
        body.push_str(&format!("\n\n## Feature Goal\n\n{goal}"));
    }
    ("interlinked feature specification workflow", body)
}

fn render_architect_prompt(
    registry: &Registry,
    args: Option<&JsonValue>,
    stack_section: Option<(&str, String)>,
    domain_section: Option<(&str, String)>,
) -> (&'static str, String) {
    let eng = registry
        .get_file("templates/core/.agents/rules/engineering.md")
        .unwrap_or_default();
    let leg = registry
        .get_file("templates/core/.agents/rules/agent-legibility.md")
        .unwrap_or_default();
    let mut body = format!(
        "Design a deep-module architecture upholding Functional Core / Imperative Shell and Dual-Sympathy Agent Legibility.\n\n## Engineering Baseline\n\n{eng}\n\n## Agent Legibility Laws\n\n{leg}"
    );
    if let Some((st_id, st_md)) = stack_section {
        body.push_str(&format!("\n\n## Stack Rules (`{st_id}`)\n\n{st_md}"));
    }
    if let Some((dom_id, dom_md)) = domain_section {
        body.push_str(&format!("\n\n## Domain Rules (`{dom_id}`)\n\n{dom_md}"));
    }
    if let Some(goal) = str_arg(args, "goal") {
        body.push_str(&format!("\n\n## Architecture Goal\n\n{goal}"));
    }
    (
        "interlinked architecture & deep-module design workflow",
        body,
    )
}

fn wrap_prompt_response(req_id: JsonValue, description: &str, prompt_text: String) -> JsonValue {
    let mut content_obj = BTreeMap::new();
    content_obj.insert("type".to_string(), JsonValue::Str("text".to_string()));
    content_obj.insert("text".to_string(), JsonValue::Str(prompt_text));

    let mut msg_obj = BTreeMap::new();
    msg_obj.insert("role".to_string(), JsonValue::Str("user".to_string()));
    msg_obj.insert("content".to_string(), JsonValue::Object(content_obj));

    let mut result = BTreeMap::new();
    result.insert(
        "description".to_string(),
        JsonValue::Str(description.to_string()),
    );
    result.insert(
        "messages".to_string(),
        JsonValue::Array(vec![JsonValue::Object(msg_obj)]),
    );
    rpc_ok(req_id, JsonValue::Object(result))
}
