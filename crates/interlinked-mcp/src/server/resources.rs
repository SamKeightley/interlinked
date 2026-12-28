//! MCP Resources (`resources/list` & `resources/read` over `interlinked://*` URIs).

use std::collections::BTreeMap;

use interlinked_core::json::JsonValue;
use interlinked_core::registry::Registry;

use super::framing::{
    is_safe_segment, pack_description_from_item, read_pack_markdown, rpc_error, rpc_ok,
};

fn resource_descriptor(uri: &str, name: &str, description: &str, mime_type: &str) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("uri".to_string(), JsonValue::Str(uri.to_string()));
    m.insert("name".to_string(), JsonValue::Str(name.to_string()));
    m.insert(
        "description".to_string(),
        JsonValue::Str(description.to_string()),
    );
    m.insert(
        "mimeType".to_string(),
        JsonValue::Str(mime_type.to_string()),
    );
    JsonValue::Object(m)
}

pub(super) fn build_resources_list(registry: &Registry) -> JsonValue {
    let mut resources = vec![
        resource_descriptor(
            "interlinked://manifest",
            "interlinked manifest.json",
            "Authoritative interlinked catalog manifest of core files, shims, 17 stack packs, 31 domain packs, and 18 presets.",
            "application/json",
        ),
        resource_descriptor(
            "interlinked://theories/frontier-theories",
            "Frontier Engineering Theories",
            "Formal theories backing interlinked: Ousterhout deep modules, Dual-Sympathy legibility, IPOG covering arrays, treewidth, and split-conformal gates.",
            "text/markdown",
        ),
        resource_descriptor(
            "interlinked://evals/tasks",
            "Empirical Evaluation Suite (evals/tasks.json)",
            "10 reproducible 3-arm coding-agent evaluation tasks across Tier 1-3 systems, security, and web engineering.",
            "application/json",
        ),
        resource_descriptor(
            "interlinked://core/AGENTS.md",
            "Core Root AGENTS.md Template",
            "Permanently lean (<100-line) canonical root AGENTS.md hub template.",
            "text/markdown",
        ),
        resource_descriptor(
            "interlinked://core/INDEX.md",
            "Core .agents/INDEX.md Catalog Template",
            "On-demand catalog index template registering rules, skills, stacks, and domains.",
            "text/markdown",
        ),
    ];

    if let Ok(manifest) = registry.manifest_json() {
        append_core_resources(&manifest, &mut resources);
        append_pack_section_resources(
            registry,
            &manifest,
            "packs",
            "stacks",
            "Stack Pack",
            &mut resources,
        );
        append_pack_section_resources(
            registry,
            &manifest,
            "domains",
            "domains",
            "Domain Pack",
            &mut resources,
        );
    }

    let mut result = BTreeMap::new();
    result.insert("resources".to_string(), JsonValue::Array(resources));
    JsonValue::Object(result)
}

fn append_core_resources(manifest: &JsonValue, resources: &mut Vec<JsonValue>) {
    let Some(core_arr) = manifest.get("core").and_then(JsonValue::as_array) else {
        return;
    };
    for item in core_arr {
        let Some(source) = item.get("source").and_then(JsonValue::as_str) else {
            continue;
        };
        let purpose = item
            .get("purpose")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        if let Some(rest) = source.strip_prefix("templates/core/.agents/rules/")
            && let Some(stem) = rest.strip_suffix(".md")
            && is_safe_segment(stem)
        {
            resources.push(resource_descriptor(
                &format!("interlinked://rules/{stem}"),
                &format!("Core Rule: {stem}"),
                purpose,
                "text/markdown",
            ));
        } else if let Some(rest) = source.strip_prefix("templates/core/.agents/skills/")
            && let Some(skill_id) = rest.strip_suffix("/SKILL.md")
            && is_safe_segment(skill_id)
        {
            resources.push(resource_descriptor(
                &format!("interlinked://skills/{skill_id}"),
                &format!("Core Skill: {skill_id}"),
                purpose,
                "text/markdown",
            ));
        }
    }
}

fn append_pack_section_resources(
    registry: &Registry,
    manifest: &JsonValue,
    manifest_key: &str,
    uri_segment: &str,
    title_prefix: &str,
    resources: &mut Vec<JsonValue>,
) {
    let Some(arr) = manifest.get(manifest_key).and_then(JsonValue::as_array) else {
        return;
    };
    for item in arr {
        let Some(id) = item.get("id").and_then(JsonValue::as_str) else {
            continue;
        };
        let name = item.get("name").and_then(JsonValue::as_str).unwrap_or(id);
        let desc = pack_description_from_item(registry, item)
            .unwrap_or_else(|| format!("{title_prefix} rules for {name}."));
        resources.push(resource_descriptor(
            &format!("interlinked://{uri_segment}/{id}"),
            &format!("{title_prefix}: {name}"),
            &desc,
            "text/markdown",
        ));
    }
}

pub(super) fn handle_resources_read(
    req_id: JsonValue,
    params: Option<&JsonValue>,
    registry: &Registry,
) -> JsonValue {
    let Some(uri) = params
        .and_then(|p| p.get("uri"))
        .and_then(JsonValue::as_str)
    else {
        return rpc_error(req_id, -32602, "Invalid params: missing string 'uri'");
    };

    let Some((mime_type, text)) = resolve_resource_uri(registry, uri) else {
        return rpc_error(
            req_id,
            -32602,
            &format!("Invalid params: unknown or invalid resource URI '{uri}'"),
        );
    };

    let mut item = BTreeMap::new();
    item.insert("uri".to_string(), JsonValue::Str(uri.to_string()));
    item.insert(
        "mimeType".to_string(),
        JsonValue::Str(mime_type.to_string()),
    );
    item.insert("text".to_string(), JsonValue::Str(text));

    let mut result = BTreeMap::new();
    result.insert(
        "contents".to_string(),
        JsonValue::Array(vec![JsonValue::Object(item)]),
    );
    rpc_ok(req_id, JsonValue::Object(result))
}

fn resolve_resource_uri(registry: &Registry, uri: &str) -> Option<(&'static str, String)> {
    match uri {
        "interlinked://manifest" => registry
            .get_file("manifest.json")
            .map(|t| ("application/json", t)),
        "interlinked://theories/frontier-theories" | "interlinked://frontier-theories" => registry
            .get_file("docs/frontier-theories.md")
            .map(|t| ("text/markdown", t)),
        "interlinked://evals/tasks" => registry
            .get_file("evals/tasks.json")
            .map(|t| ("application/json", t)),
        "interlinked://core/AGENTS.md" => registry
            .get_file("templates/core/AGENTS.md")
            .map(|t| ("text/markdown", t)),
        "interlinked://core/INDEX.md" => registry
            .get_file("templates/core/.agents/INDEX.md")
            .map(|t| ("text/markdown", t)),
        _ => resolve_prefixed_resource_uri(registry, uri),
    }
}

fn resolve_prefixed_resource_uri(registry: &Registry, uri: &str) -> Option<(&'static str, String)> {
    if let Some(stem) = uri.strip_prefix("interlinked://rules/") {
        if !is_safe_segment(stem) {
            return None;
        }
        return registry
            .get_file(&format!("templates/core/.agents/rules/{stem}.md"))
            .map(|t| ("text/markdown", t));
    }
    if let Some(id) = uri.strip_prefix("interlinked://skills/") {
        if !is_safe_segment(id) {
            return None;
        }
        return registry
            .get_file(&format!("templates/core/.agents/skills/{id}/SKILL.md"))
            .map(|t| ("text/markdown", t));
    }
    if let Some(id) = uri.strip_prefix("interlinked://stacks/") {
        if !is_safe_segment(id) {
            return None;
        }
        return read_pack_markdown(registry, "stacks", id).map(|t| ("text/markdown", t));
    }
    if let Some(id) = uri.strip_prefix("interlinked://domains/") {
        if !is_safe_segment(id) {
            return None;
        }
        return read_pack_markdown(registry, "domains", id).map(|t| ("text/markdown", t));
    }
    None
}
