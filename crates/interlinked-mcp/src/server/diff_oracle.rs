//! Stateless `interlinked_check_diff` preflight oracle: evaluates 13 JIT hazard
//! micro-cards, unresolved `{{UPPER_SNAKE_CASE}}` placeholders, and hardcoded secrets.

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::config::RepoConfig;
use interlinked_core::json::JsonValue;
use interlinked_core::markdown::extract_placeholders;
use interlinked_core::secrets::scan_secrets;

pub(super) enum ToolCallError {
    InvalidParams(String),
    Execution(String),
}

pub(super) fn tool_check_diff(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<JsonValue, ToolCallError> {
    let diff_arg = args.and_then(|a| a.get("diff")).and_then(JsonValue::as_str);
    let content_arg = args
        .and_then(|a| a.get("content"))
        .and_then(JsonValue::as_str);
    let explicit_path = args
        .and_then(|a| a.get("path"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if diff_arg.is_none() && content_arg.is_none() {
        return Err(ToolCallError::InvalidParams(
            "Invalid params for interlinked_check_diff: provide at least one of 'diff' or 'content'."
                .to_string(),
        ));
    }

    let cfg = RepoConfig::load_or_default(repo_root).unwrap_or_default();
    let (effective_path, file_sections, added_lines) =
        prepare_diff_sections(diff_arg, content_arg, explicit_path);

    let cards_json = match_jit_cards_on_sections(&file_sections, &cfg);
    let (unresolved_json, secret_findings) = scan_added_lines(&added_lines);

    let ok = cards_json.is_empty() && unresolved_json.is_empty() && secret_findings.is_empty();

    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(ok));
    root.insert("path".to_string(), JsonValue::Str(effective_path));
    root.insert(
        "cardCount".to_string(),
        JsonValue::Int(i64::try_from(cards_json.len()).unwrap_or(0)),
    );
    root.insert("cards".to_string(), JsonValue::Array(cards_json));
    root.insert(
        "unresolvedPlaceholders".to_string(),
        JsonValue::Array(unresolved_json),
    );
    root.insert(
        "secretFindings".to_string(),
        JsonValue::Array(secret_findings),
    );
    Ok(JsonValue::Object(root))
}

type DiffPlan = (String, Vec<(String, String)>, Vec<(usize, String)>);

fn prepare_diff_sections(
    diff_arg: Option<&str>,
    content_arg: Option<&str>,
    explicit_path: Option<&str>,
) -> DiffPlan {
    if let Some(diff_text) = diff_arg {
        let inferred_path = explicit_path
            .or_else(|| extract_first_diff_path(diff_text))
            .unwrap_or("snippet.rs");
        let sections = if let Some(exp) = explicit_path {
            vec![(exp.to_string(), diff_text.to_string())]
        } else {
            let split = split_unified_diff_by_file(diff_text);
            if split.is_empty() {
                vec![(inferred_path.to_string(), diff_text.to_string())]
            } else {
                split
            }
        };
        let lines = extract_added_or_raw_lines(diff_text);
        return (inferred_path.to_string(), sections, lines);
    }

    let raw = content_arg.unwrap_or("");
    let target_path = explicit_path.unwrap_or("snippet.rs");
    let raw_lines: Vec<(usize, String)> = raw
        .lines()
        .enumerate()
        .map(|(idx, ln)| (idx + 1, ln.to_string()))
        .collect();
    let line_count = raw_lines.len().max(1);
    let mut synth =
        format!("--- a/{target_path}\n+++ b/{target_path}\n@@ -0,0 +1,{line_count} @@\n");
    for (_, ln) in &raw_lines {
        synth.push('+');
        synth.push_str(ln);
        synth.push('\n');
    }
    (
        target_path.to_string(),
        vec![(target_path.to_string(), synth)],
        raw_lines,
    )
}

fn match_jit_cards_on_sections(
    file_sections: &[(String, String)],
    cfg: &RepoConfig,
) -> Vec<JsonValue> {
    let mut matched_cards: Vec<interlinked_jit::JitCard> = Vec::new();
    for (sec_path, sec_diff) in file_sections {
        let jit_input = interlinked_jit::JitInput {
            file_path: Some(sec_path.as_str()),
            content_or_diff: Some(sec_diff.as_str()),
            ..interlinked_jit::JitInput::default()
        };
        for card in interlinked_jit::match_cards(&jit_input, &cfg.packs, &cfg.domains) {
            if !matched_cards.iter().any(|existing| existing.id == card.id) {
                matched_cards.push(card);
            }
        }
    }

    matched_cards
        .iter()
        .map(|card| {
            let mut m = BTreeMap::new();
            m.insert("id".to_string(), JsonValue::Str(card.id.to_string()));
            m.insert("title".to_string(), JsonValue::Str(card.title.to_string()));
            m.insert(
                "trigger".to_string(),
                JsonValue::Str(card.trigger.to_string()),
            );
            m.insert(
                "lines".to_string(),
                JsonValue::Array(
                    card.lines
                        .iter()
                        .map(|l| JsonValue::Str((*l).to_string()))
                        .collect(),
                ),
            );
            JsonValue::Object(m)
        })
        .collect()
}

fn scan_added_lines(added_lines: &[(usize, String)]) -> (Vec<JsonValue>, Vec<JsonValue>) {
    let joined_added: String = added_lines
        .iter()
        .map(|(_, text)| text.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let unresolved_json: Vec<JsonValue> = extract_placeholders(&joined_added, true)
        .into_iter()
        .map(|tok| JsonValue::Str(format!("{{{{{tok}}}}}")))
        .collect();

    let mut secret_findings = Vec::new();
    for (line_no, text) in added_lines {
        for hit in scan_secrets(text) {
            let mut finding = BTreeMap::new();
            finding.insert("rule".to_string(), JsonValue::Str(hit.kind.to_string()));
            finding.insert(
                "line".to_string(),
                JsonValue::Int(i64::try_from(*line_no).unwrap_or(0)),
            );
            finding.insert("redacted".to_string(), JsonValue::Str(hit.snippet));
            secret_findings.push(JsonValue::Object(finding));
        }
    }

    (unresolved_json, secret_findings)
}

fn extract_first_diff_path(diff_text: &str) -> Option<&str> {
    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let trimmed = rest.split('\t').next().unwrap_or(rest).trim();
            if trimmed != "/dev/null" && !trimmed.is_empty() {
                return Some(trimmed.strip_prefix("b/").unwrap_or(trimmed));
            }
        }
    }
    None
}

fn split_unified_diff_by_file(diff_text: &str) -> Vec<(String, String)> {
    let mut sections: Vec<(String, String)> = Vec::new();
    let mut current_path: Option<String> = None;
    let mut current_buf = String::new();

    for line in diff_text.lines() {
        if line.starts_with("diff --git ") {
            if let Some(path) = current_path.take()
                && !current_buf.is_empty()
            {
                sections.push((path, std::mem::take(&mut current_buf)));
            } else {
                current_buf.clear();
            }
            current_buf.push_str(line);
            current_buf.push('\n');
            continue;
        }
        if let Some(clean) = parse_plus_file_header(line) {
            update_section_header(clean, &mut current_path, &mut current_buf, &mut sections);
        }
        current_buf.push_str(line);
        current_buf.push('\n');
    }

    if let Some(path) = current_path
        && !current_buf.is_empty()
    {
        sections.push((path, current_buf));
    }
    sections
}

fn parse_plus_file_header(line: &str) -> Option<String> {
    let rest = line.strip_prefix("+++ ")?;
    let trimmed = rest.split('\t').next().unwrap_or(rest).trim();
    if trimmed == "/dev/null" || trimmed.is_empty() {
        return None;
    }
    Some(trimmed.strip_prefix("b/").unwrap_or(trimmed).to_string())
}

fn update_section_header(
    clean: String,
    current_path: &mut Option<String>,
    current_buf: &mut String,
    sections: &mut Vec<(String, String)>,
) {
    if current_path.is_some() && !current_buf.contains("diff --git ") {
        if let Some(prev_path) = current_path.replace(clean)
            && current_buf.lines().count() > 1
        {
            sections.push((prev_path, std::mem::take(current_buf)));
        }
    } else {
        *current_path = Some(clean);
    }
}

fn extract_added_or_raw_lines(text: &str) -> Vec<(usize, String)> {
    let is_unified = text.lines().any(|l| l.starts_with("@@ "))
        || (text.lines().any(|l| l.starts_with("--- "))
            && text.lines().any(|l| l.starts_with("+++ ")));

    if !is_unified {
        return text
            .lines()
            .enumerate()
            .map(|(idx, ln)| (idx + 1, ln.to_string()))
            .collect();
    }

    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if is_diff_metadata_line(line) {
            continue;
        }
        if let Some(added) = line.strip_prefix('+') {
            out.push((idx + 1, added.to_string()));
        }
    }
    out
}

fn is_diff_metadata_line(line: &str) -> bool {
    line.starts_with("+++ ")
        || line.starts_with("--- ")
        || line.starts_with("@@ ")
        || line.starts_with("diff --git ")
        || line.starts_with("index ")
        || line.starts_with('-')
}
