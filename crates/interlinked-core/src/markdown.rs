//! Shared Markdown, CommonMark fence/inline-code, YAML frontmatter, placeholder, and link parsers.

use std::collections::{BTreeMap, BTreeSet};

use crate::util::normalize_lf;

const METADOC_PLACEHOLDERS: &[&str] = &["UPPER_SNAKE_CASE", "PLACEHOLDER", "PLACEHOLDERS"];

const IGNORED_LINK_PREFIXES: &[&str] = &[
    "http://",
    "https://",
    "mailto:",
    "file://",
    "interlinked://",
    "conversation://",
    "tel:",
    "data:",
    "javascript:",
];

/// Strips CommonMark fenced code blocks (```` ``` ```` and `~~~` of length `>= 3`),
/// replacing fenced lines with empty lines so 1-based line numbers remain aligned.
#[must_use]
pub fn strip_code_fences(md: &str) -> String {
    if md.is_empty() {
        return String::new();
    }
    let normalized = normalize_lf(md);
    let has_trailing_nl = normalized.ends_with('\n');
    let body = normalized.strip_suffix('\n').unwrap_or(&normalized);

    let mut out = String::with_capacity(normalized.len());
    let mut active_fence: Option<(u8, usize)> = None;

    for (idx, line) in body.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let trimmed = line.trim_start_matches([' ', '\t']);
        if let Some((fch, flen)) = active_fence {
            if is_closing_fence(trimmed, fch, flen) {
                active_fence = None;
            }
            continue;
        }
        if let Some((fch, flen)) = detect_opening_fence(trimmed) {
            active_fence = Some((fch, flen));
            continue;
        }
        out.push_str(line);
    }

    if has_trailing_nl {
        out.push('\n');
    }
    out
}

fn detect_opening_fence(trimmed: &str) -> Option<(u8, usize)> {
    let first = *trimmed.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let run = trimmed.bytes().take_while(|&b| b == first).count();
    if run < 3 {
        return None;
    }
    let rest = trimmed.get(run..).unwrap_or("");
    // Per CommonMark, backtick fence info strings cannot contain backticks
    if first == b'`' && rest.contains('`') {
        return None;
    }
    Some((first, run))
}

fn is_closing_fence(trimmed: &str, fence_char: u8, min_len: usize) -> bool {
    let run = trimmed.bytes().take_while(|&b| b == fence_char).count();
    if run < min_len {
        return false;
    }
    trimmed.get(run..).unwrap_or("").trim().is_empty()
}

/// Strips CommonMark inline code spans, matching multi-backtick delimiters of exact run length
/// (e.g. `` ``foo ` bar`` ``).
#[must_use]
pub fn strip_inline_code(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run = count_backtick_run(bytes, i);
            if let Some(close_end) = find_exact_backtick_close(bytes, i + run, run) {
                i = close_end;
                continue;
            }
            for _ in 0..run {
                out.push('`');
            }
            i += run;
            continue;
        }
        let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn count_backtick_run(bytes: &[u8], start: usize) -> usize {
    bytes
        .get(start..)
        .map(|s| s.iter().take_while(|&&b| b == b'`').count())
        .unwrap_or(0)
}

fn find_exact_backtick_close(bytes: &[u8], mut i: usize, target_run: usize) -> Option<usize> {
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run = count_backtick_run(bytes, i);
            if run == target_run {
                return Some(i + run);
            }
            i += run;
        } else {
            i += 1;
        }
    }
    None
}

/// Parses leading `---\n...\n---` YAML frontmatter supporting plain values, single/double quotes,
/// and multi-line folded/literal blocks (`>`, `>-`, `|`, `|-`).
#[must_use]
pub fn parse_frontmatter(md: &str) -> Option<BTreeMap<String, String>> {
    let stripped = md.strip_prefix('\u{feff}').unwrap_or(md);
    let normalized = normalize_lf(stripped);
    let lines: Vec<&str> = normalized.lines().collect();
    if lines.len() < 2 || lines.first().copied()?.trim() != "---" {
        return None;
    }
    let end_idx = lines
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(idx, ln)| (ln.trim() == "---").then_some(idx))?;

    let mut map = BTreeMap::new();
    let mut i = 1usize;
    while i < end_idx {
        let ln = lines.get(i).copied().unwrap_or("");
        if ln.trim().is_empty() || ln.trim_start().starts_with('#') {
            i += 1;
            continue;
        }
        if ln.starts_with([' ', '\t']) {
            return None;
        }
        let (raw_key, raw_rest) = ln.split_once(':')?;
        let key = raw_key.trim();
        if !is_valid_yaml_key(key) {
            return None;
        }
        let raw_val = raw_rest.trim();
        let header_clean = strip_unquoted_yaml_comment(raw_val).trim();
        if matches!(header_clean, "" | ">" | ">-" | ">+" | "|" | "|-" | "|+") {
            let is_literal = header_clean.starts_with('|');
            let (block_val, next_i) = collect_yaml_block(&lines, i + 1, end_idx, is_literal);
            map.insert(key.to_string(), block_val);
            i = next_i;
        } else if raw_val.starts_with('"') || raw_val.starts_with('\'') {
            map.insert(key.to_string(), parse_inline_yaml_scalar(raw_val));
            i += 1;
        } else {
            let mut combined = parse_inline_yaml_scalar(raw_val);
            i += 1;
            while i < end_idx {
                let cont = lines.get(i).copied().unwrap_or("");
                if cont.starts_with([' ', '\t']) {
                    let seg = parse_inline_yaml_scalar(cont.trim());
                    if !seg.is_empty() {
                        if !combined.is_empty() {
                            combined.push(' ');
                        }
                        combined.push_str(&seg);
                    }
                    i += 1;
                } else {
                    break;
                }
            }
            map.insert(key.to_string(), combined);
        }
    }
    Some(map)
}

fn collect_yaml_block(
    lines: &[&str],
    mut i: usize,
    end_idx: usize,
    is_literal: bool,
) -> (String, usize) {
    let mut raw_block: Vec<&str> = Vec::new();
    while i < end_idx {
        let nxt = lines.get(i).copied().unwrap_or("");
        if nxt.starts_with(' ') || nxt.starts_with('\t') || nxt.trim().is_empty() {
            raw_block.push(nxt);
            i += 1;
        } else {
            break;
        }
    }

    if is_literal {
        let min_indent = raw_block
            .iter()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.bytes().take_while(|&b| b == b' ' || b == b'\t').count())
            .min()
            .unwrap_or(0);
        let mut dedented: Vec<&str> = raw_block
            .iter()
            .map(|l| {
                if l.trim().is_empty() {
                    ""
                } else {
                    l.get(min_indent..).unwrap_or(l).trim_end()
                }
            })
            .collect();
        while dedented.last().is_some_and(|l| l.is_empty()) {
            dedented.pop();
        }
        (dedented.join("\n"), i)
    } else {
        let words: Vec<&str> = raw_block
            .iter()
            .flat_map(|l| l.split_whitespace())
            .collect();
        (words.join(" "), i)
    }
}

fn parse_inline_yaml_scalar(raw_val: &str) -> String {
    if raw_val.starts_with('"') {
        let mut chars = raw_val.char_indices().skip(1);
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                let _ = chars.next();
            } else if ch == '"' {
                return unescape_double_quoted(&raw_val[1..idx]);
            }
        }
    }
    if raw_val.starts_with('\'') {
        let bytes = raw_val.as_bytes();
        let mut idx = 1usize;
        while idx < bytes.len() {
            if bytes[idx] == b'\'' {
                if bytes.get(idx + 1) == Some(&b'\'') {
                    idx += 2;
                    continue;
                }
                return raw_val[1..idx].replace("''", "'");
            }
            idx += 1;
        }
    }
    let without_comment = strip_unquoted_yaml_comment(raw_val);
    without_comment
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn unescape_double_quoted(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn strip_unquoted_yaml_comment(val: &str) -> &str {
    let bytes = val.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'#' && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) {
            return val[..idx].trim_end();
        }
    }
    val
}

fn is_valid_yaml_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Diagnostic for YAML 1.2 frontmatter hazards that crash strict host YAML parsers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontmatterYamlIssue {
    pub line: usize,
    pub message: String,
}

/// Validates leading `---\n...\n---` YAML frontmatter against strict YAML 1.2 scalar rules,
/// flagging unquoted `: ` / `:\t` / trailing `:` in plain scalars and multiline continuations,
/// unclosed or early-closed quotes, tab indentation, missing `: ` key separator whitespace,
/// and leading reserved indicators (`@`, `` ` ``).
#[must_use]
pub fn validate_frontmatter_yaml12(md: &str) -> Vec<FrontmatterYamlIssue> {
    let stripped = md.strip_prefix('\u{feff}').unwrap_or(md);
    let normalized = normalize_lf(stripped);
    let lines: Vec<&str> = normalized.split('\n').collect();
    if lines.first().copied().map(str::trim) != Some("---") {
        return Vec::new();
    }

    let mut issues = Vec::new();
    let Some(end_idx) = lines
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(idx, ln)| (ln.trim() == "---").then_some(idx))
    else {
        issues.push(FrontmatterYamlIssue {
            line: 1,
            message: "Unclosed YAML frontmatter block (missing closing '---')".to_string(),
        });
        return issues;
    };

    let mut i = 1usize;
    while i < end_idx {
        i = validate_frontmatter_entry(&lines, i, end_idx, &mut issues);
    }
    issues
}

fn validate_frontmatter_entry(
    lines: &[&str],
    i: usize,
    end_idx: usize,
    issues: &mut Vec<FrontmatterYamlIssue>,
) -> usize {
    let line_no = i + 1;
    let ln = lines.get(i).copied().unwrap_or("");
    if ln.trim().is_empty() || ln.trim_start().starts_with('#') {
        return i + 1;
    }
    if ln.starts_with([' ', '\t']) {
        let msg = "Unexpected indented line in YAML frontmatter (use '>-' or '|-')";
        issues.push(FrontmatterYamlIssue {
            line: line_no,
            message: msg.to_string(),
        });
        return i + 1;
    }
    let Some((raw_key, raw_rest)) = ln.split_once(':') else {
        issues.push(FrontmatterYamlIssue {
            line: line_no,
            message: "Invalid YAML frontmatter entry (missing ':' key separator)".to_string(),
        });
        return i + 1;
    };
    let key = raw_key.trim();
    if !is_valid_yaml_key(key) {
        issues.push(FrontmatterYamlIssue {
            line: line_no,
            message: format!("Invalid YAML frontmatter key '{key}'"),
        });
        return i + 1;
    }
    if !raw_rest.is_empty() && !raw_rest.starts_with([' ', '\t']) {
        issues.push(FrontmatterYamlIssue {
            line: line_no,
            message: format!(
                "YAML 1.2 requires whitespace after '{key}:' (quote scalar if ':' is literal)"
            ),
        });
        return i + 1;
    }
    validate_frontmatter_value(lines, i, end_idx, key, raw_rest.trim(), issues)
}

fn validate_frontmatter_value(
    lines: &[&str],
    i: usize,
    end_idx: usize,
    key: &str,
    raw_val: &str,
    issues: &mut Vec<FrontmatterYamlIssue>,
) -> usize {
    let line_no = i + 1;
    if is_yaml_block_scalar_header(raw_val) {
        return validate_yaml_block_scalar(lines, i + 1, end_idx, key, issues);
    }
    if raw_val.is_empty() || raw_val.starts_with('#') {
        return validate_indented_continuation(lines, i + 1, end_idx, key, true, issues);
    }
    if raw_val.starts_with('"') {
        check_double_quoted_yaml_scalar(key, raw_val, line_no, issues);
        return i + 1;
    }
    if raw_val.starts_with('\'') {
        check_single_quoted_yaml_scalar(key, raw_val, line_no, issues);
        return i + 1;
    }
    check_plain_yaml_scalar_line(key, raw_val, line_no, false, issues);
    validate_indented_continuation(lines, i + 1, end_idx, key, false, issues)
}

fn validate_yaml_block_scalar(
    lines: &[&str],
    mut i: usize,
    end_idx: usize,
    key: &str,
    issues: &mut Vec<FrontmatterYamlIssue>,
) -> usize {
    let mut base_indent: Option<usize> = None;
    while i < end_idx {
        let blk_ln = lines.get(i).copied().unwrap_or("");
        if blk_ln.starts_with('\t') {
            issues.push(FrontmatterYamlIssue {
                line: i + 1,
                message: format!("YAML 1.2 forbids tab indentation inside block scalar '{key}'"),
            });
            i += 1;
            continue;
        }
        if blk_ln.trim().is_empty() {
            i += 1;
            continue;
        }
        let spaces = blk_ln.bytes().take_while(|&b| b == b' ').count();
        if spaces == 0 {
            break;
        }
        let min_spaces = *base_indent.get_or_insert(spaces);
        if spaces < min_spaces && blk_ln.as_bytes().get(spaces) == Some(&b'\t') {
            issues.push(FrontmatterYamlIssue {
                line: i + 1,
                message: format!("YAML 1.2 forbids tab indentation inside block scalar '{key}'"),
            });
        }
        i += 1;
    }
    i
}

fn validate_indented_continuation(
    lines: &[&str],
    mut i: usize,
    end_idx: usize,
    key: &str,
    under_empty_key: bool,
    issues: &mut Vec<FrontmatterYamlIssue>,
) -> usize {
    while i < end_idx {
        let cont = lines.get(i).copied().unwrap_or("");
        if cont.starts_with('\t') {
            issues.push(FrontmatterYamlIssue {
                line: i + 1,
                message: format!("YAML 1.2 forbids tab indentation in frontmatter scalar '{key}'"),
            });
        }
        if cont.trim().is_empty() {
            i += 1;
            continue;
        }
        if !cont.starts_with([' ', '\t']) {
            break;
        }
        check_indented_yaml_line(key, cont.trim(), i + 1, under_empty_key, issues);
        i += 1;
    }
    i
}

fn check_indented_yaml_line(
    key: &str,
    trimmed: &str,
    line_no: usize,
    under_empty_key: bool,
    issues: &mut Vec<FrontmatterYamlIssue>,
) {
    let item = if under_empty_key {
        unwrap_yaml_seq_item(trimmed)
    } else {
        trimmed
    };
    if item.starts_with('"') {
        check_double_quoted_yaml_scalar(key, item, line_no, issues);
    } else if item.starts_with('\'') {
        check_single_quoted_yaml_scalar(key, item, line_no, issues);
    } else {
        check_plain_yaml_scalar_line(key, item, line_no, under_empty_key, issues);
    }
}

fn unwrap_yaml_seq_item(trimmed: &str) -> &str {
    if trimmed == "-" {
        ""
    } else if let Some(rest) = trimmed.strip_prefix('-')
        && rest.starts_with([' ', '\t'])
    {
        rest.trim_start()
    } else {
        trimmed
    }
}

fn is_yaml_block_scalar_header(raw_val: &str) -> bool {
    let without_comment = strip_unquoted_yaml_comment_strict(raw_val).trim_end();
    matches!(without_comment, ">" | ">-" | ">+" | "|" | "|-" | "|+")
}

fn strip_unquoted_yaml_comment_strict(val: &str) -> &str {
    let bytes = val.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'#' && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) {
            return val[..idx].trim_end();
        }
    }
    val
}

fn has_unquoted_colon_hazard(plain: &str) -> bool {
    plain.contains(": ") || plain.contains(":\t") || plain.ends_with(':')
}

fn check_plain_yaml_scalar_line(
    key: &str,
    raw_line_val: &str,
    line_no: usize,
    under_empty_key: bool,
    issues: &mut Vec<FrontmatterYamlIssue>,
) {
    let plain = strip_unquoted_yaml_comment_strict(raw_line_val).trim();
    if plain.is_empty() {
        return;
    }
    if plain.starts_with(['@', '`']) {
        issues.push(FrontmatterYamlIssue {
            line: line_no,
            message: format!(
                "Unquoted YAML 1.2 reserved '@' or '`' at start of '{key}'; wrap in quotes"
            ),
        });
    }
    if has_unquoted_colon_hazard(plain) {
        let detail = if under_empty_key {
            format!("Indented line under '{key}:' has unquoted ': ' or ':'; use '>-' or quotes")
        } else {
            format!("Unquoted ': ' or trailing ':' in scalar '{key}'; wrap in \"...\" or use '>-'")
        };
        issues.push(FrontmatterYamlIssue {
            line: line_no,
            message: detail,
        });
    }
}

fn check_double_quoted_yaml_scalar(
    key: &str,
    raw_val: &str,
    line_no: usize,
    issues: &mut Vec<FrontmatterYamlIssue>,
) {
    let mut chars = raw_val.char_indices().skip(1);
    let mut closed_at = None;
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            let _ = chars.next();
        } else if ch == '"' {
            closed_at = Some(idx);
            break;
        }
    }
    let Some(close_idx) = closed_at else {
        issues.push(FrontmatterYamlIssue {
            line: line_no,
            message: format!("Unclosed double-quoted YAML frontmatter scalar in '{key}'"),
        });
        return;
    };
    let tail = &raw_val[close_idx + 1..];
    let valid_tail = tail.trim().is_empty()
        || (tail.starts_with([' ', '\t']) && tail.trim_start().starts_with('#'));
    if !valid_tail {
        issues.push(FrontmatterYamlIssue {
            line: line_no,
            message: format!(
                "Unexpected trailing tokens after closing '\"' in '{key}' (escape inner '\"')"
            ),
        });
    }
}

fn check_single_quoted_yaml_scalar(
    key: &str,
    raw_val: &str,
    line_no: usize,
    issues: &mut Vec<FrontmatterYamlIssue>,
) {
    let bytes = raw_val.as_bytes();
    let mut idx = 1usize;
    let mut closed_at = None;
    while idx < bytes.len() {
        if bytes[idx] == b'\'' {
            if bytes.get(idx + 1) == Some(&b'\'') {
                idx += 2;
                continue;
            }
            closed_at = Some(idx);
            break;
        }
        idx += 1;
    }
    let Some(close_idx) = closed_at else {
        issues.push(FrontmatterYamlIssue {
            line: line_no,
            message: format!("Unclosed single-quoted YAML frontmatter scalar in '{key}'"),
        });
        return;
    };
    let tail = &raw_val[close_idx + 1..];
    let valid_tail = tail.trim().is_empty()
        || (tail.starts_with([' ', '\t']) && tail.trim_start().starts_with('#'));
    if !valid_tail {
        issues.push(FrontmatterYamlIssue {
            line: line_no,
            message: format!(
                "Unexpected trailing tokens after closing \"'\" in '{key}' (escape as \"''\")"
            ),
        });
    }
}

/// Extracts sorted, deduplicated `{{UPPER_SNAKE_CASE}}` token names (leading `[A-Z]`, `[A-Z0-9_]*`)
/// outside fenced code blocks. When `skip_backticked_metadoc` is `true`, ignores metadoc tokens
/// (`UPPER_SNAKE_CASE`, `PLACEHOLDER`, `PLACEHOLDERS`) inside inline backtick code spans.
#[must_use]
pub fn extract_placeholders(md: &str, skip_backticked_metadoc: bool) -> Vec<String> {
    let stripped = strip_code_fences(md);
    let mut found = BTreeSet::new();
    for line in stripped.lines() {
        scan_line_placeholders(line, skip_backticked_metadoc, &mut found);
    }
    found.into_iter().collect()
}

fn scan_line_placeholders(line: &str, skip_backticked_metadoc: bool, found: &mut BTreeSet<String>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run = count_backtick_run(bytes, i);
            if let Some(close_end) = find_exact_backtick_close(bytes, i + run, run) {
                let inner_span = &line[i + run..close_end - run];
                collect_placeholders_in_slice(inner_span, true, skip_backticked_metadoc, found);
                i = close_end;
                continue;
            }
            i += run;
            continue;
        }
        if bytes[i] == b'{'
            && bytes.get(i + 1) == Some(&b'{')
            && let Some((token, next_pos)) = parse_placeholder_at(line, i)
        {
            found.insert(token.to_string());
            i = next_pos;
            continue;
        }
        i += 1;
    }
}

fn collect_placeholders_in_slice(
    slice: &str,
    in_inline_code: bool,
    skip_backticked_metadoc: bool,
    found: &mut BTreeSet<String>,
) {
    let bytes = slice.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{'
            && bytes.get(i + 1) == Some(&b'{')
            && let Some((token, next_pos)) = parse_placeholder_at(slice, i)
        {
            let skip =
                in_inline_code && skip_backticked_metadoc && METADOC_PLACEHOLDERS.contains(&token);
            if !skip {
                found.insert(token.to_string());
            }
            i = next_pos;
            continue;
        }
        i += 1;
    }
}

fn parse_placeholder_at(text: &str, start: usize) -> Option<(&str, usize)> {
    let rest = text.get(start + 2..)?;
    let close_rel = rest.find("}}")?;
    let inner = rest.get(..close_rel)?;
    let first = *inner.as_bytes().first()?;
    if !first.is_ascii_uppercase() {
        return None;
    }
    if inner
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        Some((inner, start + 2 + close_rel + 2))
    } else {
        None
    }
}

/// Returns `(1_based_line, cleaned_rel_target)` for Markdown `[...](target)` links and HTML
/// `src="target"` / `href="target"` attributes outside fenced code blocks and inline code spans.
#[must_use]
pub fn extract_relative_links(md: &str) -> Vec<(usize, String)> {
    let stripped = strip_code_fences(md);
    let mut out = Vec::new();

    for (idx, raw_line) in stripped.split('\n').enumerate() {
        let line_no = idx + 1;
        let line = strip_inline_code(raw_line);
        for raw_target in extract_raw_targets_from_line(&line) {
            if let Some(cleaned) = clean_relative_target(&raw_target) {
                out.push((line_no, cleaned));
            }
        }
    }
    out
}

fn extract_raw_targets_from_line(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut bracket_depth = 0usize;
    let mut valid_link_open = false;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'[' {
            let prev_is_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if bracket_depth == 0 {
                valid_link_open = !prev_is_ident;
            }
            bracket_depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b']' {
            bracket_depth = bracket_depth.saturating_sub(1);
            if bracket_depth == 0
                && valid_link_open
                && bytes.get(i + 1) == Some(&b'(')
                && let Some((raw, next_i)) = parse_paren_link_target(line, i + 2)
            {
                valid_link_open = false;
                out.push(raw.to_string());
                i = next_i;
                continue;
            }
            if bracket_depth == 0 {
                valid_link_open = false;
            }
            i += 1;
            continue;
        }
        if let Some((attr_val, next_i)) = try_parse_html_link_attr(line, i) {
            out.push(attr_val.to_string());
            i = next_i;
            continue;
        }
        i += 1;
    }
    out
}

fn parse_paren_link_target(line: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = line.as_bytes();
    let mut i = start;
    while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    if bytes.get(i) == Some(&b'<') {
        let close_angle = line.get(i + 1..)?.find('>')? + i + 1;
        let close_paren = line.get(close_angle + 1..)?.find(')')? + close_angle + 1;
        return Some((&line[start..close_paren], close_paren + 1));
    }

    let mut depth = 1usize;
    let mut cursor = start;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&line[start..cursor], cursor + 1));
                }
            }
            _ => {}
        }
        cursor += 1;
    }
    None
}

fn try_parse_html_link_attr(line: &str, idx: usize) -> Option<(&str, usize)> {
    let bytes = line.as_bytes();
    if idx > 0 && (bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'-') {
        return None;
    }
    let tail = line.get(idx..)?;
    let rest = if tail
        .as_bytes()
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"src="))
    {
        tail.get(4..)?
    } else if tail
        .as_bytes()
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"href="))
    {
        tail.get(5..)?
    } else {
        return None;
    };

    let attr_prefix_len = tail.len() - rest.len();
    let quote = *rest.as_bytes().first()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let after_open = &rest[1..];
    let close_rel = after_open.find(quote as char)?;
    let val = &after_open[..close_rel];
    Some((val, idx + attr_prefix_len + 1 + close_rel + 1))
}

fn clean_relative_target(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unwrapped = if let Some(angle) = trimmed
        .strip_prefix('<')
        .and_then(|s| s.split_once('>').map(|(inner, _)| inner))
    {
        angle.trim()
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    if unwrapped.is_empty() || unwrapped.starts_with('#') {
        return None;
    }
    let lower = unwrapped.to_ascii_lowercase();
    if IGNORED_LINK_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return None;
    }
    let no_frag = unwrapped.split('#').next().unwrap_or("");
    let no_query = no_frag.split('?').next().unwrap_or("").trim();
    if no_query.is_empty() || no_query.contains("::") {
        None
    } else {
        Some(no_query.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_code_fences_respects_run_length_and_preserves_line_numbers() {
        let md = "\
line 1
````md
```rust
let inside = 1;
```
````
line 7
~~~sh
echo hidden
~~~
line 11";
        let stripped = strip_code_fences(md);
        let lines: Vec<&str> = stripped.split('\n').collect();
        assert_eq!(lines.len(), 11);
        assert_eq!(lines[0], "line 1");
        for blank in &lines[1..6] {
            assert_eq!(*blank, "");
        }
        assert_eq!(lines[6], "line 7");
        for blank in &lines[7..10] {
            assert_eq!(*blank, "");
        }
        assert_eq!(lines[10], "line 11");
    }

    #[test]
    fn strip_inline_code_handles_multi_backtick_spans() {
        assert_eq!(
            strip_inline_code("before ``foo ` bar`` and ``a ``` b`` after `end`"),
            "before  and  after "
        );
        // Unmatched backtick run stays literal
        assert_eq!(
            strip_inline_code("literal ``` ticks `code`"),
            "literal ``` ticks "
        );
    }

    #[test]
    fn parse_frontmatter_handles_plain_quoted_folded_and_literal_blocks() {
        let doc = "\
---
name: orient-codebase
single: 'it''s quoted'
double: \"line\\none\"
folded: >-
  Use at session start
  to map tasks and slices.
literal: |-
  first line
  second line
---
# Body
";
        let fm = parse_frontmatter(doc).unwrap();
        assert_eq!(fm.get("name").map(String::as_str), Some("orient-codebase"));
        assert_eq!(fm.get("single").map(String::as_str), Some("it's quoted"));
        assert_eq!(fm.get("double").map(String::as_str), Some("line\none"));
        assert_eq!(
            fm.get("folded").map(String::as_str),
            Some("Use at session start to map tasks and slices.")
        );
        assert_eq!(
            fm.get("literal").map(String::as_str),
            Some("first line\nsecond line")
        );
    }

    #[test]
    fn extract_placeholders_respects_fences_and_metadoc_flag() {
        let md = "\
# {{PROJECT_NAME}}
Metadoc `{{UPPER_SNAKE_CASE}}` and ``{{PLACEHOLDER}}`` vs `{{CMD_TEST}}`.
```md
{{INSIDE_FENCE}}
```
{{A_TOKEN}} and {{0_NOT_LEADING_ALPHA}}
";
        assert_eq!(
            extract_placeholders(md, true),
            vec![
                "A_TOKEN".to_string(),
                "CMD_TEST".to_string(),
                "PROJECT_NAME".to_string()
            ]
        );
        assert_eq!(
            extract_placeholders(md, false),
            vec![
                "A_TOKEN".to_string(),
                "CMD_TEST".to_string(),
                "PLACEHOLDER".to_string(),
                "PROJECT_NAME".to_string(),
                "UPPER_SNAKE_CASE".to_string(),
            ]
        );
    }

    #[test]
    fn extract_relative_links_preserves_1_based_lines_and_filters_schemes() {
        let md = "\
# Docs
See [Index](./.agents/INDEX.md#rules) and `[ignored](./fake.md)`.
```md
[fenced](./fenced.md)
```
External [web](https://example.com), [mcp](interlinked://manifest), [conv](conversation://abc), [file](file:///tmp/a), [anchor](#top).
HTML <img src=\"./assets/arch.svg#layer\" /> and <a href='../README.md'>root</a>.
UTF-8 en-dash s–x and h–y and Diátaxis prose before [Wiki](./wiki/Home.md).
";
        let links = extract_relative_links(md);
        assert_eq!(
            links,
            vec![
                (2, "./.agents/INDEX.md".to_string()),
                (7, "./assets/arch.svg".to_string()),
                (7, "../README.md".to_string()),
                (8, "./wiki/Home.md".to_string()),
            ]
        );
    }

    #[test]
    fn validate_frontmatter_yaml12_accepts_urls_identifiers_comments_quotes_and_blocks() {
        let valid_doc = "\
\u{feff}---
# comment: allowed at top level
name: orient-codebase
alwaysApply: true
plain_urls: See https://example.com/#sec and std::io::Error (arXiv:2612.40749) # note: ok
double_q: \"Tier 2/3: blast radius with \\\"inner: quote\\\"\" # comment: ok
single_q: 'Tier 2/3: it''s valid' # comment: ok
folded: >- # folded block: ok
  Tier 2/3: blast radius
  Next step: verify
literal: |-
  line 1: ok
    \tindented_literal_tab_content: ok
seq_items:
  - \"quoted: item\"
  - plain_item
---
# Body: unquoted colons outside frontmatter are untouched
";
        assert!(validate_frontmatter_yaml12(valid_doc).is_empty());
        let parsed = parse_frontmatter(valid_doc).expect("parse_frontmatter must parse valid_doc");
        assert_eq!(
            parsed.get("double_q").map(String::as_str),
            Some("Tier 2/3: blast radius with \"inner: quote\"")
        );
        assert_eq!(
            parsed.get("single_q").map(String::as_str),
            Some("Tier 2/3: it's valid")
        );
        assert_eq!(
            parsed.get("folded").map(String::as_str),
            Some("Tier 2/3: blast radius Next step: verify")
        );
        let plain_md = "# No frontmatter: ok\n";
        assert!(validate_frontmatter_yaml12(plain_md).is_empty());
    }

    #[test]
    fn validate_frontmatter_yaml12_flags_unquoted_colons_and_continuations() {
        let plain_colon = "---\nname: demo\ndescription: Tier 2/3: blast radius\n---\n";
        let issues = validate_frontmatter_yaml12(plain_colon);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].line, 3);

        let tab_colon = "---\ndescription: Tier 2/3:\tblast\n---\n";
        assert_eq!(validate_frontmatter_yaml12(tab_colon).len(), 1);

        let trailing_colon = "---\ndescription: Ends with colon:   # comment\n---\n";
        assert_eq!(validate_frontmatter_yaml12(trailing_colon).len(), 1);

        let nested_map = "---\ndescription:\n  Nested: mapping\n---\n";
        let nested_issues = validate_frontmatter_yaml12(nested_map);
        assert_eq!(nested_issues.len(), 1);
        assert_eq!(nested_issues[0].line, 3);

        let cont_colon = "---\ndescription: First line\n  continuation: colon\n---\n";
        let cont_issues = validate_frontmatter_yaml12(cont_colon);
        assert_eq!(cont_issues.len(), 1);
        assert_eq!(cont_issues[0].line, 3);
    }

    #[test]
    fn validate_frontmatter_yaml12_flags_quote_tab_spacing_and_reserved_hazards() {
        let early_dq = "---\ndescription: \"Early\": unquoted\n---\n";
        assert_eq!(validate_frontmatter_yaml12(early_dq).len(), 1);

        let unclosed_dq = "---\ndescription: \"Unclosed\\\"\n---\n";
        assert_eq!(validate_frontmatter_yaml12(unclosed_dq).len(), 1);

        let early_sq = "---\ndescription: 'Early': unquoted\n---\n";
        assert_eq!(validate_frontmatter_yaml12(early_sq).len(), 1);

        let unclosed_sq = "---\ndescription: 'Unclosed''\n---\n";
        assert_eq!(validate_frontmatter_yaml12(unclosed_sq).len(), 1);

        let block_tab = "---\ndescription: >-\n\tTab indented\n---\n";
        let tab_issues = validate_frontmatter_yaml12(block_tab);
        assert_eq!(tab_issues.len(), 1);
        assert_eq!(tab_issues[0].line, 3);

        let partial_tab = "---\ndescription: |-\n  two_spaces\n \tone_space_then_tab\n---\n";
        assert_eq!(validate_frontmatter_yaml12(partial_tab).len(), 1);

        let no_space = "---\ndescription:missing_space\n---\n";
        assert_eq!(validate_frontmatter_yaml12(no_space).len(), 1);

        let reserved_bt = "---\ndescription: `backtick` start\n---\n";
        assert_eq!(validate_frontmatter_yaml12(reserved_bt).len(), 1);

        let reserved_at = "---\ndescription: @handle start\n---\n";
        assert_eq!(validate_frontmatter_yaml12(reserved_at).len(), 1);

        let unclosed_fm = "---\nname: demo\n# missing closing fence\n";
        let fm_issues = validate_frontmatter_yaml12(unclosed_fm);
        assert_eq!(fm_issues.len(), 1);
        assert_eq!(fm_issues[0].line, 1);
    }

    #[test]
    fn extract_relative_links_ignores_rustdoc_intradoc_math_indexing_and_preserves_unicode() {
        let md = "\
Rustdoc `[Canvas](super::Canvas)`, [Dialog](crate::dialog::DialogHost), [Role](field@KeyRole::pages).
Math matrix M[i](x) + fn_table[0](arg) vs real ([Guide](./café.md)) and ![Icon](./图标.svg).
";
        let links = extract_relative_links(md);
        assert_eq!(
            links,
            vec![(2, "./café.md".to_string()), (2, "./图标.svg".to_string()),]
        );
    }
}
