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
        let (raw_key, raw_rest) = ln.split_once(':')?;
        let key = raw_key.trim();
        if !is_valid_yaml_key(key) {
            return None;
        }
        let raw_val = raw_rest.trim();
        if matches!(raw_val, "" | ">" | ">-" | ">+" | "|" | "|-" | "|+") {
            let is_literal = raw_val.starts_with('|');
            let (block_val, next_i) = collect_yaml_block(&lines, i + 1, end_idx, is_literal);
            map.insert(key.to_string(), block_val);
            i = next_i;
        } else {
            map.insert(key.to_string(), parse_inline_yaml_scalar(raw_val));
            i += 1;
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
    if raw_val.len() >= 2 && raw_val.starts_with('"') && raw_val.ends_with('"') {
        return unescape_double_quoted(&raw_val[1..raw_val.len() - 1]);
    }
    if raw_val.len() >= 2 && raw_val.starts_with('\'') && raw_val.ends_with('\'') {
        return raw_val[1..raw_val.len() - 1].replace("''", "'");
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
        if b == b'#' && idx > 0 && bytes[idx - 1].is_ascii_whitespace() {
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
