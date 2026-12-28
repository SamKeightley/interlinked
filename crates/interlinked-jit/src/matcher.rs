use crate::cards::{ALL_CARDS, JitCard, MAX_CARDS_PER_EVENT};

/// Inputs extracted from a tool invocation or failure event for JIT matching.
#[derive(Debug, Clone, Default)]
pub struct JitInput<'a> {
    pub file_path: Option<&'a str>,
    pub content_or_diff: Option<&'a str>,
    pub command: Option<&'a str>,
    pub stderr: Option<&'a str>,
    pub consecutive_failures: u32,
}

/// Evaluates all JIT triggers in deterministic priority order and returns at
/// most 2 matching cards per tool event.
#[must_use]
pub fn match_cards(
    input: &JitInput<'_>,
    active_packs: &[String],
    active_domains: &[String],
) -> Vec<JitCard> {
    let ctx = EvalContext::new(input, active_packs, active_domains);
    let mut matched = Vec::with_capacity(MAX_CARDS_PER_EVENT);

    for card in &ALL_CARDS {
        if matches_card(card.id, &ctx) {
            matched.push(card.clone());
            if matched.len() >= MAX_CARDS_PER_EVENT {
                break;
            }
        }
    }

    matched
}

/// Normalized, preprocessed context computed once per `match_cards` call.
pub(crate) struct EvalContext<'a> {
    pub(crate) norm_path: Option<String>,
    pub(crate) raw_content: Option<String>,
    pub(crate) rust_code_with_strings: Option<String>,
    pub(crate) rust_code_no_strings: Option<String>,
    pub(crate) rust_prod_code: Option<String>,
    pub(crate) input: &'a JitInput<'a>,
    pub(crate) active_packs: &'a [String],
    pub(crate) active_domains: &'a [String],
}

impl<'a> EvalContext<'a> {
    pub(crate) fn new(
        input: &'a JitInput<'a>,
        active_packs: &'a [String],
        active_domains: &'a [String],
    ) -> Self {
        let norm_path = input.file_path.map(normalize_path);
        let raw_content = input.content_or_diff.map(extract_active_lines);

        let is_rs = norm_path.as_deref().is_some_and(|p| has_ext_ci(p, "rs"));

        let (rust_code_with_strings, rust_code_no_strings, rust_prod_code) = if is_rs {
            if let Some(code) = raw_content.as_deref() {
                (
                    Some(scan_rust_code(code, false, false)),
                    Some(scan_rust_code(code, true, false)),
                    Some(scan_rust_code(code, true, true)),
                )
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };

        Self {
            norm_path,
            raw_content,
            rust_code_with_strings,
            rust_code_no_strings,
            rust_prod_code,
            input,
            active_packs,
            active_domains,
        }
    }
}

pub(crate) fn matches_card(id: &str, ctx: &EvalContext<'_>) -> bool {
    match id {
        "constitution-edit-guard" => match_constitution_edit_guard(ctx),
        "stuck-loop-two-hypotheses" => ctx.input.consecutive_failures >= 2,
        "rust-unsafe-block" => match_rust_unsafe_block(ctx),
        "ffi-nullability-lifetime" => match_ffi_nullability_lifetime(ctx),
        "crypto-constant-time" => match_crypto_constant_time(ctx),
        "python-security-sink" => match_python_security_sink(ctx),
        "shell-ci-pinning" => match_shell_ci_pinning(ctx),
        "sql-migration-ddl" => match_sql_migration_ddl(ctx),
        "rust-async-lock" => match_rust_async_lock(ctx),
        "rust-unwrap-prod" => match_rust_unwrap_prod(ctx),
        "floor-guard-ratchet" => match_floor_guard_ratchet(ctx),
        "dependency-manifest" => match_dependency_manifest(ctx),
        "ui-a11y-clickable-div" => match_ui_a11y_clickable_div(ctx),
        _ => false,
    }
}

fn match_constitution_edit_guard(ctx: &EvalContext<'_>) -> bool {
    let Some(path) = ctx.norm_path.as_deref() else {
        return false;
    };
    ends_with_path_ci(path, "AGENTS.md")
        || ends_with_path_ci(path, ".agents/interlinked.toml")
        || ends_with_path_ci(path, ".agents/autonomy.json")
}

fn match_rust_unsafe_block(ctx: &EvalContext<'_>) -> bool {
    let Some(code) = ctx.rust_code_no_strings.as_deref() else {
        return false;
    };
    contains_rust_unsafe_block_or_fn(code)
}

fn match_ffi_nullability_lifetime(ctx: &EvalContext<'_>) -> bool {
    let Some(code) = ctx.rust_code_with_strings.as_deref() else {
        return false;
    };
    code.contains("extern \"C\"")
        || code.contains("extern \"C-unwind\"")
        || code.contains("extern \"system\"")
        || code.contains("extern \"system-unwind\"")
        || code.contains("*mut ")
        || code.contains("*const ")
}

fn match_rust_unwrap_prod(ctx: &EvalContext<'_>) -> bool {
    let Some(path) = ctx.norm_path.as_deref() else {
        return false;
    };
    if !has_ext_ci(path, "rs") || is_rust_test_path(path) {
        return false;
    }
    let Some(prod_code) = ctx.rust_prod_code.as_deref() else {
        return false;
    };
    prod_code.contains(".unwrap()")
        || prod_code.contains(".expect(")
        || contains_word_followed_by(prod_code, "panic", "!(")
}

fn match_floor_guard_ratchet(ctx: &EvalContext<'_>) -> bool {
    let Some(path) = ctx.norm_path.as_deref() else {
        return false;
    };

    if has_ext_ci(path, "rs") {
        let prod_allow = !is_rust_test_path(path)
            && ctx
                .rust_prod_code
                .as_deref()
                .is_some_and(|code| code.contains("#[allow(") || code.contains("#![allow("));
        let test_ignore = ctx
            .rust_code_no_strings
            .as_deref()
            .is_some_and(has_rust_ignore_attr);
        return prod_allow || test_ignore;
    }

    let Some(content) = ctx.raw_content.as_deref() else {
        return false;
    };

    if has_ext_ci(path, "ts")
        || has_ext_ci(path, "tsx")
        || has_ext_ci(path, "js")
        || has_ext_ci(path, "jsx")
        || has_ext_ci(path, "mjs")
        || has_ext_ci(path, "cjs")
    {
        return [
            "@ts-ignore",
            "@ts-expect-error",
            "eslint-disable",
            "it.skip(",
            "test.skip(",
            "describe.skip(",
        ]
        .iter()
        .any(|needle| content.contains(needle));
    }

    if has_ext_ci(path, "py") {
        return [
            "pytest.mark.skip",
            "unittest.skip",
            "nosemgrep",
            "# type: ignore",
        ]
        .iter()
        .any(|needle| content.contains(needle));
    }

    if has_ext_ci(path, "go") {
        return content.contains("//nolint")
            || content.contains("// nolint")
            || content.contains("t.Skip(");
    }

    false
}

fn has_rust_ignore_attr(code_no_strings: &str) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = code_no_strings[pos..].find("#[ignore") {
        let after = pos + rel + "#[ignore".len();
        let next = code_no_strings.as_bytes().get(after).copied();
        if matches!(
            next,
            Some(b']' | b'=' | b'(' | b' ' | b'\t' | b'\r' | b'\n')
        ) {
            return true;
        }
        pos = after;
    }
    false
}

fn match_rust_async_lock(ctx: &EvalContext<'_>) -> bool {
    let Some(code) = ctx.rust_code_no_strings.as_deref() else {
        return false;
    };
    has_std_sync_mutex(code) && contains_await(code)
}

fn match_sql_migration_ddl(ctx: &EvalContext<'_>) -> bool {
    let Some(path) = ctx.norm_path.as_deref() else {
        return false;
    };
    let lower_path = path.to_ascii_lowercase();
    if !has_ext_ci(path, "sql") && !lower_path.contains("migration") {
        return false;
    }
    let Some(content) = ctx.raw_content.as_deref() else {
        return false;
    };
    let normalized = normalize_sql(content);
    contains_sql_phrase(&normalized, "ALTER TABLE")
        || contains_sql_phrase(&normalized, "DROP TABLE")
        || contains_sql_phrase(&normalized, "DROP COLUMN")
        || has_non_concurrent_create_index(&normalized)
}

fn match_dependency_manifest(ctx: &EvalContext<'_>) -> bool {
    let Some(path) = ctx.norm_path.as_deref() else {
        return false;
    };
    let name = file_name(path);
    name.eq_ignore_ascii_case("Cargo.toml")
        || name.eq_ignore_ascii_case("package.json")
        || name.eq_ignore_ascii_case("pyproject.toml")
        || name.eq_ignore_ascii_case("go.mod")
}

fn match_crypto_constant_time(ctx: &EvalContext<'_>) -> bool {
    let Some(content) = ctx.raw_content.as_deref() else {
        return false;
    };
    let domain_active = ctx
        .active_domains
        .iter()
        .chain(ctx.active_packs.iter())
        .any(|item| item.eq_ignore_ascii_case("crypto-and-protocols"));

    let lower_path = ctx
        .norm_path
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let security_path = is_security_path(&lower_path);

    if !domain_active && !security_path {
        return false;
    }

    let code_to_check = ctx.rust_code_no_strings.as_deref().unwrap_or(content);
    let has_op = code_to_check.contains("==") || code_to_check.contains("vec!");
    if !has_op {
        return false;
    }

    let lower_content = code_to_check.to_ascii_lowercase();
    has_crypto_keyword(&lower_path) || has_crypto_keyword(&lower_content)
}

fn match_python_security_sink(ctx: &EvalContext<'_>) -> bool {
    let Some(path) = ctx.norm_path.as_deref() else {
        return false;
    };
    if !has_ext_ci(path, "py") {
        return false;
    }
    let Some(content) = ctx.raw_content.as_deref() else {
        return false;
    };
    let code = strip_hash_comments(content);
    has_python_shell_true(&code)
        || code.contains("pickle.load")
        || contains_python_builtin_call(&code, "eval")
        || contains_python_builtin_call(&code, "exec")
        || has_unsafe_yaml_load(&code)
}

fn match_shell_ci_pinning(ctx: &EvalContext<'_>) -> bool {
    let Some(path) = ctx.norm_path.as_deref() else {
        return false;
    };
    if !is_github_workflow_path(path) {
        return false;
    }
    let Some(content) = ctx.raw_content.as_deref() else {
        return false;
    };
    let code = strip_hash_comments(content);
    for line in code.lines() {
        if let Some((_, rhs)) = line.split_once("uses:")
            && rhs.contains("@v")
        {
            return true;
        }
        if contains_github_event_expr(line) {
            return true;
        }
    }
    false
}

fn match_ui_a11y_clickable_div(ctx: &EvalContext<'_>) -> bool {
    let Some(path) = ctx.norm_path.as_deref() else {
        return false;
    };
    let is_ui = has_ext_ci(path, "tsx")
        || has_ext_ci(path, "jsx")
        || has_ext_ci(path, "vue")
        || has_ext_ci(path, "svelte")
        || has_ext_ci(path, "astro")
        || has_ext_ci(path, "html");
    if !is_ui {
        return false;
    }
    let Some(content) = ctx.raw_content.as_deref() else {
        return false;
    };
    has_clickable_div_or_span(content)
}

// ---------------------------------------------------------------------------
// Path & diff helpers
// ---------------------------------------------------------------------------

fn normalize_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let trimmed = replaced.strip_prefix("./").unwrap_or(&replaced);
    trimmed.to_owned()
}

fn file_name(norm_path: &str) -> &str {
    norm_path.rsplit('/').next().unwrap_or(norm_path)
}

fn has_ext_ci(norm_path: &str, ext: &str) -> bool {
    let name = file_name(norm_path);
    match name.rsplit_once('.') {
        Some((stem, found_ext)) => !stem.is_empty() && found_ext.eq_ignore_ascii_case(ext),
        None => false,
    }
}

fn ends_with_path_ci(norm_path: &str, suffix: &str) -> bool {
    if norm_path.eq_ignore_ascii_case(suffix) {
        return true;
    }
    let n_len = norm_path.len();
    let s_len = suffix.len();
    if n_len <= s_len {
        return false;
    }
    let split = n_len - s_len;
    norm_path.as_bytes().get(split - 1) == Some(&b'/')
        && norm_path.is_char_boundary(split)
        && norm_path[split..].eq_ignore_ascii_case(suffix)
}

fn is_rust_test_path(norm_path: &str) -> bool {
    let lower = norm_path.to_ascii_lowercase();
    if lower.starts_with("tests/") || lower.contains("/tests/") {
        return true;
    }
    let name = file_name(&lower);
    name == "tests.rs" || name.ends_with("_test.rs") || name.ends_with("_tests.rs")
}

fn is_github_workflow_path(norm_path: &str) -> bool {
    let lower = norm_path.to_ascii_lowercase();
    let in_workflows =
        lower.starts_with(".github/workflows/") || lower.contains("/.github/workflows/");
    in_workflows && (has_ext_ci(&lower, "yml") || has_ext_ci(&lower, "yaml"))
}

fn is_security_path(lower_path: &str) -> bool {
    const TOKENS: &[&str] = &[
        "crypto",
        "auth",
        "security",
        "hmac",
        "signature",
        "cipher",
        "secret",
        "jwt",
        "oauth",
        "tls",
        "session",
        "token",
        "passwd",
        "password",
        "credential",
    ];
    TOKENS.iter().any(|tok| lower_path.contains(tok))
}

fn has_crypto_keyword(lower_text: &str) -> bool {
    const KEYWORDS: &[&str] = &["hmac", "secret", "signature", "cipher", "token"];
    KEYWORDS.iter().any(|kw| lower_text.contains(kw))
}

fn extract_active_lines(text: &str) -> String {
    let has_hunk = text.lines().any(|l| l.starts_with("@@ "));
    let has_headers =
        text.lines().any(|l| l.starts_with("--- ")) && text.lines().any(|l| l.starts_with("+++ "));
    if !has_hunk && !has_headers {
        return text.to_owned();
    }

    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        if line.starts_with("diff --git ")
            || line.starts_with("index ")
            || line.starts_with("--- ")
            || line.starts_with("+++ ")
            || line.starts_with("@@ ")
            || line.starts_with('-')
        {
            continue;
        }
        if let Some(rest) = line.strip_prefix('+') {
            out.push_str(rest);
        } else if let Some(rest) = line.strip_prefix(' ') {
            out.push_str(rest);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

// ---------------------------------------------------------------------------
// Rust lexical scanner (comments, strings, and #[cfg(test)] exclusion)
// ---------------------------------------------------------------------------

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn scan_rust_code(src: &str, strip_strings: bool, skip_cfg_test: bool) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0usize;
    let mut pending_cfg_test = false;
    let mut cfg_brace_depth = 0usize;

    while i < len {
        let b = bytes[i];
        let suppressed = pending_cfg_test || cfg_brace_depth > 0;

        // Line comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i = skip_line_comment(bytes, i + 2);
            continue;
        }

        // Nested block comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_rust_block_comment(bytes, i + 2, &mut out);
            continue;
        }

        // Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        if let Some(end) = try_match_raw_string(bytes, i) {
            emit_literal_or_spaces(bytes, i, end, suppressed || strip_strings, &mut out);
            i = end;
            continue;
        }

        // Regular string literal
        if b == b'"' {
            let end = skip_quoted_string(bytes, i + 1);
            emit_literal_or_spaces(bytes, i, end, suppressed || strip_strings, &mut out);
            i = end;
            continue;
        }

        // Char literal (distinguished from lifetimes like 'a)
        if b == b'\''
            && let Some(end) = try_match_char_literal(src, i)
        {
            emit_literal_or_spaces(bytes, i, end, suppressed || strip_strings, &mut out);
            i = end;
            continue;
        }

        // Attribute handling for #[cfg(test)] and #[test]
        if skip_cfg_test
            && cfg_brace_depth == 0
            && b == b'#'
            && bytes.get(i + 1) == Some(&b'[')
            && let Some(end) = find_attribute_end(bytes, i + 2)
        {
            if is_test_attribute(&src[i + 2..end - 1]) {
                pending_cfg_test = true;
                i = end;
                continue;
            }
            if pending_cfg_test {
                i = end;
                continue;
            }
        }

        if pending_cfg_test {
            if b == b'{' {
                pending_cfg_test = false;
                cfg_brace_depth = 1;
            } else if b == b';' {
                pending_cfg_test = false;
            }
            if b == b'\n' {
                out.push(b'\n');
            }
            i += 1;
            continue;
        }

        if cfg_brace_depth > 0 {
            if b == b'{' {
                cfg_brace_depth += 1;
            } else if b == b'}' {
                cfg_brace_depth -= 1;
            } else if b == b'\n' {
                out.push(b'\n');
            }
            i += 1;
            continue;
        }

        out.push(b);
        i += 1;
    }

    String::from_utf8(out).unwrap_or_default()
}

fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_rust_block_comment(bytes: &[u8], mut i: usize, out: &mut Vec<u8>) -> usize {
    let mut depth = 1usize;
    while i < bytes.len() && depth > 0 {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
        } else {
            if bytes[i] == b'\n' {
                out.push(b'\n');
            }
            i += 1;
        }
    }
    i
}

fn try_match_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && is_ident_byte(bytes[start - 1]) {
        return None;
    }
    let mut idx = start;
    if matches!(bytes[idx], b'b' | b'c') && bytes.get(idx + 1) == Some(&b'r') {
        idx += 2;
    } else if bytes[idx] == b'r' {
        idx += 1;
    } else {
        return None;
    }

    let mut hashes = 0usize;
    while bytes.get(idx) == Some(&b'#') {
        hashes += 1;
        idx += 1;
    }
    if bytes.get(idx) != Some(&b'"') {
        return None;
    }
    idx += 1;

    while idx < bytes.len() {
        if bytes[idx] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(idx + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(idx + 1 + hashes);
            }
        }
        idx += 1;
    }
    Some(bytes.len())
}

fn skip_quoted_string(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'"' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn try_match_char_literal(src: &str, start: usize) -> Option<usize> {
    let rest = src.get(start + 1..)?;
    if let Some(after_slash) = rest.strip_prefix('\\') {
        let mut chars = after_slash.char_indices();
        let (_, first) = chars.next()?;
        if first == '\n' {
            return None;
        }
        for (offset, ch) in chars {
            if ch == '\'' {
                return Some(start + 2 + offset + 1);
            }
            if ch == '\n' || offset > 12 {
                return None;
            }
        }
        return None;
    }
    let mut chars = rest.chars();
    let ch = chars.next()?;
    if ch == '\'' || ch == '\n' {
        return None;
    }
    if chars.next() == Some('\'') {
        return Some(start + 1 + ch.len_utf8() + 1);
    }
    None
}

fn find_attribute_end(bytes: &[u8], mut i: usize) -> Option<usize> {
    let mut depth = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = skip_quoted_string(bytes, i + 1),
            b'[' => {
                depth += 1;
                i += 1;
            }
            b']' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn is_test_attribute(inner: &str) -> bool {
    let compact: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    compact == "cfg(test)" || compact == "test"
}

fn emit_literal_or_spaces(
    bytes: &[u8],
    start: usize,
    end: usize,
    as_spaces: bool,
    out: &mut Vec<u8>,
) {
    if !as_spaces {
        out.extend_from_slice(&bytes[start..end]);
        return;
    }
    for &b in &bytes[start..end] {
        out.push(if b == b'\n' { b'\n' } else { b' ' });
    }
}

// ---------------------------------------------------------------------------
// Rust pattern helpers
// ---------------------------------------------------------------------------

fn contains_rust_unsafe_block_or_fn(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = code[pos..].find("unsafe") {
        let idx = pos + rel;
        let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let after = idx + "unsafe".len();
        let after_ok = bytes.get(after).is_none_or(|&b| !is_ident_byte(b));
        if before_ok && after_ok {
            let tail = code[after..].trim_start();
            if tail.starts_with('{') {
                return true;
            }
            if let Some(after_fn) = tail.strip_prefix("fn")
                && after_fn
                    .as_bytes()
                    .first()
                    .is_none_or(|&b| !is_ident_byte(b))
            {
                return true;
            }
        }
        pos = after;
    }
    false
}

fn contains_word_followed_by(text: &str, word: &str, suffix: &str) -> bool {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find(word) {
        let idx = pos + rel;
        let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let after = idx + word.len();
        if before_ok && text[after..].starts_with(suffix) {
            return true;
        }
        pos = after;
    }
    false
}

fn has_std_sync_mutex(code: &str) -> bool {
    if code.contains("std::sync::Mutex") {
        return true;
    }
    let mut pos = 0usize;
    while let Some(rel) = code[pos..].find("std::sync::{") {
        let start = pos + rel + "std::sync::{".len();
        if let Some(end_rel) = code[start..].find('}') {
            let group = &code[start..start + end_rel];
            if group
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .any(|tok| tok == "Mutex")
            {
                return true;
            }
        }
        pos = start;
    }
    false
}

fn contains_await(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = code[pos..].find(".await") {
        let after = pos + rel + ".await".len();
        if bytes.get(after).is_none_or(|&b| !is_ident_byte(b)) {
            return true;
        }
        pos = after;
    }
    false
}

// ---------------------------------------------------------------------------
// SQL helpers
// ---------------------------------------------------------------------------

fn normalize_sql(content: &str) -> String {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut cleaned = String::with_capacity(len);
    let mut i = 0usize;
    let mut last_space = true;

    while i < len {
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i = skip_line_comment(bytes, i + 2);
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < len {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if !last_space {
                cleaned.push(' ');
                last_space = true;
            }
        } else {
            cleaned.push(b.to_ascii_uppercase() as char);
            last_space = false;
        }
        i += 1;
    }
    cleaned
}

fn contains_sql_phrase(upper_norm: &str, phrase: &str) -> bool {
    let bytes = upper_norm.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = upper_norm[pos..].find(phrase) {
        let idx = pos + rel;
        let after = idx + phrase.len();
        let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let after_ok = bytes.get(after).is_none_or(|&b| !is_ident_byte(b));
        if before_ok && after_ok {
            return true;
        }
        pos = after;
    }
    false
}

fn has_non_concurrent_create_index(upper_norm: &str) -> bool {
    for pattern in ["CREATE INDEX", "CREATE UNIQUE INDEX"] {
        let bytes = upper_norm.as_bytes();
        let mut pos = 0usize;
        while let Some(rel) = upper_norm[pos..].find(pattern) {
            let idx = pos + rel;
            let after = idx + pattern.len();
            let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
            let after_ok = bytes.get(after).is_none_or(|&b| !is_ident_byte(b));
            if before_ok && after_ok {
                let tail = upper_norm[after..].trim_start();
                if !tail.starts_with("CONCURRENTLY") {
                    return true;
                }
            }
            pos = after;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Python & YAML helpers
// ---------------------------------------------------------------------------

fn strip_hash_comments(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    for line in content.lines() {
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        for ch in line.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
                continue;
            }
            if ch == '\\' && (in_single || in_double) {
                out.push(ch);
                escaped = true;
                continue;
            }
            if ch == '\'' && !in_double {
                in_single = !in_single;
            } else if ch == '"' && !in_single {
                in_double = !in_double;
            } else if ch == '#' && !in_single && !in_double {
                break;
            }
            out.push(ch);
        }
        out.push('\n');
    }
    out
}

fn has_python_shell_true(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = code[pos..].find("shell") {
        let idx = pos + rel;
        let after = idx + "shell".len();
        let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        if before_ok {
            let rest = code[after..].trim_start_matches([' ', '\t']);
            if let Some(after_eq) = rest.strip_prefix('=') {
                let rhs = after_eq.trim_start_matches([' ', '\t']);
                if let Some(after_true) = rhs.strip_prefix("True")
                    && after_true
                        .as_bytes()
                        .first()
                        .is_none_or(|&b| !is_ident_byte(b))
                {
                    return true;
                }
            }
        }
        pos = after;
    }
    false
}

fn contains_python_builtin_call(code: &str, name: &str) -> bool {
    let bytes = code.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = code[pos..].find(name) {
        let idx = pos + rel;
        let after = idx + name.len();
        let before_ok = idx == 0 || (!is_ident_byte(bytes[idx - 1]) && bytes[idx - 1] != b'.');
        if before_ok && code[after..].starts_with('(') {
            return true;
        }
        pos = after;
    }
    false
}

fn has_unsafe_yaml_load(code: &str) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = code[pos..].find("yaml.load(") {
        let start = pos + rel + "yaml.load(".len();
        let rest = &code[start..];
        let call_end = find_call_end(rest);
        let args = &rest[..call_end];
        if !args.contains("SafeLoader") {
            return true;
        }
        pos = start + call_end;
    }
    false
}

fn find_call_end(rest: &str) -> usize {
    let mut depth = 1usize;
    for (idx, ch) in rest.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return idx;
                }
            }
            _ => {}
        }
    }
    rest.len()
}

fn contains_github_event_expr(line: &str) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = line[pos..].find("${{") {
        let start = pos + rel + 3;
        let rest = line[start..].trim_start();
        if rest.starts_with("github.event.") {
            return true;
        }
        pos = start;
    }
    false
}

// ---------------------------------------------------------------------------
// HTML / JSX / Vue / Svelte tag scanner
// ---------------------------------------------------------------------------

fn has_clickable_div_or_span(content: &str) -> bool {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if let Some(after_tag) = match_div_or_span_open(bytes, i) {
            let tag_end = find_opening_tag_end(bytes, after_tag);
            if let Some(tag_slice) = content.get(after_tag..tag_end)
                && tag_has_click_handler(tag_slice)
            {
                return true;
            }
            i = tag_end;
            continue;
        }
        i += 1;
    }
    false
}

fn match_div_or_span_open(bytes: &[u8], lt_idx: usize) -> Option<usize> {
    let rest = bytes.get(lt_idx + 1..)?;
    for tag in [b"div".as_slice(), b"span".as_slice()] {
        if rest.len() > tag.len()
            && rest[..tag.len()].eq_ignore_ascii_case(tag)
            && matches!(rest[tag.len()], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/')
        {
            return Some(lt_idx + 1 + tag.len());
        }
    }
    None
}

fn find_opening_tag_end(bytes: &[u8], mut i: usize) -> usize {
    let mut brace_depth = 0usize;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b'>' if brace_depth == 0 => return i + 1,
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

fn tag_has_click_handler(tag_attrs: &str) -> bool {
    let bytes = tag_attrs.as_bytes();
    for needle in ["onClick", "@click", "on:click", "onclick="] {
        let mut pos = 0usize;
        while let Some(rel) = tag_attrs[pos..].find(needle) {
            let idx = pos + rel;
            let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
            if before_ok {
                return true;
            }
            pos = idx + needle.len();
        }
    }
    false
}
