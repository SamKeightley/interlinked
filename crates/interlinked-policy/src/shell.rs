//! Shell command splitting, tokenization, and canonical command-family normalization.

const MAX_SUBSHELL_DEPTH: usize = 16;

/// Splits a compound shell command on unquoted `;`, `&`, `&&`, `||`, `|`, `|&`, and newlines,
/// and extracts subshell/group content inside `` `...` ``, `$(...)`, `( ... )`, `{ ...; }`,
/// `<(...)`, and `>(...)`.
pub fn split_shell_segments(cmd: &str) -> Vec<String> {
    let stripped = cmd.strip_prefix('\u{FEFF}').unwrap_or(cmd);
    let mut out = Vec::new();
    split_segments_inner(stripped, 0, &mut out);
    out
}

/// Splits a command into pipe-separated chains (used to detect `curl ... | sh` patterns),
/// including pipelines nested inside subshells, brace groups, or process substitutions.
pub(crate) fn split_pipe_chains(cmd: &str) -> Vec<Vec<String>> {
    let mut chains = Vec::new();
    split_pipe_chains_inner(cmd, 0, &mut chains);
    chains
}

fn split_pipe_chains_inner(cmd: &str, depth: usize, chains: &mut Vec<Vec<String>>) {
    let chars: Vec<char> = cmd.chars().collect();
    let mut current_chain = Vec::new();
    let mut stage_subshells = Vec::new();
    let mut all_subshells = Vec::new();
    let mut buf = String::new();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && !in_sq && i + 1 < chars.len() {
            buf.push(ch);
            buf.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if matches!(ch, '\'' | '"') && toggle_quote(ch, &mut in_sq, &mut in_dq) {
            buf.push(ch);
            i += 1;
            continue;
        }
        if !in_sq
            && depth < MAX_SUBSHELL_DEPTH
            && let Some((maybe_inner, next_i)) = try_extract_subshell(&chars, i, in_dq, &mut buf)
        {
            if let Some(inner) = maybe_inner {
                stage_subshells.push(inner.clone());
                all_subshells.push(inner);
            }
            i = next_i;
            continue;
        }
        if !in_sq && !in_dq {
            if ch == '|'
                && chars.get(i + 1).copied() != Some('|')
                && (i == 0 || chars[i - 1] != '>')
            {
                flush_pipe_stage(&mut current_chain, &mut buf, &mut stage_subshells);
                i += if chars.get(i + 1).copied() == Some('&') {
                    2
                } else {
                    1
                };
                continue;
            }
            if is_chain_boundary(&chars, i) {
                finish_pipe_chain(chains, &mut current_chain, &mut buf, &mut stage_subshells);
                i += chain_boundary_width(&chars, i);
                continue;
            }
        }
        buf.push(ch);
        i += 1;
    }

    finish_pipe_chain(chains, &mut current_chain, &mut buf, &mut stage_subshells);
    for sub in all_subshells {
        split_pipe_chains_inner(&sub, depth + 1, chains);
    }
}

fn flush_pipe_stage(
    current_chain: &mut Vec<String>,
    buf: &mut String,
    stage_subshells: &mut Vec<String>,
) {
    if buf.trim().is_empty() && !stage_subshells.is_empty() {
        for sub in stage_subshells.drain(..) {
            current_chain.extend(split_shell_segments(&sub));
        }
    } else {
        stage_subshells.clear();
        push_trimmed(current_chain, buf);
    }
    buf.clear();
}

fn finish_pipe_chain(
    chains: &mut Vec<Vec<String>>,
    current_chain: &mut Vec<String>,
    buf: &mut String,
    stage_subshells: &mut Vec<String>,
) {
    if !current_chain.is_empty() {
        flush_pipe_stage(current_chain, buf, stage_subshells);
        if !current_chain.is_empty() {
            chains.push(std::mem::take(current_chain));
        }
    } else {
        stage_subshells.clear();
        push_trimmed(current_chain, buf);
        if !current_chain.is_empty() {
            chains.push(std::mem::take(current_chain));
        }
    }
}

fn toggle_quote(ch: char, in_sq: &mut bool, in_dq: &mut bool) -> bool {
    if ch == '\'' && !*in_dq {
        *in_sq = !*in_sq;
        return true;
    }
    if ch == '"' && !*in_sq {
        *in_dq = !*in_dq;
        return true;
    }
    false
}

/// Consumes a PowerShell here-string (`@"..."@` / `@'...'@`) so embedded newlines
/// stay inside one command family instead of being treated as new statements.
fn consume_powershell_herestring(chars: &[char], i: usize, buf: &mut String) -> Option<usize> {
    if chars.get(i).copied() != Some('@') {
        return None;
    }
    let quote = chars.get(i + 1).copied()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    buf.push('@');
    buf.push(quote);
    let mut j = i + 2;
    while j < chars.len() {
        let at_line_start = j == 0 || matches!(chars[j - 1], '\n' | '\r');
        if at_line_start && chars[j] == quote && chars.get(j + 1).copied() == Some('@') {
            buf.push(quote);
            buf.push('@');
            return Some(j + 2);
        }
        buf.push(chars[j]);
        j += 1;
    }
    Some(chars.len())
}

fn is_standalone_ampersand(chars: &[char], i: usize) -> bool {
    if chars.get(i).copied() != Some('&') {
        return false;
    }
    let prev = i.checked_sub(1).and_then(|p| chars.get(p).copied());
    let next = chars.get(i + 1).copied();
    !matches!(prev, Some('&' | '|' | '>' | '<')) && !matches!(next, Some('&' | '>'))
}

fn is_chain_boundary(chars: &[char], i: usize) -> bool {
    let ch = chars[i];
    matches!(ch, ';' | '\n' | '\r')
        || (ch == '&' && chars.get(i + 1).copied() == Some('&'))
        || is_standalone_ampersand(chars, i)
        || (ch == '|' && chars.get(i + 1).copied() == Some('|'))
}

fn chain_boundary_width(chars: &[char], i: usize) -> usize {
    let ch = chars[i];
    if (ch == '&' && chars.get(i + 1).copied() == Some('&'))
        || (ch == '|' && chars.get(i + 1).copied() == Some('|'))
    {
        2
    } else {
        1
    }
}

fn split_segments_inner(cmd: &str, depth: usize, out: &mut Vec<String>) {
    let chars: Vec<char> = cmd.chars().collect();
    let mut buf = String::new();
    let mut subshells = Vec::new();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && !in_sq && i + 1 < chars.len() {
            buf.push(ch);
            buf.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if matches!(ch, '\'' | '"') && toggle_quote(ch, &mut in_sq, &mut in_dq) {
            buf.push(ch);
            i += 1;
            continue;
        }

        if !in_sq
            && !in_dq
            && let Some(next_i) = consume_powershell_herestring(&chars, i, &mut buf)
        {
            i = next_i;
            continue;
        }

        if !in_sq
            && depth < MAX_SUBSHELL_DEPTH
            && let Some((maybe_inner, next_i)) = try_extract_subshell(&chars, i, in_dq, &mut buf)
        {
            if let Some(inner) = maybe_inner {
                subshells.push(inner);
            }
            i = next_i;
            continue;
        }

        if !in_sq
            && !in_dq
            && let Some(width) = separator_width(&chars, i)
        {
            flush_segment_and_subshells(&mut buf, &mut subshells, depth, out);
            i += width;
            continue;
        }

        buf.push(ch);
        i += 1;
    }

    flush_segment_and_subshells(&mut buf, &mut subshells, depth, out);
}

fn flush_segment_and_subshells(
    buf: &mut String,
    subshells: &mut Vec<String>,
    depth: usize,
    out: &mut Vec<String>,
) {
    if subshells.is_empty() || !is_redirection_only_fragment(buf) {
        push_trimmed(out, buf);
    } else {
        buf.clear();
    }
    flush_subshells(subshells, depth, out);
}

fn try_extract_subshell(
    chars: &[char],
    i: usize,
    in_dq: bool,
    buf: &mut String,
) -> Option<(Option<String>, usize)> {
    let ch = chars[i];
    if ch == '$' && chars.get(i + 1).copied() == Some('(') {
        let (inner, next_i) = extract_balanced_group(chars, i + 2, '(', ')');
        return Some((non_empty_trimmed(inner), next_i));
    }
    if ch == '$'
        && chars.get(i + 1).copied() == Some('{')
        && chars
            .get(i + 2)
            .is_some_and(|c| c.is_whitespace() || *c == '|')
    {
        let start = if chars.get(i + 2).copied() == Some('|') {
            i + 3
        } else {
            i + 2
        };
        let (inner, next_i) = extract_balanced_group(chars, start, '{', '}');
        return Some((non_empty_trimmed(inner), next_i));
    }
    if ch == '`' {
        let (inner, next_i) = extract_backtick(chars, i + 1);
        return Some((non_empty_trimmed(inner), next_i));
    }
    if in_dq {
        return None;
    }
    try_extract_unquoted_group(chars, i, buf)
}

fn try_extract_unquoted_group(
    chars: &[char],
    i: usize,
    buf: &mut String,
) -> Option<(Option<String>, usize)> {
    let ch = chars[i];
    if matches!(ch, '<' | '>') && chars.get(i + 1).copied() == Some('(') {
        let (inner, next_i) = extract_balanced_group(chars, i + 2, '(', ')');
        return Some((non_empty_trimmed(inner), next_i));
    }
    if ch == '(' {
        if chars.get(i + 1).copied() == Some(')') && is_shell_ident(buf.trim()) {
            buf.clear();
            return Some((None, i + 2));
        }
        let (inner, next_i) = extract_balanced_group(chars, i + 1, '(', ')');
        return Some((non_empty_trimmed(inner), next_i));
    }
    if ch == '{' && is_command_group_prefix(buf) {
        buf.clear();
        let (inner, next_i) = extract_balanced_group(chars, i + 1, '{', '}');
        return Some((non_empty_trimmed(inner), next_i));
    }
    None
}

fn non_empty_trimmed(s: String) -> Option<String> {
    if s.trim().is_empty() { None } else { Some(s) }
}

fn is_shell_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_command_group_prefix(buf: &str) -> bool {
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        return true;
    }
    trimmed.split_whitespace().all(|tok| {
        matches!(
            tok,
            "!" | "time" | "if" | "then" | "elif" | "else" | "while" | "until" | "do"
        )
    })
}

fn is_redirection_only_fragment(buf: &str) -> bool {
    let tokens = tokenize_segment(buf);
    if tokens.is_empty() {
        return false;
    }
    let mut expect_target = false;
    for tok in &tokens {
        if expect_target {
            expect_target = false;
            continue;
        }
        if is_redirection_operator_token(tok) {
            expect_target = redirect_token_needs_next_arg(tok);
            continue;
        }
        return false;
    }
    true
}

fn is_redirection_operator_token(tok: &str) -> bool {
    let rest = tok.trim_start_matches(|c: char| c.is_ascii_digit());
    rest.starts_with('>') || rest.starts_with('<') || rest.starts_with("&>")
}

fn redirect_token_needs_next_arg(tok: &str) -> bool {
    let rest = tok.trim_start_matches(|c: char| c.is_ascii_digit());
    matches!(
        rest,
        ">" | ">>" | ">|" | ">&" | "&>" | "&>>" | "<" | "<<" | "<<<" | "<>" | "<&"
    )
}

fn flush_subshells(subshells: &mut Vec<String>, depth: usize, out: &mut Vec<String>) {
    for sub in subshells.drain(..) {
        split_segments_inner(&sub, depth + 1, out);
    }
}

fn separator_width(chars: &[char], i: usize) -> Option<usize> {
    let ch = chars[i];
    match ch {
        ';' | '\n' | '\r' => Some(1),
        '&' if chars.get(i + 1).copied() == Some('&') => Some(2),
        '&' if is_standalone_ampersand(chars, i) => Some(1),
        '|' if i == 0 || chars[i - 1] != '>' => {
            if matches!(chars.get(i + 1).copied(), Some('|' | '&')) {
                Some(2)
            } else {
                Some(1)
            }
        }
        _ => None,
    }
}

fn extract_balanced_group(
    chars: &[char],
    start: usize,
    open_ch: char,
    close_ch: char,
) -> (String, usize) {
    let mut inner = String::new();
    let mut i = start;
    let mut group_depth: usize = 1;
    let mut in_sq = false;
    let mut in_dq = false;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && !in_sq && i + 1 < chars.len() {
            inner.push(ch);
            inner.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if matches!(ch, '\'' | '"') && toggle_quote(ch, &mut in_sq, &mut in_dq) {
            inner.push(ch);
            i += 1;
            continue;
        }
        if !in_sq && !in_dq {
            if ch == open_ch {
                group_depth += 1;
            } else if ch == close_ch {
                group_depth -= 1;
                if group_depth == 0 {
                    return (inner, i + 1);
                }
            }
        }
        inner.push(ch);
        i += 1;
    }

    (inner, i)
}

fn extract_backtick(chars: &[char], start: usize) -> (String, usize) {
    let mut inner = String::new();
    let mut i = start;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            if matches!(next, '`' | '\\' | '$') {
                inner.push(next);
            } else {
                inner.push(ch);
                inner.push(next);
            }
            i += 2;
            continue;
        }
        if ch == '`' {
            return (inner, i + 1);
        }
        inner.push(ch);
        i += 1;
    }

    (inner, i)
}

fn push_trimmed(out: &mut Vec<String>, buf: &mut String) {
    let trimmed = buf.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    buf.clear();
}

/// Tokenizes a single shell segment respecting single and double quotes.
/// Preserves backslashes in paths so Windows paths remain intact.
pub(crate) fn tokenize_segment(segment: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut has_token = false;
    let chars: Vec<char> = segment.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && in_dq && i + 1 < chars.len() && matches!(chars[i + 1], '"' | '\\') {
            cur.push(chars[i + 1]);
            has_token = true;
            i += 2;
            continue;
        }
        if matches!(ch, '\'' | '"') && toggle_quote(ch, &mut in_sq, &mut in_dq) {
            has_token = true;
            i += 1;
            continue;
        }
        if ch.is_whitespace() && !in_sq && !in_dq {
            if has_token {
                tokens.push(std::mem::take(&mut cur));
                has_token = false;
            }
            i += 1;
            continue;
        }
        cur.push(ch);
        has_token = true;
        i += 1;
    }

    if has_token {
        tokens.push(cur);
    }
    tokens
}

pub(crate) fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    is_shell_ident(name)
}

pub(crate) fn normalize_exe_name(raw: &str) -> String {
    let slash_norm = raw.replace('\\', "/");
    let base = slash_norm
        .rsplit('/')
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase();

    match base.as_str() {
        "git.exe" => "git".to_string(),
        "cargo.exe" => "cargo".to_string(),
        "gh.exe" => "gh".to_string(),
        "python3" | "python.exe" | "python3.exe" | "py" | "py.exe" => "python".to_string(),
        "npm.cmd" | "npm.exe" => "npm".to_string(),
        "pnpm.cmd" | "pnpm.exe" => "pnpm".to_string(),
        "yarn.cmd" | "yarn.exe" => "yarn".to_string(),
        "bun.exe" => "bun".to_string(),
        "go.exe" => "go".to_string(),
        "pytest.exe" => "pytest".to_string(),
        "ruff.exe" => "ruff".to_string(),
        "rg.exe" => "rg".to_string(),
        "curl.exe" => "curl".to_string(),
        "wget.exe" => "wget".to_string(),
        "interlinked.exe" => "interlinked".to_string(),
        "pwsh.exe" => "pwsh".to_string(),
        "powershell.exe" => "powershell".to_string(),
        "cmd.exe" => "cmd".to_string(),
        other => other.strip_suffix(".exe").unwrap_or(other).to_string(),
    }
}

/// Strips leading env assignments and `env`/`sudo`/`timeout` wrappers, returning the slice
/// starting at the actual command token (or empty if only assignments exist).
pub(crate) fn strip_command_wrappers(tokens: &[String]) -> &[String] {
    let mut idx = 0;
    while idx < tokens.len() {
        if is_env_assignment(&tokens[idx]) {
            idx += 1;
            continue;
        }
        let exe = normalize_exe_name(&tokens[idx]);
        let next = match exe.as_str() {
            "env" => skip_env_wrapper(tokens, idx + 1),
            "sudo" => skip_sudo_wrapper(tokens, idx + 1),
            "timeout" => skip_timeout_wrapper(tokens, idx + 1),
            _ => None,
        };
        match next {
            Some(advanced) if advanced < tokens.len() => idx = advanced,
            _ => break,
        }
    }
    &tokens[idx..]
}

fn skip_env_wrapper(tokens: &[String], mut i: usize) -> Option<usize> {
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if t == "--" {
            return Some(i + 1);
        }
        if matches!(t, "-u" | "-C" | "-S" | "--unset" | "--chdir") {
            i += 2;
            continue;
        }
        if t.starts_with('-') && t.len() > 1 {
            i += 1;
            continue;
        }
        if is_env_assignment(t) {
            i += 1;
            continue;
        }
        return Some(i);
    }
    None
}

fn skip_sudo_wrapper(tokens: &[String], mut i: usize) -> Option<usize> {
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if t == "--" {
            return Some(i + 1);
        }
        if matches!(
            t,
            "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t" | "-T" | "-U"
        ) {
            i += 2;
            continue;
        }
        if t.starts_with('-') && t.len() > 1 {
            i += 1;
            continue;
        }
        return Some(i);
    }
    None
}

fn skip_timeout_wrapper(tokens: &[String], mut i: usize) -> Option<usize> {
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if t == "--" {
            i += 1;
            break;
        }
        if matches!(t, "-k" | "-s" | "--kill-after" | "--signal") {
            i += 2;
            continue;
        }
        if t.starts_with('-') && t.len() > 1 {
            i += 1;
            continue;
        }
        break;
    }
    // Skip the mandatory duration argument (e.g. `30`, `5s`, `1m`).
    if i < tokens.len() && is_duration_token(&tokens[i]) {
        i += 1;
    }
    if i < tokens.len() { Some(i) } else { None }
}

fn is_duration_token(tok: &str) -> bool {
    let trimmed = tok
        .strip_suffix(['s', 'm', 'h', 'd', 'S', 'M', 'H', 'D'])
        .unwrap_or(tok);
    !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Normalizes a single shell segment to its canonical command family.
///
/// Strips leading environment variable assignments (`FOO=bar`) and `env`/`sudo`/`timeout`
/// wrappers, then produces canonical 2-word (or `python -m <mod>`) or 1-word families.
pub fn normalize_command_family(segment: &str) -> String {
    let tokens = tokenize_segment(segment);
    let effective = strip_command_wrappers(&tokens);
    let Some((first, rest)) = effective.split_first() else {
        return String::new();
    };

    let exe = normalize_exe_name(first);
    match exe.as_str() {
        "git" => normalize_git_family(rest),
        "cargo" => normalize_cargo_family(rest),
        "python" => normalize_python_family(rest),
        "find" => normalize_find_family(rest),
        "gh" => normalize_gh_family(rest),
        "npm" | "pnpm" | "yarn" | "bun" | "go" | "zig" | "dotnet" | "mix" | "flutter" | "dart"
        | "swift" | "uv" | "poetry" | "ruff" | "interlinked" | "rustup" | "docker" | "kubectl" => {
            normalize_subcommand_family(&exe, rest)
        }
        _ => exe,
    }
}

fn normalize_find_family(rest: &[String]) -> String {
    for tok in rest {
        if matches!(tok.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
            return "find -exec".to_string();
        }
        if matches!(
            tok.as_str(),
            "-delete" | "-fprint" | "-fprint0" | "-fprintf" | "-fls"
        ) {
            return "find -delete".to_string();
        }
    }
    "find".to_string()
}

const MAX_SHELL_WRAPPER_DEPTH: usize = 4;

/// Unwraps nested shell-invocation wrappers (`bash -c`, `sh -c`, `zsh -c`, `dash -c`,
/// `cmd /c`, `powershell -Command`, `pwsh -Command`) and `find -exec`/`-execdir` clauses
/// into their inner command strings.
pub(crate) fn extract_wrapped_commands(segments: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut queue: Vec<(String, usize)> = segments.iter().cloned().map(|s| (s, 0)).collect();

    while let Some((seg, depth)) = queue.pop() {
        if depth >= MAX_SHELL_WRAPPER_DEPTH {
            continue;
        }
        for inner in unwrap_segment_commands(&seg) {
            out.push(inner.clone());
            for child in split_shell_segments(&inner) {
                queue.push((child, depth + 1));
            }
        }
    }
    out
}

fn unwrap_segment_commands(segment: &str) -> Vec<String> {
    let tokens = tokenize_segment(segment);
    let effective = strip_command_wrappers(&tokens);
    let Some((first, rest)) = effective.split_first() else {
        return Vec::new();
    };
    let exe = normalize_exe_name(first);
    if exe == "find" {
        return extract_find_exec_commands(rest);
    }
    unwrap_shell_exec_flag(&exe, rest).into_iter().collect()
}

fn extract_find_exec_commands(rest: &[String]) -> Vec<String> {
    let mut cmds = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        if matches!(rest[i].as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
            i += 1;
            let start = i;
            while i < rest.len() && !matches!(rest[i].as_str(), ";" | "\\;" | "+") {
                i += 1;
            }
            let joined = join_requoted_tokens(&rest[start..i]);
            if !joined.is_empty() {
                cmds.push(joined);
            }
        }
        i += 1;
    }
    cmds
}

fn join_requoted_tokens(tokens: &[String]) -> String {
    let mut parts = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if tok == "{}" {
            parts.push(tok.clone());
        } else if tok
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>'))
        {
            let escaped = tok.replace('\\', "\\\\").replace('"', "\\\"");
            parts.push(format!("\"{escaped}\""));
        } else {
            parts.push(tok.clone());
        }
    }
    parts.join(" ")
}

fn unwrap_shell_exec_flag(exe: &str, rest: &[String]) -> Option<String> {
    match exe {
        "bash" | "sh" | "zsh" | "dash" | "ash" | "ksh" => unwrap_posix_shell_c(rest),
        "cmd" => unwrap_joined_tail_after_flag(rest, &["/c", "/k"]),
        "powershell" | "pwsh" => {
            unwrap_joined_tail_after_flag(rest, &["-command", "-c", "/command", "/c"])
        }
        _ => None,
    }
}

fn unwrap_posix_shell_c(rest: &[String]) -> Option<String> {
    for (idx, tok) in rest.iter().enumerate() {
        if tok == "--" || !tok.starts_with('-') || tok == "-" {
            break;
        }
        if tok == "-c" || (!tok.starts_with("--") && tok.len() > 1 && tok[1..].contains('c')) {
            let payload = rest.get(idx + 1)?.trim();
            return if payload.is_empty() {
                None
            } else {
                Some(payload.to_string())
            };
        }
    }
    None
}

fn unwrap_joined_tail_after_flag(rest: &[String], flags: &[&str]) -> Option<String> {
    for (idx, tok) in rest.iter().enumerate() {
        let lower = tok.to_ascii_lowercase();
        if flags.contains(&lower.as_str()) {
            let tail = rest.get(idx + 1..)?;
            let joined = tail.join(" ");
            let trimmed = joined.trim();
            return if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
    }
    None
}

fn normalize_gh_family(rest: &[String]) -> String {
    let mut tokens = rest.iter().filter(|t| !t.starts_with('-'));
    let Some(first) = tokens.next() else {
        return "gh".to_string();
    };
    let first = first.to_ascii_lowercase();
    if matches!(first.as_str(), "pr" | "issue" | "run" | "repo" | "api")
        && let Some(second) = tokens.next()
    {
        return format!("gh {first} {}", second.to_ascii_lowercase());
    }
    format!("gh {first}")
}

fn normalize_git_family(rest: &[String]) -> String {
    let mut i = 0;
    while i < rest.len() {
        let t = rest[i].as_str();
        if matches!(
            t,
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env"
        ) {
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        return format!("git {}", t.to_ascii_lowercase());
    }
    "git".to_string()
}

fn normalize_cargo_family(rest: &[String]) -> String {
    let mut i = 0;
    while i < rest.len() {
        let t = rest[i].as_str();
        if t.starts_with('+') {
            i += 1;
            continue;
        }
        if matches!(t, "--manifest-path" | "--color" | "--config" | "-Z" | "-C") {
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        return format!("cargo {}", t.to_ascii_lowercase());
    }
    "cargo".to_string()
}

fn normalize_python_family(rest: &[String]) -> String {
    let mut i = 0;
    while i < rest.len() {
        let t = rest[i].as_str();
        if t == "-m" {
            if let Some(module) = rest.get(i + 1) {
                return format!("python -m {}", module.to_ascii_lowercase());
            }
            return "python -m".to_string();
        }
        if t == "-c" {
            return "python -c".to_string();
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    "python".to_string()
}

fn normalize_subcommand_family(exe: &str, rest: &[String]) -> String {
    for t in rest {
        if !t.starts_with('-') {
            return format!("{exe} {}", t.to_ascii_lowercase());
        }
    }
    exe.to_string()
}
