//! Shell command splitting, tokenization, and canonical command-family normalization.

const MAX_SUBSHELL_DEPTH: usize = 16;

/// Splits a compound shell command on unquoted `;`, `&&`, `||`, `|`, `|&`, and newlines,
/// and extracts subshell content inside `` `...` `` and `$(...)`.
pub fn split_shell_segments(cmd: &str) -> Vec<String> {
    let stripped = cmd.strip_prefix('\u{FEFF}').unwrap_or(cmd);
    let mut out = Vec::new();
    split_segments_inner(stripped, 0, &mut out);
    out
}

/// Splits a command into pipe-separated chains (used to detect `curl ... | sh` patterns).
pub(crate) fn split_pipe_chains(cmd: &str) -> Vec<Vec<String>> {
    let mut chains = Vec::new();
    let mut current_chain = Vec::new();
    let mut buf = String::new();
    let mut in_sq = false;
    let mut in_dq = false;
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && !in_sq && i + 1 < chars.len() {
            buf.push(ch);
            buf.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            buf.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            buf.push(ch);
            i += 1;
            continue;
        }
        if !in_sq && !in_dq {
            if ch == '|' && chars.get(i + 1).copied() != Some('|') {
                push_trimmed(&mut current_chain, &mut buf);
                i += if chars.get(i + 1).copied() == Some('&') {
                    2
                } else {
                    1
                };
                continue;
            }
            if is_chain_boundary(&chars, i) {
                push_trimmed(&mut current_chain, &mut buf);
                if !current_chain.is_empty() {
                    chains.push(std::mem::take(&mut current_chain));
                }
                i += chain_boundary_width(&chars, i);
                continue;
            }
        }
        buf.push(ch);
        i += 1;
    }

    push_trimmed(&mut current_chain, &mut buf);
    if !current_chain.is_empty() {
        chains.push(current_chain);
    }
    chains
}

fn is_chain_boundary(chars: &[char], i: usize) -> bool {
    let ch = chars[i];
    matches!(ch, ';' | '\n' | '\r')
        || (ch == '&' && chars.get(i + 1).copied() == Some('&'))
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
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            buf.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            buf.push(ch);
            i += 1;
            continue;
        }

        if !in_sq && depth < MAX_SUBSHELL_DEPTH {
            if ch == '$' && chars.get(i + 1).copied() == Some('(') {
                let (inner, next_i) = extract_dollar_paren(&chars, i + 2);
                if !inner.trim().is_empty() {
                    subshells.push(inner);
                }
                i = next_i;
                continue;
            }
            if ch == '`' {
                let (inner, next_i) = extract_backtick(&chars, i + 1);
                if !inner.trim().is_empty() {
                    subshells.push(inner);
                }
                i = next_i;
                continue;
            }
        }

        if !in_sq
            && !in_dq
            && let Some(width) = separator_width(&chars, i)
        {
            push_trimmed(out, &mut buf);
            flush_subshells(&mut subshells, depth, out);
            i += width;
            continue;
        }

        buf.push(ch);
        i += 1;
    }

    push_trimmed(out, &mut buf);
    flush_subshells(&mut subshells, depth, out);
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
        '|' => {
            if matches!(chars.get(i + 1).copied(), Some('|' | '&')) {
                Some(2)
            } else {
                Some(1)
            }
        }
        _ => None,
    }
}

fn extract_dollar_paren(chars: &[char], start: usize) -> (String, usize) {
    let mut inner = String::new();
    let mut i = start;
    let mut paren_depth: usize = 1;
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
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            inner.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            inner.push(ch);
            i += 1;
            continue;
        }
        if !in_sq && !in_dq {
            if ch == '(' {
                paren_depth += 1;
            } else if ch == ')' {
                paren_depth -= 1;
                if paren_depth == 0 {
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
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            has_token = true;
            i += 1;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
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
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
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
        "npm" | "pnpm" | "yarn" | "bun" | "go" | "zig" | "dotnet" | "mix" | "flutter" | "dart"
        | "swift" | "uv" | "poetry" | "ruff" | "gh" | "interlinked" | "rustup" | "docker"
        | "kubectl" => normalize_subcommand_family(&exe, rest),
        _ => exe,
    }
}

const MAX_SHELL_WRAPPER_DEPTH: usize = 4;

/// Unwraps nested shell-invocation wrappers (`bash -c`, `sh -c`, `zsh -c`, `dash -c`,
/// `cmd /c`, `powershell -Command`, `pwsh -Command`) into their inner command strings.
pub(crate) fn extract_wrapped_commands(segments: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut queue: Vec<(String, usize)> = segments.iter().cloned().map(|s| (s, 0)).collect();

    while let Some((seg, depth)) = queue.pop() {
        if depth >= MAX_SHELL_WRAPPER_DEPTH {
            continue;
        }
        if let Some(inner) = unwrap_single_shell_wrapper(&seg) {
            out.push(inner.clone());
            for child in split_shell_segments(&inner) {
                queue.push((child, depth + 1));
            }
        }
    }
    out
}

fn unwrap_single_shell_wrapper(segment: &str) -> Option<String> {
    let tokens = tokenize_segment(segment);
    let effective = strip_command_wrappers(&tokens);
    let (first, rest) = effective.split_first()?;
    let exe = normalize_exe_name(first);

    match exe.as_str() {
        "bash" | "sh" | "zsh" | "dash" | "ash" | "ksh" => {
            for (idx, tok) in rest.iter().enumerate() {
                if tok == "--" || !tok.starts_with('-') || tok == "-" {
                    break;
                }
                if tok == "-c"
                    || (!tok.starts_with("--") && tok.len() > 1 && tok[1..].contains('c'))
                {
                    let payload = rest.get(idx + 1)?.trim();
                    if !payload.is_empty() {
                        return Some(payload.to_string());
                    }
                    return None;
                }
            }
            None
        }
        "cmd" => {
            for (idx, tok) in rest.iter().enumerate() {
                let lower = tok.to_ascii_lowercase();
                if lower == "/c" || lower == "/k" {
                    let tail = rest.get(idx + 1..)?;
                    if tail.is_empty() {
                        return None;
                    }
                    let joined = tail.join(" ");
                    let trimmed = joined.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                    return None;
                }
            }
            None
        }
        "powershell" | "pwsh" => {
            for (idx, tok) in rest.iter().enumerate() {
                let lower = tok.to_ascii_lowercase();
                if matches!(lower.as_str(), "-command" | "-c" | "/command" | "/c") {
                    let tail = rest.get(idx + 1..)?;
                    if tail.is_empty() {
                        return None;
                    }
                    let joined = tail.join(" ");
                    let trimmed = joined.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                    return None;
                }
            }
            None
        }
        _ => None,
    }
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
