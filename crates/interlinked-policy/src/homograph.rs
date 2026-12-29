//! Unicode homograph, BiDi/invisible character, fullwidth confusable, and mixed-script detection.

use crate::shell::{
    is_env_assignment, split_shell_segments, strip_command_wrappers, tokenize_segment,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfusableScript {
    Latin,
    Cyrillic,
    Greek,
    Armenian,
    Cherokee,
}

impl ConfusableScript {
    fn as_str(self) -> &'static str {
        match self {
            Self::Latin => "Latin",
            Self::Cyrillic => "Cyrillic",
            Self::Greek => "Greek",
            Self::Armenian => "Armenian",
            Self::Cherokee => "Cherokee",
        }
    }
}

/// Detects BiDi/invisible/tag characters, fullwidth confusables, mixed-script confusable tokens,
/// and non-ASCII characters in command position or URL hostnames.
///
/// Does not falsely flag benign ASCII, CJK/Japanese/Korean prose/filenames, or `µ` (`U+00B5`).
pub fn detect_homograph(text: &str) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    if let Some(hit) = detect_invisible_or_bidi(text) {
        return Some(hit);
    }
    if let Some(hit) = detect_fullwidth(text) {
        return Some(hit);
    }
    if let Some(hit) = detect_mixed_script(text) {
        return Some(hit);
    }
    if let Some(hit) = detect_non_ascii_url_host(text) {
        return Some(hit);
    }
    detect_non_ascii_command(text)
}

/// Path-focused homograph detection for file edits (does not reject benign CJK filenames).
pub(crate) fn detect_path_homograph(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    if let Some(hit) = detect_invisible_or_bidi(path) {
        return Some(hit);
    }
    if let Some(hit) = detect_fullwidth(path) {
        return Some(hit);
    }
    detect_mixed_script(path)
}

fn is_invisible_or_bidi(cp: u32, char_idx: usize) -> bool {
    matches!(
        cp,
        0x202A..=0x202E
            | 0x2066..=0x2069
            | 0x200B
            | 0x200E
            | 0x200F
            | 0x2060
            | 0xE0000..=0xE007F
    ) || (cp == 0xFEFF && char_idx > 0)
}

fn detect_invisible_or_bidi(text: &str) -> Option<String> {
    for (idx, ch) in text.chars().enumerate() {
        let cp = ch as u32;
        if is_invisible_or_bidi(cp, idx) {
            return Some(format!(
                "invisible-or-bidi: detected forbidden character U+{cp:04X}"
            ));
        }
    }
    None
}

fn detect_fullwidth(text: &str) -> Option<String> {
    for ch in text.chars() {
        let cp = ch as u32;
        if matches!(cp, 0xFF01..=0xFF5E) {
            return Some(format!(
                "fullwidth-confusable: detected fullwidth character '{ch}' (U+{cp:04X})"
            ));
        }
    }
    None
}

fn classify_script(ch: char) -> Option<ConfusableScript> {
    let cp = ch as u32;
    if cp == 0x00B5 {
        // MICRO SIGN 'µ' (e.g. `10µs`) is explicitly permitted.
        return None;
    }
    if ch.is_ascii_alphabetic()
        || matches!(cp, 0x00C0..=0x00D6 | 0x00D8..=0x00F6 | 0x00F8..=0x024F | 0x1E00..=0x1EFF)
    {
        return Some(ConfusableScript::Latin);
    }
    if matches!(cp, 0x0400..=0x052F) {
        return Some(ConfusableScript::Cyrillic);
    }
    if matches!(cp, 0x0370..=0x03FF) {
        return Some(ConfusableScript::Greek);
    }
    if matches!(cp, 0x0530..=0x058F) {
        return Some(ConfusableScript::Armenian);
    }
    if matches!(cp, 0x13A0..=0x13FF) {
        return Some(ConfusableScript::Cherokee);
    }
    None
}

fn is_subtoken_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '/' | '\\'
                | ':'
                | '='
                | '@'
                | '?'
                | '&'
                | ';'
                | '#'
                | '|'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | ','
                | '"'
                | '\''
                | '`'
                | '<'
                | '>'
                | '!'
        )
}

fn detect_mixed_script(text: &str) -> Option<String> {
    for sub in text.split(is_subtoken_delimiter) {
        if sub.is_empty() || sub.is_ascii() {
            continue;
        }
        let mut has_latin = false;
        let mut confusable: Option<ConfusableScript> = None;

        for ch in sub.chars() {
            let Some(script) = classify_script(ch) else {
                continue;
            };
            match script {
                ConfusableScript::Latin => has_latin = true,
                ConfusableScript::Cyrillic
                | ConfusableScript::Greek
                | ConfusableScript::Armenian
                | ConfusableScript::Cherokee => {
                    confusable = Some(script);
                }
            }
        }

        if has_latin && let Some(other) = confusable {
            return Some(format!(
                "mixed-script: Latin mixed with {} in token '{sub}'",
                other.as_str()
            ));
        }
    }
    None
}

fn detect_non_ascii_url_host(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut pos = 0;

    while pos < bytes.len() {
        let rest = &lower[pos..];
        let http_idx = rest.find("http://");
        let https_idx = rest.find("https://");
        let (rel_idx, scheme_len) = match (http_idx, https_idx) {
            (Some(a), Some(b)) => {
                if a < b {
                    (a, 7)
                } else {
                    (b, 8)
                }
            }
            (Some(a), None) => (a, 7),
            (None, Some(b)) => (b, 8),
            (None, None) => break,
        };

        let host_start = pos + rel_idx + scheme_len;
        if host_start >= text.len() {
            break;
        }
        let after_scheme = &text[host_start..];
        let host_end = after_scheme
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '/' | '?' | '#' | '"' | '\'' | '`' | ')' | ']' | '>' | ';' | ','
                    )
            })
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..host_end];
        if !authority.is_ascii() {
            return Some(format!(
                "non-ascii-url: non-ASCII character(s) in URL hostname '{authority}'"
            ));
        }
        pos = host_start + host_end;
    }

    None
}

fn detect_non_ascii_command(text: &str) -> Option<String> {
    let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    for seg in split_shell_segments(trimmed) {
        let tokens = tokenize_segment(&seg);
        // Check first non-assignment token (before wrapper stripping)
        let mut idx = 0;
        while idx < tokens.len() && is_env_assignment(&tokens[idx]) {
            idx += 1;
        }
        if let Some(cmd_tok) = tokens.get(idx)
            && has_disallowed_non_ascii(cmd_tok)
        {
            return Some(format!(
                "non-ascii-command: non-ASCII character(s) in command '{cmd_tok}'"
            ));
        }
        // Also check wrapped command token after stripping env/sudo/timeout
        let effective = strip_command_wrappers(&tokens);
        if let Some(eff_tok) = effective.first()
            && has_disallowed_non_ascii(eff_tok)
        {
            return Some(format!(
                "non-ascii-command: non-ASCII character(s) in command '{eff_tok}'"
            ));
        }
    }
    None
}

fn has_disallowed_non_ascii(token: &str) -> bool {
    token.chars().any(|ch| !ch.is_ascii() && ch != '\u{00B5}')
}
