//! Unified zero-dependency credential, API key, private-key header, and secret-filename detector.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretHit {
    pub line: usize,
    pub kind: &'static str,
    pub snippet: String,
}

const PEM_BEGIN_PREFIX: &str = "-----BEGIN ";
const PEM_DASH_SUFFIX: &str = "-----";
const PEM_KEY_LABELS: &[&str] = &[
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "DSA PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
];

const AGE_PREFIX_PART_A: &str = "AGE-SECRET-";
const AGE_PREFIX_PART_B: &str = "KEY-1";

const AWS_EXAMPLE_KEY: &str = concat!("AKIA", "IOSFODNN7EXAMPLE");

const ALLOWED_ENV_VARIANTS: &[&str] = &[
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.test",
    ".env.dist",
];

/// Scans `text` line by line for hardcoded cloud credentials, PATs, LLM API keys, Slack tokens,
/// and private key headers.
#[must_use]
pub fn scan_secrets(text: &str) -> Vec<SecretHit> {
    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        scan_line_secrets(line, line_no, &mut hits);
    }
    hits
}

fn scan_line_secrets(line: &str, line_no: usize, hits: &mut Vec<SecretHit>) {
    if line.len() < 16 || !may_contain_secret_marker(line.as_bytes()) {
        return;
    }
    if let Some(snippet) = find_private_key_header(line) {
        hits.push(SecretHit {
            line: line_no,
            kind: "private-key",
            snippet,
        });
    }
    if let Some(snippet) = find_aws_akia_key(line) {
        hits.push(SecretHit {
            line: line_no,
            kind: "aws-access-key",
            snippet,
        });
    }
    if let Some(snippet) = find_prefixed_secret(line, "ghp_", 20, |b| b.is_ascii_alphanumeric())
        .or_else(|| {
            find_prefixed_secret(line, "github_pat_", 20, |b| {
                b.is_ascii_alphanumeric() || b == b'_'
            })
        })
    {
        hits.push(SecretHit {
            line: line_no,
            kind: "github-token",
            snippet,
        });
    }
    if let Some(snippet) = find_prefixed_secret(line, "sk-proj-", 16, is_api_key_byte) {
        hits.push(SecretHit {
            line: line_no,
            kind: "openai-key",
            snippet,
        });
    }
    if let Some(snippet) = find_prefixed_secret(line, "sk-ant-", 16, is_api_key_byte) {
        hits.push(SecretHit {
            line: line_no,
            kind: "anthropic-key",
            snippet,
        });
    }
    if let Some(snippet) = find_slack_token(line) {
        hits.push(SecretHit {
            line: line_no,
            kind: "slack-token",
            snippet,
        });
    }
}

fn may_contain_secret_marker(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| matches!(b, b'-' | b'_' | b'A'))
}

fn find_private_key_header(line: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(rel) = line.get(search_from..)?.find(PEM_BEGIN_PREFIX) {
        let start = search_from + rel;
        let after_begin = start + PEM_BEGIN_PREFIX.len();
        let rest = line.get(after_begin..)?;
        for &label in PEM_KEY_LABELS {
            if let Some(after_label) = rest.strip_prefix(label)
                && after_label.starts_with(PEM_DASH_SUFFIX)
            {
                let end = after_begin + label.len() + PEM_DASH_SUFFIX.len();
                return line.get(start..end).map(str::to_string);
            }
        }
        search_from = after_begin;
    }

    let mut age_from = 0usize;
    while let Some(rel) = line.get(age_from..)?.find(AGE_PREFIX_PART_A) {
        let start = age_from + rel;
        let mid = start + AGE_PREFIX_PART_A.len();
        if line
            .get(mid..)
            .is_some_and(|tail| tail.starts_with(AGE_PREFIX_PART_B))
        {
            return Some(format!("{AGE_PREFIX_PART_A}{AGE_PREFIX_PART_B}..."));
        }
        age_from = mid;
    }

    None
}

fn find_aws_akia_key(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = line.get(search_from..)?.find("AKIA") {
        let start = search_from + rel;
        let end = start + 20;
        let prev_ok = start == 0 || !is_word_byte(bytes[start - 1]);
        let next_ok = bytes.get(end).is_none_or(|&b| !is_word_byte(b));
        if prev_ok
            && next_ok
            && let Some(candidate) = line.get(start..end)
            && candidate[4..]
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && candidate != AWS_EXAMPLE_KEY
        {
            return Some(redact_token(candidate));
        }
        search_from = start + 4;
    }
    None
}

fn find_prefixed_secret<F: Fn(u8) -> bool>(
    line: &str,
    prefix: &str,
    min_tail: usize,
    valid_tail: F,
) -> Option<String> {
    let bytes = line.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = line.get(search_from..)?.find(prefix) {
        let start = search_from + rel;
        let prev_ok = start == 0 || !is_api_key_byte(bytes[start - 1]);
        let tail_start = start + prefix.len();
        if prev_ok {
            let tail_len = bytes
                .get(tail_start..)
                .map(|s| s.iter().take_while(|&&b| valid_tail(b)).count())
                .unwrap_or(0);
            if tail_len >= min_tail
                && let Some(tok) = line.get(start..tail_start + tail_len)
            {
                return Some(redact_token(tok));
            }
        }
        search_from = tail_start;
    }
    None
}

fn find_slack_token(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = line.get(search_from..)?.find("xox") {
        let start = search_from + rel;
        let prev_ok = start == 0 || !is_api_key_byte(bytes[start - 1]);
        let kind_byte = bytes.get(start + 3).copied();
        let dash_byte = bytes.get(start + 4).copied();
        if prev_ok
            && matches!(kind_byte, Some(b'b' | b'a' | b'p' | b'r' | b's'))
            && dash_byte == Some(b'-')
        {
            let tail_start = start + 5;
            let tail_len = bytes
                .get(tail_start..)
                .map(|s| {
                    s.iter()
                        .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'-')
                        .count()
                })
                .unwrap_or(0);
            if tail_len >= 16
                && let Some(tok) = line.get(start..tail_start + tail_len)
            {
                return Some(redact_token(tok));
            }
        }
        search_from = start + 3;
    }
    None
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_api_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn redact_token(token: &str) -> String {
    let keep = token.len().min(10);
    let prefix = token.get(..keep).unwrap_or(token);
    format!("{prefix}...")
}

/// Returns `true` if `rel_path` names a sensitive `.env`, SSH private key, or certificate/key
/// file that must not be committed (excluding `.example`, `.sample`, `.template`, `.env.test`).
#[must_use]
pub fn is_blocked_secret_filename(rel_path: &str) -> bool {
    let norm = rel_path.trim().trim_start_matches("./").replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    let low = base.to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    if matches!(
        low.as_str(),
        ".env" | "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa"
    ) {
        return true;
    }
    if low.starts_with(".env.") {
        let allowed = ALLOWED_ENV_VARIANTS.contains(&low.as_str())
            || low.ends_with(".example")
            || low.ends_with(".sample")
            || low.ends_with(".template");
        return !allowed;
    }
    let has_key_ext = low.ends_with(".pem")
        || low.ends_with(".key")
        || low.ends_with(".p12")
        || low.ends_with(".pfx");
    if has_key_ext {
        let is_example =
            low.contains(".example.") || low.contains(".sample.") || low.contains(".template.");
        return !is_example;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_source_contains_zero_secret_false_positives() {
        assert!(scan_secrets(include_str!("secrets.rs")).is_empty());
    }

    #[test]
    fn detects_cloud_llm_vcs_slack_and_private_key_secrets() {
        let aws_real = format!("AKIA{}", "1234567890ABCDEF");
        let aws_example = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let gh_classic = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2");
        let gh_pat = format!("github_pat_{}", "11AABBCCDD_eeff001122334455");
        let oai = format!("sk-proj-{}", "AbCdEfGhIjKlMnOpQrSt12");
        let ant = format!("sk-ant-{}", "api03-AbCdEfGhIjKlMnOpQr");
        let slack = format!("xoxb-{}", "1234567890-abcdef123456");
        let pem = format!("-----BEGIN {}-----", "OPENSSH PRIVATE KEY");
        let age = format!("{}{}QPZRY9X8GF2TVDW0", "AGE-SECRET-", "KEY-1");

        let doc = format!(
            "example={aws_example}\n\
             aws={aws_real}\n\
             gh1={gh_classic}\n\
             gh2={gh_pat}\n\
             openai={oai}\n\
             anthropic={ant}\n\
             slack={slack}\n\
             {pem}\n\
             {age}\n"
        );

        let hits = scan_secrets(&doc);
        let kinds: Vec<(usize, &str)> = hits.iter().map(|h| (h.line, h.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                (2, "aws-access-key"),
                (3, "github-token"),
                (4, "github-token"),
                (5, "openai-key"),
                (6, "anthropic-key"),
                (7, "slack-token"),
                (8, "private-key"),
                (9, "private-key"),
            ]
        );
    }

    #[test]
    fn classifies_blocked_and_allowed_secret_filenames() {
        for blocked in [
            ".env",
            "config/.env.local",
            ".env.production",
            ".ssh/id_rsa",
            "keys/id_ed25519",
            "id_ecdsa",
            "certs/server.pem",
            "tls/private.key",
            "store/bundle.p12",
            "store/client.pfx",
        ] {
            assert!(
                is_blocked_secret_filename(blocked),
                "expected blocked: {blocked}"
            );
        }

        for allowed in [
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.test",
            "config/.env.local.example",
            ".ssh/id_rsa.pub",
            "certs/server.pem.example",
            "certs/server.example.pem",
            "tls/private.sample.key",
            "src/key_manager.rs",
        ] {
            assert!(
                !is_blocked_secret_filename(allowed),
                "expected allowed: {allowed}"
            );
        }
    }
}
