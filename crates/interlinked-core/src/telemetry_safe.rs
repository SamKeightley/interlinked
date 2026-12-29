//! Compile-time PII, credential, and absolute-filepath type branding (`Track B.12`).
//!
//! Ensures telemetry receipts (`.agents/.receipt.json`), peer Git notes
//! (`refs/notes/interlinked/peers/*`), and diagnostic summaries cannot accidentally
//! persist raw API keys, private keys, or user home/absolute filesystem paths.

use std::fmt;

use crate::secrets::scan_secrets;
use crate::sha256::sha256_hex;

/// Maximum character length stored in a [`TelemetrySafeStr`] payload.
pub const MAX_TELEMETRY_SAFE_CHARS: usize = 200;

/// Zero-leak string wrapper verified to contain neither detected credentials nor
/// raw user/host absolute filesystem paths.
///
/// The inner `String` is private so callers must construct values via:
/// - [`TelemetrySafeStr::from_static`] for compile-time static tags, or
/// - [`TelemetrySafeStr::scrub_and_hash`] for dynamic runtime strings.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TelemetrySafeStr(String);

impl TelemetrySafeStr {
    /// Wraps a compile-time `&'static str` constant (such as an enum tag or rule ID).
    #[must_use]
    pub fn from_static(tag: &'static str) -> Self {
        Self(truncate_chars(tag, MAX_TELEMETRY_SAFE_CHARS))
    }

    /// Scrubs detected secrets (`[REDACTED:<kind>]`) and replaces absolute filesystem
    /// paths (`/Users/...`, `/home/...`, `C:\...`, `\\server\...`) with deterministic
    /// `<abs:8-hex>` digests + basename hints so telemetry stays debuggable without PII.
    #[must_use]
    pub fn scrub_and_hash(raw: &str) -> Self {
        let secret_free = redact_detected_secrets(raw);
        let path_safe = hash_absolute_paths(&secret_free);
        Self(truncate_chars(&path_safe, MAX_TELEMETRY_SAFE_CHARS))
    }

    /// Returns the sanitized UTF-8 string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the owned sanitized `String`.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for TelemetrySafeStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for TelemetrySafeStr {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn redact_detected_secrets(raw: &str) -> String {
    let hits = scan_secrets(raw);
    if hits.is_empty() {
        return redact_inline_bearer_or_key_assignments(raw);
    }
    let mut scrubbed = raw.to_string();
    for hit in hits {
        if !hit.snippet.is_empty() {
            let replacement = format!("[REDACTED:{}]", hit.kind);
            scrubbed = scrubbed.replace(&hit.snippet, &replacement);
        }
    }
    redact_inline_bearer_or_key_assignments(&scrubbed)
}

fn redact_inline_bearer_or_key_assignments(input: &str) -> String {
    let mut out = Vec::new();
    let mut prev_was_bearer = false;
    for tok in input.split_whitespace() {
        if prev_was_bearer {
            out.push("[REDACTED:bearer]".to_string());
            prev_was_bearer = false;
            continue;
        }
        if tok.eq_ignore_ascii_case("bearer") {
            out.push(tok.to_string());
            prev_was_bearer = true;
            continue;
        }
        if let Some((k, _v)) = tok.split_once('=')
            && is_sensitive_key_name(k)
        {
            out.push(format!("{k}=[REDACTED]"));
            continue;
        }
        out.push(tok.to_string());
    }
    if input.trim().is_empty() {
        String::new()
    } else {
        out.join(" ")
    }
}

fn is_sensitive_key_name(raw_key: &str) -> bool {
    let k = raw_key
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .to_ascii_uppercase();
    k.contains("TOKEN")
        || k.contains("SECRET")
        || k.contains("PASSWORD")
        || k.contains("API_KEY")
        || k.contains("APIKEY")
        || k.contains("PRIVATE_KEY")
}

fn hash_absolute_paths(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = Vec::new();
    for raw_tok in input.split_whitespace() {
        out.push(scrub_token_if_abs_path(raw_tok));
    }
    out.join(" ")
}

fn scrub_token_if_abs_path(raw_tok: &str) -> String {
    let trimmed = raw_tok.trim_matches(['"', '\'', ',', ';', '(', ')']);
    if let Some((prefix, val)) = trimmed.split_once(':')
        && matches!(prefix, "edit" | "read" | "shell" | "tool")
        && is_host_abs_path(val)
    {
        return format!("{prefix}:{}", digest_abs_path(val));
    }
    if is_host_abs_path(trimmed) {
        return digest_abs_path(trimmed);
    }
    raw_tok.to_string()
}

fn is_host_abs_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    // Windows drive path (`C:\...` or `D:/...`) or UNC (`\\server\share`)
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return true;
    }
    if s.starts_with(r"\\") || s.starts_with("//") {
        return true;
    }
    // Unix user/system roots containing private usernames or mounts
    s.starts_with("/Users/")
        || s.starts_with("/home/")
        || s.starts_with("/root/")
        || s.starts_with("/private/var/")
        || s.starts_with("/var/folders/")
}

fn digest_abs_path(path: &str) -> String {
    let norm = path.replace('\\', "/");
    let digest = sha256_hex(norm.as_bytes());
    let short = digest.get(..8).unwrap_or(&digest);
    let base = norm
        .rsplit('/')
        .find(|seg| !seg.is_empty())
        .unwrap_or("root");
    format!("<abs:{short}/{base}>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_secrets_and_hashes_absolute_host_paths() {
        let openai = concat!("sk-proj-", "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234");
        let raw = format!(
            "curl -H Authorization: Bearer topsecret123 API_KEY={openai} C:\\Users\\alice\\secret\\app.rs /home/bob/repo/main.rs"
        );
        let safe = TelemetrySafeStr::scrub_and_hash(&raw);
        let text = safe.as_str();

        assert!(!text.contains("topsecret123"), "leaked bearer: {text}");
        assert!(
            !text.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            "leaked key: {text}"
        );
        assert!(!text.contains("alice"), "leaked Windows username: {text}");
        assert!(!text.contains("bob"), "leaked Unix username: {text}");
        assert!(text.contains("/app.rs>"), "preserved basename hint: {text}");
        assert!(
            text.contains("/main.rs>"),
            "preserved basename hint: {text}"
        );
    }

    #[test]
    fn preserves_clean_relative_workspace_details() {
        let safe = TelemetrySafeStr::scrub_and_hash("edit:crates/interlinked-core/src/lib.rs");
        assert_eq!(safe.as_str(), "edit:crates/interlinked-core/src/lib.rs");
    }
}
