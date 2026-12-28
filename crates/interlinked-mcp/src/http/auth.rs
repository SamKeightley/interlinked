//! Constant-time Bearer token verification, session ID minting, CORS `Origin`
//! validation, and loopback DNS-rebinding `Host` authority validation (`[F-03]`).

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use interlinked_core::sha256::sha256_hex;

use super::wire::{has_http_ctl, split_host_and_port};

static SESSION_NONCE: AtomicU64 = AtomicU64::new(1);

pub(super) fn mint_session_id() -> String {
    let seq = SESSION_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let seed = format!("interlinked-mcp-session:{pid}:{nanos}:{seq}");
    let digest = sha256_hex(seed.as_bytes());
    digest.get(..32).unwrap_or(&digest).to_string()
}

fn constant_time_eq_64(a: &[u8; 64], b: &[u8; 64]) -> bool {
    let a = std::hint::black_box(a);
    let b = std::hint::black_box(b);
    let mut diff: u8 = 0;
    for i in 0..64 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

fn sha256_hex_64(input: &[u8]) -> [u8; 64] {
    let hex = sha256_hex(input);
    let mut out = [0u8; 64];
    for (dst, src) in out.iter_mut().zip(hex.as_bytes().iter()) {
        *dst = *src;
    }
    out
}

pub(super) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = sha256_hex_64(a);
    let db = sha256_hex_64(b);
    constant_time_eq_64(&da, &db)
}

pub(super) fn verify_bearer_header(header_val: Option<&str>, expected_token: &str) -> bool {
    let (valid_scheme, candidate) = match header_val {
        Some(raw) => {
            let trimmed = raw.trim();
            match trimmed.split_once(char::is_whitespace) {
                Some((scheme, rest)) if scheme.eq_ignore_ascii_case("Bearer") => {
                    let cand = rest.trim();
                    (!cand.is_empty(), cand)
                }
                _ => (false, ""),
            }
        }
        None => (false, ""),
    };
    let hashes_match = constant_time_eq(candidate.as_bytes(), expected_token.as_bytes());
    std::hint::black_box(valid_scheme) && hashes_match
}

pub(super) fn is_origin_allowed(origin: &str, allowed_origins: &[String]) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty()
        || has_http_ctl(trimmed)
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    if allowed_origins
        .iter()
        .any(|o| o.trim() == "*" || o.trim().eq_ignore_ascii_case(trimmed))
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "https://gemini.google.com" || lower == "https://aistudio.google.com" {
        return true;
    }
    for loopback_prefix in ["http://localhost", "http://127.0.0.1", "http://[::1]"] {
        if let Some(rest) = lower.strip_prefix(loopback_prefix) {
            if rest.is_empty() {
                return true;
            }
            if let Some(port_str) = rest.strip_prefix(':')
                && !port_str.is_empty()
                && port_str.bytes().all(|b| b.is_ascii_digit())
                && port_str.parse::<u16>().is_ok()
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn resolve_cors_origin<'a>(
    origin: Option<&'a str>,
    allowed_origins: &[String],
) -> Option<&'a str> {
    if let Some(orig) = origin {
        return is_origin_allowed(orig, allowed_origins).then(|| orig.trim());
    }
    allowed_origins
        .iter()
        .any(|o| o.trim() == "*")
        .then_some("*")
}

/// `[F-03]` Validates `Host` on unauthenticated loopback servers to block DNS-rebinding attacks.
/// Permits loopback authorities (`localhost`, `127.0.0.1`, `[::1]`, or `local_ip`, with optional
/// `:port`) or authorities explicitly listed in `allowed_origins`.
pub(super) fn is_unauth_loopback_host_allowed(
    host_header: &str,
    local_ip: IpAddr,
    allowed_origins: &[String],
) -> bool {
    let trimmed = host_header.trim();
    let Some((host_only, _port)) = split_host_and_port(trimmed) else {
        return false;
    };

    if host_only.eq_ignore_ascii_case("localhost")
        || host_only == "127.0.0.1"
        || host_only.eq_ignore_ascii_case("[::1]")
    {
        return true;
    }

    let local_str = local_ip.to_string();
    let local_bracketed = format!("[{local_ip}]");
    if host_only.eq_ignore_ascii_case(&local_str)
        || host_only.eq_ignore_ascii_case(&local_bracketed)
    {
        return true;
    }

    for entry in allowed_origins {
        let orig = entry.trim();
        if orig == "*" {
            return true;
        }
        let authority = orig
            .strip_prefix("https://")
            .or_else(|| orig.strip_prefix("http://"))
            .unwrap_or(orig)
            .split('/')
            .next()
            .unwrap_or("");
        if !authority.is_empty()
            && (authority.eq_ignore_ascii_case(trimmed)
                || authority.eq_ignore_ascii_case(host_only))
        {
            return true;
        }
    }
    false
}
