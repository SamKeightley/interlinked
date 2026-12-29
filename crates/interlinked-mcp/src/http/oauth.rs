//! Pin-on-First-Success OAuth 2.0 `/authorize` HTTP route (`[IDB-01]`).
//!
//! Enforces live `redirect_uri` locking via [`BridgeOAuthPin`] on `GET /authorize?redirect_uri=...&pin=...`.

use std::collections::BTreeMap;
use std::net::TcpStream;
use std::sync::Mutex;

use interlinked_core::json::JsonValue;

use crate::bridge::BridgeOAuthPin;

use super::auth::constant_time_eq;
use super::wire::{ParsedRequest, has_http_ctl, write_http_response};

struct AuthorizeParams {
    redirect_uri: String,
    pin: String,
    state: Option<String>,
}

pub(super) fn handle_authorize_route(
    stream: &mut TcpStream,
    req: &ParsedRequest,
    cors_origin: Option<&str>,
    expected_pin: Option<&str>,
    oauth_pin: &Mutex<BridgeOAuthPin>,
) {
    if req.method != "GET" {
        let body = build_authorize_error_body("method not allowed", false, 0);
        let mut hdrs = vec![("Content-Type", "application/json"), ("Allow", "GET")];
        append_cors(&mut hdrs, cors_origin);
        let _ = write_http_response(stream, 405, "Method Not Allowed", &hdrs, body.as_bytes());
        return;
    }

    let params = match parse_authorize_query(req.query.as_deref()) {
        Ok(p) => p,
        Err(msg) => {
            let body = build_authorize_error_body(msg, false, 0);
            let mut hdrs = vec![
                ("Content-Type", "application/json"),
                ("Cache-Control", "no-store"),
            ];
            append_cors(&mut hdrs, cors_origin);
            let _ = write_http_response(stream, 400, "Bad Request", &hdrs, body.as_bytes());
            return;
        }
    };

    let pin_verified = verify_request_pin(&params.pin, expected_pin);
    let (outcome, is_pinned, rejected_attempts) = {
        let mut guard = oauth_pin.lock().unwrap_or_else(|e| e.into_inner());
        let res = guard.authorize_callback(&params.redirect_uri, pin_verified);
        (res, guard.is_pinned(), guard.rejected_attempts())
    };

    match outcome {
        Ok(code) => write_authorize_success(stream, &params, &code, is_pinned, cors_origin),
        Err(reason) => {
            let (status, status_text) = classify_authorize_denial(&reason, pin_verified);
            let body = build_authorize_error_body(&reason, is_pinned, rejected_attempts);
            let mut hdrs = vec![
                ("Content-Type", "application/json"),
                ("Cache-Control", "no-store"),
            ];
            append_cors(&mut hdrs, cors_origin);
            let _ = write_http_response(stream, status, status_text, &hdrs, body.as_bytes());
        }
    }
}

fn write_authorize_success(
    stream: &mut TcpStream,
    params: &AuthorizeParams,
    code: &str,
    is_pinned: bool,
    cors_origin: Option<&str>,
) {
    let location = build_redirect_location(&params.redirect_uri, code, params.state.as_deref());
    let mut obj = BTreeMap::new();
    obj.insert("ok".to_string(), JsonValue::Bool(true));
    obj.insert("code".to_string(), JsonValue::Str(code.to_string()));
    obj.insert(
        "redirectUri".to_string(),
        JsonValue::Str(params.redirect_uri.clone()),
    );
    obj.insert("pinned".to_string(), JsonValue::Bool(is_pinned));
    if let Some(st) = &params.state {
        obj.insert("state".to_string(), JsonValue::Str(st.clone()));
    }
    let body = JsonValue::Object(obj).to_compact_string();

    let mut hdrs = vec![
        ("Content-Type", "application/json"),
        ("Cache-Control", "no-store"),
        ("Location", location.as_str()),
    ];
    append_cors(&mut hdrs, cors_origin);
    let _ = write_http_response(stream, 302, "Found", &hdrs, body.as_bytes());
}

fn classify_authorize_denial(reason: &str, pin_verified: bool) -> (u16, &'static str) {
    if !pin_verified && reason.contains("PIN") {
        (401, "Unauthorized")
    } else {
        (403, "Forbidden")
    }
}

fn verify_request_pin(candidate_pin: &str, expected_pin: Option<&str>) -> bool {
    if candidate_pin.is_empty() {
        return false;
    }
    match expected_pin {
        Some(secret) => constant_time_eq(candidate_pin.as_bytes(), secret.as_bytes()),
        None => true,
    }
}

fn parse_authorize_query(raw_query: Option<&str>) -> Result<AuthorizeParams, &'static str> {
    let Some(query) = raw_query.filter(|q| !q.is_empty()) else {
        return Err("missing required query parameter 'redirect_uri'");
    };

    let mut redirect_uri: Option<String> = None;
    let mut pin = String::new();
    let mut state: Option<String> = None;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_val) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(raw_key)?;
        let val = percent_decode(raw_val)?;
        match key.as_str() {
            "redirect_uri" => redirect_uri = Some(val),
            "pin" => pin = val,
            "state" if !val.is_empty() => {
                if !is_safe_oauth_state(&val) {
                    return Err("invalid characters in OAuth 'state' parameter");
                }
                state = Some(val);
            }
            _ => {}
        }
    }

    let Some(uri) = redirect_uri.filter(|u| !u.is_empty()) else {
        return Err("missing required query parameter 'redirect_uri'");
    };

    Ok(AuthorizeParams {
        redirect_uri: uri,
        pin,
        state,
    })
}

fn is_safe_oauth_state(state: &str) -> bool {
    !has_http_ctl(state)
        && state
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

fn percent_decode(input: &str) -> Result<String, &'static str> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'%' {
            let Some(&hi_b) = bytes.get(i + 1) else {
                return Err("malformed percent-encoding in query string");
            };
            let Some(&lo_b) = bytes.get(i + 2) else {
                return Err("malformed percent-encoding in query string");
            };
            let hi = hex_nibble(hi_b).ok_or("invalid hex digit in percent-encoding")?;
            let lo = hex_nibble(lo_b).ok_or("invalid hex digit in percent-encoding")?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    String::from_utf8(out).map_err(|_| "non-UTF-8 percent-decoded query parameter")
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn build_redirect_location(redirect_uri: &str, code: &str, state: Option<&str>) -> String {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    match state {
        Some(st) => format!("{redirect_uri}{sep}code={code}&state={st}"),
        None => format!("{redirect_uri}{sep}code={code}"),
    }
}

fn build_authorize_error_body(msg: &str, pinned: bool, rejected_attempts: u64) -> String {
    let mut obj = BTreeMap::new();
    obj.insert("ok".to_string(), JsonValue::Bool(false));
    obj.insert("error".to_string(), JsonValue::Str(msg.to_string()));
    obj.insert("pinned".to_string(), JsonValue::Bool(pinned));
    obj.insert(
        "rejectedAttempts".to_string(),
        JsonValue::Int(i64::try_from(rejected_attempts).unwrap_or(i64::MAX)),
    );
    JsonValue::Object(obj).to_compact_string()
}

fn append_cors<'a>(hdrs: &mut Vec<(&'a str, &'a str)>, cors_origin: Option<&'a str>) {
    if let Some(co) = cors_origin {
        hdrs.push(("Access-Control-Allow-Origin", co));
        hdrs.push(("Vary", "Origin"));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn query_parser_decodes_percent_encoded_redirect_uri_and_rejects_bad_state() {
        let q = "redirect_uri=https%3A%2F%2Foauth-redirect.googleusercontent.com%2Fr%2Fuser_bound_custom-mcp-alpha1&pin=998877&state=csrf_tok-1";
        let parsed = parse_authorize_query(Some(q)).unwrap();
        assert_eq!(
            parsed.redirect_uri,
            "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-alpha1"
        );
        assert_eq!(parsed.pin, "998877");
        assert_eq!(parsed.state.as_deref(), Some("csrf_tok-1"));

        let loc = build_redirect_location(
            &parsed.redirect_uri,
            "il_auth_deadbeef",
            parsed.state.as_deref(),
        );
        assert_eq!(
            loc,
            "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-alpha1?code=il_auth_deadbeef&state=csrf_tok-1"
        );

        assert!(parse_authorize_query(None).is_err());
        assert!(parse_authorize_query(Some("pin=123")).is_err());
        assert!(parse_authorize_query(Some("redirect_uri=%ZZ")).is_err());
        assert!(
            parse_authorize_query(Some(
                "redirect_uri=http://127.0.0.1:8787/cb&pin=1&state=bad%0d%0aSet-Cookie:x"
            ))
            .is_err()
        );
    }
}
