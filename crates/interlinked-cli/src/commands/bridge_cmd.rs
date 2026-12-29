#![forbid(unsafe_code)]
//! `interlinked bridge` — Cloud-to-Machine `/mcp` Streamable HTTP Server, Pin-on-First-Success
//! OAuth 2.0 PKCE (`IDB-01`), and E2EE Delta Controller.

use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};

use drongo_cas::ObjectId;
use interlinked_core::CoreError;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::registry::Registry;
use interlinked_core::util::{atomic_write_lf, canonicalize_confined, ensure_git_exclude};
use interlinked_crypto::{AgilePeerKeypair, blake3_hash, ct_eq};
use interlinked_mcp::bridge::{BridgeOAuthPin, is_allowed_initial_redirect_uri};
use interlinked_mcp::http::{HttpMcpConfig, serve_http, serve_http_listener_with_oauth_pin};
use interlinked_mesh_auth::{
    QUIC_AMPLIFICATION_FACTOR, base64url_encode, compute_opk_nonce, derive_pkce_s256,
};

use super::protocol_spine::{hex_lower, j_obj};
use super::{fail_err, fail_usage, next_flag_val, resolve_target};

const BRIDGE_PIN_REL_PATH: &str = ".agents/.bridge-pin.json";
const DEFAULT_BRIDGE_PORT: u16 = 8787;

#[derive(Default)]
struct BridgeCliArgs {
    action: Option<String>,
    target: Option<String>,
    addr: Option<String>,
    port: u16,
    redirect_uri: Option<String>,
    pin: Option<String>,
    auth_token: Option<String>,
    allow_unauthenticated_loopback: bool,
    max_requests: Option<usize>,
    as_json: bool,
}

pub(crate) fn cmd_bridge(args: &[String]) -> i32 {
    let parsed = match parse_bridge_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let Some(act) = parsed.action.as_deref() else {
        return fail_usage("bridge requires subcommand: status|pin-info|authorize|serve");
    };
    let root = resolve_target(parsed.target.as_deref());
    match act {
        "status" => emit_bridge_status(&root, parsed.port, parsed.as_json),
        "pin-info" => emit_bridge_pin_info(&root, parsed.port, parsed.as_json),
        "authorize" => emit_bridge_authorize(
            &root,
            parsed.redirect_uri.as_deref(),
            parsed.pin.as_deref(),
            parsed.as_json,
        ),
        "serve" => execute_bridge_serve(&root, &parsed),
        other => fail_usage(&format!("unknown bridge subcommand '{other}'")),
    }
}

fn parse_bridge_args(args: &[String]) -> Result<BridgeCliArgs, String> {
    let mut out = BridgeCliArgs {
        port: DEFAULT_BRIDGE_PORT,
        ..BridgeCliArgs::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--addr" => {
                let raw = next_flag_val(args, &mut i, "--addr")?.trim();
                if raw.is_empty() {
                    return Err("--addr requires a non-empty host:port".to_string());
                }
                out.addr = Some(raw.to_string());
            }
            "--port" => {
                let raw = next_flag_val(args, &mut i, "--port")?;
                out.port = raw
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p >= 1)
                    .ok_or_else(|| format!("invalid --port '{raw}'"))?;
            }
            "--redirect-uri" => {
                out.redirect_uri = Some(next_flag_val(args, &mut i, "--redirect-uri")?.to_string());
            }
            "--pin" => out.pin = Some(next_flag_val(args, &mut i, "--pin")?.to_string()),
            "--auth-token" => {
                let raw = next_flag_val(args, &mut i, "--auth-token")?.trim();
                if !raw.is_empty() {
                    out.auth_token = Some(raw.to_string());
                }
            }
            "--allow-unauthenticated-loopback" => out.allow_unauthenticated_loopback = true,
            "--max-requests" => {
                let raw = next_flag_val(args, &mut i, "--max-requests")?;
                out.max_requests = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --max-requests '{raw}'"))?,
                );
            }
            "--json" => out.as_json = true,
            other if !other.starts_with('-') && out.action.is_none() => {
                out.action = Some(other.to_string());
            }
            other => return Err(format!("unknown option '{other}' for bridge")),
        }
        i += 1;
    }
    Ok(out)
}

fn execute_bridge_serve(root: &Path, parsed: &BridgeCliArgs) -> i32 {
    let persisted = match load_bridge_pin_state(root) {
        Ok(st) => st,
        Err(msg) => return emit_bridge_error(&msg, parsed.as_json),
    };
    let bind_addr = parsed
        .addr
        .clone()
        .unwrap_or_else(|| format!("127.0.0.1:{}", parsed.port));
    let resolved_token = parsed.auth_token.clone().or_else(|| {
        std::env::var("INTERLINKED_MCP_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
    });
    let cfg = HttpMcpConfig {
        bind_addr: bind_addr.clone(),
        endpoint: "/mcp".to_string(),
        auth_token: resolved_token,
        allow_unauthenticated_loopback: parsed.allow_unauthenticated_loopback,
        allowed_origins: Vec::new(),
        max_requests: parsed.max_requests,
    };
    let reg = Registry::open_default();
    let was_pinned = persisted.guard.is_pinned();

    let outcome = if was_pinned {
        serve_http_with_loaded_pin(&cfg, persisted.guard, root, &reg)
    } else {
        serve_http(&cfg, root, &reg)
    };

    match outcome {
        Ok(()) => {
            if parsed.as_json {
                let out = j_obj([
                    ("ok", JsonValue::Bool(true)),
                    ("served", JsonValue::Bool(true)),
                    ("bindAddr", JsonValue::Str(bind_addr)),
                    ("principalPinned", JsonValue::Bool(was_pinned)),
                ]);
                println!("{}", out.to_pretty_string().trim_end());
            }
            0
        }
        Err(err) => emit_bridge_error(&err.to_string(), parsed.as_json),
    }
}

fn serve_http_with_loaded_pin(
    cfg: &HttpMcpConfig,
    guard: BridgeOAuthPin,
    root: &Path,
    reg: &Registry,
) -> Result<(), CoreError> {
    let addr = cfg.bind_addr.trim();
    if addr.is_empty() {
        return Err(CoreError::MalformedConfig(
            "empty HTTP bind address".to_string(),
        ));
    }
    let listener = TcpListener::bind(addr)?;
    let shared_pin = Arc::new(Mutex::new(guard));
    serve_http_listener_with_oauth_pin(listener, cfg, shared_pin, root, reg)
}

struct PersistedBridgePin {
    guard: BridgeOAuthPin,
    pin_hash: Option<[u8; 32]>,
    auth_counter: u64,
    rejected_attempts: u64,
}

fn load_bridge_pin_state(root: &Path) -> Result<PersistedBridgePin, String> {
    let pin_file = root.join(BRIDGE_PIN_REL_PATH);
    if !pin_file.is_file() {
        let seed = derive_bridge_code_seed(root, 0);
        return Ok(PersistedBridgePin {
            guard: BridgeOAuthPin::with_seed(seed),
            pin_hash: None,
            auth_counter: 0,
            rejected_attempts: 0,
        });
    }

    let raw = fs::read_to_string(&pin_file)
        .map_err(|e| format!("failed reading {BRIDGE_PIN_REL_PATH}: {e}"))?;
    let val = parse_json(&raw)
        .map_err(|e| format!("malformed {BRIDGE_PIN_REL_PATH} (fail-closed): {e}"))?;
    let auth_counter = val
        .get("authCounter")
        .and_then(JsonValue::as_i64)
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(0);
    let rejected_attempts = val
        .get("rejectedAttempts")
        .and_then(JsonValue::as_i64)
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(0);
    let pin_hash = val
        .get("pinHash")
        .and_then(JsonValue::as_str)
        .and_then(ObjectId::from_hex)
        .map(|oid| oid.0);

    let mut guard = BridgeOAuthPin::with_seed(derive_bridge_code_seed(root, auth_counter));
    if let Some(saved_uri) = val.get("pinnedRedirectUri").and_then(JsonValue::as_str)
        && !saved_uri.is_empty()
    {
        if !is_allowed_initial_redirect_uri(saved_uri) {
            return Err(format!(
                "IDB-01: corrupt pinnedRedirectUri in {BRIDGE_PIN_REL_PATH}"
            ));
        }
        let _ = guard.authorize_callback(saved_uri, true)?;
    }

    Ok(PersistedBridgePin {
        guard,
        pin_hash,
        auth_counter,
        rejected_attempts,
    })
}

fn save_bridge_pin_state(root: &Path, state: &PersistedBridgePin) -> Result<(), String> {
    let Some(pinned_uri) = state.guard.pinned_redirect_uri() else {
        return Ok(());
    };
    fs::create_dir_all(root.join(".agents")).map_err(|e| e.to_string())?;
    ensure_git_exclude(root, BRIDGE_PIN_REL_PATH);
    let dest =
        canonicalize_confined(root, Path::new(BRIDGE_PIN_REL_PATH)).map_err(|e| e.to_string())?;

    let out = j_obj([
        ("pinnedRedirectUri", JsonValue::Str(pinned_uri.to_string())),
        (
            "pinHash",
            state
                .pin_hash
                .as_ref()
                .map_or(JsonValue::Null, |h| JsonValue::Str(hex_lower(h))),
        ),
        (
            "authCounter",
            JsonValue::Int(i64::try_from(state.auth_counter).unwrap_or(i64::MAX)),
        ),
        (
            "rejectedAttempts",
            JsonValue::Int(i64::try_from(state.rejected_attempts).unwrap_or(i64::MAX)),
        ),
    ]);
    atomic_write_lf(&dest, &out.to_pretty_string()).map_err(|e| e.to_string())
}

fn derive_bridge_code_seed(root: &Path, counter: u64) -> [u8; 32] {
    let mut preimage = Vec::from(b"IL-BRIDGE-PIN-SEED\0".as_slice());
    preimage.extend_from_slice(root.to_string_lossy().as_bytes());
    preimage.extend_from_slice(&counter.to_le_bytes());
    blake3_hash(&preimage)
}

fn verify_provided_pin(
    pin_opt: Option<&str>,
    existing_hash: Option<&[u8; 32]>,
) -> (bool, Option<[u8; 32]>) {
    let Some(trimmed) = pin_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return (false, None);
    };
    if let Ok(env_expected) = std::env::var("INTERLINKED_BRIDGE_PIN")
        && !env_expected.trim().is_empty()
        && !ct_eq(trimmed.as_bytes(), env_expected.trim().as_bytes())
    {
        return (false, None);
    }
    let candidate_hash = blake3_hash(trimmed.as_bytes());
    if let Some(expected) = existing_hash {
        return (ct_eq(&candidate_hash, expected), Some(*expected));
    }
    (true, Some(candidate_hash))
}

pub(crate) fn authorize_bridge_callback(
    root: &Path,
    redirect_uri: &str,
    pin_code: Option<&str>,
) -> Result<JsonValue, String> {
    let mut state = load_bridge_pin_state(root)?;
    let (pin_ok, resolved_hash) = verify_provided_pin(pin_code, state.pin_hash.as_ref());

    match state.guard.authorize_callback(redirect_uri, pin_ok) {
        Ok(auth_code) => {
            if state.pin_hash.is_none() {
                state.pin_hash = resolved_hash;
            }
            state.auth_counter = state.auth_counter.saturating_add(1);
            save_bridge_pin_state(root, &state)?;
            let pinned_uri = state
                .guard
                .pinned_redirect_uri()
                .unwrap_or(redirect_uri)
                .to_string();
            Ok(j_obj([
                ("ok", JsonValue::Bool(true)),
                ("principalPinned", JsonValue::Bool(state.guard.is_pinned())),
                ("pinnedRedirectUri", JsonValue::Str(pinned_uri)),
                ("authorizationCode", JsonValue::Str(auth_code)),
                (
                    "rejectedAttempts",
                    JsonValue::Int(i64::try_from(state.rejected_attempts).unwrap_or(i64::MAX)),
                ),
            ]))
        }
        Err(reason) => {
            state.rejected_attempts = state.rejected_attempts.saturating_add(1);
            if state.guard.is_pinned() {
                let _ = save_bridge_pin_state(root, &state);
            }
            Err(reason)
        }
    }
}

fn emit_bridge_authorize(
    root: &Path,
    redirect_uri_opt: Option<&str>,
    pin_opt: Option<&str>,
    as_json: bool,
) -> i32 {
    let Some(redirect_uri) = redirect_uri_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return fail_usage("bridge authorize requires --redirect-uri <uri>");
    };
    match authorize_bridge_callback(root, redirect_uri, pin_opt) {
        Ok(out) => {
            let pinned_str = out
                .get("pinnedRedirectUri")
                .and_then(JsonValue::as_str)
                .unwrap_or(redirect_uri);
            print_json_or_line(
                &out,
                as_json,
                &format!("bridge authorize: pinned={pinned_str}"),
            );
            0
        }
        Err(msg) => emit_bridge_error(&msg, as_json),
    }
}

fn emit_bridge_error(msg: &str, as_json: bool) -> i32 {
    if as_json {
        let err_obj = j_obj([
            ("ok", JsonValue::Bool(false)),
            ("error", JsonValue::Str(msg.to_string())),
        ]);
        println!("{}", err_obj.to_pretty_string().trim_end());
        1
    } else {
        fail_err(msg)
    }
}

fn emit_bridge_status(root: &Path, port: u16, as_json: bool) -> i32 {
    let (pinned, pinned_uri) = match load_bridge_pin_state(root) {
        Ok(st) => (
            st.guard.is_pinned(),
            st.guard.pinned_redirect_uri().map(str::to_string),
        ),
        Err(_) => (false, None),
    };
    let amp = i64::try_from(QUIC_AMPLIFICATION_FACTOR).unwrap_or(3);
    let out = j_obj([
        ("ok", JsonValue::Bool(true)),
        ("port", JsonValue::Int(i64::from(port))),
        (
            "endpoint",
            JsonValue::Str(format!("http://127.0.0.1:{port}/mcp")),
        ),
        (
            "authPolicy",
            JsonValue::Str("oauth2-pkce-s256-pin-on-first-success".to_string()),
        ),
        (
            "e2eeStream",
            JsonValue::Str("ML-KEM-768+X25519/ChaCha20-Poly1305".to_string()),
        ),
        ("antiAmplificationFactor", JsonValue::Int(amp)),
        ("principalPinned", JsonValue::Bool(pinned)),
        (
            "pinnedRedirectUri",
            pinned_uri.map_or(JsonValue::Null, JsonValue::Str),
        ),
    ]);
    print_json_or_line(
        &out,
        as_json,
        &format!("bridge status: http://127.0.0.1:{port}/mcp (pinned={pinned})"),
    );
    0
}

fn emit_bridge_pin_info(root: &Path, port: u16, as_json: bool) -> i32 {
    let seed = blake3_hash(root.to_string_lossy().as_bytes());
    let kp = AgilePeerKeypair::from_seed(&seed);
    let pkce = derive_pkce_s256(&seed);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&seed[..16]);
    let opk_nonce = compute_opk_nonce(&kp.identity().sign_pub, "EdDSA+ML-DSA-65", &salt);

    let out = j_obj([
        ("ok", JsonValue::Bool(true)),
        (
            "pinPolicy",
            JsonValue::Str("pin-on-first-success".to_string()),
        ),
        (
            "endpoint",
            JsonValue::Str(format!("http://127.0.0.1:{port}/mcp")),
        ),
        ("did", JsonValue::Str(kp.identity().did.clone())),
        ("pkceMethod", JsonValue::Str("S256".to_string())),
        ("pkceChallenge", JsonValue::Str(pkce.code_challenge)),
        ("opkNonce", JsonValue::Str(base64url_encode(&opk_nonce))),
    ]);
    print_json_or_line(
        &out,
        as_json,
        &format!("bridge pin-info: {} (PKCE S256)", kp.identity().did),
    );
    0
}

fn print_json_or_line(val: &JsonValue, as_json: bool, line: &str) {
    if as_json {
        println!("{}", val.to_pretty_string().trim_end());
    } else {
        println!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::dispatch;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn temp_bridge_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-bridge-cmd-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn bridge_authorize_persists_pin_on_first_success_and_rejects_diverging_uri() {
        let dir = temp_bridge_dir("pin");
        let uri_a = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-alpha1";
        let uri_b = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-bravo2";

        assert!(authorize_bridge_callback(&dir, uri_a, None).is_err());
        assert!(!dir.join(BRIDGE_PIN_REL_PATH).exists());

        let ok1 = authorize_bridge_callback(&dir, uri_a, Some("654321")).unwrap();
        assert_eq!(
            ok1.get("principalPinned").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert!(dir.join(BRIDGE_PIN_REL_PATH).is_file());

        let ok2 = authorize_bridge_callback(&dir, uri_a, Some("654321")).unwrap();
        assert_ne!(ok1.get("authorizationCode"), ok2.get("authorizationCode"));

        let div_err = authorize_bridge_callback(&dir, uri_b, Some("654321")).unwrap_err();
        assert!(div_err.contains("IDB-01"));
        assert!(authorize_bridge_callback(&dir, uri_a, Some("wrong-pin")).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bridge_serve_handles_live_http_request_with_loaded_pin_state() {
        let dir = temp_bridge_dir("serve-http");
        let uri_a = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-alpha1";
        let _ = authorize_bridge_callback(&dir, uri_a, Some("112233")).unwrap();

        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap().to_string();
        drop(probe);

        let target_str = dir.to_string_lossy().to_string();
        let server_addr = addr.clone();
        let handle = thread::spawn(move || {
            dispatch(&s(&[
                "bridge",
                "serve",
                "--target",
                &target_str,
                "--addr",
                &server_addr,
                "--allow-unauthenticated-loopback",
                "--max-requests",
                "1",
            ]))
        });

        let mut connected = None;
        for _ in 0..20u8 {
            if let Ok(st) = TcpStream::connect(&addr) {
                connected = Some(st);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let mut stream = connected.expect("connect to bridge serve");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = stream.read_to_string(&mut resp);
        assert!(resp.contains("200 OK"));
        assert!(resp.contains("\"service\":\"interlinked-mcp\""));

        assert_eq!(handle.join().unwrap(), 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
