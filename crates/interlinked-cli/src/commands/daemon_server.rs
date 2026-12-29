#![forbid(unsafe_code)]
//! Persistent TCP JSON-RPC 2.0 daemon server (`interlinked daemon serve`) and client (`daemon call`).

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::thread;
use std::time::Duration;

use interlinked_core::json::{JsonValue, parse_json};

use super::protocol_ops::{DaemonState, build_default_mount_ipc, handle_daemon_ipc_frame};
use super::protocol_spine::{j_obj, j_usize, jsonrpc_error};
use super::{fail_err, fail_usage};

pub(crate) const DEFAULT_DAEMON_ADDR: &str = "127.0.0.1:9787";
const MAX_DAEMON_LINE_BYTES: u64 = 8 * 1024 * 1024;
const SERVER_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DaemonServeSummary {
    pub(crate) bind_addr: String,
    pub(crate) requests_handled: usize,
    pub(crate) mounted_workspaces: usize,
    pub(crate) active_leases: usize,
    pub(crate) collab_nodes: usize,
    pub(crate) shutdown_requested: bool,
}

impl DaemonServeSummary {
    pub(crate) fn to_json(&self) -> JsonValue {
        j_obj([
            ("ok", JsonValue::Bool(true)),
            ("addr", JsonValue::Str(self.bind_addr.clone())),
            ("requestsHandled", j_usize(self.requests_handled)),
            ("mountedWorkspaces", j_usize(self.mounted_workspaces)),
            ("activeLeases", j_usize(self.active_leases)),
            ("collabNodes", j_usize(self.collab_nodes)),
            (
                "shutdownRequested",
                JsonValue::Bool(self.shutdown_requested),
            ),
        ])
    }
}

pub(crate) fn run_daemon_serve_cmd(
    root: &Path,
    addr: &str,
    max_requests: Option<usize>,
    as_json: bool,
) -> i32 {
    match serve_daemon_tcp(addr, root, max_requests) {
        Ok(summary) => {
            if as_json {
                println!("{}", summary.to_json().to_pretty_string().trim_end());
            } else {
                println!(
                    "daemon serve: stopped (addr={}, handled={}, workspaces={}, collab={})",
                    summary.bind_addr,
                    summary.requests_handled,
                    summary.mounted_workspaces,
                    summary.collab_nodes
                );
            }
            0
        }
        Err(msg) => emit_daemon_err(&msg, as_json),
    }
}

pub(crate) fn run_daemon_call_cmd(addr: &str, ipc_raw: Option<&str>, as_json: bool) -> i32 {
    let Some(raw) = ipc_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return fail_usage("daemon call requires --ipc '<json>'");
    };
    let req = match parse_json(raw) {
        Ok(val) => val,
        Err(err) => return fail_err(&format!("invalid --ipc JSON: {err}")),
    };
    match call_daemon_ipc(addr, &req) {
        Ok(resp) => {
            if as_json {
                println!("{}", resp.to_pretty_string().trim_end());
            } else {
                println!("{}", resp.to_compact_string());
            }
            0
        }
        Err(msg) => emit_daemon_err(&msg, as_json),
    }
}

fn emit_daemon_err(msg: &str, as_json: bool) -> i32 {
    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(false)),
            ("error", JsonValue::Str(msg.to_string())),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
        1
    } else {
        fail_err(msg)
    }
}

/// Binds a `TcpListener` on `addr`, auto-mounts `root` into [`DaemonState`], and serves
/// newline-delimited JSON-RPC 2.0 requests across persistent or sequential TCP connections.
pub(crate) fn serve_daemon_tcp(
    addr: &str,
    root: &Path,
    max_requests: Option<usize>,
) -> Result<DaemonServeSummary, String> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Err("empty daemon --addr".to_string());
    }
    let listener =
        TcpListener::bind(trimmed).map_err(|e| format!("failed binding '{trimmed}': {e}"))?;
    serve_daemon_listener(listener, root, max_requests)
}

pub(crate) fn serve_daemon_listener(
    listener: TcpListener,
    root: &Path,
    max_requests: Option<usize>,
) -> Result<DaemonServeSummary, String> {
    let bind_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| DEFAULT_DAEMON_ADDR.to_string());

    let mut state = DaemonState::new();
    let _ = handle_daemon_ipc_frame(&mut state, &build_default_mount_ipc(root));
    let mut requests_handled = 0usize;

    if max_requests != Some(0) {
        for incoming in listener.incoming() {
            let Ok(stream) = incoming else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let _ = stream.set_write_timeout(Some(SERVER_WRITE_TIMEOUT));
            serve_client_stream(stream, &mut state, &mut requests_handled, max_requests);

            if should_stop_serving(&state, requests_handled, max_requests) {
                break;
            }
        }
    }

    Ok(DaemonServeSummary {
        bind_addr,
        requests_handled,
        mounted_workspaces: state.mounted_workspaces.len(),
        active_leases: state.active_leases.len(),
        collab_nodes: state.collab_dag.len(),
        shutdown_requested: state.shutdown_requested,
    })
}

fn should_stop_serving(
    state: &DaemonState,
    requests_handled: usize,
    max_requests: Option<usize>,
) -> bool {
    state.shutdown_requested || max_requests.is_some_and(|limit| requests_handled >= limit)
}

fn serve_client_stream(
    stream: TcpStream,
    state: &mut DaemonState,
    requests_handled: &mut usize,
    max_requests: Option<usize>,
) {
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);

    loop {
        match read_bounded_line(&mut reader) {
            Ok(None) => break,
            Ok(Some(line)) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                *requests_handled = requests_handled.saturating_add(1);
                let resp = evaluate_jsonrpc_line(state, trimmed);
                if write_jsonrpc_line(&mut writer, &resp).is_err() {
                    break;
                }
            }
            Err(msg) => {
                *requests_handled = requests_handled.saturating_add(1);
                let resp = jsonrpc_error(None, -32700, &msg);
                let _ = write_jsonrpc_line(&mut writer, &resp);
                break;
            }
        }

        if should_stop_serving(state, *requests_handled, max_requests) {
            let _ = writer.shutdown(Shutdown::Both);
            break;
        }
    }
}

fn evaluate_jsonrpc_line(state: &mut DaemonState, raw_json: &str) -> JsonValue {
    match parse_json(raw_json) {
        Ok(req) => handle_daemon_ipc_frame(state, &req),
        Err(err) => jsonrpc_error(None, -32700, &format!("Parse error: {err}")),
    }
}

fn write_jsonrpc_line<W: Write>(writer: &mut W, payload: &JsonValue) -> io::Result<()> {
    let mut line = payload.to_compact_string();
    line.push('\n');
    writer.write_all(line.as_bytes())?;
    writer.flush()
}

/// Sends one newline-delimited JSON-RPC 2.0 request to a running daemon over `TcpStream`
/// and parses the JSON-RPC response frame.
pub(crate) fn call_daemon_ipc(addr: &str, req: &JsonValue) -> Result<JsonValue, String> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Err("empty daemon --addr".to_string());
    }
    let mut stream = connect_with_brief_retry(trimmed)?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));

    write_jsonrpc_line(&mut stream, req)
        .map_err(|e| format!("failed sending IPC frame to '{trimmed}': {e}"))?;
    let _ = stream.shutdown(Shutdown::Write);

    let mut reader = BufReader::new(stream);
    let Some(resp_line) = read_bounded_line(&mut reader)? else {
        return Err(format!(
            "daemon at '{trimmed}' closed connection without a response"
        ));
    };
    parse_json(resp_line.trim()).map_err(|e| format!("invalid JSON response from daemon: {e}"))
}

fn connect_with_brief_retry(addr: &str) -> Result<TcpStream, String> {
    for attempt in 0..10u8 {
        match TcpStream::connect(addr) {
            Ok(stream) => return Ok(stream),
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused && attempt < 9 => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(format!("failed connecting to daemon at '{addr}': {err}")),
        }
    }
    Err(format!("failed connecting to daemon at '{addr}'"))
}

fn read_bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    let n = reader
        .take(MAX_DAEMON_LINE_BYTES + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(None);
    }
    if u64::try_from(buf.len()).is_ok_and(|len| len > MAX_DAEMON_LINE_BYTES) {
        return Err("daemon IPC frame exceeds 8 MiB line budget".to_string());
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "invalid UTF-8 in daemon IPC frame".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::dispatch;
    use std::fs;
    use std::path::PathBuf;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn temp_daemon_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-daemon-tcp-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn core_op() -> u32 { 7 }\n").unwrap();
        dir
    }

    fn reserve_ephemeral_addr() -> String {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().to_string()
    }

    #[test]
    fn daemon_serve_and_call_persist_state_across_sequential_cli_calls() {
        let dir = temp_daemon_dir("cli-seq");
        let target_str = dir.to_string_lossy().replace('\\', "/");
        let addr = reserve_ephemeral_addr();
        let server_addr = addr.clone();
        let server_target = target_str.clone();

        let server_handle = thread::spawn(move || {
            dispatch(&s(&[
                "daemon",
                "serve",
                "--target",
                &server_target,
                "--addr",
                &server_addr,
                "--max-requests",
                "3",
                "--json",
            ]))
        });

        let mount_ipc = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"workspace/mount","params":{{"path":"{target_str}"}}}}"#
        );
        let lease_ipc = r#"{"jsonrpc":"2.0","id":2,"method":"drongo/claim_lease","params":{"symbolId":"0000000000000000000000000000002a","owner":"worker-a","ttlSecs":30}}"#;
        let collab_ipc = r#"{"jsonrpc":"2.0","id":3,"method":"collab/append","params":{"author":"worker-a","kind":"decision_pin","body":"Pin persistent TCP router"}}"#;

        assert_eq!(
            dispatch(&s(&[
                "daemon", "call", "--addr", &addr, "--ipc", &mount_ipc, "--json"
            ])),
            0
        );
        assert_eq!(
            dispatch(&s(&[
                "daemon", "call", "--addr", &addr, "--ipc", lease_ipc, "--json"
            ])),
            0
        );
        assert_eq!(
            dispatch(&s(&[
                "daemon", "call", "--addr", &addr, "--ipc", collab_ipc, "--json"
            ])),
            0
        );

        assert_eq!(server_handle.join().unwrap(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_listener_verifies_hot_lease_and_collab_state_and_shutdown() {
        let dir = temp_daemon_dir("hot-state");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server_dir = dir.clone();

        let handle = thread::spawn(move || serve_daemon_listener(listener, &server_dir, Some(5)));

        // 1. workspace/mount -> drongo/claim_lease -> conflicting owner rejected -> collab/append -> daemon/shutdown
        let r_mount = call_daemon_ipc(
            &addr,
            &parse_json(
                r#"{"jsonrpc":"2.0","id":1,"method":"workspace/mount","params":{"path":"."}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(r_mount.to_compact_string().contains("\"mounted\":true"));

        let r_lease = call_daemon_ipc(
            &addr,
            &parse_json(r#"{"jsonrpc":"2.0","id":2,"method":"drongo/claim_lease","params":{"symbolId":"00000000000000000000000000000099","owner":"w1"}}"#).unwrap(),
        )
        .unwrap();
        assert!(r_lease.to_compact_string().contains("\"leased\":true"));

        // Conflicting lease from w2 MUST fail because DaemonState stayed hot!
        let r_conflict = call_daemon_ipc(
            &addr,
            &parse_json(r#"{"jsonrpc":"2.0","id":3,"method":"drongo/claim_lease","params":{"symbolId":"00000000000000000000000000000099","owner":"w2"}}"#).unwrap(),
        )
        .unwrap();
        assert!(r_conflict.get("error").is_some());

        let r_collab = call_daemon_ipc(
            &addr,
            &parse_json(r#"{"jsonrpc":"2.0","id":4,"method":"collab/append","params":{"author":"w1","kind":"adr","body":"Hot state verified"}}"#).unwrap(),
        )
        .unwrap();
        assert!(r_collab.to_compact_string().contains("\"dagNodes\":1"));

        let r_shut = call_daemon_ipc(
            &addr,
            &parse_json(r#"{"jsonrpc":"2.0","id":5,"method":"daemon/shutdown"}"#).unwrap(),
        )
        .unwrap();
        assert!(r_shut.to_compact_string().contains("\"shuttingDown\":true"));

        let summary = handle.join().unwrap().unwrap();
        assert_eq!(summary.requests_handled, 5);
        assert_eq!(summary.active_leases, 1);
        assert_eq!(summary.collab_nodes, 1);
        assert!(summary.shutdown_requested);

        let _ = fs::remove_dir_all(&dir);
    }
}
