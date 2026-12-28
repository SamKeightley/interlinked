//! `interlinked run` — Context-efficient backpressure runner + stuck-loop circuit breaker.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use interlinked_core::config::SandboxMode;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::sha256::sha256_hex;
use interlinked_core::util::{normalize_lf, utc_now_iso};
use interlinked_sandbox::{ExecRequest, run_sandboxed};

const RUN_HISTORY_CAP: usize = 20;

pub(crate) struct RunOptions {
    pub(crate) max_lines: usize,
    pub(crate) label: Option<String>,
    pub(crate) timeout_secs: u64,
    pub(crate) reset_loop: bool,
    pub(crate) as_json: bool,
}

#[derive(Debug, Clone)]
struct RunHistoryEntry {
    ts: String,
    label: String,
    exit_code: i32,
    ok: bool,
    error_hash: Option<String>,
    elapsed_sec: f64,
}

struct ExecOutcome {
    exit_code: i32,
    timed_out: bool,
    elapsed_sec: f64,
    combined_output: String,
}

pub(crate) fn run_backpressure_cmd(target: &Path, cmd: &[String], opts: &RunOptions) -> i32 {
    let Some((program, prog_args)) = cmd.split_first() else {
        eprintln!("error: run requires -- <cmd> [args...]");
        return 2;
    };

    let resolved_target = target
        .canonicalize()
        .unwrap_or_else(|_| target.to_path_buf());
    let eff_label = effective_run_label(cmd, opts.label.as_deref());
    let state_path = run_history_path(&resolved_target);
    if opts.reset_loop && state_path.is_file() {
        let _ = fs::remove_file(&state_path);
    }

    let outcome = execute_unfiltered(target, program, prog_args, opts.timeout_secs);
    let stripped = normalize_lf(&strip_ansi_codes(&outcome.combined_output));
    let lines: Vec<&str> = stripped.lines().collect();
    let mut history = load_run_history(&state_path);

    if outcome.exit_code == 0 {
        return emit_run_pass(
            &state_path,
            &mut history,
            &eff_label,
            outcome.elapsed_sec,
            lines.len(),
            opts.as_json,
        );
    }

    emit_run_fail(
        &resolved_target,
        &state_path,
        &mut history,
        &eff_label,
        &outcome,
        &stripped,
        &lines,
        opts,
    )
}

fn effective_run_label(cmd: &[String], explicit: Option<&str>) -> String {
    let default_label = cmd.iter().take(4).cloned().collect::<Vec<_>>().join(" ");
    let raw = explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_label);
    let truncated: String = raw.chars().take(80).collect();
    if truncated.is_empty() {
        "command".to_string()
    } else {
        truncated
    }
}

fn run_history_path(resolved_target: &Path) -> std::path::PathBuf {
    let full = sha256_hex(resolved_target.to_string_lossy().as_bytes());
    let repo_hash = full.get(..16).unwrap_or(&full);
    std::env::temp_dir().join(format!("interlinked-runs-{repo_hash}.jsonl"))
}

fn execute_unfiltered(
    target: &Path,
    program: &str,
    prog_args: &[String],
    timeout_secs: u64,
) -> ExecOutcome {
    let req = ExecRequest {
        program: program.to_string(),
        args: prog_args.to_vec(),
        cwd: target.to_path_buf(),
        sandbox: SandboxMode::Off,
        timeout_secs,
        scrub_secrets: false,
    };

    match run_sandboxed(&req) {
        Ok(res) => {
            let elapsed_sec = (res.elapsed_ms as f64) / 1000.0;
            let combined_output = combine_streams(res.stdout, res.stderr);
            ExecOutcome {
                exit_code: res.exit_code,
                timed_out: res.timed_out,
                elapsed_sec,
                combined_output,
            }
        }
        Err(err) => ExecOutcome {
            exit_code: 127,
            timed_out: false,
            elapsed_sec: 0.0,
            combined_output: format!("Failed to execute command '{program}': {err}\n"),
        },
    }
}

fn combine_streams(stdout: String, stderr: String) -> String {
    match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout,
        (true, false) => stderr,
        (false, false) => {
            if stdout.ends_with('\n') {
                format!("{stdout}{stderr}")
            } else {
                format!("{stdout}\n{stderr}")
            }
        }
    }
}

fn emit_run_pass(
    state_path: &Path,
    history: &mut Vec<RunHistoryEntry>,
    eff_label: &str,
    elapsed_sec: f64,
    total_lines: usize,
    as_json: bool,
) -> i32 {
    history.push(RunHistoryEntry {
        ts: utc_now_iso(),
        label: eff_label.to_string(),
        exit_code: 0,
        ok: true,
        error_hash: None,
        elapsed_sec,
    });
    save_run_history(state_path, history);

    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("exitCode".to_string(), JsonValue::Int(0));
        m.insert("timedOut".to_string(), JsonValue::Bool(false));
        m.insert("label".to_string(), JsonValue::Str(eff_label.to_string()));
        m.insert("elapsedSec".to_string(), JsonValue::Float(elapsed_sec));
        m.insert(
            "totalLines".to_string(),
            JsonValue::Int(i64::try_from(total_lines).unwrap_or(0)),
        );
        m.insert(
            "suppressedLines".to_string(),
            JsonValue::Int(i64::try_from(total_lines).unwrap_or(0)),
        );
        m.insert("shownLines".to_string(), JsonValue::Int(0));
        m.insert("excerpt".to_string(), JsonValue::Str(String::new()));
        m.insert("logPath".to_string(), JsonValue::Null);
        m.insert("errorHash".to_string(), JsonValue::Null);
        m.insert("stuck".to_string(), JsonValue::Null);
        m.insert("stuckMessage".to_string(), JsonValue::Null);
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        println!("PASS ({eff_label}, {elapsed_sec:.2}s, {total_lines} lines suppressed)");
    }
    0
}

#[allow(clippy::too_many_arguments)]
fn emit_run_fail(
    resolved_target: &Path,
    state_path: &Path,
    history: &mut Vec<RunHistoryEntry>,
    eff_label: &str,
    outcome: &ExecOutcome,
    stripped: &str,
    lines: &[&str],
    opts: &RunOptions,
) -> i32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let log_digest_full = sha256_hex(
        format!(
            "{}:{eff_label}:{nanos}:{stripped}",
            resolved_target.display()
        )
        .as_bytes(),
    );
    let log_digest = log_digest_full.get(..16).unwrap_or(&log_digest_full);
    let log_path = std::env::temp_dir().join(format!("interlinked-fail-{log_digest}.log"));
    let _ = fs::write(&log_path, stripped.as_bytes());

    let excerpt_lines = extract_failure_excerpt(lines, opts.max_lines.max(1));
    let err_hash = compute_failure_hash(&excerpt_lines, outcome.exit_code);

    history.push(RunHistoryEntry {
        ts: utc_now_iso(),
        label: eff_label.to_string(),
        exit_code: outcome.exit_code,
        ok: false,
        error_hash: Some(err_hash.clone()),
        elapsed_sec: outcome.elapsed_sec,
    });
    save_run_history(state_path, history);

    let (stuck_kind, stuck_msg) = detect_stuck_loop(history, eff_label);
    let total_lines = lines.len();
    let shown_lines = excerpt_lines.len();
    let suppressed = total_lines.saturating_sub(shown_lines);
    let excerpt_str = excerpt_lines.join("\n");
    let log_path_str = log_path.to_string_lossy().replace('\\', "/");

    if opts.as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(false));
        m.insert(
            "exitCode".to_string(),
            JsonValue::Int(i64::from(outcome.exit_code)),
        );
        m.insert("timedOut".to_string(), JsonValue::Bool(outcome.timed_out));
        m.insert("label".to_string(), JsonValue::Str(eff_label.to_string()));
        m.insert(
            "elapsedSec".to_string(),
            JsonValue::Float(outcome.elapsed_sec),
        );
        m.insert(
            "totalLines".to_string(),
            JsonValue::Int(i64::try_from(total_lines).unwrap_or(0)),
        );
        m.insert(
            "suppressedLines".to_string(),
            JsonValue::Int(i64::try_from(suppressed).unwrap_or(0)),
        );
        m.insert(
            "shownLines".to_string(),
            JsonValue::Int(i64::try_from(shown_lines).unwrap_or(0)),
        );
        m.insert("excerpt".to_string(), JsonValue::Str(excerpt_str));
        m.insert("logPath".to_string(), JsonValue::Str(log_path_str));
        m.insert("errorHash".to_string(), JsonValue::Str(err_hash));
        m.insert(
            "stuck".to_string(),
            stuck_kind.map_or(JsonValue::Null, |k| JsonValue::Str(k.to_string())),
        );
        m.insert(
            "stuckMessage".to_string(),
            stuck_msg.map_or(JsonValue::Null, JsonValue::Str),
        );
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        println!(
            "FAIL ({eff_label}, exit={}, {:.2}s, {shown_lines}/{total_lines} lines shown, log={log_path_str})",
            outcome.exit_code, outcome.elapsed_sec
        );
        if !excerpt_str.is_empty() {
            println!("{excerpt_str}");
        }
        if let Some(msg) = stuck_msg {
            println!("{msg}");
        }
    }

    if outcome.exit_code > 0 {
        outcome.exit_code
    } else {
        1
    }
}

fn load_run_history(path: &Path) -> Vec<RunHistoryEntry> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut entries: Vec<RunHistoryEntry> = raw
        .lines()
        .filter_map(|ln| parse_history_line(ln.trim()))
        .collect();
    if entries.len() > RUN_HISTORY_CAP {
        entries.drain(..entries.len() - RUN_HISTORY_CAP);
    }
    entries
}

fn parse_history_line(trimmed: &str) -> Option<RunHistoryEntry> {
    if trimmed.is_empty() {
        return None;
    }
    let val = parse_json(trimmed).ok()?;
    let obj = val.as_object()?;
    let elapsed_sec = match obj.get("elapsedSec") {
        Some(JsonValue::Float(f)) => *f,
        Some(JsonValue::Int(i)) => *i as f64,
        _ => 0.0,
    };
    Some(RunHistoryEntry {
        ts: obj
            .get("ts")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        label: obj
            .get("label")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        exit_code: obj
            .get("exitCode")
            .and_then(JsonValue::as_i64)
            .and_then(|n| i32::try_from(n).ok())
            .unwrap_or(1),
        ok: obj.get("ok").and_then(JsonValue::as_bool).unwrap_or(false),
        error_hash: obj
            .get("errorHash")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        elapsed_sec,
    })
}

fn save_run_history(path: &Path, entries: &[RunHistoryEntry]) {
    let start = entries.len().saturating_sub(RUN_HISTORY_CAP);
    let mut out = String::new();
    for e in entries.get(start..).unwrap_or(entries) {
        let mut m = BTreeMap::new();
        m.insert("ts".to_string(), JsonValue::Str(e.ts.clone()));
        m.insert("label".to_string(), JsonValue::Str(e.label.clone()));
        m.insert(
            "exitCode".to_string(),
            JsonValue::Int(i64::from(e.exit_code)),
        );
        m.insert("ok".to_string(), JsonValue::Bool(e.ok));
        m.insert(
            "errorHash".to_string(),
            e.error_hash
                .as_ref()
                .map_or(JsonValue::Null, |h| JsonValue::Str(h.clone())),
        );
        m.insert("elapsedSec".to_string(), JsonValue::Float(e.elapsed_sec));
        out.push_str(&JsonValue::Object(m).to_compact_string());
        out.push('\n');
    }
    let _ = fs::write(path, out.as_bytes());
}

fn strip_ansi_codes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B && bytes.get(i + 1) == Some(&b'[') {
            i = skip_csi_sequence(bytes, i + 2);
            continue;
        }
        let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn skip_csi_sequence(bytes: &[u8], mut i: usize) -> usize {
    while bytes.get(i).is_some_and(|b| (0x30..=0x3F).contains(b)) {
        i += 1;
    }
    while bytes.get(i).is_some_and(|b| (0x20..=0x2F).contains(b)) {
        i += 1;
    }
    if bytes.get(i).is_some_and(|b| (0x40..=0x7E).contains(b)) {
        i += 1;
    }
    i
}

fn is_high_signal_error_line(line: &str) -> bool {
    if line.starts_with("E ") {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    [
        "error",
        "failed",
        "failure",
        "fail",
        "panic",
        "traceback",
        "assertionerror",
        "exception",
        "fatal",
        "undefined",
        "cannot find",
        "syntaxerror",
        "typeerror",
        "valueerror",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn extract_failure_excerpt<'a>(lines: &[&'a str], max_lines: usize) -> Vec<&'a str> {
    let limit = max_lines.max(1);
    if lines.len() <= limit {
        return lines.to_vec();
    }
    let tail_budget = (limit / 2).max(1);
    let tail_start = lines.len().saturating_sub(tail_budget);
    let mut selected: BTreeSet<usize> = (tail_start..lines.len()).collect();

    let mut remaining = limit.saturating_sub(selected.len());
    for (idx, ln) in lines.iter().enumerate().take(tail_start) {
        if remaining == 0 {
            break;
        }
        if is_high_signal_error_line(ln) {
            selected.insert(idx);
            remaining -= 1;
        }
    }

    let mut cur = tail_start;
    while selected.len() < limit && cur > 0 {
        cur -= 1;
        selected.insert(cur);
    }

    selected
        .into_iter()
        .filter_map(|i| lines.get(i).copied())
        .collect()
}

fn compute_failure_hash(lines: &[&str], exit_code: i32) -> String {
    let signal: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|ln| is_high_signal_error_line(ln))
        .take(25)
        .collect();
    let basis: Vec<&str> = if !signal.is_empty() {
        signal
    } else {
        let non_empty: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|ln| !ln.trim().is_empty())
            .collect();
        let start = non_empty.len().saturating_sub(15);
        non_empty.get(start..).unwrap_or(&non_empty).to_vec()
    };

    let norm_lines: Vec<String> = basis
        .into_iter()
        .map(normalize_error_tokens)
        .filter(|s| !s.is_empty())
        .collect();
    let payload = format!("exit={exit_code}\n{}", norm_lines.join("\n"));
    let full = sha256_hex(payload.as_bytes());
    full.get(..16).unwrap_or(&full).to_string()
}

fn normalize_error_tokens(line: &str) -> String {
    let mut parts = Vec::new();
    for tok in line.split_whitespace() {
        if looks_like_hex_addr(tok) {
            parts.push("<ADDR>");
        } else if looks_like_iso_timestamp(tok) {
            parts.push("<TS>");
        } else {
            parts.push(tok);
        }
    }
    parts.join(" ")
}

fn looks_like_hex_addr(tok: &str) -> bool {
    let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
        .is_some_and(|hex| hex.len() >= 6 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn looks_like_iso_timestamp(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    bytes.len() >= 10
        && bytes
            .get(0..4)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
        && bytes.get(4) == Some(&b'-')
        && bytes
            .get(5..7)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
        && bytes.get(7) == Some(&b'-')
        && bytes
            .get(8..10)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
}

fn detect_stuck_loop(
    history: &[RunHistoryEntry],
    label: &str,
) -> (Option<&'static str>, Option<String>) {
    let same: Vec<&RunHistoryEntry> = history.iter().filter(|e| e.label == label).collect();
    if same.len() >= 3
        && let Some(last3) = same.get(same.len() - 3..)
        && last3.iter().all(|e| !e.ok && e.error_hash.is_some())
        && last3[0].error_hash == last3[1].error_hash
        && last3[1].error_hash == last3[2].error_hash
    {
        return (
            Some("repeat"),
            Some(format!(
                "[STUCK-LOOP DETECTED: repeat 3x on '{label}' — STOP guessing; invoke systematic-debug or session-handoff]"
            )),
        );
    }
    if same.len() >= 4
        && let Some(last4) = same.get(same.len() - 4..)
        && last4.iter().all(|e| !e.ok && e.error_hash.is_some())
        && last4[0].error_hash != last4[1].error_hash
        && last4[0].error_hash == last4[2].error_hash
        && last4[1].error_hash == last4[3].error_hash
    {
        return (
            Some("oscillation"),
            Some(format!(
                "[STUCK-LOOP DETECTED: oscillation A<->B on '{label}' — STOP guessing; invoke systematic-debug or session-handoff]"
            )),
        );
    }
    (None, None)
}
