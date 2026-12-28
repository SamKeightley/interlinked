//! Native Day-2 engineering workflow subcommands:
//! - `run` (context-efficient backpressure command runner + stuck-loop breaker)
//! - `guard` (staged/path secret & AI-attribution commit-msg guard)
//! - `pr-check` (non-lockfile LOC & governance scope-isolation gate)
//! - `fragment` (conflict-free Markdown changelog fragment manager)
//! - `orchestrate` (`plan` | `verify` | `status` disjoint multi-agent coordinator)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use interlinked_core::CoreError;
use interlinked_core::config::{RepoConfig, SandboxMode};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::sha256::sha256_hex;
use interlinked_core::util::{atomic_write_lf, utc_now_iso};
use interlinked_mcp::tasks::{TASKS_REL_PATH, TaskItem, load_tasks};
use interlinked_sandbox::{ExecRequest, run_sandboxed};

use crate::validate_kit::parse_frontmatter;

// ============================================================================
// 1. `interlinked run` — Backpressure Runner + Stuck-Loop Circuit Breaker
// ============================================================================

const RUN_HISTORY_CAP: usize = 20;

pub(crate) struct RunOptions {
    pub(crate) max_lines: usize,
    pub(crate) label: Option<String>,
    pub(crate) timeout_secs: u64,
    pub(crate) reset_loop: bool,
    pub(crate) as_json: bool,
}

pub(crate) fn run_backpressure_cmd(target: &Path, cmd: &[String], opts: &RunOptions) -> i32 {
    let Some((program, prog_args)) = cmd.split_first() else {
        eprintln!("error: run requires -- <cmd> [args...]");
        return 2;
    };

    let resolved_target = target
        .canonicalize()
        .unwrap_or_else(|_| target.to_path_buf());
    let default_label = cmd.iter().take(4).cloned().collect::<Vec<_>>().join(" ");
    let raw_label = opts
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_label);
    let eff_label: String = raw_label.chars().take(80).collect();
    let eff_label = if eff_label.is_empty() {
        "command".to_string()
    } else {
        eff_label
    };

    let repo_hash = {
        let full = sha256_hex(resolved_target.to_string_lossy().as_bytes());
        full.get(..16).unwrap_or(&full).to_string()
    };
    let state_path = std::env::temp_dir().join(format!("interlinked-runs-{repo_hash}.jsonl"));
    if opts.reset_loop && state_path.is_file() {
        let _ = fs::remove_file(&state_path);
    }

    let req = ExecRequest {
        program: program.clone(),
        args: prog_args.to_vec(),
        cwd: target.to_path_buf(),
        sandbox: SandboxMode::Off,
        timeout_secs: opts.timeout_secs,
        scrub_secrets: false,
    };

    let (exit_code, timed_out, elapsed_sec, combined) = match run_sandboxed(&req) {
        Ok(res) => {
            let secs = (res.elapsed_ms as f64) / 1000.0;
            let text = match (res.stdout.is_empty(), res.stderr.is_empty()) {
                (true, true) => String::new(),
                (false, true) => res.stdout,
                (true, false) => res.stderr,
                (false, false) => {
                    if res.stdout.ends_with('\n') {
                        format!("{}{}", res.stdout, res.stderr)
                    } else {
                        format!("{}\n{}", res.stdout, res.stderr)
                    }
                }
            };
            (res.exit_code, res.timed_out, secs, text)
        }
        Err(err) => (
            127,
            false,
            0.0,
            format!("Failed to execute command '{program}': {err}\n"),
        ),
    };

    let stripped = strip_ansi_codes(&combined)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let lines: Vec<&str> = stripped.lines().collect();
    let total_lines = lines.len();
    let ts = utc_now_iso();

    let mut history = load_run_history(&state_path);

    if exit_code == 0 {
        history.push(RunHistoryEntry {
            ts,
            label: eff_label.clone(),
            exit_code: 0,
            ok: true,
            error_hash: None,
            elapsed_sec,
        });
        save_run_history(&state_path, &history);

        if opts.as_json {
            let mut m = BTreeMap::new();
            m.insert("ok".to_string(), JsonValue::Bool(true));
            m.insert("exitCode".to_string(), JsonValue::Int(0));
            m.insert("timedOut".to_string(), JsonValue::Bool(false));
            m.insert("label".to_string(), JsonValue::Str(eff_label));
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
        return 0;
    }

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

    let excerpt_lines = extract_failure_excerpt(&lines, opts.max_lines.max(1));
    let err_hash = compute_failure_hash(&excerpt_lines, exit_code);

    history.push(RunHistoryEntry {
        ts,
        label: eff_label.clone(),
        exit_code,
        ok: false,
        error_hash: Some(err_hash.clone()),
        elapsed_sec,
    });
    save_run_history(&state_path, &history);

    let (stuck_kind, stuck_msg) = detect_stuck_loop(&history, &eff_label);
    let shown_lines = excerpt_lines.len();
    let suppressed = total_lines.saturating_sub(shown_lines);
    let excerpt_str = excerpt_lines.join("\n");
    let log_path_str = log_path.to_string_lossy().replace('\\', "/");

    if opts.as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(false));
        m.insert("exitCode".to_string(), JsonValue::Int(i64::from(exit_code)));
        m.insert("timedOut".to_string(), JsonValue::Bool(timed_out));
        m.insert("label".to_string(), JsonValue::Str(eff_label));
        m.insert("elapsedSec".to_string(), JsonValue::Float(elapsed_sec));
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
            match stuck_kind {
                Some(k) => JsonValue::Str(k.to_string()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "stuckMessage".to_string(),
            match stuck_msg {
                Some(s) => JsonValue::Str(s),
                None => JsonValue::Null,
            },
        );
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        println!(
            "FAIL ({eff_label}, exit={exit_code}, {elapsed_sec:.2}s, {shown_lines}/{total_lines} lines shown, log={log_path_str})"
        );
        if !excerpt_str.is_empty() {
            println!("{excerpt_str}");
        }
        if let Some(msg) = stuck_msg {
            println!("{msg}");
        }
    }

    if exit_code > 0 { exit_code } else { 1 }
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

fn load_run_history(path: &Path) -> Vec<RunHistoryEntry> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = parse_json(trimmed) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        let label = obj
            .get("label")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let ts = obj
            .get("ts")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let exit_code = obj
            .get("exitCode")
            .and_then(JsonValue::as_i64)
            .and_then(|n| i32::try_from(n).ok())
            .unwrap_or(1);
        let ok = obj.get("ok").and_then(JsonValue::as_bool).unwrap_or(false);
        let error_hash = obj
            .get("errorHash")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        let elapsed_sec = match obj.get("elapsedSec") {
            Some(JsonValue::Float(f)) => *f,
            Some(JsonValue::Int(i)) => *i as f64,
            _ => 0.0,
        };
        entries.push(RunHistoryEntry {
            ts,
            label,
            exit_code,
            ok,
            error_hash,
            elapsed_sec,
        });
    }
    if entries.len() > RUN_HISTORY_CAP {
        entries.drain(..entries.len() - RUN_HISTORY_CAP);
    }
    entries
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
            match &e.error_hash {
                Some(h) => JsonValue::Str(h.clone()),
                None => JsonValue::Null,
            },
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
            i += 2;
            while let Some(&b) = bytes.get(i) {
                if (0x30..=0x3F).contains(&b) {
                    i += 1;
                } else {
                    break;
                }
            }
            while let Some(&b) = bytes.get(i) {
                if (0x20..=0x2F).contains(&b) {
                    i += 1;
                } else {
                    break;
                }
            }
            if let Some(&b) = bytes.get(i)
                && (0x40..=0x7E).contains(&b)
            {
                i += 1;
            }
            continue;
        }
        if let Some(tail) = input.get(i..)
            && let Some(ch) = tail.chars().next()
        {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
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

    let mut norm_lines = Vec::new();
    for ln in basis {
        let collapsed = normalize_error_tokens(ln);
        if !collapsed.is_empty() {
            norm_lines.push(collapsed);
        }
    }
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
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        hex.len() >= 6 && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        false
    }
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

// ============================================================================
// 2. `interlinked guard` — Secret & AI-Trailer Guard Gate
// ============================================================================

pub(crate) struct GuardOptions {
    pub(crate) staged: bool,
    pub(crate) commit_msg: Option<String>,
    pub(crate) scan_paths: Vec<String>,
    pub(crate) allow_ai_trailers: bool,
    pub(crate) as_json: bool,
}

#[derive(Debug, Clone)]
struct GuardViolation {
    kind: String,
    file: String,
    line: Option<usize>,
    message: String,
}

impl GuardViolation {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("kind".to_string(), JsonValue::Str(self.kind.clone()));
        m.insert("file".to_string(), JsonValue::Str(self.file.clone()));
        if let Some(ln) = self.line {
            m.insert(
                "line".to_string(),
                JsonValue::Int(i64::try_from(ln).unwrap_or(0)),
            );
        }
        m.insert("message".to_string(), JsonValue::Str(self.message.clone()));
        JsonValue::Object(m)
    }
}

pub(crate) fn run_guard_cmd(target: &Path, opts: &GuardOptions) -> i32 {
    let mut violations = Vec::new();
    let mut scanned_files = 0usize;

    let check_staged = opts.staged || (opts.commit_msg.is_none() && opts.scan_paths.is_empty());

    if let Some(msg_path_raw) = &opts.commit_msg {
        let msg_path = if Path::new(msg_path_raw).is_absolute() || Path::new(msg_path_raw).is_file()
        {
            PathBuf::from(msg_path_raw)
        } else {
            target.join(msg_path_raw)
        };
        check_commit_message(&msg_path, opts.allow_ai_trailers, &mut violations);
    }

    if check_staged && is_git_worktree(target) {
        scanned_files += check_staged_files(target, &mut violations);
    }

    if !opts.scan_paths.is_empty() {
        scanned_files += check_scan_paths(target, &opts.scan_paths, &mut violations);
    }

    let ok = violations.is_empty();
    if opts.as_json {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(ok));
        root.insert(
            "target".to_string(),
            JsonValue::Str(target.to_string_lossy().replace('\\', "/")),
        );
        root.insert(
            "scannedFiles".to_string(),
            JsonValue::Int(i64::try_from(scanned_files).unwrap_or(0)),
        );
        root.insert(
            "violations".to_string(),
            JsonValue::Array(violations.iter().map(GuardViolation::to_json).collect()),
        );
        println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
    } else {
        for v in &violations {
            println!("[GUARD:{}] {}", v.kind, v.message);
        }
        println!(
            "interlinked guard {} (scanned={scanned_files}, violations={})",
            if ok { "PASS" } else { "FAIL" },
            violations.len()
        );
    }
    if ok { 0 } else { 1 }
}

fn check_commit_message(
    msg_path: &Path,
    allow_ai_trailers: bool,
    violations: &mut Vec<GuardViolation>,
) {
    let file_label = msg_path.to_string_lossy().replace('\\', "/");
    let Ok(raw) = fs::read_to_string(msg_path) else {
        violations.push(GuardViolation {
            kind: "commit-msg-missing".to_string(),
            file: file_label.clone(),
            line: None,
            message: format!("Commit message file not found: {file_label}"),
        });
        return;
    };

    let active_lines: Vec<(usize, &str)> = raw
        .lines()
        .enumerate()
        .filter(|(_, ln)| !ln.trim_start().starts_with('#'))
        .collect();
    let cleaned = active_lines
        .iter()
        .map(|(_, ln)| *ln)
        .collect::<Vec<_>>()
        .join("\n");
    if cleaned.trim().is_empty() {
        violations.push(GuardViolation {
            kind: "empty-commit-msg".to_string(),
            file: file_label.clone(),
            line: None,
            message: "Commit message is empty.".to_string(),
        });
    }

    if !allow_ai_trailers {
        for &(idx, ln) in &active_lines {
            if is_forbidden_ai_trailer(ln) {
                violations.push(GuardViolation {
                    kind: "ai-attribution-trailer".to_string(),
                    file: file_label.clone(),
                    line: Some(idx + 1),
                    message: format!(
                        "Forbidden AI attribution trailer on line {} (override with --allow-ai-trailers).",
                        idx + 1
                    ),
                });
            }
        }
    }

    for (line_no, secret_kind) in scan_text_for_secrets(&cleaned) {
        violations.push(GuardViolation {
            kind: format!("secret:{secret_kind}"),
            file: file_label.clone(),
            line: Some(line_no),
            message: format!("Hardcoded secret ({secret_kind}) detected in commit message"),
        });
    }
}

fn is_forbidden_ai_trailer(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.contains("Generated with Claude Code") || trimmed.contains("🤖 Generated with") {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("generated with claude")
        || lower.contains("generated by claude")
        || lower.contains("generated with chatgpt")
        || lower.contains("generated with copilot")
        || lower.contains("generated with cursor")
    {
        return true;
    }
    let is_trailer = lower.starts_with("co-authored-by:")
        || lower.starts_with("authored-by:")
        || lower.starts_with("signed-off-by:");
    if is_trailer {
        return [
            "anthropic",
            "claude",
            "openai",
            "chatgpt",
            "gemini",
            "cursor",
            "copilot",
            "antigravity",
            "devin",
            "aider",
            "noreply@",
        ]
        .iter()
        .any(|kw| lower.contains(kw));
    }
    false
}

fn is_blocked_secret_filename(rel_posix: &str) -> Option<String> {
    let rel = rel_posix.trim_start_matches("./").replace('\\', "/");
    if rel == ".agents/handoff.md" || rel == ".agents/.receipt.json" {
        return Some(format!("ephemeral file '{rel}' must remain gitignored"));
    }
    let base = Path::new(&rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&rel);
    let low = base.to_ascii_lowercase();

    if matches!(
        low.as_str(),
        ".env" | "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa"
    ) {
        return Some(format!("sensitive secret file '{rel}'"));
    }
    let is_example = low.contains(".example")
        || low.contains(".sample")
        || low.ends_with(".template")
        || low.ends_with(".dist");
    if low.starts_with(".env.") && !is_example {
        return Some(format!("secret env file '{rel}'"));
    }
    if (low.ends_with(".pem")
        || low.ends_with(".key")
        || low.ends_with(".p12")
        || low.ends_with(".pfx"))
        && !is_example
    {
        return Some(format!("private key file '{rel}'"));
    }
    None
}

fn scan_text_for_secrets(content: &str) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if line.contains("-----BEGIN PRIVATE KEY-----")
            || line.contains("-----BEGIN RSA PRIVATE KEY-----")
            || line.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
            || line.contains("-----BEGIN EC PRIVATE KEY-----")
        {
            hits.push((line_no, "private-key"));
            continue;
        }
        if has_token_with_prefix(line, "AKIA", 8, |b| {
            b.is_ascii_uppercase() || b.is_ascii_digit()
        }) && !line.contains("AKIAIOSFODNN7EXAMPLE")
        {
            hits.push((line_no, "aws-access-key"));
        }
        if has_token_with_prefix(line, "ghp_", 8, is_token_char)
            || has_token_with_prefix(line, "github_pat_", 8, is_token_char)
        {
            hits.push((line_no, "github-token"));
        }
        if has_token_with_prefix(line, "sk-proj-", 8, is_token_char) {
            hits.push((line_no, "openai-key"));
        }
        if has_token_with_prefix(line, "sk-ant-", 8, is_token_char) {
            hits.push((line_no, "anthropic-key"));
        }
    }
    hits
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn has_token_with_prefix<F: Fn(u8) -> bool>(
    line: &str,
    prefix: &str,
    min_tail: usize,
    valid_tail: F,
) -> bool {
    let bytes = line.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = line.get(start..).and_then(|s| s.find(prefix)) {
        let pos = start + rel;
        let before_ok = pos == 0 || !is_token_char(bytes[pos - 1]);
        let after_pos = pos + prefix.len();
        if before_ok {
            let tail_len = bytes
                .get(after_pos..)
                .map(|s| s.iter().take_while(|&&b| valid_tail(b)).count())
                .unwrap_or(0);
            if tail_len >= min_tail {
                return true;
            }
        }
        start = after_pos;
    }
    false
}

fn check_staged_files(target: &Path, violations: &mut Vec<GuardViolation>) -> usize {
    let Some(stdout) = run_git_stdout(
        target,
        &["diff", "--cached", "--name-only", "--diff-filter=ACMR"],
    ) else {
        return 0;
    };
    let mut scanned = 0usize;
    for raw_line in stdout.lines() {
        let rel = raw_line.trim().replace('\\', "/");
        if rel.is_empty() {
            continue;
        }
        scanned += 1;
        if let Some(reason) = is_blocked_secret_filename(&rel) {
            violations.push(GuardViolation {
                kind: "blocked-path".to_string(),
                file: rel.clone(),
                line: None,
                message: format!("Blocked staged file: {reason}"),
            });
        }
        let content_opt = run_git_stdout(target, &["show", &format!(":{rel}")])
            .or_else(|| fs::read_to_string(target.join(&rel)).ok());
        if let Some(content) = content_opt
            && !content.as_bytes().iter().take(8192).any(|&b| b == 0)
        {
            for (line_no, kind) in scan_text_for_secrets(&content) {
                violations.push(GuardViolation {
                    kind: format!("secret:{kind}"),
                    file: rel.clone(),
                    line: Some(line_no),
                    message: format!("Hardcoded secret ({kind}) in staged {rel}:{line_no}"),
                });
            }
        }
    }
    scanned
}

fn check_scan_paths(
    target: &Path,
    scan_paths: &[String],
    violations: &mut Vec<GuardViolation>,
) -> usize {
    let mut files_to_scan = Vec::new();
    for raw in scan_paths {
        let Some(confined) = resolve_within_target(target, raw) else {
            violations.push(GuardViolation {
                kind: "path-outside-target".to_string(),
                file: raw.clone(),
                line: None,
                message: format!("Scan path escapes target directory: {raw}"),
            });
            continue;
        };
        if confined.is_dir() {
            collect_files_for_guard(&confined, &mut files_to_scan);
        } else if confined.is_file() {
            files_to_scan.push(confined);
        }
    }

    let canon_target = target
        .canonicalize()
        .unwrap_or_else(|_| target.to_path_buf());
    let mut scanned = 0usize;
    for path in files_to_scan {
        scanned += 1;
        let canon_p = path.canonicalize().unwrap_or_else(|_| path.clone());
        let rel = canon_p
            .strip_prefix(&canon_target)
            .or_else(|_| path.strip_prefix(target))
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        if let Some(reason) = is_blocked_secret_filename(&rel) {
            violations.push(GuardViolation {
                kind: "blocked-path".to_string(),
                file: rel.clone(),
                line: None,
                message: format!("Blocked file: {reason}"),
            });
        }
        if let Ok(bytes) = fs::read(&path)
            && !bytes.iter().take(8192).any(|&b| b == 0)
        {
            let text = String::from_utf8_lossy(&bytes);
            for (line_no, kind) in scan_text_for_secrets(&text) {
                violations.push(GuardViolation {
                    kind: format!("secret:{kind}"),
                    file: rel.clone(),
                    line: Some(line_no),
                    message: format!("Hardcoded secret ({kind}) in {rel}:{line_no}"),
                });
            }
        }
    }
    scanned
}

fn collect_files_for_guard(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if matches!(name.as_str(), ".git" | "target" | "node_modules" | ".venv") {
                continue;
            }
            collect_files_for_guard(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

// ============================================================================
// 3. `interlinked pr-check` — Non-Lockfile LOC & Scope-Isolation Gate
// ============================================================================

pub(crate) struct PrCheckOptions {
    pub(crate) base: Option<String>,
    pub(crate) max_loc: usize,
    pub(crate) strict: bool,
    pub(crate) as_json: bool,
}

pub(crate) fn run_pr_check_cmd(target: &Path, opts: &PrCheckOptions) -> i32 {
    let max_loc = opts.max_loc.max(1);
    if !is_git_worktree(target) {
        return emit_pr_blocked(
            target,
            opts.base.as_deref(),
            max_loc,
            &format!("Not a git repository: {}", target.display()),
            opts.as_json,
        );
    }

    let eff_base = match resolve_git_base(target, opts.base.as_deref()) {
        Ok(b) => b,
        Err(msg) => {
            return emit_pr_blocked(target, opts.base.as_deref(), max_loc, &msg, opts.as_json);
        }
    };

    let mut file_stats: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    if let Some(ref base_ref) = eff_base {
        merge_numstat_output(
            &mut file_stats,
            run_git_stdout(target, &["diff", "--numstat", base_ref]).as_deref(),
        );
    } else {
        merge_numstat_output(
            &mut file_stats,
            run_git_stdout(target, &["diff", "--cached", "--numstat"]).as_deref(),
        );
        merge_numstat_output(
            &mut file_stats,
            run_git_stdout(target, &["diff", "--numstat"]).as_deref(),
        );
    }

    let mut insertions = 0usize;
    let mut deletions = 0usize;
    let mut total_loc = 0usize;
    let mut lockfiles_excluded = Vec::new();
    let mut changed_files = Vec::new();

    for (rel, &(adds, dels)) in &file_stats {
        changed_files.push(rel.clone());
        let loc = adds + dels;
        total_loc += loc;
        if is_lockfile_path(rel) {
            lockfiles_excluded.push(rel.clone());
            continue;
        }
        insertions += adds;
        deletions += dels;
    }

    let logic_loc = insertions + deletions;
    let mut scope_warnings: Vec<JsonValue> = Vec::new();

    let gov_edits: Vec<String> = changed_files
        .iter()
        .filter(|f| is_agents_governance_path(f))
        .cloned()
        .collect();
    let app_edits: Vec<String> = changed_files
        .iter()
        .filter(|f| !is_governance_companion_path(f))
        .cloned()
        .collect();
    if !gov_edits.is_empty() && !app_edits.is_empty() {
        let mut w = BTreeMap::new();
        w.insert(
            "kind".to_string(),
            JsonValue::Str("mixed-governance-edit".to_string()),
        );
        w.insert(
            "files".to_string(),
            JsonValue::Array(gov_edits.iter().cloned().map(JsonValue::Str).collect()),
        );
        w.insert(
            "message".to_string(),
            JsonValue::Str(format!(
                "AGENTS.md/.agents/ edits ({}) mixed with application source changes ({}); split into dedicated PRs.",
                gov_edits.join(", "),
                app_edits.first().map(String::as_str).unwrap_or("")
            )),
        );
        scope_warnings.push(JsonValue::Object(w));
    }

    let ci_edits: Vec<String> = changed_files
        .iter()
        .filter(|f| f.starts_with(".github/workflows/"))
        .cloned()
        .collect();
    let non_ci_edits: Vec<String> = changed_files
        .iter()
        .filter(|f| !f.starts_with(".github/"))
        .cloned()
        .collect();
    if !ci_edits.is_empty() && !non_ci_edits.is_empty() {
        let mut w = BTreeMap::new();
        w.insert(
            "kind".to_string(),
            JsonValue::Str("mixed-ci-workflow".to_string()),
        );
        w.insert(
            "files".to_string(),
            JsonValue::Array(ci_edits.iter().cloned().map(JsonValue::Str).collect()),
        );
        w.insert(
            "message".to_string(),
            JsonValue::Str(format!(
                "CI workflow edits ({}) mixed with non-CI source changes.",
                ci_edits.join(", ")
            )),
        );
        scope_warnings.push(JsonValue::Object(w));
    }

    if logic_loc > max_loc {
        let mut w = BTreeMap::new();
        w.insert(
            "kind".to_string(),
            JsonValue::Str("oversized-pr".to_string()),
        );
        w.insert(
            "files".to_string(),
            JsonValue::Array(
                changed_files
                    .iter()
                    .take(5)
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        w.insert(
            "message".to_string(),
            JsonValue::Str(format!(
                "Non-lockfile LOC changed ({logic_loc}) exceeds --max-loc {max_loc}."
            )),
        );
        scope_warnings.push(JsonValue::Object(w));
    }

    let status = if scope_warnings.is_empty() {
        "Ready-For-Draft-PR"
    } else {
        "Needs-Split"
    };
    let ok = if opts.strict {
        status == "Ready-For-Draft-PR"
    } else {
        true
    };

    if opts.as_json {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(ok));
        root.insert(
            "target".to_string(),
            JsonValue::Str(target.to_string_lossy().replace('\\', "/")),
        );
        root.insert(
            "base".to_string(),
            match &eff_base {
                Some(b) => JsonValue::Str(b.clone()),
                None => JsonValue::Null,
            },
        );
        root.insert("status".to_string(), JsonValue::Str(status.to_string()));
        root.insert(
            "maxLoc".to_string(),
            JsonValue::Int(i64::try_from(max_loc).unwrap_or(400)),
        );
        root.insert(
            "filesChanged".to_string(),
            JsonValue::Int(i64::try_from(changed_files.len()).unwrap_or(0)),
        );
        root.insert(
            "insertions".to_string(),
            JsonValue::Int(i64::try_from(insertions).unwrap_or(0)),
        );
        root.insert(
            "deletions".to_string(),
            JsonValue::Int(i64::try_from(deletions).unwrap_or(0)),
        );
        root.insert(
            "logicLocChanged".to_string(),
            JsonValue::Int(i64::try_from(logic_loc).unwrap_or(0)),
        );
        root.insert(
            "totalLocChanged".to_string(),
            JsonValue::Int(i64::try_from(total_loc).unwrap_or(0)),
        );
        root.insert(
            "lockfilesExcluded".to_string(),
            JsonValue::Array(lockfiles_excluded.into_iter().map(JsonValue::Str).collect()),
        );
        root.insert(
            "changedFiles".to_string(),
            JsonValue::Array(changed_files.into_iter().map(JsonValue::Str).collect()),
        );
        root.insert(
            "scopeWarnings".to_string(),
            JsonValue::Array(scope_warnings),
        );
        println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
    } else {
        println!(
            "interlinked pr-check: status={status} | base={} | files={} | logicLOC={logic_loc}/{max_loc} (+{insertions}/-{deletions})",
            eff_base.as_deref().unwrap_or("unborn"),
            changed_files.len()
        );
        for sw in &scope_warnings {
            if let Some(msg) = sw.get("message").and_then(JsonValue::as_str) {
                println!("  [SCOPE] {msg}");
            }
        }
    }

    if ok { 0 } else { 1 }
}

fn emit_pr_blocked(
    target: &Path,
    base: Option<&str>,
    max_loc: usize,
    error: &str,
    as_json: bool,
) -> i32 {
    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(false));
        m.insert(
            "target".to_string(),
            JsonValue::Str(target.to_string_lossy().replace('\\', "/")),
        );
        m.insert(
            "base".to_string(),
            match base {
                Some(b) => JsonValue::Str(b.to_string()),
                None => JsonValue::Null,
            },
        );
        m.insert("status".to_string(), JsonValue::Str("Blocked".to_string()));
        m.insert(
            "maxLoc".to_string(),
            JsonValue::Int(i64::try_from(max_loc).unwrap_or(400)),
        );
        m.insert("error".to_string(), JsonValue::Str(error.to_string()));
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        eprintln!("interlinked pr-check: status=Blocked | {error}");
    }
    1
}

fn resolve_git_base(target: &Path, explicit: Option<&str>) -> Result<Option<String>, String> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let probe = raw
            .split("..")
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("HEAD");
        if run_git_ok(
            target,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{probe}^{{commit}}"),
            ],
        ) {
            return Ok(Some(raw.to_string()));
        }
        return Err(format!("Unknown or invalid git base ref: '{raw}'"));
    }
    if run_git_ok(
        target,
        &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
    ) {
        return Ok(Some("HEAD".to_string()));
    }
    Ok(None)
}

fn merge_numstat_output(stats: &mut BTreeMap<String, (usize, usize)>, stdout: Option<&str>) {
    let Some(text) = stdout else {
        return;
    };
    for line in text.lines() {
        let mut parts = line.splitn(3, '\t');
        let Some(add_s) = parts.next() else { continue };
        let Some(del_s) = parts.next() else { continue };
        let Some(path_s) = parts.next() else { continue };
        let adds = add_s.parse::<usize>().unwrap_or(0);
        let dels = del_s.parse::<usize>().unwrap_or(0);
        let clean_path = normalize_numstat_path(path_s);
        if clean_path.is_empty() {
            continue;
        }
        let entry = stats.entry(clean_path).or_insert((0, 0));
        entry.0 += adds;
        entry.1 += dels;
    }
}

fn normalize_numstat_path(raw: &str) -> String {
    let p = raw.trim().replace('\\', "/");
    if let Some((_, right)) = p.split_once(" => ") {
        return right.trim_matches(|c| c == '{' || c == '}').to_string();
    }
    p
}

fn is_lockfile_path(rel_posix: &str) -> bool {
    let base = Path::new(rel_posix)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel_posix)
        .to_ascii_lowercase();
    base.ends_with(".lock")
        || rel_posix == ".agents/interlinked.lock.json"
        || matches!(
            base.as_str(),
            "cargo.lock"
                | "package-lock.json"
                | "pnpm-lock.yaml"
                | "yarn.lock"
                | "bun.lock"
                | "bun.lockb"
                | "poetry.lock"
                | "uv.lock"
                | "go.sum"
        )
}

fn is_agents_governance_path(rel_posix: &str) -> bool {
    rel_posix == "AGENTS.md"
        || rel_posix.ends_with("/AGENTS.md")
        || rel_posix.starts_with(".agents/")
}

fn is_governance_companion_path(rel_posix: &str) -> bool {
    is_agents_governance_path(rel_posix)
        || matches!(
            rel_posix,
            "CLAUDE.md"
                | "GEMINI.md"
                | "CONVENTIONS.md"
                | ".clinerules"
                | ".windsurfrules"
                | ".roorules"
                | ".continuerules"
                | ".junie/guidelines.md"
                | ".github/copilot-instructions.md"
                | ".gitignore"
                | ".cursorignore"
                | ".mcp.json"
        )
        || rel_posix.starts_with("docs/")
        || rel_posix.starts_with(".claude/")
        || rel_posix.starts_with(".cursor/")
        || rel_posix.starts_with(".gemini/")
        || rel_posix.starts_with(".codex/")
        || rel_posix.starts_with(".windsurf/")
}

// ============================================================================
// 4. `interlinked fragment` — Conflict-Free Markdown Fragment Manager
// ============================================================================

const FRAGMENT_MARKER: &str = "<!-- interlinked:fragments -->";
const VALID_FRAGMENT_KINDS: &[&str] = &[
    "breaking",
    "security",
    "added",
    "changed",
    "fixed",
    "removed",
    "note",
    "decision",
    "tombstone",
];

pub(crate) enum FragmentAction {
    New {
        title: String,
        kind: String,
        id: Option<String>,
        body: Option<String>,
    },
    List,
    Preview {
        heading: Option<String>,
    },
    Rollup {
        into: String,
        heading: Option<String>,
        keep: bool,
        dry_run: bool,
    },
}

#[derive(Debug, Clone)]
struct ParsedFragment {
    id: String,
    filename: String,
    rel_path: String,
    kind: String,
    created: String,
    title: String,
    body: String,
}

impl ParsedFragment {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), JsonValue::Str(self.id.clone()));
        m.insert(
            "filename".to_string(),
            JsonValue::Str(self.filename.clone()),
        );
        m.insert("path".to_string(), JsonValue::Str(self.rel_path.clone()));
        m.insert("kind".to_string(), JsonValue::Str(self.kind.clone()));
        m.insert("created".to_string(), JsonValue::Str(self.created.clone()));
        m.insert("title".to_string(), JsonValue::Str(self.title.clone()));
        m.insert("body".to_string(), JsonValue::Str(self.body.clone()));
        JsonValue::Object(m)
    }
}

pub(crate) fn run_fragment_cmd(
    target: &Path,
    dir_rel: &str,
    action: &FragmentAction,
    as_json: bool,
) -> i32 {
    let Some(frag_dir) = resolve_within_target(target, dir_rel) else {
        return emit_frag_err(
            &format!("Invalid fragment directory (path traversal rejected): '{dir_rel}'"),
            as_json,
        );
    };

    match action {
        FragmentAction::New {
            title,
            kind,
            id,
            body,
        } => fragment_new(
            target,
            &frag_dir,
            title,
            kind,
            id.as_deref(),
            body.as_deref(),
            as_json,
        ),
        FragmentAction::List => fragment_list(target, &frag_dir, dir_rel, as_json),
        FragmentAction::Preview { heading } => {
            fragment_preview(target, &frag_dir, dir_rel, heading.as_deref(), as_json)
        }
        FragmentAction::Rollup {
            into,
            heading,
            keep,
            dry_run,
        } => fragment_rollup(
            target,
            &frag_dir,
            into,
            heading.as_deref(),
            *keep,
            *dry_run,
            as_json,
        ),
    }
}

fn emit_frag_err(msg: &str, as_json: bool) -> i32 {
    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(false));
        m.insert("error".to_string(), JsonValue::Str(msg.to_string()));
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        eprintln!("error: {msg}");
    }
    1
}

fn fragment_new(
    target: &Path,
    frag_dir: &Path,
    raw_title: &str,
    raw_kind: &str,
    raw_id: Option<&str>,
    raw_body: Option<&str>,
    as_json: bool,
) -> i32 {
    let clean_title = raw_title
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if clean_title.is_empty() {
        return emit_frag_err("Fragment --title must be non-empty", as_json);
    }

    let kind = raw_kind.trim().to_ascii_lowercase();
    if !VALID_FRAGMENT_KINDS.contains(&kind.as_str()) {
        return emit_frag_err(
            &format!(
                "Invalid fragment --kind '{kind}' (expected one of {})",
                VALID_FRAGMENT_KINDS.join(", ")
            ),
            as_json,
        );
    }

    let created_iso = utc_now_iso();
    let utc_compact = created_iso.replace(['-', ':'], "");

    let frag_id = match raw_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => {
            let stripped = explicit.strip_suffix(".md").unwrap_or(explicit);
            if !is_valid_fragment_id(stripped) || stripped.eq_ignore_ascii_case("readme") {
                return emit_frag_err(
                    &format!(
                        "Invalid fragment --id '{explicit}' (must match [A-Za-z0-9][A-Za-z0-9_-]*)"
                    ),
                    as_json,
                );
            }
            if frag_dir.join(format!("{stripped}.md")).exists() {
                return emit_frag_err(&format!("Fragment '{stripped}.md' already exists"), as_json);
            }
            stripped.to_string()
        }
        None => {
            let slug = slugify_title(&clean_title);
            let base = format!("{utc_compact}_{slug}");
            let mut cand = base.clone();
            let mut suffix = 2usize;
            while frag_dir.join(format!("{cand}.md")).exists() {
                cand = format!("{base}-{suffix}");
                suffix += 1;
            }
            cand
        }
    };

    let filename = format!("{frag_id}.md");
    let dest = frag_dir.join(&filename);
    let escaped_title = clean_title.replace('\\', "\\\\").replace('"', "\\\"");
    let mut doc = format!(
        "---\nid: {frag_id}\nkind: {kind}\ncreated: {created_iso}\ntitle: \"{escaped_title}\"\n---\n\n- **[{kind}] {clean_title}**\n"
    );

    let body_clean = raw_body
        .map(|b| b.replace("\r\n", "\n").replace('\r', "\n"))
        .map(|b| b.trim().to_string())
        .unwrap_or_default();
    if !body_clean.is_empty() {
        doc.push('\n');
        for ln in body_clean.lines() {
            if ln.trim().is_empty() {
                doc.push('\n');
            } else {
                doc.push_str("  ");
                doc.push_str(ln);
                doc.push('\n');
            }
        }
    }

    if let Err(err) = atomic_write_lf(&dest, &doc) {
        return emit_frag_err(&err.to_string(), as_json);
    }

    let rel_path = dest
        .strip_prefix(target)
        .unwrap_or(&dest)
        .to_string_lossy()
        .replace('\\', "/");
    let parsed = ParsedFragment {
        id: frag_id,
        filename,
        rel_path: rel_path.clone(),
        kind,
        created: created_iso,
        title: clean_title,
        body: body_clean,
    };

    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("action".to_string(), JsonValue::Str("new".to_string()));
        m.insert("fragment".to_string(), parsed.to_json());
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        println!("WRITE: {rel_path}");
    }
    0
}

fn fragment_list(target: &Path, frag_dir: &Path, dir_rel: &str, as_json: bool) -> i32 {
    let items = load_fragments(target, frag_dir);
    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("action".to_string(), JsonValue::Str("list".to_string()));
        m.insert(
            "dir".to_string(),
            JsonValue::Str(dir_rel.replace('\\', "/")),
        );
        m.insert(
            "count".to_string(),
            JsonValue::Int(i64::try_from(items.len()).unwrap_or(0)),
        );
        m.insert(
            "fragments".to_string(),
            JsonValue::Array(items.iter().map(ParsedFragment::to_json).collect()),
        );
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else if items.is_empty() {
        println!("(no pending fragments)");
    } else {
        for it in &items {
            println!("[{}] {}: {}", it.kind, it.filename, it.title);
        }
    }
    0
}

fn fragment_preview(
    target: &Path,
    frag_dir: &Path,
    dir_rel: &str,
    heading: Option<&str>,
    as_json: bool,
) -> i32 {
    let items = load_fragments(target, frag_dir);
    let today = utc_now_iso().get(..10).unwrap_or("unreleased").to_string();
    let eff_heading = heading
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("## Unreleased ({today})"));
    let section = if items.is_empty() {
        String::new()
    } else {
        render_fragments_section(&items, &eff_heading)
    };

    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("action".to_string(), JsonValue::Str("preview".to_string()));
        m.insert(
            "dir".to_string(),
            JsonValue::Str(dir_rel.replace('\\', "/")),
        );
        m.insert("heading".to_string(), JsonValue::Str(eff_heading));
        m.insert(
            "count".to_string(),
            JsonValue::Int(i64::try_from(items.len()).unwrap_or(0)),
        );
        m.insert("section".to_string(), JsonValue::Str(section));
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else if section.is_empty() {
        println!("(no pending fragments)");
    } else {
        println!("{section}");
    }
    0
}

fn fragment_rollup(
    target: &Path,
    frag_dir: &Path,
    into_raw: &str,
    heading: Option<&str>,
    keep: bool,
    dry_run: bool,
    as_json: bool,
) -> i32 {
    let Some(into_path) = resolve_within_target(target, into_raw) else {
        return emit_frag_err(
            &format!("Invalid --into path (path traversal rejected): '{into_raw}'"),
            as_json,
        );
    };
    let into_rel = into_path
        .strip_prefix(target)
        .unwrap_or(&into_path)
        .to_string_lossy()
        .replace('\\', "/");

    let files = list_fragment_files(frag_dir);
    let today = utc_now_iso().get(..10).unwrap_or("unreleased").to_string();
    let eff_heading = heading
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("## Unreleased ({today})"));

    if files.is_empty() {
        if as_json {
            let mut m = BTreeMap::new();
            m.insert("ok".to_string(), JsonValue::Bool(true));
            m.insert("action".to_string(), JsonValue::Str("rollup".to_string()));
            m.insert("into".to_string(), JsonValue::Str(into_rel));
            m.insert("heading".to_string(), JsonValue::Str(eff_heading));
            m.insert("rolledUp".to_string(), JsonValue::Int(0));
            m.insert("deleted".to_string(), JsonValue::Array(Vec::new()));
            m.insert("kept".to_string(), JsonValue::Bool(keep));
            m.insert("dryRun".to_string(), JsonValue::Bool(dry_run));
            m.insert("section".to_string(), JsonValue::Str(String::new()));
            println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
        } else {
            println!("interlinked fragment rollup: 0 pending fragments");
        }
        return 0;
    }

    let items: Vec<ParsedFragment> = files
        .iter()
        .map(|fp| parse_fragment_file(fp, target))
        .collect();
    let section = render_fragments_section(&items, &eff_heading);

    let updated_doc = if into_path.is_file() {
        let existing = fs::read_to_string(&into_path)
            .unwrap_or_default()
            .replace("\r\n", "\n")
            .replace('\r', "\n");
        if let Some(mpos) = existing.find(FRAGMENT_MARKER) {
            let after_marker = mpos + FRAGMENT_MARKER.len();
            let eol = existing
                .get(after_marker..)
                .and_then(|s| s.find('\n').map(|off| after_marker + off));
            match eol {
                Some(line_end) => {
                    let prefix = existing.get(..line_end).unwrap_or("");
                    let suffix = existing
                        .get(line_end + 1..)
                        .unwrap_or("")
                        .trim_start_matches('\n');
                    if suffix.trim().is_empty() {
                        format!("{prefix}\n\n{section}\n")
                    } else {
                        format!("{prefix}\n\n{section}\n\n{}\n", suffix.trim_end())
                    }
                }
                None => format!("{existing}\n\n{section}\n"),
            }
        } else {
            let base = existing.trim_end();
            if base.is_empty() {
                format!("{section}\n")
            } else {
                format!("{base}\n\n{section}\n")
            }
        }
    } else {
        format!("{section}\n")
    };

    if !dry_run && let Err(err) = atomic_write_lf(&into_path, &updated_doc) {
        return emit_frag_err(&err.to_string(), as_json);
    }

    let mut deleted = Vec::new();
    if !keep {
        for fp in &files {
            let rel = fp
                .strip_prefix(target)
                .unwrap_or(fp)
                .to_string_lossy()
                .replace('\\', "/");
            deleted.push(rel);
            if !dry_run {
                let _ = fs::remove_file(fp);
            }
        }
    }

    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("action".to_string(), JsonValue::Str("rollup".to_string()));
        m.insert("into".to_string(), JsonValue::Str(into_rel));
        m.insert("heading".to_string(), JsonValue::Str(eff_heading));
        m.insert(
            "rolledUp".to_string(),
            JsonValue::Int(i64::try_from(items.len()).unwrap_or(0)),
        );
        m.insert(
            "fragments".to_string(),
            JsonValue::Array(
                items
                    .iter()
                    .map(|it| JsonValue::Str(it.rel_path.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "deleted".to_string(),
            JsonValue::Array(deleted.into_iter().map(JsonValue::Str).collect()),
        );
        m.insert("kept".to_string(), JsonValue::Bool(keep));
        m.insert("dryRun".to_string(), JsonValue::Bool(dry_run));
        m.insert("section".to_string(), JsonValue::Str(section));
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        let verb = if dry_run { "WOULD ROLLUP" } else { "ROLLUP" };
        println!("{verb}: {} fragment(s) -> {into_rel}", items.len());
    }
    0
}

fn is_valid_fragment_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && bytes.len() <= 120
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

fn slugify_title(title: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "fragment".to_string()
    } else {
        trimmed.to_string()
    }
}

fn list_fragment_files(frag_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(frag_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("md"))
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.eq_ignore_ascii_case("readme.md"))
        })
        .collect();
    files.sort();
    files
}

fn load_fragments(target: &Path, frag_dir: &Path) -> Vec<ParsedFragment> {
    list_fragment_files(frag_dir)
        .iter()
        .map(|fp| parse_fragment_file(fp, target))
        .collect()
}

fn parse_fragment_file(fpath: &Path, target: &Path) -> ParsedFragment {
    let raw = fs::read_to_string(fpath)
        .unwrap_or_default()
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let fm = parse_frontmatter(&raw).unwrap_or_default();
    let stem = fpath
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("fragment");
    let frag_id = fm
        .get("id")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(stem)
        .to_string();
    let kind = fm
        .get("kind")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "changed".to_string());
    let created = fm.get("created").cloned().unwrap_or_default();
    let mut title = fm
        .get("title")
        .map(|s| s.replace("\\\"", "\""))
        .unwrap_or_default();

    let lines: Vec<&str> = raw.lines().collect();
    if lines.len() >= 3 && lines.first().copied() == Some("---") {
        for (idx, ln) in lines.iter().enumerate().skip(1) {
            if ln.trim() == "---" {
                let joined_rest = lines.get(idx + 1..).unwrap_or(&[]).join("\n");
                return finalize_parsed_fragment(
                    fpath,
                    target,
                    frag_id,
                    kind,
                    created,
                    &mut title,
                    joined_rest.trim(),
                );
            }
        }
    }
    finalize_parsed_fragment(
        fpath,
        target,
        frag_id,
        kind,
        created,
        &mut title,
        raw.trim(),
    )
}

fn finalize_parsed_fragment(
    fpath: &Path,
    target: &Path,
    id: String,
    kind: String,
    created: String,
    title: &mut String,
    trimmed_body: &str,
) -> ParsedFragment {
    let mut extra_body = String::new();
    if !trimmed_body.is_empty() {
        let blines: Vec<&str> = trimmed_body.lines().collect();
        let first = blines.first().copied().unwrap_or("").trim();
        if title.is_empty() {
            *title = first.trim_start_matches(['-', '*', ' ']).trim().to_string();
            extra_body = blines
                .get(1..)
                .unwrap_or(&[])
                .iter()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join("\n");
        } else if first.starts_with("- **[") {
            let dedented: Vec<&str> = blines
                .get(1..)
                .unwrap_or(&[])
                .iter()
                .map(|l| l.strip_prefix("  ").unwrap_or(l))
                .collect();
            extra_body = dedented.join("\n").trim().to_string();
        } else {
            extra_body = trimmed_body.to_string();
        }
    }

    let filename = fpath
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let rel_path = fpath
        .strip_prefix(target)
        .unwrap_or(fpath)
        .to_string_lossy()
        .replace('\\', "/");

    ParsedFragment {
        id,
        filename,
        rel_path,
        kind,
        created,
        title: title.clone(),
        body: extra_body,
    }
}

fn render_fragments_section(fragments: &[ParsedFragment], heading: &str) -> String {
    let hdr = if heading.trim_start().starts_with('#') {
        heading.trim().to_string()
    } else {
        format!("## {}", heading.trim())
    };
    let mut by_kind: BTreeMap<String, Vec<&ParsedFragment>> = BTreeMap::new();
    for f in fragments {
        by_kind.entry(f.kind.clone()).or_default().push(f);
    }

    let mut ordered_kinds: Vec<String> = VALID_FRAGMENT_KINDS
        .iter()
        .filter(|&&k| by_kind.contains_key(k))
        .map(|&k| k.to_string())
        .collect();
    for k in by_kind.keys() {
        if !ordered_kinds.contains(k) {
            ordered_kinds.push(k.clone());
        }
    }

    let mut lines = vec![hdr];
    for kind in ordered_kinds {
        lines.push(String::new());
        lines.push(format!("### {}", capitalize_ascii(&kind)));
        if let Some(group) = by_kind.get(&kind) {
            for frag in group {
                lines.push(format!("- **[{}] {}**", frag.kind, frag.title));
                if !frag.body.is_empty() {
                    for bln in frag.body.lines() {
                        if bln.trim().is_empty() {
                            lines.push(String::new());
                        } else {
                            lines.push(format!("  {bln}"));
                        }
                    }
                }
            }
        }
    }
    lines.join("\n").trim_end().to_string()
}

fn capitalize_ascii(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

// ============================================================================
// 5. `interlinked orchestrate` — Disjoint Shard Planner & Fan-In Gate
// ============================================================================

pub(crate) enum OrchestrateAction {
    Plan {
        goal: String,
        files: Vec<String>,
        workers: usize,
        write_tasks: bool,
    },
    Status,
    Verify,
}

pub(crate) fn run_orchestrate_cmd(target: &Path, action: &OrchestrateAction, as_json: bool) -> i32 {
    match action {
        OrchestrateAction::Plan {
            goal,
            files,
            workers,
            write_tasks,
        } => orchestrate_plan(target, goal, files, *workers, *write_tasks, as_json),
        OrchestrateAction::Status => orchestrate_status(target, as_json),
        OrchestrateAction::Verify => orchestrate_verify(target, as_json),
    }
}

fn orchestrate_plan(
    target: &Path,
    goal: &str,
    explicit_files: &[String],
    workers: usize,
    write_tasks: bool,
    as_json: bool,
) -> i32 {
    let clean_goal = goal
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if clean_goal.is_empty() {
        return emit_frag_err("orchestrate plan requires non-empty --goal <goal>", as_json);
    }
    if !(1..=8).contains(&workers) {
        return emit_frag_err(
            &format!("--workers must be between 1 and 8 (got {workers})"),
            as_json,
        );
    }

    let units = collect_partition_units(target, explicit_files);
    let shards = partition_into_disjoint_shards(&units, workers);

    let mut shards_json = Vec::new();
    let mut worker_briefs = Vec::new();
    let mut worker_task_ids = Vec::new();

    for (idx, globs) in shards.iter().enumerate() {
        let wid = format!("worker-{}", idx + 1);
        let tid = format!("O-W{}", idx + 1);
        worker_task_ids.push((tid.clone(), wid.clone(), globs.clone()));

        let sibling_globs: Vec<String> = shards
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != idx)
            .flat_map(|(_, gs)| gs.iter().cloned())
            .collect();
        let forbidden = if sibling_globs.is_empty() {
            "`AGENTS.md`, `.agents/**`".to_string()
        } else {
            format!(
                "`AGENTS.md`, `.agents/**`, {}",
                sibling_globs
                    .iter()
                    .map(|g| format!("`{g}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        let lease_fmt = globs
            .iter()
            .map(|g| format!("`{g}`"))
            .collect::<Vec<_>>()
            .join(", ");

        let brief = format!(
            "# Worker Brief: {wid} ({tid})\n\n\
             ### Goal-Ancestry Envelope\n\
             - **Root Goal:** {clean_goal}\n\
             - **Parent Task ID:** `{tid}`\n\
             - **Exclusive File Lease:** {lease_fmt}\n\
             - **Forbidden Paths:** {forbidden}\n\n\
             ### Execution & Verification Oracle\n\
             1. Claim lease: `interlinked tasks claim --id {tid} --owner {wid} --target .`\n\
             2. Edit strictly inside `{lease_fmt}` and run verification via `interlinked run --target . -- <test_cmd>`.\n\
             3. Complete lease: `interlinked tasks done --id {tid} --target .`\n"
        );

        let mut shard_obj = BTreeMap::new();
        shard_obj.insert("workerId".to_string(), JsonValue::Str(wid));
        shard_obj.insert("taskId".to_string(), JsonValue::Str(tid));
        shard_obj.insert(
            "files".to_string(),
            JsonValue::Array(globs.iter().cloned().map(JsonValue::Str).collect()),
        );
        shards_json.push(JsonValue::Object(shard_obj.clone()));

        shard_obj.insert("brief".to_string(), JsonValue::Str(brief));
        worker_briefs.push(JsonValue::Object(shard_obj));
    }

    let mut seeded_ids = Vec::new();
    if write_tasks {
        let mut tasks = load_tasks(target).unwrap_or_default();
        tasks.retain(|t| t.id != "O-VERIFY" && !t.id.starts_with("O-W"));

        let mut dep_ids = Vec::new();
        for (tid, wid, globs) in &worker_task_ids {
            dep_ids.push(tid.clone());
            seeded_ids.push(tid.clone());
            tasks.push(TaskItem {
                id: tid.clone(),
                title: format!("Wave 1 ({wid}): {clean_goal}"),
                status: "pending".to_string(),
                owner: None,
                owner_pid: None,
                files: globs.clone(),
                depends_on: Vec::new(),
                stale_lease: false,
            });
        }
        seeded_ids.push("O-VERIFY".to_string());
        tasks.push(TaskItem {
            id: "O-VERIFY".to_string(),
            title: format!("Wave 2 (Gatekeeper Verifier): {clean_goal}"),
            status: "pending".to_string(),
            owner: None,
            owner_pid: None,
            files: Vec::new(),
            depends_on: dep_ids,
            stale_lease: false,
        });

        if let Err(err) = persist_tasks_file(target, &tasks) {
            return emit_frag_err(&err.to_string(), as_json);
        }
    }

    if as_json {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(true));
        root.insert(
            "target".to_string(),
            JsonValue::Str(target.to_string_lossy().replace('\\', "/")),
        );
        root.insert("goal".to_string(), JsonValue::Str(clean_goal));
        root.insert(
            "workerCount".to_string(),
            JsonValue::Int(i64::try_from(shards_json.len()).unwrap_or(0)),
        );
        root.insert("shards".to_string(), JsonValue::Array(shards_json));
        root.insert("workerBriefs".to_string(), JsonValue::Array(worker_briefs));
        root.insert("tasksWritten".to_string(), JsonValue::Bool(write_tasks));
        root.insert(
            "seededTaskIds".to_string(),
            JsonValue::Array(seeded_ids.into_iter().map(JsonValue::Str).collect()),
        );
        println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
    } else {
        println!(
            "interlinked orchestrate plan: workers={} | tasksWritten={write_tasks}",
            shards.len()
        );
        for (idx, globs) in shards.iter().enumerate() {
            println!(
                "  [SHARD] worker-{} (O-W{}): {}",
                idx + 1,
                idx + 1,
                globs.join(", ")
            );
        }
    }
    0
}

fn collect_partition_units(target: &Path, explicit_files: &[String]) -> Vec<String> {
    if !explicit_files.is_empty() {
        let mut buckets = BTreeSet::new();
        for raw in explicit_files {
            let clean = raw.trim().trim_start_matches("./").replace('\\', "/");
            if clean.is_empty() || is_governance_companion_path(&clean) {
                continue;
            }
            if target.join(&clean).is_dir() {
                buckets.insert(format!("{}/**", clean.trim_end_matches('/')));
            } else {
                buckets.insert(clean);
            }
        }
        if !buckets.is_empty() {
            return buckets.into_iter().collect();
        }
    }

    let mut top_dirs = Vec::new();
    if let Ok(entries) = fs::read_dir(target) {
        for entry in entries.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if !p.is_dir()
                || name.starts_with('.')
                || matches!(
                    name.as_str(),
                    "target"
                        | "node_modules"
                        | "dist"
                        | "build"
                        | "docs"
                        | "vendor"
                        | "__pycache__"
                )
            {
                continue;
            }
            if matches!(name.as_str(), "crates" | "packages" | "apps" | "services")
                && let Ok(subs) = fs::read_dir(&p)
            {
                let mut added_sub = false;
                for sub in subs.flatten() {
                    if sub.path().is_dir() {
                        let sub_name = sub.file_name().to_string_lossy().to_string();
                        if !sub_name.starts_with('.') {
                            top_dirs.push(format!("{name}/{sub_name}/**"));
                            added_sub = true;
                        }
                    }
                }
                if added_sub {
                    continue;
                }
            }
            top_dirs.push(format!("{name}/**"));
        }
    }
    top_dirs.sort();
    if top_dirs.is_empty() {
        vec!["src/**".to_string()]
    } else {
        top_dirs
    }
}

fn partition_into_disjoint_shards(units: &[String], workers: usize) -> Vec<Vec<String>> {
    // Group units sharing the same top-level module prefix first so globs never overlap.
    let mut bucket_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for u in units {
        let key = module_prefix_key(u);
        bucket_map.entry(key).or_default().push(u.clone());
    }
    let groups: Vec<Vec<String>> = bucket_map.into_values().collect();
    let shard_count = workers.min(groups.len()).max(1);
    let mut shards: Vec<Vec<String>> = (0..shard_count).map(|_| Vec::new()).collect();
    for (idx, group) in groups.into_iter().enumerate() {
        if let Some(slot) = shards.get_mut(idx % shard_count) {
            slot.extend(group);
        }
    }
    shards.retain(|s| !s.is_empty());
    shards
}

fn module_prefix_key(path_or_glob: &str) -> String {
    let clean = path_or_glob.trim_end_matches("/**").trim_end_matches('/');
    let parts: Vec<&str> = clean.split('/').collect();
    if parts.len() >= 2
        && matches!(
            parts[0],
            "crates" | "packages" | "apps" | "services" | "libs" | "modules"
        )
    {
        format!("{}/{}", parts[0], parts[1])
    } else {
        parts.first().copied().unwrap_or(clean).to_string()
    }
}

fn persist_tasks_file(repo_root: &Path, tasks: &[TaskItem]) -> Result<(), CoreError> {
    let mut root = BTreeMap::new();
    root.insert(
        "version".to_string(),
        JsonValue::Str(interlinked_core::VERSION.to_string()),
    );
    root.insert(
        "tasks".to_string(),
        JsonValue::Array(tasks.iter().map(TaskItem::to_json).collect()),
    );
    atomic_write_lf(
        &repo_root.join(TASKS_REL_PATH),
        &JsonValue::Object(root).to_pretty_string(),
    )
}

fn orchestrate_status(target: &Path, as_json: bool) -> i32 {
    let cfg_opt = RepoConfig::load_opt(target).ok().flatten();
    let tasks = match load_tasks(target) {
        Ok(t) => t,
        Err(err) => return emit_frag_err(&err.to_string(), as_json),
    };

    let total = tasks.len();
    let pending = tasks.iter().filter(|t| t.status == "pending").count();
    let in_progress = tasks.iter().filter(|t| t.status == "in_progress").count();
    let done = tasks.iter().filter(|t| t.status == "done").count();
    let stale = tasks.iter().filter(|t| t.stale_lease).count();

    let readiness = if total == 0 {
        "idle"
    } else if done == total {
        "complete"
    } else if in_progress > 0 {
        "in-progress"
    } else {
        "ready"
    };

    let mut counts = BTreeMap::new();
    counts.insert(
        "total".to_string(),
        JsonValue::Int(i64::try_from(total).unwrap_or(0)),
    );
    counts.insert(
        "pending".to_string(),
        JsonValue::Int(i64::try_from(pending).unwrap_or(0)),
    );
    counts.insert(
        "inProgress".to_string(),
        JsonValue::Int(i64::try_from(in_progress).unwrap_or(0)),
    );
    counts.insert(
        "done".to_string(),
        JsonValue::Int(i64::try_from(done).unwrap_or(0)),
    );
    counts.insert(
        "staleLeases".to_string(),
        JsonValue::Int(i64::try_from(stale).unwrap_or(0)),
    );

    if as_json {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(true));
        root.insert(
            "target".to_string(),
            JsonValue::Str(target.to_string_lossy().replace('\\', "/")),
        );
        root.insert("configured".to_string(), JsonValue::Bool(cfg_opt.is_some()));
        if let Some(cfg) = &cfg_opt {
            root.insert(
                "level".to_string(),
                JsonValue::Int(i64::from(cfg.level.as_u8())),
            );
        }
        root.insert(
            "readiness".to_string(),
            JsonValue::Str(readiness.to_string()),
        );
        root.insert("counts".to_string(), JsonValue::Object(counts));
        root.insert(
            "tasks".to_string(),
            JsonValue::Array(tasks.iter().map(TaskItem::to_json).collect()),
        );
        println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
    } else {
        println!(
            "interlinked orchestrate status: configured={} | readiness={readiness} | total={total} (pending={pending}, in_progress={in_progress}, done={done}, stale={stale})",
            cfg_opt.is_some()
        );
    }
    0
}

fn orchestrate_verify(target: &Path, as_json: bool) -> i32 {
    let verify_report = match RepoConfig::load_or_default(target) {
        Ok(cfg) => interlinked_mcp::verify::run_verify(target, &cfg),
        Err(err) => interlinked_mcp::verify::VerifyReport {
            ok: false,
            agents_lines: 0,
            errors: vec![format!("Malformed config (fail-closed): {err}")],
            warnings: Vec::new(),
            scanned_files: 0,
        },
    };

    let tasks = match load_tasks(target) {
        Ok(t) => t,
        Err(err) => return emit_frag_err(&err.to_string(), as_json),
    };

    let incomplete_leases: Vec<&TaskItem> = tasks
        .iter()
        .filter(|t| t.status == "in_progress" || (t.id.starts_with("O-W") && t.status != "done"))
        .collect();

    let ok = verify_report.ok && incomplete_leases.is_empty();
    let verdict = if ok {
        "VERIFIED_PASS"
    } else {
        "FAN_IN_BLOCKED"
    };

    if as_json {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(ok));
        root.insert("verdict".to_string(), JsonValue::Str(verdict.to_string()));
        root.insert(
            "incompleteLeases".to_string(),
            JsonValue::Array(incomplete_leases.iter().map(|t| t.to_json()).collect()),
        );
        root.insert("verify".to_string(), verify_report.to_json());
        println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
    } else {
        println!(
            "interlinked orchestrate verify: verdict={verdict} | verify_ok={} | incomplete_leases={}",
            verify_report.ok,
            incomplete_leases.len()
        );
        for t in &incomplete_leases {
            println!("  [INCOMPLETE] {} [{}] {}", t.id, t.status, t.title);
        }
        for err in &verify_report.errors {
            println!("  [VERIFY-ERR] {err}");
        }
    }

    if ok { 0 } else { 1 }
}

// ============================================================================
// Shared Git & Confined-Path Helpers
// ============================================================================

fn is_git_worktree(target: &Path) -> bool {
    run_git_ok(target, &["rev-parse", "--is-inside-work-tree"])
}

fn run_git_ok(target: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(target)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn run_git_stdout(target: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(target)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        None
    }
}

fn resolve_within_target(target: &Path, raw_rel: &str) -> Option<PathBuf> {
    let trimmed = raw_rel.trim();
    if trimmed.is_empty() {
        return None;
    }
    let rel_path = Path::new(trimmed);
    for comp in rel_path.components() {
        if matches!(comp, Component::ParentDir) {
            return None;
        }
    }
    if rel_path.is_absolute() {
        let base = target
            .canonicalize()
            .unwrap_or_else(|_| target.to_path_buf());
        let candidate = rel_path.canonicalize().ok()?;
        if candidate.starts_with(&base) {
            Some(candidate)
        } else {
            None
        }
    } else {
        interlinked_core::util::canonicalize_confined(target, rel_path).ok()
    }
}
