//! DEC Private Mode 2026 synchronized output TUI presenter and `interlinked agent` CLI surface.
//!
//! Eliminates terminal tear and full-screen clear flicker by wrapping minimal 1-based ANSI row
//! cursor updates (`\x1b[{row};1H\x1b[2K{line}`) inside DEC Mode 2026 synchronized output markers
//! (`\x1b[?2026h` ... `\x1b[?2026l`), returning an empty string when consecutive frames are equal.

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::config::RepoConfig;
use interlinked_core::json::JsonValue;
use interlinked_gates::{STATE_REL_PATH, SessionTypestate};
use interlinked_mcp::bridge::DEFAULT_UTF8_REPLAY_RING_BYTES;
use interlinked_mcp::tasks::{TaskItem, load_tasks};
use interlinked_sandbox::pty::{PtyAllocation, PtySize, open_pty_with_fallback};

use crate::commands::{fail_err, fail_usage, next_flag_val, resolve_target};

/// DEC Private Mode 2026 synchronized terminal output begin escape sequence.
pub const DEC_SYNC_BEGIN: &str = "\x1b[?2026h";

/// DEC Private Mode 2026 synchronized terminal output end escape sequence.
pub const DEC_SYNC_END: &str = "\x1b[?2026l";

/// Stateful line-diff TUI presenter emitting zero-flicker DEC Mode 2026 synchronized frames.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SynchronizedTuiPresenter {
    prev_lines: Vec<String>,
}

impl SynchronizedTuiPresenter {
    /// Creates an empty [`SynchronizedTuiPresenter`] with no prior rendered frame.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            prev_lines: Vec::new(),
        }
    }

    /// Returns the lines most recently committed by [`Self::render_diff_frame`].
    #[must_use]
    pub fn prev_lines(&self) -> &[String] {
        &self.prev_lines
    }

    /// Clears retained frame state so the next [`Self::render_diff_frame`] repaints all rows.
    pub fn reset(&mut self) {
        self.prev_lines.clear();
    }

    /// Computes minimal 1-based ANSI row updates from `prev_lines` to `next_lines` wrapped in
    /// [`DEC_SYNC_BEGIN`] and [`DEC_SYNC_END`], or returns an empty string when unchanged.
    pub fn render_diff_frame(&mut self, next_lines: &[String]) -> String {
        if self.prev_lines == next_lines {
            return String::new();
        }

        let max_rows = self.prev_lines.len().max(next_lines.len());
        let mut out = String::from(DEC_SYNC_BEGIN);

        for idx in 0..max_rows {
            let row = idx + 1;
            match (self.prev_lines.get(idx), next_lines.get(idx)) {
                (Some(prev), Some(next)) if prev == next => {}
                (_, Some(next)) => {
                    out.push_str(&format!("\x1b[{row};1H\x1b[2K{next}"));
                }
                (Some(_), None) => {
                    out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
                }
                (None, None) => {}
            }
        }

        out.push_str(DEC_SYNC_END);
        self.prev_lines = next_lines.to_vec();
        out
    }
}

#[derive(Default)]
struct AgentCliOptions {
    target: Option<String>,
    render_frame: bool,
    as_json: bool,
}

#[derive(Default)]
struct TaskQueueCounts {
    total: usize,
    pending: usize,
    in_progress: usize,
    done: usize,
    stale_leases: usize,
}

struct PtyProbeSummary {
    native: bool,
    backend: &'static str,
    size: PtySize,
    fallback_reason: Option<String>,
}

/// Executes `interlinked agent [--target <dir>] [--render-frame] [--json]`.
pub(crate) fn cmd_agent(args: &[String]) -> i32 {
    let opts = match parse_agent_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => return fail_usage(&msg),
    };

    let root = resolve_target(opts.target.as_deref());
    let cfg = match RepoConfig::load_or_default(&root) {
        Ok(loaded) => loaded,
        Err(err) => return fail_err(&err.to_string()),
    };
    let typestate = match load_optional_typestate(&root) {
        Ok(ts) => ts,
        Err(msg) => return fail_err(&msg),
    };
    let tasks = match load_tasks(&root) {
        Ok(items) => items,
        Err(err) => return fail_err(&err.to_string()),
    };

    let counts = summarize_tasks(&tasks);
    let pty = probe_pty_capability();
    let lines = build_agent_status_lines(&cfg, &typestate, &counts, &pty);
    let mut presenter = SynchronizedTuiPresenter::new();
    let frame = presenter.render_diff_frame(&lines);

    if opts.as_json {
        let json = build_agent_json(
            &cfg,
            &typestate,
            &counts,
            &pty,
            &lines,
            &frame,
            opts.render_frame,
        );
        println!("{}", json.to_pretty_string().trim_end());
    } else {
        println!("{frame}");
    }
    0
}

fn parse_agent_args(args: &[String]) -> Result<AgentCliOptions, String> {
    let mut opts = AgentCliOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                opts.target = Some(next_flag_val(args, &mut i, "--target")?.to_string());
            }
            "--render-frame" => opts.render_frame = true,
            "--json" => opts.as_json = true,
            other => return Err(format!("unknown option '{other}' for agent")),
        }
        i += 1;
    }
    Ok(opts)
}

fn load_optional_typestate(root: &Path) -> Result<SessionTypestate, String> {
    if !root.join(STATE_REL_PATH).is_file() {
        return Ok(SessionTypestate::default());
    }
    SessionTypestate::load_from_repo(root).map_err(|err| err.to_string())
}

fn summarize_tasks(tasks: &[TaskItem]) -> TaskQueueCounts {
    let mut counts = TaskQueueCounts {
        total: tasks.len(),
        ..TaskQueueCounts::default()
    };
    for item in tasks {
        match item.status.as_str() {
            "pending" => counts.pending += 1,
            "in_progress" => counts.in_progress += 1,
            "done" => counts.done += 1,
            _ => {}
        }
        if item.stale_lease {
            counts.stale_leases += 1;
        }
    }
    counts
}

fn probe_pty_capability() -> PtyProbeSummary {
    let alloc = open_pty_with_fallback(PtySize::default());
    match alloc {
        PtyAllocation::Native(ref sess) => PtyProbeSummary {
            native: true,
            backend: "native-pty",
            size: sess.size(),
            fallback_reason: None,
        },
        PtyAllocation::PipedFallback { reason, size } => PtyProbeSummary {
            native: false,
            backend: "piped-fallback",
            size,
            fallback_reason: Some(reason),
        },
    }
}

fn build_agent_status_lines(
    cfg: &RepoConfig,
    ts: &SessionTypestate,
    counts: &TaskQueueCounts,
    pty: &PtyProbeSummary,
) -> Vec<String> {
    let session_label = if ts.session_id.trim().is_empty() {
        "none"
    } else {
        ts.session_id.as_str()
    };
    vec![
        format!(
            "interlinked agent v{} | posture={} | autonomy=L{} ({}) | sandbox={}",
            interlinked_core::VERSION,
            cfg.posture.as_str(),
            cfg.level.as_u8(),
            cfg.level.profile_name(),
            cfg.sandbox.as_str()
        ),
        format!(
            "typestate: phase={} | strikes={}/{} | session={session_label}",
            ts.phase.as_str(),
            ts.consecutive_error_strikes,
            ts.doom_strike_limit
        ),
        format!(
            "tasks: total={} | pending={} | in_progress={} | done={} | stale_leases={}",
            counts.total, counts.pending, counts.in_progress, counts.done, counts.stale_leases
        ),
        format!(
            "terminal: pty={} ({}x{}) | sync=DEC-2026 | replay_ring={} KiB",
            pty.backend,
            pty.size.cols,
            pty.size.rows,
            DEFAULT_UTF8_REPLAY_RING_BYTES / 1024
        ),
    ]
}

fn build_agent_json(
    cfg: &RepoConfig,
    ts: &SessionTypestate,
    counts: &TaskQueueCounts,
    pty: &PtyProbeSummary,
    lines: &[String],
    frame: &str,
    render_frame: bool,
) -> JsonValue {
    let mut tasks_obj = BTreeMap::new();
    tasks_obj.insert("total".to_string(), json_usize(counts.total));
    tasks_obj.insert("pending".to_string(), json_usize(counts.pending));
    tasks_obj.insert("inProgress".to_string(), json_usize(counts.in_progress));
    tasks_obj.insert("done".to_string(), json_usize(counts.done));
    tasks_obj.insert("staleLeases".to_string(), json_usize(counts.stale_leases));

    let mut pty_obj = BTreeMap::new();
    pty_obj.insert("native".to_string(), JsonValue::Bool(pty.native));
    pty_obj.insert(
        "backend".to_string(),
        JsonValue::Str(pty.backend.to_string()),
    );
    pty_obj.insert("cols".to_string(), JsonValue::Int(i64::from(pty.size.cols)));
    pty_obj.insert("rows".to_string(), JsonValue::Int(i64::from(pty.size.rows)));
    pty_obj.insert(
        "fallbackReason".to_string(),
        pty.fallback_reason
            .as_ref()
            .map_or(JsonValue::Null, |r| JsonValue::Str(r.clone())),
    );

    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert(
        "version".to_string(),
        JsonValue::Str(interlinked_core::VERSION.to_string()),
    );
    root.insert(
        "posture".to_string(),
        JsonValue::Str(cfg.posture.as_str().to_string()),
    );
    root.insert(
        "autonomyLevel".to_string(),
        JsonValue::Int(i64::from(cfg.level.as_u8())),
    );
    root.insert(
        "autonomyProfile".to_string(),
        JsonValue::Str(cfg.level.profile_name().to_string()),
    );
    root.insert(
        "sandbox".to_string(),
        JsonValue::Str(cfg.sandbox.as_str().to_string()),
    );
    root.insert(
        "stopGate".to_string(),
        JsonValue::Str(cfg.stop_gate.as_str().to_string()),
    );
    root.insert(
        "phase".to_string(),
        JsonValue::Str(ts.phase.as_str().to_string()),
    );
    root.insert(
        "consecutiveErrorStrikes".to_string(),
        JsonValue::Int(i64::from(ts.consecutive_error_strikes)),
    );
    root.insert(
        "doomStrikeLimit".to_string(),
        JsonValue::Int(i64::from(ts.doom_strike_limit)),
    );
    root.insert("tasks".to_string(), JsonValue::Object(tasks_obj));
    root.insert("pty".to_string(), JsonValue::Object(pty_obj));
    root.insert(
        "syncMode".to_string(),
        JsonValue::Str("dec-2026".to_string()),
    );
    root.insert(
        "replayRingBytes".to_string(),
        json_usize(DEFAULT_UTF8_REPLAY_RING_BYTES),
    );
    root.insert("renderFrame".to_string(), JsonValue::Bool(render_frame));
    root.insert(
        "lines".to_string(),
        JsonValue::Array(lines.iter().cloned().map(JsonValue::Str).collect()),
    );
    root.insert("frame".to_string(), JsonValue::Str(frame.to_string()));
    JsonValue::Object(root)
}

fn json_usize(n: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TUI_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn synchronized_tui_presenter_emits_dec_2026_diffs_and_zero_flicker_idempotence() {
        let mut presenter = SynchronizedTuiPresenter::new();
        assert_eq!(presenter.render_diff_frame(&[]), "");

        let frame1_lines = vec![
            "header: L2 standard".to_string(),
            "tasks: 1/3 done".to_string(),
            "pty: native-pty".to_string(),
        ];
        let f1 = presenter.render_diff_frame(&frame1_lines);
        assert!(f1.starts_with(DEC_SYNC_BEGIN));
        assert!(f1.ends_with(DEC_SYNC_END));
        assert!(f1.contains("\x1b[1;1H\x1b[2Kheader: L2 standard"));
        assert!(f1.contains("\x1b[2;1H\x1b[2Ktasks: 1/3 done"));
        assert!(f1.contains("\x1b[3;1H\x1b[2Kpty: native-pty"));

        // Identical frame must emit 0 bytes (zero-flicker idempotence).
        assert_eq!(presenter.render_diff_frame(&frame1_lines), "");

        // Mutating only row 2 updates ONLY row 2 inside DEC 2026 sync markers.
        let frame2_lines = vec![
            "header: L2 standard".to_string(),
            "tasks: 2/3 done".to_string(),
            "pty: native-pty".to_string(),
        ];
        let f2 = presenter.render_diff_frame(&frame2_lines);
        assert_eq!(
            f2,
            format!("{DEC_SYNC_BEGIN}\x1b[2;1H\x1b[2Ktasks: 2/3 done{DEC_SYNC_END}")
        );

        // Shrinking from 3 lines to 2 lines clears stale row 3.
        let shrunk = vec![
            "header: L2 standard".to_string(),
            "tasks: 3/3 done".to_string(),
        ];
        let f3 = presenter.render_diff_frame(&shrunk);
        assert_eq!(
            f3,
            format!(
                "{DEC_SYNC_BEGIN}\x1b[2;1H\x1b[2Ktasks: 3/3 done\x1b[3;1H\x1b[2K{DEC_SYNC_END}"
            )
        );
    }

    #[test]
    fn cmd_agent_reports_config_typestate_tasks_and_pty_in_json_and_frame_modes() {
        let seq = TUI_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-agent-tui-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".agents")).unwrap();

        interlinked_mcp::tasks::add_task(&dir, "t1", "Implement ring", vec![], vec![]).unwrap();
        interlinked_mcp::tasks::done_task(&dir, "t1").unwrap();
        interlinked_mcp::tasks::add_task(&dir, "t2", "Verify TUI", vec![], vec![]).unwrap();

        let ts = SessionTypestate {
            phase: interlinked_gates::SessionPhase::AwaitingGreen,
            session_id: "sess-42".to_string(),
            ..SessionTypestate::default()
        };
        ts.save_to_repo(&dir).unwrap();

        let target = dir.to_string_lossy().to_string();
        assert_eq!(
            cmd_agent(&[
                "--target".to_string(),
                target.clone(),
                "--render-frame".to_string(),
                "--json".to_string(),
            ]),
            0
        );
        assert_eq!(
            cmd_agent(&["--target".to_string(), target, "--render-frame".to_string(),]),
            0
        );
        assert_eq!(cmd_agent(&["--bogus".to_string()]), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
