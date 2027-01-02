//! Real OS subprocess helper probe exercising Ring-2 crash-containment accounting.
//!
//! Spawns a genuine OS child process (`cmd /C` on Windows, `sh -c` on Unix) emitting
//! unprefixed stdout chatter alongside either a valid `@il-helper ` JSON frame or a
//! non-zero exit status, enforcing pre-spawn blocklist checks and automatic 3-crash
//! supervisor blocklisting.

use std::process::{Command, Output};

use interlinked_helper_host::{
    CrashRecord, HelperError, HelperKind, HelperResponse, HelperSupervisor,
    decode_helper_response_line, encode_helper_response,
};

use crate::AdapterError;

/// Runs a real OS subprocess helper probe guarded by `supervisor`.
///
/// Checks `supervisor.blocklist().is_blocklisted(helper_id)` **before** spawning any child
/// process, filters arbitrary unprefixed stdout chatter through [`decode_helper_response_line`],
/// and records healthy or crashed executions into `supervisor`.
pub fn run_real_helper_probe(
    helper_id: &str,
    kind: HelperKind,
    should_crash: bool,
    supervisor: &mut HelperSupervisor,
) -> Result<HelperResponse, AdapterError> {
    if helper_id.trim().is_empty() {
        return Err(AdapterError::Helper(HelperError::InvalidRequest(
            "helper_id must not be empty".to_string(),
        )));
    }
    if supervisor.blocklist().is_blocklisted(helper_id) {
        return Err(AdapterError::HelperBlocklisted {
            helper_id: helper_id.to_string(),
            consecutive_crashes: supervisor.blocklist().consecutive_crashes(helper_id),
        });
    }

    let expected = HelperResponse {
        seq: 1,
        ok: true,
        detail: format!("probe:{}:ok", kind.as_str()),
        exchange_bytes: 0,
        exchange_blake3: None,
    };
    let encoded_line = encode_helper_response(&expected);
    let output = spawn_probe_process(&encoded_line, should_crash)?;
    let parsed = parse_stdout_response(&output.stdout, supervisor.limits().max_stdout_bytes)?;

    if !output.status.success() {
        let exit_code = output.status.code().unwrap_or(-1);
        let blocklisted = supervisor.record_crash(
            helper_id,
            CrashRecord {
                exit_code,
                reason: format!(
                    "real subprocess helper '{}' ({}) exited with code {exit_code}",
                    helper_id,
                    kind.as_str()
                ),
            },
        );
        return Err(AdapterError::SubprocessCrashed {
            helper_id: helper_id.to_string(),
            exit_code,
            blocklisted,
        });
    }

    if let Some(resp) = parsed {
        supervisor.record_healthy_run(helper_id);
        Ok(resp)
    } else {
        let _ = supervisor.record_crash(
            helper_id,
            CrashRecord {
                exit_code: 0,
                reason: "helper exited 0 without emitting an @il-helper response line".to_string(),
            },
        );
        Err(AdapterError::MissingHelperResponse {
            helper_id: helper_id.to_string(),
        })
    }
}

fn spawn_probe_process(encoded_response: &str, should_crash: bool) -> Result<Output, AdapterError> {
    #[cfg(windows)]
    let mut cmd = {
        let mut proc_cmd = Command::new("cmd");
        let script = if should_crash {
            "echo helper-banner-chatter& exit /B 42"
        } else {
            "echo helper-banner-chatter& echo %IL_PROBE_JSON%"
        };
        proc_cmd.args(["/C", script]);
        proc_cmd
    };

    #[cfg(not(windows))]
    let mut cmd = {
        let mut proc_cmd = Command::new("sh");
        let script = if should_crash {
            "printf '%s\\n' 'helper-banner-chatter'; exit 42"
        } else {
            "printf '%s\\n%s\\n' 'helper-banner-chatter' \"$IL_PROBE_JSON\""
        };
        proc_cmd.args(["-c", script]);
        proc_cmd
    };

    if !should_crash {
        cmd.env("IL_PROBE_JSON", encoded_response);
    }

    cmd.output()
        .map_err(|err| AdapterError::SubprocessSpawnFailed(err.to_string()))
}

fn parse_stdout_response(
    stdout: &[u8],
    max_stdout_bytes: usize,
) -> Result<Option<HelperResponse>, AdapterError> {
    let text = String::from_utf8_lossy(stdout);
    let mut found = None;
    for line in text.lines() {
        if let Some(resp) = decode_helper_response_line(line, max_stdout_bytes)?
            && found.is_none()
        {
            found = Some(resp);
        }
    }
    Ok(found)
}
