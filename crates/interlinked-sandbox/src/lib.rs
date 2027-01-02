//! OS capability sandbox HAL for `interlinked` v20.
//!
//! Provides cross-platform process execution with:
//! - Secret environment variable scrubbing
//! - Dedicated pipe-draining reader threads (preventing pipe buffer deadlocks)
//! - Hard wall-clock timeout enforcement with clean process termination
//! - OS-native containment (Windows Job Objects, macOS Seatbelt, Linux `NO_NEW_PRIVS` + Landlock + cBPF `seccomp`)
//! - Zero-dependency process liveness probing (`is_pid_alive`)

#![deny(unsafe_op_in_unsafe_fn)]
#![allow(clippy::manual_c_str_literals)]

pub mod canary;
pub mod dual_stack_udp;
mod env_scrub;
#[cfg(target_os = "linux")]
mod linux;
mod macos;
pub mod mem_lock;
pub mod memlock;
pub mod net_isolation;
pub mod os_https;
pub mod os_vault;
pub mod pty;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

pub use macos::generate_seatbelt_profile_with_network;
pub use mem_lock::LockedSecretBuffer;
pub use memlock::{PageLockedSecretVec, lock_memory_pages, unlock_memory_pages, zeroize_slice};
pub use net_isolation::{AppContainerSupport, NetworkMode};
#[cfg(windows)]
pub use windows::{AppContainerZeroNetProfile, SecurityCapabilities};

use std::io::{self, Read};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use interlinked_core::CoreError;
use interlinked_core::config::SandboxMode;

/// Maximum bytes retained in memory per stdio stream (`16 MiB`); excess output is
/// drained and discarded until EOF to prevent both OOM and OS pipe deadlocks.
const MAX_PIPE_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
const PIPE_READ_CHUNK_BYTES: usize = 8192;

/// Parameters for executing a command inside the OS sandbox.
#[derive(Debug, Clone)]
pub struct ExecRequest {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub sandbox: SandboxMode,
    pub timeout_secs: u64,
    pub scrub_secrets: bool,
}

/// Captured outcome of a sandboxed command execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub elapsed_ms: u64,
    pub enforcement: String,
    pub scrubbed_env_count: usize,
}

/// Summary of sandbox capabilities supported on the current host platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCapabilities {
    pub os: &'static str,
    pub backend: &'static str,
    pub kernel_fs_isolation: bool,
    pub process_tree_kill: bool,
    pub secret_env_scrub: bool,
}

/// Returns the sandbox enforcement capabilities available on the current OS.
pub fn platform_capabilities() -> SandboxCapabilities {
    #[cfg(windows)]
    {
        SandboxCapabilities {
            os: "windows",
            backend: "windows-job-object",
            kernel_fs_isolation: false,
            process_tree_kill: true,
            secret_env_scrub: true,
        }
    }

    #[cfg(target_os = "macos")]
    {
        let available = macos::seatbelt_available();
        SandboxCapabilities {
            os: "macos",
            backend: if available {
                "macos-seatbelt"
            } else {
                "env-scrub-only"
            },
            kernel_fs_isolation: available,
            process_tree_kill: true,
            secret_env_scrub: true,
        }
    }

    #[cfg(target_os = "linux")]
    {
        let has_landlock = linux::landlock_abi_version().is_some();
        SandboxCapabilities {
            os: "linux",
            backend: if has_landlock {
                "linux-landlock"
            } else {
                "linux-no-new-privs"
            },
            kernel_fs_isolation: has_landlock,
            process_tree_kill: true,
            secret_env_scrub: true,
        }
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        SandboxCapabilities {
            os: std::env::consts::OS,
            backend: "env-scrub-only",
            kernel_fs_isolation: false,
            process_tree_kill: cfg!(unix),
            secret_env_scrub: true,
        }
    }
}

/// Probes whether the current host supports Windows zero-capability `ZeroNetAppContainer`
/// network isolation (`userenv.dll` + `SECURITY_CAPABILITIES` with `CapabilityCount = 0`).
#[must_use]
pub fn probe_appcontainer_zero_net_support() -> AppContainerSupport {
    #[cfg(windows)]
    {
        windows::probe_appcontainer_zero_net_support()
    }

    #[cfg(not(windows))]
    {
        AppContainerSupport::Unavailable {
            reason: "ZeroNetAppContainer is only supported on Windows hosts".to_string(),
        }
    }
}

/// Returns `true` if a process with the given OS PID is currently alive.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }

    #[cfg(windows)]
    {
        windows::is_pid_alive(pid)
    }

    #[cfg(unix)]
    {
        unix::is_pid_alive(pid)
    }

    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

/// Executes a command according to `req`, applying secret environment scrubbing,
/// OS-native sandbox containment, concurrent pipe draining, and hard timeout enforcement.
///
/// Maps [`SandboxMode::StrictNoNet`] to [`NetworkMode::None`] and all other sandbox modes
/// to [`NetworkMode::Full`] for 100% backward compatibility with existing callers.
pub fn run_sandboxed(req: &ExecRequest) -> Result<ExecResult, CoreError> {
    let net_mode = match req.sandbox {
        SandboxMode::StrictNoNet => NetworkMode::None,
        SandboxMode::Off | SandboxMode::JobOnly | SandboxMode::WorkspaceRw => NetworkMode::Full,
    };
    run_sandboxed_with_network(req, net_mode)
}

/// Executes a command according to `req` with an explicit [`NetworkMode`] isolation policy.
pub fn run_sandboxed_with_network(
    req: &ExecRequest,
    net_mode: NetworkMode,
) -> Result<ExecResult, CoreError> {
    if req.program.is_empty() {
        return Err(CoreError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "program must not be empty",
        )));
    }

    #[cfg(windows)]
    if matches!(net_mode, NetworkMode::None)
        && req.sandbox != SandboxMode::Off
        && let windows::ZeroNetAttempt::Executed(res) = windows::try_run_zero_net_appcontainer(req)?
    {
        return Ok(res);
    }

    let (mut cmd, enforcement) = build_platform_command(req, net_mode)?;
    cmd.current_dir(&req.cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let scrubbed_env_count = env_scrub::apply_env_scrub(&mut cmd, req.scrub_secrets);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    #[cfg(windows)]
    let job_guard = create_windows_job_if_needed(req)?;

    let started = Instant::now();
    let mut child = cmd.spawn()?;

    #[cfg(windows)]
    assign_windows_job(job_guard.as_ref(), &mut child)?;

    let stdout_handle = spawn_pipe_reader(child.stdout.take());
    let stderr_handle = spawn_pipe_reader(child.stderr.take());

    let wait_outcome = wait_with_timeout(&mut child, started, req.timeout_secs)?;

    let (exit_code, timed_out) = match wait_outcome {
        WaitOutcome::Exited(status) => {
            // Drop the Job Object on Windows so any orphaned descendant inheriting
            // stdio pipes is terminated cleanly before joining reader threads.
            #[cfg(windows)]
            drop(job_guard);

            (extract_exit_code(status), false)
        }
        WaitOutcome::TimedOut => {
            #[cfg(windows)]
            if let Some(job) = job_guard {
                job.terminate(124);
                drop(job);
            }

            #[cfg(unix)]
            unix::kill_process_group(child.id());

            let _ = child.kill();
            let _ = child.wait();
            (124, true)
        }
    };

    let stdout_bytes = join_pipe_reader(stdout_handle);
    let stderr_bytes = join_pipe_reader(stderr_handle);

    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let mut stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    if timed_out {
        stderr.push_str(&format!("\nCommand timed out after {}s", req.timeout_secs));
    }

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(ExecResult {
        exit_code,
        stdout,
        stderr,
        timed_out,
        elapsed_ms,
        enforcement,
        scrubbed_env_count,
    })
}

#[cfg(windows)]
fn create_windows_job_if_needed(
    req: &ExecRequest,
) -> Result<Option<windows::JobHandle>, CoreError> {
    if req.sandbox != SandboxMode::Off || req.timeout_secs > 0 {
        windows::JobHandle::create_kill_on_close()
            .map(Some)
            .map_err(CoreError::Io)
    } else {
        Ok(None)
    }
}

#[cfg(windows)]
fn assign_windows_job(
    job_guard: Option<&windows::JobHandle>,
    child: &mut Child,
) -> Result<(), CoreError> {
    use std::os::windows::io::AsRawHandle;

    let Some(job) = job_guard else {
        return Ok(());
    };
    if let Err(err) = job.assign_process(child.as_raw_handle()) {
        // If the child already exited before assignment, treat as benign.
        let already_exited = matches!(child.try_wait(), Ok(Some(_)));
        if !already_exited {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CoreError::Io(err));
        }
    }
    Ok(())
}

fn build_platform_command(
    req: &ExecRequest,
    net_mode: NetworkMode,
) -> Result<(Command, String), CoreError> {
    #[cfg(windows)]
    {
        let _ = net_mode;
        windows::build_command(&req.program, &req.args, req.sandbox, req.scrub_secrets)
            .map_err(CoreError::Io)
    }

    #[cfg(target_os = "macos")]
    {
        Ok(macos::build_command(
            &req.program,
            &req.args,
            &req.cwd,
            req.sandbox,
            net_mode,
            req.scrub_secrets,
        ))
    }

    #[cfg(target_os = "linux")]
    {
        let mut cmd = Command::new(&req.program);
        cmd.args(&req.args);
        let enforcement =
            linux::configure_command(&mut cmd, &req.cwd, req.sandbox, net_mode, req.scrub_secrets)?;
        Ok((cmd, enforcement))
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = net_mode;
        let mut cmd = Command::new(&req.program);
        cmd.args(&req.args);
        let enforcement = match req.sandbox {
            SandboxMode::Off => "none",
            _ if req.scrub_secrets => "env-scrub",
            _ => "none",
        };
        Ok((cmd, enforcement.to_string()))
    }
}

enum WaitOutcome {
    Exited(ExitStatus),
    TimedOut,
}

fn wait_with_timeout(
    child: &mut Child,
    started: Instant,
    timeout_secs: u64,
) -> io::Result<WaitOutcome> {
    if timeout_secs == 0 {
        return child.wait().map(WaitOutcome::Exited);
    }

    let deadline = Duration::from_secs(timeout_secs);
    let poll_interval = Duration::from_millis(10);

    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(WaitOutcome::Exited(status));
        }
        let elapsed = started.elapsed();
        if elapsed >= deadline {
            return Ok(WaitOutcome::TimedOut);
        }
        let remaining = deadline.saturating_sub(elapsed);
        thread::sleep(remaining.min(poll_interval));
    }
}

pub(crate) fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
) -> Option<thread::JoinHandle<Vec<u8>>> {
    let reader = pipe?;
    Some(thread::spawn(move || {
        read_pipe_bounded(reader, MAX_PIPE_CAPTURE_BYTES)
    }))
}

fn read_pipe_bounded<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut retained = Vec::new();
    let mut chunk = [0u8; PIPE_READ_CHUNK_BYTES];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(retained.len());
                if remaining > 0 {
                    let keep = remaining.min(n);
                    retained.extend_from_slice(&chunk[..keep]);
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    retained
}

pub(crate) fn join_pipe_reader(handle: Option<thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    match handle {
        Some(h) => h.join().unwrap_or_default(),
        None => Vec::new(),
    }
}

fn extract_exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command as StdCommand;

    fn shell_command(script: &str) -> (String, Vec<String>) {
        #[cfg(windows)]
        {
            (
                "cmd.exe".to_string(),
                vec!["/C".to_string(), script.to_string()],
            )
        }
        #[cfg(not(windows))]
        {
            (
                "/bin/sh".to_string(),
                vec!["-c".to_string(), script.to_string()],
            )
        }
    }

    #[test]
    fn captures_stdout_stderr_and_zero_exit_code() {
        let cwd = std::env::current_dir().unwrap();
        let (program, args) = shell_command("echo hello-out && echo hello-err 1>&2");
        let req = ExecRequest {
            program,
            args,
            cwd,
            sandbox: SandboxMode::WorkspaceRw,
            timeout_secs: 10,
            scrub_secrets: true,
        };

        let res = run_sandboxed(&req).unwrap();
        assert_eq!(res.exit_code, 0);
        assert!(!res.timed_out);
        assert!(res.stdout.contains("hello-out"), "stdout: {:?}", res.stdout);
        assert!(res.stderr.contains("hello-err"), "stderr: {:?}", res.stderr);
        assert!(!res.enforcement.is_empty());
        assert_ne!(res.enforcement, "none");
        #[cfg(windows)]
        assert_eq!(res.enforcement, "windows-job-object+env-scrub");
    }

    #[test]
    fn drains_large_stdout_without_pipe_deadlock() {
        let cwd = std::env::current_dir().unwrap();
        #[cfg(windows)]
        let (program, args) = (
            "powershell.exe".to_string(),
            vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                "[Console]::Out.Write(('A' * 131072)); [Console]::Error.Write(('B' * 65536))"
                    .to_string(),
            ],
        );
        #[cfg(not(windows))]
        let (program, args) = shell_command(
            "dd if=/dev/zero bs=1024 count=128 2>/dev/null | tr '\\0' 'A'; dd if=/dev/zero bs=1024 count=64 2>/dev/null | tr '\\0' 'B' 1>&2",
        );

        let req = ExecRequest {
            program,
            args,
            cwd,
            sandbox: SandboxMode::WorkspaceRw,
            timeout_secs: 10,
            scrub_secrets: true,
        };

        let res = run_sandboxed(&req).unwrap();
        assert_eq!(res.exit_code, 0);
        assert!(!res.timed_out);
        assert!(
            res.stdout.len() >= 131_072,
            "stdout truncated: {}",
            res.stdout.len()
        );
        assert!(
            res.stderr.len() >= 65_536,
            "stderr truncated: {}",
            res.stderr.len()
        );
    }

    #[test]
    fn propagates_nonzero_exit_code() {
        let cwd = std::env::current_dir().unwrap();
        let (program, args) = shell_command("exit 42");
        let req = ExecRequest {
            program,
            args,
            cwd,
            sandbox: SandboxMode::WorkspaceRw,
            timeout_secs: 10,
            scrub_secrets: false,
        };

        let res = run_sandboxed(&req).unwrap();
        assert_eq!(res.exit_code, 42);
        assert!(!res.timed_out);
    }

    #[test]
    fn enforces_hard_timeout_and_kills_sleeping_child() {
        let cwd = std::env::current_dir().unwrap();
        #[cfg(windows)]
        let (program, args) = (
            "powershell.exe".to_string(),
            vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                "Start-Sleep -Seconds 30".to_string(),
            ],
        );
        #[cfg(not(windows))]
        let (program, args) = ("sleep".to_string(), vec!["30".to_string()]);

        let req = ExecRequest {
            program,
            args,
            cwd,
            sandbox: SandboxMode::WorkspaceRw,
            timeout_secs: 1,
            scrub_secrets: true,
        };

        let started = Instant::now();
        let res = run_sandboxed(&req).unwrap();
        let wall = started.elapsed();

        assert!(res.timed_out);
        assert_eq!(res.exit_code, 124);
        assert!(
            res.stderr.contains("Command timed out after 1s"),
            "stderr was: {:?}",
            res.stderr
        );
        assert!(
            wall < Duration::from_secs(5),
            "timeout took too long: {wall:?}"
        );
    }

    #[test]
    fn scrubs_secret_env_vars_while_preserving_normal_vars() {
        let (program, args) = {
            #[cfg(windows)]
            {
                shell_command(
                    "echo API=%INTERLINKED_TEST_API_KEY% && echo SAFE=%INTERLINKED_TEST_SAFE_VAR%",
                )
            }
            #[cfg(not(windows))]
            {
                shell_command(
                    "printf 'API=%s\\nSAFE=%s\\n' \"$INTERLINKED_TEST_API_KEY\" \"$INTERLINKED_TEST_SAFE_VAR\"",
                )
            }
        };

        let mut cmd = StdCommand::new(&program);
        cmd.args(&args);
        cmd.env("INTERLINKED_TEST_API_KEY", "super-secret-value-12345");
        cmd.env("INTERLINKED_TEST_SAFE_VAR", "keep-me-visible");

        let scrubbed = env_scrub::apply_env_scrub_from(
            &mut cmd,
            [
                ("INTERLINKED_TEST_API_KEY", "super-secret-value-12345"),
                ("INTERLINKED_TEST_SAFE_VAR", "keep-me-visible"),
            ],
        );
        let output = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        assert_eq!(scrubbed, 1);
        assert!(
            stdout.contains(env_scrub::REDACTED_MARKER),
            "expected redacted marker in stdout: {stdout:?}"
        );
        assert!(
            !stdout.contains("super-secret-value-12345"),
            "secret leaked in stdout: {stdout:?}"
        );
        assert!(
            stdout.contains("keep-me-visible"),
            "normal var missing from stdout: {stdout:?}"
        );
    }

    #[test]
    fn reports_sandbox_off_as_none_enforcement() {
        let cwd = std::env::current_dir().unwrap();
        let (program, args) = shell_command("echo off-mode");
        let req = ExecRequest {
            program,
            args,
            cwd,
            sandbox: SandboxMode::Off,
            timeout_secs: 10,
            scrub_secrets: false,
        };

        let res = run_sandboxed(&req).unwrap();
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.enforcement, "none");
        assert_eq!(res.scrubbed_env_count, 0);
    }

    #[test]
    fn probes_pid_liveness_for_self_zero_and_dead_child() {
        assert!(is_pid_alive(std::process::id()));
        assert!(!is_pid_alive(0));

        #[cfg(windows)]
        let mut child = StdCommand::new("cmd.exe")
            .args(["/C", "exit", "0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        #[cfg(not(windows))]
        let mut child = StdCommand::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let child_pid = child.id();
        let _ = child.wait().unwrap();
        drop(child);

        assert!(
            !is_pid_alive(child_pid),
            "exited child PID {child_pid} should not be reported alive"
        );
    }

    #[test]
    fn platform_capabilities_reports_non_empty_backend() {
        let caps = platform_capabilities();
        assert!(!caps.os.is_empty());
        assert!(!caps.backend.is_empty());
        assert!(caps.secret_env_scrub);
        #[cfg(windows)]
        {
            assert_eq!(caps.os, "windows");
            assert_eq!(caps.backend, "windows-job-object");
            assert!(caps.process_tree_kill);
        }
    }

    #[test]
    fn bounded_pipe_reader_caps_at_16_mib_and_drains_until_eof() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingReader {
            total: usize,
            emitted: usize,
            observed: Arc<AtomicUsize>,
        }

        impl Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let rem = self.total.saturating_sub(self.emitted);
                if rem == 0 {
                    return Ok(0);
                }
                let n = rem.min(buf.len());
                buf[..n].fill(b'Z');
                self.emitted += n;
                self.observed.store(self.emitted, Ordering::SeqCst);
                Ok(n)
            }
        }

        let total_stream = MAX_PIPE_CAPTURE_BYTES + 2 * 1024 * 1024;
        let drained = Arc::new(AtomicUsize::new(0));
        let reader = CountingReader {
            total: total_stream,
            emitted: 0,
            observed: Arc::clone(&drained),
        };

        let handle = spawn_pipe_reader(Some(reader));
        let captured = join_pipe_reader(handle);
        assert_eq!(captured.len(), MAX_PIPE_CAPTURE_BYTES);
        assert_eq!(
            drained.load(Ordering::SeqCst),
            total_stream,
            "reader must drain excess bytes past 16 MiB cap until EOF"
        );
    }

    #[test]
    fn timeout_under_sandbox_off_kills_grandchild_holding_pipes() {
        let cwd = std::env::current_dir().unwrap();
        #[cfg(windows)]
        let (program, args) = (
            "powershell.exe".to_string(),
            vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                "Start-Process -NoNewWindow -FilePath powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 30'; Start-Sleep -Seconds 30".to_string(),
            ],
        );
        #[cfg(not(windows))]
        let (program, args) = shell_command("sleep 30 & sleep 30");

        let req = ExecRequest {
            program,
            args,
            cwd,
            sandbox: SandboxMode::Off,
            timeout_secs: 1,
            scrub_secrets: false,
        };

        let started = Instant::now();
        let res = run_sandboxed(&req).unwrap();
        let wall = started.elapsed();

        assert!(res.timed_out);
        assert_eq!(res.exit_code, 124);
        assert_eq!(res.enforcement, "none");
        assert!(
            wall < Duration::from_secs(6),
            "grandchild holding inherited pipes hung timeout cleanup: {wall:?}"
        );
    }

    #[test]
    fn run_sandboxed_with_network_executes_across_all_network_modes() {
        let cwd = std::env::current_dir().unwrap();
        for mode in [
            NetworkMode::None,
            NetworkMode::LoopbackOnly,
            NetworkMode::Full,
        ] {
            let (program, args) = shell_command("echo net-mode-ok");
            let req = ExecRequest {
                program,
                args,
                cwd: cwd.clone(),
                sandbox: SandboxMode::WorkspaceRw,
                timeout_secs: 10,
                scrub_secrets: true,
            };
            let res = run_sandboxed_with_network(&req, mode).unwrap();
            assert_eq!(res.exit_code, 0, "failed under {mode}: {:?}", res.stderr);
            assert!(res.stdout.contains("net-mode-ok"));
        }
    }
}
