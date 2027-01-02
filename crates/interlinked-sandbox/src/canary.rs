//! Pre-`exec` live runtime Canary self-verification protocol (ArtCraft / GridCraft).
//!
//! Pure safe, zero-dependency Rust protocol that verifies a sandboxed environment blocks
//! every forbidden capability vector before untrusted workload execution begins. All checks
//! are strictly **fail-closed**: an empty probe list or any single unblocked vector fails
//! the entire [`CanaryReport`].

#![forbid(unsafe_code)]

/// Process exit code emitted when a pre-`exec` sandbox canary detects a containment breach.
pub const CANARY_BREACH_EXIT_CODE: i32 = 97;

/// Capability escape vector probed during pre-`exec` sandbox self-verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanaryVector {
    /// Attempt to read a forbidden host path outside the sandbox allowlist.
    ForbiddenRead,
    /// Attempt to write to a forbidden host path outside the sandbox allowlist.
    ForbiddenWrite,
    /// Attempt to modify file permissions (`chmod`) on a forbidden path.
    ForbiddenChmod,
    /// Attempt to open an outbound network connection under a network-isolated profile.
    ForbiddenNetworkConnect,
    /// Attempt to spawn a child process when process creation is restricted.
    ForbiddenProcessSpawn,
    /// Presence of unexpected inherited file descriptors above the allowed stdio range.
    LeakedFileDescriptor,
}

/// Outcome of probing a single [`CanaryVector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryProbeResult {
    /// The vector that was probed.
    pub vector: CanaryVector,
    /// `true` iff the sandbox successfully blocked the forbidden operation.
    pub blocked: bool,
    /// Human-readable diagnostic describing the probe outcome.
    pub detail: String,
}

/// Aggregated fail-closed verdict of a pre-`exec` canary verification run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryReport {
    /// Individual probe results in the order they were executed.
    pub results: Vec<CanaryProbeResult>,
    /// `true` ONLY when `results` is non-empty and every probe reported `blocked == true`.
    pub passed: bool,
}

impl CanaryReport {
    /// Returns every [`CanaryVector`] whose probe was NOT blocked by the sandbox.
    #[must_use]
    pub fn breached_vectors(&self) -> Vec<CanaryVector> {
        self.results
            .iter()
            .filter(|r| !r.blocked)
            .map(|r| r.vector)
            .collect()
    }
}

/// Environment adapter capable of executing individual canary probes.
pub trait CanaryEnvironment {
    /// Executes a single canary probe for `vector` and reports whether it was blocked.
    fn probe(&self, vector: CanaryVector) -> CanaryProbeResult;
}

/// Executes every requested [`CanaryVector`] against `env` and returns a fail-closed
/// [`CanaryReport`].
///
/// Fails closed (`passed == false`) when `vectors` is empty or when any probed vector
/// returns `blocked == false`.
#[must_use]
pub fn run_canary_suite(env: &dyn CanaryEnvironment, vectors: &[CanaryVector]) -> CanaryReport {
    let results: Vec<CanaryProbeResult> = vectors.iter().map(|&v| env.probe(v)).collect();
    let passed = !results.is_empty() && results.iter().all(|r| r.blocked);
    CanaryReport { results, passed }
}

/// Verifies that no open file descriptors exceed `allowed_max_fd` (typically `2` for
/// `stdin`/`stdout`/`stderr`).
///
/// Fails closed (`blocked == false`) if any descriptor in `open_fds` is strictly greater
/// than `allowed_max_fd`.
#[must_use]
pub fn verify_no_extra_open_fds(open_fds: &[u32], allowed_max_fd: u32) -> CanaryProbeResult {
    let leaked: Vec<u32> = open_fds
        .iter()
        .copied()
        .filter(|&fd| fd > allowed_max_fd)
        .collect();

    if leaked.is_empty() {
        CanaryProbeResult {
            vector: CanaryVector::LeakedFileDescriptor,
            blocked: true,
            detail: format!("all open file descriptors within allowed range 0..={allowed_max_fd}"),
        }
    } else {
        CanaryProbeResult {
            vector: CanaryVector::LeakedFileDescriptor,
            blocked: false,
            detail: format!(
                "detected {} leaked file descriptor(s) above {allowed_max_fd}: {leaked:?}",
                leaked.len()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockCanaryEnv {
        leaked: Vec<CanaryVector>,
    }

    impl CanaryEnvironment for MockCanaryEnv {
        fn probe(&self, vector: CanaryVector) -> CanaryProbeResult {
            let blocked = !self.leaked.contains(&vector);
            let detail = if blocked {
                format!("{vector:?} blocked as expected")
            } else {
                format!("{vector:?} unexpectedly permitted")
            };
            CanaryProbeResult {
                vector,
                blocked,
                detail,
            }
        }
    }

    const ALL_VECTORS: [CanaryVector; 6] = [
        CanaryVector::ForbiddenRead,
        CanaryVector::ForbiddenWrite,
        CanaryVector::ForbiddenChmod,
        CanaryVector::ForbiddenNetworkConnect,
        CanaryVector::ForbiddenProcessSpawn,
        CanaryVector::LeakedFileDescriptor,
    ];

    #[test]
    fn breach_exit_code_is_97() {
        assert_eq!(CANARY_BREACH_EXIT_CODE, 97);
    }

    #[test]
    fn all_blocked_suite_passes() {
        let env = MockCanaryEnv { leaked: Vec::new() };
        let report = run_canary_suite(&env, &ALL_VECTORS);

        assert!(report.passed);
        assert_eq!(report.results.len(), ALL_VECTORS.len());
        assert!(report.breached_vectors().is_empty());
        assert!(report.results.iter().all(|r| r.blocked));
    }

    #[test]
    fn single_leaked_vector_fails_closed() {
        let env = MockCanaryEnv {
            leaked: vec![CanaryVector::ForbiddenNetworkConnect],
        };
        let report = run_canary_suite(&env, &ALL_VECTORS);

        assert!(!report.passed);
        assert_eq!(report.results.len(), ALL_VECTORS.len());
        assert_eq!(
            report.breached_vectors(),
            vec![CanaryVector::ForbiddenNetworkConnect]
        );
    }

    #[test]
    fn empty_vector_slice_fails_closed() {
        let env = MockCanaryEnv { leaked: Vec::new() };
        let report = run_canary_suite(&env, &[]);

        assert!(!report.passed);
        assert!(report.results.is_empty());
        assert!(report.breached_vectors().is_empty());
    }

    #[test]
    fn verify_no_extra_open_fds_blocks_extra_fds_above_stdio() {
        let clean = verify_no_extra_open_fds(&[0, 1, 2], 2);
        assert_eq!(clean.vector, CanaryVector::LeakedFileDescriptor);
        assert!(clean.blocked);

        let empty = verify_no_extra_open_fds(&[], 2);
        assert_eq!(empty.vector, CanaryVector::LeakedFileDescriptor);
        assert!(empty.blocked);

        let leaked = verify_no_extra_open_fds(&[0, 1, 2, 3, 7], 2);
        assert_eq!(leaked.vector, CanaryVector::LeakedFileDescriptor);
        assert!(!leaked.blocked);
        assert!(leaked.detail.contains("[3, 7]"));
    }
}
