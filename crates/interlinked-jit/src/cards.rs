/// A compact, high-signal behavioral guardrail injected on demand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JitCard {
    pub id: &'static str,
    pub title: &'static str,
    pub trigger: &'static str,
    pub lines: &'static [&'static str],
}

/// Maximum number of JIT cards returned per tool event to avoid context spam.
pub(crate) const MAX_CARDS_PER_EVENT: usize = 2;

/// All 13 built-in JIT micro-cards ordered in deterministic priority order.
pub(crate) const ALL_CARDS: [JitCard; 13] = [
    JitCard {
        id: "constitution-edit-guard",
        title: "Constitution Edit Guard",
        trigger: "Editing AGENTS.md, .agents/interlinked.toml, or .agents/autonomy.json",
        lines: &[
            "Treat as human-declared constitution; propose edits explicitly, never silently rewrite.",
            "Keep root `AGENTS.md` < 100 lines; offload domain detail to `.agents/`.",
        ],
    },
    JitCard {
        id: "stuck-loop-two-hypotheses",
        title: "2-Hypothesis Stop Rule",
        trigger: "Two or more consecutive failures on the current task",
        lines: &[
            "2-hypothesis stop rule: halt trial-and-error patching immediately.",
            "Isolate a minimal reproduction and inspect root cause before next edit.",
        ],
    },
    JitCard {
        id: "rust-unsafe-block",
        title: "Rust Unsafe Soundness",
        trigger: "Rust source containing `unsafe {` or `unsafe fn`",
        lines: &[
            "Add `// SAFETY:` precondition proof above every `unsafe` block.",
            "Never mark `unsafe fn` solely for an unsafe body; only for caller invariants.",
            "Verify memory soundness with `cargo +nightly miri test`.",
        ],
    },
    JitCard {
        id: "ffi-nullability-lifetime",
        title: "FFI Nullability & Lifetimes",
        trigger: "Rust FFI (`extern \"C\"`, `extern \"system\"`, `*mut`, `*const`)",
        lines: &[
            "Check OS/FFI pointers for null even when documented non-null.",
            "Guarantee pointers outlive async OS/callback use; assert `#[repr(C)]` layout.",
        ],
    },
    JitCard {
        id: "crypto-constant-time",
        title: "Constant-Time Crypto",
        trigger: "Crypto/auth comparison or secret buffer allocation",
        lines: &[
            "Use constant-time comparison (`subtle`/fixed-time), never `==` on secrets.",
            "Zeroize secret buffers on drop and never log key material.",
        ],
    },
    JitCard {
        id: "python-security-sink",
        title: "Python Security Sinks",
        trigger: "Python file with shell=True, pickle.load, eval(, exec(, or unsafe yaml.load(",
        lines: &[
            "Use argv list + `timeout=` (`shell=False`) for subprocesses.",
            "Use safe formats (`json`/`safetensors`) and `yaml.safe_load` over `pickle`/`eval`/`exec`.",
        ],
    },
    JitCard {
        id: "shell-ci-pinning",
        title: "CI Pinning & Injection",
        trigger: "Workflow file with unpinned `@v*` action or `${{ github.event.* }}`",
        lines: &[
            "Pin `uses:` Actions to 40-char commit SHAs and declare minimal `permissions:`.",
            "Never interpolate untrusted `${{ github.event.* }}` in `run:`; pass via `env:`.",
        ],
    },
    JitCard {
        id: "sql-migration-ddl",
        title: "Zero-Downtime SQL DDL",
        trigger: "SQL/migration DDL with ALTER/DROP or non-concurrent CREATE INDEX",
        lines: &[
            "Use Expand-and-Contract zero-downtime DDL; never mutate committed migrations.",
            "Build indexes `CONCURRENTLY` to avoid table-wide write locks.",
        ],
    },
    JitCard {
        id: "rust-async-lock",
        title: "Async Mutex Discipline",
        trigger: "Rust source combining `std::sync::Mutex` and `.await`",
        lines: &[
            "Never hold a `std::sync::Mutex` guard across `.await`.",
            "Finish state transitions and drop locks before notifying callbacks.",
        ],
    },
    JitCard {
        id: "rust-unwrap-prod",
        title: "No Production Panics",
        trigger: "Production Rust file containing `.unwrap()`, `.expect(`, or `panic!(`",
        lines: &[
            "Propagate typed errors with `?` and `.get()` instead of `.unwrap()`/`.expect()`/`panic!()`.",
            "Keep panicking assertions strictly inside `#[cfg(test)]` or `tests/`.",
        ],
    },
    JitCard {
        id: "floor-guard-ratchet",
        title: "Floor-Guard Suppression & Skip Ratchet",
        trigger: "Test skip (.skip, #[ignore], pytest.mark.skip) or inline lint/type suppression",
        lines: &[
            "Never pass gates via test skips (`.skip`, `#[ignore]`, `pytest.mark.skip`).",
            "Fix root causes instead of adding `@ts-ignore`, `eslint-disable`, `nosemgrep`, or `#[allow(`.",
        ],
    },
    JitCard {
        id: "dependency-manifest",
        title: "Dependency & License Gate",
        trigger: "Editing Cargo.toml, package.json, pyproject.toml, or go.mod",
        lines: &[
            "3-Zone Build-vs-Buy: reject micro-deps for <100L stdlib logic.",
            "Verify SPDX license allowlist (no copyleft contamination) and commit lockfile.",
        ],
    },
    JitCard {
        id: "ui-a11y-clickable-div",
        title: "Semantic Interactive UI",
        trigger: "UI template with click handler on `<div>` or `<span>`",
        lines: &[
            "Use native `<button>`/`<a>` instead of clickable `<div>`/`<span>`.",
            "Preserve Tab/Enter/Esc + `:focus-visible`; verify role/name in a11y tree.",
        ],
    },
];
