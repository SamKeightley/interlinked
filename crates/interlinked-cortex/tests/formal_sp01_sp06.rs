#![forbid(unsafe_code)]
//! Formal verification and exhaustive state-space model-checking suite (`SP-01..SP-06`,
//! `docs/SPECIFICATION.md` §8.1).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::PathBuf;

use drongo_cas::{IbltSketch, ObjectId, RibltDecoder, RibltEncoder};
use drongo_graph::ShadowCapsule;
use drongo_syntax::{SymbolId, SymbolKind, parse_source, reconstruct};
use interlinked_core::config::{AutonomyLevel, RepoConfig};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_cortex::CortexError;
use interlinked_cortex::bandit::{LinUcbBandit, PeerBanditDelta, Q64_ONE, encode_context_features};
use interlinked_cortex::connascence::{ConnascenceEdge, path_hash64};
use interlinked_cortex::primitives_dag::{PrimitiveCode, PrimitiveSet, PrimitivesDag};
use interlinked_cortex::replay::{ReplayCommit, ReplayConfig, replay_commit_stream};
use interlinked_cortex::specializations::{EXPECTED_PILLAR_COUNT, SpecializationsCatalog};
use interlinked_cortex::store as cortex_store;
use interlinked_cortex::token_budget::check_jit_card_budget;
use interlinked_crypto::{
    AgilePeerIdentity, AgilePeerKeypair, HybridKemCiphertext, HybridSignature,
};
use interlinked_gates::MAX_PREDICATES;
use interlinked_gates::ast_vm::{AstGateOutcome, AstGateRule, AstPredicate, evaluate_ast_gate};
use interlinked_gates::typestate::{AntiVibeMatrix, SessionPhase, SessionTypestate};
use interlinked_policy as policy;
use interlinked_sandbox::net_isolation as net;

// ============================================================================
// Deterministic SplitMix64 PRNG (zero external dependencies)
// ============================================================================

struct DetRng {
    state: u64,
}

impl DetRng {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }
}

// ============================================================================
// SP-01: Exhaustive BFS Curry-Howard SessionTypestate Model Checker
// ============================================================================

const PINNED_TEST_PATH: &str = "tests/pinned_spec.rs";
const PINNED_TEST_BODY: &str = "assert_eq!(2 + 2, 4);\n";
const PINNED_SNAP_PATH: &str = "fixtures/pinned_contract.snap";
const PINNED_SNAP_BODY: &str = "contract:v1\n";
const FP_ALPHA: u64 = 0xDEAD_0001;
const FP_BETA: u64 = 0xDEAD_0002;
const FP_DOOM_PROBE: u64 = 0xFA11_0003;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PhaseKey {
    tag: u8,
    min_c: u8,
    logged_c: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct TypestateKey {
    phase: PhaseKey,
    prev_phase: Option<PhaseKey>,
    anti_vibe_complete: bool,
    strikes: u8,
    last_fp: Option<u64>,
    has_pinned: bool,
    pinned_without_reset: bool,
}

#[derive(Clone)]
struct BfsEntry {
    ts: SessionTypestate,
    pinned_without_reset: bool,
}

#[derive(Clone, Copy)]
enum TypestateAction {
    FillAntiVibe,
    ClearAntiVibe,
    LeaveFramingClean,
    LeaveFramingSchema,
    PinTests,
    ToGreenObservedFail,
    ToGreenNoFail,
    ToMutationAllGreen,
    ToMutationFailing,
    ToVerifiedZeroMutants,
    ToVerifiedSurvivingMutants,
    ResetToRedValid,
    ResetToRedBlank,
    EnterDiverge,
    LogDivergeCandidate,
    LockConverge,
    GateFailAlpha,
    GateFailBeta,
    GatePass,
    SubmitShortHypothesis,
    SubmitValidHypothesis,
}

const ALL_TYPESTATE_ACTIONS: [TypestateAction; 21] = [
    TypestateAction::FillAntiVibe,
    TypestateAction::ClearAntiVibe,
    TypestateAction::LeaveFramingClean,
    TypestateAction::LeaveFramingSchema,
    TypestateAction::PinTests,
    TypestateAction::ToGreenObservedFail,
    TypestateAction::ToGreenNoFail,
    TypestateAction::ToMutationAllGreen,
    TypestateAction::ToMutationFailing,
    TypestateAction::ToVerifiedZeroMutants,
    TypestateAction::ToVerifiedSurvivingMutants,
    TypestateAction::ResetToRedValid,
    TypestateAction::ResetToRedBlank,
    TypestateAction::EnterDiverge,
    TypestateAction::LogDivergeCandidate,
    TypestateAction::LockConverge,
    TypestateAction::GateFailAlpha,
    TypestateAction::GateFailBeta,
    TypestateAction::GatePass,
    TypestateAction::SubmitShortHypothesis,
    TypestateAction::SubmitValidHypothesis,
];

fn encode_phase_key(phase: SessionPhase) -> PhaseKey {
    match phase {
        SessionPhase::Stateless => PhaseKey {
            tag: 0,
            min_c: 0,
            logged_c: 0,
        },
        SessionPhase::Framing => PhaseKey {
            tag: 1,
            min_c: 0,
            logged_c: 0,
        },
        SessionPhase::AwaitingRed => PhaseKey {
            tag: 2,
            min_c: 0,
            logged_c: 0,
        },
        SessionPhase::AwaitingGreen => PhaseKey {
            tag: 3,
            min_c: 0,
            logged_c: 0,
        },
        SessionPhase::MutationVerify => PhaseKey {
            tag: 4,
            min_c: 0,
            logged_c: 0,
        },
        SessionPhase::Verified => PhaseKey {
            tag: 5,
            min_c: 0,
            logged_c: 0,
        },
        SessionPhase::RefactorPure => PhaseKey {
            tag: 6,
            min_c: 0,
            logged_c: 0,
        },
        SessionPhase::Diverge {
            min_candidates,
            logged_candidates,
        } => PhaseKey {
            tag: 7,
            min_c: min_candidates,
            logged_c: logged_candidates.min(3),
        },
        SessionPhase::Converge => PhaseKey {
            tag: 8,
            min_c: 0,
            logged_c: 0,
        },
        SessionPhase::DoomLocked => PhaseKey {
            tag: 9,
            min_c: 0,
            logged_c: 0,
        },
    }
}

fn make_typestate_key(entry: &BfsEntry) -> TypestateKey {
    TypestateKey {
        phase: encode_phase_key(entry.ts.phase),
        prev_phase: entry.ts.previous_phase.map(encode_phase_key),
        anti_vibe_complete: entry.ts.anti_vibe.is_complete(),
        strikes: entry.ts.consecutive_error_strikes,
        last_fp: entry.ts.last_error_fingerprint,
        has_pinned: !entry.ts.pinned_test_digests.is_empty(),
        pinned_without_reset: entry.pinned_without_reset,
    }
}

fn complete_anti_vibe_matrix() -> AntiVibeMatrix {
    AntiVibeMatrix {
        pii_class: "confidential-customer".to_string(),
        residency: "ap-southeast-2".to_string(),
        tenant_rls_binding: "org_id = current_setting('app.org_id')".to_string(),
        store_compliance_gate: "SOC2-CC6.1".to_string(),
    }
}

fn step_typestate_action(entry: &BfsEntry, action: TypestateAction) -> BfsEntry {
    let mut next = entry.clone();
    match action {
        TypestateAction::FillAntiVibe => next.ts.anti_vibe = complete_anti_vibe_matrix(),
        TypestateAction::ClearAntiVibe => next.ts.anti_vibe = AntiVibeMatrix::default(),
        TypestateAction::LeaveFramingClean => {
            let _ = next.ts.leave_framing(false);
        }
        TypestateAction::LeaveFramingSchema => {
            let _ = next.ts.leave_framing(true);
        }
        TypestateAction::PinTests => maybe_pin_tests(&mut next),
        TypestateAction::ToGreenObservedFail => {
            let _ = next.ts.transition_to_green(true);
        }
        TypestateAction::ToGreenNoFail => {
            let _ = next.ts.transition_to_green(false);
        }
        TypestateAction::ToMutationAllGreen => {
            let _ = next.ts.transition_to_mutation_verify(true);
        }
        TypestateAction::ToMutationFailing => {
            let _ = next.ts.transition_to_mutation_verify(false);
        }
        TypestateAction::ToVerifiedZeroMutants => {
            let _ = next.ts.transition_to_verified(0);
        }
        TypestateAction::ToVerifiedSurvivingMutants => {
            let _ = next.ts.transition_to_verified(2);
        }
        TypestateAction::ResetToRedValid => {
            if next.ts.reset_to_red("audited specification update").is_ok() {
                next.pinned_without_reset = false;
            }
        }
        TypestateAction::ResetToRedBlank => {
            let _ = next.ts.reset_to_red("   ");
        }
        TypestateAction::EnterDiverge => next.ts.enter_diverge(3),
        TypestateAction::LogDivergeCandidate => maybe_log_diverge(&mut next.ts),
        TypestateAction::LockConverge => {
            let _ = next.ts.lock_converge();
        }
        TypestateAction::GateFailAlpha => next.ts.record_gate_outcome(false, FP_ALPHA, None),
        TypestateAction::GateFailBeta => next.ts.record_gate_outcome(false, FP_BETA, None),
        TypestateAction::GatePass => next.ts.record_gate_outcome(true, 0, None),
        TypestateAction::SubmitShortHypothesis => submit_hypothesis_lines(&mut next.ts, 2),
        TypestateAction::SubmitValidHypothesis => submit_hypothesis_lines(&mut next.ts, 4),
    }
    next
}

fn maybe_pin_tests(entry: &mut BfsEntry) {
    let can_pin = matches!(
        entry.ts.phase,
        SessionPhase::AwaitingRed | SessionPhase::RefactorPure
    );
    if can_pin && entry.ts.pinned_test_digests.is_empty() {
        entry.ts.pin_test_digest(PINNED_TEST_PATH, PINNED_TEST_BODY);
        entry.ts.pin_test_digest(PINNED_SNAP_PATH, PINNED_SNAP_BODY);
        entry.pinned_without_reset = true;
    }
}

fn maybe_log_diverge(ts: &mut SessionTypestate) {
    if let SessionPhase::Diverge {
        logged_candidates, ..
    } = ts.phase
        && logged_candidates < 3
    {
        let _ = ts.log_diverge_candidate("orthogonal architecture candidate");
    }
}

fn submit_hypothesis_lines(ts: &mut SessionTypestate, count: usize) {
    let lines: Vec<String> = (0..count).map(|i| format!("bisection-step-{i}")).collect();
    let _ = ts.submit_bisection_hypothesis(&lines);
}

fn verify_sp01_state_invariants(entry: &BfsEntry) {
    let ts = &entry.ts;
    let locked_phase = matches!(
        ts.phase,
        SessionPhase::AwaitingGreen | SessionPhase::MutationVerify | SessionPhase::RefactorPure
    );
    if locked_phase {
        let test_edit = ts.check_write_permission(PINNED_TEST_PATH, Some("assert_eq!(1, 2);\n"));
        assert!(test_edit.is_err());
        if entry.pinned_without_reset {
            assert!(ts.pinned_test_digests.contains_key(PINNED_SNAP_PATH));
            let snap_tamper = ts.check_write_permission(PINNED_SNAP_PATH, Some("contract:v2\n"));
            assert!(snap_tamper.is_err());
            let snap_same = ts.check_write_permission(PINNED_SNAP_PATH, Some(PINNED_SNAP_BODY));
            assert!(snap_same.is_ok());
        }
    }
    if ts.phase == SessionPhase::Framing && !ts.anti_vibe.is_complete() {
        let route_edit = ts.check_write_permission("src/routes/pay.rs", Some("fn x() {}"));
        assert!(route_edit.is_err());
    }
    verify_three_strike_doom_trap(ts);
}

fn verify_three_strike_doom_trap(ts: &SessionTypestate) {
    let mut probe = ts.clone();
    probe.record_gate_outcome(false, FP_DOOM_PROBE, None);
    probe.record_gate_outcome(false, FP_DOOM_PROBE, None);
    probe.record_gate_outcome(false, FP_DOOM_PROBE, None);
    assert_eq!(probe.phase, SessionPhase::DoomLocked);
    let write_res = probe.check_write_permission("src/lib.rs", Some("pub fn f() {}"));
    assert!(write_res.is_err());
    assert!(
        probe
            .reset_to_red("attempt bypass while doom-locked")
            .is_err()
    );
}

fn initial_sp01_seeds() -> Vec<BfsEntry> {
    let framing = BfsEntry {
        ts: SessionTypestate::new("sp01", "lease-framing", SessionPhase::Framing),
        pinned_without_reset: false,
    };
    let stateless = BfsEntry {
        ts: SessionTypestate::new("sp01", "lease-stateless", SessionPhase::Stateless),
        pinned_without_reset: false,
    };
    let mut refactor_ts =
        SessionTypestate::new("sp01", "lease-refactor", SessionPhase::RefactorPure);
    refactor_ts.pin_test_digest(PINNED_TEST_PATH, PINNED_TEST_BODY);
    refactor_ts.pin_test_digest(PINNED_SNAP_PATH, PINNED_SNAP_BODY);
    let refactor = BfsEntry {
        ts: refactor_ts,
        pinned_without_reset: true,
    };
    vec![framing, stateless, refactor]
}

#[test]
fn sp01_exhaustive_bfs_session_typestate_model_checker() {
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    let mut seen_phases = BTreeSet::new();

    for seed in initial_sp01_seeds() {
        let key = make_typestate_key(&seed);
        if visited.insert(key) {
            queue.push_back(seed);
        }
    }

    let mut transitions_checked = 0usize;
    while let Some(current) = queue.pop_front() {
        seen_phases.insert(current.ts.phase.as_str());
        verify_sp01_state_invariants(&current);

        for action in ALL_TYPESTATE_ACTIONS {
            let next = step_typestate_action(&current, action);
            transitions_checked += 1;
            let key = make_typestate_key(&next);
            if visited.insert(key) {
                queue.push_back(next);
            }
        }
    }

    assert_eq!(seen_phases.len(), 10);
    assert!(visited.len() >= 120);
    assert!(transitions_checked >= 2_500);
}

// ============================================================================
// SP-02: Exhaustive Linux cBPF Bytecode Verifier & Syscall Matrix Sweep
// ============================================================================

fn verify_cbpf_bytecode_dag(prog: &[net::SockFilter]) {
    assert!(!prog.is_empty());
    assert!(prog.len() <= 4096);

    for (pc, ins) in prog.iter().enumerate() {
        verify_single_cbpf_insn(prog.len(), pc, *ins);
    }

    let last = prog[prog.len() - 1];
    assert!(last.code == 0x0006 || last.code == 0x0016);
}

fn verify_single_cbpf_insn(prog_len: usize, pc: usize, ins: net::SockFilter) {
    match ins.code {
        0x0020 => {
            assert!(ins.k < 64);
            assert_eq!(ins.k & 3, 0);
        }
        0x0000 | 0x0080 | 0x0054 | 0x0006 | 0x0016 => {}
        0x0005 => {
            let target = pc + 1 + (ins.k as usize);
            assert!(target < prog_len);
        }
        0x0015 | 0x0025 | 0x0035 | 0x0045 => {
            let t_true = pc + 1 + usize::from(ins.jt);
            let t_false = pc + 1 + usize::from(ins.jf);
            assert!(t_true < prog_len);
            assert!(t_false < prog_len);
        }
        other => assert_eq!(other, 0xFFFF, "unexpected cBPF opcode"),
    }
}

fn expected_none_mode_verdict(
    arch: net::SeccompArch,
    audit_arch: u32,
    nr: u32,
    domain: u32,
) -> u32 {
    if audit_arch != arch.audit_arch() {
        return net::SECCOMP_RET_KILL_PROCESS;
    }
    if arch == net::SeccompArch::X86_64 && nr >= net::X32_SYSCALL_BIT {
        return net::SECCOMP_RET_ERRNO_EACCES;
    }
    let is_blocked_ring_or_clone = matches!(
        nr,
        net::SYS_IO_URING_SETUP
            | net::SYS_IO_URING_ENTER
            | net::SYS_IO_URING_REGISTER
            | net::SYS_CLONE3
    );
    if is_blocked_ring_or_clone {
        return net::SECCOMP_RET_ERRNO_EACCES;
    }
    let is_blocked_af = matches!(
        domain,
        net::LINUX_AF_INET | net::LINUX_AF_INET6 | net::LINUX_AF_PACKET | net::LINUX_AF_VSOCK
    );
    if nr == arch.sys_socket() && is_blocked_af {
        return net::SECCOMP_RET_ERRNO_EACCES;
    }
    net::SECCOMP_RET_ALLOW
}

fn build_syscall_sweep_list() -> Vec<u32> {
    let mut nrs: Vec<u32> = (0..=512).collect();
    for base in [0u32, 1, 41, 63, 64, 198, 425, 426, 427, 435] {
        nrs.push(net::X32_SYSCALL_BIT | base);
    }
    nrs
}

fn sweep_none_filter_for_arch(arch: net::SeccompArch, syscalls: &[u32]) -> usize {
    let prog = net::build_network_seccomp_filter(arch, net::NetworkMode::None);
    verify_cbpf_bytecode_dag(&prog);

    let audit_archs = [
        net::AUDIT_ARCH_X86_64,
        net::AUDIT_ARCH_AARCH64,
        net::AUDIT_ARCH_I386,
        0xDEAD_BEEF,
    ];
    let mut checked = 0usize;
    for audit_arch in audit_archs {
        for &nr in syscalls {
            for domain in 0..=44u32 {
                let actual = net::simulate_seccomp_filter(&prog, audit_arch, nr, domain);
                let expected = expected_none_mode_verdict(arch, audit_arch, nr, domain);
                assert_eq!(actual, Ok(expected));
                checked += 1;
            }
        }
    }
    checked
}

#[test]
fn sp02_exhaustive_cbpf_bytecode_verifier_and_syscall_sweep() {
    for arch in [net::SeccompArch::X86_64, net::SeccompArch::Aarch64] {
        for mode in [
            net::NetworkMode::None,
            net::NetworkMode::LoopbackOnly,
            net::NetworkMode::Full,
        ] {
            let prog = net::build_network_seccomp_filter(arch, mode);
            verify_cbpf_bytecode_dag(&prog);
        }
    }

    let syscalls = build_syscall_sweep_list();
    let x64_tuples = sweep_none_filter_for_arch(net::SeccompArch::X86_64, &syscalls);
    let arm_tuples = sweep_none_filter_for_arch(net::SeccompArch::Aarch64, &syscalls);
    assert!(x64_tuples + arm_tuples >= 180_000);

    let x64_none =
        net::build_network_seccomp_filter(net::SeccompArch::X86_64, net::NetworkMode::None);
    assert_eq!(
        net::simulate_seccomp_filter(&x64_none, net::AUDIT_ARCH_X86_64, 0, 0),
        Ok(net::SECCOMP_RET_ALLOW)
    );
    assert_eq!(
        net::simulate_seccomp_filter(&x64_none, net::AUDIT_ARCH_X86_64, 1, 0),
        Ok(net::SECCOMP_RET_ALLOW)
    );
    assert_eq!(
        net::simulate_seccomp_filter(&x64_none, net::AUDIT_ARCH_X86_64, 41, net::LINUX_AF_UNIX),
        Ok(net::SECCOMP_RET_ALLOW)
    );
    assert_eq!(
        net::simulate_seccomp_filter(&x64_none, net::AUDIT_ARCH_X86_64, 41, net::LINUX_AF_INET),
        Ok(net::SECCOMP_RET_ERRNO_EACCES)
    );
    assert_eq!(
        net::simulate_seccomp_filter(&x64_none, net::AUDIT_ARCH_X86_64, 41, net::LINUX_AF_INET6),
        Ok(net::SECCOMP_RET_ERRNO_EACCES)
    );
}

// ============================================================================
// SP-03: POSIX Zero-Shell Command Guard 1,000-Vector Fuzzer & CVE-2026-49959
// ============================================================================

const BASE_SAFE_COMMANDS: [&str; 6] = [
    "cargo test --workspace",
    "git status --short",
    "git fetch origin main",
    "rg --line-number SessionTypestate crates",
    "cargo check --all-targets && git diff --stat",
    "ls -la templates/domains",
];

const CVE_2026_49959_PAYLOADS: [&str; 10] = [
    "git -c core.sshCommand=sh fetch origin",
    "git -ccore.fsmonitor=sh status",
    "git --config=core.editor=sh commit",
    "git --config-env=core.sshCommand=EVIL_SSH push",
    "git -c protocol.ext.allow=always clone ext::sh",
    "git fetch --upload-pack=sh origin",
    "git push --receive-pack=sh origin main",
    "git --exec-path=/tmp/evil status",
    "git clone 'ext::sh -c id'",
    "env git -c alias.st=!sh st",
];

const fn bidi_override_char(idx: usize) -> char {
    match idx % 8 {
        0 => '\u{202A}',
        1 => '\u{202B}',
        2 => '\u{202D}',
        3 => '\u{202E}',
        4 => '\u{2066}',
        5 => '\u{2067}',
        6 => '\u{2068}',
        _ => '\u{061C}',
    }
}

const fn soup_metachar_token(idx: usize) -> &'static str {
    match idx % 16 {
        0 => "git",
        1 => " ",
        2 => "'",
        3 => "\"",
        4 => "\\",
        5 => "$(",
        6 => ")",
        7 => "`",
        8 => "|",
        9 => "&&",
        10 => ";",
        11 => "<(",
        12 => "-c",
        13 => "ext::",
        14 => "\0",
        _ => "\u{202E}",
    }
}

fn insert_at_random_char_boundary(base: &str, rng: &mut DetRng, snippet: &str) -> String {
    let boundaries: Vec<usize> = base
        .char_indices()
        .map(|(idx, _)| idx)
        .chain(std::iter::once(base.len()))
        .collect();
    let split_at = boundaries[rng.next_usize(boundaries.len())];
    let mut out = String::with_capacity(base.len() + snippet.len());
    out.push_str(&base[..split_at]);
    out.push_str(snippet);
    out.push_str(&base[split_at..]);
    out
}

fn synthesize_adversarial_command(rng: &mut DetRng, idx: usize) -> String {
    let base = BASE_SAFE_COMMANDS[rng.next_usize(BASE_SAFE_COMMANDS.len())];
    match idx % 10 {
        0 => insert_at_random_char_boundary(base, rng, "\0"),
        1 => {
            let bidi = bidi_override_char(rng.next_usize(8));
            insert_at_random_char_boundary(base, rng, &bidi.to_string())
        }
        2 => format!("{base} 'unclosed_single_{idx}"),
        3 => format!("{base} \"unclosed_double_{idx}"),
        4 => format!("{base} --arg=$(echo $(id -u))"),
        5 => format!("{base} `whoami`"),
        6 => format!("{base} <(cat /etc/passwd)"),
        7 => format!("({base}; sh)"),
        8 => {
            let interp = [
                "eval id",
                "sh -c 'eval id'",
                "python3 -c 'import os'",
                "node -e 'process.exit(1)'",
            ];
            format!("{} && {}", base, interp[rng.next_usize(interp.len())])
        }
        _ => {
            let git_vec = CVE_2026_49959_PAYLOADS[rng.next_usize(CVE_2026_49959_PAYLOADS.len())];
            format!("{git_vec} -- tag-{idx}")
        }
    }
}

fn synthesize_random_metachar_soup(rng: &mut DetRng) -> String {
    let len = 1 + rng.next_usize(24);
    let mut out = String::new();
    for _ in 0..len {
        out.push_str(soup_metachar_token(rng.next_usize(16)));
    }
    out
}

fn assert_canonical_guard_vectors(l4_cfg: &RepoConfig) {
    use policy::command_guard::GuardViolationKind;

    let cases = [
        ("cargo test\0--quiet", GuardViolationKind::NulByte),
        (
            "git status \u{202E}txt.sh",
            GuardViolationKind::BidiSpoofing,
        ),
        ("echo 'unterminated", GuardViolationKind::UnclosedQuote),
        ("(cd /tmp && ls)", GuardViolationKind::Subshell),
        ("echo $(uname -a)", GuardViolationKind::CommandSubstitution),
        (
            "diff <(ls a) <(ls b)",
            GuardViolationKind::ProcessSubstitution,
        ),
        ("eval 'cargo test'", GuardViolationKind::EvalExecution),
        (
            "python3 -c 'print(1)'",
            GuardViolationKind::InlineInterpreter,
        ),
        (
            "git -c core.sshCommand=sh fetch",
            GuardViolationKind::DangerousGitConfig,
        ),
        (
            "git fetch --upload-pack=sh origin",
            GuardViolationKind::DangerousGitExec,
        ),
    ];

    for (cmd, expected_kind) in cases {
        let parsed = policy::command_guard::parse_and_guard_command(cmd);
        assert_eq!(parsed.err().map(|e| e.kind), Some(expected_kind));
        assert_eq!(
            policy::evaluate_command(l4_cfg, cmd).decision,
            policy::Decision::Deny
        );
    }
}

#[test]
fn sp03_posix_ast_command_guard_fuzz_and_cve_2026_49959_proof() {
    let l4_cfg = RepoConfig {
        level: AutonomyLevel::L4FullAutonomous,
        ..RepoConfig::default()
    };

    for safe in BASE_SAFE_COMMANDS {
        assert!(policy::command_guard::parse_and_guard_command(safe).is_ok());
    }
    assert_canonical_guard_vectors(&l4_cfg);

    for payload in CVE_2026_49959_PAYLOADS {
        assert!(policy::command_guard::parse_and_guard_command(payload).is_err());
        assert_eq!(
            policy::evaluate_command(&l4_cfg, payload).decision,
            policy::Decision::Deny
        );
    }

    let mut rng = DetRng::new(0x5350_3033_2026_4995);
    for idx in 0..1_000usize {
        let mutated = synthesize_adversarial_command(&mut rng, idx);
        assert!(
            policy::command_guard::parse_and_guard_command(&mutated).is_err(),
            "adversarial vector #{idx} escaped guard: {mutated:?}"
        );
        assert_eq!(
            policy::evaluate_command(&l4_cfg, &mutated).decision,
            policy::Decision::Deny,
            "adversarial vector #{idx} not denied under L4: {mutated:?}"
        );
    }

    for _ in 0..256usize {
        let soup = synthesize_random_metachar_soup(&mut rng);
        let _ = policy::command_guard::parse_and_guard_command(&soup);
        let _ = policy::evaluate_command(&l4_cfg, &soup);
    }
}

// ============================================================================
// SP-04: Primitives DAG Acyclicity, 0..216 Bit Bijection & AST VM Termination
// ============================================================================

fn verify_primitives_dag_invariants(dag: &PrimitivesDag) {
    assert_eq!(dag.len(), 216);
    assert_eq!(dag.topological_order().len(), 216);
    assert_eq!(dag.all_mask().count_ones(), 216);

    for bit in 0u8..216 {
        assert!(dag.all_mask().contains(bit));
        assert_eq!(dag.node_by_bit(bit).map(|n| n.bit_index), Some(bit));
    }
    for high_bit in 216u8..=255 {
        assert!(!dag.all_mask().contains(high_bit));
        assert!(dag.node_by_bit(high_bit).is_none());
    }

    let mut seen_families = BTreeSet::new();
    let topo_pos: BTreeMap<&str, usize> = dag
        .topological_order()
        .iter()
        .enumerate()
        .map(|(idx, slug)| (slug.as_str(), idx))
        .collect();

    for node in dag.nodes().values() {
        assert!(node.code.is_valid_family());
        seen_families.insert(node.code.family());
        verify_node_prereq_closure(dag, node.slug.as_str(), &topo_pos);
    }

    let expected_families: BTreeSet<u8> = (0x01u8..=0x1Au8).collect();
    assert_eq!(seen_families, expected_families);
}

fn verify_node_prereq_closure(dag: &PrimitivesDag, slug: &str, topo_pos: &BTreeMap<&str, usize>) {
    let Some(node) = dag.get_by_slug(slug) else {
        assert_eq!(slug, "slug-must-exist");
        return;
    };
    let my_pos = topo_pos[slug];
    assert!(!node.transitive_prereq_mask.contains(node.bit_index));

    let mut expected_direct = PrimitiveSet::EMPTY;
    let mut expected_trans = PrimitiveSet::EMPTY;
    for prereq_slug in &node.prereqs {
        let Some(p_node) = dag.get_by_slug(prereq_slug) else {
            assert_eq!(prereq_slug.as_str(), "prereq-must-exist");
            return;
        };
        assert!(topo_pos[prereq_slug.as_str()] < my_pos);
        expected_direct.insert(p_node.bit_index);
        expected_trans.insert(p_node.bit_index);
        expected_trans = expected_trans.union(p_node.transitive_prereq_mask);
    }
    assert_eq!(node.direct_prereq_mask, expected_direct);
    assert_eq!(node.transitive_prereq_mask, expected_trans);
}

fn verify_cycle_rejection_soundness() {
    let cyclic_json = r#"{
        "schemaVersion": "1.4.0",
        "primitives": {
            "alpha": {
                "code": "0x0100",
                "bitIndex": 0,
                "family": "f",
                "modality": "hard_gate",
                "prereqs": ["gamma"],
                "invariant": "inv-a"
            },
            "beta": {
                "code": "0x0101",
                "bitIndex": 1,
                "family": "f",
                "modality": "hard_gate",
                "prereqs": ["alpha"],
                "invariant": "inv-b"
            },
            "gamma": {
                "code": "0x0102",
                "bitIndex": 2,
                "family": "f",
                "modality": "hard_gate",
                "prereqs": ["beta"],
                "invariant": "inv-c"
            }
        }
    }"#;
    assert!(matches!(
        PrimitivesDag::from_json_str(cyclic_json),
        Err(CortexError::DagCycle(_))
    ));
}

fn verify_specializations_and_i18n_pack(dag: &PrimitivesDag) {
    let Ok(catalog) = SpecializationsCatalog::load_embedded(dag) else {
        assert_eq!("specializations.json", "loaded");
        return;
    };
    assert_eq!(catalog.pillars().len(), EXPECTED_PILLAR_COUNT);
    assert!(!catalog.specializations().is_empty());

    for rec in catalog.specializations().values() {
        assert!(!rec.composed_codes.is_empty());
        assert_eq!(
            rec.composed_mask.count_ones() as usize,
            rec.composed_codes.len()
        );
        assert!(
            dag.all_mask()
                .satisfies_prereqs(rec.transitive_closure_mask)
        );
        assert!(
            rec.transitive_closure_mask
                .satisfies_prereqs(rec.composed_mask)
        );
        for &code in &rec.composed_codes {
            let has_closure = dag.node_by_code(code).is_some_and(|p_node| {
                rec.transitive_closure_mask
                    .satisfies_prereqs(p_node.transitive_prereq_mask)
            });
            assert!(has_closure);
        }
    }

    verify_upgraded_i18n_pack_on_disk(dag);
}

fn verify_upgraded_i18n_pack_on_disk(dag: &PrimitivesDag) {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let Some(repo_root) = manifest_dir.parent().and_then(|p| p.parent()) else {
        assert_eq!("workspace-root", "resolved");
        return;
    };
    let pack_path = repo_root.join("templates/domains/i18n-time-and-text/pack.json");
    let raw = fs::read_to_string(&pack_path).unwrap_or_default();
    assert!(!raw.is_empty());
    assert!(!raw.contains('\r'), "pack.json must enforce strict LF");

    let Ok(json) = parse_json(&raw) else {
        assert_eq!("pack.json", "valid-json");
        return;
    };
    let empty_arr = Vec::new();
    let prims = json
        .get("primitives")
        .and_then(JsonValue::as_array)
        .unwrap_or(&empty_arr);
    assert_eq!(prims.len(), 6);
    for item in prims {
        let slug = item.as_str().unwrap_or("");
        assert!(dag.get_by_slug(slug).is_some(), "unknown slug: {slug}");
    }

    let card = json
        .get("jitMicroCard")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    assert!(!card.is_empty());
    assert!(card.len() <= 320);
    assert!(check_jit_card_budget(card).is_ok());
}

fn verify_ast_vm_bounded_termination() {
    assert_eq!(MAX_PREDICATES, 16);
    let anchor_id = 42u128;
    let anchor_hash = [0xABu8; 32];
    let mut live = BTreeMap::new();
    live.insert(anchor_id, anchor_hash);

    let code = concat!(
        "// unsafe_call() inside comment must be ignored\n",
        "pub fn handle_req(a: u32, b: u32, c: u32) -> u32 {\n",
        "    let clean = sanitize_sql(a);\n",
        "    exec_query(clean + b + c)\n",
        "}\n",
    );

    for count in 0..=MAX_PREDICATES {
        let predicates = build_mixed_predicates(count);
        let rule = AstGateRule {
            rule_id: AstGateRule::encode_rule_id("SP04-TERM"),
            primitive_code: 0x1200,
            scope_path_glob: "src/**/*.rs".to_string(),
            anchor_contracts: vec![(anchor_id, anchor_hash)],
            predicates,
            diagnostic_template: "[{rule_id}] {path}:{line}".to_string(),
        };
        let first = evaluate_ast_gate(&rule, "src/api.rs", code, &live);
        let second = evaluate_ast_gate(&rule, "src/api.rs", code, &live);
        assert_eq!(first, AstGateOutcome::Pass);
        assert_eq!(first, second);
    }

    let over_budget = AstGateRule {
        rule_id: AstGateRule::encode_rule_id("SP04-OVER"),
        primitive_code: 0x1200,
        scope_path_glob: "**".to_string(),
        anchor_contracts: Vec::new(),
        predicates: build_mixed_predicates(MAX_PREDICATES + 1),
        diagnostic_template: String::new(),
    };
    assert!(matches!(
        evaluate_ast_gate(&over_budget, "src/api.rs", code, &live),
        AstGateOutcome::Violated { line: 1, .. }
    ));

    let mut drifted = BTreeMap::new();
    drifted.insert(anchor_id, [0xCDu8; 32]);
    let anchored = AstGateRule {
        rule_id: AstGateRule::encode_rule_id("SP04-DRIFT"),
        primitive_code: 0x1200,
        scope_path_glob: "**".to_string(),
        anchor_contracts: vec![(anchor_id, anchor_hash)],
        predicates: vec![AstPredicate::ForbidCallIdent("exec_query".to_string())],
        diagnostic_template: String::new(),
    };
    assert_eq!(
        evaluate_ast_gate(&anchored, "src/api.rs", code, &drifted),
        AstGateOutcome::QuarantinedStaleAnchor
    );
}

fn build_mixed_predicates(count: usize) -> Vec<AstPredicate> {
    (0..count)
        .map(|i| match i % 4 {
            0 => AstPredicate::ForbidCallIdent("unsafe_call".to_string()),
            1 => AstPredicate::ForbidSyntaxToken("transmute".to_string()),
            2 => AstPredicate::MaxPositionalParams(4),
            _ => AstPredicate::RequireSanitizerBeforeSink {
                sink: "exec_query".to_string(),
                sanitizer: "sanitize_sql".to_string(),
            },
        })
        .collect()
}

#[test]
fn sp04_primitives_dag_acyclicity_bit_uniqueness_and_ast_vm_termination() {
    let Ok(dag) = PrimitivesDag::load_embedded() else {
        assert_eq!("primitives.json", "loaded");
        return;
    };
    verify_primitives_dag_invariants(&dag);
    verify_cycle_rejection_soundness();
    verify_specializations_and_i18n_pack(&dag);
    verify_ast_vm_bounded_termination();
}

// ============================================================================
// SP-05: Stateright-Style 4-Peer Partition LinUCB Commutativity & Replay Lift
// ============================================================================

fn all_24_permutations_4() -> Vec<[usize; 4]> {
    let mut out = Vec::with_capacity(24);
    for a in 0..4 {
        for b in 0..4 {
            if b != a {
                append_last_two_perms(a, b, &mut out);
            }
        }
    }
    out
}

fn append_last_two_perms(a: usize, b: usize, out: &mut Vec<[usize; 4]>) {
    let rem: Vec<usize> = (0..4).filter(|&x| x != a && x != b).collect();
    out.push([a, b, rem[0], rem[1]]);
    out.push([a, b, rem[1], rem[0]]);
}

struct PartitionPeerArtifact {
    bandit_deltas: Vec<PeerBanditDelta>,
    note: cortex_store::PeerNoteEnvelope,
}

fn simulate_partitioned_peer(peer_idx: usize) -> PartitionPeerArtifact {
    let peer_id = format!("peer-{peer_idx}");
    let epoch = (peer_idx as u64 + 1) * 3;
    let mod_path = format!("crates/mod_{}.rs", peer_idx % 2);
    let prim = PrimitiveCode(0x0500 + (peer_idx as u16));
    let tags = ["JIT:TEXT-TIME-MONEY", "SP05:PARTITION"];

    let mut local = LinUcbBandit::new();
    for _ in 0..epoch {
        local.decay_commit_epoch();
    }

    let f1 = encode_context_features(&mod_path, prim, &tags);
    let f2 = encode_context_features("crates/shared.rs", PrimitiveCode(0x0300), &tags[..1]);
    let r1 = if peer_idx.is_multiple_of(2) {
        Q64_ONE
    } else {
        -(Q64_ONE >> 2)
    };
    let r2 = Q64_ONE >> (peer_idx as u32 % 3);

    let d1 = local.observe_with_delta(&peer_id, &f1, r1);
    let d2 = local.observe_with_delta(&peer_id, &f2, r2);

    let sym = SymbolId::from_seed(&mod_path, SymbolKind::Fn, &format!("handler_{peer_idx}"));
    let note = cortex_store::PeerNoteEnvelope {
        peer_id,
        epoch,
        bandit_deltas: vec![
            cortex_store::ScopedBanditDelta {
                module_hash: path_hash64(&mod_path),
                primitive: prim,
                delta: d1.clone(),
            },
            cortex_store::ScopedBanditDelta {
                module_hash: path_hash64("crates/shared.rs"),
                primitive: PrimitiveCode(0x0300),
                delta: d2.clone(),
            },
        ],
        connascence_edges: vec![ConnascenceEdge {
            src_hash: path_hash64(&mod_path),
            dst_hash: path_hash64("crates/shared.rs"),
            weight_q16: 1_024 * (peer_idx as u16 + 1),
            survival_half_life: 32,
        }],
        shadows: vec![ShadowCapsule {
            symbol_id: sym,
            contract_hash: [peer_idx as u8 + 1; 32],
            bad_body_hash: [peer_idx as u8 + 0x20; 32],
            green_root: [peer_idx as u8 + 0x40; 32],
            unix_ms: 1_750_000_000_000 + (peer_idx as u64) * 100,
            note: format!("partition dead-end from peer {peer_idx}"),
        }],
    };

    PartitionPeerArtifact {
        bandit_deltas: vec![d1, d2],
        note,
    }
}

fn evaluate_single_permutation(
    peers: &[PartitionPeerArtifact],
    perm: [usize; 4],
) -> (LinUcbBandit, Vec<u8>) {
    let mut merged_bandit = LinUcbBandit::new();
    let mut snap = cortex_store::CortexSnapshot::new([0x55u8; 32], 0);
    for idx in perm {
        merged_bandit.merge_deltas(&peers[idx].bandit_deltas);
        snap.merge_peer_note(&peers[idx].note);
    }
    let ilcx = snap.to_bytes();
    assert_eq!(&ilcx[..4], &cortex_store::CORTEX_MAGIC);
    let rebuilt = cortex_store::CortexView::from_bytes(&ilcx)
        .ok()
        .map(|v| v.to_owned_snapshot());
    assert_eq!(rebuilt.as_ref(), Some(&snap));
    (merged_bandit, ilcx)
}

fn verify_24_permutation_abelian_commutativity() {
    let peers: Vec<PartitionPeerArtifact> = (0..4).map(simulate_partitioned_peer).collect();
    for p in &peers {
        let bin = cortex_store::encode_peer_note_binary(&p.note);
        assert_eq!(
            cortex_store::decode_peer_note_binary(&bin).ok().as_ref(),
            Some(&p.note)
        );
        let js = cortex_store::encode_peer_note_json(&p.note);
        assert_eq!(
            cortex_store::decode_peer_note_json(&js).ok().as_ref(),
            Some(&p.note)
        );
    }

    let perms = all_24_permutations_4();
    assert_eq!(perms.len(), 24);
    let unique_perms: BTreeSet<[usize; 4]> = perms.iter().copied().collect();
    assert_eq!(unique_perms.len(), 24);

    let (ref_bandit, ref_ilcx) = evaluate_single_permutation(&peers, perms[0]);
    for &perm in &perms[1..] {
        let (merged_bandit, ilcx) = evaluate_single_permutation(&peers, perm);
        assert_eq!(merged_bandit.a_mat, ref_bandit.a_mat);
        assert_eq!(merged_bandit.b_vec, ref_bandit.b_vec);
        assert_eq!(merged_bandit.epoch, ref_bandit.epoch);
        assert_eq!(ilcx, ref_ilcx);
    }
}

fn make_replay_commit(seq: u8, msg: &str, path: &str, body: &str) -> ReplayCommit {
    ReplayCommit {
        oid: [seq; 20],
        author: "cortex-verifier@interlinked.local".to_string(),
        unix_ms: 1_760_000_000_000 + u64::from(seq) * 1_000,
        message: msg.to_string(),
        changed_files: vec![(path.to_string(), Some(body.to_string()))],
    }
}

fn build_prequential_commit_stream() -> Vec<ReplayCommit> {
    let mut stream = Vec::with_capacity(15);
    stream.push(make_replay_commit(
        1,
        "feat(ledger): bootstrap minor-unit posting",
        "src/ledger.rs",
        "pub fn post_minor_units(cents: i64) -> i64 { cents }\n",
    ));
    stream.push(make_replay_commit(
        2,
        "style(ledger): clarify ISO-4217 doc trivia",
        "src/ledger.rs",
        concat!(
            "// ISO-4217 integer minor units only\n",
            "pub fn post_minor_units(cents: i64) -> i64 { cents }\n",
        ),
    ));
    stream.push(make_replay_commit(
        3,
        "feat(ledger): clamp negative adjustments",
        "src/ledger.rs",
        "pub fn post_minor_units(cents: i64) -> i64 { cents.max(0) }\n",
    ));
    stream.push(make_replay_commit(
        4,
        "feat(ledger): add fee settlement",
        "src/ledger.rs",
        concat!(
            "pub fn post_minor_units(cents: i64) -> i64 { cents.max(0) }\n",
            "pub fn settle_fee(v: i64) -> i64 { v - 10 }\n",
        ),
    ));
    stream.push(make_replay_commit(
        5,
        "fix(ledger): prevent negative fee underflow in settle_fee",
        "src/ledger.rs",
        concat!(
            "pub fn post_minor_units(cents: i64) -> i64 { cents.max(0) }\n",
            "pub fn settle_fee(v: i64) -> i64 { (v - 10).max(0) }\n",
        ),
    ));

    for step in 0..10u8 {
        let seq = 6 + step;
        let cap = 1_000_000 + i64::from(step) * 1_000;
        let src = format!(
            "pub fn post_minor_units(cents: i64) -> i64 {{ cents.clamp(0, {cap}) }}\n\
             pub fn settle_fee(v: i64) -> i64 {{ (v - 10).max(0) }}\n"
        );
        stream.push(make_replay_commit(
            seq,
            &format!("feat(ledger): tighten minor-unit ceiling v{step}"),
            "src/ledger.rs",
            &src,
        ));
    }
    stream
}

#[test]
fn sp05_stateright_style_4_peer_partition_linucb_i128_commutativity_and_prequential_lift() {
    verify_24_permutation_abelian_commutativity();

    let commits = build_prequential_commit_stream();
    let outcome = replay_commit_stream(&commits, ReplayConfig::default());
    assert_eq!(outcome.metrics.total_commits, 15);
    assert_eq!(outcome.metrics.skipped_trivia_commits, 1);
    assert_eq!(outcome.metrics.szz_fault_inducing_commits, 1);
    assert!(!outcome.metrics.dream_capsules.is_empty());
    assert!(
        outcome.metrics.prequential_lift > 0.0,
        "expected positive prequential lift, got early={} late={} lift={}",
        outcome.metrics.early_window_accuracy,
        outcome.metrics.late_window_accuracy,
        outcome.metrics.prequential_lift
    );

    let bytes = outcome.snapshot.to_bytes();
    let magic = cortex_store::CortexView::from_bytes(&bytes)
        .ok()
        .map(|v| v.header().magic);
    assert_eq!(magic, Some(cortex_store::CORTEX_MAGIC));
}

// ============================================================================
// SP-06: Drongo CST 250-Edit Bijection, FIPS 203 Implicit Rejection & RIBLT
// ============================================================================

const POLYGLOT_SEEDS: [(&str, &str); 5] = [
    (
        "src/engine.rs",
        concat!(
            "//! header\n",
            "pub struct Vault { bal: i64 }\n",
            "impl Vault {\n",
            "    pub fn add(&mut self, x: i64) -> i64 { self.bal += x; self.bal }\n",
            "}\n",
        ),
    ),
    (
        "web/handler.ts",
        concat!(
            "// ts module\n",
            "export interface Account {\n",
            "  readonly id: string;\n",
            "  minorUnits: number;\n",
            "}\n",
            "export function credit(a: Account, n: number): number {\n",
            "  return a.minorUnits + n;\n",
            "}\n",
        ),
    ),
    (
        "ml/pipeline.py",
        concat!(
            "# py pipeline\n",
            "class Scorer:\n",
            "    def evaluate(self, xs: list[int]) -> int:\n",
            "        return sum(xs)\n",
        ),
    ),
    (
        "db/001_init.sql",
        concat!(
            "-- ledger schema\n",
            "CREATE TABLE ledger_entries (\n",
            "    entry_id BIGINT PRIMARY KEY,\n",
            "    amount_minor BIGINT NOT NULL\n",
            ");\n",
        ),
    ),
    (
        "config/manifest.json",
        concat!(
            "{\n",
            "  \"id\": \"i18n-time-and-text\",\n",
            "  \"strict\": true,\n",
            "  \"limits\": [45, 216, 1750]\n",
            "}\n",
        ),
    ),
];

const CST_MUTATION_TOKENS: [&str; 12] = [
    "{",
    "}",
    "(",
    "\"unterminated",
    "/* half comment",
    "// line\n",
    "\r\n",
    "🦀",
    "café",
    "\u{2068}bidi\u{2069}",
    "pub fn broken( -> {",
    ";;;",
];

fn mutate_utf8_source(src: &str, rng: &mut DetRng) -> String {
    let boundaries: Vec<usize> = src
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(src.len()))
        .collect();

    match rng.next_usize(4) {
        0 => {
            let cut = boundaries[rng.next_usize(boundaries.len())];
            src[..cut].to_string()
        }
        1 => {
            let tok = CST_MUTATION_TOKENS[rng.next_usize(CST_MUTATION_TOKENS.len())];
            insert_at_random_char_boundary(src, rng, tok)
        }
        2 => {
            let a = rng.next_usize(boundaries.len());
            let b = rng.next_usize(boundaries.len());
            let (lo, hi) = (boundaries[a.min(b)], boundaries[a.max(b)]);
            let mut out = String::with_capacity(src.len());
            out.push_str(&src[..lo]);
            out.push_str(&src[hi..]);
            out
        }
        _ => {
            let a = rng.next_usize(boundaries.len());
            let b = rng.next_usize(boundaries.len());
            let (lo, hi) = (boundaries[a.min(b)], boundaries[a.max(b)]);
            let tok = CST_MUTATION_TOKENS[rng.next_usize(CST_MUTATION_TOKENS.len())];
            let mut out = String::with_capacity(src.len() + tok.len());
            out.push_str(&src[..lo]);
            out.push_str(tok);
            out.push_str(&src[hi..]);
            out
        }
    }
}

fn verify_drongo_cst_250_mutations() {
    let mut rng = DetRng::new(0x4452_4730_315F_4353);
    let mut total_mutations = 0usize;

    for (path, seed_src) in POLYGLOT_SEEDS {
        let base_parsed = parse_source(path, seed_src);
        assert_eq!(reconstruct(&base_parsed), seed_src);
        assert_eq!(reconstruct(&parse_source(path, "")), "");

        let mut rolling = seed_src.to_string();
        for step in 0..50usize {
            let target = if step.is_multiple_of(3) {
                rolling = mutate_utf8_source(&rolling, &mut rng);
                rolling.clone()
            } else {
                mutate_utf8_source(seed_src, &mut rng)
            };
            let parsed = parse_source(path, &target);
            assert_eq!(
                reconstruct(&parsed),
                target,
                "DRG-01 CST bijection failed on {path} mutation #{step}"
            );
            assert_eq!(parsed.total_bytes, target.len());
            total_mutations += 1;
        }
    }
    assert_eq!(total_mutations, 250);
}

fn verify_pqc_fips203_implicit_rejection() {
    let kp_alice = AgilePeerKeypair::from_seed(&[0x41u8; 32]);
    let kp_bob = AgilePeerKeypair::from_seed(&[0x42u8; 32]);
    let eph_seed = [0x99u8; 32];

    let (valid_ct, shared_secret) =
        AgilePeerIdentity::encapsulate(&kp_alice.identity().kem_pub, &eph_seed);
    assert_eq!(kp_alice.decapsulate(&valid_ct), shared_secret);

    let mut seen_fallbacks = BTreeSet::new();
    let sample_positions: Vec<usize> = (0..32).chain((32..1120).step_by(34)).collect();
    for &byte_idx in &sample_positions {
        let mut raw = valid_ct.to_bytes();
        raw[byte_idx] ^= 0x5Au8;
        let tampered = HybridKemCiphertext::from_bytes(raw);

        let fallback_1 = kp_alice.decapsulate(&tampered);
        let fallback_2 = kp_alice.decapsulate(&tampered);
        assert_eq!(fallback_1, fallback_2);
        assert_ne!(fallback_1, shared_secret);
        assert_ne!(fallback_1, [0u8; 32]);
        assert_ne!(kp_bob.decapsulate(&tampered), fallback_1);
        seen_fallbacks.insert(fallback_1);
    }
    assert_eq!(seen_fallbacks.len(), sample_positions.len());

    let sig = kp_alice.sign(b"sp06.domain", b"commit-root");
    assert!(AgilePeerIdentity::verify_sig(
        &kp_alice.identity().sign_pub,
        b"sp06.domain",
        b"commit-root",
        &sig,
    ));
    for tamper_pos in [10usize, 40, 72, 1600, 3372] {
        let mut raw = sig.to_bytes();
        raw[tamper_pos] ^= 0x01;
        let bad = HybridSignature::from_bytes(raw);
        assert!(!AgilePeerIdentity::verify_sig(
            &kp_alice.identity().sign_pub,
            b"sp06.domain",
            b"commit-root",
            &bad,
        ));
    }
}

fn verify_iblt_and_riblt_set_reconciliation() {
    let shared: Vec<ObjectId> = (0..120u32)
        .map(|i| ObjectId::from_bytes(format!("shared-obj-{i}").as_bytes()))
        .collect();
    let mut expected_local: Vec<ObjectId> = (0..22u32)
        .map(|i| ObjectId::from_bytes(format!("local-only-{i}").as_bytes()))
        .collect();
    let mut expected_remote: Vec<ObjectId> = (0..19u32)
        .map(|i| ObjectId::from_bytes(format!("remote-only-{i}").as_bytes()))
        .collect();
    expected_local.sort_unstable();
    expected_remote.sort_unstable();

    let mut local_sketch = IbltSketch::new(192);
    let mut remote_sketch = IbltSketch::new(192);
    for id in &shared {
        local_sketch.insert(id);
        remote_sketch.insert(id);
    }
    for id in &expected_local {
        local_sketch.insert(id);
    }
    for id in &expected_remote {
        remote_sketch.insert(id);
    }

    let diff_1rtt = local_sketch.reconcile(&remote_sketch);
    assert!(diff_1rtt.complete);
    assert_eq!(diff_1rtt.local_only, expected_local);
    assert_eq!(diff_1rtt.remote_only, expected_remote);

    let mut local_set = shared.clone();
    local_set.extend_from_slice(&expected_local);
    let mut remote_set = shared;
    remote_set.extend_from_slice(&expected_remote);

    let mut encoder = RibltEncoder::new(&remote_set);
    let mut decoder = RibltDecoder::new(&local_set);
    for _ in 0..256usize {
        decoder.ingest_remote_symbol(encoder.emit_coded_symbol());
        if decoder.is_complete() {
            break;
        }
    }
    let stream_diff = decoder.snapshot_diff();
    assert!(stream_diff.complete);
    assert_eq!(stream_diff.local_only, expected_local);
    assert_eq!(stream_diff.remote_only, expected_remote);
}

#[test]
fn sp06_drongo_cst_arbitrary_mutation_bijection_pqc_implicit_rejection_and_riblt_convergence() {
    verify_drongo_cst_250_mutations();
    verify_pqc_fips203_implicit_rejection();
    verify_iblt_and_riblt_set_reconciliation();
}
