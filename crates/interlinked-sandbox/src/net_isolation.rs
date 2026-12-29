//! Cross-platform network isolation primitives for `interlinked-sandbox`.
//!
//! Pure-Rust, zero-`unsafe` synthesizer and verifier for:
//! - [`NetworkMode`] policy configuration (`None`, `LoopbackOnly`, `Full`)
//! - Architecture-checked Linux cBPF `seccomp-bpf` bytecode filters blocking
//!   `io_uring` (`io_uring_setup`, `io_uring_enter`, `io_uring_register`),
//!   `clone3`, x32 ABI smuggling, and external socket families (`AF_INET`,
//!   `AF_INET6`, `AF_PACKET`, `AF_VSOCK`)
//! - Deterministic cBPF virtual machine ([`simulate_seccomp_filter`]) for
//!   cross-platform bit-exact unit verification on Windows, macOS, and Linux
//! - Windows zero-capability `ZeroNetAppContainer` SID profile derivation and
//!   injection-safe `.cmd` / `.bat` batch shim resolution

#![forbid(unsafe_code)]

use std::fmt;
use std::mem::size_of;
use std::path::Path;

use interlinked_core::sha256::sha256_hex;

// ---------------------------------------------------------------------------
// Linux `audit.h`, `seccomp.h`, `filter.h`, `socket.h`, & `errno.h` constants
// ---------------------------------------------------------------------------

/// Linux `AUDIT_ARCH_X86_64` (`EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;

/// Linux `AUDIT_ARCH_AARCH64` (`EM_AARCH64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

/// Linux `AUDIT_ARCH_I386` (32-bit x86 `int 0x80` compat ABI).
pub const AUDIT_ARCH_I386: u32 = 0x4000_0003;

/// Linux x86_64 x32 ABI syscall bit (`__X32_SYSCALL_BIT`).
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Terminates the entire process immediately on architecture mismatch.
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;

/// Causes the syscall to fail cleanly in kernel space with `errno = data & 0xFFFF`.
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

/// Permits the syscall to proceed through the remaining LSM layers.
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

/// Linux `EACCES` (`Permission denied`, identical across asm-generic architectures).
pub const LINUX_EACCES: u32 = 13;

/// Combined `SECCOMP_RET_ERRNO | EACCES` (`0x0005_000D`) return verdict.
pub const SECCOMP_RET_ERRNO_EACCES: u32 = SECCOMP_RET_ERRNO | LINUX_EACCES;

/// Linux `AF_UNIX` / `AF_LOCAL` domain (`1`).
pub const LINUX_AF_UNIX: u32 = 1;
/// Linux `AF_INET` IPv4 domain (`2`).
pub const LINUX_AF_INET: u32 = 2;
/// Linux `AF_INET6` IPv6 domain (`10`).
pub const LINUX_AF_INET6: u32 = 10;
/// Linux `AF_PACKET` raw L2 packet socket domain (`17`).
pub const LINUX_AF_PACKET: u32 = 17;
/// Linux `AF_VSOCK` hypervisor socket domain (`40`).
pub const LINUX_AF_VSOCK: u32 = 40;

/// Linux `SYS_socket` on `x86_64` (`41`).
pub const SYS_SOCKET_X86_64: u32 = 41;
/// Linux `SYS_socket` on `aarch64` (`198`).
pub const SYS_SOCKET_AARCH64: u32 = 198;
/// Linux `SYS_io_uring_setup` (`425` on both `x86_64` and `aarch64`).
pub const SYS_IO_URING_SETUP: u32 = 425;
/// Linux `SYS_io_uring_enter` (`426` on both `x86_64` and `aarch64`).
pub const SYS_IO_URING_ENTER: u32 = 426;
/// Linux `SYS_io_uring_register` (`427` on both `x86_64` and `aarch64`).
pub const SYS_IO_URING_REGISTER: u32 = 427;
/// Linux `SYS_clone3` (`435` on both `x86_64` and `aarch64`).
pub const SYS_CLONE3: u32 = 435;

// Byte offsets into Linux `struct seccomp_data` (64 bytes, little-endian).
const SECCOMP_DATA_SIZE: u32 = 64;
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
const SECCOMP_DATA_ARG0_LOW_OFFSET: u32 = 16;

// Classic BPF (`<linux/filter.h>`) instruction opcodes.
const BPF_MAXINSNS: usize = 4096;
const BPF_LD_IMM: u16 = 0x0000;
const BPF_LD_W_ABS: u16 = 0x0020;
const BPF_LD_W_LEN: u16 = 0x0080;
const BPF_ALU_AND_K: u16 = 0x0054;
const BPF_JMP_JA: u16 = 0x0005;
const BPF_JMP_JEQ_K: u16 = 0x0015;
const BPF_JMP_JGT_K: u16 = 0x0025;
const BPF_JMP_JGE_K: u16 = 0x0035;
const BPF_JMP_JSET_K: u16 = 0x0045;
const BPF_RET_K: u16 = 0x0006;
const BPF_RET_A: u16 = 0x0016;

const BLOCKED_SOCKET_FAMILIES: [u32; 4] = [
    LINUX_AF_INET,
    LINUX_AF_INET6,
    LINUX_AF_PACKET,
    LINUX_AF_VSOCK,
];

// ---------------------------------------------------------------------------
// `NetworkMode`
// ---------------------------------------------------------------------------

/// Sandbox network egress posture for tool and test-runner subprocesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NetworkMode {
    /// Complete network denial: blocks `AF_INET`, `AF_INET6`, `AF_PACKET`,
    /// `AF_VSOCK`, `io_uring`, and `clone3`. Only local `AF_UNIX` IPC is permitted.
    None,
    /// Permits `127.0.0.1` / `::1` loopback sockets for local test harnesses
    /// while isolating external WAN egress and blocking `io_uring` / `clone3`.
    #[default]
    LoopbackOnly,
    /// Permits unrestricted host network access.
    Full,
}

impl NetworkMode {
    /// Parses a network mode identifier (case-insensitive, accepting snake_case and kebab-case).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "none" | "no_net" | "no-net" => Some(Self::None),
            "loopback_only" | "loopback-only" | "loopbackonly" | "loopback" | "localhost" => {
                Some(Self::LoopbackOnly)
            }
            "full" | "all" => Some(Self::Full),
            _ => None,
        }
    }

    /// Returns the canonical snake_case configuration token for `.agents/interlinked.toml`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::LoopbackOnly => "loopback_only",
            Self::Full => "full",
        }
    }
}

impl fmt::Display for NetworkMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// `SeccompArch` & `SockFilter`
// ---------------------------------------------------------------------------

/// Target Linux CPU ABI for `seccomp-bpf` syscall number & audit-arch verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeccompArch {
    X86_64,
    Aarch64,
}

impl SeccompArch {
    /// Detects the compile-time target architecture when targeting `x86_64` or `aarch64`.
    #[must_use]
    pub const fn host() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        {
            Some(Self::X86_64)
        }
        #[cfg(target_arch = "aarch64")]
        {
            Some(Self::Aarch64)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            None
        }
    }

    /// Returns the expected `seccomp_data.arch` `AUDIT_ARCH_*` constant.
    #[must_use]
    pub const fn audit_arch(self) -> u32 {
        match self {
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    /// Returns the `SYS_socket` syscall number for this architecture.
    #[must_use]
    pub const fn sys_socket(self) -> u32 {
        match self {
            Self::X86_64 => SYS_SOCKET_X86_64,
            Self::Aarch64 => SYS_SOCKET_AARCH64,
        }
    }

    /// Returns the `SYS_clone3` syscall number (`435`).
    #[must_use]
    pub const fn sys_clone3(self) -> u32 {
        SYS_CLONE3
    }

    /// Returns the `SYS_io_uring_setup` syscall number (`425`).
    #[must_use]
    pub const fn sys_io_uring_setup(self) -> u32 {
        SYS_IO_URING_SETUP
    }

    /// Returns the `SYS_io_uring_enter` syscall number (`426`).
    #[must_use]
    pub const fn sys_io_uring_enter(self) -> u32 {
        SYS_IO_URING_ENTER
    }

    /// Returns the `SYS_io_uring_register` syscall number (`427`).
    #[must_use]
    pub const fn sys_io_uring_register(self) -> u32 {
        SYS_IO_URING_REGISTER
    }
}

/// Linux classic BPF instruction matching kernel `struct sock_filter` (`<linux/filter.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const _: () = {
    assert!(size_of::<SockFilter>() == 8);
};

impl SockFilter {
    /// Encodes a non-branching `BPF_STMT(code, k)` instruction.
    #[must_use]
    pub const fn stmt(code: u16, k: u32) -> Self {
        Self {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// Encodes a conditional `BPF_JUMP(code, k, jt, jf)` instruction.
    #[must_use]
    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }
}

// ---------------------------------------------------------------------------
// cBPF `seccomp` filter builder
// ---------------------------------------------------------------------------

enum PendingOp {
    Fixed(SockFilter),
    JumpTrueToDeny { code: u16, k: u32 },
}

/// Synthesizes a deterministic Linux cBPF `seccomp-bpf` filter enforcing `mode` on `arch`.
///
/// - [`NetworkMode::Full`]: returns a minimal 1-instruction `SECCOMP_RET_ALLOW` program.
/// - [`NetworkMode::LoopbackOnly`]: kills on `seccomp_data.arch` mismatch (blocking x86
///   `int 0x80` compat escapes), denies x32 ABI syscalls on `x86_64`, and unconditionally
///   denies `io_uring_setup`, `io_uring_enter`, `io_uring_register`, and `clone3` with
///   `SECCOMP_RET_ERRNO | EACCES` (`EACCES = 13`) while permitting `AF_INET`/`AF_INET6`
///   inside the loopback-only `CLONE_NEWNET` namespace.
/// - [`NetworkMode::None`]: applies all `LoopbackOnly` restrictions plus inspects
///   `SYS_socket` `args[0]` (low 32 bits at byte offset 16) to deny `AF_INET` (2),
///   `AF_INET6` (10), `AF_PACKET` (17), and `AF_VSOCK` (40) with `EACCES`, while
///   allowing `AF_UNIX` (1).
#[must_use]
pub fn build_network_seccomp_filter(arch: SeccompArch, mode: NetworkMode) -> Vec<SockFilter> {
    if matches!(mode, NetworkMode::Full) {
        return vec![SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW)];
    }

    let mut ops = Vec::with_capacity(18);
    // 1. Validate `seccomp_data.arch`; kill entire process on compat ABI mismatch.
    ops.push(PendingOp::Fixed(SockFilter::stmt(
        BPF_LD_W_ABS,
        SECCOMP_DATA_ARCH_OFFSET,
    )));
    ops.push(PendingOp::Fixed(SockFilter::jump(
        BPF_JMP_JEQ_K,
        arch.audit_arch(),
        1,
        0,
    )));
    ops.push(PendingOp::Fixed(SockFilter::stmt(
        BPF_RET_K,
        SECCOMP_RET_KILL_PROCESS,
    )));

    // 2. Load `seccomp_data.nr` and unconditionally block x32, `io_uring_*`, and `clone3`.
    ops.push(PendingOp::Fixed(SockFilter::stmt(
        BPF_LD_W_ABS,
        SECCOMP_DATA_NR_OFFSET,
    )));
    if matches!(arch, SeccompArch::X86_64) {
        ops.push(PendingOp::JumpTrueToDeny {
            code: BPF_JMP_JGE_K,
            k: X32_SYSCALL_BIT,
        });
    }
    for blocked_nr in [
        arch.sys_io_uring_setup(),
        arch.sys_io_uring_enter(),
        arch.sys_io_uring_register(),
        arch.sys_clone3(),
    ] {
        ops.push(PendingOp::JumpTrueToDeny {
            code: BPF_JMP_JEQ_K,
            k: blocked_nr,
        });
    }

    // 3. Under `NetworkMode::None`, inspect `SYS_socket` `args[0]` low 32 bits at offset 16.
    if matches!(mode, NetworkMode::None) {
        ops.push(PendingOp::Fixed(SockFilter::jump(
            BPF_JMP_JEQ_K,
            arch.sys_socket(),
            1,
            0,
        )));
        ops.push(PendingOp::Fixed(SockFilter::stmt(
            BPF_RET_K,
            SECCOMP_RET_ALLOW,
        )));
        ops.push(PendingOp::Fixed(SockFilter::stmt(
            BPF_LD_W_ABS,
            SECCOMP_DATA_ARG0_LOW_OFFSET,
        )));
        for family in BLOCKED_SOCKET_FAMILIES {
            ops.push(PendingOp::JumpTrueToDeny {
                code: BPF_JMP_JEQ_K,
                k: family,
            });
        }
    }

    ops.push(PendingOp::Fixed(SockFilter::stmt(
        BPF_RET_K,
        SECCOMP_RET_ALLOW,
    )));
    let deny_idx = ops.len();
    ops.push(PendingOp::Fixed(SockFilter::stmt(
        BPF_RET_K,
        SECCOMP_RET_ERRNO_EACCES,
    )));

    materialize_seccomp_ops(&ops, deny_idx)
}

fn materialize_seccomp_ops(ops: &[PendingOp], deny_idx: usize) -> Vec<SockFilter> {
    let mut prog = Vec::with_capacity(ops.len());
    for (idx, op) in ops.iter().enumerate() {
        let ins = match *op {
            PendingOp::Fixed(filter) => filter,
            PendingOp::JumpTrueToDeny { code, k } => {
                let delta = deny_idx.saturating_sub(idx + 1);
                let jt = u8::try_from(delta).unwrap_or(u8::MAX);
                SockFilter::jump(code, k, jt, 0)
            }
        };
        prog.push(ins);
    }
    prog
}

// ---------------------------------------------------------------------------
// Deterministic pure-Rust cBPF simulator
// ---------------------------------------------------------------------------

enum VmStep {
    Continue(usize),
    Return(u32),
}

/// Simulates a Linux `seccomp-bpf` classic BPF filter deterministically in pure Rust.
///
/// Models a 64-byte little-endian `seccomp_data` buffer with `nr` at offset 0,
/// `arch` at offset 4, and the low 32 bits of `args[0]` (`arg0`) at offset 16.
pub fn simulate_seccomp_filter(
    prog: &[SockFilter],
    arch: u32,
    nr: u32,
    arg0: u32,
) -> Result<u32, &'static str> {
    if prog.is_empty() {
        return Err("empty seccomp filter program");
    }
    if prog.len() > BPF_MAXINSNS {
        return Err("seccomp filter exceeds BPF_MAXINSNS");
    }

    let mut pc: usize = 0;
    let mut acc: u32 = 0;

    while let Some(&ins) = prog.get(pc) {
        match step_cbpf_instruction(ins, pc, &mut acc, arch, nr, arg0)? {
            VmStep::Continue(next_pc) => {
                if next_pc >= prog.len() {
                    return Err("cBPF jump target out of bounds");
                }
                pc = next_pc;
            }
            VmStep::Return(verdict) => return Ok(verdict),
        }
    }

    Err("seccomp filter terminated without return instruction")
}

fn step_cbpf_instruction(
    ins: SockFilter,
    pc: usize,
    acc: &mut u32,
    arch: u32,
    nr: u32,
    arg0: u32,
) -> Result<VmStep, &'static str> {
    match ins.code {
        BPF_LD_W_ABS => {
            *acc = load_seccomp_data_word(ins.k, arch, nr, arg0)?;
            Ok(VmStep::Continue(pc + 1))
        }
        BPF_LD_W_LEN => {
            *acc = SECCOMP_DATA_SIZE;
            Ok(VmStep::Continue(pc + 1))
        }
        BPF_LD_IMM => {
            *acc = ins.k;
            Ok(VmStep::Continue(pc + 1))
        }
        BPF_ALU_AND_K => {
            *acc &= ins.k;
            Ok(VmStep::Continue(pc + 1))
        }
        BPF_JMP_JA => {
            let skip = usize::try_from(ins.k).map_err(|_| "cBPF jump offset overflow")?;
            let next = pc
                .checked_add(1)
                .and_then(|base| base.checked_add(skip))
                .ok_or("cBPF jump target overflow")?;
            Ok(VmStep::Continue(next))
        }
        BPF_JMP_JEQ_K | BPF_JMP_JGT_K | BPF_JMP_JGE_K | BPF_JMP_JSET_K => {
            let matched = eval_cbpf_cond(ins.code, *acc, ins.k);
            let offset = if matched {
                usize::from(ins.jt)
            } else {
                usize::from(ins.jf)
            };
            Ok(VmStep::Continue(pc + 1 + offset))
        }
        BPF_RET_K => Ok(VmStep::Return(ins.k)),
        BPF_RET_A => Ok(VmStep::Return(*acc)),
        _ => Err("unsupported cBPF opcode in seccomp filter"),
    }
}

const fn eval_cbpf_cond(code: u16, acc: u32, k: u32) -> bool {
    match code {
        BPF_JMP_JEQ_K => acc == k,
        BPF_JMP_JGT_K => acc > k,
        BPF_JMP_JGE_K => acc >= k,
        BPF_JMP_JSET_K => (acc & k) != 0,
        _ => false,
    }
}

const fn load_seccomp_data_word(
    offset: u32,
    arch: u32,
    nr: u32,
    arg0: u32,
) -> Result<u32, &'static str> {
    if offset >= SECCOMP_DATA_SIZE || (offset & 3) != 0 {
        return Err("seccomp_data load offset out of bounds or unaligned");
    }
    match offset {
        SECCOMP_DATA_NR_OFFSET => Ok(nr),
        SECCOMP_DATA_ARCH_OFFSET => Ok(arch),
        SECCOMP_DATA_ARG0_LOW_OFFSET => Ok(arg0),
        _ => Ok(0),
    }
}

// ---------------------------------------------------------------------------
// Windows `ZeroNetAppContainer` SID identifier & `.cmd`/`.bat` shim helpers
// ---------------------------------------------------------------------------

/// Result of probing Windows `ZeroNetAppContainer` (`userenv.dll` + zero-capability token) support.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppContainerSupport {
    /// Host supports `userenv.dll` `ZeroNetAppContainer` profile creation and zero-capability
    /// `SECURITY_CAPABILITIES` (`Capabilities = NULL`, `CapabilityCount = 0`) child tokens.
    Available,
    /// Host lacks `userenv.dll` entrypoints or denied profile/token creation (e.g., nested
    /// sandboxed runner or non-Windows host); degrades gracefully to `windows-job-object`.
    Unavailable { reason: String },
}

impl AppContainerSupport {
    /// Returns `true` when kernel-enforced `ZeroNetAppContainer` isolation is available.
    #[must_use]
    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }
}

/// Derives the deterministic Windows `ZeroNetAppContainer` profile name
/// (`"interlinked.sandbox.<16-hex-sha256>"`) scoped to `repo_root`.
///
/// ### Zero-Capability Isolation Invariant
/// When provisioned via `CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName`,
/// this profile is instantiated with **zero capabilities** (`dwCapabilityCount = 0`,
/// `pCapabilities = NULL`) — explicitly omitting `WinCapabilityInternetClientSid`
/// (`S-1-15-3-1`, `internetClient`), `internetClientServer` (`S-1-15-3-2`), and
/// `privateNetworkClientServer` (`S-1-15-3-3`) so WinSock / `afd.sys` blocks WAN egress.
#[must_use]
pub fn derive_zero_net_appcontainer_sid_name(repo_root: &Path) -> String {
    let raw = repo_root.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let normalized = stripped.replace('\\', "/");
    let canonical_key = if normalized.len() > 1 {
        normalized.trim_end_matches('/')
    } else {
        normalized.as_str()
    };
    let digest = sha256_hex(canonical_key.as_bytes());
    let hex16 = digest.get(..16).unwrap_or(&digest);
    format!("interlinked.sandbox.{hex16}")
}

/// Returns `true` when `program` targets a Windows `.cmd` or `.bat` batch script
/// (case-insensitive, stripping trailing spaces/dots to close NTFS `CVE-2024-24576` aliases).
#[must_use]
pub fn is_windows_batch_program(program: &str) -> bool {
    let cleaned = program.trim().trim_end_matches([' ', '.']);
    let lower = cleaned.to_ascii_lowercase();
    lower.ends_with(".cmd") || lower.ends_with(".bat")
}

/// Returns `true` if `token` contains any `cmd.exe` batch metacharacter capable of
/// breaking out of double quotes or triggering `%VAR%` / `!VAR!` command injection.
#[must_use]
pub fn has_windows_batch_metachar(token: &str) -> bool {
    token.chars().any(|ch| {
        matches!(
            ch,
            '&' | '|' | '<' | '>' | '^' | '%' | '!' | '"' | '\r' | '\n' | '\0'
        )
    })
}

/// Validates that a `.cmd` / `.bat` target and all its arguments are free of
/// `cmd.exe` metacharacter injection payloads (`CVE-2024-24576`).
pub fn validate_windows_batch_shim(program: &str, args: &[String]) -> Result<(), &'static str> {
    if !is_windows_batch_program(program) {
        return Ok(());
    }
    if has_windows_batch_metachar(program) {
        return Err("rejected Windows batch target containing cmd.exe metacharacters");
    }
    if args.iter().any(|arg| has_windows_batch_metachar(arg)) {
        return Err("rejected Windows batch argument containing cmd.exe metacharacters");
    }
    Ok(())
}

/// Resolves `.cmd` and `.bat` targets (case-insensitive) into an explicit,
/// AutoRun-disabled `("cmd.exe", vec!["/d", "/s", "/c", ...])` invocation while
/// passing native binaries through unchanged.
///
/// Rejects `cmd.exe` metacharacter injection (`&`, `|`, `<`, `>`, `^`, `%`, `!`,
/// `"`, `\r`, `\n`, `\0`): if a batch target or argument contains any forbidden
/// metacharacter, the tainted payload is dropped and replaced with a fail-closed
/// `"exit /b 1"` command so untrusted characters never reach `cmd.exe`.
#[must_use]
pub fn resolve_windows_batch_shim(program: &str, args: &[String]) -> (String, Vec<String>) {
    if !is_windows_batch_program(program) {
        return (program.to_string(), args.to_vec());
    }

    if validate_windows_batch_shim(program, args).is_err() {
        return (
            "cmd.exe".to_string(),
            vec![
                "/d".to_string(),
                "/s".to_string(),
                "/c".to_string(),
                "exit /b 1".to_string(),
            ],
        );
    }

    let trimmed_prog = program.trim();
    let mut inner = String::with_capacity(trimmed_prog.len() + args.len() * 12 + 4);
    inner.push('"');
    inner.push('"');
    inner.push_str(trimmed_prog);
    inner.push('"');
    for arg in args {
        inner.push_str(" \"");
        inner.push_str(arg);
        inner.push('"');
    }
    inner.push('"');

    (
        "cmd.exe".to_string(),
        vec!["/d".to_string(), "/s".to_string(), "/c".to_string(), inner],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_mode_defaults_to_loopback_only_and_round_trips_names() {
        assert_eq!(NetworkMode::default(), NetworkMode::LoopbackOnly);
        assert_eq!(NetworkMode::None.as_str(), "none");
        assert_eq!(NetworkMode::LoopbackOnly.as_str(), "loopback_only");
        assert_eq!(NetworkMode::Full.as_str(), "full");

        for mode in [
            NetworkMode::None,
            NetworkMode::LoopbackOnly,
            NetworkMode::Full,
        ] {
            assert_eq!(NetworkMode::from_name(mode.as_str()), Some(mode));
            assert_eq!(NetworkMode::from_name(&mode.to_string()), Some(mode));
        }

        assert_eq!(NetworkMode::from_name("  NONE "), Some(NetworkMode::None));
        assert_eq!(NetworkMode::from_name("no-net"), Some(NetworkMode::None));
        assert_eq!(
            NetworkMode::from_name("loopback-only"),
            Some(NetworkMode::LoopbackOnly)
        );
        assert_eq!(
            NetworkMode::from_name("LoopbackOnly"),
            Some(NetworkMode::LoopbackOnly)
        );
        assert_eq!(
            NetworkMode::from_name("localhost"),
            Some(NetworkMode::LoopbackOnly)
        );
        assert_eq!(NetworkMode::from_name("FULL"), Some(NetworkMode::Full));
        assert_eq!(NetworkMode::from_name("bogus"), None);
    }

    #[test]
    fn seccomp_arch_constants_match_linux_uapi() {
        assert_eq!(SeccompArch::X86_64.audit_arch(), 0xC000_003E);
        assert_eq!(SeccompArch::Aarch64.audit_arch(), 0xC000_00B7);
        assert_eq!(SeccompArch::X86_64.sys_socket(), 41);
        assert_eq!(SeccompArch::Aarch64.sys_socket(), 198);

        for arch in [SeccompArch::X86_64, SeccompArch::Aarch64] {
            assert_eq!(arch.sys_io_uring_setup(), 425);
            assert_eq!(arch.sys_io_uring_enter(), 426);
            assert_eq!(arch.sys_io_uring_register(), 427);
            assert_eq!(arch.sys_clone3(), 435);
        }
    }

    fn assert_none_mode_for_arch(arch: SeccompArch) {
        let prog = build_network_seccomp_filter(arch, NetworkMode::None);
        let audit = arch.audit_arch();
        let sys_sock = arch.sys_socket();

        // Wrong-arch compat syscall (e.g. x86 `int 0x80` i386 or cross-arch) -> KILL_PROCESS
        assert_eq!(
            simulate_seccomp_filter(&prog, AUDIT_ARCH_I386, 1, 0).unwrap(),
            SECCOMP_RET_KILL_PROCESS
        );
        let other_arch = match arch {
            SeccompArch::X86_64 => AUDIT_ARCH_AARCH64,
            SeccompArch::Aarch64 => AUDIT_ARCH_X86_64,
        };
        assert_eq!(
            simulate_seccomp_filter(&prog, other_arch, 1, 0).unwrap(),
            SECCOMP_RET_KILL_PROCESS
        );

        // Async ring & clone3 escape syscalls -> EACCES
        for blocked_nr in [
            arch.sys_io_uring_setup(),
            arch.sys_io_uring_enter(),
            arch.sys_io_uring_register(),
            arch.sys_clone3(),
        ] {
            assert_eq!(
                simulate_seccomp_filter(&prog, audit, blocked_nr, 0).unwrap(),
                SECCOMP_RET_ERRNO_EACCES,
                "expected syscall {blocked_nr} on {arch:?} to return ERRNO|EACCES"
            );
        }

        // AF_UNIX (1) permitted; AF_INET (2), AF_INET6 (10), AF_PACKET (17), AF_VSOCK (40) denied
        assert_eq!(
            simulate_seccomp_filter(&prog, audit, sys_sock, LINUX_AF_UNIX).unwrap(),
            SECCOMP_RET_ALLOW
        );
        for denied_af in BLOCKED_SOCKET_FAMILIES {
            assert_eq!(
                simulate_seccomp_filter(&prog, audit, sys_sock, denied_af).unwrap(),
                SECCOMP_RET_ERRNO_EACCES,
                "expected socket(domain={denied_af}) on {arch:?} to return ERRNO|EACCES"
            );
        }

        // Ordinary syscalls (`read=0`, `write=1`, `execve=59/221`) permitted
        for safe_nr in [0u32, 1, 59, 221, 257] {
            assert_eq!(
                simulate_seccomp_filter(&prog, audit, safe_nr, LINUX_AF_INET).unwrap(),
                SECCOMP_RET_ALLOW
            );
        }
    }

    #[test]
    fn seccomp_none_mode_enforces_arch_socket_families_io_uring_and_clone3() {
        assert_none_mode_for_arch(SeccompArch::X86_64);
        assert_none_mode_for_arch(SeccompArch::Aarch64);

        // Verify x86_64 x32 ABI bit (`0x4000_0000 | nr`) cannot bypass socket or io_uring blocks
        let x64_prog = build_network_seccomp_filter(SeccompArch::X86_64, NetworkMode::None);
        assert_eq!(
            simulate_seccomp_filter(
                &x64_prog,
                AUDIT_ARCH_X86_64,
                X32_SYSCALL_BIT | SYS_SOCKET_X86_64,
                LINUX_AF_UNIX
            )
            .unwrap(),
            SECCOMP_RET_ERRNO_EACCES
        );
        assert_eq!(
            simulate_seccomp_filter(
                &x64_prog,
                AUDIT_ARCH_X86_64,
                X32_SYSCALL_BIT | SYS_IO_URING_SETUP,
                0
            )
            .unwrap(),
            SECCOMP_RET_ERRNO_EACCES
        );
    }

    #[test]
    fn cbpf_vm_executes_auxiliary_alu_len_and_unconditional_jump_opcodes() {
        let prog = [
            SockFilter::stmt(BPF_LD_W_LEN, 0),
            SockFilter::jump(BPF_JMP_JGT_K, 32, 0, 4),
            SockFilter::stmt(BPF_LD_IMM, 0x7FFF_00FF),
            SockFilter::stmt(BPF_ALU_AND_K, 0x7FFF_0000),
            SockFilter::jump(BPF_JMP_JSET_K, 0x7000_0000, 0, 1),
            SockFilter::stmt(BPF_JMP_JA, 1),
            SockFilter::stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS),
            SockFilter::stmt(BPF_RET_A, 0),
        ];
        assert_eq!(
            simulate_seccomp_filter(&prog, AUDIT_ARCH_X86_64, 0, 0).unwrap(),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn seccomp_loopback_only_allows_inet_sockets_but_blocks_io_uring_clone3_and_wrong_arch() {
        for arch in [SeccompArch::X86_64, SeccompArch::Aarch64] {
            let prog = build_network_seccomp_filter(arch, NetworkMode::LoopbackOnly);
            let audit = arch.audit_arch();
            let sys_sock = arch.sys_socket();

            // Wrong-arch killed
            assert_eq!(
                simulate_seccomp_filter(&prog, AUDIT_ARCH_I386, sys_sock, LINUX_AF_UNIX).unwrap(),
                SECCOMP_RET_KILL_PROCESS
            );

            // io_uring_* and clone3 still unconditionally denied with EACCES
            for blocked_nr in [
                arch.sys_io_uring_setup(),
                arch.sys_io_uring_enter(),
                arch.sys_io_uring_register(),
                arch.sys_clone3(),
            ] {
                assert_eq!(
                    simulate_seccomp_filter(&prog, audit, blocked_nr, 0).unwrap(),
                    SECCOMP_RET_ERRNO_EACCES
                );
            }

            // AF_UNIX, AF_INET, and AF_INET6 permitted at seccomp layer (isolated by CLONE_NEWNET lo)
            for allowed_af in [LINUX_AF_UNIX, LINUX_AF_INET, LINUX_AF_INET6] {
                assert_eq!(
                    simulate_seccomp_filter(&prog, audit, sys_sock, allowed_af).unwrap(),
                    SECCOMP_RET_ALLOW
                );
            }
        }
    }

    #[test]
    fn seccomp_full_mode_emits_minimal_single_instruction_allow() {
        for arch in [SeccompArch::X86_64, SeccompArch::Aarch64] {
            let prog = build_network_seccomp_filter(arch, NetworkMode::Full);
            assert_eq!(prog.len(), 1);
            assert_eq!(
                simulate_seccomp_filter(
                    &prog,
                    arch.audit_arch(),
                    arch.sys_io_uring_setup(),
                    LINUX_AF_INET
                )
                .unwrap(),
                SECCOMP_RET_ALLOW
            );
        }
    }

    #[test]
    fn cbpf_vm_rejects_malformed_programs() {
        assert!(simulate_seccomp_filter(&[], AUDIT_ARCH_X86_64, 0, 0).is_err());

        // Out-of-bounds / unaligned `seccomp_data` load
        let unaligned = [
            SockFilter::stmt(BPF_LD_W_ABS, 2),
            SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
        ];
        assert!(simulate_seccomp_filter(&unaligned, AUDIT_ARCH_X86_64, 0, 0).is_err());

        let oob_load = [
            SockFilter::stmt(BPF_LD_W_ABS, 64),
            SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
        ];
        assert!(simulate_seccomp_filter(&oob_load, AUDIT_ARCH_X86_64, 0, 0).is_err());

        // Out-of-bounds jump target
        let oob_jump = [
            SockFilter::jump(BPF_JMP_JEQ_K, 0, 5, 0),
            SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
        ];
        assert!(simulate_seccomp_filter(&oob_jump, AUDIT_ARCH_X86_64, 0, 0).is_err());

        // Unsupported opcode
        let bad_op = [SockFilter::stmt(0xFFFF, 0)];
        assert!(simulate_seccomp_filter(&bad_op, AUDIT_ARCH_X86_64, 0, 0).is_err());
    }

    #[test]
    fn derives_deterministic_zero_net_appcontainer_sid_name() {
        let sid_a = derive_zero_net_appcontainer_sid_name(Path::new("D:\\repos\\interlinked\\"));
        let sid_b = derive_zero_net_appcontainer_sid_name(Path::new("D:/repos/interlinked"));
        let sid_c = derive_zero_net_appcontainer_sid_name(Path::new(r"\\?\D:\repos\interlinked\"));
        let sid_other = derive_zero_net_appcontainer_sid_name(Path::new("D:/repos/other-project"));

        assert_eq!(sid_a, sid_b);
        assert_eq!(sid_a, sid_c);
        assert_ne!(sid_a, sid_other);
        assert!(sid_a.starts_with("interlinked.sandbox."));
        let hex_suffix = sid_a.strip_prefix("interlinked.sandbox.").unwrap();
        assert_eq!(hex_suffix.len(), 16);
        assert!(
            hex_suffix
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn resolves_windows_batch_shims_and_rejects_metacharacter_injection() {
        // Non-batch executables pass straight through
        let (prog, argv) =
            resolve_windows_batch_shim("cargo.exe", &["test".to_string(), "--lib".to_string()]);
        assert_eq!(prog, "cargo.exe");
        assert_eq!(argv, vec!["test", "--lib"]);

        // Case-insensitive `.cmd` / `.bat` targets wrap in `cmd.exe /d /s /c`
        for batch in [
            "npm.cmd",
            "NPX.CMD",
            r"C:\Program Files (x86)\nodejs\npm.cmd",
            "scripts/build.BAT",
            "npm.cmd.",
        ] {
            assert!(is_windows_batch_program(batch), "expected batch: {batch}");
            assert!(
                validate_windows_batch_shim(
                    batch,
                    &[
                        "run".to_string(),
                        "test suite".to_string(),
                        "--ci=1".to_string()
                    ]
                )
                .is_ok()
            );
            let (wrapped_prog, wrapped_args) = resolve_windows_batch_shim(
                batch,
                &[
                    "run".to_string(),
                    "test suite".to_string(),
                    "--ci=1".to_string(),
                ],
            );
            assert_eq!(wrapped_prog, "cmd.exe");
            assert_eq!(&wrapped_args[..3], &["/d", "/s", "/c"]);
            assert!(
                wrapped_args[3].starts_with("\"\""),
                "got: {}",
                wrapped_args[3]
            );
            assert!(
                wrapped_args[3].ends_with("\"\""),
                "got: {}",
                wrapped_args[3]
            );
            assert!(wrapped_args[3].contains("\"run\" \"test suite\" \"--ci=1\""));
        }

        // Metacharacter injection payloads are rejected and stripped
        for payload in [
            "install & calc.exe",
            "run | whoami",
            "%CMDCMDLINE%",
            "!SECRET_VAR!",
            "quote\"breakout",
            "redir > out.txt",
            "redir < in.txt",
            "caret^escape",
            "line1\nwhoami",
            "line1\rwhoami",
        ] {
            let bad_args = vec![payload.to_string()];
            assert!(
                validate_windows_batch_shim("npm.cmd", &bad_args).is_err(),
                "expected injection payload {payload:?} to be rejected"
            );
            let (p, a) = resolve_windows_batch_shim("npm.cmd", &bad_args);
            assert_eq!(p, "cmd.exe");
            assert_eq!(a, vec!["/d", "/s", "/c", "exit /b 1"]);
        }

        assert!(validate_windows_batch_shim("evil&calc.cmd", &[]).is_err());
    }
}
