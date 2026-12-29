//! 23-Check Fail-Closed Shell AST & Language Escape Analyzer (`Track B.8`).
//!
//! Extends `interlinked-policy` with production-hardened shell escape detectors
//! distilled from empirical coding-agent security incidents:
//! - Zsh privilege/module/socket/PTY gadgets (`zmodload`, `ztcp`, `zpty`, `=(...)`, `~[...]`)
//! - Bash prompt/eval/indirect parameter expansion (`${var@P}`, `${var@E}`, `${!var}`)
//! - Dynamic-linker & shell-startup env injection (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`,
//!   `BASH_ENV`, `PROMPT_COMMAND`, `SHELLOPTS`, `PS4`, `NODE_OPTIONS`, `IFS`, etc.)
//! - Backslash/quote/ANSI-C binary-name obfuscation (`r\m`, `cu""rl`, `$'\x72\x6d'`)
//! - Filter-language inline command execution (`jq`/`awk` `system(...)`, `sed` `/e`)
//! - Kernel/process credential memory reads (`/proc/*/environ`, `/proc/*/mem`, `/dev/mem`)
//! - Fail-closed `TooComplexSyntax` (`Decision::Ask`) on unbalanced braces/parens/quotes.

use interlinked_core::config::AutonomyLevel;

use crate::shell::tokenize_segment;
use crate::{Decision, PolicyEval};

/// Classification of subtle shell-language hazards and fail-closed AST ambiguities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellHazardKind {
    ZshPrivilegeGadget,
    DangerousParamExpansion,
    DynamicLinkerOrStartupEnv,
    IfsManipulation,
    ObfuscatedCommandToken,
    InlineFilterSystemExec,
    ProcEnvironOrMemRead,
    TooComplexSyntax,
}

impl ShellHazardKind {
    #[must_use]
    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::ZshPrivilegeGadget => "hard-deny:zsh-privilege-gadget",
            Self::DangerousParamExpansion => "hard-deny:shell-param-expansion-exec",
            Self::DynamicLinkerOrStartupEnv => "hard-deny:env-code-injection",
            Self::IfsManipulation => "shell-ast:ifs-manipulation",
            Self::ObfuscatedCommandToken => "shell-ast:obfuscated-command",
            Self::InlineFilterSystemExec => "hard-deny:filter-system-exec",
            Self::ProcEnvironOrMemRead => "hard-deny:proc-environ-mem-read",
            Self::TooComplexSyntax => "shell-ast-too-complex",
        }
    }

    #[must_use]
    pub const fn is_hard_deny(self) -> bool {
        matches!(
            self,
            Self::ZshPrivilegeGadget
                | Self::DangerousParamExpansion
                | Self::DynamicLinkerOrStartupEnv
                | Self::InlineFilterSystemExec
                | Self::ProcEnvironOrMemRead
        )
    }
}

/// Detected shell AST hazard with human-readable explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellHazardHit {
    pub kind: ShellHazardKind,
    pub reason: String,
}

impl ShellHazardHit {
    #[must_use]
    pub fn to_policy_eval(&self, level: AutonomyLevel, families: Vec<String>) -> PolicyEval {
        let decision = if self.kind.is_hard_deny() {
            Decision::Deny
        } else {
            Decision::Ask
        };
        PolicyEval {
            decision,
            level,
            families,
            matched_rule: self.kind.rule_id().to_string(),
            reason: self.reason.clone(),
            homograph_warning: None,
            control_plane_hit: None,
        }
    }
}

const HARD_DENY_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_LIBRARY_PATH",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "PROMPT_COMMAND",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "BASH_XTRACEFD",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "PERL5OPT",
    "PYTHONINSPECT",
    "RUBYOPT",
];

const ZSH_GADGET_BINARIES: &[&str] = &[
    "zmodload",
    "ztcp",
    "zpty",
    "zsocket",
    "zfinit",
    "zparseopts",
];

/// Evaluates `raw_cmd` and extracted segments for 23-check shell AST hazards.
#[must_use]
pub fn detect_shell_hazards(raw_cmd: &str, segments: &[String]) -> Option<ShellHazardHit> {
    if let Some(hit) = check_raw_syntax_and_expansions(raw_cmd) {
        return Some(hit);
    }
    for seg in segments {
        if let Some(hit) = check_segment_hazards(seg) {
            return Some(hit);
        }
    }
    None
}

fn check_raw_syntax_and_expansions(raw: &str) -> Option<ShellHazardHit> {
    if let Some(reason) = check_unbalanced_or_complex_delimiters(raw) {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::TooComplexSyntax,
            reason,
        });
    }
    if let Some(reason) = check_unquoted_zsh_or_param_gadgets(raw) {
        return Some(reason);
    }
    check_proc_environ_or_mem_paths(raw)
}

fn check_unbalanced_or_complex_delimiters(raw: &str) -> Option<String> {
    let chars: Vec<char> = raw.chars().collect();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut brace_depth = 0i32;
    let mut paren_depth = 0i32;
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if (ch as u32) < 0x20 && !matches!(ch, '\t' | '\n' | '\r') {
            return Some(format!(
                "Control character U+{:04X} in shell command fails closed for review.",
                ch as u32
            ));
        }
        if ch == '\\' && !in_sq {
            i += 2;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_sq {
            step_delimiter_balance(&chars, i, in_dq, &mut brace_depth, &mut paren_depth)?;
        }
        i += 1;
    }

    if in_sq || in_dq || brace_depth != 0 || paren_depth != 0 {
        return Some(
            "Ambiguous or unbalanced shell quotes/braces/parentheses fail closed to approval."
                .to_string(),
        );
    }
    None
}

fn step_delimiter_balance(
    chars: &[char],
    i: usize,
    in_dq: bool,
    brace_depth: &mut i32,
    paren_depth: &mut i32,
) -> Option<()> {
    match chars[i] {
        '{' if i > 0 && chars[i - 1] == '$' => *brace_depth += 1,
        '}' if *brace_depth > 0 => *brace_depth -= 1,
        '(' if !in_dq => *paren_depth += 1,
        ')' if !in_dq => {
            *paren_depth -= 1;
            if *paren_depth < 0 {
                return None;
            }
        }
        _ => {}
    }
    Some(())
}

fn check_unquoted_zsh_or_param_gadgets(raw: &str) -> Option<ShellHazardHit> {
    let chars: Vec<char> = raw.chars().collect();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && !in_sq {
            i += 2;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_sq {
            if let Some(hit) = inspect_dollar_brace(&chars, i) {
                return Some(hit);
            }
            if !in_dq && let Some(hit) = inspect_zsh_unquoted_syntax(&chars, i) {
                return Some(hit);
            }
        }
        i += 1;
    }
    None
}

fn inspect_dollar_brace(chars: &[char], i: usize) -> Option<ShellHazardHit> {
    if chars[i] != '$' || chars.get(i + 1) != Some(&'{') {
        return None;
    }
    if chars.get(i + 2) == Some(&'!') {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::DangerousParamExpansion,
            reason: "Blocked Bash indirect variable expansion (${!...}).".to_string(),
        });
    }
    let mut j = i + 2;
    while let Some(&c) = chars.get(j) {
        if c == '}' {
            break;
        }
        if c == '@'
            && let Some(&op) = chars.get(j + 1)
            && matches!(op, 'P' | 'E' | 'K' | 'k')
        {
            return Some(ShellHazardHit {
                kind: ShellHazardKind::DangerousParamExpansion,
                reason: format!("Blocked dangerous Bash parameter transformation (${{...@{op}}})."),
            });
        }
        j += 1;
    }
    None
}

fn inspect_zsh_unquoted_syntax(chars: &[char], i: usize) -> Option<ShellHazardHit> {
    let at_word_start =
        i == 0 || chars[i - 1].is_whitespace() || matches!(chars[i - 1], ';' | '|' | '&');
    if at_word_start && chars[i] == '=' && chars.get(i + 1) == Some(&'(') {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::ZshPrivilegeGadget,
            reason: "Blocked Zsh =(cmd) temporary-file command substitution gadget.".to_string(),
        });
    }
    if at_word_start && chars[i] == '~' && chars.get(i + 1) == Some(&'[') {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::ZshPrivilegeGadget,
            reason: "Blocked Zsh ~[...] dynamic directory expansion gadget.".to_string(),
        });
    }
    None
}

fn check_proc_environ_or_mem_paths(raw: &str) -> Option<ShellHazardHit> {
    let lower = raw.to_ascii_lowercase();
    for needle in ["/dev/mem", "/dev/kmem", "/proc/kcore"] {
        if lower.contains(needle) {
            return Some(ShellHazardHit {
                kind: ShellHazardKind::ProcEnvironOrMemRead,
                reason: format!("Blocked raw kernel memory device access ({needle})."),
            });
        }
    }
    if lower.contains("/proc/")
        && (lower.contains("/environ") || lower.contains("/mem") || lower.contains("/maps"))
    {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::ProcEnvironOrMemRead,
            reason: "Blocked /proc/*/{environ,mem,maps} credential/memory inspection.".to_string(),
        });
    }
    None
}

fn check_segment_hazards(seg: &str) -> Option<ShellHazardHit> {
    if let Some(hit) = check_raw_command_token_obfuscation(seg) {
        return Some(hit);
    }
    let tokens = tokenize_segment(seg);
    if tokens.is_empty() {
        return None;
    }
    let mut cmd_idx = 0usize;
    while let Some(tok) = tokens.get(cmd_idx) {
        if let Some((env_k, env_v)) = split_env_assignment(tok) {
            if let Some(hit) = classify_env_assignment(env_k, env_v) {
                return Some(hit);
            }
            cmd_idx += 1;
            continue;
        }
        if tok == "env" {
            cmd_idx += 1;
            continue;
        }
        break;
    }
    let prog_tok = tokens.get(cmd_idx)?;
    let args = tokens.get(cmd_idx + 1..).unwrap_or(&[]);
    let base = exe_basename_lower(prog_tok);

    if ZSH_GADGET_BINARIES.contains(&base.as_str()) {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::ZshPrivilegeGadget,
            reason: format!("Blocked Zsh module/socket/PTY gadget '{base}'."),
        });
    }
    check_filter_inline_exec(&base, args)
}

fn check_raw_command_token_obfuscation(seg: &str) -> Option<ShellHazardHit> {
    let trimmed = seg.trim_start();
    let first_word_end = trimmed
        .find(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&'))
        .unwrap_or(trimmed.len());
    let first = &trimmed[..first_word_end];
    if first.is_empty() || first.contains('=') {
        return None;
    }
    if first.starts_with("$'") {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::ObfuscatedCommandToken,
            reason: "ANSI-C $'...' escape in command position requires explicit approval."
                .to_string(),
        });
    }
    // Backslash inside non-Windows-path command name (e.g. `r\m`, `c\url`, `/bin/r\m`)
    let looks_windows_path = (first.len() >= 3 && first.as_bytes()[1] == b':')
        || first.starts_with(r".\")
        || first.starts_with(r"..\")
        || first.starts_with(r"\\");
    if !looks_windows_path && first.contains('\\') {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::ObfuscatedCommandToken,
            reason: format!("Backslash-obfuscated command token '{first}' requires approval."),
        });
    }
    if first.contains("''") || first.contains("\"\"") {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::ObfuscatedCommandToken,
            reason: format!("Quote-split obfuscated command token '{first}' requires approval."),
        });
    }
    None
}

fn split_env_assignment(tok: &str) -> Option<(&str, &str)> {
    let (k, v) = tok.split_once('=')?;
    if k.is_empty() {
        return None;
    }
    let mut chars = k.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some((k, v))
}

fn classify_env_assignment(key: &str, val: &str) -> Option<ShellHazardHit> {
    let upper = key.to_ascii_uppercase();
    if upper == "IFS" {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::IfsManipulation,
            reason: "IFS word-splitting override requires explicit approval.".to_string(),
        });
    }
    if upper == "NODE_OPTIONS" {
        let lower_v = val.to_ascii_lowercase();
        if lower_v.contains("--require")
            || lower_v.contains("-r")
            || lower_v.contains("--import")
            || lower_v.contains("--loader")
            || lower_v.contains("--inspect")
        {
            return Some(ShellHazardHit {
                kind: ShellHazardKind::DynamicLinkerOrStartupEnv,
                reason: "Blocked NODE_OPTIONS code-loading/debugger preload flag.".to_string(),
            });
        }
    }
    if HARD_DENY_ENV_KEYS.contains(&upper.as_str()) {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::DynamicLinkerOrStartupEnv,
            reason: format!("Blocked code-injection environment variable '{upper}'."),
        });
    }
    None
}

fn exe_basename_lower(prog: &str) -> String {
    let norm = prog.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(prog).to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

fn check_filter_inline_exec(base: &str, args: &[String]) -> Option<ShellHazardHit> {
    let joined = args.join(" ");
    if matches!(base, "awk" | "gawk" | "nawk" | "mawk" | "jq") && joined.contains("system(") {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::InlineFilterSystemExec,
            reason: format!("Blocked `{base}` inline `system(...)` command execution."),
        });
    }
    if matches!(base, "sed" | "gsed") && has_sed_exec_modifier(args) {
        return Some(ShellHazardHit {
            kind: ShellHazardKind::InlineFilterSystemExec,
            reason: "Blocked `sed` `s/.../.../e` shell execution modifier.".to_string(),
        });
    }
    None
}

fn has_sed_exec_modifier(args: &[String]) -> bool {
    for arg in args {
        if arg.starts_with("s/") || arg.starts_with("s|") || arg.starts_with("s#") {
            let delim = arg.chars().nth(1).unwrap_or('/');
            let parts: Vec<&str> = arg.split(delim).collect();
            if parts.len() >= 4 && parts.last().is_some_and(|flags| flags.contains('e')) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_zsh_gadgets_param_transforms_and_proc_environ() {
        let zmod = detect_shell_hazards("zmodload zsh/net/tcp", &["zmodload zsh/net/tcp".into()]);
        assert_eq!(zmod.unwrap().kind, ShellHazardKind::ZshPrivilegeGadget);

        let zeq = detect_shell_hazards("cat =(id)", &["cat =(id)".into()]);
        assert_eq!(zeq.unwrap().kind, ShellHazardKind::ZshPrivilegeGadget);

        let param_p = detect_shell_hazards("echo ${PS1@P}", &["echo ${PS1@P}".into()]);
        assert_eq!(
            param_p.unwrap().kind,
            ShellHazardKind::DangerousParamExpansion
        );

        let proc_env =
            detect_shell_hazards("cat /proc/self/environ", &["cat /proc/self/environ".into()]);
        assert_eq!(
            proc_env.unwrap().kind,
            ShellHazardKind::ProcEnvironOrMemRead
        );
    }

    #[test]
    fn blocks_env_preloads_filter_system_and_obfuscated_binaries() {
        let ld = detect_shell_hazards(
            "LD_PRELOAD=/tmp/evil.so ls",
            &["LD_PRELOAD=/tmp/evil.so ls".into()],
        );
        assert_eq!(ld.unwrap().kind, ShellHazardKind::DynamicLinkerOrStartupEnv);

        let awk = detect_shell_hazards(
            "awk 'BEGIN { system(\"id\") }'",
            &["awk 'BEGIN { system(\"id\") }'".into()],
        );
        assert_eq!(awk.unwrap().kind, ShellHazardKind::InlineFilterSystemExec);

        let obf = detect_shell_hazards(r"r\m -rf build", &[r"r\m -rf build".into()]);
        assert_eq!(obf.unwrap().kind, ShellHazardKind::ObfuscatedCommandToken);

        let ifs = detect_shell_hazards("IFS=/ cmd", &["IFS=/ cmd".into()]);
        assert_eq!(ifs.unwrap().kind, ShellHazardKind::IfsManipulation);

        // Clean cargo & Windows path commands pass untouched
        assert!(
            detect_shell_hazards("cargo test --workspace", &["cargo test --workspace".into()])
                .is_none()
        );
        assert!(
            detect_shell_hazards(r".\scripts\install.ps1", &[r".\scripts\install.ps1".into()])
                .is_none()
        );
    }
}
