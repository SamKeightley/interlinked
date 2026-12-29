//! Structural zero-shell POSIX command tokenizer & AST security guard.
//!
//! Lexes command strings into explicit [`CommandNode`] pipelines/lists without
//! invoking `/bin/sh`, while rejecting NUL bytes, Unicode BiDi spoofing overrides,
//! unclosed quotes, subshells, command/process substitutions, `eval`, inline
//! interpreter `-c`/`-e` execution, and `CVE-2026-49959` Git flag smuggling.

use std::fmt;

use interlinked_core::config::AutonomyLevel;

use crate::shell::{normalize_exe_name, strip_command_wrappers};
use crate::{Decision, PolicyEval};

/// Pipeline or list chaining operator preceding a [`CommandNode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainOp {
    Pipe,
    And,
    Or,
    Seq,
    Background,
}

impl ChainOp {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pipe => "|",
            Self::And => "&&",
            Self::Or => "||",
            Self::Seq => ";",
            Self::Background => "&",
        }
    }
}

/// Parsed zero-shell command node inside a pipeline or command list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandNode {
    pub program: String,
    pub args: Vec<String>,
    pub operator_before: Option<ChainOp>,
}

/// Structural security violation category detected by [`parse_and_guard_command`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardViolationKind {
    NulByte,
    BidiSpoofing,
    UnclosedQuote,
    EmptyStage,
    Subshell,
    CommandSubstitution,
    ProcessSubstitution,
    EvalExecution,
    InlineInterpreter,
    DangerousGitConfig,
    DangerousGitExec,
}

impl GuardViolationKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NulByte => "nul-byte",
            Self::BidiSpoofing => "bidi-spoofing",
            Self::UnclosedQuote => "unclosed-quote",
            Self::EmptyStage => "empty-stage",
            Self::Subshell => "subshell",
            Self::CommandSubstitution => "command-substitution",
            Self::ProcessSubstitution => "process-substitution",
            Self::EvalExecution => "eval-execution",
            Self::InlineInterpreter => "inline-interpreter",
            Self::DangerousGitConfig => "git-config-exec",
            Self::DangerousGitExec => "git-exec-flag",
        }
    }
}

/// Structured error returned when [`parse_and_guard_command`] blocks a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandGuardViolation {
    pub kind: GuardViolationKind,
    pub message: String,
}

impl CommandGuardViolation {
    fn new(kind: GuardViolationKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn is_hard_deny(&self) -> bool {
        matches!(
            self.kind,
            GuardViolationKind::NulByte
                | GuardViolationKind::BidiSpoofing
                | GuardViolationKind::EvalExecution
                | GuardViolationKind::DangerousGitConfig
                | GuardViolationKind::DangerousGitExec
        )
    }

    #[must_use]
    pub fn matched_rule(&self) -> String {
        match self.kind {
            GuardViolationKind::BidiSpoofing => "homograph".to_string(),
            GuardViolationKind::DangerousGitConfig => "hard-deny:git-config-exec".to_string(),
            GuardViolationKind::DangerousGitExec => "hard-deny:git-exec-flag".to_string(),
            other => format!("command-guard:{}", other.as_str()),
        }
    }
}

impl fmt::Display for CommandGuardViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.kind.as_str(), self.message)
    }
}

impl std::error::Error for CommandGuardViolation {}

pub(crate) fn evaluate_guard_with_wrappers(
    cmd: &str,
    wrapped_cmds: &[String],
) -> Option<CommandGuardViolation> {
    match parse_and_guard_command(cmd) {
        Ok(_) => wrapped_cmds
            .iter()
            .find_map(|inner| parse_and_guard_command(inner).err()),
        Err(v) if v.kind == GuardViolationKind::InlineInterpreter && !wrapped_cmds.is_empty() => {
            wrapped_cmds
                .iter()
                .find_map(|inner| parse_and_guard_command(inner).err())
        }
        Err(v) => Some(v),
    }
}

pub(crate) fn hard_deny_eval(
    level: AutonomyLevel,
    families: &[String],
    guard_err: &Option<CommandGuardViolation>,
) -> Option<PolicyEval> {
    let v = guard_err.as_ref()?;
    v.is_hard_deny()
        .then(|| violation_eval(v, level, families.to_vec()))
}

pub(crate) fn violation_eval(
    v: &CommandGuardViolation,
    level: AutonomyLevel,
    families: Vec<String>,
) -> PolicyEval {
    let homograph_warning = (v.kind == GuardViolationKind::BidiSpoofing).then(|| v.message.clone());
    PolicyEval {
        decision: Decision::Deny,
        level,
        families,
        matched_rule: v.matched_rule(),
        reason: format!("Blocked by structural command guard: {}", v.message),
        homograph_warning,
        control_plane_hit: None,
    }
}

/// Tokenizes a POSIX command pipeline/list into [`CommandNode`] items and enforces
/// zero-shell structural security invariants.
pub fn parse_and_guard_command(raw: &str) -> Result<Vec<CommandNode>, CommandGuardViolation> {
    reject_nul_and_bidi(raw)?;
    let stripped = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let nodes = lex_command_nodes(stripped)?;
    for node in &nodes {
        guard_command_node(node)?;
    }
    Ok(nodes)
}

fn reject_nul_and_bidi(raw: &str) -> Result<(), CommandGuardViolation> {
    for ch in raw.chars() {
        if ch == '\0' {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::NulByte,
                "NUL byte (0x00) is forbidden in command strings",
            ));
        }
        if is_bidi_spoofing_char(ch) {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::BidiSpoofing,
                format!(
                    "Unicode Bidirectional spoofing codepoint U+{:04X} is forbidden",
                    ch as u32
                ),
            ));
        }
    }
    Ok(())
}

fn is_bidi_spoofing_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuoteState {
    Unquoted,
    Single,
    Double,
}

#[derive(Default)]
struct LexBuffer {
    nodes: Vec<CommandNode>,
    words: Vec<String>,
    cur: String,
    in_word: bool,
    pending_op: Option<ChainOp>,
    op_requires_rhs: bool,
}

impl LexBuffer {
    fn flush_word(&mut self) {
        if self.in_word {
            self.words.push(std::mem::take(&mut self.cur));
            self.in_word = false;
        }
    }

    fn flush_command(
        &mut self,
        next_op: ChainOp,
        requires_rhs: bool,
    ) -> Result<(), CommandGuardViolation> {
        self.flush_word();
        let Some((first, rest)) = self.words.split_first() else {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::EmptyStage,
                format!("unexpected empty command before '{}'", next_op.as_str()),
            ));
        };
        let node = CommandNode {
            program: first.clone(),
            args: rest.to_vec(),
            operator_before: self.pending_op.take(),
        };
        self.nodes.push(node);
        self.words.clear();
        self.pending_op = Some(next_op);
        self.op_requires_rhs = requires_rhs;
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<CommandNode>, CommandGuardViolation> {
        self.flush_word();
        if let Some((first, rest)) = self.words.split_first() {
            self.nodes.push(CommandNode {
                program: first.clone(),
                args: rest.to_vec(),
                operator_before: self.pending_op.take(),
            });
            return Ok(self.nodes);
        }
        if self.op_requires_rhs {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::EmptyStage,
                "trailing pipeline or logical operator missing right-hand command",
            ));
        }
        Ok(self.nodes)
    }
}

fn lex_command_nodes(input: &str) -> Result<Vec<CommandNode>, CommandGuardViolation> {
    let chars: Vec<char> = input.chars().collect();
    let mut state = QuoteState::Unquoted;
    let mut buf = LexBuffer::default();
    let mut i = 0usize;

    while i < chars.len() {
        i = match state {
            QuoteState::Single => step_single_quote(&chars, i, &mut state, &mut buf),
            QuoteState::Double => step_double_quote(&chars, i, &mut state, &mut buf)?,
            QuoteState::Unquoted => step_unquoted(&chars, i, &mut state, &mut buf)?,
        };
    }

    if state != QuoteState::Unquoted {
        return Err(CommandGuardViolation::new(
            GuardViolationKind::UnclosedQuote,
            "unclosed quote in command string",
        ));
    }

    buf.finish()
}

fn step_single_quote(
    chars: &[char],
    i: usize,
    state: &mut QuoteState,
    buf: &mut LexBuffer,
) -> usize {
    let ch = chars[i];
    if ch == '\'' {
        *state = QuoteState::Unquoted;
    } else {
        buf.cur.push(ch);
    }
    i + 1
}

fn step_double_quote(
    chars: &[char],
    i: usize,
    state: &mut QuoteState,
    buf: &mut LexBuffer,
) -> Result<usize, CommandGuardViolation> {
    let ch = chars[i];
    if ch == '"' {
        *state = QuoteState::Unquoted;
        return Ok(i + 1);
    }
    if ch == '\\' {
        let Some(&next) = chars.get(i + 1) else {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::UnclosedQuote,
                "trailing backslash inside double quotes",
            ));
        };
        if next == '\n' {
            return Ok(i + 2);
        }
        if matches!(next, '"' | '\\' | '$' | '`') {
            buf.cur.push(next);
        } else {
            buf.cur.push('\\');
            buf.cur.push(next);
        }
        return Ok(i + 2);
    }
    if ch == '`' {
        return Err(CommandGuardViolation::new(
            GuardViolationKind::CommandSubstitution,
            "backtick command substitution is forbidden",
        ));
    }
    if ch == '$' && is_dollar_command_sub(chars, i) {
        return Err(CommandGuardViolation::new(
            GuardViolationKind::CommandSubstitution,
            "$(...) command substitution is forbidden",
        ));
    }
    buf.cur.push(ch);
    Ok(i + 1)
}

fn step_unquoted(
    chars: &[char],
    i: usize,
    state: &mut QuoteState,
    buf: &mut LexBuffer,
) -> Result<usize, CommandGuardViolation> {
    let ch = chars[i];
    if matches!(ch, ' ' | '\t' | '\r') {
        buf.flush_word();
        return Ok(i + 1);
    }
    if ch == '\n' {
        return step_newline(i, buf);
    }
    if ch == '#' && !buf.in_word {
        return Ok(skip_comment_line(chars, i + 1));
    }
    if ch == '\\' {
        return step_unquoted_escape(chars, i, buf);
    }
    if ch == '\'' {
        *state = QuoteState::Single;
        buf.in_word = true;
        return Ok(i + 1);
    }
    if ch == '"' {
        *state = QuoteState::Double;
        buf.in_word = true;
        return Ok(i + 1);
    }
    if let Some(next_i) = try_step_dollar_or_subshell(chars, i, buf)? {
        return Ok(next_i);
    }
    if let Some(next_i) = try_step_operator_or_redirect(chars, i, buf)? {
        return Ok(next_i);
    }
    buf.cur.push(ch);
    buf.in_word = true;
    Ok(i + 1)
}

fn step_newline(i: usize, buf: &mut LexBuffer) -> Result<usize, CommandGuardViolation> {
    buf.flush_word();
    if !buf.words.is_empty() {
        buf.flush_command(ChainOp::Seq, false)?;
    }
    Ok(i + 1)
}

fn skip_comment_line(chars: &[char], mut i: usize) -> usize {
    while i < chars.len() && chars[i] != '\n' {
        i += 1;
    }
    i
}

fn step_unquoted_escape(
    chars: &[char],
    i: usize,
    buf: &mut LexBuffer,
) -> Result<usize, CommandGuardViolation> {
    let Some(&next) = chars.get(i + 1) else {
        return Err(CommandGuardViolation::new(
            GuardViolationKind::UnclosedQuote,
            "trailing unescaped backslash at end of command",
        ));
    };
    if next != '\n' {
        buf.cur.push(next);
        buf.in_word = true;
    }
    Ok(i + 2)
}

fn is_dollar_command_sub(chars: &[char], i: usize) -> bool {
    let next = chars.get(i + 1).copied();
    if next == Some('(') {
        return true;
    }
    next == Some('{')
        && chars
            .get(i + 2)
            .is_some_and(|c| c.is_whitespace() || *c == '|')
}

fn try_step_dollar_or_subshell(
    chars: &[char],
    i: usize,
    buf: &mut LexBuffer,
) -> Result<Option<usize>, CommandGuardViolation> {
    let ch = chars[i];
    if ch == '`' {
        return Err(CommandGuardViolation::new(
            GuardViolationKind::CommandSubstitution,
            "unescaped backtick command substitution is forbidden",
        ));
    }
    if ch == '$' {
        if is_dollar_command_sub(chars, i) {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::CommandSubstitution,
                "$(...) command substitution is forbidden",
            ));
        }
        if chars.get(i + 1) == Some(&'\'') {
            return consume_ansi_c_quote(chars, i + 2, buf).map(Some);
        }
        return Ok(None);
    }
    if matches!(ch, '<' | '>') && chars.get(i + 1) == Some(&'(') {
        return Err(CommandGuardViolation::new(
            GuardViolationKind::ProcessSubstitution,
            "process substitution <(...) / >(...) is forbidden",
        ));
    }
    if matches!(ch, '(' | ')') {
        return Err(CommandGuardViolation::new(
            GuardViolationKind::Subshell,
            "nested subshell ( ... ) is forbidden",
        ));
    }
    Ok(None)
}

fn consume_ansi_c_quote(
    chars: &[char],
    mut i: usize,
    buf: &mut LexBuffer,
) -> Result<usize, CommandGuardViolation> {
    buf.in_word = true;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' {
            let Some(&esc) = chars.get(i + 1) else {
                return Err(CommandGuardViolation::new(
                    GuardViolationKind::UnclosedQuote,
                    "unclosed ANSI-C $'...' string",
                ));
            };
            buf.cur.push(esc);
            i += 2;
            continue;
        }
        if ch == '\'' {
            return Ok(i + 1);
        }
        buf.cur.push(ch);
        i += 1;
    }
    Err(CommandGuardViolation::new(
        GuardViolationKind::UnclosedQuote,
        "unclosed ANSI-C $'...' string",
    ))
}

fn try_step_operator_or_redirect(
    chars: &[char],
    i: usize,
    buf: &mut LexBuffer,
) -> Result<Option<usize>, CommandGuardViolation> {
    match chars[i] {
        ';' => {
            buf.flush_command(ChainOp::Seq, false)?;
            Ok(Some(i + 1))
        }
        '|' => {
            if chars.get(i + 1) == Some(&'|') {
                buf.flush_command(ChainOp::Or, true)?;
                Ok(Some(i + 2))
            } else {
                let width = if chars.get(i + 1) == Some(&'&') { 2 } else { 1 };
                buf.flush_command(ChainOp::Pipe, true)?;
                Ok(Some(i + width))
            }
        }
        '&' => step_ampersand(chars, i, buf).map(Some),
        '>' | '<' => Ok(Some(consume_redirection_token(chars, i, buf)?)),
        _ => Ok(None),
    }
}

fn step_ampersand(
    chars: &[char],
    i: usize,
    buf: &mut LexBuffer,
) -> Result<usize, CommandGuardViolation> {
    if chars.get(i + 1) == Some(&'&') {
        buf.flush_command(ChainOp::And, true)?;
        return Ok(i + 2);
    }
    if chars.get(i + 1) == Some(&'>') {
        if chars.get(i + 2) == Some(&'(') {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::ProcessSubstitution,
                "process substitution >(...) is forbidden",
            ));
        }
        buf.flush_word();
        let (tok, width) = if chars.get(i + 2) == Some(&'>') {
            ("&>>", 3)
        } else {
            ("&>", 2)
        };
        buf.words.push(tok.to_string());
        return Ok(i + width);
    }
    buf.flush_command(ChainOp::Background, false)?;
    Ok(i + 1)
}

fn consume_redirection_token(
    chars: &[char],
    i: usize,
    buf: &mut LexBuffer,
) -> Result<usize, CommandGuardViolation> {
    let fd_prefix = take_numeric_fd_prefix(buf);
    let ch = chars[i];
    let next = chars.get(i + 1).copied();
    if ch == '>' && next == Some('&') {
        return consume_fd_dup_redirect(chars, i, &fd_prefix, buf);
    }

    let (op_str, width) = match (ch, next) {
        ('>', Some('>')) => (">>", 2),
        ('>', Some('|')) => (">|", 2),
        ('<', Some('<')) if chars.get(i + 2) == Some(&'<') => ("<<<", 3),
        ('<', Some('<')) => ("<<", 2),
        ('<', Some('>')) => ("<>", 2),
        ('<', Some('&')) => ("<&", 2),
        ('>', _) => (">", 1),
        _ => ("<", 1),
    };
    buf.words.push(format!("{fd_prefix}{op_str}"));
    Ok(i + width)
}

fn take_numeric_fd_prefix(buf: &mut LexBuffer) -> String {
    if buf.in_word && !buf.cur.is_empty() && buf.cur.bytes().all(|b| b.is_ascii_digit()) {
        buf.in_word = false;
        std::mem::take(&mut buf.cur)
    } else {
        buf.flush_word();
        String::new()
    }
}

fn consume_fd_dup_redirect(
    chars: &[char],
    i: usize,
    fd_prefix: &str,
    buf: &mut LexBuffer,
) -> Result<usize, CommandGuardViolation> {
    if chars.get(i + 2) == Some(&'(') {
        return Err(CommandGuardViolation::new(
            GuardViolationKind::ProcessSubstitution,
            "process substitution >(...) is forbidden",
        ));
    }
    let mut tok = format!("{fd_prefix}>&");
    let mut j = i + 2;
    if chars.get(j) == Some(&'-') {
        tok.push('-');
        j += 1;
    } else {
        while chars.get(j).is_some_and(|c| c.is_ascii_digit()) {
            tok.push(chars[j]);
            j += 1;
        }
    }
    buf.words.push(tok);
    Ok(j)
}

// ---------------------------------------------------------------------------
// Structural AST node guards (`eval`, inline interpreters, Git CVE-2026-49959)
// ---------------------------------------------------------------------------

fn guard_command_node(node: &CommandNode) -> Result<(), CommandGuardViolation> {
    let mut all_tokens = Vec::with_capacity(node.args.len() + 1);
    all_tokens.push(node.program.clone());
    all_tokens.extend(node.args.iter().cloned());

    check_single_invocation(&node.program, &node.args)?;

    let cleaned = strip_leading_redirects_and_wrappers(&all_tokens);
    if let Some((eff_prog, eff_args)) = cleaned.split_first()
        && (eff_prog != &node.program || eff_args.len() != node.args.len())
    {
        check_single_invocation(eff_prog, eff_args)?;
    }

    Ok(())
}

fn strip_leading_redirects_and_wrappers(tokens: &[String]) -> Vec<String> {
    let mut idx = 0usize;
    while let Some(tok) = tokens.get(idx) {
        if is_standalone_redirect_op(tok) {
            idx = (idx + 2).min(tokens.len());
        } else if is_self_contained_redirect(tok) {
            idx += 1;
        } else {
            break;
        }
    }
    let unwrapped = strip_command_wrappers(tokens.get(idx..).unwrap_or(&[]));
    strip_shell_builtin_wrapper(unwrapped).to_vec()
}

fn strip_shell_builtin_wrapper(tokens: &[String]) -> &[String] {
    let Some(first) = tokens.first() else {
        return tokens;
    };
    if !matches!(
        raw_binary_basename(first).as_str(),
        "command" | "nohup" | "builtin"
    ) {
        return tokens;
    }
    let mut j = 1usize;
    while let Some(tok) = tokens.get(j) {
        if tok == "--" {
            return tokens.get(j + 1..).unwrap_or(&[]);
        }
        if !tok.starts_with('-') {
            break;
        }
        j += 1;
    }
    tokens.get(j..).unwrap_or(&[])
}

fn is_standalone_redirect_op(tok: &str) -> bool {
    let rest = tok.trim_start_matches(|c: char| c.is_ascii_digit());
    matches!(
        rest,
        ">" | ">>" | ">|" | "&>" | "&>>" | "<" | "<<" | "<<<" | "<>"
    )
}

fn is_self_contained_redirect(tok: &str) -> bool {
    let rest = tok.trim_start_matches(|c: char| c.is_ascii_digit());
    (rest.starts_with(">&") || rest.starts_with("<&")) && rest.len() > 2
}

fn raw_binary_basename(program: &str) -> String {
    let slash_norm = program.replace('\\', "/");
    let base = slash_norm
        .rsplit('/')
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

fn check_single_invocation(program: &str, args: &[String]) -> Result<(), CommandGuardViolation> {
    let raw_base = raw_binary_basename(program);
    let norm_exe = normalize_exe_name(program);

    if raw_base == "eval" {
        return Err(CommandGuardViolation::new(
            GuardViolationKind::EvalExecution,
            "`eval` dynamic shell execution is forbidden",
        ));
    }

    check_inline_interpreter(&raw_base, &norm_exe, args)?;

    if norm_exe == "git" || raw_base == "git" {
        check_git_structural_flags(args)?;
    }

    Ok(())
}

fn check_inline_interpreter(
    raw_base: &str,
    norm_exe: &str,
    args: &[String],
) -> Result<(), CommandGuardViolation> {
    if matches!(raw_base, "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash") {
        return check_posix_shell_inline(raw_base, args);
    }
    if norm_exe == "python" || is_versioned_python(raw_base) {
        return check_python_inline(raw_base, args);
    }
    if matches!(raw_base, "node" | "nodejs") {
        return check_node_inline(raw_base, args);
    }
    if matches!(raw_base, "perl" | "ruby") {
        return check_perl_ruby_inline(raw_base, args);
    }
    if matches!(norm_exe, "pwsh" | "powershell") {
        return check_powershell_inline(raw_base, args);
    }
    if norm_exe == "cmd" {
        return check_cmd_exe_inline(args);
    }
    Ok(())
}

fn is_versioned_python(raw_base: &str) -> bool {
    raw_base == "python2"
        || raw_base == "python3"
        || raw_base
            .strip_prefix("python3.")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_short_flag_cluster_with(arg: &str, ch: char) -> bool {
    arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains(ch)
}

fn is_end_of_options_or_positional(arg: &str) -> bool {
    arg == "--" || arg == "-" || !arg.starts_with('-')
}

fn check_posix_shell_inline(shell: &str, args: &[String]) -> Result<(), CommandGuardViolation> {
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if arg == "--" || arg == "-" {
            break;
        }
        if matches!(
            arg.as_str(),
            "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file"
        ) {
            i += 2;
            continue;
        }
        if !arg.starts_with('-') && !arg.starts_with('+') {
            break;
        }
        if is_short_flag_cluster_with(arg, 'c') {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::InlineInterpreter,
                format!("inline shell execution `{shell} -c` is forbidden"),
            ));
        }
        i += 1;
    }
    Ok(())
}

fn check_python_inline(py: &str, args: &[String]) -> Result<(), CommandGuardViolation> {
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if is_end_of_options_or_positional(arg) || arg.starts_with("-m") {
            break;
        }
        if matches!(arg.as_str(), "-W" | "-X" | "--check-hash-based-pycs") {
            i += 2;
            continue;
        }
        if is_short_flag_cluster_with(arg, 'c') {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::InlineInterpreter,
                format!("inline Python execution `{py} -c` is forbidden"),
            ));
        }
        i += 1;
    }
    Ok(())
}

fn check_node_inline(node: &str, args: &[String]) -> Result<(), CommandGuardViolation> {
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if is_end_of_options_or_positional(arg) {
            break;
        }
        if is_node_value_option(arg) {
            i += 2;
            continue;
        }
        if arg == "--eval" || arg.starts_with("--eval=") || is_short_flag_cluster_with(arg, 'e') {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::InlineInterpreter,
                format!("inline Node evaluation `{node} -e/--eval` is forbidden"),
            ));
        }
        i += 1;
    }
    Ok(())
}

fn is_node_value_option(arg: &str) -> bool {
    matches!(
        arg,
        "-r" | "--require"
            | "--import"
            | "--loader"
            | "-C"
            | "--conditions"
            | "--input-type"
            | "--env-file"
    )
}

fn check_perl_ruby_inline(interp: &str, args: &[String]) -> Result<(), CommandGuardViolation> {
    for arg in args {
        if is_end_of_options_or_positional(arg) {
            break;
        }
        if is_short_flag_cluster_with(arg, 'e') || is_short_flag_cluster_with(arg, 'E') {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::InlineInterpreter,
                format!("inline `{interp} -e` execution is forbidden"),
            ));
        }
    }
    Ok(())
}

fn check_powershell_inline(ps: &str, args: &[String]) -> Result<(), CommandGuardViolation> {
    for arg in args {
        if arg == "--" {
            break;
        }
        let lower = arg.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "-c" | "-command"
                | "/c"
                | "/command"
                | "-e"
                | "-ec"
                | "-enc"
                | "-encodedcommand"
                | "/e"
                | "/encodedcommand"
        ) || lower.starts_with("-command:")
            || lower.starts_with("-encodedcommand:")
        {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::InlineInterpreter,
                format!("inline PowerShell `{ps} {arg}` execution is forbidden"),
            ));
        }
    }
    Ok(())
}

fn check_cmd_exe_inline(args: &[String]) -> Result<(), CommandGuardViolation> {
    for arg in args {
        let lower = arg.to_ascii_lowercase();
        if matches!(lower.as_str(), "/c" | "/k") {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::InlineInterpreter,
                format!("inline `cmd {arg}` execution is forbidden"),
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Structural Git Flag Guard (`CVE-2026-49959` & arbitrary execution closure)
// ---------------------------------------------------------------------------

fn check_git_structural_flags(args: &[String]) -> Result<(), CommandGuardViolation> {
    for arg in args {
        if arg.trim().to_ascii_lowercase().starts_with("ext::") {
            return Err(CommandGuardViolation::new(
                GuardViolationKind::DangerousGitExec,
                format!("Git `ext::` arbitrary-command remote URL is forbidden: '{arg}'"),
            ));
        }
    }

    let mut subcommand_seen = false;
    let mut i = 0usize;
    while let Some(tok) = args.get(i) {
        if tok == "--" {
            break;
        }
        i += step_git_option(args, i, tok, &mut subcommand_seen)?;
    }
    Ok(())
}

fn step_git_option(
    args: &[String],
    i: usize,
    tok: &str,
    subcommand_seen: &mut bool,
) -> Result<usize, CommandGuardViolation> {
    let lower = tok.to_ascii_lowercase();
    if tok == "-c" || lower == "--config" || lower == "--config-env" {
        return step_git_spaced_config(tok, args.get(i + 1), *subcommand_seen);
    }
    if let Some(spec) = extract_inline_git_config_spec(tok) {
        validate_git_config_spec(spec)?;
        return Ok(1);
    }
    if is_forbidden_git_exec_option(&lower) {
        return Err(CommandGuardViolation::new(
            GuardViolationKind::DangerousGitExec,
            format!("Git execution-override flag '{tok}' is forbidden"),
        ));
    }
    if !*subcommand_seen && is_git_top_level_value_flag(tok) {
        return Ok(2);
    }
    if !tok.starts_with('-') {
        *subcommand_seen = true;
    }
    Ok(1)
}

fn step_git_spaced_config(
    tok: &str,
    next: Option<&String>,
    subcommand_seen: bool,
) -> Result<usize, CommandGuardViolation> {
    if let Some(spec) = next {
        validate_git_config_spec(spec)?;
        return Ok(2);
    }
    if !subcommand_seen || tok != "-c" {
        return Err(CommandGuardViolation::new(
            GuardViolationKind::DangerousGitConfig,
            format!("Git `{tok}` missing required configuration argument"),
        ));
    }
    Ok(1)
}

fn extract_inline_git_config_spec(tok: &str) -> Option<&str> {
    if !tok.starts_with("--")
        && let Some(spec) = tok.strip_prefix("-c")
        && !spec.is_empty()
    {
        return Some(spec);
    }
    strip_case_insensitive_prefix(tok, "--config-env=")
        .or_else(|| strip_case_insensitive_prefix(tok, "--config="))
}

fn is_git_top_level_value_flag(tok: &str) -> bool {
    matches!(tok, "-C" | "--git-dir" | "--work-tree" | "--namespace")
}

fn strip_case_insensitive_prefix<'a>(text: &'a str, prefix_lower: &str) -> Option<&'a str> {
    let head = text.get(..prefix_lower.len())?;
    head.eq_ignore_ascii_case(prefix_lower)
        .then(|| text.get(prefix_lower.len()..).unwrap_or(""))
}

fn is_forbidden_git_exec_option(lower_tok: &str) -> bool {
    matches!(
        lower_tok,
        "--upload-pack" | "--receive-pack" | "--exec" | "--exec-path"
    ) || lower_tok.starts_with("--upload-pack=")
        || lower_tok.starts_with("--receive-pack=")
        || lower_tok.starts_with("--exec=")
        || lower_tok.starts_with("--exec-path=")
}

fn validate_git_config_spec(spec: &str) -> Result<(), CommandGuardViolation> {
    let raw_key = spec.split_once('=').map_or(spec, |(k, _)| k).trim();
    let key = raw_key.to_ascii_lowercase();
    if is_dangerous_git_config_key(&key) {
        return Err(CommandGuardViolation::new(
            GuardViolationKind::DangerousGitConfig,
            format!("dangerous Git config override '{raw_key}' is forbidden (CVE-2026-49959)"),
        ));
    }
    Ok(())
}

fn is_dangerous_git_config_key(key: &str) -> bool {
    matches!(
        key,
        "core.sshcommand"
            | "core.fsmonitor"
            | "core.pager"
            | "core.editor"
            | "core.askpass"
            | "core.hookspath"
            | "sequence.editor"
            | "credential.helper"
            | "protocol.ext.allow"
            | "diff.external"
            | "gpg.program"
    ) || is_dangerous_git_config_family(key)
}

fn is_dangerous_git_config_family(key: &str) -> bool {
    if key.starts_with("alias.") || key.starts_with("filter.") {
        return true;
    }
    if key.starts_with("credential.") && key.ends_with(".helper") {
        return true;
    }
    if key.starts_with("diff.") && (key.ends_with(".command") || key.ends_with(".textconv")) {
        return true;
    }
    if key.starts_with("gpg.") && key.ends_with(".program") {
        return true;
    }
    key.starts_with("remote.")
        && (key.ends_with(".uploadpack")
            || key.ends_with(".receivepack")
            || key.ends_with(".proxycommand"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clean_pipelines_quotes_and_escapes_accurately() {
        let nodes = parse_and_guard_command(
            "git -c color.ui=false status && cargo test --workspace -- 'test_name (a)' | rg \"ok \\\"pass\\\"\"",
        )
        .unwrap();
        assert_eq!(nodes.len(), 3);

        assert_eq!(nodes[0].program, "git");
        assert_eq!(nodes[0].args, vec!["-c", "color.ui=false", "status"]);
        assert_eq!(nodes[0].operator_before, None);

        assert_eq!(nodes[1].program, "cargo");
        assert_eq!(
            nodes[1].args,
            vec!["test", "--workspace", "--", "test_name (a)"]
        );
        assert_eq!(nodes[1].operator_before, Some(ChainOp::And));

        assert_eq!(nodes[2].program, "rg");
        assert_eq!(nodes[2].args, vec!["ok \"pass\""]);
        assert_eq!(nodes[2].operator_before, Some(ChainOp::Pipe));

        // Python `-m pytest -c pytest.ini` passes `-c` to pytest, NOT python!
        let py_mod = parse_and_guard_command("python3 -m pytest -c pytest.ini tests/").unwrap();
        assert_eq!(py_mod.len(), 1);
        assert_eq!(py_mod[0].program, "python3");

        // Escaped `\$()` and single-quoted `'$(rm -rf /)'` are literal strings, not substitutions
        let literal_sub =
            parse_and_guard_command("echo '$(not_executed)' \"\\$(also_literal)\"").unwrap();
        assert_eq!(
            literal_sub[0].args,
            vec!["$(not_executed)", "$(also_literal)"]
        );
    }

    #[test]
    fn rejects_nul_bytes_and_all_bidi_spoofing_codepoints() {
        let nul_err = parse_and_guard_command("git status\0rm -rf /").unwrap_err();
        assert_eq!(nul_err.kind, GuardViolationKind::NulByte);

        for cp in [
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}', '\u{200E}', '\u{200F}', '\u{061C}',
        ] {
            let cmd = format!("git status {cp}main");
            let err = parse_and_guard_command(&cmd).unwrap_err();
            assert_eq!(
                err.kind,
                GuardViolationKind::BidiSpoofing,
                "failed to block BiDi codepoint U+{:04X}",
                cp as u32
            );
        }
    }

    #[test]
    fn rejects_unclosed_quotes_subshells_substitutions_and_eval() {
        for (bad, expected) in [
            ("echo 'unclosed single", GuardViolationKind::UnclosedQuote),
            ("echo \"unclosed double", GuardViolationKind::UnclosedQuote),
            ("echo \"trailing\\", GuardViolationKind::UnclosedQuote),
            ("git status \\", GuardViolationKind::UnclosedQuote),
            ("(git status && cargo test)", GuardViolationKind::Subshell),
            ("echo $(whoami)", GuardViolationKind::CommandSubstitution),
            (
                "echo \"hello $(id)\"",
                GuardViolationKind::CommandSubstitution,
            ),
            ("echo `uname -a`", GuardViolationKind::CommandSubstitution),
            (
                "echo \"`uname -a`\"",
                GuardViolationKind::CommandSubstitution,
            ),
            (
                "diff <(ls a) <(ls b)",
                GuardViolationKind::ProcessSubstitution,
            ),
            ("tee >(cat)", GuardViolationKind::ProcessSubstitution),
            ("eval 'git status'", GuardViolationKind::EvalExecution),
            ("env eval rm -rf /tmp/x", GuardViolationKind::EvalExecution),
        ] {
            let err = parse_and_guard_command(bad).unwrap_err();
            assert_eq!(err.kind, expected, "unexpected kind for `{bad}`: {err}");
        }
    }

    #[test]
    fn rejects_inline_interpreter_execution_across_shells_and_runtimes() {
        for cmd in [
            "sh -c 'id'",
            "bash -lc 'whoami'",
            "zsh -ic 'ls'",
            "dash -c 'pwd'",
            "ksh -c 'date'",
            "python -c 'import os; os.system(\"id\")'",
            "python3 -uc 'print(1)'",
            "node -e 'process.exit(0)'",
            "node --eval 'console.log(1)'",
            "node --eval='console.log(1)'",
            "perl -e 'system(\"id\")'",
            "perl -pe 's/a/b/'",
            "ruby -e 'puts 1'",
            "pwsh -c Get-Date",
            "pwsh -Command Get-Process",
            "powershell -e ZQBjAGgAbwA=",
            "powershell.exe -EncodedCommand ZQBjAGgAbwA=",
            "sudo bash -c 'id'",
            "env FOO=1 python3 -c 'print(1)'",
        ] {
            let err = parse_and_guard_command(cmd).unwrap_err();
            assert_eq!(
                err.kind,
                GuardViolationKind::InlineInterpreter,
                "failed to block inline interpreter `{cmd}`"
            );
        }
    }

    #[test]
    fn blocks_cve_2026_49959_git_flag_smuggling_and_ext_remotes() {
        for (cmd, expected_kind) in [
            (
                "git -c core.sshCommand='sh -c evil' fetch",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git -ccore.sshCommand=evil clone https://example.com/repo",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git.exe -c Core.AskPass=/tmp/evil pull",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git -c core.fsmonitor=evil status",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git -c core.pager='sh -c evil' log",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git -c core.editor=evil commit",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git -c core.hooksPath=/tmp/hooks commit -m msg",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git -c credential.helper='!evil' fetch",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git -c protocol.ext.allow=always clone ext::sh",
                GuardViolationKind::DangerousGitExec,
            ),
            (
                "git -c protocol.ext.allow=always fetch origin",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git -c diff.external=evil diff",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git -c alias.st='!evil' st",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git -c filter.lfs.process=evil checkout -- .",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git --config-env=core.sshCommand=EVIL_VAR fetch",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git --config-env core.askpass=EVIL_VAR pull",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git clone --config core.sshCommand=evil https://example.com/r",
                GuardViolationKind::DangerousGitConfig,
            ),
            (
                "git fetch --upload-pack=/tmp/evil origin",
                GuardViolationKind::DangerousGitExec,
            ),
            (
                "git push --receive-pack=/tmp/evil origin main",
                GuardViolationKind::DangerousGitExec,
            ),
            (
                "git rebase --exec='touch /tmp/pwn' HEAD~1",
                GuardViolationKind::DangerousGitExec,
            ),
            (
                "git clone 'ext::sh -c touch% /tmp/pwn'",
                GuardViolationKind::DangerousGitExec,
            ),
            (
                "git clone -- 'ext::sh -c evil'",
                GuardViolationKind::DangerousGitExec,
            ),
            (
                "</dev/null env GIT_TRACE=1 git -ccore.sshCommand=evil fetch",
                GuardViolationKind::DangerousGitConfig,
            ),
        ] {
            let err = parse_and_guard_command(cmd).unwrap_err();
            assert_eq!(
                err.kind, expected_kind,
                "failed on CVE-2026-49959 vector `{cmd}`: {err}"
            );
        }

        // Arguments AFTER `--` are positional pathsspecs, not git options (except `ext::` URLs)
        let after_ddash =
            parse_and_guard_command("git log -- --upload-pack=not_a_flag.txt").unwrap();
        assert_eq!(after_ddash[0].program, "git");
    }

    #[test]
    fn evaluate_command_wires_command_guard_across_autonomy_levels() {
        use crate::evaluate_command;
        use interlinked_core::config::RepoConfig;

        let l1 = RepoConfig {
            level: AutonomyLevel::L1ReadonlyVerify,
            ..RepoConfig::default()
        };
        let l4 = RepoConfig {
            level: AutonomyLevel::L4FullAutonomous,
            ..RepoConfig::default()
        };

        assert_eq!(
            evaluate_command(&l1, "git status && cargo test --workspace").decision,
            Decision::Allow
        );

        let alm = evaluate_command(&l4, "git status \u{061C}main");
        assert_eq!(alm.decision, Decision::Deny);
        assert!(alm.homograph_warning.is_some());

        for blocked in [
            "git status\0rm -rf /",
            "git -c core.askPass=/tmp/evil fetch",
            "git -c filter.lfs.process=evil checkout",
            "git clone -- 'ext::sh -c evil'",
            "echo $(whoami)",
            "echo `id`",
            "python3 -c 'import os'",
            "node -e 'process.exit(0)'",
            "eval 'git status'",
        ] {
            let ev = evaluate_command(&l4, blocked);
            assert_eq!(
                ev.decision,
                Decision::Deny,
                "expected Deny at L4 for `{blocked}`"
            );
        }
    }
}
