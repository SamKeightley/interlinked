//! Zero-dependency `GlobMatcher` and linear-time non-backtracking Thompson NFA `NfaRegex`.

use crate::CoreError;

const MAX_GLOB_ALTERNATIVES: usize = 64;
const MAX_REGEX_DEPTH: usize = 64;
const MAX_REPEAT_BOUND: usize = 512;
const MAX_NFA_STATES: usize = 16_384;

// ============================================================================
// 1. GlobMatcher
// ============================================================================

/// `true` on host OSes whose default filesystem is case-insensitive (Windows NTFS, macOS APFS/HFS+).
pub const HOST_FS_CASE_INSENSITIVE: bool = cfg!(any(windows, target_os = "macos"));

/// Pure-std case-folding (ASCII fast-path + Unicode `char::to_lowercase`) preserving glob metacharacters.
#[must_use]
pub fn fold_fs_case(input: &str, case_insensitive: bool) -> String {
    if !case_insensitive {
        return input.to_string();
    }
    if input.is_ascii() {
        input.to_ascii_lowercase()
    } else {
        input.chars().flat_map(char::to_lowercase).collect()
    }
}

#[derive(Debug, Clone)]
enum SegToken {
    Star,
    AnyChar,
    Literal(char),
}

#[derive(Debug, Clone)]
enum GlobSegment {
    DoubleStar,
    Single(Vec<SegToken>),
}

#[derive(Debug, Clone)]
enum GlobFastPath {
    /// Matches any non-empty path (`**` or `**/*`).
    AnyPath,
    /// Matches any path containing an exact segment (`**/tests/**`).
    ContainsSegment(String),
    /// Matches `<prefix>/**/*<suffix>` or `**/*<suffix>` (`crates/**/*.rs`, `**/*.py`).
    PrefixDoubleStarSuffix { prefix: String, suffix: String },
    /// General compiled segment DP fallback.
    General(Vec<GlobSegment>),
}

#[derive(Debug, Clone)]
struct GlobBranch {
    fast: GlobFastPath,
}

/// Compiled POSIX path glob matcher supporting `**`, `*`, `?`, and top-level `{a,b,c}` alternation.
#[derive(Debug, Clone)]
pub struct GlobMatcher {
    branches: Vec<GlobBranch>,
    has_general: bool,
    case_insensitive: bool,
}

impl GlobMatcher {
    pub fn compile(pattern: &str) -> Result<Self, CoreError> {
        Self::compile_for_fs(pattern, false)
    }

    pub fn compile_host_fs(pattern: &str) -> Result<Self, CoreError> {
        Self::compile_for_fs(pattern, HOST_FS_CASE_INSENSITIVE)
    }

    pub fn compile_for_fs(pattern: &str, case_insensitive: bool) -> Result<Self, CoreError> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            return Err(CoreError::MalformedConfig(
                "glob pattern must not be empty".to_string(),
            ));
        }
        let slash_norm = trimmed.replace('\\', "/");
        let normalized = fold_fs_case(&slash_norm, case_insensitive);
        let expanded = expand_top_level_braces(&normalized)?;
        let mut branches = Vec::with_capacity(expanded.len());
        let mut has_general = false;
        for raw_branch in expanded {
            let b = compile_glob_branch(&raw_branch)?;
            if matches!(b.fast, GlobFastPath::General(_)) {
                has_general = true;
            }
            branches.push(b);
        }
        Ok(Self {
            branches,
            has_general,
            case_insensitive,
        })
    }

    #[must_use]
    pub fn is_match(&self, posix_rel_path: &str) -> bool {
        let cow: std::borrow::Cow<'_, str> =
            if posix_rel_path.contains('\\') || posix_rel_path.contains("//") {
                std::borrow::Cow::Owned(collapse_slashes_posix(posix_rel_path))
            } else {
                std::borrow::Cow::Borrowed(posix_rel_path)
            };
        let raw_clean = strip_leading_dot_slashes(&cow).trim_matches('/');
        if raw_clean.is_empty() {
            return false;
        }
        let folded_cow: std::borrow::Cow<'_, str> = if self.case_insensitive
            && !raw_clean
                .bytes()
                .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
        {
            std::borrow::Cow::Owned(fold_fs_case(raw_clean, true))
        } else {
            std::borrow::Cow::Borrowed(raw_clean)
        };
        let clean = folded_cow.as_ref();
        if !self.has_general {
            return self.branches.iter().any(|b| b.matches_fast_only(clean));
        }
        let segs: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
            return false;
        }
        self.branches.iter().any(|b| b.matches(clean, &segs))
    }
}

fn collapse_slashes_posix(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        let mapped = if ch == '\\' { '/' } else { ch };
        if mapped == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(mapped);
            prev_slash = false;
        }
    }
    out
}

fn strip_leading_dot_slashes(mut s: &str) -> &str {
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s
}

fn expand_top_level_braces(pattern: &str) -> Result<Vec<String>, CoreError> {
    let mut out = Vec::new();
    expand_braces_into(pattern, &mut out)?;
    Ok(out)
}

fn expand_braces_into(pattern: &str, out: &mut Vec<String>) -> Result<(), CoreError> {
    if out.len() >= MAX_GLOB_ALTERNATIVES {
        return Err(CoreError::MalformedConfig(format!(
            "glob brace expansion exceeded {MAX_GLOB_ALTERNATIVES} alternatives"
        )));
    }
    let Some((open_idx, close_idx)) = find_first_brace_group(pattern)? else {
        out.push(pattern.to_string());
        return Ok(());
    };

    let prefix = &pattern[..open_idx];
    let inner = &pattern[open_idx + 1..close_idx];
    let suffix = &pattern[close_idx + 1..];
    if inner.is_empty() {
        return Err(CoreError::MalformedConfig(
            "empty '{}' brace group in glob pattern".to_string(),
        ));
    }

    for alt in split_brace_alternatives(inner) {
        let combined = format!("{prefix}{alt}{suffix}");
        expand_braces_into(&combined, out)?;
    }
    Ok(())
}

fn find_first_brace_group(pattern: &str) -> Result<Option<(usize, usize)>, CoreError> {
    let mut depth = 0usize;
    let mut first_open = None;
    let mut first_close = None;

    for (idx, ch) in pattern.char_indices() {
        if ch == '{' {
            if depth == 0 && first_open.is_none() {
                first_open = Some(idx);
            }
            depth += 1;
        } else if ch == '}' {
            if depth == 0 {
                return Err(CoreError::MalformedConfig(
                    "unmatched '}' in glob pattern".to_string(),
                ));
            }
            depth -= 1;
            if depth == 0 && first_open.is_some() && first_close.is_none() {
                first_close = Some(idx);
            }
        }
    }

    if depth != 0 {
        return Err(CoreError::MalformedConfig(
            "unclosed '{' in glob pattern".to_string(),
        ));
    }
    Ok(first_open.zip(first_close))
}

fn split_brace_alternatives(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;

    for (idx, ch) in inner.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&inner[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    parts
}

fn compile_glob_branch(branch: &str) -> Result<GlobBranch, CoreError> {
    let clean = strip_leading_dot_slashes(branch).trim_matches('/');
    if clean.is_empty() {
        return Err(CoreError::MalformedConfig("empty glob branch".to_string()));
    }
    let mut segments = Vec::new();
    for raw_seg in clean.split('/').filter(|s| !s.is_empty()) {
        if raw_seg == "**" {
            if !matches!(segments.last(), Some(GlobSegment::DoubleStar)) {
                segments.push(GlobSegment::DoubleStar);
            }
        } else {
            let mut toks = Vec::with_capacity(raw_seg.len());
            for ch in raw_seg.chars() {
                match ch {
                    '*' => {
                        if !matches!(toks.last(), Some(SegToken::Star)) {
                            toks.push(SegToken::Star);
                        }
                    }
                    '?' => toks.push(SegToken::AnyChar),
                    c => toks.push(SegToken::Literal(c)),
                }
            }
            segments.push(GlobSegment::Single(toks));
        }
    }
    Ok(GlobBranch {
        fast: classify_glob_fast_path(segments),
    })
}

fn classify_glob_fast_path(segments: Vec<GlobSegment>) -> GlobFastPath {
    match segments.as_slice() {
        [GlobSegment::DoubleStar] => return GlobFastPath::AnyPath,
        [GlobSegment::DoubleStar, GlobSegment::Single(toks)]
            if matches!(toks.as_slice(), [SegToken::Star]) =>
        {
            return GlobFastPath::AnyPath;
        }
        [
            GlobSegment::DoubleStar,
            GlobSegment::Single(toks),
            GlobSegment::DoubleStar,
        ] => {
            if let Some(lit) = literal_only_tokens(toks) {
                return GlobFastPath::ContainsSegment(lit);
            }
        }
        [GlobSegment::DoubleStar, GlobSegment::Single(toks)] => {
            if let Some(suffix) = star_prefix_literal_suffix(toks) {
                return GlobFastPath::PrefixDoubleStarSuffix {
                    prefix: String::new(),
                    suffix,
                };
            }
        }
        _ => {}
    }

    if let Some((GlobSegment::Single(last_toks), head)) = segments.split_last()
        && let Some((GlobSegment::DoubleStar, prefix_segs)) = head.split_last()
        && !prefix_segs.is_empty()
        && let Some(suffix) = star_prefix_literal_suffix(last_toks)
        && let Some(prefix_joined) = literal_prefix_segments(prefix_segs)
    {
        return GlobFastPath::PrefixDoubleStarSuffix {
            prefix: format!("{prefix_joined}/"),
            suffix,
        };
    }

    GlobFastPath::General(segments)
}

fn literal_only_tokens(toks: &[SegToken]) -> Option<String> {
    let mut out = String::with_capacity(toks.len());
    for tok in toks {
        match tok {
            SegToken::Literal(c) => out.push(*c),
            SegToken::Star | SegToken::AnyChar => return None,
        }
    }
    (!out.is_empty()).then_some(out)
}

fn star_prefix_literal_suffix(toks: &[SegToken]) -> Option<String> {
    let (SegToken::Star, tail) = toks.split_first()? else {
        return None;
    };
    if tail.is_empty() {
        return Some(String::new());
    }
    literal_only_tokens(tail)
}

fn literal_prefix_segments(segs: &[GlobSegment]) -> Option<String> {
    let mut parts = Vec::with_capacity(segs.len());
    for seg in segs {
        let GlobSegment::Single(toks) = seg else {
            return None;
        };
        parts.push(literal_only_tokens(toks)?);
    }
    Some(parts.join("/"))
}

impl GlobBranch {
    fn matches_fast_only(&self, clean: &str) -> bool {
        match &self.fast {
            GlobFastPath::AnyPath => !clean.is_empty(),
            GlobFastPath::ContainsSegment(target) => clean
                .split('/')
                .filter(|s| !s.is_empty())
                .any(|s| s == target),
            GlobFastPath::PrefixDoubleStarSuffix { prefix, suffix } => {
                let tail = if prefix.is_empty() {
                    clean
                } else {
                    let Some(rest) = clean.strip_prefix(prefix.as_str()) else {
                        return false;
                    };
                    if rest.is_empty() {
                        return false;
                    }
                    rest
                };
                tail.rsplit('/')
                    .next()
                    .is_some_and(|last| !last.is_empty() && last.ends_with(suffix.as_str()))
            }
            GlobFastPath::General(_) => false,
        }
    }

    fn matches(&self, clean: &str, path_segs: &[&str]) -> bool {
        match &self.fast {
            GlobFastPath::AnyPath
            | GlobFastPath::ContainsSegment(_)
            | GlobFastPath::PrefixDoubleStarSuffix { .. } => self.matches_fast_only(clean),
            GlobFastPath::General(segments) => matches_general_dp(segments, path_segs),
        }
    }
}

fn matches_general_dp(segments: &[GlobSegment], path_segs: &[&str]) -> bool {
    let n = path_segs.len();
    if n <= 31 {
        let mut dp = [false; 32];
        dp[0] = true;
        for seg_pat in segments {
            match seg_pat {
                GlobSegment::DoubleStar => {
                    for j in 1..=n {
                        if dp[j - 1] {
                            dp[j] = true;
                        }
                    }
                }
                GlobSegment::Single(toks) => {
                    let mut next_dp = [false; 32];
                    for j in 0..n {
                        if dp[j] && match_single_segment(toks, path_segs[j]) {
                            next_dp[j + 1] = true;
                        }
                    }
                    dp = next_dp;
                }
            }
        }
        return dp[n];
    }

    let mut dp = vec![false; n + 1];
    dp[0] = true;
    for seg_pat in segments {
        match seg_pat {
            GlobSegment::DoubleStar => {
                for j in 1..=n {
                    if dp[j - 1] {
                        dp[j] = true;
                    }
                }
            }
            GlobSegment::Single(toks) => {
                let mut next_dp = vec![false; n + 1];
                for j in 0..n {
                    if dp[j] && match_single_segment(toks, path_segs[j]) {
                        next_dp[j + 1] = true;
                    }
                }
                dp = next_dp;
            }
        }
    }
    dp[n]
}

fn match_single_segment(toks: &[SegToken], seg: &str) -> bool {
    if matches!(toks, [SegToken::Star]) {
        return true;
    }
    let chars: Vec<char> = seg.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < chars.len() {
        if let Some(tok) = toks.get(pi) {
            match tok {
                SegToken::AnyChar => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                SegToken::Literal(expected) if *expected == chars[ti] => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                SegToken::Star => {
                    star_pi = Some(pi);
                    star_ti = ti;
                    pi += 1;
                    continue;
                }
                SegToken::Literal(_) => {}
            }
        }
        if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while matches!(toks.get(pi), Some(SegToken::Star)) {
        pi += 1;
    }
    pi == toks.len()
}

// ============================================================================
// 2. NfaRegex — Non-Backtracking Linear-Time Thompson NFA
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum AnchorKind {
    Start { multiline: bool },
    End { multiline: bool },
    WordBoundary,
    NonWordBoundary,
}

#[derive(Debug, Clone)]
enum ClassAtom {
    Single(char),
    Range(char, char),
    Space,
    NonSpace,
    Word,
    NonWord,
    Digit,
    NonDigit,
}

#[derive(Debug, Clone)]
enum CharPred {
    Dot,
    Literal {
        ch: char,
        ci: bool,
    },
    Atom(ClassAtom),
    Class {
        atoms: Vec<ClassAtom>,
        negated: bool,
        ci: bool,
    },
}

#[derive(Debug, Clone)]
enum NfaState {
    Match,
    Split(usize, usize),
    Assert(AnchorKind, usize),
    Consume(CharPred, usize),
}

#[derive(Debug, Clone)]
enum RegexAst {
    Empty,
    Anchor(AnchorKind),
    Char(CharPred),
    Concat(Vec<RegexAst>),
    Alt(Vec<RegexAst>),
    Repeat {
        sub: Box<RegexAst>,
        min: usize,
        max: Option<usize>,
    },
}

#[derive(Debug, Clone)]
enum NfaPrefilter {
    None,
    Exact(String),
    AsciiCi(Vec<u8>),
    AnyExact(Vec<String>),
}

impl NfaPrefilter {
    fn may_match(&self, haystack: &str) -> bool {
        match self {
            Self::None => true,
            Self::Exact(lit) => haystack.contains(lit.as_str()),
            Self::AsciiCi(lower_needle) => contains_ascii_ci(haystack.as_bytes(), lower_needle),
            Self::AnyExact(lits) => lits.iter().any(|l| haystack.contains(l.as_str())),
        }
    }
}

fn contains_ascii_ci(haystack: &[u8], lower_needle: &[u8]) -> bool {
    let nlen = lower_needle.len();
    if nlen == 0 {
        return true;
    }
    if haystack.len() < nlen {
        return false;
    }
    let first_lo = lower_needle[0];
    let first_hi = first_lo.to_ascii_uppercase();
    let max_start = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= max_start {
        let b = haystack[i];
        if (b == first_lo || b == first_hi)
            && haystack[i + 1..i + nlen]
                .iter()
                .zip(&lower_needle[1..])
                .all(|(&hb, &nb)| hb.to_ascii_lowercase() == nb)
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Linear-time non-backtracking Thompson NFA regular expression engine ($O(|P| \cdot |H|)$).
#[derive(Debug, Clone)]
pub struct NfaRegex {
    states: Vec<NfaState>,
    start: usize,
    prefilter: NfaPrefilter,
}

impl NfaRegex {
    pub fn compile(pattern: &str) -> Result<Self, CoreError> {
        let mut parser = RegexParser {
            chars: pattern.chars().collect(),
            pos: 0,
            ci: false,
            multiline: false,
        };
        let ast = parser.parse_alternation(0)?;
        if parser.pos != parser.chars.len() {
            return Err(CoreError::MalformedConfig(format!(
                "unexpected ')' at char offset {} in regex",
                parser.pos
            )));
        }

        let prefilter = build_prefilter(&ast);
        let mut states = vec![NfaState::Match];
        let start = compile_ast(&ast, 0, &mut states)?;
        Ok(Self {
            states,
            start,
            prefilter,
        })
    }

    #[must_use]
    pub fn is_match(&self, haystack: &str) -> bool {
        if !self.prefilter.may_match(haystack) {
            return false;
        }

        let n_states = self.states.len();
        let mut current = Vec::with_capacity(n_states);
        let mut next = Vec::with_capacity(n_states);
        let mut stack = Vec::with_capacity(n_states);
        let mut visited_gen = vec![0u32; n_states];
        let mut gen_id = 1u32;

        if self.add_state(
            self.start,
            0,
            haystack,
            &mut current,
            &mut stack,
            &mut visited_gen,
            gen_id,
        ) {
            return true;
        }

        for (byte_idx, ch) in haystack.char_indices() {
            let next_pos = byte_idx + ch.len_utf8();
            next.clear();
            gen_id = gen_id.wrapping_add(1);
            if gen_id == 0 {
                visited_gen.fill(0);
                gen_id = 1;
            }

            for &sid in &current {
                if let Some(NfaState::Consume(pred, out)) = self.states.get(sid)
                    && pred.matches(ch)
                    && self.add_state(
                        *out,
                        next_pos,
                        haystack,
                        &mut next,
                        &mut stack,
                        &mut visited_gen,
                        gen_id,
                    )
                {
                    return true;
                }
            }

            if self.add_state(
                self.start,
                next_pos,
                haystack,
                &mut next,
                &mut stack,
                &mut visited_gen,
                gen_id,
            ) {
                return true;
            }

            std::mem::swap(&mut current, &mut next);
        }

        false
    }

    #[allow(clippy::too_many_arguments)]
    fn add_state(
        &self,
        initial: usize,
        pos: usize,
        haystack: &str,
        list: &mut Vec<usize>,
        stack: &mut Vec<usize>,
        visited_gen: &mut [u32],
        gen_id: u32,
    ) -> bool {
        stack.clear();
        stack.push(initial);
        while let Some(sid) = stack.pop() {
            let Some(slot) = visited_gen.get_mut(sid) else {
                continue;
            };
            if *slot == gen_id {
                continue;
            }
            *slot = gen_id;

            let Some(state) = self.states.get(sid) else {
                continue;
            };
            match state {
                NfaState::Match => return true,
                NfaState::Split(out1, out2) => {
                    stack.push(*out2);
                    stack.push(*out1);
                }
                NfaState::Assert(kind, out) => {
                    if eval_anchor(*kind, haystack, pos) {
                        stack.push(*out);
                    }
                }
                NfaState::Consume(_, _) => list.push(sid),
            }
        }
        false
    }
}

fn is_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn build_prefilter(ast: &RegexAst) -> NfaPrefilter {
    if let Some(exact) = extract_required_literal(ast).filter(|s| !s.is_empty()) {
        return NfaPrefilter::Exact(exact);
    }
    if let RegexAst::Alt(branches) = ast
        && branches.len() <= 8
    {
        let mut alts = Vec::with_capacity(branches.len());
        let mut all_have_exact = true;
        for b in branches {
            if let Some(lit) = extract_required_literal(b).filter(|s| !s.is_empty()) {
                alts.push(lit);
            } else {
                all_have_exact = false;
                break;
            }
        }
        if all_have_exact && !alts.is_empty() {
            return NfaPrefilter::AnyExact(alts);
        }
    }
    if let Some(ci_lit) = extract_required_ascii_ci_literal(ast)
        && ci_lit.len() >= 2
    {
        return NfaPrefilter::AsciiCi(ci_lit);
    }
    NfaPrefilter::None
}

fn extract_required_literal(ast: &RegexAst) -> Option<String> {
    match ast {
        RegexAst::Char(CharPred::Literal { ch, ci: false }) => Some(ch.to_string()),
        RegexAst::Repeat { sub, min, .. } if *min >= 1 => extract_required_literal(sub),
        RegexAst::Concat(items) => extract_concat_literal(items),
        _ => None,
    }
}

fn extract_required_ascii_ci_literal(ast: &RegexAst) -> Option<Vec<u8>> {
    match ast {
        RegexAst::Char(CharPred::Literal { ch, .. }) if ch.is_ascii() => {
            Some(vec![(*ch as u8).to_ascii_lowercase()])
        }
        RegexAst::Repeat { sub, min, .. } if *min >= 1 => extract_required_ascii_ci_literal(sub),
        RegexAst::Concat(items) => {
            let mut best = Vec::new();
            let mut cur_run = Vec::new();
            for item in items {
                if let RegexAst::Char(CharPred::Literal { ch, .. }) = item
                    && ch.is_ascii()
                {
                    cur_run.push((*ch as u8).to_ascii_lowercase());
                    if cur_run.len() > best.len() {
                        best.clone_from(&cur_run);
                    }
                } else {
                    cur_run.clear();
                    if let Some(sub_ci) = extract_required_ascii_ci_literal(item)
                        && sub_ci.len() > best.len()
                    {
                        best = sub_ci;
                    }
                }
            }
            (!best.is_empty()).then_some(best)
        }
        _ => None,
    }
}

fn extract_concat_literal(items: &[RegexAst]) -> Option<String> {
    let mut best = String::new();
    let mut cur_run = String::new();
    for item in items {
        if let RegexAst::Char(CharPred::Literal { ch, ci: false }) = item {
            cur_run.push(*ch);
            if cur_run.len() > best.len() {
                best.clone_from(&cur_run);
            }
        } else {
            cur_run.clear();
            if let Some(sub_lit) = extract_required_literal(item)
                && sub_lit.len() > best.len()
            {
                best = sub_lit;
            }
        }
    }
    (!best.is_empty()).then_some(best)
}

fn eval_anchor(kind: AnchorKind, haystack: &str, pos: usize) -> bool {
    let bytes = haystack.as_bytes();
    match kind {
        AnchorKind::Start { multiline: false } => pos == 0,
        AnchorKind::Start { multiline: true } => {
            pos == 0 || pos.checked_sub(1).and_then(|p| bytes.get(p)) == Some(&b'\n')
        }
        AnchorKind::End { multiline: false } => pos == bytes.len(),
        AnchorKind::End { multiline: true } => pos == bytes.len() || bytes.get(pos) == Some(&b'\n'),
        AnchorKind::WordBoundary | AnchorKind::NonWordBoundary => {
            let prev_word = haystack
                .get(..pos)
                .and_then(|s| s.chars().next_back())
                .is_some_and(is_word_char);
            let next_word = haystack
                .get(pos..)
                .and_then(|s| s.chars().next())
                .is_some_and(is_word_char);
            let is_boundary = prev_word != next_word;
            matches!(
                (kind, is_boundary),
                (AnchorKind::WordBoundary, true) | (AnchorKind::NonWordBoundary, false)
            )
        }
    }
}

impl ClassAtom {
    fn matches(&self, ch: char, ci: bool) -> bool {
        match *self {
            Self::Single(target) => chars_eq(ch, target, ci),
            Self::Range(lo, hi) => char_in_range(ch, lo, hi, ci),
            Self::Space => ch.is_ascii_whitespace(),
            Self::NonSpace => !ch.is_ascii_whitespace(),
            Self::Word => is_word_char(ch),
            Self::NonWord => !is_word_char(ch),
            Self::Digit => ch.is_ascii_digit(),
            Self::NonDigit => !ch.is_ascii_digit(),
        }
    }
}

fn chars_eq(a: char, b: char, ci: bool) -> bool {
    if ci {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b
    }
}

fn char_in_range(ch: char, lo: char, hi: char, ci: bool) -> bool {
    if (lo..=hi).contains(&ch) {
        return true;
    }
    if ci {
        let lower = ch.to_ascii_lowercase();
        let upper = ch.to_ascii_uppercase();
        (lo..=hi).contains(&lower) || (lo..=hi).contains(&upper)
    } else {
        false
    }
}

impl CharPred {
    fn matches(&self, ch: char) -> bool {
        match self {
            Self::Dot => ch != '\n',
            Self::Literal { ch: target, ci } => chars_eq(ch, *target, *ci),
            Self::Atom(atom) => atom.matches(ch, false),
            Self::Class { atoms, negated, ci } => {
                let hit = atoms.iter().any(|a| a.matches(ch, *ci));
                if *negated { !hit } else { hit }
            }
        }
    }
}

struct RegexParser {
    chars: Vec<char>,
    pos: usize,
    ci: bool,
    multiline: bool,
}

impl RegexParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    fn parse_alternation(&mut self, depth: usize) -> Result<RegexAst, CoreError> {
        if depth > MAX_REGEX_DEPTH {
            return Err(CoreError::MalformedConfig(
                "regex nesting depth exceeded limit".to_string(),
            ));
        }
        let mut branches = vec![self.parse_concat(depth)?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_concat(depth)?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or(RegexAst::Empty))
        } else {
            Ok(RegexAst::Alt(branches))
        }
    }

    fn parse_concat(&mut self, depth: usize) -> Result<RegexAst, CoreError> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            let atom = self.parse_atom(depth)?;
            let quantified = self.parse_optional_quantifier(atom)?;
            if !matches!(quantified, RegexAst::Empty) {
                items.push(quantified);
            }
        }
        match items.len() {
            0 => Ok(RegexAst::Empty),
            1 => Ok(items.pop().unwrap_or(RegexAst::Empty)),
            _ => Ok(RegexAst::Concat(items)),
        }
    }

    fn parse_atom(&mut self, depth: usize) -> Result<RegexAst, CoreError> {
        let Some(ch) = self.next_char() else {
            return Ok(RegexAst::Empty);
        };
        match ch {
            '^' => Ok(RegexAst::Anchor(AnchorKind::Start {
                multiline: self.multiline,
            })),
            '$' => Ok(RegexAst::Anchor(AnchorKind::End {
                multiline: self.multiline,
            })),
            '.' => Ok(RegexAst::Char(CharPred::Dot)),
            '(' => self.parse_group(depth + 1),
            '[' => self.parse_char_class(),
            '\\' => self.parse_escape(),
            '*' | '+' | '?' | '{' => Err(CoreError::MalformedConfig(format!(
                "unquantifiable token before '{ch}' in regex"
            ))),
            ']' | '}' => Err(CoreError::MalformedConfig(format!(
                "unescaped closing '{ch}' in regex"
            ))),
            other => Ok(RegexAst::Char(CharPred::Literal {
                ch: other,
                ci: self.ci,
            })),
        }
    }

    fn parse_group(&mut self, depth: usize) -> Result<RegexAst, CoreError> {
        let saved_ci = self.ci;
        let saved_ml = self.multiline;

        if self.peek() == Some('?') {
            self.pos += 1;
            if self.peek() == Some(':') {
                self.pos += 1;
                let inner = self.parse_alternation(depth)?;
                self.expect_close_paren()?;
                self.ci = saved_ci;
                self.multiline = saved_ml;
                return Ok(inner);
            }
            let (flag_ci, flag_ml) = self.parse_inline_flags()?;
            if self.peek() == Some(')') {
                self.pos += 1;
                if flag_ci {
                    self.ci = true;
                }
                if flag_ml {
                    self.multiline = true;
                }
                return Ok(RegexAst::Empty);
            }
            if self.peek() == Some(':') {
                self.pos += 1;
                if flag_ci {
                    self.ci = true;
                }
                if flag_ml {
                    self.multiline = true;
                }
                let inner = self.parse_alternation(depth)?;
                self.expect_close_paren()?;
                self.ci = saved_ci;
                self.multiline = saved_ml;
                return Ok(inner);
            }
            return Err(CoreError::MalformedConfig(
                "unsupported '(?...)' regex group syntax".to_string(),
            ));
        }

        let inner = self.parse_alternation(depth)?;
        self.expect_close_paren()?;
        self.ci = saved_ci;
        self.multiline = saved_ml;
        Ok(inner)
    }

    fn parse_inline_flags(&mut self) -> Result<(bool, bool), CoreError> {
        let mut set_ci = false;
        let mut set_ml = false;
        while let Some(ch) = self.peek() {
            match ch {
                'i' => {
                    set_ci = true;
                    self.pos += 1;
                }
                'm' => {
                    set_ml = true;
                    self.pos += 1;
                }
                ')' | ':' if set_ci || set_ml => break,
                _ => {
                    return Err(CoreError::MalformedConfig(format!(
                        "unsupported inline regex flag '{ch}'"
                    )));
                }
            }
        }
        if !set_ci && !set_ml {
            return Err(CoreError::MalformedConfig(
                "empty inline regex flags".to_string(),
            ));
        }
        Ok((set_ci, set_ml))
    }

    fn expect_close_paren(&mut self) -> Result<(), CoreError> {
        if self.next_char() == Some(')') {
            Ok(())
        } else {
            Err(CoreError::MalformedConfig(
                "unclosed '(' in regex".to_string(),
            ))
        }
    }

    fn parse_escape(&mut self) -> Result<RegexAst, CoreError> {
        let Some(esc) = self.next_char() else {
            return Err(CoreError::MalformedConfig(
                "trailing '\\' in regex".to_string(),
            ));
        };
        match esc {
            'b' => Ok(RegexAst::Anchor(AnchorKind::WordBoundary)),
            'B' => Ok(RegexAst::Anchor(AnchorKind::NonWordBoundary)),
            's' => Ok(RegexAst::Char(CharPred::Atom(ClassAtom::Space))),
            'S' => Ok(RegexAst::Char(CharPred::Atom(ClassAtom::NonSpace))),
            'w' => Ok(RegexAst::Char(CharPred::Atom(ClassAtom::Word))),
            'W' => Ok(RegexAst::Char(CharPred::Atom(ClassAtom::NonWord))),
            'd' => Ok(RegexAst::Char(CharPred::Atom(ClassAtom::Digit))),
            'D' => Ok(RegexAst::Char(CharPred::Atom(ClassAtom::NonDigit))),
            't' => Ok(RegexAst::Char(CharPred::Literal {
                ch: '\t',
                ci: false,
            })),
            'r' => Ok(RegexAst::Char(CharPred::Literal {
                ch: '\r',
                ci: false,
            })),
            'n' => Ok(RegexAst::Char(CharPred::Literal {
                ch: '\n',
                ci: false,
            })),
            '0' => Ok(RegexAst::Char(CharPred::Literal {
                ch: '\0',
                ci: false,
            })),
            c if !c.is_ascii_alphanumeric() => {
                Ok(RegexAst::Char(CharPred::Literal { ch: c, ci: false }))
            }
            other => Err(CoreError::MalformedConfig(format!(
                "unsupported regex escape '\\{other}'"
            ))),
        }
    }

    fn parse_char_class(&mut self) -> Result<RegexAst, CoreError> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };

        let mut atoms = Vec::new();
        if self.peek() == Some(']') {
            self.pos += 1;
            atoms.push(ClassAtom::Single(']'));
        }

        loop {
            let Some(ch) = self.peek() else {
                return Err(CoreError::MalformedConfig(
                    "unclosed '[' character class in regex".to_string(),
                ));
            };
            if ch == ']' {
                self.pos += 1;
                break;
            }
            let first = self.parse_class_item()?;
            if let ClassAtom::Single(lo) = first
                && self.peek() == Some('-')
                && self.chars.get(self.pos + 1).is_some_and(|&nxt| nxt != ']')
            {
                self.pos += 1; // '-'
                let second = self.parse_class_item()?;
                let ClassAtom::Single(hi) = second else {
                    return Err(CoreError::MalformedConfig(
                        "invalid character range endpoint in regex class".to_string(),
                    ));
                };
                if lo > hi {
                    return Err(CoreError::MalformedConfig(format!(
                        "inverted character class range '{lo}-{hi}'"
                    )));
                }
                atoms.push(ClassAtom::Range(lo, hi));
            } else {
                atoms.push(first);
            }
        }

        if atoms.is_empty() {
            return Err(CoreError::MalformedConfig(
                "empty '[]' character class in regex".to_string(),
            ));
        }

        Ok(RegexAst::Char(CharPred::Class {
            atoms,
            negated,
            ci: self.ci,
        }))
    }

    fn parse_class_item(&mut self) -> Result<ClassAtom, CoreError> {
        let Some(ch) = self.next_char() else {
            return Err(CoreError::MalformedConfig(
                "unexpected EOF inside '[' character class".to_string(),
            ));
        };
        if ch != '\\' {
            return Ok(ClassAtom::Single(ch));
        }
        let Some(esc) = self.next_char() else {
            return Err(CoreError::MalformedConfig(
                "trailing '\\' inside '[' character class".to_string(),
            ));
        };
        match esc {
            's' => Ok(ClassAtom::Space),
            'S' => Ok(ClassAtom::NonSpace),
            'w' => Ok(ClassAtom::Word),
            'W' => Ok(ClassAtom::NonWord),
            'd' => Ok(ClassAtom::Digit),
            'D' => Ok(ClassAtom::NonDigit),
            't' => Ok(ClassAtom::Single('\t')),
            'r' => Ok(ClassAtom::Single('\r')),
            'n' => Ok(ClassAtom::Single('\n')),
            '0' => Ok(ClassAtom::Single('\0')),
            c if !c.is_ascii_alphanumeric() => Ok(ClassAtom::Single(c)),
            other => Err(CoreError::MalformedConfig(format!(
                "unsupported escape '\\{other}' in character class"
            ))),
        }
    }

    fn parse_optional_quantifier(&mut self, atom: RegexAst) -> Result<RegexAst, CoreError> {
        let Some(q) = self.peek() else {
            return Ok(atom);
        };
        let (min, max) = match q {
            '*' => {
                self.pos += 1;
                (0, None)
            }
            '+' => {
                self.pos += 1;
                (1, None)
            }
            '?' => {
                self.pos += 1;
                (0, Some(1))
            }
            '{' => {
                self.pos += 1;
                self.parse_brace_bounds()?
            }
            _ => return Ok(atom),
        };

        if matches!(atom, RegexAst::Empty | RegexAst::Anchor(_)) {
            return Err(CoreError::MalformedConfig(
                "quantifier applied to empty/anchor expression".to_string(),
            ));
        }

        // Optional lazy modifier `?` (boolean NFA reachability is identical)
        if self.peek() == Some('?') {
            self.pos += 1;
        }

        if matches!(self.peek(), Some('*' | '+' | '?' | '{')) {
            return Err(CoreError::MalformedConfig(
                "chained quantifiers require explicit grouping".to_string(),
            ));
        }

        Ok(RegexAst::Repeat {
            sub: Box::new(atom),
            min,
            max,
        })
    }

    fn parse_brace_bounds(&mut self) -> Result<(usize, Option<usize>), CoreError> {
        let min = self.parse_decimal_bound()?;
        if min > MAX_REPEAT_BOUND {
            return Err(CoreError::MalformedConfig(format!(
                "repetition bound {min} exceeds limit {MAX_REPEAT_BOUND}"
            )));
        }
        match self.next_char() {
            Some('}') => Ok((min, Some(min))),
            Some(',') => {
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Ok((min, None));
                }
                let max = self.parse_decimal_bound()?;
                if self.next_char() != Some('}') {
                    return Err(CoreError::MalformedConfig(
                        "expected '}' after repetition bounds".to_string(),
                    ));
                }
                if max < min || max > MAX_REPEAT_BOUND {
                    return Err(CoreError::MalformedConfig(format!(
                        "invalid repetition range {{{min},{max}}}"
                    )));
                }
                Ok((min, Some(max)))
            }
            _ => Err(CoreError::MalformedConfig(
                "expected ',' or '}' in repetition quantifier".to_string(),
            )),
        }
    }

    fn parse_decimal_bound(&mut self) -> Result<usize, CoreError> {
        let start = self.pos;
        let mut val = 0usize;
        while let Some(ch) = self.peek() {
            if let Some(d) = ch.to_digit(10) {
                self.pos += 1;
                val = val
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(d as usize))
                    .ok_or_else(|| {
                        CoreError::MalformedConfig("repetition bound overflow".to_string())
                    })?;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(CoreError::MalformedConfig(
                "expected digits in '{...}' quantifier".to_string(),
            ));
        }
        Ok(val)
    }
}

fn alloc_state(states: &mut Vec<NfaState>, state: NfaState) -> Result<usize, CoreError> {
    if states.len() >= MAX_NFA_STATES {
        return Err(CoreError::MalformedConfig(format!(
            "regex exceeded maximum NFA state budget ({MAX_NFA_STATES})"
        )));
    }
    let id = states.len();
    states.push(state);
    Ok(id)
}

fn compile_ast(
    ast: &RegexAst,
    next: usize,
    states: &mut Vec<NfaState>,
) -> Result<usize, CoreError> {
    match ast {
        RegexAst::Empty => Ok(next),
        RegexAst::Anchor(kind) => alloc_state(states, NfaState::Assert(*kind, next)),
        RegexAst::Char(pred) => alloc_state(states, NfaState::Consume(pred.clone(), next)),
        RegexAst::Concat(items) => {
            let mut cur = next;
            for item in items.iter().rev() {
                cur = compile_ast(item, cur, states)?;
            }
            Ok(cur)
        }
        RegexAst::Alt(branches) => {
            let mut iter = branches.iter().rev();
            let Some(last) = iter.next() else {
                return Ok(next);
            };
            let mut acc = compile_ast(last, next, states)?;
            for branch in iter {
                let b_entry = compile_ast(branch, next, states)?;
                acc = alloc_state(states, NfaState::Split(b_entry, acc))?;
            }
            Ok(acc)
        }
        RegexAst::Repeat { sub, min, max } => compile_repeat(sub, *min, *max, next, states),
    }
}

fn compile_repeat(
    sub: &RegexAst,
    min: usize,
    max: Option<usize>,
    next: usize,
    states: &mut Vec<NfaState>,
) -> Result<usize, CoreError> {
    let mut cur = match max {
        Some(m) => {
            let opt_count = m.saturating_sub(min);
            let mut tail = next;
            for _ in 0..opt_count {
                let sub_entry = compile_ast(sub, tail, states)?;
                tail = alloc_state(states, NfaState::Split(sub_entry, tail))?;
            }
            tail
        }
        None => {
            let split_id = alloc_state(states, NfaState::Match)?;
            let sub_entry = compile_ast(sub, split_id, states)?;
            if let Some(slot) = states.get_mut(split_id) {
                *slot = NfaState::Split(sub_entry, next);
            }
            split_id
        }
    };

    for _ in 0..min {
        cur = compile_ast(sub, cur, states)?;
    }
    Ok(cur)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn glob_matcher_handles_doublestar_and_wildcards() {
        let rs_glob = GlobMatcher::compile("crates/**/*.rs").unwrap();
        assert!(rs_glob.is_match("crates/lib.rs"));
        assert!(rs_glob.is_match("crates/interlinked-core/src/pattern.rs"));
        assert!(rs_glob.is_match(r"crates\interlinked-core\src\pattern.rs"));
        assert!(!rs_glob.is_match("templates/core/AGENTS.md"));

        let lead_ds = GlobMatcher::compile("**/foo").unwrap();
        assert!(lead_ds.is_match("foo"));
        assert!(lead_ds.is_match("a/b/c/foo"));
        assert!(!lead_ds.is_match("a/b/foo_bar"));

        let trail_ds = GlobMatcher::compile("foo/**").unwrap();
        assert!(trail_ds.is_match("foo/a"));
        assert!(trail_ds.is_match("foo/a/b/c.txt"));
        assert!(!trail_ds.is_match("bar/foo/a"));

        let mid_ds = GlobMatcher::compile("a/**/b").unwrap();
        assert!(mid_ds.is_match("a/b"));
        assert!(mid_ds.is_match("a/x/y/z/b"));
        assert!(!mid_ds.is_match("a/x/c"));

        // Redundant internal slashes collapse identically across fast-paths and general DP
        assert!(rs_glob.is_match("crates//interlinked-core///src//pattern.rs"));
        let nested_glob = GlobMatcher::compile("a/b/**/*.rs").unwrap();
        assert!(nested_glob.is_match("a//b/x.rs"));
        assert!(nested_glob.is_match("./a//b//sub//x.rs"));
    }

    #[test]
    fn glob_matcher_handles_braces_qmark_and_rejects_malformed() {
        let braces = GlobMatcher::compile("src/**/*.{ts,tsx,js,jsx}").unwrap();
        assert!(braces.is_match("src/index.ts"));
        assert!(braces.is_match("src/ui/App.tsx"));
        assert!(braces.is_match("src/legacy/util.js"));
        assert!(!braces.is_match("src/style.css"));

        let qmark = GlobMatcher::compile("docs/part-?.md").unwrap();
        assert!(qmark.is_match("docs/part-1.md"));
        assert!(!qmark.is_match("docs/part-12.md"));
        assert!(!qmark.is_match("docs/part-/.md"));

        for bad in ["", "src/**/*.{ts,js", "src/**/*.ts}", "src/**/*{}"] {
            assert!(GlobMatcher::compile(bad).is_err(), "expected err for {bad}");
        }
    }

    #[test]
    fn glob_matcher_compile_for_fs_enforces_case_folding_and_posix_modes() {
        // PrefixDoubleStarSuffix fast-path
        let ci_prefix = GlobMatcher::compile_for_fs("Src/Auth/**/*.RS", true).unwrap();
        let cs_prefix = GlobMatcher::compile_for_fs("Src/Auth/**/*.RS", false).unwrap();
        assert!(ci_prefix.is_match("src/auth/login.rs"));
        assert!(ci_prefix.is_match(r"SRC\AUTH\Sub\Login.rs"));
        assert!(!cs_prefix.is_match("src/auth/login.rs"));
        assert!(cs_prefix.is_match("Src/Auth/sub/login.RS"));

        // ContainsSegment fast-path
        let ci_seg = GlobMatcher::compile_for_fs("**/Tests/**", true).unwrap();
        let cs_seg = GlobMatcher::compile_for_fs("**/Tests/**", false).unwrap();
        assert!(ci_seg.is_match("crates/core/tests/unit.rs"));
        assert!(ci_seg.is_match("CRATES/CORE/TESTS/UNIT.RS"));
        assert!(!cs_seg.is_match("crates/core/tests/unit.rs"));
        assert!(cs_seg.is_match("crates/core/Tests/unit.rs"));

        // General DP + brace alternation + single-char wildcard + Unicode folding
        let pat = "Secrets/{Prod,Stage}/Key-?.{PEM,KEY}";
        let ci_gen = GlobMatcher::compile_for_fs(pat, true).unwrap();
        let cs_gen = GlobMatcher::compile(pat).unwrap();
        assert!(ci_gen.is_match("secrets/prod/key-a.pem"));
        assert!(ci_gen.is_match("SECRETS/STAGE/KEY-1.key"));
        assert!(!cs_gen.is_match("secrets/prod/key-a.pem"));
        assert!(cs_gen.is_match("Secrets/Prod/Key-1.PEM"));

        let ci_uni = GlobMatcher::compile_for_fs("Übung/**/*.RS", true).unwrap();
        assert!(ci_uni.is_match("übung/mod_a/datei.rs"));
        assert_eq!(fold_fs_case("Übung/Datei.RS", false), "Übung/Datei.RS");
        assert_eq!(fold_fs_case("Übung/Datei.RS", true), "übung/datei.rs");

        let host_m = GlobMatcher::compile_host_fs("src/auth/**").unwrap();
        let host_hit = host_m.is_match("SRC/Auth/login.rs");
        assert_eq!(host_hit, HOST_FS_CASE_INSENSITIVE);
    }

    #[test]
    fn nfa_regex_supports_fitness_subset_flags_classes_boundaries_and_quantifiers() {
        // Non-capturing group + optional + literal dashes
        let pem_pat = format!(
            "-----{} (?:RSA |OPENSSH |EC )?{}-----",
            "BEGIN", "PRIVATE KEY"
        );
        let pem_re = NfaRegex::compile(&pem_pat).unwrap();
        let sample_pem = format!("hdr\n-----{} RSA {}-----\n", "BEGIN", "PRIVATE KEY");
        assert!(pem_re.is_match(&sample_pem));
        assert!(!pem_re.is_match("-----BEGIN PUBLIC KEY-----"));

        // Exact {16} repetition + character class
        let akia_re = NfaRegex::compile("AKIA[0-9A-Z]{16}").unwrap();
        let sample_akia = format!("key = AKIA{}", "1234567890ABCDEF");
        assert!(akia_re.is_match(&sample_akia));
        assert!(!akia_re.is_match("AKIA12345"));

        // Word boundary + escaped dot + \s* + escaped paren
        let math_re = NfaRegex::compile(r"\bMath\.random\s*\(").unwrap();
        assert!(math_re.is_match("const r = Math.random ();"));
        assert!(!math_re.is_match("myMath.random()"));

        // Alternation + groups
        let import_re = NfaRegex::compile(r"from\s+.*(ui|db)|use\s+crate::(ui|db)").unwrap();
        assert!(import_re.is_match("use crate::db::Pool;"));
        assert!(import_re.is_match("import { x } from '../ui/button';"));
        assert!(!import_re.is_match("use crate::core::Config;"));

        // (?i) case-insensitive + (?m) multiline ^ / $
        let ci_ml = NfaRegex::compile(r"(?im)^co-authored-by:\s+claude$").unwrap();
        assert!(ci_ml.is_match("feat: init\n\nCo-Authored-By: Claude\nSigned-off-by: me"));
        assert!(!ci_ml.is_match("Co-Authored-By: Claude Bot"));

        // Negated class + lazy quantifiers + bounded ranges
        let neg_re = NfaRegex::compile(r"^[^0-9]{2,4}?\d+$").unwrap();
        assert!(neg_re.is_match("ab42"));
        assert!(!neg_re.is_match("a42"));
        assert!(!neg_re.is_match("1242"));
    }

    #[test]
    fn nfa_regex_defeats_redos_pathological_a_quest_30_a_30_under_5ms() {
        // Classic catastrophic-backtracking benchmark: `a?^30 a^30` vs `a^30`
        // Backtracking engines take > 2^30 steps (seconds/minutes); Thompson NFA takes < 1ms.
        let pattern = format!("{}{}", "a?".repeat(30), "a".repeat(30));
        let haystack = "a".repeat(30);
        let re = NfaRegex::compile(&pattern).unwrap();

        let start = Instant::now();
        let matched = re.is_match(&haystack);
        let elapsed = start.elapsed();

        assert!(matched);
        assert!(
            elapsed.as_millis() < 5,
            "Thompson NFA took too long on a?^30 a^30: {elapsed:?}"
        );
    }

    #[test]
    fn nfa_regex_rejects_malformed_patterns_fail_closed() {
        for bad in [
            "*abc",
            "a**",
            "(unclosed",
            "unmatched)",
            "[unclosed",
            "[z-a]",
            "a{5,2}",
            "a{9999}",
            r"trailing\",
        ] {
            assert!(
                NfaRegex::compile(bad).is_err(),
                "expected error for malformed regex: {bad}"
            );
        }
    }

    #[test]
    fn compiles_every_glob_and_regex_across_embedded_catalog() {
        use crate::json::{JsonValue, parse_json};
        use crate::registry::Registry;
        use std::path::PathBuf;

        let reg = Registry::with_live_root(PathBuf::from("/nonexistent-interlinked-live-root"));
        let mut glob_count = 0usize;
        let mut regex_count = 0usize;

        for path in reg.list_embedded_paths() {
            if !(path.ends_with("/pack.json") || path.ends_with("fitness.json")) {
                continue;
            }
            let raw = reg.get_file(path).unwrap();
            let val = parse_json(&raw).unwrap();
            if let Some(globs) = val.get("globs").and_then(JsonValue::as_array) {
                for g in globs.iter().filter_map(JsonValue::as_str) {
                    GlobMatcher::compile(g)
                        .unwrap_or_else(|e| panic!("failed glob '{g}' in {path}: {e}"));
                    glob_count += 1;
                }
            }
            let fitness = val.get("fitnessDefaults").unwrap_or(&val);
            for (sec, g_key, r_key) in [
                ("importRules", "fromGlob", Some("forbidImportPattern")),
                ("bannedPatterns", "glob", Some("pattern")),
                ("maxFileLines", "glob", None),
            ] {
                let Some(items) = fitness.get(sec).and_then(JsonValue::as_array) else {
                    continue;
                };
                for item in items {
                    if let Some(g) = item.get(g_key).and_then(JsonValue::as_str) {
                        GlobMatcher::compile(g)
                            .unwrap_or_else(|e| panic!("failed glob '{g}' in {path}: {e}"));
                        glob_count += 1;
                    }
                    if let Some(ex) = item.get("excludeGlobs").and_then(JsonValue::as_array) {
                        for eg in ex.iter().filter_map(JsonValue::as_str) {
                            GlobMatcher::compile(eg)
                                .unwrap_or_else(|e| panic!("failed glob '{eg}' in {path}: {e}"));
                            glob_count += 1;
                        }
                    }
                    if let Some(rk) = r_key
                        && let Some(pat) = item.get(rk).and_then(JsonValue::as_str)
                    {
                        NfaRegex::compile(pat)
                            .unwrap_or_else(|e| panic!("failed regex '{pat}' in {path}: {e}"));
                        regex_count += 1;
                    }
                }
            }
        }
        assert!(glob_count >= 20, "expected >= 20 globs, got {glob_count}");
        assert!(regex_count >= 5, "expected >= 5 regexes, got {regex_count}");
    }
}
