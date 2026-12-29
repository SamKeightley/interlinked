//! `SymbolId` structural move detector (`detect_symbol_moves`), Histogram + intraline diff
//! (`histogram_diff_lines`), and CRLF/EOF-newline-preserving forward & reverse partial sub-hunk
//! unified patch synthesizer (`synthesize_subhunk_patch`).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use drongo_syntax::{ParsedFile, SymbolId, SymbolKind, parse_source, reconcile_symbol_ids};

const CONTEXT_RADIUS: usize = 3;
const HISTOGRAM_FREQ_CAP: usize = 64;

/// Line-ending terminator classification preserved lossless across diff & patch synthesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LineEnding {
    /// Unix `\n`.
    Lf,
    /// Windows `\r\n`.
    CrLf,
    /// Final line of file with no trailing newline (`\ No newline at end of file`).
    None,
}

/// Unified diff line operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiffLineKind {
    Context,
    Delete,
    Insert,
}

/// Sub-line token highlight span within a modified [`DiffLine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntralineSpan {
    pub range: Range<usize>,
    pub emphasized: bool,
}

/// Single line inside a [`DiffHunk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    /// Line text excluding trailing `\r` / `\n`.
    pub text: String,
    pub ending: LineEnding,
    /// 1-indexed line number in `old` (`None` for `Insert`).
    pub old_line_no: Option<u32>,
    /// 1-indexed line number in `new` (`None` for `Delete`).
    pub new_line_no: Option<u32>,
    /// Fine-grained token-level intraline emphasis spans on paired replacements.
    pub intraline: Vec<IntralineSpan>,
}

/// Unified diff hunk emitted by [`histogram_diff_lines`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffHunk {
    pub old_start: u32,
    pub old_count: u32,
    pub new_start: u32,
    pub new_count: u32,
    pub lines: Vec<DiffLine>,
}

/// Structural cross-file move or symbol rename detected via `drongo_syntax` 3-pass reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolMove {
    pub symbol_id: SymbolId,
    pub kind: SymbolKind,
    pub old_path: String,
    pub new_path: String,
    pub old_name: String,
    pub new_name: String,
    pub old_byte_range: (usize, usize),
    pub new_byte_range: (usize, usize),
    pub body_modified: bool,
    pub contract_modified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SourceLine<'a> {
    text: &'a str,
    ending: LineEnding,
}

#[derive(Debug, Clone, Copy)]
enum RawOp {
    Equal {
        old_idx: usize,
        #[allow(dead_code)]
        new_idx: usize,
    },
    Delete {
        old_idx: usize,
    },
    Insert {
        new_idx: usize,
    },
}

/// Computes Histogram LCS unified [`DiffHunk`]s (with intraline token spans) between `old` and `new`.
#[allow(clippy::needless_lifetimes)]
#[must_use]
pub fn histogram_diff_lines<'a>(old: &'a str, new: &'a str) -> Vec<DiffHunk> {
    let old_lines = split_source_lines(old);
    let new_lines = split_source_lines(new);
    if old_lines == new_lines {
        return Vec::new();
    }

    let mut ops = Vec::with_capacity(old_lines.len() + new_lines.len());
    histogram_recurse(
        &old_lines,
        0..old_lines.len(),
        &new_lines,
        0..new_lines.len(),
        &mut ops,
    );

    let mut hunks = group_ops_into_hunks(&old_lines, &new_lines, &ops);
    for hunk in &mut hunks {
        populate_intraline_highlights(&mut hunk.lines);
    }
    hunks
}

/// Synthesizes a valid CRLF- and EOF-newline-preserving forward (`reverse = false`) or reverse
/// (`reverse = true`) unified patch applying ONLY `selected_line_indices` within `hunk`.
#[must_use]
pub fn synthesize_subhunk_patch(
    path: &str,
    hunk: &DiffHunk,
    selected_line_indices: &[usize],
    reverse: bool,
) -> String {
    let selected: BTreeSet<usize> = selected_line_indices.iter().copied().collect();
    let mut patch_lines: Vec<(char, &DiffLine)> = Vec::with_capacity(hunk.lines.len());
    let mut base_count = 0u32;
    let mut target_count = 0u32;
    let mut has_effective_delta = false;

    let ordered_indices = order_subhunk_indices(&hunk.lines, reverse);
    for idx in ordered_indices {
        let line = &hunk.lines[idx];
        let is_sel = selected.contains(&idx);
        let action = classify_subhunk_line(line.kind, is_sel, reverse);
        match action {
            Some(' ') => {
                base_count += 1;
                target_count += 1;
                patch_lines.push((' ', line));
            }
            Some('-') => {
                base_count += 1;
                has_effective_delta = true;
                patch_lines.push(('-', line));
            }
            Some('+') => {
                target_count += 1;
                has_effective_delta = true;
                patch_lines.push(('+', line));
            }
            _ => {}
        }
    }

    if !has_effective_delta {
        return String::new();
    }

    let anchor_base = if reverse {
        hunk.new_start
    } else {
        hunk.old_start
    };
    let start_a = if base_count == 0 {
        anchor_base.saturating_sub(1)
    } else {
        anchor_base.max(1)
    };
    let start_b = if target_count == 0 {
        anchor_base.saturating_sub(1)
    } else {
        anchor_base.max(1)
    };

    let clean_path = path.trim_start_matches('/');
    let mut out = String::new();
    out.push_str(&format!("--- a/{clean_path}\n"));
    out.push_str(&format!("+++ b/{clean_path}\n"));
    out.push_str(&format!(
        "@@ -{start_a},{base_count} +{start_b},{target_count} @@\n"
    ));

    for (prefix, line) in patch_lines {
        out.push(prefix);
        out.push_str(&line.text);
        match line.ending {
            LineEnding::Lf => out.push('\n'),
            LineEnding::CrLf => out.push_str("\r\n"),
            LineEnding::None => out.push_str("\n\\ No newline at end of file\n"),
        }
    }
    out
}

/// Applies a single-file unified patch synthesized by [`synthesize_subhunk_patch`] onto `base` in memory.
#[must_use]
pub fn apply_unified_subhunk_patch(base: &str, patch: &str) -> Option<String> {
    if patch.is_empty() {
        return Some(base.to_owned());
    }
    let base_lines = split_source_lines(base);
    let (start_a, count_a, body) = parse_single_hunk_patch(patch)?;
    let insert_at = if count_a == 0 {
        start_a as usize
    } else {
        (start_a as usize).saturating_sub(1)
    };
    if insert_at > base_lines.len() {
        return None;
    }

    let mut out_lines: Vec<(String, LineEnding)> = base_lines[..insert_at]
        .iter()
        .map(|l| (l.text.to_owned(), l.ending))
        .collect();

    let mut base_idx = insert_at;
    for (op, text, ending) in body {
        match op {
            ' ' | '-' => {
                let cur = base_lines.get(base_idx)?;
                if cur.text != text || cur.ending != ending {
                    return None;
                }
                base_idx += 1;
                if op == ' ' {
                    out_lines.push((text, ending));
                }
            }
            '+' => out_lines.push((text, ending)),
            _ => return None,
        }
    }

    for tail in &base_lines[base_idx..] {
        out_lines.push((tail.text.to_owned(), tail.ending));
    }

    let mut result = String::with_capacity(base.len() + 64);
    for (text, ending) in out_lines {
        result.push_str(&text);
        match ending {
            LineEnding::Lf => result.push('\n'),
            LineEnding::CrLf => result.push_str("\r\n"),
            LineEnding::None => {}
        }
    }
    Some(result)
}

/// Detects cross-file `SymbolId` moves and symbol renames using `drongo_syntax` CST reconciliation.
#[must_use]
pub fn detect_symbol_moves(
    old_files: &[(&str, &str)],
    new_files: &[(&str, &str)],
) -> Vec<SymbolMove> {
    let old_parsed: Vec<(String, ParsedFile)> = old_files
        .iter()
        .map(|&(p, src)| (p.to_owned(), parse_source(p, src)))
        .collect();
    let mut new_parsed: Vec<(String, ParsedFile)> = new_files
        .iter()
        .map(|&(p, src)| (p.to_owned(), parse_source(p, src)))
        .collect();

    reconcile_symbol_ids(&old_parsed, &mut new_parsed);

    let mut old_by_id = BTreeMap::new();
    for (path, parsed) in &old_parsed {
        for sym in &parsed.symbols {
            old_by_id.insert(sym.id, (path.as_str(), sym));
        }
    }

    let mut moves = Vec::new();
    for (new_path, parsed) in &new_parsed {
        for new_sym in &parsed.symbols {
            if let Some(&(old_path, old_sym)) = old_by_id.get(&new_sym.id)
                && (old_path != new_path.as_str() || old_sym.name != new_sym.name)
            {
                moves.push(SymbolMove {
                    symbol_id: new_sym.id,
                    kind: new_sym.kind,
                    old_path: old_path.to_owned(),
                    new_path: new_path.clone(),
                    old_name: old_sym.name.clone(),
                    new_name: new_sym.name.clone(),
                    old_byte_range: old_sym.byte_range,
                    new_byte_range: new_sym.byte_range,
                    body_modified: old_sym.body_hash != new_sym.body_hash,
                    contract_modified: old_sym.contract_hash != new_sym.contract_hash,
                });
            }
        }
    }
    moves
}

fn order_subhunk_indices(lines: &[DiffLine], reverse: bool) -> Vec<usize> {
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    while i < lines.len() {
        if lines[i].kind == DiffLineKind::Context {
            out.push(i);
            i += 1;
            continue;
        }
        let del_start = i;
        while i < lines.len() && lines[i].kind == DiffLineKind::Delete {
            i += 1;
        }
        let del_end = i;
        let ins_start = i;
        while i < lines.len() && lines[i].kind == DiffLineKind::Insert {
            i += 1;
        }
        let ins_end = i;

        let pairs = (del_end - del_start).min(ins_end - ins_start);
        for k in 0..pairs {
            if reverse {
                out.push(ins_start + k);
                out.push(del_start + k);
            } else {
                out.push(del_start + k);
                out.push(ins_start + k);
            }
        }
        out.extend(del_start + pairs..del_end);
        out.extend(ins_start + pairs..ins_end);
    }
    out
}

#[inline]
fn classify_subhunk_line(kind: DiffLineKind, is_selected: bool, reverse: bool) -> Option<char> {
    match (kind, reverse, is_selected) {
        (DiffLineKind::Context, _, _) => Some(' '),
        (DiffLineKind::Delete, false, true) => Some('-'),
        (DiffLineKind::Delete, false, false) => Some(' '),
        (DiffLineKind::Insert, false, true) => Some('+'),
        (DiffLineKind::Insert, false, false) => None,
        (DiffLineKind::Insert, true, true) => Some('-'),
        (DiffLineKind::Insert, true, false) => Some(' '),
        (DiffLineKind::Delete, true, true) => Some('+'),
        (DiffLineKind::Delete, true, false) => None,
    }
}

fn split_source_lines(src: &str) -> Vec<SourceLine<'_>> {
    if src.is_empty() {
        return Vec::new();
    }
    let bytes = src.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0usize;

    while start < bytes.len() {
        if let Some(rel_nl) = src[start..].find('\n') {
            let nl_idx = start + rel_nl;
            if nl_idx > start && bytes[nl_idx - 1] == b'\r' {
                lines.push(SourceLine {
                    text: &src[start..nl_idx - 1],
                    ending: LineEnding::CrLf,
                });
            } else {
                lines.push(SourceLine {
                    text: &src[start..nl_idx],
                    ending: LineEnding::Lf,
                });
            }
            start = nl_idx + 1;
        } else {
            lines.push(SourceLine {
                text: &src[start..],
                ending: LineEnding::None,
            });
            break;
        }
    }
    lines
}

struct HistogramAnchor {
    old_range: Range<usize>,
    new_range: Range<usize>,
}

fn trim_matching_edges<'a>(
    old: &[SourceLine<'a>],
    o_range: &mut Range<usize>,
    new: &[SourceLine<'a>],
    n_range: &mut Range<usize>,
    ops: &mut Vec<RawOp>,
) -> Vec<RawOp> {
    while o_range.start < o_range.end
        && n_range.start < n_range.end
        && old[o_range.start] == new[n_range.start]
    {
        ops.push(RawOp::Equal {
            old_idx: o_range.start,
            new_idx: n_range.start,
        });
        o_range.start += 1;
        n_range.start += 1;
    }

    let mut suffix_matches = Vec::new();
    while o_range.start < o_range.end
        && n_range.start < n_range.end
        && old[o_range.end - 1] == new[n_range.end - 1]
    {
        o_range.end -= 1;
        n_range.end -= 1;
        suffix_matches.push(RawOp::Equal {
            old_idx: o_range.end,
            new_idx: n_range.end,
        });
    }
    suffix_matches
}

fn histogram_recurse<'a>(
    old: &[SourceLine<'a>],
    mut o_range: Range<usize>,
    new: &[SourceLine<'a>],
    mut n_range: Range<usize>,
    ops: &mut Vec<RawOp>,
) {
    let suffix_matches = trim_matching_edges(old, &mut o_range, new, &mut n_range, ops);

    if o_range.is_empty() {
        ops.extend(n_range.map(|ni| RawOp::Insert { new_idx: ni }));
    } else if n_range.is_empty() {
        ops.extend(o_range.map(|oi| RawOp::Delete { old_idx: oi }));
    } else if let Some(anchor) = find_histogram_anchor(old, o_range.clone(), new, n_range.clone()) {
        histogram_recurse(
            old,
            o_range.start..anchor.old_range.start,
            new,
            n_range.start..anchor.new_range.start,
            ops,
        );
        for k in 0..anchor.old_range.len() {
            ops.push(RawOp::Equal {
                old_idx: anchor.old_range.start + k,
                new_idx: anchor.new_range.start + k,
            });
        }
        histogram_recurse(
            old,
            anchor.old_range.end..o_range.end,
            new,
            anchor.new_range.end..n_range.end,
            ops,
        );
    } else {
        ops.extend(o_range.map(|oi| RawOp::Delete { old_idx: oi }));
        ops.extend(n_range.map(|ni| RawOp::Insert { new_idx: ni }));
    }

    ops.extend(suffix_matches.into_iter().rev());
}

fn find_histogram_anchor<'a>(
    old: &[SourceLine<'a>],
    o_range: Range<usize>,
    new: &[SourceLine<'a>],
    n_range: Range<usize>,
) -> Option<HistogramAnchor> {
    let mut positions: BTreeMap<SourceLine<'a>, Vec<usize>> = BTreeMap::new();
    for oi in o_range.clone() {
        positions.entry(old[oi]).or_default().push(oi);
    }

    let mut best: Option<(usize, usize, HistogramAnchor)> = None;
    let mut ni = n_range.start;

    while ni < n_range.end {
        let Some(occ) = positions.get(&new[ni]) else {
            ni += 1;
            continue;
        };
        let freq = occ.len();
        if freq > HISTOGRAM_FREQ_CAP && best.is_some() {
            ni += 1;
            continue;
        }
        let mut max_adv = 1usize;
        for &oi in occ {
            let anchor = expand_matching_run(old, &o_range, oi, new, &n_range, ni);
            let run_len = anchor.old_range.len();
            max_adv = max_adv.max(anchor.new_range.end - ni);
            if is_better_anchor(freq, run_len, &best) {
                best = Some((freq, run_len, anchor));
            }
        }
        ni += max_adv;
    }

    best.map(|(_, _, anchor)| anchor)
}

#[inline]
fn is_better_anchor(
    freq: usize,
    run_len: usize,
    best: &Option<(usize, usize, HistogramAnchor)>,
) -> bool {
    match best {
        None => true,
        Some((best_freq, best_len, _)) => {
            freq < *best_freq || (freq == *best_freq && run_len > *best_len)
        }
    }
}

fn expand_matching_run<'a>(
    old: &[SourceLine<'a>],
    o_bounds: &Range<usize>,
    mut os: usize,
    new: &[SourceLine<'a>],
    n_bounds: &Range<usize>,
    mut ns: usize,
) -> HistogramAnchor {
    let mut oe = os + 1;
    let mut ne = ns + 1;
    while os > o_bounds.start && ns > n_bounds.start && old[os - 1] == new[ns - 1] {
        os -= 1;
        ns -= 1;
    }
    while oe < o_bounds.end && ne < n_bounds.end && old[oe] == new[ne] {
        oe += 1;
        ne += 1;
    }
    HistogramAnchor {
        old_range: os..oe,
        new_range: ns..ne,
    }
}

fn group_ops_into_hunks<'a>(
    old: &[SourceLine<'a>],
    new: &[SourceLine<'a>],
    ops: &[RawOp],
) -> Vec<DiffHunk> {
    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(i, op)| (!matches!(op, RawOp::Equal { .. })).then_some(i))
        .collect();
    if change_indices.is_empty() {
        return Vec::new();
    }

    let mut windows: Vec<Range<usize>> = Vec::new();
    for idx in change_indices {
        let lo = idx.saturating_sub(CONTEXT_RADIUS);
        let hi = (idx + CONTEXT_RADIUS + 1).min(ops.len());
        if let Some(last) = windows.last_mut()
            && lo <= last.end
        {
            last.end = last.end.max(hi);
        } else {
            windows.push(lo..hi);
        }
    }

    windows
        .into_iter()
        .map(|win| build_hunk_from_window(old, new, ops, win))
        .collect()
}

fn build_hunk_from_window<'a>(
    old: &[SourceLine<'a>],
    new: &[SourceLine<'a>],
    ops: &[RawOp],
    win: Range<usize>,
) -> DiffHunk {
    let mut old_cursor = 1u32;
    let mut new_cursor = 1u32;
    for op in &ops[..win.start] {
        match op {
            RawOp::Equal { .. } => {
                old_cursor += 1;
                new_cursor += 1;
            }
            RawOp::Delete { .. } => old_cursor += 1,
            RawOp::Insert { .. } => new_cursor += 1,
        }
    }

    let start_old = old_cursor;
    let start_new = new_cursor;
    let mut old_count = 0u32;
    let mut new_count = 0u32;
    let mut lines = Vec::with_capacity(win.len());

    for op in &ops[win] {
        match *op {
            RawOp::Equal { old_idx, .. } => {
                let sl = old[old_idx];
                lines.push(DiffLine {
                    kind: DiffLineKind::Context,
                    text: sl.text.to_owned(),
                    ending: sl.ending,
                    old_line_no: Some(old_cursor),
                    new_line_no: Some(new_cursor),
                    intraline: Vec::new(),
                });
                old_cursor += 1;
                new_cursor += 1;
                old_count += 1;
                new_count += 1;
            }
            RawOp::Delete { old_idx } => {
                let sl = old[old_idx];
                lines.push(DiffLine {
                    kind: DiffLineKind::Delete,
                    text: sl.text.to_owned(),
                    ending: sl.ending,
                    old_line_no: Some(old_cursor),
                    new_line_no: None,
                    intraline: Vec::new(),
                });
                old_cursor += 1;
                old_count += 1;
            }
            RawOp::Insert { new_idx } => {
                let sl = new[new_idx];
                lines.push(DiffLine {
                    kind: DiffLineKind::Insert,
                    text: sl.text.to_owned(),
                    ending: sl.ending,
                    old_line_no: None,
                    new_line_no: Some(new_cursor),
                    intraline: Vec::new(),
                });
                new_cursor += 1;
                new_count += 1;
            }
        }
    }

    DiffHunk {
        old_start: if old_count == 0 {
            start_old.saturating_sub(1)
        } else {
            start_old
        },
        old_count,
        new_start: if new_count == 0 {
            start_new.saturating_sub(1)
        } else {
            start_new
        },
        new_count,
        lines,
    }
}

fn populate_intraline_highlights(lines: &mut [DiffLine]) {
    let mut i = 0usize;
    while i < lines.len() {
        if lines[i].kind != DiffLineKind::Delete {
            i += 1;
            continue;
        }
        let del_start = i;
        while i < lines.len() && lines[i].kind == DiffLineKind::Delete {
            i += 1;
        }
        let del_end = i;
        let ins_start = i;
        while i < lines.len() && lines[i].kind == DiffLineKind::Insert {
            i += 1;
        }
        let ins_end = i;

        let pairs = (del_end - del_start).min(ins_end - ins_start);
        for k in 0..pairs {
            let (d_spans, i_spans) =
                diff_intraline_pair(&lines[del_start + k].text, &lines[ins_start + k].text);
            lines[del_start + k].intraline = d_spans;
            lines[ins_start + k].intraline = i_spans;
        }
    }
}

fn diff_intraline_pair(old_line: &str, new_line: &str) -> (Vec<IntralineSpan>, Vec<IntralineSpan>) {
    let o_bytes = old_line.as_bytes();
    let n_bytes = new_line.as_bytes();
    let mut prefix = 0usize;
    while prefix < o_bytes.len() && prefix < n_bytes.len() && o_bytes[prefix] == n_bytes[prefix] {
        prefix += 1;
    }
    while prefix > 0 && (!old_line.is_char_boundary(prefix) || !new_line.is_char_boundary(prefix)) {
        prefix -= 1;
    }

    let mut suffix = 0usize;
    while suffix < (o_bytes.len() - prefix)
        && suffix < (n_bytes.len() - prefix)
        && o_bytes[o_bytes.len() - 1 - suffix] == n_bytes[n_bytes.len() - 1 - suffix]
    {
        suffix += 1;
    }
    while suffix > 0
        && (!old_line.is_char_boundary(o_bytes.len() - suffix)
            || !new_line.is_char_boundary(n_bytes.len() - suffix))
    {
        suffix -= 1;
    }

    let o_mid_end = o_bytes.len() - suffix;
    let n_mid_end = n_bytes.len() - suffix;
    (
        build_three_part_spans(prefix, o_mid_end, o_bytes.len()),
        build_three_part_spans(prefix, n_mid_end, n_bytes.len()),
    )
}

fn build_three_part_spans(prefix: usize, mid_end: usize, total: usize) -> Vec<IntralineSpan> {
    let mut out = Vec::with_capacity(3);
    if prefix > 0 {
        out.push(IntralineSpan {
            range: 0..prefix,
            emphasized: false,
        });
    }
    if mid_end > prefix {
        out.push(IntralineSpan {
            range: prefix..mid_end,
            emphasized: true,
        });
    }
    if total > mid_end {
        out.push(IntralineSpan {
            range: mid_end..total,
            emphasized: false,
        });
    }
    out
}

type ParsedPatchBody = Vec<(char, String, LineEnding)>;

fn parse_single_hunk_patch(patch: &str) -> Option<(u32, u32, ParsedPatchBody)> {
    let raw_lines = split_source_lines(patch);
    let hdr_idx = raw_lines.iter().position(|l| l.text.starts_with("@@ -"))?;
    let header = raw_lines[hdr_idx].text;
    let after_minus = header.strip_prefix("@@ -")?;
    let (old_spec, _) = after_minus.split_once(' ')?;
    let (start_s, count_s) = old_spec.split_once(',').unwrap_or((old_spec, "1"));
    let start_a = start_s.parse::<u32>().ok()?;
    let count_a = count_s.parse::<u32>().ok()?;

    let mut body: ParsedPatchBody = Vec::new();
    let mut i = hdr_idx + 1;
    while i < raw_lines.len() {
        let cur = raw_lines[i];
        if cur.text.starts_with("\\ No newline at end of file") {
            if let Some(last) = body.last_mut() {
                last.2 = LineEnding::None;
            }
            i += 1;
            continue;
        }
        let mut chars = cur.text.chars();
        let op = chars.next()?;
        let rest = chars.as_str().to_owned();
        body.push((op, rest, cur.ending));
        i += 1;
    }
    Some((start_a, count_a, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_diff_crlf_eof_newline_and_partial_subhunk_forward_reverse_patches() {
        let old = "hdr\r\nkeep_1\r\ndel_a\r\ndel_b\r\ntail_no_nl";
        let new = "hdr\r\nkeep_1\r\nins_a\r\nins_b\r\ntail_no_nl";

        let hunks = histogram_diff_lines(old, new);
        assert_eq!(hunks.len(), 1);
        let hunk = &hunks[0];

        // Intraline highlights populated on paired replacements (`del_a` -> `ins_a`).
        let del_a_idx = hunk
            .lines
            .iter()
            .position(|l| l.kind == DiffLineKind::Delete && l.text == "del_a")
            .unwrap();
        let ins_a_idx = hunk
            .lines
            .iter()
            .position(|l| l.kind == DiffLineKind::Insert && l.text == "ins_a")
            .unwrap();
        assert!(hunk.lines[del_a_idx].intraline.iter().any(|s| s.emphasized));

        // 1. Forward partial sub-hunk patch: stage ONLY `del_a -> ins_a` while leaving `del_b` intact!
        let fwd_patch =
            synthesize_subhunk_patch("src/win.rs", hunk, &[del_a_idx, ins_a_idx], false);
        assert!(fwd_patch.contains("\\ No newline at end of file"));
        assert!(fwd_patch.contains("ins_a\r\n"));

        let partially_staged = apply_unified_subhunk_patch(old, &fwd_patch).unwrap();
        assert_eq!(
            partially_staged,
            "hdr\r\nkeep_1\r\nins_a\r\ndel_b\r\ntail_no_nl"
        );

        // 2. Reverse partial sub-hunk patch: revert ONLY `del_b / ins_b` on `new`!
        let del_b_idx = hunk
            .lines
            .iter()
            .position(|l| l.kind == DiffLineKind::Delete && l.text == "del_b")
            .unwrap();
        let ins_b_idx = hunk
            .lines
            .iter()
            .position(|l| l.kind == DiffLineKind::Insert && l.text == "ins_b")
            .unwrap();
        let rev_patch = synthesize_subhunk_patch("src/win.rs", hunk, &[del_b_idx, ins_b_idx], true);
        let partially_reverted = apply_unified_subhunk_patch(new, &rev_patch).unwrap();
        assert_eq!(partially_reverted, partially_staged);
    }

    #[test]
    fn symbol_id_move_detector_tracks_cross_file_move_and_rename() {
        let old_auth = "pub fn verify_session(tok: &str) -> bool {\n    check_sig(tok) && !tok.is_empty()\n}\n";
        let new_auth = "// moved out\n";
        let new_session = "pub fn validate_session_token(tok: &str) -> bool {\n    check_sig(tok) && !tok.is_empty()\n}\n";

        let moves = detect_symbol_moves(
            &[("src/auth.rs", old_auth)],
            &[("src/auth.rs", new_auth), ("src/session.rs", new_session)],
        );

        assert_eq!(moves.len(), 1);
        let mv = &moves[0];
        assert_eq!(mv.old_path, "src/auth.rs");
        assert_eq!(mv.new_path, "src/session.rs");
        assert_eq!(mv.old_name, "verify_session");
        assert_eq!(mv.new_name, "validate_session_token");
        assert!(!mv.body_modified);
    }
}
