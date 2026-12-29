//! Zero-per-candidate-alloc Smith-Waterman / Gotoh affine-gap subsequence fuzzy matcher
//! (`fuzzy_match_items`), scoring word boundaries, `camelCase`, exact case, and consecutive runs
//! across `100,000+` items.

use std::cmp::Ordering;

const NEG_INF: i32 = i32::MIN / 4;
const SCORE_MATCH: i32 = 16;
const BONUS_EXACT_CASE: i32 = 4;
const BONUS_FIRST_CHAR: i32 = 12;
const BONUS_BOUNDARY: i32 = 12;
const BONUS_CAMEL_CASE: i32 = 10;
const BONUS_CONSECUTIVE: i32 = 14;
const PENALTY_GAP_OPEN: i32 = 5;
const PENALTY_GAP_EXTEND: i32 = 1;
const MAX_LEADING_PENALTY: i32 = 9;
const STACK_CAND_CAP: usize = 256;

#[derive(Default)]
struct FuzzyScratch {
    cand_chars: Vec<char>,
    cand_lower: Vec<char>,
    bonuses: Vec<i32>,
    dp_match: Vec<i32>,
    next_match: Vec<i32>,
}

/// Scores and ranks `candidates` against `query` using an affine-gap Smith-Waterman matcher,
/// returning up to `limit` `(candidate_index, score)` pairs ordered by descending score.
#[must_use]
pub fn fuzzy_match_items(query: &str, candidates: &[&str], limit: usize) -> Vec<(usize, i32)> {
    if limit == 0 || candidates.is_empty() {
        return Vec::new();
    }
    if query.is_empty() {
        return (0..candidates.len().min(limit)).map(|i| (i, 0)).collect();
    }

    let matches = collect_scored_candidates(query, candidates);
    select_top_k(matches, candidates, limit)
}

fn collect_scored_candidates(query: &str, candidates: &[&str]) -> Vec<(usize, i32)> {
    let mut scratch = FuzzyScratch::default();
    if query.is_ascii() {
        collect_ascii_query_matches(query, candidates, &mut scratch)
    } else {
        let q_chars: Vec<char> = query.chars().collect();
        let q_lower: Vec<char> = q_chars.iter().copied().map(lower_char).collect();
        collect_unicode_query_matches(&q_chars, &q_lower, candidates, &mut scratch)
    }
}

fn collect_ascii_query_matches(
    query: &str,
    candidates: &[&str],
    scratch: &mut FuzzyScratch,
) -> Vec<(usize, i32)> {
    let q_bytes = query.as_bytes();
    let q_lower: Vec<u8> = q_bytes.iter().map(u8::to_ascii_lowercase).collect();
    let mut q_chars: Option<(Vec<char>, Vec<char>)> = None;
    let mut out = Vec::new();

    for (idx, &cand) in candidates.iter().enumerate() {
        let maybe_score = if cand.is_ascii() && cand.len() <= STACK_CAND_CAP {
            score_ascii_stack(q_bytes, &q_lower, cand.as_bytes())
        } else {
            let (qc, ql) = q_chars.get_or_insert_with(|| {
                let c: Vec<char> = query.chars().collect();
                let l: Vec<char> = c.iter().copied().map(lower_char).collect();
                (c, l)
            });
            score_unicode_with_scratch(qc, ql, cand, scratch)
        };
        if let Some(score) = maybe_score {
            out.push((idx, score));
        }
    }
    out
}

fn collect_unicode_query_matches(
    q_chars: &[char],
    q_lower: &[char],
    candidates: &[&str],
    scratch: &mut FuzzyScratch,
) -> Vec<(usize, i32)> {
    let mut out = Vec::new();
    for (idx, &cand) in candidates.iter().enumerate() {
        if let Some(score) = score_unicode_with_scratch(q_chars, q_lower, cand, scratch) {
            out.push((idx, score));
        }
    }
    out
}

fn select_top_k(
    mut matches: Vec<(usize, i32)>,
    candidates: &[&str],
    limit: usize,
) -> Vec<(usize, i32)> {
    let cmp = |a: &(usize, i32), b: &(usize, i32)| -> Ordering {
        b.1.cmp(&a.1)
            .then_with(|| candidates[a.0].len().cmp(&candidates[b.0].len()))
            .then_with(|| a.0.cmp(&b.0))
    };
    if matches.len() > limit {
        matches.select_nth_unstable_by(limit - 1, cmp);
        matches.truncate(limit);
    }
    matches.sort_by(cmp);
    matches
}

fn score_ascii_stack(q_orig: &[u8], q_lower: &[u8], cand: &[u8]) -> Option<i32> {
    if q_lower.len() > cand.len() || !has_ascii_subsequence(q_lower, cand) {
        return None;
    }
    let n = cand.len();
    let mut bonuses = [0i32; STACK_CAND_CAP];
    for (j, slot) in bonuses.iter_mut().enumerate().take(n) {
        *slot = ascii_position_bonus(cand, j);
    }

    let mut dp_match = [NEG_INF; STACK_CAND_CAP];
    let mut next_match = [NEG_INF; STACK_CAND_CAP];
    init_first_row_ascii(
        q_orig[0],
        q_lower[0],
        cand,
        &bonuses[..n],
        &mut dp_match[..n],
    );

    for i in 1..q_lower.len() {
        step_row_ascii(
            i,
            q_orig[i],
            q_lower[i],
            cand,
            &bonuses[..n],
            &dp_match[..n],
            &mut next_match[..n],
        );
        dp_match[..n].copy_from_slice(&next_match[..n]);
    }

    max_valid_score(&dp_match[q_lower.len() - 1..n])
}

fn init_first_row_ascii(
    q0_orig: u8,
    q0_lo: u8,
    cand: &[u8],
    bonuses: &[i32],
    dp_match: &mut [i32],
) {
    for (j, &cb) in cand.iter().enumerate() {
        if cb.to_ascii_lowercase() == q0_lo {
            let lead_pen = (j as i32).min(MAX_LEADING_PENALTY);
            let case_b = if cb == q0_orig { BONUS_EXACT_CASE } else { 0 };
            dp_match[j] = SCORE_MATCH + bonuses[j] + case_b - lead_pen;
        }
    }
}

fn step_row_ascii(
    row_i: usize,
    qi_orig: u8,
    qi_lo: u8,
    cand: &[u8],
    bonuses: &[i32],
    prev_match: &[i32],
    next_match: &mut [i32],
) {
    next_match.fill(NEG_INF);
    let mut gap_acc = NEG_INF;

    for j in row_i..cand.len() {
        if j > row_i {
            gap_acc = advance_gap(prev_match[j - 2], gap_acc);
        }
        if cand[j].to_ascii_lowercase() == qi_lo {
            let case_b = if cand[j] == qi_orig {
                BONUS_EXACT_CASE
            } else {
                0
            };
            next_match[j] = eval_cell_match(prev_match[j - 1], gap_acc, bonuses[j], case_b);
        }
    }
}

#[inline]
fn advance_gap(newly_gapped_match: i32, existing_gap: i32) -> i32 {
    let open = if newly_gapped_match > NEG_INF {
        newly_gapped_match - PENALTY_GAP_OPEN
    } else {
        NEG_INF
    };
    let ext = if existing_gap > NEG_INF {
        existing_gap - PENALTY_GAP_EXTEND
    } else {
        NEG_INF
    };
    open.max(ext)
}

#[inline]
fn eval_cell_match(prev_diag: i32, gap_acc: i32, pos_bonus: i32, case_bonus: i32) -> i32 {
    let consec = if prev_diag > NEG_INF {
        prev_diag + SCORE_MATCH + BONUS_CONSECUTIVE + pos_bonus.max(0) / 2
    } else {
        NEG_INF
    };
    let gapped = if gap_acc > NEG_INF {
        gap_acc + SCORE_MATCH + pos_bonus
    } else {
        NEG_INF
    };
    let best = consec.max(gapped);
    if best > NEG_INF {
        best + case_bonus
    } else {
        NEG_INF
    }
}

#[inline]
fn max_valid_score(slice: &[i32]) -> Option<i32> {
    let best = slice.iter().copied().max().unwrap_or(NEG_INF);
    (best > NEG_INF / 2).then_some(best)
}

fn has_ascii_subsequence(q_lower: &[u8], cand: &[u8]) -> bool {
    let mut qi = 0usize;
    for &b in cand {
        if b.to_ascii_lowercase() == q_lower[qi] {
            qi += 1;
            if qi == q_lower.len() {
                return true;
            }
        }
    }
    false
}

#[inline]
fn ascii_position_bonus(cand: &[u8], idx: usize) -> i32 {
    if idx == 0 {
        return BONUS_FIRST_CHAR;
    }
    let prev = cand[idx - 1];
    let cur = cand[idx];
    if is_ascii_delimiter(prev) {
        BONUS_BOUNDARY
    } else if prev.is_ascii_lowercase() && cur.is_ascii_uppercase() {
        BONUS_CAMEL_CASE
    } else if !prev.is_ascii_digit() && cur.is_ascii_digit() {
        BONUS_CAMEL_CASE / 2
    } else {
        0
    }
}

#[inline]
const fn is_ascii_delimiter(b: u8) -> bool {
    matches!(b, b'/' | b'\\' | b'_' | b'-' | b'.' | b':' | b' ')
}

#[inline]
fn lower_char(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

fn score_unicode_with_scratch(
    q_chars: &[char],
    q_lower: &[char],
    cand: &str,
    scratch: &mut FuzzyScratch,
) -> Option<i32> {
    if !prepare_unicode_candidate(q_lower, cand, scratch) {
        return None;
    }
    let n = scratch.cand_chars.len();
    init_first_row_unicode(q_chars[0], q_lower[0], scratch);

    for i in 1..q_lower.len() {
        step_row_unicode(i, q_chars[i], q_lower[i], scratch);
        std::mem::swap(&mut scratch.dp_match, &mut scratch.next_match);
    }

    max_valid_score(&scratch.dp_match[q_lower.len() - 1..n])
}

fn prepare_unicode_candidate(q_lower: &[char], cand: &str, scratch: &mut FuzzyScratch) -> bool {
    scratch.cand_chars.clear();
    scratch.cand_chars.extend(cand.chars());
    let n = scratch.cand_chars.len();
    if q_lower.len() > n {
        return false;
    }

    scratch.cand_lower.clear();
    scratch
        .cand_lower
        .extend(scratch.cand_chars.iter().copied().map(lower_char));

    let mut qi = 0usize;
    for &cl in &scratch.cand_lower {
        if cl == q_lower[qi] {
            qi += 1;
            if qi == q_lower.len() {
                break;
            }
        }
    }
    if qi < q_lower.len() {
        return false;
    }

    scratch.bonuses.clear();
    for j in 0..n {
        scratch
            .bonuses
            .push(unicode_position_bonus(&scratch.cand_chars, j));
    }
    true
}

fn init_first_row_unicode(q0_orig: char, q0_lo: char, scratch: &mut FuzzyScratch) {
    let n = scratch.cand_chars.len();
    scratch.dp_match.clear();
    scratch.dp_match.resize(n, NEG_INF);

    for j in 0..n {
        if scratch.cand_lower[j] == q0_lo {
            let lead_pen = (j as i32).min(MAX_LEADING_PENALTY);
            let case_b = if scratch.cand_chars[j] == q0_orig {
                BONUS_EXACT_CASE
            } else {
                0
            };
            scratch.dp_match[j] = SCORE_MATCH + scratch.bonuses[j] + case_b - lead_pen;
        }
    }
}

fn step_row_unicode(row_i: usize, qi_orig: char, qi_lo: char, scratch: &mut FuzzyScratch) {
    let n = scratch.cand_chars.len();
    scratch.next_match.clear();
    scratch.next_match.resize(n, NEG_INF);
    let mut gap_acc = NEG_INF;

    for j in row_i..n {
        if j > row_i {
            gap_acc = advance_gap(scratch.dp_match[j - 2], gap_acc);
        }
        if scratch.cand_lower[j] == qi_lo {
            let case_b = if scratch.cand_chars[j] == qi_orig {
                BONUS_EXACT_CASE
            } else {
                0
            };
            scratch.next_match[j] =
                eval_cell_match(scratch.dp_match[j - 1], gap_acc, scratch.bonuses[j], case_b);
        }
    }
}

fn unicode_position_bonus(chars: &[char], idx: usize) -> i32 {
    if idx == 0 {
        return BONUS_FIRST_CHAR;
    }
    let prev = chars[idx - 1];
    let cur = chars[idx];
    if matches!(prev, '/' | '\\' | '_' | '-' | '.' | ':' | ' ') {
        BONUS_BOUNDARY
    } else if prev.is_lowercase() && cur.is_uppercase() {
        BONUS_CAMEL_CASE
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smith_waterman_ranks_boundary_camel_case_and_consecutive_above_scattered() {
        let candidates = [
            "crates/misc/scatter_a_u_s_a_l_b_u_f.rs",
            "crates/interlinked-base/src/causal_buffer.rs",
            "CausalBuffer",
            "unrelated_item",
        ];

        let ranked_cb = fuzzy_match_items("CB", &candidates, 10);
        assert_eq!(ranked_cb.len(), 3);
        assert_eq!(ranked_cb[0].0, 2);
        assert_eq!(ranked_cb[1].0, 1);
        assert_eq!(ranked_cb[2].0, 0);
        assert!(ranked_cb[0].1 > ranked_cb[1].1);
        assert!(ranked_cb[1].1 > ranked_cb[2].1);

        // Verify gapped Unicode matching ("αβ" across "α_x_β") works identically.
        let uni = fuzzy_match_items("αβ", &["α_x_β", "αβ", "zzz"], 5);
        assert_eq!(uni.len(), 2);
        assert_eq!(uni[0].0, 1);
        assert_eq!(uni[1].0, 0);
        assert!(uni[0].1 > uni[1].1);
    }

    #[test]
    fn scales_across_100k_items_with_deterministic_top_k() {
        let owned: Vec<String> = (0..100_000)
            .map(|i| match i {
                42_424 => "crates/interlinked-base/src/display_pipeline.rs".to_owned(),
                88_888 => "DisplayPipeline".to_owned(),
                _ => format!("crates/mod_{}/file_{i:05}_handler.rs", i % 64),
            })
            .collect();
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();

        let top = fuzzy_match_items("DispPipe", &refs, 5);
        assert!(!top.is_empty());
        assert!(top.len() <= 5);
        assert_eq!(top[0].0, 88_888);
        assert_eq!(top[1].0, 42_424);
    }
}
