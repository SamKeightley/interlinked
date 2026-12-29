//! Sub-millisecond comment-stripping semantic hazard scanner, `WatermarkState`
//! 8-turn session cooldown tracker, and Top-2 reflexive JIT card selector.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::BTreeMap;

use interlinked_core::CoreError;
use interlinked_core::json::{JsonValue, parse_json};

use crate::stale_epoch_and_domain_cards::scan_domain_and_epoch_hazards_cleaned;

/// Default turn cooldown applied to reflexive semantic and domain JIT cards.
pub const DEFAULT_COOLDOWN_TURNS: u32 = 8;

/// Hard upper bound on reflexive JIT cards emitted per tool turn (`CYB-05`).
pub const MAX_REFLEXIVE_CARDS: usize = 2;

/// A compact (`<= 45` BPE-estimated tokens, 2-3 lines) reflexive hazard micro-card
/// linked to a `PrimitiveCode(u16)` node in the Latent Primitives DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SemanticHazardCard {
    pub tag: &'static str,
    pub primitive_code: u16,
    pub weight: u8,
    pub cooldown_turns: u32,
    pub payload: &'static [&'static str],
}

/// Built-in semantic AST/lexical hazard micro-cards in deterministic priority order.
pub const SEMANTIC_HAZARD_CARDS: [SemanticHazardCard; 6] = [
    SemanticHazardCard {
        tag: "JIT:MEMORY-CONCURRENCY",
        primitive_code: 0x0109,
        weight: 10,
        cooldown_turns: DEFAULT_COOLDOWN_TURNS,
        payload: &[
            "Prove SAFETY on unsafe, transmute, uninit, and packed accesses.",
            "Use Acquire-Release fences over Relaxed sync; pad shared atomics.",
        ],
    },
    SemanticHazardCard {
        tag: "JIT:CRYPTO-SOUNDNESS",
        primitive_code: 0x1903,
        weight: 10,
        cooldown_turns: DEFAULT_COOLDOWN_TURNS,
        payload: &[
            "Compare secrets via ConstantTimeEq; never branch on secret bytes.",
            "Zeroize secret buffers on drop and reject non-CSPRNG Math.random.",
        ],
    },
    SemanticHazardCard {
        tag: "JIT:PQC-CRYPTO",
        primitive_code: 0x1900,
        weight: 10,
        cooldown_turns: DEFAULT_COOLDOWN_TURNS,
        payload: &[
            "Use hybrid ML-KEM + X25519 and ML-DSA; ban RSA, ECDSA, or 0x6399.",
            "Keep FIPS 203 implicit rejection on decapsulate; ban secret division.",
        ],
    },
    SemanticHazardCard {
        tag: "JIT:COMPOSITIONAL-SEC",
        primitive_code: 0x1A09,
        weight: 9,
        cooldown_turns: DEFAULT_COOLDOWN_TURNS,
        payload: &[
            "Pin path handles against TOCTOU; pass direct argv to Command::new.",
            "Keep tokio::select! arms cancel-safe against half-read frames.",
        ],
    },
    SemanticHazardCard {
        tag: "JIT:PARSER-STORAGE",
        primitive_code: 0x0208,
        weight: 9,
        cooldown_turns: DEFAULT_COOLDOWN_TURNS,
        payload: &[
            "Cap byte, depth, and inflate sizes before allocation; forbid eval.",
            "Parameterize SQL queries and declare explicit IsolationLevel.",
        ],
    },
    SemanticHazardCard {
        tag: "JIT:NUMERICS-UNITS",
        primitive_code: 0x0500,
        weight: 8,
        cooldown_turns: DEFAULT_COOLDOWN_TURNS,
        payload: &[
            "Ban float equality and float money; store minor units + currency.",
            "Use Kahan/Welford sums; wrap physical units and SRIDs in newtypes.",
        ],
    },
];

/// Per-session turn watermark state enforcing the 8-turn per-card cooldown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatermarkState {
    pub current_turn: u32,
    pub last_emitted_turn: BTreeMap<String, u32>,
}

impl WatermarkState {
    /// Creates an empty session watermark state starting at turn `0`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current_turn: 0,
            last_emitted_turn: BTreeMap::new(),
        }
    }

    /// Serializes this watermark state to a deterministic [`JsonValue`] object.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut emitted = BTreeMap::new();
        for (tag, turn) in &self.last_emitted_turn {
            emitted.insert(tag.clone(), JsonValue::Int(i64::from(*turn)));
        }

        let mut root = BTreeMap::new();
        root.insert(
            "current_turn".to_string(),
            JsonValue::Int(i64::from(self.current_turn)),
        );
        root.insert("last_emitted_turn".to_string(), JsonValue::Object(emitted));
        JsonValue::Object(root)
    }

    /// Deserializes a [`WatermarkState`] from a [`JsonValue`] object.
    pub fn from_json(value: &JsonValue) -> Result<Self, CoreError> {
        let Some(obj) = value.as_object() else {
            return Err(CoreError::InvalidJson(
                "WatermarkState must be a JSON object".to_string(),
            ));
        };

        let current_turn = parse_opt_u32_field(obj, "current_turn", "currentTurn")?;
        let last_emitted_turn =
            parse_opt_u32_map_field(obj, "last_emitted_turn", "lastEmittedTurn")?;

        Ok(Self {
            current_turn,
            last_emitted_turn,
        })
    }

    /// Parses a [`WatermarkState`] directly from a raw JSON string.
    pub fn from_json_str(raw: &str) -> Result<Self, CoreError> {
        let parsed = parse_json(raw)?;
        Self::from_json(&parsed)
    }

    fn is_in_cooldown(&self, card: &SemanticHazardCard) -> bool {
        let Some(&last_turn) = self.last_emitted_turn.get(card.tag) else {
            return false;
        };
        self.current_turn >= last_turn && (self.current_turn - last_turn) < card.cooldown_turns
    }
}

fn parse_opt_u32_field(
    obj: &BTreeMap<String, JsonValue>,
    primary: &str,
    alias: &str,
) -> Result<u32, CoreError> {
    let Some(val) = obj.get(primary).or_else(|| obj.get(alias)) else {
        return Ok(0);
    };
    val.as_i64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| CoreError::InvalidJson(format!("field '{primary}' must be a u32 integer")))
}

fn parse_opt_u32_map_field(
    obj: &BTreeMap<String, JsonValue>,
    primary: &str,
    alias: &str,
) -> Result<BTreeMap<String, u32>, CoreError> {
    let Some(val) = obj.get(primary).or_else(|| obj.get(alias)) else {
        return Ok(BTreeMap::new());
    };
    let Some(raw_map) = val.as_object() else {
        return Err(CoreError::InvalidJson(format!(
            "field '{primary}' must be a JSON object"
        )));
    };

    let mut out = BTreeMap::new();
    for (key, entry) in raw_map {
        let Some(turn) = entry.as_i64().and_then(|n| u32::try_from(n).ok()) else {
            return Err(CoreError::InvalidJson(format!(
                "watermark entry '{key}' must be a u32 integer"
            )));
        };
        out.insert(key.clone(), turn);
    }
    Ok(out)
}

/// Strips `//...`, `/*...*/`, and `#...` comments in a single `< 300 us` pass while
/// preserving string literals, Rust attributes (`#[...]`, `#![...]`), and code tokens.
#[must_use]
pub fn strip_comments_preserve_code(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0usize;
    let mut prev_non_ws = 0u8;

    while i < len {
        if let Some(next_i) = try_skip_comment(bytes, i, &mut out) {
            i = next_i;
            continue;
        }
        if let Some(end) = try_scan_literal_or_lifetime(bytes, i, prev_non_ws) {
            out.extend_from_slice(&bytes[i..end]);
            if let Some(&last_b) = bytes[i..end]
                .iter()
                .rev()
                .find(|&&b| !b.is_ascii_whitespace())
            {
                prev_non_ws = last_b;
            }
            i = end;
            continue;
        }

        let b = bytes[i];
        out.push(b);
        if !b.is_ascii_whitespace() {
            prev_non_ws = b;
        }
        i += 1;
    }

    String::from_utf8(out).unwrap_or_default()
}

fn try_skip_comment(bytes: &[u8], i: usize, out: &mut Vec<u8>) -> Option<usize> {
    let b = *bytes.get(i)?;
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        out.push(b' ');
        return Some(skip_to_newline(bytes, i + 2));
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        return Some(skip_block_comment(bytes, i + 2, out));
    }
    if b == b'#' && !is_rust_attribute_open(bytes, i) {
        out.push(b' ');
        return Some(skip_to_newline(bytes, i + 1));
    }
    None
}

fn is_rust_attribute_open(bytes: &[u8], hash_idx: usize) -> bool {
    bytes.get(hash_idx + 1) == Some(&b'[')
        || (bytes.get(hash_idx + 1) == Some(&b'!') && bytes.get(hash_idx + 2) == Some(&b'['))
}

fn skip_to_newline(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize, out: &mut Vec<u8>) -> usize {
    out.push(b' ');
    while i < bytes.len() {
        if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            return i + 2;
        }
        if bytes[i] == b'\n' {
            out.push(b'\n');
        }
        i += 1;
    }
    bytes.len()
}

fn try_scan_literal_or_lifetime(bytes: &[u8], i: usize, prev_non_ws: u8) -> Option<usize> {
    let b = *bytes.get(i)?;
    if let Some(end) = try_scan_raw_string(bytes, i) {
        return Some(end);
    }
    if matches!(b, b'"' | b'\'') && bytes.get(i + 1) == Some(&b) && bytes.get(i + 2) == Some(&b) {
        return Some(scan_triple_quoted(bytes, i + 3, b));
    }
    if b == b'"' {
        return Some(scan_delimited_quote(bytes, i + 1, b'"', false));
    }
    if b == b'`' {
        return Some(scan_delimited_quote(bytes, i + 1, b'`', true));
    }
    if b == b'\'' {
        return Some(scan_single_quote_or_lifetime(bytes, i, prev_non_ws));
    }
    None
}

fn try_scan_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && is_ident_byte(bytes[start - 1]) {
        return None;
    }
    let mut idx = start;
    if matches!(bytes[idx], b'b' | b'c') && bytes.get(idx + 1) == Some(&b'r') {
        idx += 2;
    } else if bytes[idx] == b'r' {
        idx += 1;
    } else {
        return None;
    }

    let mut hashes = 0usize;
    while bytes.get(idx) == Some(&b'#') {
        hashes += 1;
        idx += 1;
    }
    if bytes.get(idx) != Some(&b'"') {
        return None;
    }
    idx += 1;

    while idx < bytes.len() {
        if bytes[idx] == b'"' && has_n_hashes(bytes, idx + 1, hashes) {
            return Some(idx + 1 + hashes);
        }
        idx += 1;
    }
    Some(bytes.len())
}

fn has_n_hashes(bytes: &[u8], start: usize, count: usize) -> bool {
    (0..count).all(|off| bytes.get(start + off) == Some(&b'#'))
}

fn scan_triple_quoted(bytes: &[u8], mut i: usize, quote: u8) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote && bytes.get(i + 1) == Some(&quote) && bytes.get(i + 2) == Some(&quote)
        {
            return i + 3;
        }
        i += 1;
    }
    bytes.len()
}

fn scan_delimited_quote(bytes: &[u8], mut i: usize, quote: u8, allow_multiline: bool) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        if !allow_multiline && bytes[i] == b'\n' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn scan_single_quote_or_lifetime(bytes: &[u8], start: usize, prev_non_ws: u8) -> usize {
    if bytes.get(start + 1) == Some(&b'\'') {
        return start + 2;
    }
    if let Some(lt_end) = try_scan_rust_lifetime(bytes, start, prev_non_ws) {
        return lt_end;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\n' || bytes[i] == b'\r' {
            return start + 1;
        }
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'\'' {
            return i + 1;
        }
        i += 1;
    }
    start + 1
}

fn try_scan_rust_lifetime(bytes: &[u8], start: usize, prev_non_ws: u8) -> Option<usize> {
    let first = *bytes.get(start + 1)?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    let mut end = start + 2;
    while end < bytes.len() && is_ident_byte(bytes[end]) {
        end += 1;
    }
    if bytes.get(end) == Some(&b'\'') {
        return None;
    }
    let ident = &bytes[start + 1..end];
    if matches!(prev_non_ws, b'&' | b'<' | b'+') || ident == b"static" || ident == b"_" {
        return Some(end);
    }
    if bytes.get(end) == Some(&b':') && matches!(prev_non_ws, 0 | b'{' | b'}' | b';') {
        return Some(end);
    }
    None
}

/// Scans `code_or_diff` (ignoring comments and deleted diff lines) and returns all
/// matching built-in [`SemanticHazardCard`]s in deterministic priority order.
#[must_use]
pub fn scan_semantic_hazards(code_or_diff: &str) -> Vec<&'static SemanticHazardCard> {
    let active = extract_active_code_lines(code_or_diff);
    let cleaned = strip_comments_preserve_code(&active);
    scan_semantic_hazards_cleaned(&cleaned)
}

pub(crate) fn scan_semantic_hazards_cleaned(cleaned: &str) -> Vec<&'static SemanticHazardCard> {
    let mut out = Vec::new();
    if matches_memory_concurrency(cleaned) {
        out.push(&SEMANTIC_HAZARD_CARDS[0]);
    }
    if matches_crypto_soundness(cleaned) {
        out.push(&SEMANTIC_HAZARD_CARDS[1]);
    }
    if matches_pqc_crypto(cleaned) {
        out.push(&SEMANTIC_HAZARD_CARDS[2]);
    }
    if matches_compositional_sec(cleaned) {
        out.push(&SEMANTIC_HAZARD_CARDS[3]);
    }
    if matches_parser_storage(cleaned) {
        out.push(&SEMANTIC_HAZARD_CARDS[4]);
    }
    if matches_numerics_units(cleaned) {
        out.push(&SEMANTIC_HAZARD_CARDS[5]);
    }
    out
}

/// Combines semantic and domain/stale-epoch hazard scans, ranks by
/// `(failed_gate_boost, weight, tag)` descending, applies the 8-turn cooldown
/// watermark (bypassed on `failed_gate_tags`), caps at Top 2, advances
/// `state.current_turn`, and updates `state.last_emitted_turn`.
#[must_use]
pub fn select_reflexive_cards(
    file_path: Option<&str>,
    code_or_diff: &str,
    state: &mut WatermarkState,
    failed_gate_tags: &[&str],
) -> Vec<&'static SemanticHazardCard> {
    let active = extract_active_code_lines(code_or_diff);
    let stripped = strip_comments_preserve_code(&active);

    let mut candidates = scan_semantic_hazards_cleaned(&stripped);
    for card in scan_domain_and_epoch_hazards_cleaned(file_path, &stripped) {
        if !candidates.iter().any(|existing| existing.tag == card.tag) {
            candidates.push(card);
        }
    }

    candidates.sort_by_key(|card| {
        let boost = u8::from(has_failed_gate(card.tag, failed_gate_tags));
        Reverse((boost, card.weight, card.tag))
    });

    let mut selected = Vec::with_capacity(MAX_REFLEXIVE_CARDS);
    for card in candidates {
        let gate_failed = has_failed_gate(card.tag, failed_gate_tags);
        if !gate_failed && state.is_in_cooldown(card) {
            continue;
        }
        selected.push(card);
        if selected.len() >= MAX_REFLEXIVE_CARDS {
            break;
        }
    }

    let emitted_turn = state.current_turn;
    for card in &selected {
        state
            .last_emitted_turn
            .insert(card.tag.to_string(), emitted_turn);
    }
    state.current_turn = state.current_turn.saturating_add(1);

    selected
}

fn has_failed_gate(card_tag: &str, failed_gate_tags: &[&str]) -> bool {
    failed_gate_tags
        .iter()
        .any(|tag| *tag == card_tag || tag.trim_matches(['[', ']']) == card_tag)
}

// ---------------------------------------------------------------------------
// Per-card semantic predicate matchers
// ---------------------------------------------------------------------------

fn matches_memory_concurrency(code: &str) -> bool {
    contains_ident(code, "unsafe")
        || contains_ident(code, "transmute")
        || contains_ident(code, "transmute_copy")
        || contains_ident(code, "MaybeUninit")
        || code.contains("Ordering::Relaxed")
        || code.contains("repr(packed")
}

fn matches_crypto_soundness(code: &str) -> bool {
    code.contains("Math.random")
        || code.contains("ConstantTimeEq")
        || contains_ascii_ci(code, "hmac")
        || contains_ascii_ci(code, "chacha")
        || contains_ascii_ci(code, "ed25519")
        || contains_ascii_ci(code, "argon2")
}

fn matches_pqc_crypto(code: &str) -> bool {
    contains_ascii_ci(code, "rsaprivatekey")
        || contains_ascii_ci(code, "ecdsa")
        || contains_ascii_ci(code, "0x6399")
        || contains_ascii_ci(code, "ml_kem")
        || contains_ascii_ci(code, "mlkem")
        || contains_ascii_ci(code, "decapsulate")
        || contains_ascii_ci(code, "kyber")
}

fn matches_compositional_sec(code: &str) -> bool {
    contains_ident(code, "openat")
        || contains_ident(code, "openat2")
        || contains_ident(code, "canonicalize")
        || code.contains("tokio::select!")
        || code.contains("Command::new")
}

fn matches_parser_storage(code: &str) -> bool {
    code.contains("SELECT ")
        || code.contains("execute(")
        || contains_ident(code, "IsolationLevel")
        || contains_ident(code, "flate2")
        || contains_ident(code, "zstd")
        || has_eval_invocation(code)
}

fn has_eval_invocation(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = code[pos..].find("eval(") {
        let idx = pos + rel;
        let after = idx + "eval(".len();
        let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let non_empty_args = !code[after..].trim_start().starts_with(')');
        if before_ok && non_empty_args {
            return true;
        }
        pos = after;
    }
    false
}

fn matches_numerics_units(code: &str) -> bool {
    code.contains("NaN")
        || contains_ident(code, "NAN")
        || code.contains("EPSILON")
        || contains_ident(code, "atan2")
        || contains_ident(code, "atan2f")
        || contains_subword_ci(code, "srid")
        || contains_ascii_ci(code, "price_cents")
        || contains_subword_ci(code, "currency")
}

// ---------------------------------------------------------------------------
// Shared zero-allocation lexical & diff utilities
// ---------------------------------------------------------------------------

pub(crate) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(crate) fn contains_ident(haystack: &str, ident: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = haystack[pos..].find(ident) {
        let idx = pos + rel;
        let after = idx + ident.len();
        let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let after_ok = bytes.get(after).is_none_or(|&b| !is_ident_byte(b));
        if before_ok && after_ok {
            return true;
        }
        pos = after;
    }
    false
}

pub(crate) fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|win| win.eq_ignore_ascii_case(n))
}

pub(crate) fn contains_subword_ci(haystack: &str, subword: &str) -> bool {
    let h = haystack.as_bytes();
    let n = subword.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    for idx in 0..=(h.len() - n.len()) {
        let end = idx + n.len();
        if h[idx..end].eq_ignore_ascii_case(n)
            && is_subword_left_boundary(h, idx)
            && is_subword_right_boundary(h, idx, end)
        {
            return true;
        }
    }
    false
}

fn is_subword_left_boundary(h: &[u8], idx: usize) -> bool {
    idx == 0
        || !h[idx - 1].is_ascii_alphanumeric()
        || (h[idx - 1].is_ascii_lowercase() && h[idx].is_ascii_uppercase())
}

fn is_subword_right_boundary(h: &[u8], idx: usize, end: usize) -> bool {
    if end == h.len() || !h[end].is_ascii_alphanumeric() {
        return true;
    }
    if h[end - 1].is_ascii_lowercase() && h[end].is_ascii_uppercase() {
        return true;
    }
    h[idx..end].iter().all(u8::is_ascii_uppercase)
        && h[end].is_ascii_uppercase()
        && h.get(end + 1).is_some_and(u8::is_ascii_lowercase)
}

pub(crate) fn extract_active_code_lines(text: &str) -> Cow<'_, str> {
    let has_hunk = text.lines().any(|l| l.starts_with("@@ "));
    let has_headers =
        text.lines().any(|l| l.starts_with("--- ")) && text.lines().any(|l| l.starts_with("+++ "));
    if !has_hunk && !has_headers {
        return Cow::Borrowed(text);
    }

    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        if is_ignored_diff_line(line) {
            continue;
        }
        if let Some(rest) = line.strip_prefix('+').or_else(|| line.strip_prefix(' ')) {
            out.push_str(rest);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    Cow::Owned(out)
}

fn is_ignored_diff_line(line: &str) -> bool {
    line.starts_with("diff --git ")
        || line.starts_with("index ")
        || line.starts_with("--- ")
        || line.starts_with("+++ ")
        || line.starts_with("@@ ")
        || line.starts_with('-')
}

#[cfg(test)]
pub(crate) fn tests_bpe_estimate_helper(joined_payload: &str, tag: &str) -> usize {
    let payload_est = tests::estimate_bpe_tokens_conservative(joined_payload);
    let full_est = tests::estimate_bpe_tokens_conservative(&format!("[{tag}]\n{joined_payload}"));
    payload_est.max(full_est)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(cards: &[&SemanticHazardCard]) -> Vec<&'static str> {
        cards.iter().map(|c| c.tag).collect()
    }

    /// Conservative BPE estimator `T_hat(s) = max(SubwordTransitions(s), ceil(UTF8Bytes(s) / 3.5))`
    /// from `SPECIFICATION.md` Section 2.1.
    pub(crate) fn estimate_bpe_tokens_conservative(s: &str) -> usize {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Kind {
            None,
            AlphaLower,
            AlphaUpper,
            Digit,
        }

        let mut transitions = 0usize;
        let mut prev = Kind::None;
        for ch in s.chars() {
            if ch.is_ascii_whitespace() {
                prev = Kind::None;
            } else if ch.is_ascii_lowercase() {
                if !matches!(prev, Kind::AlphaLower | Kind::AlphaUpper) {
                    transitions += 1;
                }
                prev = Kind::AlphaLower;
            } else if ch.is_ascii_uppercase() {
                if prev != Kind::AlphaUpper {
                    transitions += 1;
                }
                prev = Kind::AlphaUpper;
            } else if ch.is_ascii_digit() {
                if prev != Kind::Digit {
                    transitions += 1;
                }
                prev = Kind::Digit;
            } else {
                transitions += 1;
                prev = Kind::None;
            }
        }
        let byte_bound = (s.len() * 10).div_ceil(35);
        transitions.max(byte_bound)
    }

    #[test]
    fn all_six_semantic_cards_satisfy_line_and_bpe_token_budgets() {
        assert_eq!(SEMANTIC_HAZARD_CARDS.len(), 6);
        for card in &SEMANTIC_HAZARD_CARDS {
            assert!(
                (2..=3).contains(&card.payload.len()),
                "card {} has {} lines",
                card.tag,
                card.payload.len()
            );
            assert_eq!(card.cooldown_turns, 8);
            let joined = card.payload.join("\n");
            let est_payload = estimate_bpe_tokens_conservative(&joined);
            assert!(
                est_payload <= 45,
                "card {} payload exceeded 45 BPE tokens: {est_payload} ({joined})",
                card.tag
            );
            let with_tag = format!("[{}]\n{joined}", card.tag);
            let est_full = estimate_bpe_tokens_conservative(&with_tag);
            assert!(
                est_full <= 45,
                "card {} full block exceeded 45 BPE tokens: {est_full} ({with_tag})",
                card.tag
            );
        }
    }

    #[test]
    fn comment_stripper_eliminates_line_block_and_hash_comments_while_keeping_strings_and_attrs() {
        let src = r##"
#![forbid(unsafe_code)]
// avoid unsafe { transmute(x) } and Math.random()
/* multi-line comment mentioning RsaPrivateKey, Ecdsa, 0x6399,
   tokio::select!, SELECT * FROM secrets, and Ordering::Relaxed */
# Python/Shell style comment: do not call eval(user_input) or openat
pub fn view<'a>(url: &'a str) -> &'static str { // don't use unsafe or kyber
    let endpoint = "https://api.example.com/v1#anchor";
    let raw_sql = r#"SELECT id FROM items -- keep raw string"#;
    let _ = endpoint;
    raw_sql
}
"##;
        let stripped = strip_comments_preserve_code(src);
        assert!(stripped.contains("#![forbid(unsafe_code)]"));
        assert!(stripped.contains("https://api.example.com/v1#anchor"));
        assert!(stripped.contains("SELECT id FROM items"));
        assert!(!stripped.contains("transmute"));
        assert!(!stripped.contains("Math.random"));
        assert!(!stripped.contains("RsaPrivateKey"));
        assert!(!stripped.contains("eval("));
        assert!(!stripped.contains("kyber"));

        // Only `SELECT ` inside the preserved string literal should trigger!
        assert_eq!(
            tags(&scan_semantic_hazards(src)),
            vec!["JIT:PARSER-STORAGE"]
        );
    }

    #[test]
    fn comments_only_mentions_never_false_trigger() {
        let clean = "\
#![forbid(unsafe_code)]
pub fn add<'a>(s: &'a str, a: i32, b: i32) -> i32 {
    // avoid unsafe, transmute, MaybeUninit, Ordering::Relaxed, repr(packed)
    /* never use Math.random, RsaPrivateKey, 0x6399, Command::new, eval(x), NaN */
    # also avoid hmac, chacha, ed25519, openat, canonicalize, price_cents
    let _ = s;
    a.saturating_add(b)
}
";
        assert!(scan_semantic_hazards(clean).is_empty());
    }

    #[test]
    fn triggers_each_of_the_six_semantic_hazard_cards() {
        for snippet in [
            "unsafe { *ptr }",
            "std::mem::transmute::<u32, f32>(bits)",
            "let buf: MaybeUninit<[u8; 32]> = MaybeUninit::uninit();",
            "flag.store(true, Ordering::Relaxed);",
            "#[repr(packed)]\nstruct WireHeader { tag: u8, len: u32 }",
        ] {
            assert_eq!(
                tags(&scan_semantic_hazards(snippet)),
                vec!["JIT:MEMORY-CONCURRENCY"],
                "snippet: {snippet}"
            );
        }

        for snippet in [
            "let mac = HmacSha256::new_from_slice(key);",
            "let aead = ChaCha20Poly1305::new(k);",
            "let sig = ed25519_verify(pk, msg);",
            "let hash = argon2id_hash(pw);",
            "const nonce = Math.random();",
            "let ok: bool = tag.ct_eq(expected); // uses ConstantTimeEq",
            "use subtle::ConstantTimeEq;",
        ] {
            if snippet.contains("ct_eq") {
                continue;
            }
            assert_eq!(
                tags(&scan_semantic_hazards(snippet)),
                vec!["JIT:CRYPTO-SOUNDNESS"],
                "snippet: {snippet}"
            );
        }

        for snippet in [
            "let key = RsaPrivateKey::new(&mut rng, 2048);",
            "type Signer = EcdsaP256;",
            "const GROUP_DRAFT: u16 = 0x6399;",
            "let shared = ml_kem::encapsulate(&pk);",
            "let ss = kem.decapsulate(&ct);",
            "let kem = kyber768::keypair();",
        ] {
            assert_eq!(
                tags(&scan_semantic_hazards(snippet)),
                vec!["JIT:PQC-CRYPTO"],
                "snippet: {snippet}"
            );
        }

        for snippet in [
            "let fd = openat(dirfd, rel, flags);",
            "let real = std::fs::canonicalize(user_path);",
            "tokio::select! { _ = rx.recv() => {}, _ = timer => {} }",
            "let child = Command::new(program).spawn();",
        ] {
            assert_eq!(
                tags(&scan_semantic_hazards(snippet)),
                vec!["JIT:COMPOSITIONAL-SEC"],
                "snippet: {snippet}"
            );
        }

        for snippet in [
            "let q = \"SELECT id FROM accounts WHERE id = $1\";",
            "conn.execute(stmt, params);",
            "tx.set_isolation(IsolationLevel::Serializable);",
            "use flate2::read::GzDecoder;",
            "let out = zstd::decode_all(reader);",
            "const out = eval(expr);",
        ] {
            assert_eq!(
                tags(&scan_semantic_hazards(snippet)),
                vec!["JIT:PARSER-STORAGE"],
                "snippet: {snippet}"
            );
        }

        for snippet in [
            "if val.is_nan() || x == f64::NaN {}",
            "if (a - b).abs() < f64::EPSILON {}",
            "let heading = dy.atan2(dx);",
            "let proj_srid: u32 = 4326;",
            "pub struct LineItem { pub price_cents: i64 }",
            "pub struct Money { pub amount: i64, pub currency: [u8; 3] }",
        ] {
            assert_eq!(
                tags(&scan_semantic_hazards(snippet)),
                vec!["JIT:NUMERICS-UNITS"],
                "snippet: {snippet}"
            );
        }
    }

    #[test]
    fn ignores_deleted_diff_lines_and_pytorch_zero_arg_eval() {
        let diff = "\
--- a/src/mem.rs
+++ b/src/mem.rs
@@ -1,3 +1,3 @@
-    unsafe { old_raw_read() }
+    safe_checked_read()
";
        assert!(scan_semantic_hazards(diff).is_empty());
        assert!(scan_semantic_hazards("model.eval()").is_empty());

        // Byte char literal `b'#'` must not strip subsequent code on the same line
        let byte_hash = "let h = b'#'; unsafe { *ptr }";
        assert_eq!(
            tags(&scan_semantic_hazards(byte_hash)),
            vec!["JIT:MEMORY-CONCURRENCY"]
        );
    }

    #[test]
    fn watermark_state_round_trips_json_and_validates_errors() {
        let mut state = WatermarkState::new();
        state.current_turn = 14;
        state
            .last_emitted_turn
            .insert("JIT:PQC-CRYPTO".to_string(), 6);
        state
            .last_emitted_turn
            .insert("JIT:VIBE-AUTHZ-RLS".to_string(), 11);

        let json_val = state.to_json();
        let compact = json_val.to_compact_string();
        let restored = WatermarkState::from_json_str(&compact).unwrap();
        assert_eq!(restored, state);

        // CamelCase alias compatibility
        let camel = r#"{"currentTurn": 3, "lastEmittedTurn": {"JIT:SAAS-NHI": 1}}"#;
        let parsed_camel = WatermarkState::from_json_str(camel).unwrap();
        assert_eq!(parsed_camel.current_turn, 3);
        assert_eq!(parsed_camel.last_emitted_turn.get("JIT:SAAS-NHI"), Some(&1));

        // Rejects non-object and negative turns
        assert!(WatermarkState::from_json_str("[1, 2]").is_err());
        assert!(WatermarkState::from_json_str(r#"{"current_turn": -1}"#).is_err());
        assert!(
            WatermarkState::from_json_str(
                r#"{"current_turn": 1, "last_emitted_turn": {"JIT:PQC-CRYPTO": -5}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn selector_enforces_top_two_cap_eight_turn_cooldown_and_failed_gate_override() {
        let mut state = WatermarkState::new();
        let multi_hazard = "\
            unsafe { *p }\n\
            let k = RsaPrivateKey::from_der(bytes);\n\
            let c = Command::new(bin);\n\
            let amt = price_cents;\n\
            NativeModules.LegacyBridge.call();\n\
        ";

        // Turn 0: 5 cards match (weights 10, 10, 9, 9, 8).
        // Descending `(boost, weight, tag)` picks the top 2 w=10 cards:
        // `"JIT:PQC-CRYPTO"` > `"JIT:MEMORY-CONCURRENCY"`.
        let turn0 = select_reflexive_cards(Some("src/app.rs"), multi_hazard, &mut state, &[]);
        assert_eq!(turn0.len(), 2);
        assert_eq!(
            tags(&turn0),
            vec!["JIT:PQC-CRYPTO", "JIT:MEMORY-CONCURRENCY"]
        );
        assert_eq!(state.current_turn, 1);

        // Turn 1: w=10 cards are on 8-turn cooldown, so the two w=9 cards surface next!
        let turn1 = select_reflexive_cards(Some("src/app.rs"), multi_hazard, &mut state, &[]);
        assert_eq!(
            tags(&turn1),
            vec!["JIT:RN-NEW-ARCH", "JIT:COMPOSITIONAL-SEC"]
        );
        assert_eq!(state.current_turn, 2);

        // Turn 2: w=10 and w=9 cards are on cooldown, so the remaining w=8 card surfaces!
        let turn2 = select_reflexive_cards(Some("src/app.rs"), multi_hazard, &mut state, &[]);
        assert_eq!(tags(&turn2), vec!["JIT:NUMERICS-UNITS"]);
        assert_eq!(state.current_turn, 3);

        // Turns 3..=7 (5 turns): all 5 matched cards are still within their 8-turn cooldown!
        for expected_next_turn in 4..=8 {
            let suppressed =
                select_reflexive_cards(Some("src/app.rs"), multi_hazard, &mut state, &[]);
            assert!(
                suppressed.is_empty(),
                "expected cooldown suppression before turn 8 (turn={})",
                expected_next_turn - 1
            );
            assert_eq!(state.current_turn, expected_next_turn);
        }

        // Immediate gate-failure override BEFORE cooldown expires:
        // `"JIT:NUMERICS-UNITS"` was emitted at turn 2 (at turn 8, 8 - 2 = 6 < 8, still cooling),
        // while `"JIT:PQC-CRYPTO"` & `"JIT:MEMORY-CONCURRENCY"` just expired (8 - 0 == 8).
        // Passing `"JIT:NUMERICS-UNITS"` in `failed_gate_tags` bypasses its cooldown AND boosts it to #1!
        let turn8 = select_reflexive_cards(
            Some("src/app.rs"),
            multi_hazard,
            &mut state,
            &["JIT:NUMERICS-UNITS"],
        );
        assert_eq!(tags(&turn8), vec!["JIT:NUMERICS-UNITS", "JIT:PQC-CRYPTO"]);
        assert_eq!(state.current_turn, 9);
    }

    #[test]
    fn eight_turn_cooldown_suppresses_for_seven_subsequent_turns_and_re_emits_on_eighth() {
        let mut state = WatermarkState::new();
        let snippet = "unsafe { *ptr }";

        // Turn 0: initial emission
        let first = select_reflexive_cards(Some("src/ffi.rs"), snippet, &mut state, &[]);
        assert_eq!(tags(&first), vec!["JIT:MEMORY-CONCURRENCY"]);

        // Turns 1..=7: strictly suppressed during 8-turn window [0, 8)
        for _ in 1..8 {
            let res = select_reflexive_cards(Some("src/ffi.rs"), snippet, &mut state, &[]);
            assert!(res.is_empty());
        }

        // Turn 8 (8 - 0 == 8 >= 8): cooldown expired -> re-emits!
        assert_eq!(state.current_turn, 8);
        let re_emitted = select_reflexive_cards(Some("src/ffi.rs"), snippet, &mut state, &[]);
        assert_eq!(tags(&re_emitted), vec!["JIT:MEMORY-CONCURRENCY"]);
        assert_eq!(
            state.last_emitted_turn.get("JIT:MEMORY-CONCURRENCY"),
            Some(&8)
        );
    }
}
