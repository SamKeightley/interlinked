//! Deterministic zero-dependency conservative subword BPE token estimator
//! and 5-tier context-disclosure budget enforcement (`SPECIFICATION.md` Section 2.1).

use std::fmt;

/// Maximum ambient token budget for root `AGENTS.md` (`Tier 0`).
pub const AGENTS_MAX_TOKENS: usize = 750;
/// Strict line ceiling (`< 100`, so `<= 99` lines) for root `AGENTS.md` (`Tier 0`).
pub const AGENTS_MAX_LINES: usize = 99;
/// Maximum characters per trigger line in `.agents/INDEX.md` (`Tier 1`).
pub const INDEX_LINE_MAX_CHARS: usize = 110;
/// Maximum BPE-estimated tokens per reflexive `PreToolUse` JIT micro-card (`Tier 2`).
pub const JIT_CARD_MAX_TOKENS: usize = 45;
/// Maximum lines per `SKILL.md` deep basis pack (`Tier 3`).
pub const SKILL_MAX_LINES: usize = 120;
/// Maximum BPE-estimated tokens per `SKILL.md` deep basis pack (`Tier 3`).
pub const SKILL_MAX_TOKENS: usize = 600;
/// Maximum BPE-estimated tokens per `SpaceAgent` two-pass `WorkSpec`.
pub const WORKSPEC_MAX_TOKENS: usize = 150;

/// Context disclosure tier checked by [`token_budget`](self).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DisclosureTier {
    AgentsHub,
    IndexDirectory,
    JitMicroCard,
    SkillPack,
    WorkSpec,
}

impl DisclosureTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentsHub => "agents-hub",
            Self::IndexDirectory => "index-directory",
            Self::JitMicroCard => "jit-micro-card",
            Self::SkillPack => "skill-pack",
            Self::WorkSpec => "workspec",
        }
    }
}

/// Structured violation emitted when an artifact exceeds its tier budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetViolation {
    pub tier: DisclosureTier,
    pub measured_tokens: usize,
    pub max_tokens: Option<usize>,
    pub measured_lines_or_chars: usize,
    pub max_lines_or_chars: Option<usize>,
    pub message: String,
}

impl fmt::Display for BudgetViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.tier.as_str(), self.message)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LexicalClass {
    None,
    AlphaLower,
    AlphaUpper,
    Digit,
}

/// Counts lexical subword transitions across `camelCase`, `snake_case`, digit runs,
/// individual ASCII punctuation/operators, and non-ASCII UTF-8 codepoints.
#[must_use]
pub fn subword_transitions(s: &str) -> usize {
    let mut transitions = 0usize;
    let mut prev = LexicalClass::None;

    for ch in s.chars() {
        if ch.is_ascii_whitespace() {
            prev = LexicalClass::None;
        } else if ch.is_ascii_lowercase() {
            if !matches!(prev, LexicalClass::AlphaLower | LexicalClass::AlphaUpper) {
                transitions += 1;
            }
            prev = LexicalClass::AlphaLower;
        } else if ch.is_ascii_uppercase() {
            if prev != LexicalClass::AlphaUpper {
                transitions += 1;
            }
            prev = LexicalClass::AlphaUpper;
        } else if ch.is_ascii_digit() {
            if prev != LexicalClass::Digit {
                transitions += 1;
            }
            prev = LexicalClass::Digit;
        } else {
            transitions += 1;
            prev = LexicalClass::None;
        }
    }
    transitions
}

/// Estimates BPE token count conservatively without external tokenizer crates:
/// `T_hat(s) = max(SubwordTransitions(s), ceil(UTF8Bytes(s) / 3.5))`.
#[must_use]
pub fn estimate_bpe_tokens(s: &str) -> usize {
    if s.is_empty() {
        return 0;
    }
    let transitions = subword_transitions(s);
    let byte_bound = s.len().saturating_mul(2).div_ceil(7);
    transitions.max(byte_bound)
}

/// Counts LF-normalized lines in `s`.
#[must_use]
pub fn count_logical_lines(s: &str) -> usize {
    if s.is_empty() {
        return 0;
    }
    s.lines().count()
}

/// Verifies Tier-0 `AGENTS.md` budget (`< 100` lines and `<= 750` estimated tokens).
pub fn check_agents_budget(content: &str) -> Result<usize, BudgetViolation> {
    let tokens = estimate_bpe_tokens(content);
    let lines = count_logical_lines(content);
    if lines > AGENTS_MAX_LINES {
        return Err(BudgetViolation {
            tier: DisclosureTier::AgentsHub,
            measured_tokens: tokens,
            max_tokens: Some(AGENTS_MAX_TOKENS),
            measured_lines_or_chars: lines,
            max_lines_or_chars: Some(AGENTS_MAX_LINES),
            message: format!(
                "AGENTS.md has {lines} lines (must be < 100, i.e. <= {AGENTS_MAX_LINES})"
            ),
        });
    }
    if tokens > AGENTS_MAX_TOKENS {
        return Err(BudgetViolation {
            tier: DisclosureTier::AgentsHub,
            measured_tokens: tokens,
            max_tokens: Some(AGENTS_MAX_TOKENS),
            measured_lines_or_chars: lines,
            max_lines_or_chars: Some(AGENTS_MAX_LINES),
            message: format!(
                "AGENTS.md estimated at {tokens} tokens (exceeds {AGENTS_MAX_TOKENS})"
            ),
        });
    }
    Ok(tokens)
}

/// Verifies Tier-1 `.agents/INDEX.md` line-length budget (`<= 110` chars per bullet entry).
pub fn check_index_budget(content: &str) -> Result<usize, Vec<BudgetViolation>> {
    let mut violations = Vec::new();
    let mut checked = 0usize;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with("- ") {
            continue;
        }
        checked += 1;
        let char_count = trimmed.chars().count();
        if char_count > INDEX_LINE_MAX_CHARS {
            violations.push(BudgetViolation {
                tier: DisclosureTier::IndexDirectory,
                measured_tokens: estimate_bpe_tokens(trimmed),
                max_tokens: None,
                measured_lines_or_chars: char_count,
                max_lines_or_chars: Some(INDEX_LINE_MAX_CHARS),
                message: format!(
                    "INDEX.md line {} has {char_count} chars (exceeds {INDEX_LINE_MAX_CHARS})",
                    idx + 1
                ),
            });
        }
    }

    if violations.is_empty() {
        Ok(checked)
    } else {
        Err(violations)
    }
}

/// Verifies Tier-2 `PreToolUse` JIT micro-card budget (`<= 45` estimated tokens).
pub fn check_jit_card_budget(card_text: &str) -> Result<usize, BudgetViolation> {
    let tokens = estimate_bpe_tokens(card_text);
    if tokens > JIT_CARD_MAX_TOKENS {
        return Err(BudgetViolation {
            tier: DisclosureTier::JitMicroCard,
            measured_tokens: tokens,
            max_tokens: Some(JIT_CARD_MAX_TOKENS),
            measured_lines_or_chars: count_logical_lines(card_text),
            max_lines_or_chars: Some(3),
            message: format!(
                "JIT micro-card estimated at {tokens} tokens (exceeds {JIT_CARD_MAX_TOKENS})"
            ),
        });
    }
    Ok(tokens)
}

/// Verifies Tier-3 `SKILL.md` budget (`<= 120` lines and `<= 600` estimated tokens).
pub fn check_skill_budget(content: &str) -> Result<usize, BudgetViolation> {
    let tokens = estimate_bpe_tokens(content);
    let lines = count_logical_lines(content);
    if lines > SKILL_MAX_LINES {
        return Err(BudgetViolation {
            tier: DisclosureTier::SkillPack,
            measured_tokens: tokens,
            max_tokens: Some(SKILL_MAX_TOKENS),
            measured_lines_or_chars: lines,
            max_lines_or_chars: Some(SKILL_MAX_LINES),
            message: format!("SKILL.md has {lines} lines (exceeds {SKILL_MAX_LINES})"),
        });
    }
    if tokens > SKILL_MAX_TOKENS {
        return Err(BudgetViolation {
            tier: DisclosureTier::SkillPack,
            measured_tokens: tokens,
            max_tokens: Some(SKILL_MAX_TOKENS),
            measured_lines_or_chars: lines,
            max_lines_or_chars: Some(SKILL_MAX_LINES),
            message: format!("SKILL.md estimated at {tokens} tokens (exceeds {SKILL_MAX_TOKENS})"),
        });
    }
    Ok(tokens)
}

/// Verifies `SpaceAgent` two-pass `WorkSpec` budget (`<= 150` estimated tokens).
pub fn check_workspec_budget(content: &str) -> Result<usize, BudgetViolation> {
    let tokens = estimate_bpe_tokens(content);
    if tokens > WORKSPEC_MAX_TOKENS {
        return Err(BudgetViolation {
            tier: DisclosureTier::WorkSpec,
            measured_tokens: tokens,
            max_tokens: Some(WORKSPEC_MAX_TOKENS),
            measured_lines_or_chars: count_logical_lines(content),
            max_lines_or_chars: None,
            message: format!(
                "WorkSpec estimated at {tokens} tokens (exceeds {WORKSPEC_MAX_TOKENS})"
            ),
        });
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimate_bpe_tokens_matches_subword_and_byte_ceil_formula() {
        assert_eq!(estimate_bpe_tokens(""), 0);
        // Formula equivalence: (len * 2 + 6) / 7 == (len * 2).div_ceil(7) for all len >= 1
        for len in 1..=250usize {
            let sample = "a".repeat(len);
            let expected_byte_ceil = (len * 2).div_ceil(7);
            assert_eq!(estimate_bpe_tokens(&sample), expected_byte_ceil.max(1));
        }

        // camelCase, snake_case, digits, and operators split into distinct transitions
        let code = "camelCaseVar + snake_case_42 == 0x1900";
        let est = estimate_bpe_tokens(code);
        assert!(est >= 12, "expected >= 12 transitions, got {est}");

        // Multi-byte UTF-8 emojis and CJK count conservatively
        let utf8 = "🚀✨漢字テスト";
        assert!(estimate_bpe_tokens(utf8) >= 7);
    }

    #[test]
    fn tier_budget_checkers_accept_compliant_and_reject_bloated_artifacts() {
        let lean_agents =
            "# Project\n\n- Run `cargo test`.\n- Enforce `#![forbid(unsafe_code)]`.\n";
        assert!(check_agents_budget(lean_agents).is_ok());

        let tall_agents = "line\n".repeat(100);
        let err = check_agents_budget(&tall_agents).unwrap_err();
        assert_eq!(err.tier, DisclosureTier::AgentsHub);
        assert!(err.to_string().contains("agents-hub"));

        let bloated_agents = "word1 word2 word3 word4 word5 word6 word7 word8\n".repeat(96);
        assert!(check_agents_budget(&bloated_agents).is_err());

        let good_index = "# Index\n- `rust`: Deterministic Clippy, Miri, and panic-free gates.\n";
        assert_eq!(check_index_budget(good_index).unwrap(), 1);

        let bad_index = format!("- {}\n", "x".repeat(115));
        assert_eq!(check_index_budget(&bad_index).unwrap_err().len(), 1);

        for card in &interlinked_jit::SEMANTIC_HAZARD_CARDS {
            let rendered = format!("[{}]\n{}", card.tag, card.payload.join("\n"));
            assert!(
                check_jit_card_budget(&rendered).is_ok(),
                "built-in JIT card {} exceeded 45 tokens",
                card.tag
            );
        }
        assert!(check_jit_card_budget(&"tok ".repeat(60)).is_err());

        let good_skill = "---\nname: demo\n---\n# Demo\n1. Check invariants.\n";
        assert!(check_skill_budget(good_skill).is_ok());
        assert!(check_skill_budget(&"line\n".repeat(121)).is_err());
        assert!(check_skill_budget(&"a b c d e f g\n".repeat(100)).is_err());

        assert!(
            check_workspec_budget("Goal: implement cortex.\nLease: crates/interlinked-cortex/**")
                .is_ok()
        );
        assert!(check_workspec_budget(&"step ".repeat(160)).is_err());
    }
}
