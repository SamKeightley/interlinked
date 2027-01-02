//! Secret-redacted conversation turn and git commit distillation helpers for
//! [`crate::repo_learner::RepoKnowledgeGraph`].

use std::collections::BTreeSet;

use interlinked_core::secrets::scan_secrets;
use interlinked_crypto::blake3_hash;

use crate::repo_learner::{
    DistilledFactKind, RepoKnowledgeGraph, clip_chars, normalize_subject_path, sanitize_single_line,
};
use crate::skill_provisioner::{ProvisionedContext, SkillProvisioner};

/// Single git commit record supplied to [`RepoKnowledgeGraph::ingest_git_log_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCommitInput {
    pub subject: String,
    pub changed_paths: Vec<String>,
    pub summary: String,
}

impl RepoKnowledgeGraph {
    /// Ingests a batch of git commits using monotonic epochs `epoch_base + idx`,
    /// redacting secrets and returning the total fact IDs recorded or reinforced.
    pub fn ingest_git_log_batch(&mut self, epoch_base: u64, commits: &[GitCommitInput]) -> usize {
        let mut total_recorded = 0usize;
        for (idx, commit) in commits.iter().enumerate() {
            let offset = u64::try_from(idx).unwrap_or(u64::MAX);
            let epoch = epoch_base.saturating_add(offset);
            let ids = self.ingest_commit_lesson(
                epoch,
                &commit.subject,
                &commit.changed_paths,
                &commit.summary,
            );
            total_recorded = total_recorded.saturating_add(ids.len());
        }
        total_recorded
    }

    /// Augments a cloned [`SkillProvisioner`] with condensed skills distilled from this graph
    /// (`min_occurrences = 2`, `max_skill_tokens = 350`) and delegates to
    /// [`SkillProvisioner::provision_for_task`].
    #[must_use]
    pub fn provision_with_skills(
        &self,
        query: &str,
        touched_paths: &[String],
        provisioner: &SkillProvisioner,
        max_tokens: usize,
        max_skills: usize,
    ) -> ProvisionedContext {
        let condensed = self.distill_condensed_skills(2, 350);
        let augmented = provisioner.clone().with_condensed_skills(condensed);
        augmented.provision_for_task(query, touched_paths, Some(self), max_tokens, max_skills)
    }
}

const MAX_CONVERSATION_FACTS: usize = 6;
const MAX_COMMIT_PATHS: usize = 4;
const MAX_DISTILLED_LINE_CHARS: usize = 200;
const REDACTED_SECRET_MARKER: &str = "[REDACTED_SECRET]";

const PEM_BEGIN_PREFIX: &str = "-----BEGIN ";
const PEM_DASH_SUFFIX: &str = "-----";
const PEM_KEY_LABELS: &[&str] = &[
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "DSA PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
];
const AGE_PREFIX_PART_A: &str = "AGE-SECRET-";
const AGE_PREFIX_PART_B: &str = "KEY-1";

pub(super) fn ingest_conversation_turn_impl(
    graph: &mut RepoKnowledgeGraph,
    epoch: u64,
    subject_path: &str,
    merkle_hash: [u8; 32],
    transcript: &str,
) -> Vec<String> {
    let redacted = redact_secrets(transcript);
    let norm_path = {
        let candidate = normalize_subject_path(subject_path);
        if candidate.is_empty() {
            "conversation".to_string()
        } else {
            candidate
        }
    };

    let mut fact_ids = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for raw_line in redacted.lines() {
        if fact_ids.len() >= MAX_CONVERSATION_FACTS {
            break;
        }
        let cleaned = clean_transcript_line(raw_line);
        if cleaned.is_empty() {
            continue;
        }
        if let Some(kind) = classify_conversation_cue(&cleaned) {
            let bounded = clip_chars(&cleaned, MAX_DISTILLED_LINE_CHARS);
            let id = graph.ingest_fact(kind, &norm_path, merkle_hash, epoch, &bounded);
            if seen_ids.insert(id.clone()) {
                fact_ids.push(id);
            }
        }
    }

    if fact_ids.is_empty() {
        let fallback = sanitize_single_line(&redacted);
        if !fallback.is_empty() {
            let bounded = clip_chars(&fallback, MAX_DISTILLED_LINE_CHARS);
            let id = graph.ingest_fact(
                DistilledFactKind::ConversationLesson,
                &norm_path,
                merkle_hash,
                epoch,
                &bounded,
            );
            fact_ids.push(id);
        }
    }

    fact_ids
}

pub(super) fn ingest_commit_lesson_impl(
    graph: &mut RepoKnowledgeGraph,
    epoch: u64,
    commit_subject: &str,
    changed_paths: &[String],
    summary: &str,
) -> Vec<String> {
    let clean_subject = sanitize_single_line(&redact_secrets(commit_subject));
    let clean_summary = sanitize_single_line(&redact_secrets(summary));
    let combined = match (clean_subject.is_empty(), clean_summary.is_empty()) {
        (false, false) => format!("{clean_subject} — {clean_summary}"),
        (false, true) => clean_subject.clone(),
        (true, false) => clean_summary.clone(),
        (true, true) => return Vec::new(),
    };
    let bounded = clip_chars(&combined, MAX_DISTILLED_LINE_CHARS);
    let kind = classify_commit_kind(&clean_subject, &clean_summary);

    let mut primary_paths = Vec::new();
    let mut seen_paths = BTreeSet::new();
    for raw_path in changed_paths {
        let norm = normalize_subject_path(raw_path);
        if !norm.is_empty() && seen_paths.insert(norm.clone()) {
            primary_paths.push(norm);
            if primary_paths.len() >= MAX_COMMIT_PATHS {
                break;
            }
        }
    }
    if primary_paths.is_empty() {
        primary_paths.push("repo".to_string());
    }

    let mut fact_ids = Vec::with_capacity(primary_paths.len());
    for path in &primary_paths {
        let hash_input = format!("commit:{epoch}:{path}:{bounded}");
        let merkle_hash = blake3_hash(hash_input.as_bytes());
        let id = graph.ingest_fact(kind, path, merkle_hash, epoch, &bounded);
        fact_ids.push(id);
    }
    fact_ids
}

fn redact_secrets(text: &str) -> String {
    if scan_secrets(text).is_empty() {
        return text.to_string();
    }
    let lines: Vec<String> = text.lines().map(redact_secrets_in_line).collect();
    lines.join("\n")
}

fn redact_secrets_in_line(line: &str) -> String {
    if scan_secrets(line).is_empty() {
        return line.to_string();
    }
    let mut out = redact_pem_and_age_spans(line);
    out = redact_aws_akia_spans(&out);
    out = redact_prefixed_token_spans(&out, "ghp_", 20, |b| b.is_ascii_alphanumeric());
    out = redact_prefixed_token_spans(&out, "github_pat_", 20, |b| {
        b.is_ascii_alphanumeric() || b == b'_'
    });
    out = redact_prefixed_token_spans(&out, "sk-proj-", 16, is_secret_key_byte);
    out = redact_prefixed_token_spans(&out, "sk-ant-", 16, is_secret_key_byte);
    out = redact_slack_token_spans(&out);

    if !scan_secrets(&out).is_empty() {
        return REDACTED_SECRET_MARKER.to_string();
    }
    out
}

fn redact_pem_and_age_spans(line: &str) -> String {
    let mut out = line.to_string();
    for &label in PEM_KEY_LABELS {
        let header = format!("{PEM_BEGIN_PREFIX}{label}{PEM_DASH_SUFFIX}");
        if out.contains(&header) {
            out = out.replace(&header, REDACTED_SECRET_MARKER);
        }
    }
    let age_prefix = format!("{AGE_PREFIX_PART_A}{AGE_PREFIX_PART_B}");
    redact_prefixed_token_spans(&out, &age_prefix, 0, |b| b.is_ascii_alphanumeric())
}

fn redact_aws_akia_spans(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;

    while let Some(rel) = line.get(cursor..).and_then(|s| s.find("AKIA")) {
        let start = cursor + rel;
        let end = start + 20;
        let prev_ok = start == 0 || !is_word_secret_byte(bytes[start - 1]);
        let next_ok = bytes.get(end).is_none_or(|&b| !is_word_secret_byte(b));
        if prev_ok
            && next_ok
            && let Some(candidate) = line.get(start..end)
            && candidate[4..]
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && !scan_secrets(candidate).is_empty()
        {
            out.push_str(&line[cursor..start]);
            out.push_str(REDACTED_SECRET_MARKER);
            cursor = end;
        } else {
            out.push_str(&line[cursor..start + 4]);
            cursor = start + 4;
        }
    }
    out.push_str(&line[cursor..]);
    out
}

fn redact_prefixed_token_spans<F: Fn(u8) -> bool>(
    line: &str,
    prefix: &str,
    min_tail: usize,
    valid_tail: F,
) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;

    while let Some(rel) = line.get(cursor..).and_then(|s| s.find(prefix)) {
        let start = cursor + rel;
        let prev_ok = start == 0 || !is_secret_key_byte(bytes[start - 1]);
        let tail_start = start + prefix.len();
        let tail_len = bytes
            .get(tail_start..)
            .map(|s| s.iter().take_while(|&&b| valid_tail(b)).count())
            .unwrap_or(0);
        if prev_ok && tail_len >= min_tail {
            out.push_str(&line[cursor..start]);
            out.push_str(REDACTED_SECRET_MARKER);
            cursor = tail_start + tail_len;
        } else {
            out.push_str(&line[cursor..tail_start]);
            cursor = tail_start;
        }
    }
    out.push_str(&line[cursor..]);
    out
}

fn redact_slack_token_spans(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;

    while let Some(rel) = line.get(cursor..).and_then(|s| s.find("xox")) {
        let start = cursor + rel;
        let prev_ok = start == 0 || !is_secret_key_byte(bytes[start - 1]);
        let kind_ok = matches!(
            bytes.get(start + 3).copied(),
            Some(b'b' | b'a' | b'p' | b'r' | b's')
        );
        let dash_ok = bytes.get(start + 4).copied() == Some(b'-');
        let tail_start = start + 5;
        let tail_len = if kind_ok && dash_ok {
            bytes
                .get(tail_start..)
                .map(|s| {
                    s.iter()
                        .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'-')
                        .count()
                })
                .unwrap_or(0)
        } else {
            0
        };
        if prev_ok && kind_ok && dash_ok && tail_len >= 16 {
            out.push_str(&line[cursor..start]);
            out.push_str(REDACTED_SECRET_MARKER);
            cursor = tail_start + tail_len;
        } else {
            out.push_str(&line[cursor..start + 3]);
            cursor = start + 3;
        }
    }
    out.push_str(&line[cursor..]);
    out
}

fn is_word_secret_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_secret_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn clean_transcript_line(line: &str) -> String {
    let trimmed = line.trim().trim_start_matches(['-', '*', '>', '#']).trim();
    sanitize_single_line(trimmed)
}

fn classify_conversation_cue(line: &str) -> Option<DistilledFactKind> {
    let lower = line.to_ascii_lowercase();
    const BUG_CUES: &[&str] = &[
        "root cause",
        "root-cause",
        "bug:",
        "bug ",
        "fix:",
        "fixed ",
        "regression",
        "deadlock",
        "race condition",
        "failed because",
        "failure:",
        "crash",
        "panic",
        "leak",
    ];
    if BUG_CUES.iter().any(|cue| lower.contains(cue)) {
        return Some(DistilledFactKind::BugRootCause);
    }

    const ARCH_CUES: &[&str] = &[
        "decision:",
        "decided ",
        "architecture",
        "adr:",
        "invariant",
        "design:",
        "tradeoff",
        "trade-off",
        "contract:",
        "protocol:",
    ];
    if ARCH_CUES.iter().any(|cue| lower.contains(cue)) {
        return Some(DistilledFactKind::ArchitectureDecision);
    }

    const LESSON_CUES: &[&str] = &[
        "lesson:",
        "rule:",
        "takeaway",
        "always ",
        "never ",
        "avoid ",
        "must ",
        "gotcha",
        "caveat",
        "remember ",
        "warning:",
    ];
    if LESSON_CUES.iter().any(|cue| lower.contains(cue)) {
        return Some(DistilledFactKind::ConversationLesson);
    }

    None
}

fn classify_commit_kind(subject: &str, summary: &str) -> DistilledFactKind {
    let sub_low = subject.to_ascii_lowercase();
    let sum_low = summary.to_ascii_lowercase();
    if is_fix_or_revert_commit(&sub_low) {
        return DistilledFactKind::BugRootCause;
    }
    if sub_low.starts_with("refactor") || sub_low.starts_with("perf") {
        if sub_low.contains("arch")
            || sum_low.contains("architecture")
            || sum_low.contains("decision")
        {
            return DistilledFactKind::ArchitectureDecision;
        }
        return DistilledFactKind::HotFilePattern;
    }
    DistilledFactKind::ArchitectureDecision
}

fn is_fix_or_revert_commit(subject_lower: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "fix:", "fix(", "bug:", "bug(", "hotfix:", "hotfix(", "revert:", "revert ",
    ];
    if PREFIXES.iter().any(|p| subject_lower.starts_with(p)) {
        return true;
    }
    ["bug", "revert", "regression", "hotfix"]
        .iter()
        .any(|kw| subject_lower.contains(kw))
}
