//! Ring-2 Local SLM Repo-Distiller Service (`SlmDistillerService`).
//!
//! Combines deterministic Ring-1 [`RepoKnowledgeGraph`] hybrid retrieval and
//! skill-distillation candidate detection with a bounded, circuit-broken
//! loopback [`LocalSlmClient`]. High-confidence local SLM responses settle at
//! zero frontier spend; timeouts, offline sidecars, low confidence, or an open
//! circuit breaker degrade non-blockingly to deterministic Ring-1 summaries.

use interlinked_cortex::cascade::DEFAULT_LOCAL_SLM_SETTLE_PERMILLE;
use interlinked_cortex::repo_learner::{RepoKnowledgeGraph, RetrievalHit};
use interlinked_cortex::token_budget::estimate_bpe_tokens;

use crate::client::LocalSlmClient;

/// Maximum number of top Ring-1 facts included in a local SLM distillation prompt.
pub const DEFAULT_MAX_PROMPT_FACTS: usize = 8;

/// Maximum UTF-8 byte length of a prompt sent to the local SLM sidecar.
pub const DEFAULT_MAX_PROMPT_BYTES: usize = 2_048;

const EMPTY_GRAPH_FALLBACK_SUMMARY: &str = "No active repository facts matched query.";

/// Provenance of a [`DistillationAnswer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistillationSource {
    LocalSlm,
    DeterministicGraphFallback,
}

/// Result of synthesizing a repository query via the local SLM or Ring-1 fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistillationAnswer {
    pub source: DistillationSource,
    pub summary: String,
    pub fact_ids: Vec<String>,
    pub candidate_clusters: Vec<String>,
    pub frontier_cost_nano_usd: u64,
    pub circuit_open: bool,
}

/// Repo-distiller service pairing Ring-1 graph retrieval with a loopback [`LocalSlmClient`].
#[derive(Debug, Clone)]
pub struct SlmDistillerService {
    client: LocalSlmClient,
}

impl SlmDistillerService {
    /// Creates a new [`SlmDistillerService`] backed by the provided [`LocalSlmClient`].
    #[must_use]
    pub fn new(client: LocalSlmClient) -> Self {
        Self { client }
    }

    /// Returns a shared reference to the underlying [`LocalSlmClient`].
    #[must_use]
    pub fn client(&self) -> &LocalSlmClient {
        &self.client
    }

    /// Returns a mutable reference to the underlying [`LocalSlmClient`].
    pub fn client_mut(&mut self) -> &mut LocalSlmClient {
        &mut self.client
    }

    /// Runs deterministic Ring-1 retrieval and skill-distillation discovery first,
    /// then attempts local SLM synthesis within the client's timeout and circuit breaker.
    ///
    /// - Settles with [`DistillationSource::LocalSlm`] and `frontier_cost_nano_usd = 0`
    ///   when the local SLM responds with `confidence_permille >= DEFAULT_LOCAL_SLM_SETTLE_PERMILLE`.
    /// - Degrades cleanly and non-blockingly to [`DistillationSource::DeterministicGraphFallback`]
    ///   with `frontier_cost_nano_usd = 0` whenever the local SLM is offline, times out,
    ///   returns low confidence, or the circuit breaker is open.
    #[must_use]
    pub fn synthesize_or_fallback(
        &mut self,
        query: &str,
        graph: &RepoKnowledgeGraph,
        max_tokens: usize,
        min_occurrences: u32,
        now_ms: u64,
    ) -> DistillationAnswer {
        let max_results = graph.active_count();
        let hits = graph.query_hybrid(query, max_results, max_tokens);
        let candidates = graph.suggest_skill_distillations(min_occurrences);

        let fact_ids: Vec<String> = hits.iter().map(|hit| hit.fact_id.clone()).collect();
        let candidate_clusters: Vec<String> = candidates
            .into_iter()
            .map(|candidate| candidate.distilled_rule)
            .collect();

        let prompt = build_bounded_prompt(query, &hits);
        match self.client.classify(&prompt, now_ms) {
            Ok(estimate) if estimate.confidence_permille >= DEFAULT_LOCAL_SLM_SETTLE_PERMILLE => {
                let summary = format_slm_summary(&estimate.label, &hits, max_tokens);
                DistillationAnswer {
                    source: DistillationSource::LocalSlm,
                    summary,
                    fact_ids,
                    candidate_clusters,
                    frontier_cost_nano_usd: 0,
                    circuit_open: false,
                }
            }
            Ok(_) | Err(_) => {
                let summary = build_deterministic_summary(&hits, max_tokens);
                let circuit_open = !self.client.breaker().allow_request(now_ms);
                DistillationAnswer {
                    source: DistillationSource::DeterministicGraphFallback,
                    summary,
                    fact_ids,
                    candidate_clusters,
                    frontier_cost_nano_usd: 0,
                    circuit_open,
                }
            }
        }
    }
}

fn build_bounded_prompt(query: &str, hits: &[RetrievalHit]) -> String {
    let mut prompt = String::new();
    let trimmed_query = query.trim();
    push_bounded(&mut prompt, "Query: ", DEFAULT_MAX_PROMPT_BYTES);
    push_bounded(&mut prompt, trimmed_query, DEFAULT_MAX_PROMPT_BYTES);

    if hits.is_empty() {
        return prompt;
    }

    push_bounded(&mut prompt, "\nFacts:", DEFAULT_MAX_PROMPT_BYTES);
    for hit in hits.iter().take(DEFAULT_MAX_PROMPT_FACTS) {
        let line = format!("\n- [{}] {}", hit.subject_path, hit.summary);
        if prompt.len().saturating_add(line.len()) > DEFAULT_MAX_PROMPT_BYTES {
            push_bounded(&mut prompt, &line, DEFAULT_MAX_PROMPT_BYTES);
            break;
        }
        prompt.push_str(&line);
    }
    prompt
}

fn format_slm_summary(label: &str, hits: &[RetrievalHit], max_tokens: usize) -> String {
    let clean_label = label.trim();
    if hits.is_empty() || max_tokens == 0 {
        return clean_label.to_string();
    }

    let mut out = clean_label.to_string();
    let mut appended_any = false;

    for hit in hits {
        let entry = format!("{}: {}", hit.subject_path, hit.summary);
        let sep = if appended_any { "; " } else { " | " };
        let candidate = format!("{out}{sep}{entry}");
        if estimate_bpe_tokens(&candidate) > max_tokens {
            break;
        }
        out = candidate;
        appended_any = true;
    }
    out
}

fn build_deterministic_summary(hits: &[RetrievalHit], max_tokens: usize) -> String {
    if max_tokens == 0 {
        return String::new();
    }
    if hits.is_empty() {
        return fit_text_to_token_budget(EMPTY_GRAPH_FALLBACK_SUMMARY, max_tokens);
    }

    let mut out = String::new();
    for hit in hits {
        let entry = format!("{}: {}", hit.subject_path, hit.summary);
        let candidate = if out.is_empty() {
            entry
        } else {
            format!("{out}; {entry}")
        };
        if estimate_bpe_tokens(&candidate) > max_tokens {
            if out.is_empty() {
                return fit_text_to_token_budget(&candidate, max_tokens);
            }
            break;
        }
        out = candidate;
    }
    out
}

fn fit_text_to_token_budget(text: &str, max_tokens: usize) -> String {
    if max_tokens == 0 {
        return String::new();
    }
    if estimate_bpe_tokens(text) <= max_tokens {
        return text.to_string();
    }

    let mut end = 0usize;
    for (idx, ch) in text.char_indices() {
        let next_end = idx + ch.len_utf8();
        if estimate_bpe_tokens(&text[..next_end]) > max_tokens {
            break;
        }
        end = next_end;
    }
    text[..end].trim_end().to_string()
}

fn push_bounded(buf: &mut String, segment: &str, max_bytes: usize) {
    let remaining = max_bytes.saturating_sub(buf.len());
    if remaining == 0 {
        return;
    }
    if segment.len() <= remaining {
        buf.push_str(segment);
        return;
    }
    let cut = utf8_prefix_len(segment, remaining);
    buf.push_str(&segment[..cut]);
}

fn utf8_prefix_len(text: &str, max_bytes: usize) -> usize {
    let mut end = 0usize;
    for (idx, ch) in text.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    end
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use interlinked_core::json::write_escaped_str;
    use interlinked_cortex::repo_learner::DistilledFactKind;

    use crate::circuit::{CircuitState, DEFAULT_FAILURE_THRESHOLD};
    use crate::client::LocalSlmConfig;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_graph() -> RepoKnowledgeGraph {
        let mut graph = RepoKnowledgeGraph::new();
        for epoch in 1..=3 {
            graph.ingest_fact(
                DistilledFactKind::BugRootCause,
                "crates/auth/src/jwt.rs",
                [0x11; 32],
                epoch,
                "Reject expired JWT tokens before claim parsing",
            );
        }
        graph.ingest_fact(
            DistilledFactKind::ArchitectureDecision,
            "crates/interlinked-cortex/src/repo_learner.rs",
            [0x22; 32],
            10,
            "Use 512-bit SimHash Hamming similarity for hybrid retrieval",
        );
        graph.ingest_fact(
            DistilledFactKind::HotFilePattern,
            "crates/auth/src/session.rs",
            [0x33; 32],
            11,
            "Rotate session revocation epochs on credential refresh",
        );
        graph
    }

    fn openai_chat_json(label: &str, confidence_permille: u16) -> String {
        let inner =
            format!("{{\"label\":\"{label}\",\"confidence_permille\":{confidence_permille}}}");
        let mut escaped_inner = String::new();
        write_escaped_str(&mut escaped_inner, &inner);
        format!("{{\"choices\":[{{\"message\":{{\"content\":{escaped_inner}}}}}]}}")
    }

    fn spawn_single_response_server(
        http_response: String,
    ) -> Result<(u16, thread::JoinHandle<()>), std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                let mut req_buf = [0u8; 4_096];
                let _ = stream.read(&mut req_buf);
                let _ = stream.write_all(http_response.as_bytes());
                let _ = stream.flush();
            }
        });
        Ok((port, handle))
    }

    fn loopback_config(port: u16, timeout_ms: u64) -> LocalSlmConfig {
        LocalSlmConfig {
            host: "127.0.0.1".to_string(),
            port,
            timeout_ms,
            ..LocalSlmConfig::default()
        }
    }

    #[test]
    fn high_confidence_local_slm_settles_at_zero_frontier_cost() -> TestResult {
        let body = openai_chat_json("auth_jwt_expiry_guard", 950);
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (port, handle) = spawn_single_response_server(http)?;

        let client = LocalSlmClient::new(loopback_config(port, 500))?;
        let mut service = SlmDistillerService::new(client);
        let graph = sample_graph();

        let answer = service.synthesize_or_fallback(
            "expired JWT token claim parsing",
            &graph,
            256,
            3,
            1_000,
        );
        let _ = handle.join();

        assert_eq!(answer.source, DistillationSource::LocalSlm);
        assert_eq!(answer.frontier_cost_nano_usd, 0);
        assert!(!answer.circuit_open);
        assert!(answer.summary.contains("auth_jwt_expiry_guard"));
        assert!(!answer.fact_ids.is_empty());
        assert_eq!(answer.candidate_clusters.len(), 1);
        assert!(answer.candidate_clusters[0].contains("crates/auth/src/jwt.rs"));
        assert_eq!(service.client().breaker().state(), CircuitState::Closed);
        assert_eq!(
            service.client_mut().config().port,
            port,
            "client_mut exposes underlying client"
        );
        Ok(())
    }

    #[test]
    fn low_confidence_local_slm_degrades_to_deterministic_graph_fallback() -> TestResult {
        let body = openai_chat_json("uncertain_auth_guess", 620);
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (port, handle) = spawn_single_response_server(http)?;

        let client = LocalSlmClient::new(loopback_config(port, 500))?;
        let mut service = SlmDistillerService::new(client);
        let graph = sample_graph();
        let max_tokens = 128;

        let answer = service.synthesize_or_fallback(
            "expired JWT token claim parsing",
            &graph,
            max_tokens,
            3,
            2_000,
        );
        let _ = handle.join();

        assert_eq!(
            answer.source,
            DistillationSource::DeterministicGraphFallback
        );
        assert_eq!(answer.frontier_cost_nano_usd, 0);
        assert!(!answer.circuit_open);
        assert!(!answer.summary.contains("uncertain_auth_guess"));
        assert!(answer.summary.contains("Reject expired JWT tokens"));
        assert!(estimate_bpe_tokens(&answer.summary) <= max_tokens);
        assert!(!answer.fact_ids.is_empty());
        assert_eq!(answer.candidate_clusters.len(), 1);
        Ok(())
    }

    #[test]
    fn stalled_loopback_server_trips_circuit_and_short_circuits_fast() -> TestResult {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();

        let stop = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let accepted_bg = Arc::clone(&accepted);

        let handle = thread::spawn(move || {
            let mut held: Vec<TcpStream> = Vec::new();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        accepted_bg.fetch_add(1, Ordering::AcqRel);
                        held.push(stream);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            drop(held);
        });

        let client = LocalSlmClient::new(loopback_config(port, 45))?;
        let mut service = SlmDistillerService::new(client);
        let graph = sample_graph();
        let max_tokens = 128;

        for attempt in 0..DEFAULT_FAILURE_THRESHOLD {
            let now_ms = 10_000 + u64::from(attempt) * 100;
            let answer = service.synthesize_or_fallback(
                "SimHash hybrid retrieval",
                &graph,
                max_tokens,
                3,
                now_ms,
            );
            assert_eq!(
                answer.source,
                DistillationSource::DeterministicGraphFallback
            );
            assert_eq!(answer.frontier_cost_nano_usd, 0);
            assert!(answer.summary.contains("512-bit SimHash"));
            assert!(estimate_bpe_tokens(&answer.summary) <= max_tokens);
            assert!(!answer.fact_ids.is_empty());
            assert_eq!(answer.candidate_clusters.len(), 1);
            let expected_open = attempt + 1 >= DEFAULT_FAILURE_THRESHOLD;
            assert_eq!(answer.circuit_open, expected_open);
        }

        assert_eq!(
            service.client().breaker().state(),
            CircuitState::Open {
                tripped_at_ms: 10_200
            }
        );

        let started = Instant::now();
        let fourth = service.synthesize_or_fallback(
            "SimHash hybrid retrieval",
            &graph,
            max_tokens,
            3,
            10_300,
        );
        let elapsed = started.elapsed();

        assert_eq!(
            fourth.source,
            DistillationSource::DeterministicGraphFallback
        );
        assert!(fourth.circuit_open);
        assert_eq!(fourth.frontier_cost_nano_usd, 0);
        assert!(fourth.summary.contains("512-bit SimHash"));
        assert!(
            elapsed < Duration::from_millis(5),
            "expected open-circuit fallback in <5ms, took {elapsed:?}"
        );
        assert_eq!(
            accepted.load(Ordering::Acquire),
            DEFAULT_FAILURE_THRESHOLD as usize
        );

        stop.store(true, Ordering::Release);
        let _ = handle.join();
        Ok(())
    }

    #[test]
    fn prompt_builder_and_fallback_respect_byte_utf8_and_token_bounds() {
        let mut graph = RepoKnowledgeGraph::new();
        for idx in 0..12u8 {
            let summary = format!("fact-{idx}-{}", "αβγδεζηθ".repeat(40));
            graph.ingest_fact(
                DistilledFactKind::ConversationLesson,
                &format!("crates/mod_{idx}/lib.rs"),
                [idx; 32],
                u64::from(idx),
                &summary,
            );
        }

        let hits = graph.query_hybrid("fact", graph.active_count(), 2_000);
        let prompt = build_bounded_prompt("check unicode boundary αβγ", &hits);
        assert!(prompt.len() <= DEFAULT_MAX_PROMPT_BYTES);

        let empty_summary = build_deterministic_summary(&[], 4);
        assert!(estimate_bpe_tokens(&empty_summary) <= 4);
        assert_eq!(build_deterministic_summary(&hits, 0), "");

        let tight = build_deterministic_summary(&hits, 25);
        assert!(estimate_bpe_tokens(&tight) <= 25);
    }
}
