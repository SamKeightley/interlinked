//! Ring-2 Local SLM Cortex Sidecar (`interlinked-brain`).
//!
//! Connects the confidence-gated 4-tier cascade (`interlinked-cortex`) to a
//! loopback-only local SLM HTTP/1.1 endpoint with bounded timeouts, bounded
//! response reads, and a fail-closed consecutive-failure circuit breaker.

#![forbid(unsafe_code)]

pub mod circuit;
pub mod client;
pub mod distiller_service;

pub use circuit::{CircuitBreaker, CircuitState, DEFAULT_COOLDOWN_MS, DEFAULT_FAILURE_THRESHOLD};
pub use client::{
    BrainError, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_SLM_TIMEOUT_MS, LocalSlmClient, LocalSlmConfig,
};
pub use distiller_service::{
    DEFAULT_MAX_PROMPT_BYTES, DEFAULT_MAX_PROMPT_FACTS, DistillationAnswer, DistillationSource,
    SlmDistillerService,
};

/// Returns the canonical crate identifier for the Ring-2 local SLM brain crate.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-brain"
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    use interlinked_core::json::write_escaped_str;
    use interlinked_cortex::cascade::{ModelTier, NanoUsd, TierEstimate};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn tier_est(tier: ModelTier, label: &str, conf: u16, cost_nano: u128) -> TierEstimate {
        TierEstimate {
            tier,
            label: label.to_string(),
            confidence_permille: conf,
            cost: NanoUsd(cost_nano),
        }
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

    fn loopback_config(port: u16) -> LocalSlmConfig {
        LocalSlmConfig {
            host: "127.0.0.1".to_string(),
            port,
            timeout_ms: 500,
            ..LocalSlmConfig::default()
        }
    }

    #[test]
    fn crate_id_defaults_and_error_display_are_well_formed() {
        assert_eq!(crate_id(), "interlinked-brain");

        let cfg = LocalSlmConfig::default();
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port, 11_434);
        assert_eq!(cfg.path, "/v1/chat/completions");
        assert_eq!(cfg.model, "qwen2.5-coder:3b");
        assert_eq!(cfg.timeout_ms, DEFAULT_SLM_TIMEOUT_MS);
        assert_eq!(cfg.max_response_bytes, DEFAULT_MAX_RESPONSE_BYTES);
        assert!(!cfg.allow_non_loopback);

        let breaker = CircuitBreaker::default();
        assert_eq!(breaker.failure_threshold(), DEFAULT_FAILURE_THRESHOLD);
        assert_eq!(breaker.cooldown_ms(), DEFAULT_COOLDOWN_MS);
        assert_eq!(breaker.state(), CircuitState::Closed);
        assert_eq!(breaker.consecutive_failures(), 0);

        assert!(
            BrainError::NonLoopbackHostForbidden("10.0.0.1".to_string())
                .to_string()
                .contains("10.0.0.1")
        );
        assert!(BrainError::CircuitOpen.to_string().contains("open"));
        assert!(
            BrainError::TimeoutOrIo("timed out".to_string())
                .to_string()
                .contains("timed out")
        );
        assert!(BrainError::HttpStatus(503).to_string().contains("503"));
        assert!(
            BrainError::ResponseTooLarge(99_999)
                .to_string()
                .contains("99999")
        );
        assert!(
            BrainError::MalformedResponse("bad json".to_string())
                .to_string()
                .contains("bad json")
        );
        assert!(
            BrainError::Cascade("missing fast".to_string())
                .to_string()
                .contains("missing fast")
        );
    }

    #[test]
    fn non_loopback_host_is_denied_by_default() {
        for forbidden in ["192.168.1.10", "10.0.0.5", "0.0.0.0", "example.com", ""] {
            let cfg = LocalSlmConfig {
                host: forbidden.to_string(),
                ..LocalSlmConfig::default()
            };
            assert_eq!(
                LocalSlmClient::new(cfg).err(),
                Some(BrainError::NonLoopbackHostForbidden(forbidden.to_string()))
            );
        }

        for allowed in [
            "127.0.0.1",
            "127.0.0.2",
            "localhost",
            "LOCALHOST",
            "::1",
            "[::1]",
        ] {
            let cfg = LocalSlmConfig {
                host: allowed.to_string(),
                ..LocalSlmConfig::default()
            };
            assert!(LocalSlmClient::new(cfg).is_ok());
        }

        let explicit_remote = LocalSlmConfig {
            host: "10.0.0.5".to_string(),
            allow_non_loopback: true,
            ..LocalSlmConfig::default()
        };
        assert!(LocalSlmClient::new(explicit_remote).is_ok());
    }

    #[test]
    fn circuit_breaker_trips_honors_cooldown_and_resets_on_success() {
        let mut breaker = CircuitBreaker::new(DEFAULT_FAILURE_THRESHOLD, 1_000);
        assert!(breaker.allow_request(100));

        breaker.record_failure(100);
        breaker.record_failure(200);
        assert_eq!(breaker.consecutive_failures(), 2);
        assert_eq!(breaker.state(), CircuitState::Closed);
        assert!(breaker.allow_request(250));

        breaker.record_failure(300);
        assert_eq!(breaker.consecutive_failures(), 3);
        assert_eq!(breaker.state(), CircuitState::Open { tripped_at_ms: 300 });
        assert!(!breaker.allow_request(300));
        assert!(!breaker.allow_request(1_299));
        assert!(breaker.allow_request(1_300));

        breaker.record_success();
        assert_eq!(breaker.consecutive_failures(), 0);
        assert_eq!(breaker.state(), CircuitState::Closed);
        assert!(breaker.allow_request(1_301));

        let clamped = CircuitBreaker::new(0, 500);
        assert_eq!(clamped.failure_threshold(), 1);
    }

    #[test]
    fn high_confidence_local_slm_settles_with_zero_frontier_cost() -> TestResult {
        let body = openai_chat_json("safe_refactor", 950);
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (port, handle) = spawn_single_response_server(http)?;

        let mut client = LocalSlmClient::new(loopback_config(port))?;
        let decision = client.classify_and_cascade(
            "rename local helper variable",
            1_000,
            Some(tier_est(ModelTier::FastFrontier, "risky", 990, 500)),
            None,
            None,
        )?;
        let _ = handle.join();

        assert_eq!(decision.final_label, "safe_refactor");
        assert_eq!(decision.settled_at, ModelTier::LocalSlm);
        assert_eq!(decision.total_cost, NanoUsd::ZERO);
        assert_eq!(decision.escalated_steps, 0);
        assert_eq!(client.breaker().state(), CircuitState::Closed);
        assert_eq!(client.breaker().consecutive_failures(), 0);
        Ok(())
    }

    #[test]
    fn low_confidence_local_slm_escalates_cleanly_to_fast_frontier() -> TestResult {
        let body = openai_chat_json("security_review", 600);
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (port, handle) = spawn_single_response_server(http)?;

        let mut client = LocalSlmClient::new(loopback_config(port))?;
        let decision = client.classify_and_cascade(
            "update token verifier boundary",
            2_000,
            Some(tier_est(
                ModelTier::FastFrontier,
                "security_review",
                910,
                420,
            )),
            Some(tier_est(ModelTier::MidFrontier, "other", 950, 2_000)),
            None,
        )?;
        let _ = handle.join();

        assert_eq!(decision.final_label, "security_review");
        assert_eq!(decision.settled_at, ModelTier::FastFrontier);
        assert_eq!(decision.total_cost, NanoUsd(420));
        assert_eq!(decision.escalated_steps, 1);
        Ok(())
    }

    #[test]
    fn stalled_loopback_server_trips_circuit_and_degrades_without_hanging() -> TestResult {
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

        let cfg = LocalSlmConfig {
            host: "127.0.0.1".to_string(),
            port,
            timeout_ms: 45,
            ..LocalSlmConfig::default()
        };
        let mut client = LocalSlmClient::new(cfg)?;

        for attempt in 0..DEFAULT_FAILURE_THRESHOLD {
            let now_ms = 10_000 + u64::from(attempt) * 100;
            let res = client.classify("stalled probe", now_ms);
            assert!(matches!(res, Err(BrainError::TimeoutOrIo(_))));
            assert_eq!(client.breaker().consecutive_failures(), attempt + 1);
        }
        assert_eq!(
            client.breaker().state(),
            CircuitState::Open {
                tripped_at_ms: 10_200
            }
        );

        // Immediately short-circuits without touching the stalled socket.
        let open_err = client.classify("should short circuit", 10_300);
        assert_eq!(open_err, Err(BrainError::CircuitOpen));

        // Degrades cleanly to FastFrontier in classify_and_cascade without hanging.
        let fast_decision = client.classify_and_cascade(
            "degrade to fast",
            10_400,
            Some(tier_est(ModelTier::FastFrontier, "fast_ok", 880, 650)),
            Some(tier_est(ModelTier::MidFrontier, "mid_ok", 920, 2_100)),
            None,
        )?;
        assert_eq!(fast_decision.final_label, "fast_ok");
        assert_eq!(fast_decision.settled_at, ModelTier::FastFrontier);
        assert_eq!(fast_decision.total_cost, NanoUsd(650));
        assert_eq!(fast_decision.escalated_steps, 1);

        // Degrades cleanly to MidFrontier and TopArbiter when earlier tiers are absent.
        let mid_decision = client.classify_and_cascade(
            "degrade to mid",
            10_500,
            None,
            Some(tier_est(ModelTier::MidFrontier, "mid_only", 920, 2_100)),
            None,
        )?;
        assert_eq!(mid_decision.final_label, "mid_only");
        assert_eq!(mid_decision.settled_at, ModelTier::MidFrontier);
        assert_eq!(mid_decision.escalated_steps, 2);

        let arbiter_decision = client.classify_and_cascade(
            "degrade to arbiter",
            10_600,
            None,
            None,
            Some(tier_est(ModelTier::TopArbiter, "arbiter_only", 990, 9_500)),
        )?;
        assert_eq!(arbiter_decision.final_label, "arbiter_only");
        assert_eq!(arbiter_decision.settled_at, ModelTier::TopArbiter);
        assert_eq!(arbiter_decision.escalated_steps, 3);

        // Errors cleanly when no fallback estimate is provided.
        let no_fallback = client.classify_and_cascade("no fallback", 10_700, None, None, None);
        assert!(matches!(no_fallback, Err(BrainError::Cascade(_))));

        assert_eq!(
            accepted.load(Ordering::Acquire),
            DEFAULT_FAILURE_THRESHOLD as usize
        );

        stop.store(true, Ordering::Release);
        let _ = handle.join();
        Ok(())
    }

    #[test]
    fn rejects_http_errors_oversized_and_malformed_payloads() -> TestResult {
        // Non-2xx HTTP status
        let (port_err, handle_err) = spawn_single_response_server(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy".to_string(),
        )?;
        let mut client_err = LocalSlmClient::new(loopback_config(port_err))?;
        assert_eq!(
            client_err.classify("ping", 1),
            Err(BrainError::HttpStatus(503))
        );
        let _ = handle_err.join();

        // Oversized response rejected
        let big_body = "a".repeat(256);
        let (port_big, handle_big) = spawn_single_response_server(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{big_body}",
            big_body.len()
        ))?;
        let mut cfg_big = loopback_config(port_big);
        cfg_big.max_response_bytes = 64;
        let mut client_big = LocalSlmClient::new(cfg_big)?;
        assert!(matches!(
            client_big.classify("ping", 1),
            Err(BrainError::ResponseTooLarge(_))
        ));
        let _ = handle_big.join();

        // Out-of-range confidence_permille rejected
        let bad_body = openai_chat_json("ok", 1_500);
        let (port_bad, handle_bad) = spawn_single_response_server(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{bad_body}",
            bad_body.len()
        ))?;
        let mut client_bad = LocalSlmClient::new(loopback_config(port_bad))?;
        assert!(matches!(
            client_bad.classify("ping", 1),
            Err(BrainError::MalformedResponse(_))
        ));
        let _ = handle_bad.join();

        // Chunked transfer encoding parses cleanly
        let chunked_body = openai_chat_json("chunked_ok", 940);
        let (port_chunk, handle_chunk) = spawn_single_response_server(format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{chunked_body}\r\n0\r\n\r\n",
            chunked_body.len()
        ))?;
        let mut client_chunk = LocalSlmClient::new(loopback_config(port_chunk))?;
        let est = client_chunk.classify("chunked test", 1)?;
        let _ = handle_chunk.join();
        assert_eq!(est.tier, ModelTier::LocalSlm);
        assert_eq!(est.label, "chunked_ok");
        assert_eq!(est.confidence_permille, 940);
        assert_eq!(est.cost, NanoUsd::ZERO);
        Ok(())
    }
}
