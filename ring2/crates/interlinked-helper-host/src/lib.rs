//! Ring-2 out-of-process helper host (`effectcraft-helper-host` clean-room protocol).
//!
//! Isolates copyleft/third-party media, CAD, and native plugin engines behind a
//! prefixed JSON line protocol, bounded BLAKE3-verified exchange regions, and a
//! 3-crash automatic blocklist supervisor.

#![forbid(unsafe_code)]

pub mod protocol;
pub mod supervisor;

pub use protocol::{
    HELPER_LINE_PREFIX, HelperError, HelperKind, HelperLimits, HelperRequest, HelperResponse,
    decode_helper_response_line, decode_hex_32, encode_helper_request, encode_helper_response,
    encode_hex_32,
};
pub use supervisor::{
    CrashRecord, ExchangeRegion, HelperBlocklist, HelperSupervisor, MAX_CONSECUTIVE_CRASHES,
};

/// Returns the canonical crate identifier for the Ring-2 helper host crate.
#[must_use]
pub fn crate_id() -> &'static str {
    "interlinked-helper-host"
}

#[cfg(test)]
mod tests {
    use interlinked_crypto::blake3_hash;

    use super::*;

    #[test]
    fn crate_id_and_helper_kinds_expose_boundaries() {
        assert_eq!(crate_id(), "interlinked-helper-host");

        let kinds = [
            HelperKind::DwgAcadrustMpl2,
            HelperKind::AudioSymphoniaMpl2,
            HelperKind::CodecHwFfmpeg,
            HelperKind::OpenFxNative,
            HelperKind::AudioPluginClapVst3,
        ];
        for kind in kinds {
            assert_eq!(HelperKind::parse_str(kind.as_str()), Some(kind));
            assert!(!kind.license_boundary_note().is_empty());
        }
        assert_eq!(HelperKind::parse_str("unknown"), None);
    }

    #[test]
    fn prefix_filtering_ignores_stdout_chatter_and_parses_frames() {
        let limits = HelperLimits::default();

        assert_eq!(
            decode_helper_response_line(
                "ffmpeg version 7.1 Copyright (c) 2000-2024",
                limits.max_stdout_bytes
            ),
            Ok(None)
        );
        assert_eq!(
            decode_helper_response_line("", limits.max_stdout_bytes),
            Ok(None)
        );
        assert_eq!(
            decode_helper_response_line(
                "  @il-helper {\"seq\":1,\"ok\":true,\"detail\":\"\"}",
                limits.max_stdout_bytes
            ),
            Ok(None)
        );

        let digest = blake3_hash(b"decoded-frame-bytes");
        let resp = HelperResponse {
            seq: 42,
            ok: true,
            detail: "decoded 1920x1080".to_string(),
            exchange_bytes: 19,
            exchange_blake3: Some(digest),
        };
        let encoded = format!("{}\r\n", encode_helper_response(&resp));
        assert!(encoded.starts_with(HELPER_LINE_PREFIX));

        let decoded = decode_helper_response_line(&encoded, limits.max_stdout_bytes);
        assert_eq!(decoded, Ok(Some(resp)));
    }

    #[test]
    fn stdout_cap_rejects_oversized_lines_and_chatter() {
        let tiny_cap = 32;
        let chatter = "x".repeat(64);
        assert_eq!(
            decode_helper_response_line(&chatter, tiny_cap),
            Err(HelperError::StdoutLimitExceeded {
                actual: 64,
                max: tiny_cap
            })
        );

        let framed = encode_helper_response(&HelperResponse {
            seq: 1,
            ok: true,
            detail: "payload longer than thirty two bytes".to_string(),
            exchange_bytes: 0,
            exchange_blake3: None,
        });
        assert_eq!(
            decode_helper_response_line(&framed, tiny_cap),
            Err(HelperError::StdoutLimitExceeded {
                actual: framed.len(),
                max: tiny_cap
            })
        );
    }

    #[test]
    fn encode_request_produces_valid_prefixed_json() {
        let digest = blake3_hash(b"dwg-payload");
        let req = HelperRequest {
            seq: 7,
            kind: HelperKind::DwgAcadrustMpl2,
            op: "parse_entities".to_string(),
            exchange_id: Some("ex-01".to_string()),
            exchange_bytes: 11,
            exchange_blake3: Some(digest),
        };
        let line = encode_helper_request(&req);
        assert!(line.starts_with(HELPER_LINE_PREFIX));
        assert!(!line.contains('\n'));

        let payload = line.strip_prefix(HELPER_LINE_PREFIX);
        assert!(payload.is_some());
        if let Some(json_str) = payload {
            let parsed = interlinked_core::json::parse_json(json_str);
            assert!(parsed.is_ok());
            if let Ok(val) = parsed {
                assert_eq!(val.get("seq").and_then(|v| v.as_i64()), Some(7));
                assert_eq!(
                    val.get("kind").and_then(|v| v.as_str()),
                    Some("dwg-acadrust-mpl2")
                );
                assert_eq!(
                    val.get("op").and_then(|v| v.as_str()),
                    Some("parse_entities")
                );
                assert_eq!(
                    val.get("exchange_blake3").and_then(|v| v.as_str()),
                    Some(encode_hex_32(&digest).as_str())
                );
            }
        }
    }

    #[test]
    fn three_crash_automatic_blocklist_and_operator_reset() {
        let mut blocklist = HelperBlocklist::new();
        let helper = "openfx.glow.v1";

        assert!(!blocklist.is_blocklisted(helper));

        // Two crashes followed by a healthy run reset the streak.
        assert!(!blocklist.record_crash(
            helper,
            CrashRecord {
                exit_code: -11,
                reason: "SIGSEGV".to_string(),
            },
        ));
        assert!(!blocklist.record_crash(
            helper,
            CrashRecord {
                exit_code: -11,
                reason: "SIGSEGV".to_string(),
            },
        ));
        assert_eq!(blocklist.consecutive_crashes(helper), 2);
        blocklist.record_healthy_run(helper);
        assert_eq!(blocklist.consecutive_crashes(helper), 0);
        assert!(!blocklist.is_blocklisted(helper));

        // Three consecutive crashes trigger automatic blocklisting.
        for idx in 1..=MAX_CONSECUTIVE_CRASHES {
            let blocked = blocklist.record_crash(
                helper,
                CrashRecord {
                    exit_code: 139,
                    reason: format!("crash #{idx}"),
                },
            );
            assert_eq!(blocked, idx >= MAX_CONSECUTIVE_CRASHES);
        }
        assert!(blocklist.is_blocklisted(helper));
        assert_eq!(blocklist.crash_history(helper).len(), 5);

        // Healthy run alone does not override an active blocklist.
        blocklist.record_healthy_run(helper);
        assert!(blocklist.is_blocklisted(helper));

        // Explicit operator override clears the blocklist while preserving history.
        assert!(blocklist.reset_operator_override(helper));
        assert!(!blocklist.is_blocklisted(helper));
        assert_eq!(blocklist.consecutive_crashes(helper), 0);
        assert_eq!(blocklist.crash_history(helper).len(), 5);
        assert!(!blocklist.reset_operator_override(helper));
    }

    #[test]
    fn blake3_exchange_integrity_and_supervisor_validation() {
        let limits = HelperLimits {
            max_exchange_bytes: 64,
            ..HelperLimits::default()
        };

        // Oversized exchange payload is rejected.
        let oversized = ExchangeRegion::new_bounded("too-big", vec![0u8; 65], &limits);
        assert_eq!(
            oversized,
            Err(HelperError::ExchangeLimitExceeded {
                actual: 65,
                max: 64
            })
        );

        let mut supervisor = HelperSupervisor::new(limits);
        let payload = b"pcm-f32-frame-data".to_vec();
        let digest = match supervisor.register_exchange("audio-buf-1", payload.clone()) {
            Ok(d) => d,
            Err(err) => {
                assert_eq!(err.to_string(), "");
                return;
            }
        };

        let req = HelperRequest {
            seq: 10,
            kind: HelperKind::AudioSymphoniaMpl2,
            op: "decode_chunk".to_string(),
            exchange_id: Some("audio-buf-1".to_string()),
            exchange_bytes: payload.len(),
            exchange_blake3: Some(digest),
        };
        assert_eq!(supervisor.validate_request("symphonia-1", &req), Ok(()));

        // Tampering with exchange bytes fails BLAKE3 integrity verification.
        if let Some(region) = supervisor.get_exchange_mut("audio-buf-1") {
            region.bytes[0] ^= 0xff;
            assert!(matches!(
                region.verify_integrity(),
                Err(HelperError::ExchangeIntegrityMismatch { .. })
            ));
        }
        assert!(matches!(
            supervisor.validate_request("symphonia-1", &req),
            Err(HelperError::ExchangeIntegrityMismatch { .. })
        ));

        // Restore bytes and verify blocklist enforcement in supervisor.
        if let Some(region) = supervisor.get_exchange_mut("audio-buf-1") {
            region.bytes[0] ^= 0xff;
        }
        for _ in 0..MAX_CONSECUTIVE_CRASHES {
            supervisor.record_crash(
                "symphonia-1",
                CrashRecord {
                    exit_code: 1,
                    reason: "abort".to_string(),
                },
            );
        }
        assert_eq!(
            supervisor.validate_request("symphonia-1", &req),
            Err(HelperError::HelperBlocklisted {
                helper_id: "symphonia-1".to_string(),
                consecutive_crashes: MAX_CONSECUTIVE_CRASHES,
            })
        );

        // Operator override re-enables validation and response verification succeeds.
        assert!(supervisor.reset_operator_override("symphonia-1"));
        assert_eq!(supervisor.validate_request("symphonia-1", &req), Ok(()));

        let resp = HelperResponse {
            seq: 10,
            ok: true,
            detail: "ok".to_string(),
            exchange_bytes: payload.len(),
            exchange_blake3: Some(digest),
        };
        assert_eq!(supervisor.validate_response(&req, &resp), Ok(()));
    }

    #[test]
    fn malformed_frames_and_invalid_digests_are_rejected() {
        let cap = HelperLimits::default().max_stdout_bytes;

        assert!(matches!(
            decode_helper_response_line("@il-helper {not-json}", cap),
            Err(HelperError::MalformedJson(_))
        ));
        assert!(matches!(
            decode_helper_response_line("@il-helper [1,2,3]", cap),
            Err(HelperError::MalformedMessage(_))
        ));
        assert!(matches!(
            decode_helper_response_line(
                "@il-helper {\"seq\":-1,\"ok\":true,\"detail\":\"bad\"}",
                cap
            ),
            Err(HelperError::MalformedMessage(_))
        ));
        assert!(matches!(
            decode_helper_response_line(
                "@il-helper {\"seq\":1,\"ok\":true,\"detail\":\"bad\",\"exchange_blake3\":\"deadbeef\"}",
                cap
            ),
            Err(HelperError::InvalidHexDigest(_))
        ));
        assert!(matches!(
            decode_hex_32(&"z".repeat(64)),
            Err(HelperError::InvalidHexDigest(_))
        ));
    }

    #[test]
    fn supervisor_rejects_missing_exchange_and_mismatched_response_seq() {
        let supervisor = HelperSupervisor::default();
        let req = HelperRequest {
            seq: 99,
            kind: HelperKind::CodecHwFfmpeg,
            op: "transcode".to_string(),
            exchange_id: Some("missing-region".to_string()),
            exchange_bytes: 16,
            exchange_blake3: None,
        };
        assert_eq!(
            supervisor.validate_request("ffmpeg-1", &req),
            Err(HelperError::ExchangeMissing {
                id: "missing-region".to_string()
            })
        );

        let wrong_seq = HelperResponse {
            seq: 100,
            ok: true,
            detail: "wrong seq".to_string(),
            exchange_bytes: 0,
            exchange_blake3: None,
        };
        assert!(matches!(
            supervisor.validate_response(&req, &wrong_seq),
            Err(HelperError::MalformedMessage(_))
        ));
    }
}
