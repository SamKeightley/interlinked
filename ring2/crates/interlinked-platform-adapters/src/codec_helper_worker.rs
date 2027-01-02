//! Out-of-process codec & document helper worker dispatch with BLAKE3 exchange
//! integrity verification and automatic 3-crash blocklist quarantine.

use interlinked_crypto::{blake3_hash, ct_eq};
use interlinked_helper_host::{
    HelperError, HelperKind, HelperRequest, HelperResponse, HelperSupervisor, encode_hex_32,
};

use crate::AdapterError;
use crate::live_worker_exec::run_real_helper_probe;

/// Isolated out-of-process codec and document worker profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodecHelperKind {
    /// InDesign / layout document preview worker across an OS process boundary.
    InddPreview,
    /// PDF OCR / external media codec extraction worker.
    PdfOcr,
    /// Raw PCM / compressed audio demux and decode worker.
    RawAudioDecode,
}

impl CodecHelperKind {
    /// Maps this codec worker profile to its canonical [`HelperKind`] license/ABI boundary.
    #[must_use]
    pub const fn helper_kind(self) -> HelperKind {
        match self {
            Self::InddPreview => HelperKind::DwgAcadrustMpl2,
            Self::PdfOcr => HelperKind::CodecHwFfmpeg,
            Self::RawAudioDecode => HelperKind::AudioSymphoniaMpl2,
        }
    }

    /// Returns the stable supervisor helper identifier for this worker profile.
    #[must_use]
    pub const fn helper_id(self) -> &'static str {
        match self {
            Self::InddPreview => "codec-helper.indd-preview",
            Self::PdfOcr => "codec-helper.pdf-ocr",
            Self::RawAudioDecode => "codec-helper.raw-audio-decode",
        }
    }

    /// Returns the canonical operation name sent in the [`HelperRequest`].
    #[must_use]
    pub const fn operation_name(self) -> &'static str {
        match self {
            Self::InddPreview => "render_indd_preview",
            Self::PdfOcr => "extract_pdf_ocr",
            Self::RawAudioDecode => "decode_raw_audio",
        }
    }
}

/// Receipt emitted after a supervised out-of-process codec helper job completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecJobReceipt {
    pub helper_id: String,
    pub kind: CodecHelperKind,
    pub output_blake3_hex: String,
    pub quarantined: bool,
}

/// Dispatches an isolated codec helper job through a real OS child subprocess guarded by
/// `supervisor`.
///
/// Registers a bounded exchange payload, validates BLAKE3 integrity before and after
/// subprocess execution, and enforces automatic 3-crash blocklist quarantine so attempt #4
/// is rejected before any child process is spawned.
pub fn dispatch_codec_helper_job(
    kind: CodecHelperKind,
    payload_summary: &str,
    simulate_crash: bool,
    supervisor: &mut HelperSupervisor,
) -> Result<CodecJobReceipt, AdapterError> {
    if payload_summary.trim().is_empty() {
        return Err(AdapterError::Helper(HelperError::InvalidRequest(
            "codec payload_summary must not be empty".to_string(),
        )));
    }

    let helper_id = kind.helper_id();
    if supervisor.blocklist().is_blocklisted(helper_id) {
        return Err(AdapterError::HelperBlocklisted {
            helper_id: helper_id.to_string(),
            consecutive_crashes: supervisor.blocklist().consecutive_crashes(helper_id),
        });
    }

    let exchange_id = format!("exchange:{helper_id}");
    let exchange_payload = format!("{}|{}", kind.operation_name(), payload_summary).into_bytes();
    let expected_digest = blake3_hash(&exchange_payload);
    let registered_digest = supervisor.register_exchange(&exchange_id, exchange_payload)?;

    let request = HelperRequest {
        seq: 1,
        kind: kind.helper_kind(),
        op: kind.operation_name().to_string(),
        exchange_id: Some(exchange_id.clone()),
        exchange_bytes: supervisor
            .get_exchange(&exchange_id)
            .map_or(0, |region| region.bytes.len()),
        exchange_blake3: Some(registered_digest),
    };
    supervisor.validate_request(helper_id, &request)?;

    let probe_result =
        run_real_helper_probe(helper_id, kind.helper_kind(), simulate_crash, supervisor);
    let probe_resp = match probe_result {
        Ok(resp) => resp,
        Err(err) => {
            let _ = supervisor.remove_exchange(&exchange_id);
            return Err(err);
        }
    };

    let region = supervisor.verify_exchange(&exchange_id, Some(expected_digest))?;
    if !ct_eq(&region.blake3, &expected_digest) {
        let actual = region.blake3;
        let _ = supervisor.remove_exchange(&exchange_id);
        return Err(AdapterError::Helper(
            HelperError::ExchangeIntegrityMismatch {
                id: exchange_id,
                expected: expected_digest,
                actual,
            },
        ));
    }

    let verified_resp = HelperResponse {
        seq: probe_resp.seq,
        ok: probe_resp.ok,
        detail: probe_resp.detail,
        exchange_bytes: region.bytes.len(),
        exchange_blake3: Some(region.blake3),
    };
    supervisor.validate_response(&request, &verified_resp)?;
    let _ = supervisor.remove_exchange(&exchange_id);

    Ok(CodecJobReceipt {
        helper_id: helper_id.to_string(),
        kind,
        output_blake3_hex: encode_hex_32(&expected_digest),
        quarantined: supervisor.blocklist().is_blocklisted(helper_id),
    })
}
