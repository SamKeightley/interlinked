//! Horizon-2 (`< 2 ms`) 6-Axis Bi-Abductive `SectionScrutiny`, Content-Addressed Proof
//! Memoization (`proof_cache_key`), and CycloneDX 1.6 Cryptographic Bill of Materials (`cbom`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use drongo_syntax::SymbolId;
use drongo_syntax::SymbolNode;
use interlinked_core::fs_walk::{list_repo_files, read_utf8_bounded_single_open};
use interlinked_core::json::JsonValue;
use interlinked_crypto::blake3_hash;
use interlinked_jit::strip_comments_preserve_code;

use crate::CortexError;
use crate::primitives_dag::PrimitiveCode;

const MAX_CBOM_FILE_BYTES: u64 = 2 * 1024 * 1024;
const PROOF_DOMAIN_TAG: &[u8] = b"ILCX-H2-PROOF-V1:";

/// Axis 1: Information-Flow Control (IFC) confidentiality & integrity taint level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum TaintLevel {
    #[default]
    Clean = 0,
    Parameterized = 1,
    ExternalUntrusted = 2,
    HighSecret = 3,
}

impl TaintLevel {
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Parameterized,
            2 => Self::ExternalUntrusted,
            3 => Self::HighSecret,
            _ => Self::Clean,
        }
    }
}

/// Axis 2: LangSec parser canonicalization grammar tag across gateway -> handler chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum GrammarTag {
    #[default]
    None = 0,
    CanonicalAst = 1,
    Rfc8259StrictJson = 2,
    ZeroShellArgv = 3,
    LenientRawText = 4,
}

impl GrammarTag {
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::CanonicalAst,
            2 => Self::Rfc8259StrictJson,
            3 => Self::ZeroShellArgv,
            4 => Self::LenientRawText,
            _ => Self::None,
        }
    }
}

/// Axis 3: Filesystem / network TOCTOU capability pinning state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum CapabilityPin {
    #[default]
    Unconstrained = 0,
    ProducesPinnedHandle = 1,
    RequiresPinnedHandle = 2,
    RawPathToctou = 3,
}

impl CapabilityPin {
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ProducesPinnedHandle,
            2 => Self::RequiresPinnedHandle,
            3 => Self::RawPathToctou,
            _ => Self::Unconstrained,
        }
    }
}

/// Axis 4: Uniform error / timing oracle masking class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ErrorOracleClass {
    #[default]
    PublicNonSensitive = 0,
    UniformConstantWork = 1,
    BranchingTimingLeak = 2,
}

impl ErrorOracleClass {
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::UniformConstantWork,
            2 => Self::BranchingTimingLeak,
            _ => Self::PublicNonSensitive,
        }
    }
}

/// Per-`SymbolId` 6-axis bi-abductive relational security contract summary (`SPECIFICATION.md` 2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationalSecuritySummary {
    pub symbol_id: SymbolId,
    pub symbol_name: String,
    pub emitted_taint: TaintLevel,
    pub accepts_untrusted_taint: bool,
    pub is_privileged_sink: bool,
    pub grammar_tag: GrammarTag,
    pub capability_pin: CapabilityPin,
    pub error_oracle: ErrorOracleClass,
    pub cancel_safe: bool,
    pub polls_in_select: bool,
    pub unvalidated_udp_send: bool,
    pub retry_cookie_gated: bool,
    pub cbom_oids: Vec<String>,
}

impl RelationalSecuritySummary {
    #[must_use]
    pub fn clean(symbol_id: SymbolId, symbol_name: impl Into<String>) -> Self {
        Self {
            symbol_id,
            symbol_name: symbol_name.into(),
            emitted_taint: TaintLevel::Clean,
            accepts_untrusted_taint: false,
            is_privileged_sink: false,
            grammar_tag: GrammarTag::None,
            capability_pin: CapabilityPin::Unconstrained,
            error_oracle: ErrorOracleClass::PublicNonSensitive,
            cancel_safe: true,
            polls_in_select: false,
            unvalidated_udp_send: false,
            retry_cookie_gated: true,
            cbom_oids: Vec::new(),
        }
    }

    #[must_use]
    pub const fn pack_flag_bits(&self) -> u8 {
        (if self.accepts_untrusted_taint {
            1 << 0
        } else {
            0
        }) | (if self.is_privileged_sink { 1 << 1 } else { 0 })
            | (if self.cancel_safe { 1 << 2 } else { 0 })
            | (if self.polls_in_select { 1 << 3 } else { 0 })
            | (if self.unvalidated_udp_send { 1 << 4 } else { 0 })
            | (if self.retry_cookie_gated { 1 << 5 } else { 0 })
    }

    pub const fn unpack_flag_bits(&mut self, flags: u8) {
        self.accepts_untrusted_taint = (flags & (1 << 0)) != 0;
        self.is_privileged_sink = (flags & (1 << 1)) != 0;
        self.cancel_safe = (flags & (1 << 2)) != 0;
        self.polls_in_select = (flags & (1 << 3)) != 0;
        self.unvalidated_udp_send = (flags & (1 << 4)) != 0;
        self.retry_cookie_gated = (flags & (1 << 5)) != 0;
    }
}

/// Extracts a 6-axis [`RelationalSecuritySummary`] from a parsed [`SymbolNode`].
#[must_use]
pub fn summarize_symbol_security(node: &SymbolNode) -> RelationalSecuritySummary {
    let code = strip_comments_preserve_code(&node.raw_source);
    let lower = code.to_ascii_lowercase();
    let mut sum = RelationalSecuritySummary::clean(node.id, node.name.clone());

    sum.emitted_taint = classify_emitted_taint(&lower);
    sum.is_privileged_sink = lower.contains("command::new")
        || lower.contains("execute_sql")
        || lower.contains("fs::write(");
    sum.accepts_untrusted_taint =
        lower.contains("canonicalize_confined") || lower.contains("command_guard");
    sum.grammar_tag = classify_grammar_tag(&lower);
    sum.capability_pin = classify_capability_pin(&lower, sum.is_privileged_sink);
    sum.polls_in_select = code.contains("select!");
    sum.cancel_safe = !lower.contains("read_exact(");
    sum.unvalidated_udp_send = lower.contains("send_to(") && lower.contains("udp");
    sum.retry_cookie_gated = !sum.unvalidated_udp_send || lower.contains("retrycookie");
    sum.cbom_oids = detect_oids_in_source(&lower);
    sum
}

fn classify_emitted_taint(lower: &str) -> TaintLevel {
    if lower.contains("untrusted") || lower.contains("raw_req") || lower.contains("env::args") {
        TaintLevel::ExternalUntrusted
    } else if lower.contains("secret_key") || lower.contains("private_key") {
        TaintLevel::HighSecret
    } else {
        TaintLevel::Clean
    }
}

fn classify_grammar_tag(lower: &str) -> GrammarTag {
    if lower.contains("parse_json") {
        GrammarTag::Rfc8259StrictJson
    } else if lower.contains("command_guard") {
        GrammarTag::ZeroShellArgv
    } else if lower.contains("split_whitespace") && lower.contains("cmd") {
        GrammarTag::LenientRawText
    } else {
        GrammarTag::None
    }
}

fn classify_capability_pin(lower: &str, is_privileged_sink: bool) -> CapabilityPin {
    if lower.contains("openat2") || lower.contains("canonicalize_confined") {
        CapabilityPin::ProducesPinnedHandle
    } else if lower.contains(".exists()") || lower.contains(".canonicalize()") {
        CapabilityPin::RawPathToctou
    } else if is_privileged_sink && lower.contains("path") {
        CapabilityPin::RequiresPinnedHandle
    } else {
        CapabilityPin::Unconstrained
    }
}

/// Which of the 6 compositional security axes flagged a boundary mismatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrutinyAxis {
    IfcTaintLattice,
    ParserCanonicalParity,
    CapabilityPinnedToctou,
    UniformErrorOracle,
    AsyncCancelSafety,
    UdpAntiAmplification,
}

/// Compositional boundary violation discovered across a caller -> callee edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrutinyViolation {
    pub axis: ScrutinyAxis,
    pub primitive: PrimitiveCode,
    pub caller: SymbolId,
    pub callee: SymbolId,
    pub message: String,
}

/// Result of Horizon-2 6-axis compositional verification for a symbol's call cone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionScrutiny {
    pub proof_key: [u8; 32],
    pub verified_edges: usize,
    pub violations: Vec<ScrutinyViolation>,
}

impl SectionScrutiny {
    #[must_use]
    pub fn is_sound(&self) -> bool {
        self.violations.is_empty()
    }
}

/// Computes content-addressed Horizon-2 memoization key:
/// `BLAKE3("ILCX-H2-PROOF-V1:" || body_hash(f) || XOR_{g in callees} contract_hash(g))`.
///
/// Strictly invariant under `TriviaSidecar` comment/whitespace edits AND private callee body edits.
#[must_use]
pub fn proof_cache_key(body_hash: &[u8; 32], callee_contracts: &[[u8; 32]]) -> [u8; 32] {
    let mut xor_fold = [0u8; 32];
    for contract in callee_contracts {
        for (acc, &b) in xor_fold.iter_mut().zip(contract.iter()) {
            *acc ^= b;
        }
    }
    let mut transcript = Vec::with_capacity(PROOF_DOMAIN_TAG.len() + 64);
    transcript.extend_from_slice(PROOF_DOMAIN_TAG);
    transcript.extend_from_slice(body_hash);
    transcript.extend_from_slice(&xor_fold);
    blake3_hash(&transcript)
}

/// Verifies all 6 bi-abductive compositional security axes across `(caller -> callees)` in `< 2 ms`.
#[must_use]
pub fn verify_call_cone_scrutiny(
    caller: &RelationalSecuritySummary,
    caller_body_hash: &[u8; 32],
    callees: &[(&RelationalSecuritySummary, [u8; 32])],
) -> SectionScrutiny {
    let contracts: Vec<[u8; 32]> = callees.iter().map(|(_, ch)| *ch).collect();
    let proof_key = proof_cache_key(caller_body_hash, &contracts);
    let mut violations = Vec::new();

    if caller.unvalidated_udp_send && !caller.retry_cookie_gated {
        violations.push(ScrutinyViolation {
            axis: ScrutinyAxis::UdpAntiAmplification,
            primitive: PrimitiveCode(0x1A01),
            caller: caller.symbol_id,
            callee: caller.symbol_id,
            message: "Unvalidated UDP flight lacks RetryCookie / 3x anti-amplification budget"
                .to_string(),
        });
    }

    for (callee, _) in callees {
        check_caller_callee_pair(caller, callee, &mut violations);
    }

    SectionScrutiny {
        proof_key,
        verified_edges: callees.len(),
        violations,
    }
}

fn check_caller_callee_pair(
    caller: &RelationalSecuritySummary,
    callee: &RelationalSecuritySummary,
    violations: &mut Vec<ScrutinyViolation>,
) {
    // Axis 1: IFC Taint Noninterference
    if caller.emitted_taint == TaintLevel::ExternalUntrusted
        && callee.is_privileged_sink
        && !callee.accepts_untrusted_taint
    {
        violations.push(ScrutinyViolation {
            axis: ScrutinyAxis::IfcTaintLattice,
            primitive: PrimitiveCode(0x1A04),
            caller: caller.symbol_id,
            callee: callee.symbol_id,
            message: format!(
                "Caller '{}' passes unsanitized ExternalUntrusted data into privileged sink '{}'",
                caller.symbol_name, callee.symbol_name
            ),
        });
    }

    // Axis 2: Cross-Section Parser Canonical Parity
    if caller.grammar_tag != GrammarTag::None
        && callee.grammar_tag != GrammarTag::None
        && caller.grammar_tag != callee.grammar_tag
    {
        violations.push(ScrutinyViolation {
            axis: ScrutinyAxis::ParserCanonicalParity,
            primitive: PrimitiveCode(0x1A07),
            caller: caller.symbol_id,
            callee: callee.symbol_id,
            message: format!(
                "Parser differential between '{}' ({:?}) and '{}' ({:?})",
                caller.symbol_name, caller.grammar_tag, callee.symbol_name, callee.grammar_tag
            ),
        });
    }

    // Axis 3: Capability-Pinned TOCTOU Immunity
    if caller.capability_pin == CapabilityPin::RawPathToctou
        && callee.capability_pin == CapabilityPin::RequiresPinnedHandle
    {
        violations.push(ScrutinyViolation {
            axis: ScrutinyAxis::CapabilityPinnedToctou,
            primitive: PrimitiveCode(0x1A05),
            caller: caller.symbol_id,
            callee: callee.symbol_id,
            message: format!(
                "Check-then-use path in '{}' passed to capability-requiring sink '{}'",
                caller.symbol_name, callee.symbol_name
            ),
        });
    }

    // Axis 4: Uniform Error / Timing Oracle Masking
    if caller.error_oracle == ErrorOracleClass::BranchingTimingLeak
        || callee.error_oracle == ErrorOracleClass::BranchingTimingLeak
    {
        violations.push(ScrutinyViolation {
            axis: ScrutinyAxis::UniformErrorOracle,
            primitive: PrimitiveCode(0x1A06),
            caller: caller.symbol_id,
            callee: callee.symbol_id,
            message: format!(
                "Non-uniform auth/crypto error branch across '{}' -> '{}' creates timing oracle",
                caller.symbol_name, callee.symbol_name
            ),
        });
    }

    // Axis 5: Cancel-Safe Async Frame Boundary
    if caller.polls_in_select && !callee.cancel_safe {
        violations.push(ScrutinyViolation {
            axis: ScrutinyAxis::AsyncCancelSafety,
            primitive: PrimitiveCode(0x1A08),
            caller: caller.symbol_id,
            callee: callee.symbol_id,
            message: format!(
                "`select!` arm in '{}' polls non-cancel-safe future '{}'",
                caller.symbol_name, callee.symbol_name
            ),
        });
    }

    // Axis 6: QUIC / UDP 3x Anti-Amplification
    if callee.unvalidated_udp_send && !callee.retry_cookie_gated {
        violations.push(ScrutinyViolation {
            axis: ScrutinyAxis::UdpAntiAmplification,
            primitive: PrimitiveCode(0x1A01),
            caller: caller.symbol_id,
            callee: callee.symbol_id,
            message: format!(
                "Callee '{}' transmits unvalidated UDP flight without 3x RetryCookie gate",
                callee.symbol_name
            ),
        });
    }
}

struct CbomAlgoSpec {
    id: &'static str,
    name: &'static str,
    oid: &'static str,
    primitive: &'static str,
    quantum_level: i64,
    markers: &'static [&'static str],
}

const CBOM_CATALOG: &[CbomAlgoSpec] = &[
    CbomAlgoSpec {
        id: "ml-kem-768",
        name: "ML-KEM-768",
        oid: "2.16.840.1.101.3.4.4.2",
        primitive: "kem",
        quantum_level: 3,
        markers: &["ml_kem", "mlkem", "hybridkem"],
    },
    CbomAlgoSpec {
        id: "ml-dsa-65",
        name: "ML-DSA-65",
        oid: "2.16.840.1.101.3.4.3.18",
        primitive: "signature",
        quantum_level: 3,
        markers: &["ml_dsa", "mldsa", "hybridsign"],
    },
    CbomAlgoSpec {
        id: "slh-dsa-256s",
        name: "SLH-DSA-SHA2-256s",
        oid: "2.16.840.1.101.3.4.3.29",
        primitive: "signature",
        quantum_level: 5,
        markers: &["slh_dsa", "slhdsa"],
    },
    CbomAlgoSpec {
        id: "x25519",
        name: "X25519",
        oid: "1.3.101.110",
        primitive: "key-agree",
        quantum_level: 0,
        markers: &["x25519", "hybridkem"],
    },
    CbomAlgoSpec {
        id: "chacha20-poly1305",
        name: "ChaCha20-Poly1305",
        oid: "1.2.840.113549.1.9.16.3.18",
        primitive: "ae",
        quantum_level: 1,
        markers: &["chacha20_poly1305", "chacha20poly1305"],
    },
    CbomAlgoSpec {
        id: "argon2id",
        name: "Argon2id",
        oid: "1.3.6.1.4.1.11591.15.1",
        primitive: "kdf",
        quantum_level: 1,
        markers: &["argon2id"],
    },
    CbomAlgoSpec {
        id: "hkdf-sha256",
        name: "HKDF-SHA-256",
        oid: "1.2.840.113549.1.9.16.3.5",
        primitive: "kdf",
        quantum_level: 1,
        markers: &["hkdf_sha256", "hkdf"],
    },
    CbomAlgoSpec {
        id: "blake3-256",
        name: "BLAKE3-256",
        oid: "1.3.6.1.4.1.1722.12.2.1.32",
        primitive: "hash",
        quantum_level: 1,
        markers: &["blake3_hash", "blake3_keyed", "blake3"],
    },
    CbomAlgoSpec {
        id: "sha-256",
        name: "SHA-256",
        oid: "2.16.840.1.101.3.4.2.1",
        primitive: "hash",
        quantum_level: 1,
        markers: &["sha256_bytes", "sha256_hex", "sha256"],
    },
    CbomAlgoSpec {
        id: "sha3-256",
        name: "SHA3-256",
        oid: "2.16.840.1.101.3.4.2.8",
        primitive: "hash",
        quantum_level: 1,
        markers: &["sha3_256"],
    },
];

fn detect_oids_in_source(lower_code: &str) -> Vec<String> {
    let mut oids = Vec::new();
    for spec in CBOM_CATALOG {
        if spec.markers.iter().any(|m| lower_code.contains(m)) {
            oids.push(spec.oid.to_string());
        }
    }
    oids
}

/// Scans `repo_root` and emits a CycloneDX 1.6 Cryptographic Bill of Materials (`CBOM`) JSON document.
pub fn generate_cyclonedx_cbom(repo_root: &Path) -> Result<JsonValue, CortexError> {
    if !repo_root.is_dir() {
        return Err(CortexError::InvalidSchema(format!(
            "CBOM target directory does not exist: {}",
            repo_root.display()
        )));
    }

    let skip = &[".git", "target", "node_modules", "dist", "build", "docs"];
    let rel_files = list_repo_files(repo_root, skip);
    let mut occurrences_by_algo: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();

    for rel in rel_files {
        if !is_source_extension(&rel) {
            continue;
        }
        let full = repo_root.join(&rel);
        let Some(raw) = read_utf8_bounded_single_open(&full, MAX_CBOM_FILE_BYTES) else {
            continue;
        };
        let lower = strip_comments_preserve_code(&raw).to_ascii_lowercase();
        for spec in CBOM_CATALOG {
            if spec.markers.iter().any(|m| lower.contains(m)) {
                occurrences_by_algo
                    .entry(spec.id)
                    .or_default()
                    .insert(rel.clone());
            }
        }
    }

    let mut components = Vec::new();
    for spec in CBOM_CATALOG {
        if let Some(locs) = occurrences_by_algo.get(spec.id) {
            components.push(build_cbom_component(spec, locs));
        }
    }

    let repo_name = repo_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("repository");

    let mut root = BTreeMap::new();
    root.insert(
        "bomFormat".to_string(),
        JsonValue::Str("CycloneDX".to_string()),
    );
    root.insert("specVersion".to_string(), JsonValue::Str("1.6".to_string()));
    root.insert("version".to_string(), JsonValue::Int(1));
    root.insert("metadata".to_string(), build_cbom_metadata(repo_name));
    root.insert("components".to_string(), JsonValue::Array(components));
    Ok(JsonValue::Object(root))
}

fn is_source_extension(rel: &str) -> bool {
    [".rs", ".ts", ".js", ".py", ".go", ".c", ".cpp", ".zig"]
        .iter()
        .any(|ext| rel.ends_with(ext))
}

fn build_cbom_metadata(repo_name: &str) -> JsonValue {
    let mut comp = BTreeMap::new();
    comp.insert(
        "type".to_string(),
        JsonValue::Str("application".to_string()),
    );
    comp.insert("name".to_string(), JsonValue::Str(repo_name.to_string()));

    let mut tool = BTreeMap::new();
    tool.insert(
        "vendor".to_string(),
        JsonValue::Str("Interlinked".to_string()),
    );
    tool.insert(
        "name".to_string(),
        JsonValue::Str("interlinked-cortex".to_string()),
    );
    tool.insert(
        "version".to_string(),
        JsonValue::Str(env!("CARGO_PKG_VERSION").to_string()),
    );

    let mut meta = BTreeMap::new();
    meta.insert("component".to_string(), JsonValue::Object(comp));
    meta.insert(
        "tools".to_string(),
        JsonValue::Array(vec![JsonValue::Object(tool)]),
    );
    JsonValue::Object(meta)
}

fn build_cbom_component(spec: &CbomAlgoSpec, locations: &BTreeSet<String>) -> JsonValue {
    let mut algo_props = BTreeMap::new();
    algo_props.insert(
        "primitive".to_string(),
        JsonValue::Str(spec.primitive.to_string()),
    );
    algo_props.insert(
        "nistQuantumSecurityLevel".to_string(),
        JsonValue::Int(spec.quantum_level),
    );

    let mut crypto_props = BTreeMap::new();
    crypto_props.insert(
        "assetType".to_string(),
        JsonValue::Str("algorithm".to_string()),
    );
    crypto_props.insert("oid".to_string(), JsonValue::Str(spec.oid.to_string()));
    crypto_props.insert(
        "algorithmProperties".to_string(),
        JsonValue::Object(algo_props),
    );

    let occs: Vec<JsonValue> = locations
        .iter()
        .map(|loc| {
            let mut m = BTreeMap::new();
            m.insert("location".to_string(), JsonValue::Str(loc.clone()));
            JsonValue::Object(m)
        })
        .collect();
    let mut evidence = BTreeMap::new();
    evidence.insert("occurrences".to_string(), JsonValue::Array(occs));

    let mut comp = BTreeMap::new();
    comp.insert(
        "type".to_string(),
        JsonValue::Str("cryptographic-asset".to_string()),
    );
    comp.insert(
        "bom-ref".to_string(),
        JsonValue::Str(format!("crypto:{}", spec.id)),
    );
    comp.insert("name".to_string(), JsonValue::Str(spec.name.to_string()));
    comp.insert("oid".to_string(), JsonValue::Str(spec.oid.to_string()));
    comp.insert(
        "cryptoProperties".to_string(),
        JsonValue::Object(crypto_props),
    );
    comp.insert("evidence".to_string(), JsonValue::Object(evidence));
    JsonValue::Object(comp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn proof_cache_key_is_invariant_under_trivia_edits_and_callee_order() {
        let body_v1 = [0x11_u8; 32];
        let callee_a_contract = [0xAA_u8; 32];
        let callee_b_contract = [0xBB_u8; 32];

        // Trivia edits do not alter body_hash or callee contract_hash -> identical proof_key
        let key_ab = proof_cache_key(&body_v1, &[callee_a_contract, callee_b_contract]);
        let key_ba = proof_cache_key(&body_v1, &[callee_b_contract, callee_a_contract]);
        assert_eq!(
            key_ab, key_ba,
            "XOR contract folding must be order-invariant"
        );

        // Changing callee contract invalidates proof_key
        let callee_b_drifted = [0xCC_u8; 32];
        assert_ne!(
            key_ab,
            proof_cache_key(&body_v1, &[callee_a_contract, callee_b_drifted])
        );
    }

    #[test]
    fn verify_call_cone_scrutiny_catches_all_six_compositional_axes() {
        let mut caller = RelationalSecuritySummary::clean(SymbolId(1), "gateway");
        caller.emitted_taint = TaintLevel::ExternalUntrusted;
        caller.grammar_tag = GrammarTag::LenientRawText;
        caller.capability_pin = CapabilityPin::RawPathToctou;
        caller.polls_in_select = true;
        caller.unvalidated_udp_send = true;
        caller.retry_cookie_gated = false;

        let mut callee = RelationalSecuritySummary::clean(SymbolId(2), "executor");
        callee.is_privileged_sink = true;
        callee.accepts_untrusted_taint = false;
        callee.grammar_tag = GrammarTag::ZeroShellArgv;
        callee.capability_pin = CapabilityPin::RequiresPinnedHandle;
        callee.error_oracle = ErrorOracleClass::BranchingTimingLeak;
        callee.cancel_safe = false;

        let scrutiny = verify_call_cone_scrutiny(&caller, &[7u8; 32], &[(&callee, [9u8; 32])]);
        assert!(!scrutiny.is_sound());
        assert_eq!(scrutiny.violations.len(), 6);
    }

    #[test]
    fn generate_cyclonedx_cbom_inventories_pqc_and_symmetric_assets() {
        let dir = std::env::temp_dir().join(format!(
            "interlinked-cortex-cbom-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/handshake.rs"),
            "pub fn init() { let _ = blake3_hash(b\"x\"); let _ = chacha20_poly1305_seal; let _ = HybridKemPublicKey; }\n",
        )
        .unwrap();

        let cbom = generate_cyclonedx_cbom(&dir).unwrap();
        assert_eq!(
            cbom.get("bomFormat").and_then(JsonValue::as_str),
            Some("CycloneDX")
        );
        assert_eq!(
            cbom.get("specVersion").and_then(JsonValue::as_str),
            Some("1.6")
        );
        let comps = cbom
            .get("components")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert!(comps.len() >= 3);

        let _ = fs::remove_dir_all(&dir);
    }
}
