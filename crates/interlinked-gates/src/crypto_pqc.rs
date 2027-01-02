//! Post-Quantum Cryptography (Family `0x19`) Horizon-1 static hazard gates.
//!
//! Detects:
//! 1. Classical-only asymmetric key generation (`RsaPrivateKey::new`, `SigningKey::random`
//!    ECDSA without a hybrid PQ wrapper in PQC-scoped modules).
//! 2. Incompatible pre-FIPS-203 draft Kyber codepoints (`0x6399` / `Kyber768Draft`).
//! 3. KyberSlash secret-dependent division/modulo (`/ KYBER_Q`, `% 3329` on runtime values).
//! 4. Sub-256-bit symmetric ciphers & broken digests under Grover/HNDL policy (`Aes128`, `DES`, `RC4`, `MD5`).
//! 5. FIPS 203 ML-KEM implicit-rejection breaks (`decapsulate(...)?`, `if decaps_err`).

use crate::ast_vm::{
    compute_line_starts, find_matching_paren, is_ident_byte, offset_to_line,
    scrub_source_preserving_lines,
};
use crate::typestate::normalize_rel_path;
pub use crate::{GateFinding, GateSeverity};

/// Primitive `0x1900`: `pqc-hybrid-kem-combiner`.
pub const PRIMITIVE_PQC_HYBRID: u16 = 0x1900;
/// Primitive `0x1901`: `fips203-implicit-rejection-preservation`.
pub const PRIMITIVE_FIPS203_IMPLICIT_REJECTION: u16 = 0x1901;
/// Primitive `0x1902`: `constant-time-secret-independence`.
pub const PRIMITIVE_CONSTANT_TIME_SECRET: u16 = 0x1902;
/// Primitive `0x1904`: `grover-256bit-symmetric-floor`.
pub const PRIMITIVE_GROVER_256BIT_FLOOR: u16 = 0x1904;

const HYBRID_PQ_MARKERS: &[&str] = &[
    "mldsa",
    "ml_dsa",
    "mlkem",
    "ml_kem",
    "slhdsa",
    "slh_dsa",
    "hybrid",
    "agilepeeridentity",
    "pq_wrapper",
    "pqwrapper",
];

const SECRET_POLY_VARS: &[&str] = &[
    "secret", "poly", "coeff", "sk", "dk", "msg", "noise", "cbd", "ntt",
];

/// Scans `code` at `rel_path` for Family `0x19` post-quantum and cryptographic hazards.
#[must_use]
pub fn scan_pqc_hazards(rel_path: &str, code: &str) -> Vec<GateFinding> {
    let scrubbed = scrub_source_preserving_lines(rel_path, code);
    let line_starts = compute_line_starts(&scrubbed);
    let has_pq_wrapper = module_has_hybrid_pq_wrapper(&scrubbed);
    let pqc_scoped = is_pqc_scoped_module(rel_path);

    let mut findings = Vec::new();
    for (idx, line) in scrubbed.split('\n').enumerate() {
        let line_no = idx + 1;
        scan_classical_keygen_line(
            rel_path,
            line,
            line_no,
            pqc_scoped,
            has_pq_wrapper,
            &mut findings,
        );
        scan_draft_kyber_line(rel_path, line, line_no, &mut findings);
        scan_kyberslash_line(rel_path, line, line_no, &mut findings);
        scan_weak_symmetric_line(rel_path, line, line_no, &mut findings);
        scan_decaps_branch_line(rel_path, line, line_no, &mut findings);
    }
    scan_multiline_decaps_try(rel_path, &scrubbed, &line_starts, &mut findings);

    findings.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.rule_id.cmp(&b.rule_id)));
    findings.dedup_by(|a, b| a.line == b.line && a.rule_id == b.rule_id);
    findings
}

fn is_pqc_scoped_module(rel_path: &str) -> bool {
    let lower = normalize_rel_path(rel_path).to_ascii_lowercase();
    !(lower.contains("legacy_compat") || lower.contains("third_party"))
}

fn module_has_hybrid_pq_wrapper(scrubbed: &str) -> bool {
    let lower = scrubbed.to_ascii_lowercase();
    HYBRID_PQ_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

fn scan_classical_keygen_line(
    rel_path: &str,
    line: &str,
    line_no: usize,
    pqc_scoped: bool,
    has_pq_wrapper: bool,
    findings: &mut Vec<GateFinding>,
) {
    if line.contains("RsaPrivateKey::new") || line.contains("RsaKeyPair::generate") {
        findings.push(GateFinding {
            rule_id: "pqc-classical-only-keygen".to_string(),
            primitive_code: PRIMITIVE_PQC_HYBRID,
            severity: GateSeverity::High,
            file: rel_path.to_string(),
            line: line_no,
            message: "Classical-only RSA key generation is forbidden; use PQ-hybrid AgilePeerIdentity (ML-DSA-65 / ML-KEM-768)".to_string(),
        });
        return;
    }

    if pqc_scoped
        && !has_pq_wrapper
        && (line.contains("SigningKey::random") || line.contains("EphemeralSecret::random"))
    {
        findings.push(GateFinding {
            rule_id: "pqc-classical-only-keygen".to_string(),
            primitive_code: PRIMITIVE_PQC_HYBRID,
            severity: GateSeverity::High,
            file: rel_path.to_string(),
            line: line_no,
            message: "Classical-only ECDSA/ECDH key generation without hybrid PQ wrapper (ML-DSA-65 / ML-KEM-768)".to_string(),
        });
    }
}

fn scan_draft_kyber_line(
    rel_path: &str,
    line: &str,
    line_no: usize,
    findings: &mut Vec<GateFinding>,
) {
    let lower = line.to_ascii_lowercase();
    let has_0x6399 = contains_hex_token_0x6399(&lower);
    let has_draft_ident = lower.contains("kyber768draft")
        || lower.contains("kyber512draft")
        || lower.contains("kyber1024draft");

    if has_0x6399 || has_draft_ident {
        findings.push(GateFinding {
            rule_id: "pqc-incompatible-draft-kyber".to_string(),
            primitive_code: PRIMITIVE_PQC_HYBRID,
            severity: GateSeverity::High,
            file: rel_path.to_string(),
            line: line_no,
            message: "Incompatible pre-FIPS-203 draft Kyber (0x6399) detected; migrate to finalized ML-KEM-768 (0x11EC)".to_string(),
        });
    }
}

fn contains_hex_token_0x6399(lower_line: &str) -> bool {
    let bytes = lower_line.as_bytes();
    let needle = b"0x6399";
    let mut from = 0usize;
    while let Some(rel) = lower_line.get(from..).and_then(|s| s.find("0x6399")) {
        let pos = from + rel;
        let end = pos + needle.len();
        let left_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let right_ok = match bytes.get(end).copied() {
            None | Some(b'u' | b'i') => true,
            Some(b'_') => bytes
                .get(end + 1)
                .is_some_and(|&next| matches!(next, b'u' | b'i')),
            Some(b) => !b.is_ascii_hexdigit() && !is_ident_byte(b),
        };
        if left_ok && right_ok {
            return true;
        }
        from = pos + 1;
    }
    false
}

fn scan_kyberslash_line(
    rel_path: &str,
    line: &str,
    line_no: usize,
    findings: &mut Vec<GateFinding>,
) {
    let trimmed = line.trim_start();
    if is_compile_time_const_item(trimmed) {
        return;
    }
    if !(trimmed.contains('/') || trimmed.contains('%') || trimmed.contains(".rem_euclid(")) {
        return;
    }
    if has_kyberslash_divisor(trimmed) {
        findings.push(GateFinding {
            rule_id: "pqc-kyberslash-secret-division".to_string(),
            primitive_code: PRIMITIVE_CONSTANT_TIME_SECRET,
            severity: GateSeverity::Critical,
            file: rel_path.to_string(),
            line: line_no,
            message: "KyberSlash hazard: variable-time `/` or `%` by lattice modulus leaks secret coefficients; use constant-time Barrett/Montgomery reduction".to_string(),
        });
    }
}

fn is_compile_time_const_item(trimmed: &str) -> bool {
    trimmed.starts_with("const ")
        || trimmed.starts_with("pub const ")
        || trimmed.starts_with("pub(crate) const ")
        || trimmed.starts_with("static ")
        || trimmed.starts_with("pub static ")
}

fn has_kyberslash_divisor(line: &str) -> bool {
    let bytes = line.as_bytes();
    let lower = line.to_ascii_lowercase();
    let has_secret_var = SECRET_POLY_VARS
        .iter()
        .any(|var| contains_word_token(&lower, var));

    if has_rem_euclid_lattice_modulus(line, has_secret_var) {
        return true;
    }

    for (idx, &b) in bytes.iter().enumerate() {
        if !matches!(b, b'/' | b'%') {
            continue;
        }
        let mut rhs_start = idx + 1;
        if bytes.get(rhs_start) == Some(&b'=') {
            rhs_start += 1;
        }
        let rhs_tok = next_operand_token(line, rhs_start);
        if is_explicit_kyber_modulus(rhs_tok) {
            return true;
        }
        if has_secret_var && is_generic_modulus_ident(rhs_tok) {
            return true;
        }
    }
    false
}

fn next_operand_token(line: &str, mut idx: usize) -> &str {
    let bytes = line.as_bytes();
    while idx < bytes.len() && (bytes[idx].is_ascii_whitespace() || bytes[idx] == b'(') {
        idx += 1;
    }
    let start = idx;
    while idx < bytes.len() && (is_ident_byte(bytes[idx]) || bytes[idx] == b':') {
        idx += 1;
    }
    line.get(start..idx)
        .unwrap_or("")
        .rsplit("::")
        .next()
        .unwrap_or("")
}

fn has_rem_euclid_lattice_modulus(line: &str, has_secret_var: bool) -> bool {
    let mut rest = line;
    while let Some(pos) = rest.find(".rem_euclid(") {
        let after = &rest[pos + ".rem_euclid(".len()..];
        let tok = next_operand_token(after, 0);
        if is_explicit_kyber_modulus(tok) || (has_secret_var && is_generic_modulus_ident(tok)) {
            return true;
        }
        rest = after;
    }
    false
}

fn is_explicit_kyber_modulus(tok: &str) -> bool {
    if tok.is_empty() {
        return false;
    }
    let upper = tok.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "KYBER_Q" | "MLKEM_Q" | "ML_KEM_Q" | "DILITHIUM_Q" | "MLDSA_Q" | "Q64" | "TWO_GAMMA2"
    ) {
        return true;
    }
    tok == "3329"
        || tok == "8380417"
        || tok == "8_380_417"
        || tok.strip_prefix("3329").is_some_and(|rest| {
            rest.starts_with('_') || rest.starts_with('u') || rest.starts_with('i')
        })
}

fn is_generic_modulus_ident(tok: &str) -> bool {
    matches!(tok, "q" | "Q" | "Q_U16" | "modulus" | "MODULUS")
}

fn contains_word_token(haystack: &str, needle: &str) -> bool {
    extract_ident_tokens(haystack).into_iter().any(|tok| {
        tok == needle
            || tok.starts_with(&format!("{needle}_"))
            || tok.ends_with(&format!("_{needle}"))
    })
}

fn scan_weak_symmetric_line(
    rel_path: &str,
    line: &str,
    line_no: usize,
    findings: &mut Vec<GateFinding>,
) {
    for tok in extract_ident_tokens(line) {
        if let Some(cipher_label) = classify_weak_cipher_token(tok) {
            findings.push(GateFinding {
                rule_id: "pqc-weak-symmetric-cipher".to_string(),
                primitive_code: PRIMITIVE_GROVER_256BIT_FLOOR,
                severity: GateSeverity::High,
                file: rel_path.to_string(),
                line: line_no,
                message: format!(
                    "Sub-256-bit / broken primitive '{cipher_label}' violates Grover HNDL floor; use AES-256-GCM, ChaCha20-Poly1305, SHA-256, or BLAKE3"
                ),
            });
            return;
        }
    }
}

fn classify_weak_cipher_token(tok: &str) -> Option<&'static str> {
    let lower = tok.to_ascii_lowercase();
    if lower.contains("aes128") || lower.contains("aes_128") {
        return Some("Aes128");
    }
    if lower.contains("aes192") || lower.contains("aes_192") {
        return Some("Aes192");
    }
    if matches!(
        tok,
        "DES" | "Des" | "TDES" | "TripleDes" | "DesCbc" | "DesEcb" | "DesEde3"
    ) || tok.starts_with("DES_")
        || lower.starts_with("des_cbc")
        || lower.starts_with("des_ecb")
        || lower.starts_with("triple_des")
    {
        return Some("DES");
    }
    if matches!(lower.as_str(), "rc4" | "arc4")
        || lower.starts_with("rc4_")
        || lower.starts_with("arc4_")
    {
        return Some("RC4");
    }
    if lower == "md5" || lower.starts_with("md5_") || tok.starts_with("Md5") {
        return Some("MD5");
    }
    None
}

fn scan_decaps_branch_line(
    rel_path: &str,
    line: &str,
    line_no: usize,
    findings: &mut Vec<GateFinding>,
) {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();

    let conditional_err_branch = (lower.starts_with("if ") || lower.contains(" if "))
        && (lower.contains("decaps_err")
            || lower.contains("decap_err")
            || lower.contains("decaps_fail")
            || lower.contains("decap_fail")
            || lower.contains("!decaps_ok")
            || (lower.contains("err(") && lower.contains("decapsulate(")));

    if conditional_err_branch {
        findings.push(fips203_rejection_finding(rel_path, line_no));
    }
}

fn scan_multiline_decaps_try(
    rel_path: &str,
    scrubbed: &str,
    line_starts: &[usize],
    findings: &mut Vec<GateFinding>,
) {
    let bytes = scrubbed.as_bytes();
    for needle in ["decapsulate", "ml_kem_decaps", "kem_decaps"] {
        let mut from = 0usize;
        while let Some(rel) = scrubbed.get(from..).and_then(|s| s.find(needle)) {
            let pos = from + rel;
            let after_ident = pos + needle.len();
            if is_decaps_call_followed_by_try_or_unwrap_err(scrubbed, bytes, after_ident) {
                let line_no = offset_to_line(line_starts, pos);
                findings.push(fips203_rejection_finding(rel_path, line_no));
            }
            from = pos + 1;
        }
    }
}

fn is_decaps_call_followed_by_try_or_unwrap_err(
    scrubbed: &str,
    bytes: &[u8],
    mut idx: usize,
) -> bool {
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    let Some(after_args) = find_matching_paren(bytes, idx) else {
        return false;
    };
    let mut tail = after_args;
    while tail < bytes.len() && bytes[tail].is_ascii_whitespace() {
        tail += 1;
    }
    if bytes.get(tail) == Some(&b'?') {
        return true;
    }
    scrubbed
        .get(tail..)
        .is_some_and(|rest| rest.starts_with(".map_err(") || rest.starts_with(".unwrap("))
}

fn fips203_rejection_finding(rel_path: &str, line_no: usize) -> GateFinding {
    GateFinding {
        rule_id: "pqc-fips203-implicit-rejection".to_string(),
        primitive_code: PRIMITIVE_FIPS203_IMPLICIT_REJECTION,
        severity: GateSeverity::Critical,
        file: rel_path.to_string(),
        line: line_no,
        message: "ML-KEM decapsulation error branch / `?` early return breaks FIPS 203 implicit rejection (CCA2 oracle)".to_string(),
    }
}

pub(crate) fn extract_ident_tokens(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_ident_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_ident_byte(bytes[i]) {
            i += 1;
        }
        if let Some(tok) = line.get(start..i) {
            tokens.push(tok);
        }
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_classical_only_rsa_and_unwrapped_ecdsa_while_allowing_hybrid_pq() {
        let rsa_src = "\
pub fn make_key() {
    let _k = RsaPrivateKey::new(&mut rng, 2048);
}
";
        let rsa_hits = scan_pqc_hazards("crates/auth/src/keys.rs", rsa_src);
        assert_eq!(rsa_hits.len(), 1);
        assert_eq!(rsa_hits[0].rule_id, "pqc-classical-only-keygen");
        assert_eq!(rsa_hits[0].line, 2);

        let unwrapped_ecdsa = "\
pub fn make_ecdsa() {
    let _sk = SigningKey::random(&mut rng);
}
";
        let ecdsa_hits = scan_pqc_hazards("crates/identity/src/sign.rs", unwrapped_ecdsa);
        assert_eq!(ecdsa_hits.len(), 1);
        assert_eq!(ecdsa_hits[0].rule_id, "pqc-classical-only-keygen");

        // Hybrid PQ wrapper pairing classical leg with ML-DSA-65 passes cleanly
        let hybrid_pq = "\
pub struct HybridSchnorr25519MlDsa65 {
    classical: SigningKey,
    pq: MlDsa65KeyPair,
}

pub fn generate_hybrid() {
    let _c = SigningKey::random(&mut rng);
    let _pq = MlDsa65KeyPair::generate();
}
";
        assert!(scan_pqc_hazards("crates/interlinked-crypto/src/hybrid.rs", hybrid_pq).is_empty());
    }

    #[test]
    fn flags_draft_kyber_0x6399_and_kyberslash_secret_division() {
        let draft_src =
            "pub const GROUP_ID: u16 = 0x6399;\npub const UNRELATED: u32 = 0x6399_dead;\n";
        let draft_hits = scan_pqc_hazards("src/tls.rs", draft_src);
        assert_eq!(draft_hits.len(), 1);
        assert_eq!(draft_hits[0].rule_id, "pqc-incompatible-draft-kyber");

        let slash_src = "\
const BARRETT_MULT: u32 = ((1 << 26) + 1664) / 3329;

pub fn compress_poly(secret_coeff: u32, poly_val: u32) -> (u32, u32) {
    let a = (secret_coeff * 16 + 1664) / params::KYBER_Q;
    let b = poly_val % 3329;
    (a, b)
}
";
        let slash_hits = scan_pqc_hazards("src/kem.rs", slash_src);
        assert_eq!(slash_hits.len(), 2);
        assert_eq!(slash_hits[0].rule_id, "pqc-kyberslash-secret-division");
        assert_eq!(slash_hits[0].line, 4);
        assert_eq!(slash_hits[1].line, 5);

        let rem_euclid_src = "\
pub fn bad_ntt(poly: &mut [i32; 256], secret: i32) {
    let a = secret.rem_euclid(Q);
    let b = poly[0].rem_euclid(8380417);
    let _ = (a, b);
}
";
        let rem_hits = scan_pqc_hazards("src/dsa.rs", rem_euclid_src);
        assert_eq!(rem_hits.len(), 2);
        assert_eq!(rem_hits[0].rule_id, "pqc-kyberslash-secret-division");
        assert_eq!(rem_hits[1].rule_id, "pqc-kyberslash-secret-division");
    }

    #[test]
    fn flags_sub_256_bit_ciphers_without_false_positives_on_english_words() {
        let bad_ciphers = "\
pub fn legacy_suite() {
    let _a = Aes128Gcm::new();
    let _b = Cipher::DES;
    let _c = Rc4::init();
    let _d = Md5::digest(b\"x\");
}
";
        let hits = scan_pqc_hazards("src/ciphers.rs", bad_ciphers);
        assert_eq!(hits.len(), 4);
        for hit in &hits {
            assert_eq!(hit.rule_id, "pqc-weak-symmetric-cipher");
        }

        // Words like Deserialize, Description, Design, Aes256Gcm, ChaCha20Poly1305 must pass
        let clean = "\
pub struct KeyDescription {
    pub aead: Aes256Gcm,
    pub stream: ChaCha20Poly1305,
}
pub fn deserialize_design() {}
";
        assert!(scan_pqc_hazards("src/ciphers.rs", clean).is_empty());
    }

    #[test]
    fn flags_ml_kem_decapsulation_error_branches_and_allows_implicit_rejection() {
        let leaky = "\
pub fn unwrap_session(sk: &MlKem768DecapsKey, ct: &[u8]) -> Result<[u8; 32], Error> {
    let ss = sk.decapsulate(ct)?;
    if decaps_err {
        return Err(Error::InvalidCiphertext);
    }
    Ok(ss)
}
";
        let hits = scan_pqc_hazards("src/kem.rs", leaky);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].rule_id, "pqc-fips203-implicit-rejection");
        assert_eq!(hits[0].line, 2);
        assert_eq!(hits[1].line, 3);

        // FIPS 203 compliant constant-time implicit rejection (infallible K_bar return)
        let compliant = "\
pub fn derive_session(sk: &MlKem768DecapsKey, ct: &[u8]) -> [u8; 32] {
    let shared_secret = sk.decapsulate(ct);
    kdf_combiner(&shared_secret)
}
";
        assert!(scan_pqc_hazards("src/kem.rs", compliant).is_empty());
    }

    #[test]
    fn real_interlinked_crypto_pq_modules_have_zero_kyberslash_or_pqc_findings() {
        for rel in [
            "crates/interlinked-crypto/src/pq_hybrid/ml_kem768.rs",
            "crates/interlinked-crypto/src/pq_hybrid/ml_dsa65.rs",
            "crates/interlinked-crypto/src/pq_hybrid/slh_dsa/mod.rs",
        ] {
            let abs = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(rel);
            let src = std::fs::read_to_string(&abs).expect("read pq_hybrid source");
            let non_test = src.split("#[cfg(test)]").next().unwrap_or(&src);
            let hits = scan_pqc_hazards(rel, non_test);
            assert!(
                hits.is_empty(),
                "expected 0 Family 0x19 findings in {rel}, got: {hits:?}"
            );
        }
    }
}
