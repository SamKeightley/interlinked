//! `RefactorPure` observational bisimulation lease and Stacked-PR stop gate.
//!
//! Enforces characterization-first refactoring:
//! 1. Pins existing `assert` / `expect(` lines via 64-bit FNV-1a and SHA-256 digests.
//! 2. Vetoes non-test implementation edits until `characterization_green` holds.
//! 3. Vetoes any mutation or deletion of existing pinned test assertions while
//!    permitting purely additive assertions (matching prefix) and new test files.
//! 4. Blocks `refactor` commits that mutate public contracts and emits a 4-slice
//!    `[1/4 seam] -> [2/4 dual-verify] -> [3/4 cutover] -> [4/4 gc]` advisory when
//!    `net_non_mechanical_loc > 250` across `>= 3` modules.

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::sha256::sha256_hex;
use interlinked_core::util::{atomic_write_lf, canonicalize_confined};

use crate::typestate::{matches_test_path_or_globs, normalize_rel_path};

/// Default repository-relative persistence path for an active [`RefactorLease`].
pub const REFACTOR_LEASE_REL_PATH: &str = ".agents/.refactor-lease.json";
const REFACTOR_LEASE_CANDIDATES: &[&str] = &[
    REFACTOR_LEASE_REL_PATH,
    ".agents/.refactor_lease.json",
    ".agents/refactor-lease.json",
];

const FNV1A_64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0100_0000_01b3;

/// Maximum non-mechanical LOC across `>= 3` modules before emitting the 4-slice advisory.
pub const STACKED_SLICE_LOC_CEILING: usize = 250;

/// Minimum touched modules triggering the 4-slice decomposition advisory above 250 LOC.
pub const STACKED_SLICE_MIN_MODULES: usize = 3;

/// Canonical 4-slice Stacked-PR decomposition plan emitted by [`verify_stop_gate`].
pub const FOUR_SLICE_ADVISORY_CHAIN: &str =
    "[1/4 seam] -> [2/4 dual-verify] -> [3/4 cutover] -> [4/4 gc]";

/// Active `RefactorPure` lease pinning characterization assertion digests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefactorLease {
    pub characterization_green: bool,
    pub pinned_assertion_hashes: BTreeMap<String, u64>,
    pub pinned_sha256_digests: BTreeMap<String, String>,
    pub pinned_assertion_sha256: BTreeMap<String, String>,
    pub pinned_assertion_counts: BTreeMap<String, usize>,
}

impl RefactorLease {
    /// Creates a new `RefactorLease` awaiting its green characterization baseline.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads an active [`RefactorLease`] from `.agents/.refactor-lease.json` if present on disk.
    pub fn load_from_repo(repo_root: &Path) -> Result<Option<Self>, CoreError> {
        for &rel in REFACTOR_LEASE_CANDIDATES {
            let path = canonicalize_confined(repo_root, Path::new(rel))?;
            if path.is_file() {
                let raw = std::fs::read_to_string(&path)?;
                let val = parse_json(&raw)?;
                return decode_refactor_lease_json(&val).map(Some);
            }
        }
        Ok(None)
    }

    /// Atomically persists this [`RefactorLease`] to `.agents/.refactor-lease.json`.
    pub fn save_to_repo(&self, repo_root: &Path) -> Result<(), CoreError> {
        let path = canonicalize_confined(repo_root, Path::new(REFACTOR_LEASE_REL_PATH))?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "characterizationGreen".to_string(),
            JsonValue::Bool(self.characterization_green),
        );
        obj.insert(
            "pinnedAssertionHashes".to_string(),
            JsonValue::Object(
                self.pinned_assertion_hashes
                    .iter()
                    .map(|(k, v)| (k.clone(), JsonValue::Str(format!("0x{v:016x}"))))
                    .collect(),
            ),
        );
        obj.insert(
            "pinnedSha256Digests".to_string(),
            JsonValue::Object(
                self.pinned_sha256_digests
                    .iter()
                    .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
                    .collect(),
            ),
        );
        obj.insert(
            "pinnedAssertionSha256".to_string(),
            JsonValue::Object(
                self.pinned_assertion_sha256
                    .iter()
                    .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
                    .collect(),
            ),
        );
        obj.insert(
            "pinnedAssertionCounts".to_string(),
            JsonValue::Object(
                self.pinned_assertion_counts
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            JsonValue::Int(i64::try_from(*v).unwrap_or(i64::MAX)),
                        )
                    })
                    .collect(),
            ),
        );
        atomic_write_lf(&path, &JsonValue::Object(obj).to_pretty_string())
    }

    /// Marks the characterization test baseline as green, unlocking non-test refactoring edits.
    pub fn mark_characterization_green(&mut self) {
        self.characterization_green = true;
    }

    /// Pins a test file's assertion lines (64-bit FNV-1a + SHA-256) and full-file SHA-256 digest.
    pub fn pin_test_file(&mut self, path: &str, src: &str) {
        let norm = normalize_rel_path(path);
        if norm.is_empty() {
            return;
        }
        let lines = extract_assertion_lines(src);
        let fnv_hash = fnv1a_64_lines(&lines);
        let assert_sha = sha256_assertion_lines(&lines);
        let file_sha = sha256_hex(src.as_bytes());

        self.pinned_assertion_hashes.insert(norm.clone(), fnv_hash);
        self.pinned_sha256_digests.insert(norm.clone(), file_sha);
        self.pinned_assertion_sha256
            .insert(norm.clone(), assert_sha);
        self.pinned_assertion_counts.insert(norm, lines.len());
    }

    /// Validates a `PreToolUse` edit under `RefactorPure`:
    /// - Vetoes non-test edits before `characterization_green`.
    /// - Permits brand-new unpinned test files.
    /// - On pinned test files, vetoes edits that alter or delete existing pinned
    ///   assertions while permitting purely additive assertions whose prefix digest
    ///   matches the pinned baseline.
    pub fn check_pre_tool_edit(
        &self,
        rel_path: &str,
        new_content: Option<&str>,
    ) -> Result<(), String> {
        self.check_pre_tool_edit_with_globs(rel_path, new_content, &[])
    }

    /// Validates a `PreToolUse` edit under `RefactorPure`, honoring custom repository `test_globs`.
    pub fn check_pre_tool_edit_with_globs(
        &self,
        rel_path: &str,
        new_content: Option<&str>,
        test_globs: &[String],
    ) -> Result<(), String> {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return Err("RefactorPure rejected empty target path".to_string());
        }
        if norm.starts_with(".agents/") {
            return Ok(());
        }

        let is_pinned = self.pinned_assertion_hashes.contains_key(&norm)
            || self.pinned_sha256_digests.contains_key(&norm);
        if is_pinned {
            return self.check_pinned_test_edit(&norm, new_content);
        }
        if matches_test_path_or_globs(&norm, test_globs) {
            return Ok(());
        }
        if !self.characterization_green {
            return Err(format!(
                "RefactorPure vetoes non-test edit to '{norm}' before characterization_green baseline holds"
            ));
        }
        Ok(())
    }

    fn check_pinned_test_edit(&self, norm: &str, new_content: Option<&str>) -> Result<(), String> {
        let Some(src) = new_content else {
            return Err(format!(
                "RefactorPure vetoes unverified edit to pinned test file '{norm}'"
            ));
        };
        if let Some(expected_file_sha) = self.pinned_sha256_digests.get(norm)
            && sha256_hex(src.as_bytes()) == *expected_file_sha
        {
            return Ok(());
        }

        let new_lines = extract_assertion_lines(src);
        if let Some(&pinned_count) = self.pinned_assertion_counts.get(norm) {
            return self.verify_known_prefix_count(norm, &new_lines, pinned_count);
        }
        self.verify_unknown_prefix_count(norm, &new_lines)
    }

    fn verify_known_prefix_count(
        &self,
        norm: &str,
        new_lines: &[&str],
        pinned_count: usize,
    ) -> Result<(), String> {
        if new_lines.len() < pinned_count {
            return Err(format!(
                "RefactorPure vetoes edit to '{norm}': deleted {} pinned characterization assertion(s)",
                pinned_count - new_lines.len()
            ));
        }
        let prefix = &new_lines[..pinned_count];
        if let Some(&expected_fnv) = self.pinned_assertion_hashes.get(norm)
            && fnv1a_64_lines(prefix) != expected_fnv
        {
            return Err(format!(
                "RefactorPure vetoes edit to '{norm}': existing pinned FNV-1a assertion digest altered"
            ));
        }
        if let Some(expected_sha) = self.pinned_assertion_sha256.get(norm)
            && sha256_assertion_lines(prefix) != *expected_sha
        {
            return Err(format!(
                "RefactorPure vetoes edit to '{norm}': existing pinned SHA-256 assertion digest altered"
            ));
        }
        Ok(())
    }

    fn verify_unknown_prefix_count(&self, norm: &str, new_lines: &[&str]) -> Result<(), String> {
        let Some(&expected_fnv) = self.pinned_assertion_hashes.get(norm) else {
            return Err(format!(
                "RefactorPure vetoes edit to '{norm}': pinned file SHA-256 digest altered"
            ));
        };
        for prefix_len in 0..=new_lines.len() {
            if fnv1a_64_lines(&new_lines[..prefix_len]) == expected_fnv {
                return Ok(());
            }
        }
        Err(format!(
            "RefactorPure vetoes edit to '{norm}': existing pinned assertion prefix digest altered"
        ))
    }
}

fn decode_refactor_lease_json(val: &JsonValue) -> Result<RefactorLease, CoreError> {
    let obj = val.as_object().ok_or_else(|| {
        CoreError::InvalidJson("RefactorLease root must be a JSON object".to_string())
    })?;
    let characterization_green = obj
        .get("characterizationGreen")
        .or_else(|| obj.get("characterization_green"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let pinned_assertion_hashes = decode_u64_map(
        obj.get("pinnedAssertionHashes")
            .or_else(|| obj.get("pinned_assertion_hashes")),
    )?;
    let pinned_sha256_digests = decode_string_map(
        obj.get("pinnedSha256Digests")
            .or_else(|| obj.get("pinned_sha256_digests")),
    )?;
    let pinned_assertion_sha256 = decode_string_map(
        obj.get("pinnedAssertionSha256")
            .or_else(|| obj.get("pinned_assertion_sha256")),
    )?;
    let pinned_assertion_counts = decode_usize_map(
        obj.get("pinnedAssertionCounts")
            .or_else(|| obj.get("pinned_assertion_counts")),
    )?;
    Ok(RefactorLease {
        characterization_green,
        pinned_assertion_hashes,
        pinned_sha256_digests,
        pinned_assertion_sha256,
        pinned_assertion_counts,
    })
}

fn decode_string_map(val: Option<&JsonValue>) -> Result<BTreeMap<String, String>, CoreError> {
    let Some(v) = val else {
        return Ok(BTreeMap::new());
    };
    let obj = v
        .as_object()
        .ok_or_else(|| CoreError::InvalidJson("expected JSON string map".to_string()))?;
    let mut out = BTreeMap::new();
    for (k, item) in obj {
        let s = item
            .as_str()
            .ok_or_else(|| CoreError::InvalidJson("expected string map value".to_string()))?;
        out.insert(k.clone(), s.to_string());
    }
    Ok(out)
}

fn decode_u64_map(val: Option<&JsonValue>) -> Result<BTreeMap<String, u64>, CoreError> {
    let Some(v) = val else {
        return Ok(BTreeMap::new());
    };
    let obj = v
        .as_object()
        .ok_or_else(|| CoreError::InvalidJson("expected JSON u64 map".to_string()))?;
    let mut out = BTreeMap::new();
    for (k, item) in obj {
        let parsed = match item {
            JsonValue::Int(n) => u64::try_from(*n)
                .map_err(|_| CoreError::InvalidJson("negative u64 digest".to_string()))?,
            JsonValue::Str(s) => {
                let hex = s.trim().trim_start_matches("0x");
                u64::from_str_radix(hex, 16)
                    .map_err(|_| CoreError::InvalidJson("invalid hex u64 digest".to_string()))?
            }
            _ => {
                return Err(CoreError::InvalidJson(
                    "expected int or hex u64".to_string(),
                ));
            }
        };
        out.insert(k.clone(), parsed);
    }
    Ok(out)
}

fn decode_usize_map(val: Option<&JsonValue>) -> Result<BTreeMap<String, usize>, CoreError> {
    let Some(v) = val else {
        return Ok(BTreeMap::new());
    };
    let obj = v
        .as_object()
        .ok_or_else(|| CoreError::InvalidJson("expected JSON usize map".to_string()))?;
    let mut out = BTreeMap::new();
    for (k, item) in obj {
        let count = item
            .as_i64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| CoreError::InvalidJson("expected non-negative count".to_string()))?;
        out.insert(k.clone(), count);
    }
    Ok(out)
}

/// Computes a deterministic 64-bit FNV-1a hash over trimmed `assert` and `expect(` lines
/// in `test_src` (ignoring blank and pure-comment lines).
#[must_use]
pub fn hash_assertion_lines(test_src: &str) -> u64 {
    let lines = extract_assertion_lines(test_src);
    fnv1a_64_lines(&lines)
}

/// Evaluates the `Stop` / commit gate for refactoring discipline:
/// - Hard-blocks (`Err`) `refactor` commits when `public_contract_changed` is `true`.
/// - Emits (`Ok(Some(advisory))`) the 4-slice `[1/4 seam] -> [2/4 dual-verify] -> [3/4 cutover] -> [4/4 gc]`
///   decomposition advisory when `net_non_mechanical_loc > 250` across `touched_modules >= 3`.
/// - Returns `Ok(None)` otherwise.
pub fn verify_stop_gate(
    commit_subject: &str,
    public_contract_changed: bool,
    net_non_mechanical_loc: usize,
    touched_modules: usize,
) -> Result<Option<String>, String> {
    if is_refactor_commit_subject(commit_subject) && public_contract_changed {
        return Err(
            "RefactorPure stop gate blocked commit: `refactor` commits must preserve public contracts (public_contract_changed == true)"
                .to_string(),
        );
    }
    if net_non_mechanical_loc > STACKED_SLICE_LOC_CEILING
        && touched_modules >= STACKED_SLICE_MIN_MODULES
    {
        return Ok(Some(format!(
            "Stacked-PR decomposition advisory ({net_non_mechanical_loc} non-mechanical LOC across {touched_modules} modules exceeds {STACKED_SLICE_LOC_CEILING} LOC): split into {FOUR_SLICE_ADVISORY_CHAIN}"
        )));
    }
    Ok(None)
}

fn is_refactor_commit_subject(commit_subject: &str) -> bool {
    let lower = commit_subject.trim().to_ascii_lowercase();
    lower == "refactor"
        || lower.starts_with("refactor:")
        || lower.starts_with("refactor(")
        || lower.starts_with("refactor!:")
        || lower.starts_with("refactor ")
}

fn extract_assertion_lines(test_src: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for raw_line in test_src.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || is_comment_line(trimmed) {
            continue;
        }
        if is_assertion_line(trimmed) {
            out.push(trimmed);
        }
    }
    out
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
}

fn is_assertion_line(trimmed: &str) -> bool {
    trimmed.contains("expect(") || contains_assert_keyword(trimmed)
}

fn contains_assert_keyword(line: &str) -> bool {
    let bytes = line.as_bytes();
    let needle = b"assert";
    if bytes.len() < needle.len() {
        return false;
    }
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle && is_valid_assert_occurrence(bytes, i) {
            return true;
        }
        i += 1;
    }
    false
}

fn is_valid_assert_occurrence(bytes: &[u8], start: usize) -> bool {
    let prev_ok = if start == 0 {
        true
    } else {
        let prev = bytes[start - 1];
        prev == b'_' || !prev.is_ascii_alphanumeric()
    };
    if !prev_ok {
        return false;
    }
    let after = bytes.get(start + 6).copied();
    matches!(
        after,
        Some(b'!' | b'_' | b'(' | b'.' | b' ' | b'E' | b'T' | b'F' | b'N' | b'S' | b'R')
    )
}

fn fnv1a_64_lines(lines: &[&str]) -> u64 {
    let mut hash = FNV1A_64_OFFSET_BASIS;
    for line in lines {
        for &byte in line.as_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV1A_64_PRIME);
        }
        hash ^= u64::from(b'\n');
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

fn sha256_assertion_lines(lines: &[&str]) -> String {
    let mut joined = String::new();
    for line in lines {
        joined.push_str(line);
        joined.push('\n');
    }
    sha256_hex(joined.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_assertion_lines_is_deterministic_and_whitespace_trimmed() {
        let src_a = "\
fn t() {
    let x = compute(2, 3);
    // assert_eq!(x, 999);
    assert_eq!(x, 5);
    expect(result).toBe(true);
}
";
        let src_b = "\
fn t_renamed() {
    let renamed = compute(2, 3);
        assert_eq!(x, 5);
        expect(result).toBe(true);
}
";
        let src_mutated = "\
fn t() {
    assert_eq!(x, 6);
    expect(result).toBe(true);
}
";

        let h_a = hash_assertion_lines(src_a);
        let h_b = hash_assertion_lines(src_b);
        let h_mut = hash_assertion_lines(src_mutated);

        assert_ne!(h_a, FNV1A_64_OFFSET_BASIS);
        assert_eq!(
            h_a, h_b,
            "trimming and non-assertion lines must not drift hash"
        );
        assert_ne!(
            h_a, h_mut,
            "mutating an assertion value must change FNV-1a hash"
        );
    }

    #[test]
    fn vetoes_non_test_edits_before_characterization_green_and_permits_after() {
        let mut lease = RefactorLease::new();
        assert!(!lease.characterization_green);

        // New characterization test files are permitted before characterization_green
        assert!(
            lease
                .check_pre_tool_edit("tests/char_baseline_test.rs", Some("assert_eq!(f(1), 2);"))
                .is_ok()
        );

        // Non-test implementation edits are vetoed until characterization_green is true
        assert!(
            lease
                .check_pre_tool_edit(
                    "crates/engine/src/lib.rs",
                    Some("pub fn f(x: i32) -> i32 { x + 1 }")
                )
                .is_err()
        );

        lease.mark_characterization_green();
        assert!(
            lease
                .check_pre_tool_edit(
                    "crates/engine/src/lib.rs",
                    Some("pub fn f(x: i32) -> i32 { x + 1 }")
                )
                .is_ok()
        );
    }

    #[test]
    fn vetoes_pinned_assertion_mutation_while_permitting_additive_assertions_and_new_test_files() {
        let baseline = "\
#[test]
fn baseline_behavior() {
    assert_eq!(parse(\"42\"), Ok(42));
    assert!(parse(\"bad\").is_err());
}
";
        let mut lease = RefactorLease::new();
        lease.pin_test_file("tests/parser_test.rs", baseline);
        lease.mark_characterization_green();

        // Identical content passes
        assert!(
            lease
                .check_pre_tool_edit("tests/parser_test.rs", Some(baseline))
                .is_ok()
        );

        // Additive test preserving existing pinned assertion prefix passes
        let additive = "\
#[test]
fn baseline_behavior() {
    assert_eq!(parse(\"42\"), Ok(42));
    assert!(parse(\"bad\").is_err());
}

#[test]
fn extra_characterization_edge_case() {
    assert_eq!(parse(\"0\"), Ok(0));
}
";
        assert!(
            lease
                .check_pre_tool_edit("tests/parser_test.rs", Some(additive))
                .is_ok()
        );

        // Brand-new test file passes
        assert!(
            lease
                .check_pre_tool_edit("tests/extra_spec.rs", Some("assert_eq!(1, 1);"))
                .is_ok()
        );

        // Altering an existing pinned assertion is vetoed
        let altered = "\
#[test]
fn baseline_behavior() {
    assert_eq!(parse(\"42\"), Ok(43));
    assert!(parse(\"bad\").is_err());
}
";
        assert!(
            lease
                .check_pre_tool_edit("tests/parser_test.rs", Some(altered))
                .is_err()
        );

        // Deleting an existing pinned assertion is vetoed
        let deleted = "\
#[test]
fn baseline_behavior() {
    assert_eq!(parse(\"42\"), Ok(42));
}
";
        assert!(
            lease
                .check_pre_tool_edit("tests/parser_test.rs", Some(deleted))
                .is_err()
        );

        // Missing content on a pinned file fails closed
        assert!(
            lease
                .check_pre_tool_edit("tests/parser_test.rs", None)
                .is_err()
        );
    }

    #[test]
    fn manual_struct_pinned_hash_still_supports_prefix_verification() {
        let baseline = "assert_eq!(a(), 1);\nexpect(b()).toBe(2);\n";
        let mut lease = RefactorLease {
            characterization_green: true,
            ..RefactorLease::default()
        };
        lease.pinned_assertion_hashes.insert(
            "src/widget.spec.ts".to_string(),
            hash_assertion_lines(baseline),
        );

        let extended = "assert_eq!(a(), 1);\nexpect(b()).toBe(2);\nexpect(c()).toBe(3);\n";
        assert!(
            lease
                .check_pre_tool_edit("src/widget.spec.ts", Some(extended))
                .is_ok()
        );

        let broken = "assert_eq!(a(), 9);\nexpect(b()).toBe(2);\n";
        assert!(
            lease
                .check_pre_tool_edit("src/widget.spec.ts", Some(broken))
                .is_err()
        );
    }

    #[test]
    fn verify_stop_gate_blocks_contract_drift_on_refactor_and_emits_four_slice_advisory() {
        // Refactor commits changing public contracts are blocked
        assert!(verify_stop_gate("refactor: flatten ast nodes", true, 40, 1).is_err());
        assert!(verify_stop_gate("refactor(gates): rename fields", true, 120, 2).is_err());
        assert!(verify_stop_gate("refactor!: drop old method", true, 10, 1).is_err());

        // Non-refactor commits changing public contracts are permitted
        assert_eq!(
            verify_stop_gate("feat(gates): add Stage-3 AST VM", true, 180, 2).unwrap(),
            None
        );

        // Pure refactor <= 250 LOC or < 3 modules passes with no advisory
        assert_eq!(
            verify_stop_gate("refactor: extract helper", false, 250, 4).unwrap(),
            None
        );
        assert_eq!(
            verify_stop_gate("refactor: local cleanup", false, 400, 2).unwrap(),
            None
        );

        // > 250 non-mechanical LOC across >= 3 modules emits the 4-slice advisory
        let advisory = verify_stop_gate("refactor(core): cross-crate cleanup", false, 251, 3)
            .unwrap()
            .expect("expected 4-slice advisory");
        assert!(advisory.contains("[1/4 seam] -> [2/4 dual-verify] -> [3/4 cutover] -> [4/4 gc]"));
    }
}
