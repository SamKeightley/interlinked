//! Executable `@symbol(...)` living-spec scanner for `CONTRACT_DRIFT` detection.
//!
//! Supports both file-level bindings (`@symbol(path/to/file.rs#blake3)`) and concrete-syntax
//! symbol contract bindings (`@symbol(path/to/file.rs::symbol_name#contract_hash)`), verified
//! through `drongo-syntax`'s lossless CST `ContractHash`.

use std::fs;
use std::path::Path;

use drongo_syntax::parse_source;
use interlinked_core::config::{Posture, RepoConfig};
use interlinked_crypto::blake3_hash;

const MIN_HASH_PREFIX_LEN: usize = 8;

/// One drifted or unresolved `@symbol(...)` binding found in a Markdown spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivingSpecDrift {
    pub spec_path: String,
    pub binding: String,
    pub reason: String,
}

/// Scans Markdown files for `@symbol(path)` / `@symbol(path#blake3)` /
/// `@symbol(path::symbol#contract_hash)` bindings.
pub fn scan_living_specs(repo_root: &Path, markdown_files: &[String]) -> Vec<LivingSpecDrift> {
    let mut drifts = Vec::new();
    for rel in markdown_files {
        if !rel.ends_with(".md") {
            continue;
        }
        let Ok(text) = fs::read_to_string(repo_root.join(rel)) else {
            continue;
        };
        collect_file_drifts(repo_root, rel, &text, &mut drifts);
    }
    drifts
}

/// Applies posture policy: `team`/`foundry` treat drift as errors, otherwise warnings.
pub fn apply_living_spec_policy(
    cfg: &RepoConfig,
    drifts: &[LivingSpecDrift],
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    for drift in drifts {
        let msg = format!(
            "CONTRACT_DRIFT in {}: @symbol({}) {}",
            drift.spec_path, drift.binding, drift.reason
        );
        if matches!(cfg.posture, Posture::Team | Posture::Foundry) {
            errors.push(msg);
        } else {
            warnings.push(msg);
        }
    }
}

fn collect_file_drifts(
    repo_root: &Path,
    spec_path: &str,
    text: &str,
    drifts: &mut Vec<LivingSpecDrift>,
) {
    let mut rest = text;
    while let Some(start) = rest.find("@symbol(") {
        rest = &rest[start + 8..];
        let Some(end) = rest.find(')') else {
            break;
        };
        let binding = rest[..end].trim();
        rest = &rest[end + 1..];
        if binding.is_empty() || !looks_like_binding(binding) {
            continue;
        }
        if let Some(reason) = drift_reason(repo_root, binding) {
            drifts.push(LivingSpecDrift {
                spec_path: spec_path.to_string(),
                binding: binding.to_string(),
                reason,
            });
        }
    }
}

fn looks_like_binding(binding: &str) -> bool {
    let target = binding.split('#').next().unwrap_or(binding).trim();
    if target.is_empty() || target.contains("...") || target.contains('<') || target.contains('>') {
        return false;
    }
    let path = target.split("::").next().unwrap_or(target).trim();
    if path.is_empty() || path.contains(char::is_whitespace) {
        return false;
    }
    path.contains('/') || path.contains('.')
}

fn drift_reason(repo_root: &Path, binding: &str) -> Option<String> {
    let (target_part, hash_part) = match binding.split_once('#') {
        Some((target, hash)) => (target.trim(), Some(hash.trim())),
        None => (binding.trim(), None),
    };
    let (path_part, symbol_part) = match target_part.split_once("::") {
        Some((path, sym)) => (path.trim(), Some(sym.trim())),
        None => (target_part, None),
    };
    if !is_safe_relative_path(path_part) {
        return Some("has an invalid path".to_string());
    }
    let target = repo_root.join(path_part);
    if let Some(symbol_spec) = symbol_part {
        if target.is_dir() {
            return crate_dir_symbol_drift_reason(repo_root, path_part, symbol_spec, hash_part);
        }
        let Ok(bytes) = fs::read(&target) else {
            return Some("target is missing".to_string());
        };
        return symbol_drift_reason(path_part, &bytes, symbol_spec, hash_part);
    }
    let Ok(bytes) = fs::read(&target) else {
        return Some("target is missing".to_string());
    };
    let expected = hash_part?;
    verify_digest_match(expected, &blake3_hash(&bytes), "file hash")
}

fn crate_dir_symbol_drift_reason(
    repo_root: &Path,
    crate_rel: &str,
    symbol_spec: &str,
    hash_part: Option<&str>,
) -> Option<String> {
    let segments: Vec<&str> = symbol_spec.split("::").filter(|s| !s.is_empty()).collect();
    let Some((&sym_name, mod_segs)) = segments.split_last() else {
        return Some("has an empty symbol name".to_string());
    };
    if mod_segs.iter().any(|s| !is_safe_relative_path(s)) {
        return Some("has an invalid module path".to_string());
    }
    let candidates = resolve_crate_module_candidates(crate_rel, mod_segs);
    for rel_file in candidates {
        if let Ok(bytes) = fs::read(repo_root.join(&rel_file)) {
            return symbol_drift_reason(&rel_file, &bytes, sym_name, hash_part);
        }
    }
    Some(format!(
        "module target for '{symbol_spec}' is missing under {crate_rel}"
    ))
}

fn resolve_crate_module_candidates(crate_rel: &str, mod_segs: &[&str]) -> Vec<String> {
    if mod_segs.is_empty() {
        return vec![
            format!("{crate_rel}/src/lib.rs"),
            format!("{crate_rel}/src/main.rs"),
        ];
    }
    let joined = mod_segs.join("/");
    vec![
        format!("{crate_rel}/src/{joined}.rs"),
        format!("{crate_rel}/src/{joined}/mod.rs"),
    ]
}

fn symbol_drift_reason(
    path_part: &str,
    bytes: &[u8],
    symbol_name: &str,
    hash_part: Option<&str>,
) -> Option<String> {
    if symbol_name.is_empty() {
        return Some("has an empty symbol name".to_string());
    }
    let Ok(src) = std::str::from_utf8(bytes) else {
        return Some("target is not valid UTF-8".to_string());
    };
    let parsed = parse_source(path_part, src);
    let matched = parsed.symbols.iter().find(|sym| {
        if sym.name == symbol_name {
            return true;
        }
        sym.parent_scope
            .as_deref()
            .is_some_and(|scope| format!("{scope}::{}", sym.name) == symbol_name)
    });
    let Some(sym) = matched else {
        return Some(format!("symbol '{symbol_name}' not found in {path_part}"));
    };
    let expected = hash_part?;
    verify_digest_match(expected, &sym.contract_hash, "contract hash")
}

fn verify_digest_match(expected: &str, actual_bytes: &[u8; 32], label: &str) -> Option<String> {
    if expected.len() < MIN_HASH_PREFIX_LEN
        || expected.len() > 64
        || !expected.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Some(format!("has malformed {label} '{expected}'"));
    }
    let actual = hex_lower(actual_bytes);
    let expected_lower = expected.to_ascii_lowercase();
    if actual.starts_with(&expected_lower) {
        None
    } else {
        Some(format!(
            "{label} mismatch (expected {expected}, got {actual})"
        ))
    }
}

fn is_safe_relative_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.starts_with('\\')
        && !path.contains("..")
        && !path.contains(':')
}

fn hex_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_spec_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "living-spec-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn detects_missing_and_hash_mismatch_bindings() {
        let dir = temp_spec_dir("files");
        fs::create_dir_all(dir.join("docs")).unwrap();
        fs::write(dir.join("docs/live.md"), b"hello").unwrap();
        fs::write(
            dir.join("SPEC.md"),
            "@symbol(docs/live.md)\n@symbol(docs/missing.md)\n@symbol(docs/live.md#deadbeef)\n",
        )
        .unwrap();
        let drifts = scan_living_specs(&dir, &["SPEC.md".into()]);
        assert_eq!(drifts.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verifies_drongo_syntax_symbol_contract_hash_and_detects_signature_drift() {
        let dir = temp_spec_dir("symbols");
        fs::create_dir_all(dir.join("src")).unwrap();
        let src_v1 = "pub fn compute_fee(amount: u64) -> u64 {\n    amount + 1\n}\n";
        fs::write(dir.join("src/billing.rs"), src_v1).unwrap();

        let parsed = parse_source("src/billing.rs", src_v1);
        let sym = parsed
            .symbols
            .iter()
            .find(|s| s.name == "compute_fee")
            .unwrap();
        let prefix = &hex_lower(&sym.contract_hash)[..16];

        let spec = format!(
            "Checks @symbol(src/billing.rs::compute_fee#{prefix}) and @symbol(src/billing.rs::missing_fn)\n"
        );
        fs::write(dir.join("SPEC.md"), &spec).unwrap();

        let drifts_v1 = scan_living_specs(&dir, &["SPEC.md".into()]);
        assert_eq!(drifts_v1.len(), 1);
        assert!(drifts_v1[0].reason.contains("missing_fn"));

        // Body-only refactor must preserve contract_hash (zero false drift).
        let src_body_edit =
            "pub fn compute_fee(amount: u64) -> u64 {\n    amount.saturating_add(2)\n}\n";
        fs::write(dir.join("src/billing.rs"), src_body_edit).unwrap();
        let drifts_v2 = scan_living_specs(&dir, &["SPEC.md".into()]);
        assert_eq!(drifts_v2.len(), 1);
        assert!(drifts_v2[0].reason.contains("missing_fn"));

        // Signature mutation MUST trip CONTRACT_DRIFT on compute_fee.
        let src_sig_edit =
            "pub fn compute_fee(amount: u64, currency: u16) -> u64 {\n    amount\n}\n";
        fs::write(dir.join("src/billing.rs"), src_sig_edit).unwrap();
        let drifts_v3 = scan_living_specs(&dir, &["SPEC.md".into()]);
        assert_eq!(drifts_v3.len(), 2);
        assert!(
            drifts_v3
                .iter()
                .any(|d| d.binding.contains("compute_fee") && d.reason.contains("contract hash"))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_crate_directory_module_symbol_bindings() {
        let dir = temp_spec_dir("crate-mod");
        fs::create_dir_all(dir.join("crates/demo/src")).unwrap();
        fs::write(
            dir.join("crates/demo/src/bandit.rs"),
            "pub struct LinUcbBandit {\n    pub alpha: u64,\n}\n",
        )
        .unwrap();
        fs::write(
            dir.join("SPEC.md"),
            "@symbol(crates/demo::bandit::LinUcbBandit)\n@symbol(crates/demo::bandit::MissingType)\n",
        )
        .unwrap();
        let drifts = scan_living_specs(&dir, &["SPEC.md".into()]);
        assert_eq!(drifts.len(), 1);
        assert!(drifts[0].reason.contains("MissingType"));
        let _ = fs::remove_dir_all(&dir);
    }
}
