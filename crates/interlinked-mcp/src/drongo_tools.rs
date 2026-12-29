//! Pure-Rust surgical MCP tool handlers backed by `interlinked-core` hotspot telemetry,
//! `orchestration_calculus` Bayesian Ochiai SBFL, `drongo-syntax` lossless Red/Green CSTs,
//! and `drongo-fs` cache-preserving atomic persistence (`DRG-01`, `DRG-02`).

mod typestate_guard;

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use drongo_fs::atomic_write_preserving_cache;
use drongo_syntax::{
    Language, ParsedFile, SymbolCaps, SymbolId, SymbolKind, SymbolNode, TokenKind, lex_spans,
    parse_source, reconstruct,
};
use interlinked_core::fs_walk::read_utf8_bounded_single_open;
use interlinked_core::hotspot_scanner::scan_repo_hotspots;
use interlinked_core::json::JsonValue;
use interlinked_core::util::canonicalize_confined;
use interlinked_cortex::token_budget::estimate_bpe_tokens;

use typestate_guard::enforce_write_policy_and_leases;
pub use typestate_guard::interlinked_transition;

use crate::orchestration_calculus::{
    TestRunSpectrum, localize_fault_ochiai, localize_fault_ochiai_with_priors,
};

/// Default git history window (in days) for `interlinked_hotspots`.
pub const DEFAULT_HOTSPOT_DAYS: u32 = 90;
/// Default maximum ranked files returned by `interlinked_hotspots`.
pub const DEFAULT_HOTSPOT_LIMIT: usize = 20;
const MAX_HOTSPOT_DAYS: u32 = 3_650;
const MAX_HOTSPOT_LIMIT: usize = 200;

/// Default maximum ranked suspects returned by `interlinked_fault_localize`.
pub const DEFAULT_OCHIAI_TOP_K: usize = 10;
const MAX_OCHIAI_TOP_K: usize = 200;

const MAX_CST_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SIGNATURE_PREVIEW_CHARS: usize = 160;

/// Structured error classifying invalid MCP arguments vs. runtime/guard rejections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrongoToolError {
    InvalidParams(String),
    Execution(String),
}

impl fmt::Display for DrongoToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParams(msg) | Self::Execution(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for DrongoToolError {}

/// Handler for `interlinked_hotspots`: ranks repository files by git commit churn,
/// bugfix commit density, and logarithmic lexical branch complexity.
pub fn interlinked_hotspots(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<JsonValue, DrongoToolError> {
    let days = parse_optional_positive_u32(args, "days", DEFAULT_HOTSPOT_DAYS, MAX_HOTSPOT_DAYS)?;
    let limit =
        parse_optional_positive_usize(args, "limit", DEFAULT_HOTSPOT_LIMIT, MAX_HOTSPOT_LIMIT)?;

    let hotspots = scan_repo_hotspots(repo_root, days, limit)
        .map_err(|err| DrongoToolError::Execution(err.to_string()))?;

    let items: Vec<JsonValue> = hotspots.iter().map(|h| h.to_json()).collect();
    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert("days".to_string(), JsonValue::Int(i64::from(days)));
    root.insert(
        "limit".to_string(),
        JsonValue::Int(i64::try_from(limit).unwrap_or(i64::MAX)),
    );
    root.insert(
        "count".to_string(),
        JsonValue::Int(i64::try_from(items.len()).unwrap_or(i64::MAX)),
    );
    root.insert("hotspots".to_string(), JsonValue::Array(items));
    Ok(JsonValue::Object(root))
}

/// Handler for `interlinked_fault_localize`: computes Bayesian Ochiai SBFL rankings
/// over pass/fail test coverage spectra.
pub fn interlinked_fault_localize(args: Option<&JsonValue>) -> Result<JsonValue, DrongoToolError> {
    let Some(args_obj) = args else {
        return Err(DrongoToolError::InvalidParams(
            "Missing arguments object for interlinked_fault_localize.".to_string(),
        ));
    };

    let runs_val = args_obj
        .get("runs")
        .or_else(|| args_obj.get("spectrum"))
        .ok_or_else(|| {
            DrongoToolError::InvalidParams(
                "Missing required array argument 'runs' for interlinked_fault_localize."
                    .to_string(),
            )
        })?;
    let spectrum = parse_spectrum_array(runs_val)?;

    let top_k = if args_obj.get("top_k").is_some() {
        parse_optional_positive_usize(args, "top_k", DEFAULT_OCHIAI_TOP_K, MAX_OCHIAI_TOP_K)?
    } else {
        parse_optional_positive_usize(args, "limit", DEFAULT_OCHIAI_TOP_K, MAX_OCHIAI_TOP_K)?
    };
    let priors = parse_optional_priors(args_obj.get("priors"))?;

    let failed_runs = spectrum.iter().filter(|r| !r.passed).count();
    let suspects = if priors.is_empty() {
        localize_fault_ochiai(&spectrum, top_k)
    } else {
        localize_fault_ochiai_with_priors(&spectrum, &priors, top_k)
    };

    let suspects_json: Vec<JsonValue> = suspects.iter().map(|s| s.to_json()).collect();
    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert(
        "totalRuns".to_string(),
        JsonValue::Int(i64::try_from(spectrum.len()).unwrap_or(i64::MAX)),
    );
    root.insert(
        "failedRuns".to_string(),
        JsonValue::Int(i64::try_from(failed_runs).unwrap_or(i64::MAX)),
    );
    root.insert(
        "count".to_string(),
        JsonValue::Int(i64::try_from(suspects_json.len()).unwrap_or(i64::MAX)),
    );
    root.insert("suspects".to_string(), JsonValue::Array(suspects_json));
    Ok(JsonValue::Object(root))
}

/// Handler for `interlinked_query_symbol_contract`: parses a confined repository file via
/// [`drongo_syntax::parse_source`] and returns compact `SymbolId`, `SymbolKind`,
/// `contract_hash`, `body_hash`, `caps`, and `callees` contracts without full symbol bodies.
pub fn interlinked_query_symbol_contract(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<JsonValue, DrongoToolError> {
    let (rel_path, source) = load_target_source(repo_root, args)?;
    let symbol_filter = optional_trimmed_str(args, "symbol");

    let parsed = parse_source(&rel_path, &source);
    let matched: Vec<&SymbolNode> = parsed
        .symbols
        .iter()
        .filter(|sym| symbol_filter.is_none_or(|q| matches_symbol_query(sym, q)))
        .collect();

    if let Some(query) = symbol_filter
        && matched.is_empty()
    {
        return Err(DrongoToolError::Execution(format!(
            "Symbol '{query}' not found in '{rel_path}'."
        )));
    }

    let symbols_json: Vec<JsonValue> = matched
        .iter()
        .map(|node| symbol_contract_to_json(node))
        .collect();
    let full_source_tokens = estimate_bpe_tokens(&source);
    let contract_payload = JsonValue::Array(symbols_json);
    let contract_tokens = estimate_bpe_tokens(&contract_payload.to_compact_string());

    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert("path".to_string(), JsonValue::Str(rel_path));
    root.insert(
        "totalBytes".to_string(),
        JsonValue::Int(i64::try_from(parsed.total_bytes).unwrap_or(i64::MAX)),
    );
    root.insert(
        "totalLines".to_string(),
        JsonValue::Int(i64::try_from(parsed.total_lines).unwrap_or(i64::MAX)),
    );
    root.insert(
        "symbolCount".to_string(),
        JsonValue::Int(i64::try_from(matched.len()).unwrap_or(i64::MAX)),
    );
    root.insert(
        "fullSourceTokens".to_string(),
        JsonValue::Int(i64::try_from(full_source_tokens).unwrap_or(i64::MAX)),
    );
    root.insert(
        "contractTokens".to_string(),
        JsonValue::Int(i64::try_from(contract_tokens).unwrap_or(i64::MAX)),
    );
    root.insert("symbols".to_string(), contract_payload);
    Ok(JsonValue::Object(root))
}

/// Handler for `interlinked_submit_ast_patch`: splices a symbol replacement by `SymbolId` or
/// name, verifies [`drongo_syntax::reconstruct`] lossless integrity (`DRG-01`) and
/// [`SymbolCaps::FROZEN_WIRE`] / [`SymbolCaps::FORBID_UNSAFE`] guards (`DRG-02`), and
/// optionally persists via [`drongo_fs::atomic_write_preserving_cache`].
pub fn interlinked_submit_ast_patch(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<JsonValue, DrongoToolError> {
    let rel_path = required_trimmed_str(args, "path")?;
    let target_query = optional_trimmed_str(args, "target")
        .or_else(|| optional_trimmed_str(args, "symbol_id"))
        .or_else(|| optional_trimmed_str(args, "symbol"))
        .ok_or_else(|| {
            DrongoToolError::InvalidParams(
                "Missing required string argument 'target' (SymbolId hex or symbol name)."
                    .to_string(),
            )
        })?;
    let raw_replacement = args
        .and_then(|a| a.get("replacement"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            DrongoToolError::InvalidParams(
                "Missing required non-empty string argument 'replacement'.".to_string(),
            )
        })?;
    let expected_body_hex = optional_trimmed_str(args, "expected_body_hash");
    let should_write = parse_optional_bool(args, "write", false)?;

    let confined = canonicalize_confined(repo_root, Path::new(rel_path))
        .map_err(|err| DrongoToolError::Execution(err.to_string()))?;
    let original_src =
        read_utf8_bounded_single_open(&confined, MAX_CST_FILE_BYTES).ok_or_else(|| {
            DrongoToolError::Execution(format!("Unable to read UTF-8 source file '{rel_path}'."))
        })?;

    let mut parsed = parse_source(rel_path, &original_src);
    verify_lossless_roundtrip(&parsed, &original_src, "pre-patch")?;

    let target_idx = resolve_unique_symbol_index(&parsed.symbols, target_query, rel_path)?;
    let old_sym = parsed.symbols[target_idx].clone();
    verify_expected_body_hash(&old_sym, expected_body_hex)?;

    let normalized_rep = normalize_trailing_newline(raw_replacement, &old_sym.trailing_trivia);
    let lang = Language::detect(rel_path, &original_src);
    let new_sym_preview = validate_replacement_and_drg02(rel_path, lang, &old_sym, normalized_rep)?;

    parsed.symbols[target_idx].raw_source = normalized_rep.to_string();
    let patched_src = splice_and_verify_patched_buffer(
        rel_path,
        &original_src,
        &parsed,
        old_sym.byte_range,
        normalized_rep,
        &old_sym,
    )?;

    let (written, cache_noop) = if should_write {
        enforce_write_policy_and_leases(repo_root, rel_path, &patched_src)?;
        let did_write = atomic_write_preserving_cache(&confined, patched_src.as_bytes())
            .map_err(|err| DrongoToolError::Execution(err.to_string()))?;
        (did_write, !did_write)
    } else {
        (false, false)
    };

    Ok(build_patch_receipt_json(
        rel_path,
        &old_sym,
        &new_sym_preview,
        patched_src.len(),
        written,
        cache_noop,
    ))
}

/// Handler for `interlinked_get_shard`: extracts a single CST symbol declaration source +
/// contract shard (and optional in-file callee contracts) without loading the entire file into context.
pub fn interlinked_get_shard(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<JsonValue, DrongoToolError> {
    let (rel_path, source) = load_target_source(repo_root, args)?;
    let symbol_query = optional_trimmed_str(args, "symbol")
        .or_else(|| optional_trimmed_str(args, "target"))
        .or_else(|| optional_trimmed_str(args, "symbol_id"))
        .ok_or_else(|| {
            DrongoToolError::InvalidParams(
                "Missing required string argument 'symbol' (SymbolId hex or symbol name)."
                    .to_string(),
            )
        })?;
    let include_callees = parse_optional_bool(args, "include_callees", false)?;

    let parsed = parse_source(&rel_path, &source);
    let idx = resolve_unique_symbol_index(&parsed.symbols, symbol_query, &rel_path)?;
    let sym = &parsed.symbols[idx];

    let shard_json = symbol_shard_to_json(sym, &source);
    let callee_contracts = if include_callees {
        collect_in_file_callee_contracts(&parsed.symbols, sym)
    } else {
        Vec::new()
    };
    let full_tokens = estimate_bpe_tokens(&source);
    let shard_tokens = estimate_bpe_tokens(&sym.raw_source);

    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(true));
    root.insert("path".to_string(), JsonValue::Str(rel_path));
    root.insert(
        "includeCallees".to_string(),
        JsonValue::Bool(include_callees),
    );
    root.insert(
        "fullSourceTokens".to_string(),
        JsonValue::Int(i64::try_from(full_tokens).unwrap_or(i64::MAX)),
    );
    root.insert(
        "shardTokens".to_string(),
        JsonValue::Int(i64::try_from(shard_tokens).unwrap_or(i64::MAX)),
    );
    root.insert("shard".to_string(), shard_json);
    root.insert(
        "calleeContracts".to_string(),
        JsonValue::Array(callee_contracts),
    );
    Ok(JsonValue::Object(root))
}

fn symbol_shard_to_json(node: &SymbolNode, full_source: &str) -> JsonValue {
    let mut map = match symbol_contract_to_json(node) {
        JsonValue::Object(m) => m,
        _ => BTreeMap::new(),
    };
    let (start_line, end_line) = byte_range_to_1based_lines(full_source, node.byte_range);
    map.insert(
        "lineRange".to_string(),
        JsonValue::Array(vec![
            JsonValue::Int(i64::try_from(start_line).unwrap_or(i64::MAX)),
            JsonValue::Int(i64::try_from(end_line).unwrap_or(i64::MAX)),
        ]),
    );
    map.insert(
        "source".to_string(),
        JsonValue::Str(node.raw_source.clone()),
    );
    JsonValue::Object(map)
}

fn byte_range_to_1based_lines(source: &str, range: (usize, usize)) -> (usize, usize) {
    let start_off = range.0.min(source.len());
    let end_off = range.1.min(source.len());
    let start_line = 1 + source.as_bytes()[..start_off]
        .iter()
        .filter(|&&b| b == b'\n')
        .count();
    let trimmed_end = if end_off > start_off && source.as_bytes().get(end_off - 1) == Some(&b'\n') {
        end_off - 1
    } else {
        end_off
    };
    let end_line = 1 + source.as_bytes()[..trimmed_end]
        .iter()
        .filter(|&&b| b == b'\n')
        .count();
    (start_line, end_line.max(start_line))
}

fn collect_in_file_callee_contracts(symbols: &[SymbolNode], caller: &SymbolNode) -> Vec<JsonValue> {
    symbols
        .iter()
        .filter(|cand| cand.id != caller.id && caller.callees.iter().any(|name| name == &cand.name))
        .map(symbol_contract_to_json)
        .collect()
}

fn parse_optional_positive_u32(
    args: Option<&JsonValue>,
    key: &str,
    default: u32,
    max_val: u32,
) -> Result<u32, DrongoToolError> {
    let Some(val) = args.and_then(|a| a.get(key)) else {
        return Ok(default);
    };
    let raw = val
        .as_i64()
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&n| n >= 1)
        .ok_or_else(|| {
            DrongoToolError::InvalidParams(format!("Invalid '{key}': expected positive integer."))
        })?;
    Ok(raw.min(max_val))
}

fn parse_optional_positive_usize(
    args: Option<&JsonValue>,
    key: &str,
    default: usize,
    max_val: usize,
) -> Result<usize, DrongoToolError> {
    let Some(val) = args.and_then(|a| a.get(key)) else {
        return Ok(default);
    };
    let raw = val
        .as_i64()
        .and_then(|n| usize::try_from(n).ok())
        .filter(|&n| n >= 1)
        .ok_or_else(|| {
            DrongoToolError::InvalidParams(format!("Invalid '{key}': expected positive integer."))
        })?;
    Ok(raw.min(max_val))
}

fn parse_optional_bool(
    args: Option<&JsonValue>,
    key: &str,
    default: bool,
) -> Result<bool, DrongoToolError> {
    let Some(val) = args.and_then(|a| a.get(key)) else {
        return Ok(default);
    };
    val.as_bool().ok_or_else(|| {
        DrongoToolError::InvalidParams(format!("Invalid '{key}': expected boolean."))
    })
}

fn optional_trimmed_str<'a>(args: Option<&'a JsonValue>, key: &str) -> Option<&'a str> {
    args.and_then(|a| a.get(key))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn required_trimmed_str<'a>(
    args: Option<&'a JsonValue>,
    key: &str,
) -> Result<&'a str, DrongoToolError> {
    optional_trimmed_str(args, key).ok_or_else(|| {
        DrongoToolError::InvalidParams(format!("Missing required string argument '{key}'."))
    })
}

fn parse_spectrum_array(val: &JsonValue) -> Result<Vec<TestRunSpectrum>, DrongoToolError> {
    let Some(items) = val.as_array() else {
        return Err(DrongoToolError::InvalidParams(
            "Invalid 'runs': expected an array of test spectrum objects.".to_string(),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        out.push(parse_single_spectrum_run(item, idx)?);
    }
    Ok(out)
}

fn parse_single_spectrum_run(
    item: &JsonValue,
    idx: usize,
) -> Result<TestRunSpectrum, DrongoToolError> {
    let Some(obj) = item.as_object() else {
        return Err(DrongoToolError::InvalidParams(format!(
            "Invalid 'runs[{idx}]': expected JSON object."
        )));
    };
    let test_name = obj
        .get("test_name")
        .or_else(|| obj.get("testName"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DrongoToolError::InvalidParams(format!(
                "Invalid 'runs[{idx}]': missing non-empty string 'test_name'."
            ))
        })?
        .to_string();

    let passed = obj
        .get("passed")
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| {
            DrongoToolError::InvalidParams(format!(
                "Invalid 'runs[{idx}]': missing boolean 'passed'."
            ))
        })?;

    let syms_arr = obj
        .get("touched_symbols")
        .or_else(|| obj.get("touchedSymbols"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            DrongoToolError::InvalidParams(format!(
                "Invalid 'runs[{idx}]': missing string array 'touched_symbols'."
            ))
        })?;

    let mut touched_symbols = Vec::with_capacity(syms_arr.len());
    for sym_val in syms_arr {
        let Some(sym_str) = sym_val.as_str() else {
            return Err(DrongoToolError::InvalidParams(format!(
                "Invalid 'runs[{idx}].touched_symbols': entries must be strings."
            )));
        };
        touched_symbols.push(sym_str.to_string());
    }

    Ok(TestRunSpectrum {
        test_name,
        passed,
        touched_symbols,
    })
}

fn parse_optional_priors(
    val: Option<&JsonValue>,
) -> Result<BTreeMap<String, f64>, DrongoToolError> {
    let Some(v) = val else {
        return Ok(BTreeMap::new());
    };
    let Some(obj) = v.as_object() else {
        return Err(DrongoToolError::InvalidParams(
            "Invalid 'priors': expected JSON object mapping symbol names to numbers.".to_string(),
        ));
    };
    let mut priors = BTreeMap::new();
    for (k, raw_num) in obj {
        let weight = json_number_as_f64(raw_num).ok_or_else(|| {
            DrongoToolError::InvalidParams(format!(
                "Invalid prior weight for '{k}': expected finite number."
            ))
        })?;
        priors.insert(k.clone(), weight.clamp(0.0, 1.0));
    }
    Ok(priors)
}

fn json_number_as_f64(val: &JsonValue) -> Option<f64> {
    match val {
        JsonValue::Float(f) if f.is_finite() => Some(*f),
        JsonValue::Int(i) => Some(*i as f64),
        _ => None,
    }
}

fn load_target_source(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<(String, String), DrongoToolError> {
    if let Some(inline_content) = args
        .and_then(|a| a.get("content"))
        .and_then(JsonValue::as_str)
    {
        let virtual_path = optional_trimmed_str(args, "path").unwrap_or("inline.rs");
        return Ok((virtual_path.to_string(), inline_content.to_string()));
    }

    let rel_path = required_trimmed_str(args, "path")?;
    let confined = canonicalize_confined(repo_root, Path::new(rel_path))
        .map_err(|err| DrongoToolError::Execution(err.to_string()))?;
    let source = read_utf8_bounded_single_open(&confined, MAX_CST_FILE_BYTES).ok_or_else(|| {
        DrongoToolError::Execution(format!("Unable to read UTF-8 source file '{rel_path}'."))
    })?;
    Ok((rel_path.to_string(), source))
}

fn matches_symbol_query(node: &SymbolNode, query: &str) -> bool {
    if let Some(queried_id) = SymbolId::from_hex(query)
        && node.id == queried_id
    {
        return true;
    }
    if node.name == query {
        return true;
    }
    node.parent_scope
        .as_deref()
        .is_some_and(|parent| format!("{parent}::{}", node.name) == query)
}

fn resolve_unique_symbol_index(
    symbols: &[SymbolNode],
    query: &str,
    rel_path: &str,
) -> Result<usize, DrongoToolError> {
    let matches: Vec<usize> = symbols
        .iter()
        .enumerate()
        .filter_map(|(idx, sym)| matches_symbol_query(sym, query).then_some(idx))
        .collect();

    match matches.as_slice() {
        [single] => Ok(*single),
        [] => Err(DrongoToolError::Execution(format!(
            "Target symbol '{query}' not found in '{rel_path}'."
        ))),
        _ => Err(DrongoToolError::Execution(format!(
            "Ambiguous symbol '{query}' matched {} declarations in '{rel_path}'; specify Parent::name or 32-hex SymbolId.",
            matches.len()
        ))),
    }
}

fn verify_lossless_roundtrip(
    parsed: &ParsedFile,
    expected_src: &str,
    stage: &str,
) -> Result<(), DrongoToolError> {
    if reconstruct(parsed) != expected_src {
        return Err(DrongoToolError::Execution(format!(
            "DRG-01 lossless CST bijection check failed ({stage})."
        )));
    }
    Ok(())
}

fn verify_expected_body_hash(
    old_sym: &SymbolNode,
    expected_hex: Option<&str>,
) -> Result<(), DrongoToolError> {
    let Some(expected) = expected_hex else {
        return Ok(());
    };
    let actual = hex_encode(&old_sym.body_hash);
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(DrongoToolError::Execution(format!(
            "AGT-01 CAS conflict on '{}': expected BodyHash {expected}, observed {actual}.",
            old_sym.name
        )));
    }
    Ok(())
}

fn normalize_trailing_newline<'a>(replacement: &'a str, trailing_trivia: &str) -> &'a str {
    if trailing_trivia.starts_with("\r\n")
        && let Some(stripped) = replacement.strip_suffix("\r\n")
    {
        return stripped;
    }
    if (trailing_trivia.starts_with('\n') || trailing_trivia.starts_with("\r\n"))
        && let Some(stripped) = replacement.strip_suffix('\n')
    {
        return stripped.strip_suffix('\r').unwrap_or(stripped);
    }
    replacement
}

fn validate_replacement_and_drg02(
    rel_path: &str,
    lang: Language,
    old_sym: &SymbolNode,
    replacement: &str,
) -> Result<SymbolNode, DrongoToolError> {
    if old_sym.caps.contains(SymbolCaps::FORBID_UNSAFE)
        && contains_forbidden_unsafe_token(lang, replacement)
    {
        return Err(DrongoToolError::Execution(format!(
            "DRG-02 violation on '{}': symbol carries FORBID_UNSAFE; unsafe token or allow(unsafe_code) is forbidden.",
            old_sym.name
        )));
    }

    let rep_parsed = parse_source(rel_path, replacement);
    verify_lossless_roundtrip(&rep_parsed, replacement, "replacement-snippet")?;
    if !rep_parsed.leading_trivia.trim().is_empty() || rep_parsed.symbols.len() != 1 {
        return Err(DrongoToolError::Execution(format!(
            "Replacement for '{}' must parse to exactly 1 declaration (found {}).",
            old_sym.name,
            rep_parsed.symbols.len()
        )));
    }
    let Some(new_sym) = rep_parsed.symbols.into_iter().next() else {
        return Err(DrongoToolError::Execution(
            "Replacement produced empty symbol list.".to_string(),
        ));
    };
    if old_sym.caps.contains(SymbolCaps::FROZEN_WIRE)
        && (new_sym.contract_hash != old_sym.contract_hash
            || !new_sym.caps.contains(SymbolCaps::FROZEN_WIRE))
    {
        return Err(DrongoToolError::Execution(format!(
            "DRG-02 violation on '{}': symbol carries FROZEN_WIRE; contract_hash mutation is forbidden.",
            old_sym.name
        )));
    }

    Ok(new_sym)
}

fn contains_forbidden_unsafe_token(lang: Language, src: &str) -> bool {
    if src.contains("allow(unsafe_code)") {
        return true;
    }
    lex_spans(lang, src)
        .into_iter()
        .any(|span| span.kind == TokenKind::Ident && span.slice(src) == "unsafe")
}

fn splice_and_verify_patched_buffer(
    rel_path: &str,
    original_src: &str,
    spliced_parsed: &ParsedFile,
    old_range: (usize, usize),
    normalized_rep: &str,
    old_sym: &SymbolNode,
) -> Result<String, DrongoToolError> {
    let patched_src = reconstruct(spliced_parsed);
    let expected_end = old_range.0.saturating_add(normalized_rep.len());
    let boundaries_intact = patched_src.get(..old_range.0) == original_src.get(..old_range.0)
        && patched_src.get(expected_end..) == original_src.get(old_range.1..);
    if !boundaries_intact {
        return Err(DrongoToolError::Execution(
            "DRG-01 splice boundary verification failed.".to_string(),
        ));
    }

    let reparsed = parse_source(rel_path, &patched_src);
    verify_lossless_roundtrip(&reparsed, &patched_src, "post-splice")?;

    if old_sym.caps.contains(SymbolCaps::FROZEN_WIRE) {
        let preserved = reparsed.symbols.iter().any(|sym| {
            sym.byte_range == (old_range.0, expected_end)
                && sym.contract_hash == old_sym.contract_hash
                && sym.caps.contains(SymbolCaps::FROZEN_WIRE)
        });
        if !preserved {
            return Err(DrongoToolError::Execution(format!(
                "DRG-02 violation on '{}': post-splice FROZEN_WIRE contract drifted.",
                old_sym.name
            )));
        }
    }

    Ok(patched_src)
}

fn symbol_contract_to_json(node: &SymbolNode) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("symbolId".to_string(), JsonValue::Str(node.id.to_hex()));
    map.insert("name".to_string(), JsonValue::Str(node.name.clone()));
    if let Some(parent) = &node.parent_scope {
        map.insert("parentScope".to_string(), JsonValue::Str(parent.clone()));
    }
    map.insert(
        "kind".to_string(),
        JsonValue::Str(symbol_kind_str(node.kind).to_string()),
    );
    map.insert(
        "contractHash".to_string(),
        JsonValue::Str(hex_encode(&node.contract_hash)),
    );
    map.insert(
        "bodyHash".to_string(),
        JsonValue::Str(hex_encode(&node.body_hash)),
    );
    map.insert(
        "caps".to_string(),
        JsonValue::Array(
            symbol_caps_labels(node.caps)
                .into_iter()
                .map(|s| JsonValue::Str(s.to_string()))
                .collect(),
        ),
    );
    map.insert(
        "capsBits".to_string(),
        JsonValue::Int(i64::from(node.caps.0)),
    );
    map.insert(
        "callees".to_string(),
        JsonValue::Array(node.callees.iter().cloned().map(JsonValue::Str).collect()),
    );
    map.insert(
        "byteRange".to_string(),
        JsonValue::Array(vec![
            JsonValue::Int(i64::try_from(node.byte_range.0).unwrap_or(i64::MAX)),
            JsonValue::Int(i64::try_from(node.byte_range.1).unwrap_or(i64::MAX)),
        ]),
    );
    map.insert(
        "signature".to_string(),
        JsonValue::Str(extract_signature_header(&node.raw_source)),
    );
    JsonValue::Object(map)
}

fn build_patch_receipt_json(
    rel_path: &str,
    old_sym: &SymbolNode,
    new_sym: &SymbolNode,
    total_bytes: usize,
    written: bool,
    cache_noop: bool,
) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("ok".to_string(), JsonValue::Bool(true));
    map.insert("path".to_string(), JsonValue::Str(rel_path.to_string()));
    map.insert(
        "symbolName".to_string(),
        JsonValue::Str(new_sym.name.clone()),
    );
    map.insert(
        "oldSymbolId".to_string(),
        JsonValue::Str(old_sym.id.to_hex()),
    );
    map.insert(
        "newSymbolId".to_string(),
        JsonValue::Str(new_sym.id.to_hex()),
    );
    map.insert(
        "oldContractHash".to_string(),
        JsonValue::Str(hex_encode(&old_sym.contract_hash)),
    );
    map.insert(
        "newContractHash".to_string(),
        JsonValue::Str(hex_encode(&new_sym.contract_hash)),
    );
    map.insert(
        "oldBodyHash".to_string(),
        JsonValue::Str(hex_encode(&old_sym.body_hash)),
    );
    map.insert(
        "newBodyHash".to_string(),
        JsonValue::Str(hex_encode(&new_sym.body_hash)),
    );
    map.insert(
        "contractChanged".to_string(),
        JsonValue::Bool(old_sym.contract_hash != new_sym.contract_hash),
    );
    map.insert(
        "bodyChanged".to_string(),
        JsonValue::Bool(old_sym.body_hash != new_sym.body_hash),
    );
    map.insert("written".to_string(), JsonValue::Bool(written));
    map.insert(
        "cachePreservedNoop".to_string(),
        JsonValue::Bool(cache_noop),
    );
    map.insert(
        "totalBytes".to_string(),
        JsonValue::Int(i64::try_from(total_bytes).unwrap_or(i64::MAX)),
    );
    JsonValue::Object(map)
}

const fn symbol_kind_str(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::Fn => "fn",
        SymbolKind::Struct => "struct",
        SymbolKind::Enum => "enum",
        SymbolKind::Trait => "trait",
        SymbolKind::Impl => "impl",
        SymbolKind::Interface => "interface",
        SymbolKind::Class => "class",
        SymbolKind::TypeAlias => "type_alias",
        SymbolKind::Const => "const",
        SymbolKind::Module => "module",
        SymbolKind::SqlDdl => "sql_ddl",
        SymbolKind::Block => "block",
    }
}

fn symbol_caps_labels(caps: SymbolCaps) -> Vec<&'static str> {
    let mut out = Vec::new();
    if caps.contains(SymbolCaps::FROZEN_WIRE) {
        out.push("FROZEN_WIRE");
    }
    if caps.contains(SymbolCaps::FORBID_UNSAFE) {
        out.push("FORBID_UNSAFE");
    }
    if caps.contains(SymbolCaps::PUBLIC_ABI) {
        out.push("PUBLIC_ABI");
    }
    if caps.contains(SymbolCaps::GATED_DOCTRINE) {
        out.push("GATED_DOCTRINE");
    }
    out
}

fn extract_signature_header(raw_source: &str) -> String {
    let head = raw_source
        .split_once('{')
        .map_or(raw_source, |(before, _)| before);
    let collapsed = head.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= MAX_SIGNATURE_PREVIEW_CHARS {
        return collapsed;
    }
    let truncated: String = collapsed
        .chars()
        .take(MAX_SIGNATURE_PREVIEW_CHARS)
        .collect();
    format!("{truncated}...")
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use interlinked_core::config::{AutonomyLevel, RepoConfig};
    use interlinked_core::json::parse_json;
    use interlinked_gates::typestate::{SessionPhase, SessionTypestate};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-mcp-drongo-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn query_symbol_contract_extracts_metadata_and_cuts_prompt_tokens() {
        let dir = TempDir::new("query-contract");
        fs::create_dir_all(dir.path().join("src")).unwrap();

        let rich_source = "\
#![forbid(unsafe_code)]

#[frozen_wire]
pub fn verify_envelope(frame: &[u8], epoch: u64) -> Result<u64, &'static str> {
    if frame.len() < 32 {
        return Err(\"envelope shorter than 32-byte header\");
    }
    let version = decode_u32(&frame[0..4]);
    let flags = decode_u32(&frame[4..8]);
    let seq = decode_u64(&frame[8..16]);
    let checksum = compute_crc(&frame[16..32]);
    if version != 1 || flags > 7 {
        return Err(\"unsupported wire envelope version or flags\");
    }
    if seq < epoch || checksum == 0 {
        return Err(\"stale sequence or invalid header checksum\");
    }
    let mut acc = seq.wrapping_add(u64::from(checksum));
    for chunk in frame[32..].chunks(8) {
        acc = mix_lane(acc, chunk.len() as u64);
    }
    audit_log(acc);
    Ok(acc)
}

pub fn decode_u32(bytes: &[u8]) -> u32 {
    let mut arr = [0u8; 4];
    for (idx, slot) in arr.iter_mut().enumerate() {
        if let Some(&val) = bytes.get(idx) {
            *slot = val;
        }
    }
    u32::from_le_bytes(arr)
}

pub fn decode_u64(bytes: &[u8]) -> u64 {
    let mut arr = [0u8; 8];
    for (idx, slot) in arr.iter_mut().enumerate() {
        if let Some(&val) = bytes.get(idx) {
            *slot = val;
        }
    }
    u64::from_le_bytes(arr)
}

pub fn compute_crc(header_tail: &[u8]) -> u32 {
    let mut crc = 0x811c_9dc5_u32;
    for &byte in header_tail {
        crc ^= u32::from(byte);
        crc = crc.wrapping_mul(0x0100_0193);
    }
    if crc == 0 { 1 } else { crc }
}

pub fn mix_lane(state: u64, width: u64) -> u64 {
    let mixed = state.wrapping_add(width.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let shifted = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    (shifted ^ (shifted >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb)
}

pub fn audit_log(digest: u64) -> [u8; 16] {
    let lo = digest.to_le_bytes();
    let hi = digest.rotate_left(19).to_le_bytes();
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&lo);
    out[8..].copy_from_slice(&hi);
    out
}

pub fn format_wire_summary(epoch: u64, frame_count: usize, crc: u32) -> String {
    let mut summary = String::with_capacity(64);
    summary.push_str(\"wire-epoch=\");
    summary.push_str(&epoch.to_string());
    summary.push_str(\",frames=\");
    summary.push_str(&frame_count.to_string());
    summary.push_str(\",crc=\");
    summary.push_str(&crc.to_string());
    summary
}
";

        fs::write(dir.path().join("src/wire.rs"), rich_source).unwrap();

        let args = parse_json(r#"{"path":"src/wire.rs","symbol":"verify_envelope"}"#).unwrap();
        let res = interlinked_query_symbol_contract(dir.path(), Some(&args)).unwrap();
        assert_eq!(res.get("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(res.get("symbolCount"), Some(&JsonValue::Int(1)));

        let full_tok = res
            .get("fullSourceTokens")
            .and_then(JsonValue::as_i64)
            .unwrap();
        let contract_tok = res
            .get("contractTokens")
            .and_then(JsonValue::as_i64)
            .unwrap();
        assert!(
            contract_tok * 100 <= full_tok * 45,
            "expected >= 55-85% prompt token cut, got contract={contract_tok} vs full={full_tok}"
        );

        let sym = &res.get("symbols").and_then(JsonValue::as_array).unwrap()[0];
        let sym_id = sym.get("symbolId").and_then(JsonValue::as_str).unwrap();
        assert_eq!(sym_id.len(), 32);
        assert_eq!(sym.get("kind").and_then(JsonValue::as_str), Some("fn"));
        let caps = sym.get("caps").and_then(JsonValue::as_array).unwrap();
        assert!(caps.contains(&JsonValue::Str("FROZEN_WIRE".to_string())));
        assert!(caps.contains(&JsonValue::Str("FORBID_UNSAFE".to_string())));
        assert!(caps.contains(&JsonValue::Str("PUBLIC_ABI".to_string())));
        let callees = sym.get("callees").and_then(JsonValue::as_array).unwrap();
        assert!(callees.contains(&JsonValue::Str("decode_u32".to_string())));
        assert!(callees.contains(&JsonValue::Str("mix_lane".to_string())));

        // Querying by exact 32-hex SymbolId resolves the identical contract
        let by_id_args =
            parse_json(&format!(r#"{{"path":"src/wire.rs","symbol":"{sym_id}"}}"#)).unwrap();
        let by_id = interlinked_query_symbol_contract(dir.path(), Some(&by_id_args)).unwrap();
        assert_eq!(by_id.get("symbolCount"), Some(&JsonValue::Int(1)));
    }

    #[test]
    fn submit_ast_patch_enforces_drg01_drg02_and_atomic_cache_preserving_write() {
        let dir = TempDir::new("ast-patch");
        fs::create_dir_all(dir.path().join("src")).unwrap();
        let file_path = dir.path().join("src/codec.rs");
        let initial = "\
#![forbid(unsafe_code)]

#[frozen_wire]
pub fn decode_magic(tag: u32) -> u32 {
    tag + 1
}

pub fn scale_metric(v: i64) -> i64 {
    v * 2
}
";
        fs::write(&file_path, initial).unwrap();

        // 1. DRG-02 FORBID_UNSAFE blocks introducing an `unsafe` token before disk mutation
        let unsafe_patch = parse_json(
            r#"{
                "path": "src/codec.rs",
                "target": "scale_metric",
                "replacement": "pub fn scale_metric(v: i64) -> i64 {\n    unsafe { v * 3 }\n}",
                "write": true
            }"#,
        )
        .unwrap();
        let err_unsafe = interlinked_submit_ast_patch(dir.path(), Some(&unsafe_patch)).unwrap_err();
        assert!(err_unsafe.to_string().contains("FORBID_UNSAFE"));
        assert_eq!(fs::read_to_string(&file_path).unwrap(), initial);

        // 2. DRG-02 FROZEN_WIRE blocks signature/contract_hash mutation
        let frozen_break = parse_json(
            r##"{
                "path": "src/codec.rs",
                "target": "decode_magic",
                "replacement": "#[frozen_wire]\npub fn decode_magic(tag: u32, extra: u8) -> u32 {\n    tag + u32::from(extra)\n}",
                "write": true
            }"##,
        )
        .unwrap();
        let err_frozen = interlinked_submit_ast_patch(dir.path(), Some(&frozen_break)).unwrap_err();
        assert!(err_frozen.to_string().contains("FROZEN_WIRE"));
        assert_eq!(fs::read_to_string(&file_path).unwrap(), initial);

        // 3. Body-only edit on FROZEN_WIRE symbol preserving contract_hash succeeds (dry-run write=false)
        let frozen_body_ok = parse_json(
            r##"{
                "path": "src/codec.rs",
                "target": "decode_magic",
                "replacement": "#[frozen_wire]\npub fn decode_magic(tag: u32) -> u32 {\n    // safe comment mentioning unsafe word is allowed\n    tag + 2\n}",
                "write": false
            }"##,
        )
        .unwrap();
        let dry_res = interlinked_submit_ast_patch(dir.path(), Some(&frozen_body_ok)).unwrap();
        assert_eq!(
            dry_res.get("contractChanged"),
            Some(&JsonValue::Bool(false))
        );
        assert_eq!(dry_res.get("bodyChanged"), Some(&JsonValue::Bool(true)));
        assert_eq!(dry_res.get("written"), Some(&JsonValue::Bool(false)));
        assert_eq!(fs::read_to_string(&file_path).unwrap(), initial);

        // 4. Write=true splices scale_metric by SymbolId and preserves cache on identical re-apply
        let parsed_before = parse_source("src/codec.rs", initial);
        let scale_id = parsed_before.symbols[1].id.to_hex();
        let valid_write = parse_json(&format!(
            r#"{{
                "path": "src/codec.rs",
                "target": "{scale_id}",
                "replacement": "pub fn scale_metric(v: i64) -> i64 {{\n    v * 10\n}}\n",
                "write": true
            }}"#
        ))
        .unwrap();
        let write_res = interlinked_submit_ast_patch(dir.path(), Some(&valid_write)).unwrap();
        assert_eq!(write_res.get("written"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            write_res.get("cachePreservedNoop"),
            Some(&JsonValue::Bool(false))
        );
        let updated_disk = fs::read_to_string(&file_path).unwrap();
        assert!(updated_disk.contains("v * 10"));
        assert!(updated_disk.contains("pub fn decode_magic(tag: u32) -> u32"));

        // Re-applying identical replacement short-circuits via atomic_write_preserving_cache
        let noop_res = interlinked_submit_ast_patch(dir.path(), Some(&valid_write)).unwrap();
        assert_eq!(noop_res.get("written"), Some(&JsonValue::Bool(false)));
        assert_eq!(
            noop_res.get("cachePreservedNoop"),
            Some(&JsonValue::Bool(true))
        );
    }

    #[test]
    fn fault_localize_and_hotspots_handlers_execute_end_to_end() {
        let loc_args = parse_json(
            r#"{
                "runs": [
                    {"test_name": "t_fail", "passed": false, "touched_symbols": ["a::bug", "b::util"]},
                    {"test_name": "t_pass", "passed": true, "touched_symbols": ["b::util"]}
                ],
                "top_k": 5
            }"#,
        )
        .unwrap();
        let loc_res = interlinked_fault_localize(Some(&loc_args)).unwrap();
        assert_eq!(loc_res.get("failedRuns"), Some(&JsonValue::Int(1)));
        let top = &loc_res
            .get("suspects")
            .and_then(JsonValue::as_array)
            .unwrap()[0];
        assert_eq!(
            top.get("symbol").and_then(JsonValue::as_str),
            Some("a::bug")
        );

        let git_ok = Command::new("git")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !git_ok {
            return;
        }
        let dir = TempDir::new("hotspots");
        let run_git = |args: &[&str]| -> bool {
            Command::new("git")
                .arg("-C")
                .arg(&dir.path)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        if !run_git(&["init", "-q"])
            || !run_git(&["config", "user.email", "t@example.com"])
            || !run_git(&["config", "user.name", "T"])
        {
            return;
        }
        fs::write(
            dir.path.join("lib.rs"),
            "pub fn check(x: i32) -> i32 { if x > 0 && x < 9 { x } else { 0 } }\n",
        )
        .unwrap();
        assert!(run_git(&["add", "."]));
        assert!(run_git(&["commit", "-q", "-m", "fix: initial guard"]));

        let hs_args = parse_json(r#"{"days": 30, "limit": 5}"#).unwrap();
        let hs_res = interlinked_hotspots(&dir.path, Some(&hs_args)).unwrap();
        assert_eq!(hs_res.get("count"), Some(&JsonValue::Int(1)));
    }

    #[test]
    fn submit_ast_patch_write_blocked_by_l0_policy_and_awaiting_green_typestate() {
        let dir = TempDir::new("cyb02-agt03");
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("tests")).unwrap();

        let src_path = dir.path().join("src/calc.rs");
        let test_path = dir.path().join("tests/calc_test.rs");
        let orig_src = "pub fn add_one(v: i32) -> i32 {\n    v + 1\n}\n";
        let orig_test = "fn checks_add_one() {\n    assert_eq!(1 + 1, 2);\n}\n";
        fs::write(&src_path, orig_src).unwrap();
        fs::write(&test_path, orig_test).unwrap();

        // 1. L0Supervised RepoConfig blocks write=true while permitting dry-run write=false
        RepoConfig {
            level: AutonomyLevel::L0Supervised,
            ..RepoConfig::default()
        }
        .save(dir.path())
        .unwrap();

        let src_patch = parse_json(
            r#"{
                "path": "src/calc.rs",
                "target": "add_one",
                "replacement": "pub fn add_one(v: i32) -> i32 {\n    v + 2\n}",
                "write": true
            }"#,
        )
        .unwrap();
        let l0_err = interlinked_submit_ast_patch(dir.path(), Some(&src_patch)).unwrap_err();
        assert!(l0_err.to_string().contains("CYB-02"));
        assert_eq!(fs::read_to_string(&src_path).unwrap(), orig_src);

        // 2. At L2Standard, active AwaitingGreen SessionTypestate blocks test-file edits
        RepoConfig {
            level: AutonomyLevel::L2Standard,
            ..RepoConfig::default()
        }
        .save(dir.path())
        .unwrap();
        let ts = SessionTypestate::new("sess-tdd", "lease-tdd", SessionPhase::AwaitingGreen);
        ts.save_to_repo(dir.path()).unwrap();

        let test_patch = parse_json(
            r#"{
                "path": "tests/calc_test.rs",
                "target": "checks_add_one",
                "replacement": "fn checks_add_one() {\n    assert_eq!(1 + 1, 99);\n}",
                "write": true
            }"#,
        )
        .unwrap();
        let ts_err = interlinked_submit_ast_patch(dir.path(), Some(&test_patch)).unwrap_err();
        assert!(ts_err.to_string().contains("awaiting-green"));
        assert_eq!(fs::read_to_string(&test_path).unwrap(), orig_test);

        // 3. RefactorLease before characterization_green blocks non-test write
        fs::write(
            dir.path().join(".agents/.refactor-lease.json"),
            r#"{"characterizationGreen":false}"#,
        )
        .unwrap();
        let rl_err = interlinked_submit_ast_patch(dir.path(), Some(&src_patch)).unwrap_err();
        assert!(rl_err.to_string().contains("RefactorPure"));
        assert_eq!(fs::read_to_string(&src_path).unwrap(), orig_src);

        // Removing the un-green refactor lease allows implementation write under AwaitingGreen
        fs::remove_file(dir.path().join(".agents/.refactor-lease.json")).unwrap();
        let ok_res = interlinked_submit_ast_patch(dir.path(), Some(&src_patch)).unwrap();
        assert_eq!(ok_res.get("written"), Some(&JsonValue::Bool(true)));
        assert!(fs::read_to_string(&src_path).unwrap().contains("v + 2"));
    }

    #[test]
    fn get_shard_and_transition_tools_extract_surgical_shards_and_enforce_phases() {
        let dir = TempDir::new("shard-transition");
        fs::create_dir_all(dir.path().join("src")).unwrap();
        let src = "\
pub fn entry(x: u32) -> u32 {
    helper(x) + 1
}

fn helper(v: u32) -> u32 {
    v * 3
}
";
        fs::write(dir.path().join("src/mod_a.rs"), src).unwrap();

        let shard_args =
            parse_json(r#"{"path":"src/mod_a.rs","symbol":"entry","include_callees":true}"#)
                .unwrap();
        let shard_res = interlinked_get_shard(dir.path(), Some(&shard_args)).unwrap();
        assert_eq!(shard_res.get("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            shard_res
                .get("shard")
                .and_then(|s| s.get("name"))
                .and_then(JsonValue::as_str),
            Some("entry")
        );
        assert!(
            shard_res
                .get("shard")
                .and_then(|s| s.get("source"))
                .and_then(JsonValue::as_str)
                .unwrap()
                .contains("helper(x) + 1")
        );
        assert_eq!(
            shard_res
                .get("calleeContracts")
                .and_then(JsonValue::as_array)
                .unwrap()
                .len(),
            1
        );

        // Transition: Stateless -> Framing -> blocked without AntiVibeMatrix -> populate + AwaitingRed
        let to_framing = parse_json(r#"{"phase":"framing"}"#).unwrap();
        let r1 = interlinked_transition(dir.path(), Some(&to_framing)).unwrap();
        assert_eq!(r1.get("phase").and_then(JsonValue::as_str), Some("framing"));

        let premature_red = parse_json(r#"{"phase":"awaiting-red"}"#).unwrap();
        assert!(interlinked_transition(dir.path(), Some(&premature_red)).is_err());

        let complete_and_red = parse_json(
            r#"{
                "anti_vibe": {
                    "piiClass": "none",
                    "residency": "au-syd",
                    "tenantRlsBinding": "tenant_id-rls",
                    "storeComplianceGate": "apache-2.0"
                },
                "phase": "awaiting-red"
            }"#,
        )
        .unwrap();
        let r2 = interlinked_transition(dir.path(), Some(&complete_and_red)).unwrap();
        assert_eq!(
            r2.get("phase").and_then(JsonValue::as_str),
            Some("awaiting-red")
        );

        let to_green = parse_json(r#"{"phase":"awaiting-green","red_test_failed":true}"#).unwrap();
        let r3 = interlinked_transition(dir.path(), Some(&to_green)).unwrap();
        assert_eq!(
            r3.get("phase").and_then(JsonValue::as_str),
            Some("awaiting-green")
        );

        let reset = parse_json(r#"{"reset_to_red":"adding boundary test case"}"#).unwrap();
        let r4 = interlinked_transition(dir.path(), Some(&reset)).unwrap();
        assert_eq!(
            r4.get("phase").and_then(JsonValue::as_str),
            Some("awaiting-red")
        );
    }
}
