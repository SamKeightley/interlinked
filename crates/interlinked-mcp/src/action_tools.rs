//! Resilient File Read/Edit (`Track B.3`), `SessionTypestate` Transition, Cortex Shard Loader,
//! and Lazy `defer_loading` `interlinked_tool_search` (`Track A.1`, `Track B.6`).
//!
//! Security & token-efficiency invariants:
//! - **Pre-`stat` UNC & Blocking Device Veto:** Rejects Windows UNC shares (`\\server\share`,
//!   `//server/share`, `\\?\UNC\...`) before touching the OS filesystem (preventing NTLM hash-leak
//!   SSRF) and blocks `/dev/zero`, `/dev/random`, `/dev/tty`, `/proc/self/fd/*`, and Unix FIFOs.
//! - **`FILE_UNCHANGED_STUB` Deduplication:** Tracks `(path, offset, limit, mtime_ns, blake3)` per
//!   session and short-circuits redundant re-reads to a 1-line stub.
//! - **`mtime`-Mismatch `BLAKE3` Equality Fallback:** When AV scanners, indexers, or `cargo check`
//!   touch a file's `mtime` without altering bytes, `BLAKE3` content verification succeeds cleanly
//!   instead of throwing false stale-read errors.
//! - **Curly-Quote Normalization & Typography Preservation:** Matches straight ASCII quotes against
//!   typographic curly quotes (`‘ ’ “ ”`) and restores native curly quote typography in `new_string`,
//!   while preserving `.md`/`.mdx` trailing double-space line breaks.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use drongo_fs::atomic_write_preserving_cache;
use interlinked_base::fuzzy_match_items;
use interlinked_core::json::JsonValue;
use interlinked_core::receipt::Receipt;
use interlinked_core::registry::Registry;
use interlinked_core::telemetry_safe::TelemetrySafeStr;
use interlinked_core::util::canonicalize_confined;
use interlinked_cortex::token_budget::estimate_bpe_tokens;
use interlinked_cortex::{PrimitivesDag, SpecializationsCatalog};
use interlinked_crypto::blake3_hash;
use interlinked_gates::{AntiVibeMatrix, SessionPhase, SessionTypestate};

/// Compact stub returned when `interlinked_read_file` re-reads an unchanged `(path, offset, limit)`.
pub const FILE_UNCHANGED_STUB: &str =
    "[File unchanged since prior read in this session; reuse cached view]";

const DEFAULT_READ_LINE_LIMIT: usize = 500;
const MAX_READ_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Error returned by action or tool-search handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionToolError {
    InvalidParams(String),
    Execution(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileReadStamp {
    mtime_ns: u128,
    size_bytes: u64,
    blake3_hex: String,
    last_offset: usize,
    last_limit: usize,
}

/// Session-scoped file read ledger enabling `FILE_UNCHANGED_STUB` and read-before-edit guards.
#[derive(Debug, Default)]
pub struct FileSessionLedger {
    stamps: Mutex<BTreeMap<PathBuf, FileReadStamp>>,
}

impl FileSessionLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn get_stamp(&self, canonical: &Path) -> Option<FileReadStamp> {
        let guard = self.stamps.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(canonical).cloned()
    }

    fn put_stamp(&self, canonical: PathBuf, stamp: FileReadStamp) {
        let mut guard = self.stamps.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(canonical, stamp);
    }
}

fn global_session_ledger() -> &'static FileSessionLedger {
    static LEDGER: OnceLock<FileSessionLedger> = OnceLock::new();
    LEDGER.get_or_init(FileSessionLedger::new)
}

/// Validates `raw_path` BEFORE any `stat`/`metadata`/`canonicalize` syscall to block Windows UNC
/// NTLM credential leaks and Unix infinite/blocking special device paths.
pub fn validate_safe_file_target_pre_stat(raw_path: &str) -> Result<(), ActionToolError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(ActionToolError::InvalidParams(
            "Missing or empty 'path' argument.".to_string(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.starts_with(r"\\")
        || trimmed.starts_with("//")
        || lower.starts_with(r"\\?\unc\")
        || lower.starts_with("//?/unc/")
    {
        return Err(ActionToolError::Execution(
            "Blocked UNC network path pre-stat (NTLM credential leak protection).".to_string(),
        ));
    }

    let slash_norm = lower.replace('\\', "/");
    for blocked_prefix in [
        "/dev/zero",
        "/dev/random",
        "/dev/urandom",
        "/dev/tty",
        "/dev/stdin",
        "/dev/stdout",
        "/dev/stderr",
        "/dev/fd/",
        "/proc/self/fd/",
        "/proc/fd/",
    ] {
        if slash_norm == blocked_prefix.trim_end_matches('/')
            || slash_norm.starts_with(blocked_prefix)
        {
            return Err(ActionToolError::Execution(format!(
                "Blocked special/blocking device path '{trimmed}'."
            )));
        }
    }
    for win_dev in ["con", "prn", "aux", "nul", "com1", "lpt1"] {
        let base = slash_norm.rsplit('/').next().unwrap_or(&slash_norm);
        let stem = base.split('.').next().unwrap_or(base);
        if stem == win_dev {
            return Err(ActionToolError::Execution(format!(
                "Blocked reserved Windows device name '{trimmed}'."
            )));
        }
    }
    Ok(())
}

fn verify_regular_file_metadata(path: &Path) -> Result<fs::Metadata, ActionToolError> {
    let _meta = fs::symlink_metadata(path)
        .map_err(|e| ActionToolError::Execution(format!("Unable to stat file: {e}")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let ft = _meta.file_type();
        if ft.is_fifo() || ft.is_char_device() || ft.is_block_device() || ft.is_socket() {
            return Err(ActionToolError::Execution(
                "Refusing to open non-regular FIFO, socket, or device node.".to_string(),
            ));
        }
    }

    let resolved_meta = fs::metadata(path)
        .map_err(|e| ActionToolError::Execution(format!("Unable to access file: {e}")))?;
    if !resolved_meta.is_file() {
        return Err(ActionToolError::Execution(
            "Target path is not a regular file.".to_string(),
        ));
    }
    if resolved_meta.len() > MAX_READ_FILE_BYTES {
        return Err(ActionToolError::Execution(format!(
            "File size ({} bytes) exceeds 4 MiB direct tool read limit.",
            resolved_meta.len()
        )));
    }
    Ok(resolved_meta)
}

fn mtime_nanos(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

fn blake3_hex_of(bytes: &[u8]) -> String {
    let digest = blake3_hash(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Handler for `interlinked_read_file` using the global MCP session ledger.
pub fn interlinked_read_file(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<JsonValue, ActionToolError> {
    interlinked_read_file_with_ledger(repo_root, args, global_session_ledger())
}

/// Handler for `interlinked_read_file` against an explicit [`FileSessionLedger`].
pub fn interlinked_read_file_with_ledger(
    repo_root: &Path,
    args: Option<&JsonValue>,
    ledger: &FileSessionLedger,
) -> Result<JsonValue, ActionToolError> {
    let raw_path = required_str(args, "path")?;
    validate_safe_file_target_pre_stat(raw_path)?;

    let offset = optional_usize(args, "offset", 1)?.max(1);
    let limit = optional_usize(args, "limit", DEFAULT_READ_LINE_LIMIT)?.clamp(1, 2_000);

    let confined = canonicalize_confined(repo_root, Path::new(raw_path))
        .map_err(|e| ActionToolError::Execution(e.to_string()))?;
    let meta = verify_regular_file_metadata(&confined)?;
    let cur_mtime = mtime_nanos(&meta);
    let cur_size = meta.len();

    // Fast unchanged short-circuit if `(mtime, size, offset, limit)` match!
    if let Some(prev) = ledger.get_stamp(&confined)
        && prev.last_offset == offset
        && prev.last_limit == limit
        && prev.size_bytes == cur_size
    {
        if prev.mtime_ns == cur_mtime {
            return Ok(unchanged_read_json(raw_path, &prev.blake3_hex));
        }
        let raw_bytes = fs::read(&confined)
            .map_err(|e| ActionToolError::Execution(format!("Read error: {e}")))?;
        let cur_b3 = blake3_hex_of(&raw_bytes);
        if cur_b3 == prev.blake3_hex {
            ledger.put_stamp(
                confined,
                FileReadStamp {
                    mtime_ns: cur_mtime,
                    ..prev
                },
            );
            return Ok(unchanged_read_json(raw_path, &cur_b3));
        }
    }

    let raw_bytes =
        fs::read(&confined).map_err(|e| ActionToolError::Execution(format!("Read error: {e}")))?;
    let text = String::from_utf8(raw_bytes)
        .map_err(|_| ActionToolError::Execution("Target file is not valid UTF-8.".to_string()))?;
    let b3_hex = blake3_hex_of(text.as_bytes());

    let all_lines: Vec<&str> = text.lines().collect();
    let total_lines = all_lines.len();
    let start_idx = offset.saturating_sub(1).min(total_lines);
    let end_idx = start_idx.saturating_add(limit).min(total_lines);
    let slice = all_lines[start_idx..end_idx].join("\n");

    ledger.put_stamp(
        confined,
        FileReadStamp {
            mtime_ns: cur_mtime,
            size_bytes: cur_size,
            blake3_hex: b3_hex.clone(),
            last_offset: offset,
            last_limit: limit,
        },
    );

    let mut out = BTreeMap::new();
    out.insert("ok".to_string(), JsonValue::Bool(true));
    out.insert("path".to_string(), JsonValue::Str(raw_path.to_string()));
    out.insert("unchanged".to_string(), JsonValue::Bool(false));
    out.insert("blake3".to_string(), JsonValue::Str(b3_hex));
    out.insert(
        "totalLines".to_string(),
        JsonValue::Int(i64::try_from(total_lines).unwrap_or(i64::MAX)),
    );
    out.insert(
        "startLine".to_string(),
        JsonValue::Int(i64::try_from(offset).unwrap_or(1)),
    );
    out.insert(
        "endLine".to_string(),
        JsonValue::Int(i64::try_from(end_idx).unwrap_or(0)),
    );
    out.insert("content".to_string(), JsonValue::Str(slice));
    Ok(JsonValue::Object(out))
}

fn unchanged_read_json(raw_path: &str, b3_hex: &str) -> JsonValue {
    let mut out = BTreeMap::new();
    out.insert("ok".to_string(), JsonValue::Bool(true));
    out.insert("path".to_string(), JsonValue::Str(raw_path.to_string()));
    out.insert("unchanged".to_string(), JsonValue::Bool(true));
    out.insert("blake3".to_string(), JsonValue::Str(b3_hex.to_string()));
    out.insert(
        "content".to_string(),
        JsonValue::Str(FILE_UNCHANGED_STUB.to_string()),
    );
    JsonValue::Object(out)
}

/// Handler for `interlinked_edit_file` using the global MCP session ledger.
pub fn interlinked_edit_file(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<JsonValue, ActionToolError> {
    interlinked_edit_file_with_ledger(repo_root, args, global_session_ledger())
}

/// Handler for `interlinked_edit_file` with read-before-edit `BLAKE3` `mtime`-fallback and
/// curly-quote typography preservation.
pub fn interlinked_edit_file_with_ledger(
    repo_root: &Path,
    args: Option<&JsonValue>,
    ledger: &FileSessionLedger,
) -> Result<JsonValue, ActionToolError> {
    let raw_path = required_str(args, "path")?;
    validate_safe_file_target_pre_stat(raw_path)?;

    let old_string = required_raw_str(args, "old_string")?;
    let new_string = required_raw_str(args, "new_string")?;
    if old_string.is_empty() {
        return Err(ActionToolError::InvalidParams(
            "'old_string' must not be empty.".to_string(),
        ));
    }
    let expected_blake3_opt = args
        .and_then(|a| a.get("expected_blake3"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let confined = canonicalize_confined(repo_root, Path::new(raw_path))
        .map_err(|e| ActionToolError::Execution(e.to_string()))?;
    let meta = verify_regular_file_metadata(&confined)?;
    let cur_mtime = mtime_nanos(&meta);

    let disk_bytes =
        fs::read(&confined).map_err(|e| ActionToolError::Execution(format!("Read error: {e}")))?;
    let disk_text = String::from_utf8(disk_bytes)
        .map_err(|_| ActionToolError::Execution("Target file is not valid UTF-8.".to_string()))?;
    let cur_blake3 = blake3_hex_of(disk_text.as_bytes());

    let mtime_fallback_used = verify_read_before_edit(
        &confined,
        cur_mtime,
        &cur_blake3,
        expected_blake3_opt,
        ledger,
    )?;

    let is_markdown = is_markdown_path(raw_path);
    let (updated_text, typography_preserved) =
        splice_unique_edit(&disk_text, old_string, new_string, is_markdown)?;

    let wrote = atomic_write_preserving_cache(&confined, updated_text.as_bytes())
        .map_err(|e| ActionToolError::Execution(e.to_string()))?;
    let new_meta = verify_regular_file_metadata(&confined)?;
    let new_b3 = blake3_hex_of(updated_text.as_bytes());

    ledger.put_stamp(
        confined,
        FileReadStamp {
            mtime_ns: mtime_nanos(&new_meta),
            size_bytes: new_meta.len(),
            blake3_hex: new_b3.clone(),
            last_offset: 1,
            last_limit: DEFAULT_READ_LINE_LIMIT,
        },
    );

    let mut out = BTreeMap::new();
    out.insert("ok".to_string(), JsonValue::Bool(true));
    out.insert("path".to_string(), JsonValue::Str(raw_path.to_string()));
    out.insert("written".to_string(), JsonValue::Bool(wrote));
    out.insert("blake3".to_string(), JsonValue::Str(new_b3));
    out.insert(
        "mtimeFallbackUsed".to_string(),
        JsonValue::Bool(mtime_fallback_used),
    );
    out.insert(
        "quoteStylePreserved".to_string(),
        JsonValue::Bool(typography_preserved),
    );
    Ok(JsonValue::Object(out))
}

fn verify_read_before_edit(
    confined: &Path,
    cur_mtime: u128,
    cur_blake3: &str,
    expected_blake3_opt: Option<&str>,
    ledger: &FileSessionLedger,
) -> Result<bool, ActionToolError> {
    if let Some(exp) = expected_blake3_opt {
        if exp.eq_ignore_ascii_case(cur_blake3) {
            return Ok(false);
        }
        return Err(ActionToolError::Execution(
            "Stale edit rejected: file content BLAKE3 diverged from expected_blake3.".to_string(),
        ));
    }

    let Some(stamp) = ledger.get_stamp(confined) else {
        return Err(ActionToolError::Execution(
            "Read-before-edit required: call interlinked_read_file on this path before editing."
                .to_string(),
        ));
    };

    if stamp.mtime_ns == cur_mtime {
        return Ok(false);
    }
    // `mtime` changed (e.g. AV scan / IDE touch / build check) -> fallback to BLAKE3 byte equality!
    if stamp.blake3_hex == cur_blake3 {
        return Ok(true);
    }
    Err(ActionToolError::Execution(
        "Stale edit rejected: file content changed on disk since last interlinked_read_file."
            .to_string(),
    ))
}

fn splice_unique_edit(
    source: &str,
    old_raw: &str,
    new_raw: &str,
    is_markdown: bool,
) -> Result<(String, bool), ActionToolError> {
    let uses_crlf = source.contains("\r\n");
    let norm_src = source.replace("\r\n", "\n");
    let norm_old = old_raw.replace("\r\n", "\n");
    let norm_new = clean_trailing_ws(&new_raw.replace("\r\n", "\n"), is_markdown);

    // Pass 1: Exact substring match.
    let exact_hits: Vec<usize> = norm_src.match_indices(&norm_old).map(|(i, _)| i).collect();
    if exact_hits.len() > 1 {
        return Err(ActionToolError::Execution(format!(
            "Ambiguous edit: 'old_string' matched {} locations; include more surrounding context.",
            exact_hits.len()
        )));
    }
    if let Some(&pos) = exact_hits.first() {
        let mut out = String::with_capacity(norm_src.len() + norm_new.len());
        out.push_str(&norm_src[..pos]);
        out.push_str(&norm_new);
        out.push_str(&norm_src[pos + norm_old.len()..]);
        return Ok((restore_line_endings(out, uses_crlf), false));
    }

    // Pass 2: Curly-quote normalized matching + native quote-style restoration!
    let (folded_src, byte_map) = fold_curly_quotes_with_map(&norm_src);
    let (folded_old, _) = fold_curly_quotes_with_map(&norm_old);
    let folded_hits: Vec<usize> = folded_src
        .match_indices(&folded_old)
        .map(|(i, _)| i)
        .collect();
    if folded_hits.is_empty() {
        return Err(ActionToolError::Execution(
            "Target 'old_string' not found in file (even after curly-quote normalization)."
                .to_string(),
        ));
    }
    if folded_hits.len() > 1 {
        return Err(ActionToolError::Execution(format!(
            "Ambiguous curly-quote normalized edit: matched {} locations.",
            folded_hits.len()
        )));
    }

    let f_start = folded_hits[0];
    let f_end = f_start + folded_old.len();
    let orig_start = byte_map[f_start];
    let orig_end = byte_map[f_end];
    let matched_orig = &norm_src[orig_start..orig_end];
    let styled_new = apply_curly_quote_style(matched_orig, &norm_new);

    let mut out = String::with_capacity(norm_src.len() + styled_new.len());
    out.push_str(&norm_src[..orig_start]);
    out.push_str(&styled_new);
    out.push_str(&norm_src[orig_end..]);
    Ok((restore_line_endings(out, uses_crlf), true))
}

fn fold_curly_quotes_with_map(s: &str) -> (String, Vec<usize>) {
    let mut folded = String::with_capacity(s.len());
    let mut map = Vec::with_capacity(s.len() + 1);
    for (byte_idx, ch) in s.char_indices() {
        let mapped = match ch {
            '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => '\'',
            '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{201F}' => '"',
            other => other,
        };
        let start_len = folded.len();
        folded.push(mapped);
        for _ in start_len..folded.len() {
            map.push(byte_idx);
        }
    }
    map.push(s.len());
    (folded, map)
}

fn apply_curly_quote_style(matched_original: &str, replacement: &str) -> String {
    let has_curly_double =
        matched_original.contains('\u{201C}') || matched_original.contains('\u{201D}');
    let has_curly_single =
        matched_original.contains('\u{2018}') || matched_original.contains('\u{2019}');
    if !has_curly_double && !has_curly_single {
        return replacement.to_string();
    }

    let mut out = String::with_capacity(replacement.len() + 16);
    let mut open_double = true;
    let chars: Vec<char> = replacement.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch == '"' && has_curly_double {
            out.push(if open_double { '\u{201C}' } else { '\u{201D}' });
            open_double = !open_double;
        } else if ch == '\'' && has_curly_single {
            let prev_alnum = idx > 0 && chars[idx - 1].is_alphanumeric();
            let next_alnum = chars.get(idx + 1).is_some_and(|c| c.is_alphanumeric());
            if prev_alnum && next_alnum {
                out.push('\u{2019}');
            } else if !prev_alnum && next_alnum {
                out.push('\u{2018}');
            } else {
                out.push('\u{2019}');
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn clean_trailing_ws(text: &str, is_markdown: bool) -> String {
    let has_trailing_nl = text.ends_with('\n');
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            if is_markdown && line.ends_with("  ") && !line.ends_with("   ") {
                line.to_string()
            } else {
                line.trim_end_matches([' ', '\t']).to_string()
            }
        })
        .collect();
    let mut joined = lines.join("\n");
    if has_trailing_nl {
        joined.push('\n');
    }
    joined
}

fn restore_line_endings(lf_text: String, uses_crlf: bool) -> String {
    if uses_crlf {
        lf_text.replace('\n', "\r\n")
    } else {
        lf_text
    }
}

fn is_markdown_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".md") || lower.ends_with(".mdx") || lower.ends_with(".markdown")
}

// ============================================================================
// `interlinked_get_shard` & `interlinked_transition` (`Track A.1`)
// ============================================================================

/// Handler for `interlinked_get_shard`: loads a `<= 800`-token Cortex specialization/pillar shard.
pub fn interlinked_get_shard(
    registry: &Registry,
    args: Option<&JsonValue>,
) -> Result<JsonValue, ActionToolError> {
    let shard_id = required_str(args, "shard")?;
    let dag = PrimitivesDag::load_embedded()
        .map_err(|e| ActionToolError::Execution(format!("PrimitivesDag error: {e}")))?;
    let specs = SpecializationsCatalog::load_embedded(&dag)
        .map_err(|e| ActionToolError::Execution(format!("SpecializationsCatalog error: {e}")))?;

    if let Some(rec) = specs.get(shard_id) {
        let mut obj = BTreeMap::new();
        obj.insert("ok".to_string(), JsonValue::Bool(true));
        obj.insert(
            "kind".to_string(),
            JsonValue::Str("specialization".to_string()),
        );
        obj.insert("id".to_string(), JsonValue::Str(rec.slug.clone()));
        obj.insert("pillar".to_string(), JsonValue::Str(rec.pillar.clone()));
        obj.insert(
            "theoreticalBasis".to_string(),
            JsonValue::Str(rec.theoretical_basis.clone()),
        );
        obj.insert(
            "causalWhy".to_string(),
            JsonValue::Str(rec.causal_why.clone()),
        );
        obj.insert(
            "antiDogmaBoundary".to_string(),
            JsonValue::Str(rec.anti_dogma_boundary.clone()),
        );
        obj.insert(
            "primitives".to_string(),
            JsonValue::Array(
                rec.composed_codes
                    .iter()
                    .map(|c| JsonValue::Str(c.to_hex_string()))
                    .collect(),
            ),
        );
        let payload = JsonValue::Object(obj);
        let tok = estimate_bpe_tokens(&payload.to_compact_string());
        return Ok(with_token_count(payload, tok));
    }

    if let Some(pillar) = specs.get_pillar(shard_id) {
        let mut obj = BTreeMap::new();
        obj.insert("ok".to_string(), JsonValue::Bool(true));
        obj.insert("kind".to_string(), JsonValue::Str("pillar".to_string()));
        obj.insert("id".to_string(), JsonValue::Str(pillar.id.clone()));
        obj.insert("name".to_string(), JsonValue::Str(pillar.name.clone()));
        obj.insert(
            "theoreticalBasis".to_string(),
            JsonValue::Str(pillar.theoretical_basis.clone()),
        );
        obj.insert(
            "causalWhy".to_string(),
            JsonValue::Str(pillar.causal_why.clone()),
        );
        obj.insert(
            "antiDogmaBoundary".to_string(),
            JsonValue::Str(pillar.anti_dogma_boundary.clone()),
        );
        let payload = JsonValue::Object(obj);
        let tok = estimate_bpe_tokens(&payload.to_compact_string());
        return Ok(with_token_count(payload, tok));
    }

    if let Some(rule_content) = registry.get_file(shard_id) {
        let truncated: String = rule_content.lines().take(60).collect::<Vec<_>>().join("\n");
        let mut obj = BTreeMap::new();
        obj.insert("ok".to_string(), JsonValue::Bool(true));
        obj.insert(
            "kind".to_string(),
            JsonValue::Str("registry_shard".to_string()),
        );
        obj.insert("id".to_string(), JsonValue::Str(shard_id.to_string()));
        obj.insert("content".to_string(), JsonValue::Str(truncated));
        let payload = JsonValue::Object(obj);
        let tok = estimate_bpe_tokens(&payload.to_compact_string());
        return Ok(with_token_count(payload, tok));
    }

    Err(ActionToolError::Execution(format!(
        "Shard '{shard_id}' not found in SpecializationsCatalog, Pillars, or Registry."
    )))
}

fn with_token_count(mut val: JsonValue, tokens: usize) -> JsonValue {
    if let JsonValue::Object(ref mut map) = val {
        map.insert(
            "estimatedTokens".to_string(),
            JsonValue::Int(i64::try_from(tokens).unwrap_or(0)),
        );
    }
    val
}

/// Handler for `interlinked_transition`: advances `.agents/.state.json` `SessionTypestate` and
/// logs a `TelemetrySafeStr` receipt event.
pub fn interlinked_transition(
    repo_root: &Path,
    args: Option<&JsonValue>,
) -> Result<JsonValue, ActionToolError> {
    let target_action = required_str(args, "to")?;
    let mut ts = SessionTypestate::load_from_repo(repo_root).unwrap_or_default();
    let prev_phase = ts.phase.as_str().to_string();

    apply_typestate_action(&mut ts, target_action, args)?;

    ts.save_to_repo(repo_root)
        .map_err(|e| ActionToolError::Execution(e.to_string()))?;

    let mut receipt = Receipt::load(repo_root);
    let safe_detail = TelemetrySafeStr::scrub_and_hash(&format!(
        "transition:{prev_phase}->{}",
        ts.phase.as_str()
    ));
    receipt.record_event_safe("mcp", "typestate_transition", "allow", &safe_detail, &[]);
    let _ = receipt.save(repo_root);

    let mut out = BTreeMap::new();
    out.insert("ok".to_string(), JsonValue::Bool(true));
    out.insert("previousPhase".to_string(), JsonValue::Str(prev_phase));
    out.insert(
        "phase".to_string(),
        JsonValue::Str(ts.phase.as_str().to_string()),
    );
    Ok(JsonValue::Object(out))
}

fn apply_typestate_action(
    ts: &mut SessionTypestate,
    target_action: &str,
    args: Option<&JsonValue>,
) -> Result<(), ActionToolError> {
    match target_action {
        "stateless" => ts.phase = SessionPhase::Stateless,
        "framing" => {
            if let Some(av) = args.and_then(|a| a.get("anti_vibe")) {
                ts.anti_vibe = AntiVibeMatrix::from_json(av)
                    .map_err(|e| ActionToolError::InvalidParams(e.to_string()))?;
            }
            ts.phase = SessionPhase::Framing;
        }
        "awaiting-red" => {
            let touches_schema = args
                .and_then(|a| a.get("touches_schema"))
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            if ts.phase == SessionPhase::Framing {
                ts.leave_framing(touches_schema)
                    .map_err(ActionToolError::Execution)?;
            } else {
                let reason = args
                    .and_then(|a| a.get("reason"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("start TDD red cycle");
                ts.reset_to_red(reason)
                    .map_err(ActionToolError::Execution)?;
            }
        }
        "awaiting-green" => {
            let red_failed = args
                .and_then(|a| a.get("red_test_failed"))
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            ts.transition_to_green(red_failed)
                .map_err(ActionToolError::Execution)?;
        }
        "mutation-verify" => {
            ts.transition_to_mutation_verify(true)
                .map_err(ActionToolError::Execution)?;
        }
        "verified" => {
            let mutants = u32::try_from(
                args.and_then(|a| a.get("surviving_mutants"))
                    .and_then(JsonValue::as_i64)
                    .unwrap_or(0)
                    .max(0),
            )
            .unwrap_or(0);
            ts.transition_to_verified(mutants)
                .map_err(ActionToolError::Execution)?;
        }
        "refactor-pure" => ts.phase = SessionPhase::RefactorPure,
        "diverge" => {
            let min_c = u8::try_from(
                args.and_then(|a| a.get("min_candidates"))
                    .and_then(JsonValue::as_i64)
                    .unwrap_or(3)
                    .clamp(1, 16),
            )
            .unwrap_or(3);
            ts.enter_diverge(min_c);
        }
        "log-candidate" => {
            let summary = required_str(args, "candidate")?;
            ts.log_diverge_candidate(summary)
                .map_err(ActionToolError::Execution)?;
        }
        "converge" => {
            ts.lock_converge().map_err(ActionToolError::Execution)?;
        }
        "bisect-unlock" => {
            let lines = extract_hypothesis_lines(args)?;
            ts.submit_bisection_hypothesis(&lines)
                .map_err(ActionToolError::Execution)?;
        }
        other => {
            return Err(ActionToolError::InvalidParams(format!(
                "Unknown transition target '{other}'."
            )));
        }
    }
    Ok(())
}

fn extract_hypothesis_lines(args: Option<&JsonValue>) -> Result<Vec<String>, ActionToolError> {
    if let Some(arr) = args
        .and_then(|a| a.get("hypothesis"))
        .and_then(JsonValue::as_array)
    {
        return Ok(arr
            .iter()
            .filter_map(JsonValue::as_str)
            .map(str::to_string)
            .collect());
    }
    if let Some(text) = args
        .and_then(|a| a.get("hypothesis"))
        .and_then(JsonValue::as_str)
    {
        return Ok(text.lines().map(str::to_string).collect());
    }
    Err(ActionToolError::InvalidParams(
        "Missing 'hypothesis' string or array for bisect-unlock.".to_string(),
    ))
}

// ============================================================================
// `interlinked_tool_search` — Lazy `defer_loading: true` Schema Hydration (`Track B.6`)
// ============================================================================

/// Searches both ambient and `defer_loading: true` MCP tools using `select:<names>` direct lookup
/// or keyword + Smith-Waterman [`fuzzy_match_items`] scoring, returning hydrated `inputSchema`s.
pub fn search_and_hydrate_tools(
    all_tools: &[JsonValue],
    args: Option<&JsonValue>,
) -> Result<JsonValue, ActionToolError> {
    let query = required_str(args, "query")?;
    let limit = optional_usize(args, "limit", 5)?.clamp(1, 25);

    if let Some(select_list) = query.strip_prefix("select:") {
        let wanted: Vec<String> = select_list
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let matched: Vec<JsonValue> = all_tools
            .iter()
            .filter(|t| {
                t.get("name")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|n| wanted.contains(&n.to_ascii_lowercase()))
            })
            .cloned()
            .collect();
        return Ok(wrap_tool_search_results(query, matched));
    }

    let q_lower = query.to_ascii_lowercase();
    let q_terms: Vec<&str> = q_lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .collect();

    let names: Vec<&str> = all_tools
        .iter()
        .filter_map(|t| t.get("name").and_then(JsonValue::as_str))
        .collect();
    let fuzzy_hits = fuzzy_match_items(&q_lower, &names, all_tools.len());
    let mut fuzzy_bonus: BTreeMap<usize, i64> = BTreeMap::new();
    for (hit_idx, hit_score) in fuzzy_hits {
        fuzzy_bonus.insert(hit_idx, i64::from(hit_score).max(1));
    }

    let mut scored: Vec<(i64, usize)> = Vec::new();
    for (idx, tool) in all_tools.iter().enumerate() {
        let name = tool
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let desc = tool
            .get("description")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_deferred = tool
            .get("defer_loading")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);

        let mut score = fuzzy_bonus.get(&idx).copied().unwrap_or(0);
        if name == q_lower {
            score += 500;
        } else if name.contains(&q_lower) {
            score += 150;
        }
        for term in &q_terms {
            if name.contains(term) {
                score += 60;
            }
            if desc.contains(term) {
                score += 25;
            }
        }
        if score > 0 && is_deferred {
            score += 15;
        }
        if score > 0 {
            scored.push((score, idx));
        }
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let hydrated: Vec<JsonValue> = scored
        .into_iter()
        .take(limit)
        .map(|(_, idx)| all_tools[idx].clone())
        .collect();
    Ok(wrap_tool_search_results(query, hydrated))
}

fn wrap_tool_search_results(query: &str, matches: Vec<JsonValue>) -> JsonValue {
    let mut out = BTreeMap::new();
    out.insert("ok".to_string(), JsonValue::Bool(true));
    out.insert("query".to_string(), JsonValue::Str(query.to_string()));
    out.insert(
        "matchCount".to_string(),
        JsonValue::Int(i64::try_from(matches.len()).unwrap_or(0)),
    );
    out.insert("tools".to_string(), JsonValue::Array(matches));
    JsonValue::Object(out)
}

fn required_str<'a>(args: Option<&'a JsonValue>, key: &str) -> Result<&'a str, ActionToolError> {
    args.and_then(|a| a.get(key))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ActionToolError::InvalidParams(format!("Missing required string argument '{key}'."))
        })
}

fn required_raw_str<'a>(
    args: Option<&'a JsonValue>,
    key: &str,
) -> Result<&'a str, ActionToolError> {
    args.and_then(|a| a.get(key))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ActionToolError::InvalidParams(format!("Missing required string argument '{key}'."))
        })
}

fn optional_usize(
    args: Option<&JsonValue>,
    key: &str,
    default: usize,
) -> Result<usize, ActionToolError> {
    let Some(val) = args.and_then(|a| a.get(key)) else {
        return Ok(default);
    };
    if matches!(val, JsonValue::Null) {
        return Ok(default);
    }
    let n = val.as_i64().ok_or_else(|| {
        ActionToolError::InvalidParams(format!("Argument '{key}' must be an integer."))
    })?;
    if n < 0 {
        return Err(ActionToolError::InvalidParams(format!(
            "Argument '{key}' must be non-negative."
        )));
    }
    Ok(usize::try_from(n).unwrap_or(default))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use interlinked_core::json::parse_json;

    use super::*;

    #[test]
    fn blocks_unc_and_special_device_paths_pre_stat() {
        assert!(validate_safe_file_target_pre_stat(r"\\evil.attacker\share\pwn.txt").is_err());
        assert!(validate_safe_file_target_pre_stat("//10.0.0.5/ipc$/leak").is_err());
        assert!(validate_safe_file_target_pre_stat(r"\\?\UNC\evil\share\x").is_err());
        assert!(validate_safe_file_target_pre_stat("/dev/zero").is_err());
        assert!(validate_safe_file_target_pre_stat("/dev/tty").is_err());
        assert!(validate_safe_file_target_pre_stat("/proc/self/fd/0").is_err());
        assert!(validate_safe_file_target_pre_stat("CON.txt").is_err());
        assert!(validate_safe_file_target_pre_stat("src/lib.rs").is_ok());
    }

    #[test]
    fn read_unchanged_stub_mtime_blake3_fallback_curly_quotes_and_md_spaces_work() {
        let dir =
            std::env::temp_dir().join(format!("interlinked-action-tools-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let md_path = dir.join("guide.md");
        fs::write(
            &md_path,
            "Title: \u{201C}Hello World\u{201D}  \nIt\u{2019}s fast.\n",
        )
        .unwrap();

        let ledger = FileSessionLedger::new();
        let read_args = parse_json(r#"{"path":"guide.md"}"#).unwrap();

        // 1. First read returns full content
        let r1 = interlinked_read_file_with_ledger(&dir, Some(&read_args), &ledger).unwrap();
        assert_eq!(r1.get("unchanged"), Some(&JsonValue::Bool(false)));

        // 2. Second read returns FILE_UNCHANGED_STUB!
        let r2 = interlinked_read_file_with_ledger(&dir, Some(&read_args), &ledger).unwrap();
        assert_eq!(r2.get("unchanged"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            r2.get("content").and_then(JsonValue::as_str),
            Some(FILE_UNCHANGED_STUB)
        );

        // 3. Touch file mtime WITHOUT changing bytes (simulating Windows AV / IDE touch)
        let f = fs::File::options().write(true).open(&md_path).unwrap();
        let future = SystemTime::now() + Duration::from_secs(120);
        f.set_times(fs::FileTimes::new().set_modified(future))
            .unwrap();
        drop(f);

        // 4. Edit using straight ASCII quotes -> succeeds via BLAKE3 fallback AND preserves curly quotes + `.md` trailing `  `!
        let edit_args = parse_json(
            r#"{"path":"guide.md","old_string":"Title: \"Hello World\"  \nIt's fast.","new_string":"Title: \"Sovereign Forge\"  \nIt's verified.   "}"#,
        )
        .unwrap();
        let ed = interlinked_edit_file_with_ledger(&dir, Some(&edit_args), &ledger).unwrap();
        assert_eq!(ed.get("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(ed.get("mtimeFallbackUsed"), Some(&JsonValue::Bool(true)));
        assert_eq!(ed.get("quoteStylePreserved"), Some(&JsonValue::Bool(true)));

        let final_disk = fs::read_to_string(&md_path).unwrap();
        assert_eq!(
            final_disk,
            "Title: \u{201C}Sovereign Forge\u{201D}  \nIt\u{2019}s verified.\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
