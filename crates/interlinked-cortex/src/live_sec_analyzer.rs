//! Horizon-1 (`< 300 us`) Live Security AST/Lexical Analyzer (`SPECIFICATION.md` Section 2.4).
//!
//! Wraps Family `0x19` PQC static gates (`interlinked_gates::scan_pqc_hazards`), detects
//! software stateful hash-based signatures (`XMSS`/`LMS`), non-constant-time secret `==`,
//! Apple/ARM Data-Memory-Dependent Prefetcher (`GoFetch` DMP) pointer-secret co-location,
//! and untrusted taint sources flowing into SQL, shell, or unpinned path TOCTOU sinks.

use std::collections::BTreeMap;

use interlinked_core::json::JsonValue;
use interlinked_gates::{GateSeverity, scan_pqc_hazards};
use interlinked_jit::strip_comments_preserve_code;

use crate::primitives_dag::PrimitiveCode;

const SECRET_FIELD_TOKENS: &[&str] = &[
    "secret",
    "priv_key",
    "private_key",
    "secret_key",
    "signing_key",
    "decaps_key",
    "nonce_secret",
    "seed_key",
    "hmac_key",
];

const POINTER_TYPE_MARKERS: &[&str] = &[
    "*const ", "*mut ", "NonNull<", "Box<", "Arc<", "Rc<", "&'", "fn(",
];

const DMP_MITIGATION_MARKERS: &[&str] = &[
    "dit_guard",
    "pstate_dit",
    "BlindedScalar",
    "Zeroizing<",
    "dmp_isolated",
];

const SECRET_EQ_VARS: &[&str] = &[
    "secret",
    "hmac",
    "mac_tag",
    "auth_tag",
    "api_key",
    "bearer_token",
    "password_hash",
];

/// Diagnostic severity for Horizon-1 live security findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecSeverity {
    Medium,
    High,
    Critical,
}

impl From<GateSeverity> for SecSeverity {
    fn from(sev: GateSeverity) -> Self {
        match sev {
            GateSeverity::Medium => Self::Medium,
            GateSeverity::High => Self::High,
            GateSeverity::Critical => Self::Critical,
        }
    }
}

impl SecSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Classification of untrusted taint or side-channel source detected in Horizon 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TaintSourceKind {
    NetworkPayload,
    ProcessEnvOrArgv,
    RawSqlInterpolation,
    UnpinnedFilesystemPath,
    DmpPointerCoLocation,
}

impl TaintSourceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkPayload => "network_payload",
            Self::ProcessEnvOrArgv => "process_env_or_argv",
            Self::RawSqlInterpolation => "raw_sql_interpolation",
            Self::UnpinnedFilesystemPath => "unpinned_filesystem_path",
            Self::DmpPointerCoLocation => "dmp_pointer_colocation",
        }
    }
}

/// Structured Horizon-1 security diagnostic emitted on `PreToolUse` or `textDocument/didChange`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecDiagnostic {
    pub rule_id: String,
    pub primitive: PrimitiveCode,
    pub severity: SecSeverity,
    pub path: String,
    pub line: usize,
    pub taint_source: Option<TaintSourceKind>,
    pub message: String,
}

impl SecDiagnostic {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("ruleId".to_string(), JsonValue::Str(self.rule_id.clone()));
        map.insert(
            "primitive".to_string(),
            JsonValue::Str(self.primitive.to_hex_string()),
        );
        map.insert(
            "severity".to_string(),
            JsonValue::Str(self.severity.as_str().to_string()),
        );
        map.insert("path".to_string(), JsonValue::Str(self.path.clone()));
        map.insert(
            "line".to_string(),
            JsonValue::Int(i64::try_from(self.line).unwrap_or(0)),
        );
        if let Some(src) = self.taint_source {
            map.insert(
                "taintSource".to_string(),
                JsonValue::Str(src.as_str().to_string()),
            );
        }
        map.insert("message".to_string(), JsonValue::Str(self.message.clone()));
        JsonValue::Object(map)
    }
}

/// Executes `< 300 us` Horizon-1 live security analysis over `content` at `path`.
#[must_use]
pub fn analyze_live_edit(path: &str, content: &str) -> Vec<SecDiagnostic> {
    let mut out: Vec<SecDiagnostic> = scan_pqc_hazards(path, content)
        .into_iter()
        .map(|f| SecDiagnostic {
            rule_id: f.rule_id,
            primitive: PrimitiveCode(f.primitive_code),
            severity: SecSeverity::from(f.severity),
            path: f.file,
            line: f.line,
            taint_source: None,
            message: f.message,
        })
        .collect();

    let stripped = strip_comments_preserve_code(content);
    let lines: Vec<&str> = stripped.split('\n').collect();

    scan_stateful_hbs_and_secret_eq(path, &lines, &mut out);
    scan_dmp_struct_colocation(path, &lines, &mut out);
    scan_taint_and_toctou_sinks(path, &lines, &mut out);

    out.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.rule_id.cmp(&b.rule_id)));
    out.dedup_by(|a, b| a.line == b.line && a.rule_id == b.rule_id);
    out
}

fn scan_stateful_hbs_and_secret_eq(path: &str, lines: &[&str], out: &mut Vec<SecDiagnostic>) {
    for (idx, &line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let lower = line.to_ascii_lowercase();

        if lower.contains("xmsskeypair")
            || lower.contains("xmsssigner")
            || lower.contains("lmssigner")
            || lower.contains("lmskeypair")
            || lower.contains("hssprivatekey")
        {
            out.push(SecDiagnostic {
                rule_id: "pqc-ban-software-stateful-hbs".to_string(),
                primitive: PrimitiveCode(0x1902),
                severity: SecSeverity::Critical,
                path: path.to_string(),
                line: line_no,
                taint_source: None,
                message: "Software stateful XMSS/LMS/HSS signatures risk key-leaking state reuse on VM snapshot rollback; use stateless ML-DSA-65 or SLH-DSA-256s".to_string(),
            });
        }

        if (line.contains(" == ") || line.contains(" != "))
            && !lower.contains("ct_eq")
            && !lower.contains("constanttime")
            && SECRET_EQ_VARS
                .iter()
                .any(|tok| has_secret_lhs_or_rhs(&lower, tok))
        {
            out.push(SecDiagnostic {
                rule_id: "crypto-non-constant-time-eq".to_string(),
                primitive: PrimitiveCode(0x1903),
                severity: SecSeverity::High,
                path: path.to_string(),
                line: line_no,
                taint_source: None,
                message: "Short-circuiting `==` / `!=` on secret or MAC buffer leaks prefix timing; use `interlinked_crypto::ct_eq`".to_string(),
            });
        }
    }
}

fn has_secret_lhs_or_rhs(lower_line: &str, secret_tok: &str) -> bool {
    let Some((lhs, rhs)) = lower_line
        .split_once(" == ")
        .or_else(|| lower_line.split_once(" != "))
    else {
        return false;
    };
    if rhs.trim().starts_with("none") || rhs.trim().starts_with('0') || rhs.trim().starts_with('"')
    {
        return false;
    }
    lhs.contains(secret_tok) || rhs.contains(secret_tok)
}

fn scan_dmp_struct_colocation(path: &str, lines: &[&str], out: &mut Vec<SecDiagnostic>) {
    let mut idx = 0usize;
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        if (trimmed.starts_with("struct ")
            || trimmed.starts_with("pub struct ")
            || trimmed.starts_with("pub(crate) struct "))
            && trimmed.contains('{')
        {
            let struct_line = idx + 1;
            let end = inspect_struct_body_for_dmp(path, lines, idx, struct_line, out);
            idx = end + 1;
            continue;
        }
        idx += 1;
    }
}

fn inspect_struct_body_for_dmp(
    path: &str,
    lines: &[&str],
    start_idx: usize,
    struct_line: usize,
    out: &mut Vec<SecDiagnostic>,
) -> usize {
    let mut has_secret_field = false;
    let mut has_pointer_field = false;
    let mut mitigated = false;
    if start_idx > 0
        && DMP_MITIGATION_MARKERS
            .iter()
            .any(|m| lines[start_idx - 1].contains(m))
    {
        mitigated = true;
    }

    let mut depth = 0i32;
    let mut curr = start_idx;
    while curr < lines.len() {
        let ln = lines[curr];
        mitigated |= DMP_MITIGATION_MARKERS.iter().any(|m| ln.contains(m));
        has_secret_field |= is_secret_field_line(ln);
        has_pointer_field |= is_pointer_field_line(ln);
        depth += brace_delta(ln);
        if depth <= 0 && curr >= start_idx {
            break;
        }
        curr += 1;
    }

    if has_secret_field && has_pointer_field && !mitigated {
        out.push(SecDiagnostic {
            rule_id: "pqc-dmp-pointer-secret-colocation".to_string(),
            primitive: PrimitiveCode(0x1904),
            severity: SecSeverity::High,
            path: path.to_string(),
            line: struct_line,
            taint_source: Some(TaintSourceKind::DmpPointerCoLocation),
            message: "GoFetch DMP hazard: struct co-locates secret key material alongside dereferenced pointer fields without blinding or Zeroizing/DIT isolation".to_string(),
        });
    }
    curr.min(lines.len().saturating_sub(1))
}

fn is_secret_field_line(ln: &str) -> bool {
    if !ln.contains(':') {
        return false;
    }
    let lower = ln.to_ascii_lowercase();
    SECRET_FIELD_TOKENS.iter().any(|s| lower.contains(s))
}

fn is_pointer_field_line(ln: &str) -> bool {
    ln.contains(':') && POINTER_TYPE_MARKERS.iter().any(|p| ln.contains(p))
}

fn brace_delta(ln: &str) -> i32 {
    let mut delta = 0i32;
    for b in ln.bytes() {
        if b == b'{' {
            delta += 1;
        } else if b == b'}' {
            delta -= 1;
        }
    }
    delta
}

fn scan_taint_and_toctou_sinks(path: &str, lines: &[&str], out: &mut Vec<SecDiagnostic>) {
    let mut recent_path_check_line: Option<usize> = None;

    for (idx, &line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();

        if is_format_sql_taint(trimmed) {
            out.push(SecDiagnostic {
                rule_id: "taint-raw-sql-interpolation".to_string(),
                primitive: PrimitiveCode(0x1A04),
                severity: SecSeverity::Critical,
                path: path.to_string(),
                line: line_no,
                taint_source: Some(TaintSourceKind::RawSqlInterpolation),
                message: "Dynamic `format!` SQL string interpolation violates IFC taint lattice; bind parameterized query placeholders".to_string(),
            });
        }

        if is_shell_command_taint(trimmed) {
            out.push(SecDiagnostic {
                rule_id: "taint-shell-command-injection".to_string(),
                primitive: PrimitiveCode(0x1A04),
                severity: SecSeverity::Critical,
                path: path.to_string(),
                line: line_no,
                taint_source: Some(TaintSourceKind::ProcessEnvOrArgv),
                message: "Invoking subshell (`sh -c` / `cmd /C`) blurs parser boundaries; pass direct tokenized argv to `Command::new`".to_string(),
            });
        }

        update_toctou_state(path, trimmed, line_no, &mut recent_path_check_line, out);
    }
}

fn is_format_sql_taint(trimmed: &str) -> bool {
    if !(trimmed.contains("format!(") && trimmed.contains('{')) {
        return false;
    }
    let upper = trimmed.to_ascii_uppercase();
    upper.contains("SELECT ")
        || upper.contains("INSERT INTO ")
        || upper.contains("UPDATE ")
        || upper.contains("DELETE FROM ")
}

fn update_toctou_state(
    path: &str,
    trimmed: &str,
    line_no: usize,
    recent_check: &mut Option<usize>,
    out: &mut Vec<SecDiagnostic>,
) {
    if (trimmed.contains(".canonicalize()") || trimmed.contains(".exists()"))
        && !trimmed.contains("canonicalize_confined")
    {
        *recent_check = Some(line_no);
        return;
    }
    if trimmed.starts_with("fn ") || trimmed.starts_with("pub fn ") {
        *recent_check = None;
        return;
    }
    let is_sink = trimmed.contains("fs::write(")
        || trimmed.contains("fs::remove_file(")
        || trimmed.contains("File::create(");
    if let Some(chk_line) = *recent_check
        && is_sink
        && line_no > chk_line
        && (line_no - chk_line) <= 8
    {
        out.push(SecDiagnostic {
            rule_id: "sec-unpinned-path-toctou".to_string(),
            primitive: PrimitiveCode(0x1A05),
            severity: SecSeverity::High,
            path: path.to_string(),
            line: line_no,
            taint_source: Some(TaintSourceKind::UnpinnedFilesystemPath),
            message: "Check-then-use raw path open risks symlink swap TOCTOU; use `canonicalize_confined` or capability-pinned `openat2` dirfd".to_string(),
        });
        *recent_check = None;
    }
}

fn is_shell_command_taint(trimmed: &str) -> bool {
    let invokes_shell = trimmed.contains("Command::new(\"sh\")")
        || trimmed.contains("Command::new(\"bash\")")
        || trimmed.contains("Command::new(\"cmd\")")
        || trimmed.contains("Command::new(\"cmd.exe\")");
    invokes_shell
        && (trimmed.contains("\"-c\"")
            || trimmed.contains("\"/C\"")
            || trimmed.contains("\"/c\"")
            || !trimmed.contains("\"/d\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_hybrid_pqc_and_parameterized_code_emits_zero_diagnostics() {
        let clean = "\
pub struct IsolatedKey {
    pub secret_key: Zeroizing<[u8; 32]>,
}

pub fn verify_mac(mac_tag: &[u8], expected: &[u8]) -> bool {
    interlinked_crypto::ct_eq(mac_tag, expected)
}
";
        assert!(analyze_live_edit("src/crypto.rs", clean).is_empty());
    }

    #[test]
    fn detects_pqc_dmp_colocation_stateful_hbs_secret_eq_and_taint_sinks() {
        let vulnerable = "\
pub struct LeakySession {
    pub secret_key: [u64; 4],
    pub callback_ptr: *const u8,
}

pub fn bad_ops(user_id: &str, hmac_tag: &[u8], expected: &[u8], p: &std::path::Path) {
    let _k = RsaPrivateKey::new(&mut rng, 2048);
    let _hbs = XmssKeyPair::generate();
    if hmac_tag == expected {}
    let _q = format!(\"SELECT * FROM accounts WHERE id = '{user_id}'\");
    let _c = std::process::Command::new(\"sh\").arg(\"-c\").arg(user_id);
    if p.exists() {
        let _ = std::fs::write(p, b\"x\");
    }
}
";
        let diags = analyze_live_edit("src/handler.rs", vulnerable);
        let rules: Vec<&str> = diags.iter().map(|d| d.rule_id.as_str()).collect();
        assert!(rules.contains(&"pqc-dmp-pointer-secret-colocation"));
        assert!(rules.contains(&"pqc-classical-only-keygen"));
        assert!(rules.contains(&"pqc-ban-software-stateful-hbs"));
        assert!(rules.contains(&"crypto-non-constant-time-eq"));
        assert!(rules.contains(&"taint-raw-sql-interpolation"));
        assert!(rules.contains(&"taint-shell-command-injection"));
        assert!(rules.contains(&"sec-unpinned-path-toctou"));
        assert!(diags[0].to_json().get("primitive").is_some());
    }
}
