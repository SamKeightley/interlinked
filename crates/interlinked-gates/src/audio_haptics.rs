//! Multisensory Audio (Family `0x12`) & Haptics (Family `0x13`) static hazard gates.
//!
//! Enforces:
//! 1. Real-time audio thread purity (`0x1200`): bans heap allocation (`Vec::new`, `Box::new`),
//!    mutex locking (`.lock()`), stdio formatting (`println!`), and filesystem I/O (`fs::`)
//!    inside `process_audio`, `audio_callback`, and `render_audio`.
//! 2. LRA haptic transient envelope (`0x1300`): flags tactile transient durations `> 20` ms
//!    (`haptic_pulse(ms)` / `transient_ms > 20`).
//! 3. Haptic render-loop ban (`0x1300`): flags haptic actuator calls inside `render(` / `draw(`
//!    UI frame loops.

use std::collections::BTreeMap;

use crate::ast_vm::{
    compute_line_starts, find_matching_brace, find_matching_paren, is_ident_byte, offset_to_line,
    scrub_source_preserving_lines,
};
use crate::crypto_pqc::extract_ident_tokens;
pub use crate::{GateFinding, GateSeverity};

/// Primitive `0x1200`: `realtime-audio-callback-purity`.
pub const PRIMITIVE_AUDIO_CALLBACK_PURITY: u16 = 0x1200;
/// Primitive `0x1300`: `lra-transient-duration-envelope`.
pub const PRIMITIVE_HAPTIC_LRA_ENVELOPE: u16 = 0x1300;

/// Maximum crisp LRA tactile transient duration in milliseconds (`<= 20` ms).
pub const MAX_LRA_TRANSIENT_MS: f64 = 20.0;

const AUDIO_RT_FN_NAMES: &[&str] = &["process_audio", "audio_callback", "render_audio"];
const UI_RENDER_FN_NAMES: &[&str] = &[
    "render",
    "draw",
    "render_frame",
    "render_ui",
    "draw_frame",
    "draw_ui",
    "paint",
];
const HAPTIC_TRANSIENT_CALLS: &[&str] = &[
    "haptic_pulse",
    "lra_pulse",
    "lra_transient",
    "haptic_transient",
    "trigger_haptic_pulse",
];
const HAPTIC_DURATION_FIELDS: &[&str] = &[
    "transient_ms",
    "transient_duration_ms",
    "haptic_duration_ms",
    "lra_duration_ms",
    "pulse_ms",
];

struct NamedFnSpan {
    name: String,
    body_start: usize,
    body_end: usize,
}

/// Scans `code` at `rel_path` for Family `0x12` real-time audio and Family `0x13` LRA haptic hazards.
#[must_use]
pub fn scan_multisensory_hazards(rel_path: &str, code: &str) -> Vec<GateFinding> {
    let scrubbed = scrub_source_preserving_lines(rel_path, code);
    let line_starts = compute_line_starts(&scrubbed);
    let fn_spans = collect_named_function_spans(&scrubbed);
    let numeric_bindings = collect_numeric_bindings(&scrubbed);

    let mut findings = Vec::new();
    for span in &fn_spans {
        let Some(body) = scrubbed.get(span.body_start..span.body_end) else {
            continue;
        };
        let base_line = offset_to_line(&line_starts, span.body_start);
        if AUDIO_RT_FN_NAMES.contains(&span.name.as_str()) {
            scan_audio_callback_body(rel_path, &span.name, body, base_line, &mut findings);
        } else if UI_RENDER_FN_NAMES.contains(&span.name.as_str()) {
            scan_ui_render_body(rel_path, &span.name, body, base_line, &mut findings);
        }
    }

    scan_haptic_transient_durations(
        rel_path,
        &scrubbed,
        &line_starts,
        &numeric_bindings,
        &mut findings,
    );

    findings.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.rule_id.cmp(&b.rule_id)));
    findings.dedup_by(|a, b| a.line == b.line && a.rule_id == b.rule_id);
    findings
}

fn scan_audio_callback_body(
    rel_path: &str,
    fn_name: &str,
    body: &str,
    base_line: usize,
    findings: &mut Vec<GateFinding>,
) {
    for (idx, line) in body.split('\n').enumerate() {
        let line_no = base_line + idx;
        for hazard in detect_audio_rt_line_hazards(line) {
            findings.push(GateFinding {
                rule_id: "audio-rt-callback-hazard".to_string(),
                primitive_code: PRIMITIVE_AUDIO_CALLBACK_PURITY,
                severity: GateSeverity::High,
                file: rel_path.to_string(),
                line: line_no,
                message: format!(
                    "Real-time audio callback `{fn_name}` contains blocking/allocating `{hazard}`; pre-allocate lock-free ring buffers outside the audio thread"
                ),
            });
        }
    }
}

fn detect_audio_rt_line_hazards(line: &str) -> Vec<&'static str> {
    let mut hits = Vec::new();
    if line.contains("Vec::new")
        || line.contains("Vec::<")
        || line.contains("Vec::with_capacity")
        || line.contains("vec![")
    {
        hits.push("Vec::new");
    }
    if line.contains("Box::new") {
        hits.push("Box::new");
    }
    if line.contains(".lock(") || line.contains("Mutex::lock") {
        hits.push(".lock()");
    }
    if line.contains("println!") || line.contains("eprintln!") {
        hits.push("println!");
    }
    if has_fs_namespace_access(line) {
        hits.push("fs::");
    }
    hits
}

fn has_fs_namespace_access(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = line.get(from..).and_then(|s| s.find("fs::")) {
        let pos = from + rel;
        let left_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        if left_ok {
            return true;
        }
        from = pos + 1;
    }
    false
}

fn scan_ui_render_body(
    rel_path: &str,
    fn_name: &str,
    body: &str,
    base_line: usize,
    findings: &mut Vec<GateFinding>,
) {
    for (idx, line) in body.split('\n').enumerate() {
        let line_no = base_line + idx;
        if line_has_haptic_invocation(line) {
            findings.push(GateFinding {
                rule_id: "haptic-in-render-loop".to_string(),
                primitive_code: PRIMITIVE_HAPTIC_LRA_ENVELOPE,
                severity: GateSeverity::High,
                file: rel_path.to_string(),
                line: line_no,
                message: format!(
                    "Haptic actuator call inside UI `{fn_name}` loop causes continuous buzz; trigger haptics only on discrete edge-triggered state transitions"
                ),
            });
        }
    }
}

fn line_has_haptic_invocation(line: &str) -> bool {
    let bytes = line.as_bytes();
    for tok in extract_ident_tokens(line) {
        let lower = tok.to_ascii_lowercase();
        let is_haptic =
            lower.contains("haptic") || lower == "lra_pulse" || lower == "lra_transient";
        if is_haptic && is_followed_by_open_paren(line, bytes, tok) {
            return true;
        }
    }
    false
}

fn is_followed_by_open_paren(line: &str, bytes: &[u8], tok: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = line.get(from..).and_then(|s| s.find(tok)) {
        let pos = from + rel;
        let end = pos + tok.len();
        let left_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let right_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            let mut k = end;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if bytes.get(k) == Some(&b'(') {
                return true;
            }
        }
        from = pos + 1;
    }
    false
}

fn scan_haptic_transient_durations(
    rel_path: &str,
    scrubbed: &str,
    line_starts: &[usize],
    bindings: &BTreeMap<String, f64>,
    findings: &mut Vec<GateFinding>,
) {
    scan_haptic_pulse_calls(rel_path, scrubbed, line_starts, bindings, findings);
    for (idx, line) in scrubbed.split('\n').enumerate() {
        let line_no = idx + 1;
        if let Some((field, ms)) = find_excess_duration_binding_on_line(line, bindings) {
            findings.push(GateFinding {
                rule_id: "haptic-lra-transient-over-20ms".to_string(),
                primitive_code: PRIMITIVE_HAPTIC_LRA_ENVELOPE,
                severity: GateSeverity::High,
                file: rel_path.to_string(),
                line: line_no,
                message: format!(
                    "LRA haptic transient `{field}` duration ({ms} ms) exceeds 20 ms crispness envelope"
                ),
            });
        }
    }
}

fn scan_haptic_pulse_calls(
    rel_path: &str,
    scrubbed: &str,
    line_starts: &[usize],
    bindings: &BTreeMap<String, f64>,
    findings: &mut Vec<GateFinding>,
) {
    let bytes = scrubbed.as_bytes();
    for call_name in HAPTIC_TRANSIENT_CALLS {
        let mut from = 0usize;
        while let Some(rel) = scrubbed.get(from..).and_then(|s| s.find(call_name)) {
            let pos = from + rel;
            let end = pos + call_name.len();
            let left_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
            let right_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
            if left_ok
                && right_ok
                && let Some(ms) = extract_excess_call_duration(scrubbed, bytes, end, bindings)
            {
                let line_no = offset_to_line(line_starts, pos);
                findings.push(GateFinding {
                    rule_id: "haptic-lra-transient-over-20ms".to_string(),
                    primitive_code: PRIMITIVE_HAPTIC_LRA_ENVELOPE,
                    severity: GateSeverity::High,
                    file: rel_path.to_string(),
                    line: line_no,
                    message: format!(
                        "LRA `{call_name}` transient duration ({ms} ms) exceeds 20 ms tactile ceiling"
                    ),
                });
            }
            from = pos + 1;
        }
    }
}

fn extract_excess_call_duration(
    scrubbed: &str,
    bytes: &[u8],
    mut after_ident: usize,
    bindings: &BTreeMap<String, f64>,
) -> Option<f64> {
    while after_ident < bytes.len() && bytes[after_ident].is_ascii_whitespace() {
        after_ident += 1;
    }
    let close = find_matching_paren(bytes, after_ident)?;
    let args_str = scrubbed.get(after_ident + 1..close - 1)?;
    for arg in args_str.split(',') {
        if let Some(ms) = resolve_duration_expr(arg.trim(), bindings)
            && ms > MAX_LRA_TRANSIENT_MS
        {
            return Some(ms);
        }
    }
    None
}

fn find_excess_duration_binding_on_line<'a>(
    line: &str,
    bindings: &BTreeMap<String, f64>,
) -> Option<(&'a str, f64)> {
    for &field in HAPTIC_DURATION_FIELDS {
        let Some(pos) = find_exact_ident_in_line(line, field) else {
            continue;
        };
        let rest = line.get(pos + field.len()..)?.trim_start();
        let rhs = extract_assignment_or_field_rhs(rest)?;
        if let Some(ms) = resolve_duration_expr(rhs, bindings)
            && ms > MAX_LRA_TRANSIENT_MS
        {
            return Some((field, ms));
        }
    }
    None
}

fn find_exact_ident_in_line(line: &str, target: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = line.get(from..).and_then(|s| s.find(target)) {
        let pos = from + rel;
        let end = pos + target.len();
        let left_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let right_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            return Some(pos);
        }
        from = pos + 1;
    }
    None
}

fn extract_assignment_or_field_rhs(rest: &str) -> Option<&str> {
    if let Some(after_colon) = rest.strip_prefix(':') {
        if let Some((_, after_eq)) = after_colon.split_once('=')
            && !after_eq.starts_with('=')
        {
            return Some(trim_rhs_expr(after_eq));
        }
        return Some(trim_rhs_expr(after_colon));
    }
    if let Some(after_eq) = rest.strip_prefix('=')
        && !after_eq.starts_with('=')
    {
        return Some(trim_rhs_expr(after_eq));
    }
    None
}

fn trim_rhs_expr(raw: &str) -> &str {
    raw.split([';', ',', '}', ')']).next().unwrap_or(raw).trim()
}

fn resolve_duration_expr(expr: &str, bindings: &BTreeMap<String, f64>) -> Option<f64> {
    if let Some(num) = parse_numeric_literal_ms(expr) {
        return Some(num);
    }
    bindings.get(expr).copied()
}

fn parse_numeric_literal_ms(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let first = trimmed.as_bytes().first().copied()?;
    if !first.is_ascii_digit() {
        return None;
    }
    let mut cleaned = String::new();
    for ch in trimmed.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            cleaned.push(ch);
        } else if ch == '_' {
            continue;
        } else {
            break;
        }
    }
    let val = cleaned.parse::<f64>().ok()?;
    val.is_finite().then_some(val)
}

fn collect_numeric_bindings(scrubbed: &str) -> BTreeMap<String, f64> {
    let mut map = BTreeMap::new();
    for line in scrubbed.lines() {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("let mut ")
            .or_else(|| trimmed.strip_prefix("let "))
            .or_else(|| trimmed.strip_prefix("const "))
            .or_else(|| trimmed.strip_prefix("pub const "));
        let Some(decl) = rest else {
            continue;
        };
        let Some((lhs, rhs)) = decl.split_once('=') else {
            continue;
        };
        if rhs.starts_with('=') {
            continue;
        }
        let name = lhs.split(':').next().unwrap_or(lhs).trim();
        if !name.is_empty()
            && name.bytes().all(is_ident_byte)
            && let Some(val) = parse_numeric_literal_ms(trim_rhs_expr(rhs))
        {
            map.insert(name.to_string(), val);
        }
    }
    map
}

fn collect_named_function_spans(scrubbed: &str) -> Vec<NamedFnSpan> {
    let mut spans = collect_brace_named_functions(scrubbed);
    spans.extend(collect_python_def_functions(scrubbed));
    spans
}

fn collect_brace_named_functions(scrubbed: &str) -> Vec<NamedFnSpan> {
    let bytes = scrubbed.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'('
            && let Some((span, next_idx)) = try_parse_brace_fn_at(scrubbed, bytes, i)
        {
            out.push(span);
            i = next_idx;
        } else {
            i += 1;
        }
    }
    out
}

fn try_parse_brace_fn_at(
    scrubbed: &str,
    bytes: &[u8],
    open_paren: usize,
) -> Option<(NamedFnSpan, usize)> {
    let name = identifier_before_open_paren(scrubbed, bytes, open_paren)?;
    if !is_target_fn_name(&name) {
        return None;
    }
    let after_params = find_matching_paren(bytes, open_paren)?;
    let (body_start, body_end) = find_brace_after_signature(bytes, after_params)?;
    Some((
        NamedFnSpan {
            name,
            body_start,
            body_end,
        },
        body_end,
    ))
}

fn is_target_fn_name(name: &str) -> bool {
    AUDIO_RT_FN_NAMES.contains(&name) || UI_RENDER_FN_NAMES.contains(&name)
}

fn identifier_before_open_paren(scrubbed: &str, bytes: &[u8], open_paren: usize) -> Option<String> {
    let mut end = open_paren;
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if end > 0 && bytes[end - 1] == b'>' {
        end = rewind_balanced_angles(bytes, end - 1)?;
        while end > 0 && bytes[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
    }
    let mut start = end;
    while start > 0 && is_ident_byte(bytes[start - 1]) {
        start -= 1;
    }
    if start == end {
        return None;
    }
    // Verify preceded by `fn`/`function`/`func`/return-type rather than `.` or call expression
    let mut kw_end = start;
    while kw_end > 0 && bytes[kw_end - 1].is_ascii_whitespace() {
        kw_end -= 1;
    }
    if kw_end > 0 && matches!(bytes[kw_end - 1], b'.' | b':' | b'=') {
        return None;
    }
    let prev_ident_ok =
        kw_end > 0 && (is_ident_byte(bytes[kw_end - 1]) || bytes[kw_end - 1] == b'*');
    prev_ident_ok.then(|| scrubbed[start..end].to_string())
}

fn rewind_balanced_angles(bytes: &[u8], close_gt: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = close_gt;
    loop {
        match bytes[i] {
            b'>' => depth += 1,
            b'<' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            b';' | b'{' | b'}' => return None,
            _ => {}
        }
        if i == 0 {
            return None;
        }
        i -= 1;
    }
}

fn find_brace_after_signature(bytes: &[u8], mut idx: usize) -> Option<(usize, usize)> {
    while idx < bytes.len() {
        match bytes[idx] {
            b';' => return None,
            b'{' => {
                let close = find_matching_brace(bytes, idx)?;
                return Some((idx, close));
            }
            _ => idx += 1,
        }
    }
    None
}

fn collect_python_def_functions(scrubbed: &str) -> Vec<NamedFnSpan> {
    let line_starts = compute_line_starts(scrubbed);
    let lines: Vec<&str> = scrubbed.split('\n').collect();
    let mut out = Vec::new();
    let mut idx = 0usize;

    while idx < lines.len() {
        let Some((name, end_line)) = try_parse_python_def_at(&lines, idx) else {
            idx += 1;
            continue;
        };
        let body_start = line_starts.get(idx + 1).copied().unwrap_or(scrubbed.len());
        let body_end = line_starts.get(end_line).copied().unwrap_or(scrubbed.len());
        if body_start < body_end {
            out.push(NamedFnSpan {
                name,
                body_start,
                body_end,
            });
        }
        idx = end_line;
    }
    out
}

fn try_parse_python_def_at(lines: &[&str], idx: usize) -> Option<(String, usize)> {
    let line = *lines.get(idx)?;
    let indent = leading_indent_cols(line);
    let trimmed = line.trim_start();
    let after_def = trimmed.strip_prefix("def ")?;
    let name = after_def.split('(').next().unwrap_or("").trim();
    if !is_target_fn_name(name) || !trimmed.trim_end().ends_with(':') {
        return None;
    }
    let mut end_line = idx + 1;
    while end_line < lines.len() {
        let candidate = lines[end_line];
        if !candidate.trim().is_empty() && leading_indent_cols(candidate) <= indent {
            break;
        }
        end_line += 1;
    }
    Some((name.to_string(), end_line))
}

fn leading_indent_cols(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| matches!(b, b' ' | b'\t'))
        .map(|b| if b == b'\t' { 4_usize } else { 1_usize })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_alloc_lock_stdio_and_fs_inside_rt_audio_callbacks_only() {
        let src = "\
pub fn init_audio_engine() -> Vec<f32> {
    println!(\"initializing audio engine\");
    let _cfg = std::fs::read_to_string(\"audio.toml\");
    Vec::new()
}

pub fn process_audio(samples: &mut [f32], state: &Mutex<u32>) {
    let mut scratch: Vec<f32> = Vec::new();
    let _boxed = Box::new(0.0_f32);
    let _guard = state.lock();
    println!(\"tick\");
    let _raw = fs::read(\"impulse.wav\");
    scratch.clear();
    let _ = samples;
}
";
        let hits = scan_multisensory_hazards("crates/synth/src/dsp.rs", src);
        assert_eq!(hits.len(), 5);
        for hit in &hits {
            assert_eq!(hit.rule_id, "audio-rt-callback-hazard");
            assert_eq!(hit.primitive_code, PRIMITIVE_AUDIO_CALLBACK_PURITY);
            assert!((8..=12).contains(&hit.line), "unexpected line {}", hit.line);
        }

        // Pure zero-alloc lock-free audio_callback and render_audio pass with 0 findings
        let clean_rt = "\
pub fn audio_callback(out: &mut [f32], phase: &mut f32) {
    for sample in out.iter_mut() {
        *sample = *phase;
        *phase = (*phase + 0.01) % 1.0;
    }
}

pub fn render_audio(out: &mut [f32]) {
    out.fill(0.0);
}
";
        assert!(scan_multisensory_hazards("crates/synth/src/dsp.rs", clean_rt).is_empty());
    }

    #[test]
    fn flags_lra_haptic_transients_over_20ms_and_haptic_calls_in_render_or_draw() {
        let bad_haptics = "\
pub fn on_error_toast() {
    haptic_pulse(35);
    let ms = 25;
    haptic_pulse(ms);
    let transient_ms: u32 = 40;
    let _ = transient_ms;
}

pub fn render(ctx: &mut UiCtx) {
    ctx.haptic_pulse(10);
}

pub fn draw(canvas: &mut Canvas) {
    trigger_haptic(8);
    let _ = canvas;
}
";
        let hits = scan_multisensory_hazards("crates/mia-gui/src/feedback.rs", bad_haptics);
        let over_20: Vec<&GateFinding> = hits
            .iter()
            .filter(|h| h.rule_id == "haptic-lra-transient-over-20ms")
            .collect();
        let in_render: Vec<&GateFinding> = hits
            .iter()
            .filter(|h| h.rule_id == "haptic-in-render-loop")
            .collect();

        assert_eq!(over_20.len(), 3);
        assert_eq!(over_20[0].line, 2);
        assert_eq!(over_20[1].line, 4);
        assert_eq!(over_20[2].line, 5);

        assert_eq!(in_render.len(), 2);
        assert_eq!(in_render[0].line, 10);
        assert_eq!(in_render[1].line, 14);

        // Edge-triggered haptic_pulse(<= 20) outside render/draw passes cleanly
        let clean_haptics = "\
pub fn on_operator_commit() {
    let transient_ms = 12;
    haptic_pulse(transient_ms);
    haptic_pulse(20);
}
";
        assert!(
            scan_multisensory_hazards("crates/mia-gui/src/feedback.rs", clean_haptics).is_empty()
        );

        let py_render = "\
def render(ui):
    haptic_pulse(12)
";
        let py_hits = scan_multisensory_hazards("ui/view.py", py_render);
        assert_eq!(py_hits.len(), 1);
        assert_eq!(py_hits[0].rule_id, "haptic-in-render-loop");
        assert_eq!(py_hits[0].line, 2);
    }
}
