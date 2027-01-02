//! Ring-1 PDF Carousel Object System (`craft-pdf::cos`) serializer, signature-safe
//! incremental update writer, and fail-closed glyph redaction with `BLAKE3` proof
//! digest (`pdfcraft-redact`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use interlinked_crypto::blake3_hash;

use crate::CreativeError;

const REDACTION_PROOF_DOMAIN: &[u8] = b"interlinked-creative-core:pdf-redaction-proof:v1\0";

/// Core PDF COS object representation (ISO 32000-1 §7.3).
#[derive(Debug, Clone, PartialEq)]
pub enum CosObj {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Name(String),
    Str(Vec<u8>),
    Array(Vec<CosObj>),
    Dict(BTreeMap<String, CosObj>),
    Ref(u32, u16),
}

/// Deterministic in-memory PDF COS document supporting base serialization.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CosDoc {
    objects: BTreeMap<u32, (u16, CosObj)>,
}

impl CosDoc {
    /// Creates an empty COS document.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces an indirect object `(id, generation) -> obj`.
    pub fn set_object(&mut self, id: u32, generation: u16, obj: CosObj) {
        self.objects.insert(id, (generation, obj));
    }

    /// Returns a reference to an indirect object if `id` and `generation` match.
    #[must_use]
    pub fn get_object(&self, id: u32, generation: u16) -> Option<&CosObj> {
        self.objects
            .get(&id)
            .and_then(|(g, obj)| if *g == generation { Some(obj) } else { None })
    }

    /// Returns the number of indirect objects in the document.
    #[must_use]
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Returns `true` when the document contains no indirect objects.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Serializes the document as a complete PDF 1.7 byte stream with xref table and trailer.
    #[must_use]
    pub fn serialize_base(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");

        let mut offsets: Vec<(u32, u16, usize)> = Vec::with_capacity(self.objects.len());
        let mut max_id = 0u32;

        for (&id, (generation, obj)) in &self.objects {
            let offset = out.len();
            write_indirect_object(&mut out, id, *generation, obj);
            offsets.push((id, *generation, offset));
            if id > max_id {
                max_id = id;
            }
        }

        let xref_offset = out.len();
        out.extend_from_slice(b"xref\n0 1\n0000000000 65535 f \n");
        write_xref_subsections(&mut out, &offsets);

        let size = u64::from(max_id) + 1;
        let trailer = format!("trailer\n<< /Size {size} >>\nstartxref\n{xref_offset}\n%%EOF\n");
        out.extend_from_slice(trailer.as_bytes());
        out
    }
}

/// Appends a signature-safe PDF incremental update (ISO 32000-1 §7.5.6) onto `base_bytes`.
///
/// The returned buffer is guaranteed to preserve `base_bytes` as an exact byte-for-byte
/// prefix so existing cryptographic ByteRange signatures over `base_bytes` remain valid.
#[must_use]
pub fn append_incremental_update(base_bytes: &[u8], updated: &[(u32, u16, CosObj)]) -> Vec<u8> {
    if updated.is_empty() {
        return base_bytes.to_vec();
    }

    let mut out = Vec::with_capacity(base_bytes.len() + updated.len() * 64 + 128);
    out.extend_from_slice(base_bytes);
    if !out.is_empty() && !out.ends_with(b"\n") {
        out.push(b'\n');
    }

    let prev_xref = find_last_startxref(base_bytes);
    let prev_size = find_last_trailer_size(base_bytes).unwrap_or(1);

    // Deduplicate by object id (last update wins) while emitting every updated object.
    let mut latest_offsets: BTreeMap<u32, (u16, usize)> = BTreeMap::new();
    let mut max_id = 0u32;

    for (id, generation, obj) in updated {
        let offset = out.len();
        write_indirect_object(&mut out, *id, *generation, obj);
        latest_offsets.insert(*id, (*generation, offset));
        if *id > max_id {
            max_id = *id;
        }
    }

    let xref_offset = out.len();
    out.extend_from_slice(b"xref\n");
    let sorted_entries: Vec<(u32, u16, usize)> = latest_offsets
        .into_iter()
        .map(|(id, (generation, offset))| (id, generation, offset))
        .collect();
    write_xref_subsections(&mut out, &sorted_entries);

    let size = prev_size.max(u64::from(max_id) + 1);
    let trailer = match prev_xref {
        Some(prev) => {
            format!("trailer\n<< /Size {size} /Prev {prev} >>\nstartxref\n{xref_offset}\n%%EOF\n")
        }
        None => format!("trailer\n<< /Size {size} >>\nstartxref\n{xref_offset}\n%%EOF\n"),
    };
    out.extend_from_slice(trailer.as_bytes());
    out
}

/// Axis-aligned redaction region on a 0- or 1-indexed PDF page.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RedactionBox {
    pub page: u32,
    pub x0: f32,
    pub y0: f32,
    pub x1: f32,
    pub y1: f32,
}

/// Positioned PDF glyph or text span with bounding box `[x0, y0, x1, y1]`.
#[derive(Debug, Clone, PartialEq)]
pub struct PdfGlyphSpan {
    pub page: u32,
    pub bounds: [f32; 4],
    pub text: String,
}

/// Independently verifies that zero surviving glyph spans intersect any redaction box.
///
/// Fails closed on non-finite or inverted redaction boxes and on any surviving span with
/// non-finite bounds or closed-interval overlap with a redaction box on the same page.
pub fn verify_no_redaction_residue(
    surviving: &[PdfGlyphSpan],
    boxes: &[RedactionBox],
) -> Result<(), CreativeError> {
    validate_redaction_boxes(boxes)?;

    for (span_index, span) in surviving.iter().enumerate() {
        if boxes.iter().any(|rbox| span_intersects_box(span, rbox)) {
            return Err(CreativeError::RedactionResidueDetected {
                page: span.page,
                span_index,
            });
        }
    }
    Ok(())
}

/// Strips every glyph span intersecting any redaction box, runs an independent
/// fail-closed residue verification scan, and returns `(surviving_spans, blake3_proof)`.
pub fn redact_and_verify_fail_closed(
    spans: &[PdfGlyphSpan],
    boxes: &[RedactionBox],
) -> Result<(Vec<PdfGlyphSpan>, [u8; 32]), CreativeError> {
    validate_redaction_boxes(boxes)?;

    let mut surviving = Vec::with_capacity(spans.len());
    let mut stripped_count = 0u64;

    for span in spans {
        if boxes.iter().any(|rbox| span_intersects_box(span, rbox)) {
            stripped_count += 1;
        } else {
            surviving.push(span.clone());
        }
    }

    // Independent fail-closed verification pass over surviving spans.
    verify_no_redaction_residue(&surviving, boxes)?;

    let digest = compute_redaction_proof_digest(&surviving, boxes, stripped_count);
    Ok((surviving, digest))
}

fn validate_redaction_boxes(boxes: &[RedactionBox]) -> Result<(), CreativeError> {
    for rbox in boxes {
        let valid = rbox.x0.is_finite()
            && rbox.y0.is_finite()
            && rbox.x1.is_finite()
            && rbox.y1.is_finite()
            && rbox.x0 <= rbox.x1
            && rbox.y0 <= rbox.y1;
        if !valid {
            return Err(CreativeError::InvalidRedactionBox { page: rbox.page });
        }
    }
    Ok(())
}

fn span_intersects_box(span: &PdfGlyphSpan, rbox: &RedactionBox) -> bool {
    if span.page != rbox.page {
        return false;
    }
    // Fail-closed: non-finite glyph coordinates can never evade redaction.
    if !span.bounds.iter().all(|v| v.is_finite()) {
        return true;
    }

    let sx0 = span.bounds[0].min(span.bounds[2]);
    let sx1 = span.bounds[0].max(span.bounds[2]);
    let sy0 = span.bounds[1].min(span.bounds[3]);
    let sy1 = span.bounds[1].max(span.bounds[3]);

    sx0 <= rbox.x1 && sx1 >= rbox.x0 && sy0 <= rbox.y1 && sy1 >= rbox.y0
}

fn canonical_f32_bits(v: f32) -> [u8; 4] {
    let normalized = if v == 0.0 { 0.0f32 } else { v };
    normalized.to_bits().to_le_bytes()
}

fn compute_redaction_proof_digest(
    surviving: &[PdfGlyphSpan],
    boxes: &[RedactionBox],
    stripped_count: u64,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(64 + boxes.len() * 20 + surviving.len() * 32);
    buf.extend_from_slice(REDACTION_PROOF_DOMAIN);
    buf.extend_from_slice(&(boxes.len() as u64).to_le_bytes());
    for rbox in boxes {
        buf.extend_from_slice(&rbox.page.to_le_bytes());
        buf.extend_from_slice(&canonical_f32_bits(rbox.x0));
        buf.extend_from_slice(&canonical_f32_bits(rbox.y0));
        buf.extend_from_slice(&canonical_f32_bits(rbox.x1));
        buf.extend_from_slice(&canonical_f32_bits(rbox.y1));
    }
    buf.extend_from_slice(&(surviving.len() as u64).to_le_bytes());
    for span in surviving {
        buf.extend_from_slice(&span.page.to_le_bytes());
        for coord in span.bounds {
            buf.extend_from_slice(&canonical_f32_bits(coord));
        }
        let text_bytes = span.text.as_bytes();
        buf.extend_from_slice(&(text_bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(text_bytes);
    }
    buf.extend_from_slice(&stripped_count.to_le_bytes());
    blake3_hash(&buf)
}

fn write_indirect_object(out: &mut Vec<u8>, id: u32, generation: u16, obj: &CosObj) {
    let header = format!("{id} {generation} obj\n");
    out.extend_from_slice(header.as_bytes());
    write_cos_obj(out, obj);
    out.extend_from_slice(b"\nendobj\n");
}

fn write_xref_subsections(out: &mut Vec<u8>, entries: &[(u32, u16, usize)]) {
    let mut idx = 0;
    while idx < entries.len() {
        let start_id = entries[idx].0;
        let mut end = idx + 1;
        while end < entries.len() && entries[end].0 == entries[end - 1].0 + 1 {
            end += 1;
        }
        let count = end - idx;
        let header = format!("{start_id} {count}\n");
        out.extend_from_slice(header.as_bytes());
        for &(_, generation, offset) in &entries[idx..end] {
            let line = format!("{offset:010} {generation:05} n \n");
            out.extend_from_slice(line.as_bytes());
        }
        idx = end;
    }
}

fn write_cos_obj(out: &mut Vec<u8>, obj: &CosObj) {
    match obj {
        CosObj::Null => out.extend_from_slice(b"null"),
        CosObj::Bool(true) => out.extend_from_slice(b"true"),
        CosObj::Bool(false) => out.extend_from_slice(b"false"),
        CosObj::Int(v) => out.extend_from_slice(v.to_string().as_bytes()),
        CosObj::Real(v) => write_cos_real(out, *v),
        CosObj::Name(name) => write_cos_name(out, name),
        CosObj::Str(bytes) => write_cos_string(out, bytes),
        CosObj::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                write_cos_obj(out, item);
            }
            out.push(b']');
        }
        CosObj::Dict(map) => {
            out.extend_from_slice(b"<<");
            for (key, value) in map {
                out.push(b' ');
                write_cos_name(out, key);
                out.push(b' ');
                write_cos_obj(out, value);
            }
            out.extend_from_slice(b" >>");
        }
        CosObj::Ref(id, generation) => {
            let s = format!("{id} {generation} R");
            out.extend_from_slice(s.as_bytes());
        }
    }
}

fn write_cos_real(out: &mut Vec<u8>, v: f64) {
    if !v.is_finite() || v == 0.0 {
        out.push(b'0');
        return;
    }
    let formatted = format!("{v:.6}");
    let trimmed = formatted.trim_end_matches('0').trim_end_matches('.');
    out.extend_from_slice(trimmed.as_bytes());
}

fn write_cos_name(out: &mut Vec<u8>, name: &str) {
    out.push(b'/');
    for &b in name.as_bytes() {
        let needs_escape = !(0x21..=0x7E).contains(&b)
            || matches!(
                b,
                b'#' | b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
            );
        if needs_escape {
            let mut hex = String::with_capacity(3);
            let _ = write!(hex, "#{b:02X}");
            out.extend_from_slice(hex.as_bytes());
        } else {
            out.push(b);
        }
    }
}

fn write_cos_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b'(');
    for &b in bytes {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'(' => out.extend_from_slice(b"\\("),
            b')' => out.extend_from_slice(b"\\)"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x20..=0x7E => out.push(b),
            _ => {
                let mut oct = String::with_capacity(4);
                let _ = write!(oct, "\\{b:03o}");
                out.extend_from_slice(oct.as_bytes());
            }
        }
    }
    out.push(b')');
}

fn find_last_startxref(bytes: &[u8]) -> Option<usize> {
    let needle = b"startxref";
    let pos = bytes
        .windows(needle.len())
        .rposition(|window| window == needle)?;
    let tail = &bytes[pos + needle.len()..];
    parse_first_ascii_usize(tail)
}

fn find_last_trailer_size(bytes: &[u8]) -> Option<u64> {
    let needle = b"/Size";
    let pos = bytes
        .windows(needle.len())
        .rposition(|window| window == needle)?;
    let tail = &bytes[pos + needle.len()..];
    parse_first_ascii_usize(tail).map(|v| v as u64)
}

fn parse_first_ascii_usize(slice: &[u8]) -> Option<usize> {
    let start = slice.iter().position(|b| !b.is_ascii_whitespace())?;
    let rest = &slice[start..];
    let len = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if len == 0 {
        return None;
    }
    std::str::from_utf8(&rest[..len])
        .ok()?
        .parse::<usize>()
        .ok()
}
