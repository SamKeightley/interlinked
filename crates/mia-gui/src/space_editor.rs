//! Clean-room `SpaceEditor`: wraps `interlinked_base::ProjectionBuffer` + `DisplayPipeline`,
//! Multi-Skin `SkinProfile` (`indent_width`, `allman_braces`) routing comment-only edits to
//! `TriviaSidecar` without mutating `drongo_syntax` `body_hash`, `@cone` Call-Cone multi-file
//! slice opener with single-step cross-buffer undo, pairwise-disjoint `SelectionSet` sweep-line
//! coalescer + `ColumnarProjector`, edit-immune `ScrollPin`, 1D sweep-line diagnostic underline
//! segmenter, and causal-versioned UTF-16 LSP response pin reconciler.
//!
//! Zero cross-Space imports (`0` imports from `space_vcs`, `space_agent`, or `space_terminal`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::RangeInclusive;

use drongo_syntax::{ParsedFile, SymbolId, parse_source, reconcile_symbol_ids};
use interlinked_base::{CausalBuffer, CausalPin, DisplayPipeline, ProjectionBuffer};
use interlinked_cortex::{SecDiagnostic, analyze_live_edit};
use interlinked_crypto::blake3_hash;
use mia_gpu::{PrimKind, UberPrimitiveInstance};
use mia_ui::{FontAtlas, GlyphRunSpec, TtfFont};

/// Personal syntax formatting lens (`SkinLensStage` configuration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkinProfile {
    pub indent_width: u8,
    pub allman_braces: bool,
}

impl Default for SkinProfile {
    fn default() -> Self {
        Self {
            indent_width: 4,
            allman_braces: false,
        }
    }
}

impl SkinProfile {
    /// Projects `canonical_src` through this personal visual formatting lens without mutating
    /// underlying canonical AST tokens.
    #[must_use]
    pub fn project_source(&self, canonical_src: &str) -> String {
        let step = usize::from(self.indent_width.max(1));
        let mut out = String::with_capacity(canonical_src.len() + 32);
        let mut brace_depth = 0usize;

        for raw_line in canonical_src.lines() {
            self.project_single_line(raw_line, step, &mut brace_depth, &mut out);
        }
        if !canonical_src.ends_with('\n') && out.ends_with('\n') {
            out.pop();
        }
        out
    }

    fn project_single_line(
        &self,
        raw_line: &str,
        step: usize,
        brace_depth: &mut usize,
        out: &mut String,
    ) {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            out.push('\n');
            return;
        }
        if trimmed.starts_with('}') {
            *brace_depth = brace_depth.saturating_sub(1);
        }
        let indent = " ".repeat(*brace_depth * step);
        let is_comment = trimmed.starts_with("//") || trimmed.starts_with("/*");

        if self.allman_braces && !is_comment && trimmed.ends_with('{') && trimmed.len() > 1 {
            let head = trimmed[..trimmed.len() - 1].trim_end();
            out.push_str(&indent);
            out.push_str(head);
            out.push('\n');
            out.push_str(&indent);
            out.push_str("{\n");
            *brace_depth += 1;
            return;
        }

        out.push_str(&indent);
        out.push_str(trimmed);
        out.push('\n');

        if !is_comment {
            let opens = trimmed.bytes().filter(|&b| b == b'{').count();
            let closes = trimmed
                .bytes()
                .skip(usize::from(trimmed.starts_with('}')))
                .filter(|&b| b == b'}')
                .count();
            *brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
        }
    }
}

/// Per-symbol comment/whitespace sidecar note decoupled from `BodyHash` & `ContractHash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriviaSidecarEntry {
    pub symbol_id: SymbolId,
    pub leading_or_trailing_trivia: String,
    pub sidecar_digest: [u8; 32],
}

/// Personal / decoupled trivia sidecar table absorbing comment-only edits without dirtying
/// semantic `BodyHash` or `ContractHash` (`EDT-01`).
#[derive(Debug, Clone, Default)]
pub struct TriviaSidecar {
    entries: BTreeMap<SymbolId, TriviaSidecarEntry>,
}

impl TriviaSidecar {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert(&mut self, symbol_id: SymbolId, trivia: impl Into<String>) -> [u8; 32] {
        let leading_or_trailing_trivia = trivia.into();
        let sidecar_digest = blake3_hash(leading_or_trailing_trivia.as_bytes());
        self.entries.insert(
            symbol_id,
            TriviaSidecarEntry {
                symbol_id,
                leading_or_trailing_trivia,
                sidecar_digest,
            },
        );
        sidecar_digest
    }

    #[must_use]
    pub fn get(&self, symbol_id: SymbolId) -> Option<&TriviaSidecarEntry> {
        self.entries.get(&symbol_id)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Classification of how an incoming buffer edit was routed under [`SkinProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditRouteOutcome {
    /// Only comments or inter-token whitespace changed; `body_hash` and `contract_hash` are invariant.
    RoutedToTriviaSidecar { updated_symbols: usize },
    /// Semantic tokens changed; `CausalBuffer`, CST, and Horizon-1 security diagnostics updated.
    MutatedSemanticBuffer { seq: u32, h1_diagnostics: usize },
}

/// Topological sort key ordering `@cone` Call-Cone slices across multiple files.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallConeSlotKey {
    pub depth: u8,
    pub path: String,
    pub symbol_id: SymbolId,
}

/// Mounted multi-file `@cone` excerpt anchored by lazy 20-byte `CausalPin`s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConeExcerpt {
    pub key: CallConeSlotKey,
    pub symbol_name: String,
    pub buffer_id: u64,
    pub start_pin: CausalPin,
    pub end_pin: CausalPin,
}

/// Directional single selection or caret (`anchor == head`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditorSelection {
    pub anchor: usize,
    pub head: usize,
}

impl EditorSelection {
    #[must_use]
    pub const fn caret(offset: usize) -> Self {
        Self {
            anchor: offset,
            head: offset,
        }
    }

    #[must_use]
    pub const fn range(anchor: usize, head: usize) -> Self {
        Self { anchor, head }
    }

    #[inline]
    #[must_use]
    pub fn start(self) -> usize {
        self.anchor.min(self.head)
    }

    #[inline]
    #[must_use]
    pub fn end(self) -> usize {
        self.anchor.max(self.head)
    }

    #[inline]
    #[must_use]
    pub const fn is_caret(self) -> bool {
        self.anchor == self.head
    }

    #[inline]
    #[must_use]
    pub const fn is_reversed(self) -> bool {
        self.head < self.anchor
    }
}

/// Normalized set of pairwise-disjoint sorted [`EditorSelection`]s coalesced via `O(C)` sweep-line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelectionSet {
    selections: Vec<EditorSelection>,
}

impl SelectionSet {
    /// Sorts and sweep-line-coalesces arbitrary overlapping, touching, or duplicate selections
    /// into strictly pairwise-disjoint ranges.
    #[must_use]
    pub fn from_raw(mut raw: Vec<EditorSelection>) -> Self {
        if raw.is_empty() {
            return Self {
                selections: Vec::new(),
            };
        }
        raw.sort_by(|a, b| {
            a.start()
                .cmp(&b.start())
                .then_with(|| a.end().cmp(&b.end()))
        });

        let mut merged: Vec<EditorSelection> = Vec::with_capacity(raw.len());
        for next in raw {
            let Some(last) = merged.last_mut() else {
                merged.push(next);
                continue;
            };
            if selections_should_merge(*last, next) {
                let lo = last.start().min(next.start());
                let hi = last.end().max(next.end());
                let rev = last.is_reversed() && next.is_reversed();
                *last = if rev {
                    EditorSelection::range(hi, lo)
                } else {
                    EditorSelection::range(lo, hi)
                };
            } else {
                merged.push(next);
            }
        }
        Self { selections: merged }
    }

    #[must_use]
    pub fn selections(&self) -> &[EditorSelection] {
        &self.selections
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.selections.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.selections.is_empty()
    }
}

fn selections_should_merge(a: EditorSelection, b: EditorSelection) -> bool {
    b.start() <= a.end()
}

/// Rectangular block-mode projector mapping `[col_min, col_max] x [row_min..=row_max]` over
/// tab-expanded visual columns with UTF-8 char-boundary snapping into a [`SelectionSet`].
pub struct ColumnarProjector;

impl ColumnarProjector {
    #[must_use]
    pub fn project_block(
        text: &str,
        rows: RangeInclusive<usize>,
        visual_cols: (usize, usize),
        tab_width: usize,
    ) -> SelectionSet {
        let tw = tab_width.max(1);
        let (col_lo, col_hi) = if visual_cols.0 <= visual_cols.1 {
            (visual_cols.0, visual_cols.1)
        } else {
            (visual_cols.1, visual_cols.0)
        };
        let reversed = visual_cols.1 < visual_cols.0;

        let mut raw = Vec::new();
        let mut line_byte_start = 0usize;
        for (row_idx, line) in text.split('\n').enumerate() {
            let clean_line = line.strip_suffix('\r').unwrap_or(line);
            if rows.contains(&row_idx) {
                let start_off = line_byte_start + visual_col_to_byte(clean_line, col_lo, tw);
                let end_off = line_byte_start + visual_col_to_byte(clean_line, col_hi, tw);
                let sel = if reversed {
                    EditorSelection::range(end_off, start_off)
                } else {
                    EditorSelection::range(start_off, end_off)
                };
                raw.push(sel);
            }
            line_byte_start += line.len() + 1;
        }
        SelectionSet::from_raw(raw)
    }
}

fn visual_col_to_byte(line: &str, target_vcol: usize, tab_width: usize) -> usize {
    let mut vcol = 0usize;
    for (byte_idx, ch) in line.char_indices() {
        if vcol >= target_vcol {
            return byte_idx;
        }
        if ch == '\t' {
            vcol += tab_width - (vcol % tab_width);
        } else {
            vcol += 1;
        }
    }
    line.len()
}

/// Edit-immune viewport scroll anchor keeping visible code pixel-stationary when lines are
/// inserted or deleted above the viewport (`EDT-01`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScrollPin {
    pub buffer_id: u64,
    pub top_pin: CausalPin,
    pub sub_pixel_offset: [f64; 2],
}

impl ScrollPin {
    #[must_use]
    pub fn pin_row(
        buffer_id: u64,
        buf: &CausalBuffer,
        row: usize,
        sub_pixel_offset: [f64; 2],
    ) -> Self {
        let text = buf.text();
        let byte_off = row_to_byte_offset(&text, row);
        let top_pin = buf.pin_at(byte_off, true);
        Self {
            buffer_id,
            top_pin,
            sub_pixel_offset,
        }
    }

    #[must_use]
    pub fn resolve_byte(&self, buf: &CausalBuffer) -> usize {
        buf.resolve_pin(&self.top_pin)
    }

    #[must_use]
    pub fn resolve_row(&self, buf: &CausalBuffer) -> usize {
        let byte_off = buf.resolve_pin(&self.top_pin);
        let text = buf.text();
        let clamped = byte_off.min(text.len());
        text.as_bytes()[..clamped]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
    }
}

fn row_to_byte_offset(text: &str, target_row: usize) -> usize {
    if target_row == 0 {
        return 0;
    }
    let mut seen_rows = 0usize;
    for (idx, b) in text.bytes().enumerate() {
        if b == b'\n' {
            seen_rows += 1;
            if seen_rows == target_row {
                return idx + 1;
            }
        }
    }
    text.len()
}

/// Diagnostic underline severity rank (`Error` > `Warning` > `Info` > `Hint`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagSeverity {
    Hint = 0,
    Info = 1,
    Warning = 2,
    Error = 3,
}

/// Input column span for a single diagnostic on a display row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticSpan {
    pub start_col: u32,
    pub end_col: u32,
    pub severity: DiagSeverity,
}

/// Output non-overlapping priority-segmented wavy underline run (`0` double-wave alpha overlap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnderlineSegment {
    pub start_col: u32,
    pub end_col: u32,
    pub severity: DiagSeverity,
}

/// 1D sweep-line diagnostic underline priority segmenter: higher-severity (`Error`) spans
/// cleanly interrupt lower-severity (`Warning`) spans with zero overlap.
#[must_use]
pub fn segment_diagnostic_underlines(spans: &[DiagnosticSpan]) -> Vec<UnderlineSegment> {
    let mut events: Vec<(u32, bool, DiagSeverity, usize)> = Vec::with_capacity(spans.len() * 2);
    for (idx, span) in spans.iter().enumerate() {
        if span.start_col < span.end_col {
            events.push((span.start_col, true, span.severity, idx));
            events.push((span.end_col, false, span.severity, idx));
        }
    }
    if events.is_empty() {
        return Vec::new();
    }
    events.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut active: BTreeSet<(DiagSeverity, usize)> = BTreeSet::new();
    let mut out: Vec<UnderlineSegment> = Vec::new();
    let mut cursor = 0usize;

    while cursor < events.len() {
        let x = events[cursor].0;
        cursor = consume_events_at_x(&events, cursor, x, &mut active);
        let Some(&(next_x, _, _, _)) = events.get(cursor) else {
            break;
        };
        if next_x > x
            && let Some(&(top_sev, _)) = active.iter().next_back()
        {
            push_or_coalesce_underline(&mut out, x, next_x, top_sev);
        }
    }
    out
}

fn consume_events_at_x(
    events: &[(u32, bool, DiagSeverity, usize)],
    mut cursor: usize,
    x: u32,
    active: &mut BTreeSet<(DiagSeverity, usize)>,
) -> usize {
    while cursor < events.len() && events[cursor].0 == x {
        let (_, is_start, sev, idx) = events[cursor];
        if is_start {
            active.insert((sev, idx));
        } else {
            active.remove(&(sev, idx));
        }
        cursor += 1;
    }
    cursor
}

fn push_or_coalesce_underline(
    out: &mut Vec<UnderlineSegment>,
    start_col: u32,
    end_col: u32,
    severity: DiagSeverity,
) {
    if let Some(prev) = out.last_mut()
        && prev.end_col == start_col
        && prev.severity == severity
    {
        prev.end_col = end_col;
    } else {
        out.push(UnderlineSegment {
            start_col,
            end_col,
            severity,
        });
    }
}

/// LSP UTF-16 `(line, character)` coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Utf16Pos {
    pub line: u32,
    pub character: u32,
}

/// LSP UTF-16 `[start, end)` range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Utf16Range {
    pub start: Utf16Pos,
    pub end: Utf16Pos,
}

/// Outbound LSP request anchor capturing an `O(1)` branched `CausalBuffer` snapshot at `V_req`.
#[derive(Debug, Clone)]
pub struct LspRequestAnchor {
    pub request_id: u64,
    pub buffer_id: u64,
    pub v_req_snapshot: CausalBuffer,
}

impl LspRequestAnchor {
    #[must_use]
    pub fn capture(request_id: u64, buffer_id: u64, live_buf: &CausalBuffer) -> Self {
        Self {
            request_id,
            buffer_id,
            v_req_snapshot: live_buf.branch(),
        }
    }
}

/// Reconciles an arriving UTF-16 LSP response range authored against `V_req` into lazy
/// `(CausalPin, CausalPin)` anchors and projects them forward onto `v_now_buf` (`V_now`).
#[must_use]
pub fn reconcile_lsp_utf16_response(
    anchor: &LspRequestAnchor,
    v_now_buf: &CausalBuffer,
    range_v_req: Utf16Range,
) -> (CausalPin, CausalPin, Utf16Range) {
    let req_text = anchor.v_req_snapshot.text();
    let start_byte_req = utf16_pos_to_byte(&req_text, range_v_req.start);
    let end_byte_req = utf16_pos_to_byte(&req_text, range_v_req.end);

    let start_pin = anchor.v_req_snapshot.pin_at(start_byte_req, false);
    let end_pin = anchor.v_req_snapshot.pin_at(end_byte_req, true);

    let start_byte_now = v_now_buf.resolve_pin(&start_pin);
    let end_byte_now = v_now_buf.resolve_pin(&end_pin);
    let now_text = v_now_buf.text();
    let range_v_now = Utf16Range {
        start: byte_to_utf16_pos(&now_text, start_byte_now),
        end: byte_to_utf16_pos(&now_text, end_byte_now.max(start_byte_now)),
    };
    (start_pin, end_pin, range_v_now)
}

fn utf16_pos_to_byte(text: &str, pos: Utf16Pos) -> usize {
    let line_start = row_to_byte_offset(text, pos.line as usize);
    let rest = &text[line_start..];
    let mut utf16_acc = 0u32;

    for (rel_byte, ch) in rest.char_indices() {
        if ch == '\n' || utf16_acc >= pos.character {
            return line_start + rel_byte;
        }
        utf16_acc = utf16_acc.saturating_add(u32::try_from(ch.len_utf16()).unwrap_or(1));
    }
    text.len()
}

fn byte_to_utf16_pos(text: &str, target_byte: usize) -> Utf16Pos {
    let clamped = target_byte.min(text.len());
    let prefix = &text[..clamped];
    let mut line = 0u32;
    let mut line_start_byte = 0usize;

    for (idx, b) in prefix.bytes().enumerate() {
        if b == b'\n' {
            line = line.saturating_add(1);
            line_start_byte = idx + 1;
        }
    }
    let character: usize = prefix[line_start_byte..].chars().map(char::len_utf16).sum();
    Utf16Pos {
        line,
        character: u32::try_from(character).unwrap_or(u32::MAX),
    }
}

struct ManagedBuffer {
    path: String,
    causal: CausalBuffer,
    parsed: ParsedFile,
    h1_diagnostics: Vec<SecDiagnostic>,
}

/// Complete per-area `SpaceEditor` state wrapping `ProjectionBuffer` + `DisplayPipeline`,
/// multi-buffer `@cone` slices, `SkinProfile`, `TriviaSidecar`, `SelectionSet`, and `ScrollPin`.
pub struct SpaceEditorState {
    projection: Option<ProjectionBuffer>,
    display_pipeline: Option<DisplayPipeline>,
    buffers: BTreeMap<u64, ManagedBuffer>,
    active_buffer_id: Option<u64>,
    next_buffer_id: u64,
    replica_id: u16,
    pub skin: SkinProfile,
    pub trivia_sidecar: TriviaSidecar,
    pub selections: SelectionSet,
    pub scroll_pin: Option<ScrollPin>,
    cone_excerpts: Vec<ConeExcerpt>,
    composite_undo_log: Vec<Vec<u64>>,
}

impl Default for SpaceEditorState {
    fn default() -> Self {
        Self::new(1)
    }
}

impl SpaceEditorState {
    #[must_use]
    pub fn new(replica_id: u16) -> Self {
        Self {
            projection: None,
            display_pipeline: None,
            buffers: BTreeMap::new(),
            active_buffer_id: None,
            next_buffer_id: 1,
            replica_id,
            skin: SkinProfile::default(),
            trivia_sidecar: TriviaSidecar::new(),
            selections: SelectionSet::from_raw(vec![EditorSelection::caret(0)]),
            scroll_pin: None,
            cone_excerpts: Vec::new(),
            composite_undo_log: Vec::new(),
        }
    }

    pub fn bind_projection_and_pipeline(
        &mut self,
        projection: ProjectionBuffer,
        display_pipeline: DisplayPipeline,
    ) {
        self.projection = Some(projection);
        self.display_pipeline = Some(display_pipeline);
    }

    #[must_use]
    pub const fn projection(&self) -> Option<&ProjectionBuffer> {
        self.projection.as_ref()
    }

    #[must_use]
    pub const fn display_pipeline(&self) -> Option<&DisplayPipeline> {
        self.display_pipeline.as_ref()
    }

    #[must_use]
    pub fn cone_excerpts(&self) -> &[ConeExcerpt] {
        &self.cone_excerpts
    }

    /// Opens or replaces a file buffer, parsing its lossless Red/Green CST and Horizon-1 lints.
    pub fn open_buffer(&mut self, path: impl Into<String>, source: &str) -> u64 {
        let path_str = path.into();
        let id = self.next_buffer_id;
        self.next_buffer_id = self.next_buffer_id.saturating_add(1);

        let causal = CausalBuffer::new(id, self.replica_id, source);
        let parsed = parse_source(&path_str, source);
        let h1_diagnostics = analyze_live_edit(&path_str, source);

        let pin = ScrollPin::pin_row(id, &causal, 0, [0.0, 0.0]);
        self.buffers.insert(
            id,
            ManagedBuffer {
                path: path_str,
                causal,
                parsed,
                h1_diagnostics,
            },
        );
        self.active_buffer_id = Some(id);
        self.scroll_pin = Some(pin);
        id
    }

    #[must_use]
    pub fn buffer(&self, buffer_id: u64) -> Option<&CausalBuffer> {
        self.buffers.get(&buffer_id).map(|b| &b.causal)
    }

    #[must_use]
    pub fn parsed_file(&self, buffer_id: u64) -> Option<&ParsedFile> {
        self.buffers.get(&buffer_id).map(|b| &b.parsed)
    }

    /// Renders the active buffer through the user's personal [`SkinProfile`].
    #[must_use]
    pub fn active_skinned_text(&self) -> Option<String> {
        let id = self.active_buffer_id?;
        let buf = self.buffers.get(&id)?;
        Some(self.skin.project_source(&buf.causal.text()))
    }

    /// Routes an edit on `buffer_id`: if only comments/whitespace changed, absorbs into
    /// [`TriviaSidecar`] without mutating `drongo_syntax` `body_hash` or `contract_hash`;
    /// otherwise commits to `CausalBuffer` and updates CST + Horizon-1 diagnostics.
    pub fn apply_buffer_edit(
        &mut self,
        buffer_id: u64,
        edited_source: &str,
    ) -> Option<EditRouteOutcome> {
        let entry = self.buffers.get_mut(&buffer_id)?;
        let mut candidate_files =
            vec![(entry.path.clone(), parse_source(&entry.path, edited_source))];
        reconcile_symbol_ids(
            &[(entry.path.clone(), entry.parsed.clone())],
            &mut candidate_files,
        );
        let candidate_parsed = candidate_files.remove(0).1;

        if is_comment_or_trivia_only_change(&entry.parsed, &candidate_parsed) {
            let mut updated_symbols = 0usize;
            for (old_sym, new_sym) in entry.parsed.symbols.iter().zip(&candidate_parsed.symbols) {
                if old_sym.trivia_hash != new_sym.trivia_hash {
                    self.trivia_sidecar
                        .upsert(new_sym.id, new_sym.trailing_trivia.clone());
                    updated_symbols += 1;
                }
            }
            if entry.parsed.leading_trivia != candidate_parsed.leading_trivia
                && let Some(first) = candidate_parsed.symbols.first()
            {
                self.trivia_sidecar
                    .upsert(first.id, candidate_parsed.leading_trivia);
                updated_symbols += 1;
            }
            return Some(EditRouteOutcome::RoutedToTriviaSidecar { updated_symbols });
        }

        let old_len = entry.causal.text().len();
        if old_len > 0 {
            let _ = entry.causal.delete(0..old_len);
        }
        let seq = entry.causal.insert(0, edited_source);
        entry.parsed = candidate_parsed;
        entry.h1_diagnostics = analyze_live_edit(&entry.path, edited_source);
        let diag_len = entry.h1_diagnostics.len();
        self.composite_undo_log.push(vec![buffer_id]);

        Some(EditRouteOutcome::MutatedSemanticBuffer {
            seq,
            h1_diagnostics: diag_len,
        })
    }

    /// Opens a transitive `@cone(focal_symbol, max_depth)` slice across `project_files`,
    /// ordering caller/callee excerpts deterministically across files.
    pub fn open_call_cone(
        &mut self,
        focal_symbol: SymbolId,
        max_depth: u8,
        project_files: &[(String, String)],
    ) -> usize {
        self.cone_excerpts.clear();
        #[allow(clippy::type_complexity)]
        let mut sym_meta: BTreeMap<
            SymbolId,
            (u64, String, String, (usize, usize), Vec<String>),
        > = BTreeMap::new();
        let mut by_name: BTreeMap<String, Vec<SymbolId>> = BTreeMap::new();

        for (path, src) in project_files {
            let bid = self.open_buffer(path.clone(), src);
            if let Some(managed) = self.buffers.get(&bid) {
                for sym in &managed.parsed.symbols {
                    by_name.entry(sym.name.clone()).or_default().push(sym.id);
                    sym_meta.insert(
                        sym.id,
                        (
                            bid,
                            path.clone(),
                            sym.name.clone(),
                            sym.byte_range,
                            sym.callees.clone(),
                        ),
                    );
                }
            }
        }

        if !sym_meta.contains_key(&focal_symbol) {
            return 0;
        }

        let neighbors = build_bidirectional_call_graph(&sym_meta, &by_name);
        let visited = bfs_call_cone(focal_symbol, max_depth, &neighbors);

        let mut excerpts = Vec::with_capacity(visited.len());
        for (sym_id, depth) in visited {
            let Some((bid, path, sym_name, (b_start, b_end), _)) = sym_meta.get(&sym_id) else {
                continue;
            };
            let Some(managed) = self.buffers.get(bid) else {
                continue;
            };
            let start_pin = managed.causal.pin_at(*b_start, false);
            let end_pin = managed.causal.pin_at(*b_end, true);
            excerpts.push(ConeExcerpt {
                key: CallConeSlotKey {
                    depth,
                    path: path.clone(),
                    symbol_id: sym_id,
                },
                symbol_name: sym_name.clone(),
                buffer_id: *bid,
                start_pin,
                end_pin,
            });
        }
        excerpts.sort_by(|a, b| a.key.cmp(&b.key));
        let count = excerpts.len();
        self.cone_excerpts = excerpts;
        count
    }

    /// Applies an atomic multi-file edit batch across `@cone` buffers and records a single
    /// composite transaction so one `undo_composite()` rolls back every touched file together.
    pub fn apply_composite_edits(&mut self, edits: &[(u64, usize, &str)]) -> usize {
        let mut touched = Vec::new();
        for &(bid, offset, inserted) in edits {
            if let Some(managed) = self.buffers.get_mut(&bid) {
                let clamped = offset.min(managed.causal.text().len());
                let _ = managed.causal.insert(clamped, inserted);
                let updated = managed.causal.text();
                managed.parsed = parse_source(&managed.path, &updated);
                touched.push(bid);
            }
        }
        if !touched.is_empty() {
            let count = touched.len();
            self.composite_undo_log.push(touched);
            count
        } else {
            0
        }
    }

    #[must_use]
    pub const fn active_buffer_id(&self) -> Option<u64> {
        self.active_buffer_id
    }

    #[must_use]
    pub fn active_path(&self) -> Option<&str> {
        let id = self.active_buffer_id?;
        self.buffers.get(&id).map(|b| b.path.as_str())
    }

    /// Returns up to `limit` `(buffer_id, path)` entries for open buffers in deterministic ID order.
    #[must_use]
    pub fn open_buffer_paths(&self, limit: usize) -> Vec<(u64, String)> {
        self.buffers
            .iter()
            .take(limit)
            .map(|(&id, b)| (id, b.path.clone()))
            .collect()
    }

    /// Switches the active displayed buffer to `buffer_id` if open, preserving its text and CST.
    pub fn set_active_buffer(&mut self, buffer_id: u64) -> bool {
        let Some(managed) = self.buffers.get(&buffer_id) else {
            return false;
        };
        self.active_buffer_id = Some(buffer_id);
        self.scroll_pin = None;
        let end_byte = managed.causal.cord().len_bytes();
        self.selections = SelectionSet::from_raw(vec![EditorSelection::caret(end_byte)]);
        true
    }

    #[must_use]
    pub fn active_text(&self) -> Option<String> {
        let id = self.active_buffer_id?;
        self.buffers.get(&id).map(|b| b.causal.text())
    }

    #[must_use]
    pub fn active_symbol_count(&self) -> usize {
        self.active_buffer_id
            .and_then(|id| self.buffers.get(&id))
            .map_or(0, |b| b.parsed.symbols.len())
    }

    #[must_use]
    pub fn active_symbol_names(&self, limit: usize) -> Vec<String> {
        self.active_buffer_id
            .and_then(|id| self.buffers.get(&id))
            .map(|b| {
                b.parsed
                    .symbols
                    .iter()
                    .take(limit)
                    .map(|s| s.name.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[must_use]
    pub fn active_diagnostic_count(&self) -> usize {
        self.active_buffer_id
            .and_then(|id| self.buffers.get(&id))
            .map_or(0, |b| b.h1_diagnostics.len())
    }

    #[must_use]
    pub fn primary_caret_byte(&self) -> usize {
        self.selections.selections().first().map_or(0, |s| s.head)
    }

    #[must_use]
    pub fn primary_caret_line_col(&self) -> (usize, usize) {
        let Some(id) = self.active_buffer_id else {
            return (0, 0);
        };
        let Some(managed) = self.buffers.get(&id) else {
            return (0, 0);
        };
        let pt = managed
            .causal
            .cord()
            .byte_to_point(self.primary_caret_byte());
        (pt.row as usize, pt.col as usize)
    }

    #[must_use]
    pub fn top_scroll_row(&self) -> usize {
        let (Some(id), Some(pin)) = (self.active_buffer_id, self.scroll_pin) else {
            return 0;
        };
        let Some(managed) = self.buffers.get(&id) else {
            return 0;
        };
        if pin.buffer_id == id {
            pin.resolve_row(&managed.causal)
        } else {
            0
        }
    }

    pub fn scroll_by_lines(&mut self, delta_lines: i32) -> usize {
        let Some(id) = self.active_buffer_id else {
            return 0;
        };
        let cur_top = self.top_scroll_row();
        let Some(managed) = self.buffers.get(&id) else {
            return 0;
        };
        let max_row = managed.causal.cord().line_count().saturating_sub(1);
        let next_row = if delta_lines >= 0 {
            cur_top.saturating_add(delta_lines as usize).min(max_row)
        } else {
            cur_top.saturating_sub(delta_lines.unsigned_abs() as usize)
        };
        self.scroll_pin = Some(ScrollPin::pin_row(
            id,
            &managed.causal,
            next_row,
            [0.0, 0.0],
        ));
        next_row
    }

    pub fn place_caret_at_end(&mut self) {
        let len = self
            .active_buffer_id
            .and_then(|id| self.buffers.get(&id))
            .map_or(0, |b| b.causal.cord().len_bytes());
        self.selections = SelectionSet::from_raw(vec![EditorSelection::caret(len)]);
    }

    pub fn insert_text_at_caret(&mut self, text: &str) -> bool {
        if text.is_empty() {
            return false;
        }
        if self.active_buffer_id.is_none() {
            let _ = self.open_buffer("src/scratch.rs", "");
        }
        let Some(id) = self.active_buffer_id else {
            return false;
        };
        let caret_hint = self.primary_caret_byte();
        let Some(managed) = self.buffers.get_mut(&id) else {
            return false;
        };
        let caret = managed.causal.cord().snap_byte_to_char_boundary(caret_hint);
        let _ = managed.causal.insert(caret, text);
        let updated = managed.causal.text();
        managed.parsed = parse_source(&managed.path, &updated);
        managed.h1_diagnostics = analyze_live_edit(&managed.path, &updated);
        self.selections = SelectionSet::from_raw(vec![EditorSelection::caret(caret + text.len())]);
        true
    }

    pub fn backspace_at_caret(&mut self) -> bool {
        let Some(id) = self.active_buffer_id else {
            return false;
        };
        let caret_hint = self.primary_caret_byte();
        let Some(managed) = self.buffers.get_mut(&id) else {
            return false;
        };
        let current = managed.causal.text();
        let caret = managed
            .causal
            .cord()
            .snap_byte_to_char_boundary(caret_hint.min(current.len()));
        let Some(prev_ch) = current[..caret].chars().next_back() else {
            return false;
        };
        let start = caret - prev_ch.len_utf8();
        let _ = managed.causal.delete(start..caret);
        let updated = managed.causal.text();
        managed.parsed = parse_source(&managed.path, &updated);
        managed.h1_diagnostics = analyze_live_edit(&managed.path, &updated);
        self.selections = SelectionSet::from_raw(vec![EditorSelection::caret(start)]);
        true
    }

    pub fn undo_active(&mut self) -> bool {
        if !self.composite_undo_log.is_empty() {
            return self.undo_composite() > 0;
        }
        let Some(id) = self.active_buffer_id else {
            return false;
        };
        let prev_caret = self.primary_caret_byte();
        let Some(managed) = self.buffers.get_mut(&id) else {
            return false;
        };
        if !managed.causal.undo() {
            return false;
        }
        let updated = managed.causal.text();
        managed.parsed = parse_source(&managed.path, &updated);
        managed.h1_diagnostics = analyze_live_edit(&managed.path, &updated);
        let clamped = managed.causal.cord().snap_byte_to_char_boundary(prev_caret);
        self.selections = SelectionSet::from_raw(vec![EditorSelection::caret(clamped)]);
        true
    }

    pub fn redo_active(&mut self) -> bool {
        let Some(id) = self.active_buffer_id else {
            return false;
        };
        let prev_caret = self.primary_caret_byte();
        let Some(managed) = self.buffers.get_mut(&id) else {
            return false;
        };
        if !managed.causal.redo() {
            return false;
        }
        let updated = managed.causal.text();
        managed.parsed = parse_source(&managed.path, &updated);
        managed.h1_diagnostics = analyze_live_edit(&managed.path, &updated);
        let clamped = managed.causal.cord().snap_byte_to_char_boundary(prev_caret);
        self.selections = SelectionSet::from_raw(vec![EditorSelection::caret(clamped)]);
        true
    }

    /// Single-step atomic `Ctrl+Z` across all underlying `CausalBuffer`s touched in the last
    /// composite `@cone` transaction.
    pub fn undo_composite(&mut self) -> usize {
        let Some(batch) = self.composite_undo_log.pop() else {
            return 0;
        };
        let mut undone = 0usize;
        for bid in batch.into_iter().rev() {
            if let Some(managed) = self.buffers.get_mut(&bid)
                && managed.causal.undo()
            {
                let text = managed.causal.text();
                managed.parsed = parse_source(&managed.path, &text);
                undone += 1;
            }
        }
        undone
    }

    /// Emits `UberPrimitiveInstance` quads and shaped [`FontAtlas`] glyphs for the visible editor
    /// viewport (line-number gutter digits, visible source code line text glyphs, active-line
    /// highlight, and caret beam).
    pub fn emit_editor_primitives(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let mut local_atlas = FontAtlas::new();
        self.emit_editor_primitives_with_atlas(rect_px, z_base, &mut local_atlas, None, out_alpha);
    }

    /// Emits `SpaceEditor` gutter digits, visible buffer/projection source code glyphs, and caret
    /// primitives backed by the caller's shared [`FontAtlas`].
    pub fn emit_editor_primitives_with_atlas(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        atlas: &mut FontAtlas,
        ttf: Option<&TtfFont>,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [rx, ry, rw, rh] = rect_px;
        if rw <= 8 || rh <= 8 {
            return;
        }
        let clip = [rx as f32, ry as f32, rw as f32, rh as f32];
        let gutter_w = (rw / 10).clamp(28, 48);
        out_alpha.push(make_quad(
            [rx as f32, ry as f32, gutter_w as f32, rh as f32],
            clip,
            2.0,
            0x181C_24FF,
            z_base,
        ));

        let (text, start_row) = self.resolve_visible_editor_source();
        let line_h = 18i32;
        let max_rows = ((rh - 8) / line_h).max(1) as usize;
        let code_x = (rx + gutter_w + 8) as f32;
        let max_code_w = (rw - gutter_w - 12).max(8) as f32;

        // Subtle active-row highlight behind row 0
        out_alpha.push(make_quad(
            [
                (rx + gutter_w) as f32,
                (ry + 3) as f32,
                (rw - gutter_w).max(4) as f32,
                (line_h - 2) as f32,
            ],
            clip,
            0.0,
            0x282E_3CFF,
            z_base,
        ));

        let gutter_clip = [
            rx as f32,
            ry as f32,
            (gutter_w - 2).max(4) as f32,
            rh as f32,
        ];
        let code_clip = [code_x, ry as f32, max_code_w, rh as f32];
        let mut lines_iter = text.lines().skip(start_row).take(max_rows).peekable();
        if lines_iter.peek().is_none() {
            emit_editor_row(
                atlas,
                ttf,
                (start_row + 1, ""),
                ([rx as f32 + 4.0, code_x], (ry + 4) as f32),
                (gutter_clip, code_clip),
                z_base,
                out_alpha,
            );
        } else {
            for (vis_idx, raw_line) in lines_iter.enumerate() {
                let y = (ry + 4 + (vis_idx as i32) * line_h) as f32;
                emit_editor_row(
                    atlas,
                    ttf,
                    (start_row + vis_idx + 1, raw_line),
                    ([rx as f32 + 4.0, code_x], y),
                    (gutter_clip, code_clip),
                    z_base,
                    out_alpha,
                );
            }
        }

        // Caret beam
        out_alpha.push(make_quad(
            [code_x, (ry + 4) as f32, 2.0, 14.0],
            clip,
            1.0,
            0x528B_FFFF,
            z_base + 4,
        ));
    }

    fn resolve_visible_editor_source(&self) -> (String, usize) {
        if let Some(proj) = &self.projection {
            return (proj.projected_text(), 0);
        }
        if let Some(skinned) = self.active_skinned_text() {
            let start_row = self
                .scroll_pin
                .and_then(|pin| {
                    self.buffers
                        .get(&pin.buffer_id)
                        .map(|m| pin.resolve_row(&m.causal))
                })
                .unwrap_or(0);
            return (skinned, start_row);
        }
        ("fn workstation_ready() {}".to_string(), 0)
    }
}

fn emit_editor_row(
    atlas: &mut FontAtlas,
    ttf: Option<&TtfFont>,
    line_info: (usize, &str),
    x_and_y: ([f32; 2], f32),
    clips: ([f32; 4], [f32; 4]),
    z_base: u32,
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) {
    let (line_no, raw_line) = line_info;
    let ([gutter_x, code_x], y) = x_and_y;
    let (gutter_clip, code_clip) = clips;

    let digits = format!("{line_no:>3}");
    let digit_color = if line_no == 1 {
        0xABB2_BFFF
    } else {
        0x5C63_70FF
    };
    let _ = atlas.shape_text_run(
        ttf,
        &digits,
        GlyphRunSpec {
            origin_px: [gutter_x, y + 2.0],
            font_size_px: 8.5,
            color_rgba: digit_color,
            clip_px: gutter_clip,
            z_order: z_base + 2,
            subpixel: true,
        },
        out_alpha,
    );

    let clean = raw_line.trim_end_matches('\r');
    let trimmed = clean.trim_start();
    if trimmed.is_empty() {
        return;
    }
    let _ = atlas.shape_text_run(
        ttf,
        clean,
        GlyphRunSpec {
            origin_px: [code_x, y + 2.0],
            font_size_px: 9.5,
            color_rgba: classify_line_syntax_rgba(trimmed),
            clip_px: code_clip,
            z_order: z_base + 3,
            subpixel: true,
        },
        out_alpha,
    );
}

fn classify_line_syntax_rgba(trimmed: &str) -> u32 {
    if trimmed.starts_with("//") || trimmed.starts_with("/*") {
        0x7F84_9CFF
    } else if trimmed.starts_with("pub")
        || trimmed.starts_with("fn")
        || trimmed.starts_with("struct")
        || trimmed.starts_with("enum")
        || trimmed.starts_with("impl")
        || trimmed.starts_with("use")
    {
        0x61AF_EFFF
    } else {
        0xD8DE_E9FF
    }
}

fn is_comment_or_trivia_only_change(old_p: &ParsedFile, new_p: &ParsedFile) -> bool {
    if old_p.symbols.is_empty() || old_p.symbols.len() != new_p.symbols.len() {
        return false;
    }
    old_p.symbols.iter().zip(&new_p.symbols).all(|(a, b)| {
        a.id == b.id && a.contract_hash == b.contract_hash && a.body_hash == b.body_hash
    })
}

#[allow(clippy::type_complexity)]
fn build_bidirectional_call_graph(
    sym_meta: &BTreeMap<SymbolId, (u64, String, String, (usize, usize), Vec<String>)>,
    by_name: &BTreeMap<String, Vec<SymbolId>>,
) -> BTreeMap<SymbolId, BTreeSet<SymbolId>> {
    let mut adj: BTreeMap<SymbolId, BTreeSet<SymbolId>> = BTreeMap::new();
    for (&caller_id, (_, _, _, _, callees)) in sym_meta {
        connect_callee_names(caller_id, callees, by_name, &mut adj);
    }
    adj
}

fn connect_callee_names(
    caller_id: SymbolId,
    callees: &[String],
    by_name: &BTreeMap<String, Vec<SymbolId>>,
    adj: &mut BTreeMap<SymbolId, BTreeSet<SymbolId>>,
) {
    for callee_name in callees {
        let Some(targets) = by_name.get(callee_name) else {
            continue;
        };
        for &callee_id in targets {
            if callee_id != caller_id {
                adj.entry(caller_id).or_default().insert(callee_id);
                adj.entry(callee_id).or_default().insert(caller_id);
            }
        }
    }
}

fn bfs_call_cone(
    focal: SymbolId,
    max_depth: u8,
    adj: &BTreeMap<SymbolId, BTreeSet<SymbolId>>,
) -> BTreeMap<SymbolId, u8> {
    let mut visited = BTreeMap::new();
    let mut queue = VecDeque::new();
    visited.insert(focal, 0u8);
    queue.push_back((focal, 0u8));

    while let Some((cur, d)) = queue.pop_front() {
        if d >= max_depth {
            continue;
        }
        if let Some(nbrs) = adj.get(&cur) {
            for &nxt in nbrs {
                if let std::collections::btree_map::Entry::Vacant(e) = visited.entry(nxt) {
                    e.insert(d + 1);
                    queue.push_back((nxt, d + 1));
                }
            }
        }
    }
    visited
}

fn make_quad(
    bounds_px: [f32; 4],
    clip_px: [f32; 4],
    radius: f32,
    color_fill: u32,
    z_order: u32,
) -> UberPrimitiveInstance {
    UberPrimitiveInstance {
        bounds_px,
        clip_px,
        param_a: [radius, radius, radius, radius],
        param_b: [0.0; 4],
        color_fill,
        color_alt: color_fill,
        kind_tex_flags: PrimKind::RoundedQuad as u32,
        z_order,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skin_profile_and_comment_only_edit_preserves_body_hash_via_trivia_sidecar() {
        let mut editor = SpaceEditorState::new(1);
        editor.skin = SkinProfile {
            indent_width: 2,
            allman_braces: true,
        };
        let canonical = "pub fn compute(x: i32) -> i32 {\n    x + 1\n}\n";
        let bid = editor.open_buffer("src/math.rs", canonical);
        let orig_body_hash = editor.parsed_file(bid).unwrap().symbols[0].body_hash;
        let orig_sym_id = editor.parsed_file(bid).unwrap().symbols[0].id;

        let skinned = editor.active_skinned_text().unwrap();
        assert!(skinned.contains("pub fn compute(x: i32) -> i32\n{\n  x + 1\n}"));

        // Comment-only edit routes to TriviaSidecar without altering body_hash!
        let with_comment = "/// Added doc comment\npub fn compute(x: i32) -> i32 {\n    // inner note\n    x + 1\n}\n";
        let outcome = editor.apply_buffer_edit(bid, with_comment).unwrap();
        assert!(matches!(
            outcome,
            EditRouteOutcome::RoutedToTriviaSidecar {
                updated_symbols: 1..
            }
        ));
        assert_eq!(
            editor.parsed_file(bid).unwrap().symbols[0].body_hash,
            orig_body_hash
        );
        assert!(editor.trivia_sidecar.get(orig_sym_id).is_some());

        // Semantic code edit updates CausalBuffer and changes body_hash
        let semantic_edit = "pub fn compute(x: i32) -> i32 {\n    x + 99\n}\n";
        let sem_out = editor.apply_buffer_edit(bid, semantic_edit).unwrap();
        assert!(matches!(
            sem_out,
            EditRouteOutcome::MutatedSemanticBuffer { .. }
        ));
        assert_ne!(
            editor.parsed_file(bid).unwrap().symbols[0].body_hash,
            orig_body_hash
        );
    }

    #[test]
    fn call_cone_multi_file_slice_and_single_step_composite_undo() {
        let file_a = (
            "src/api.rs".to_string(),
            "pub fn handle_req(v: u64) -> u64 {\n    validate_token(v)\n}\n".to_string(),
        );
        let file_b = (
            "src/auth.rs".to_string(),
            "pub fn validate_token(v: u64) -> u64 {\n    hash_leaf(v)\n}\n".to_string(),
        );
        let file_c = (
            "src/crypto.rs".to_string(),
            "pub fn hash_leaf(v: u64) -> u64 {\n    v ^ 0x55\n}\n".to_string(),
        );
        let focal_id = parse_source(&file_b.0, &file_b.1).symbols[0].id;

        let mut editor = SpaceEditorState::new(1);
        let count = editor.open_call_cone(focal_id, 1, &[file_a, file_b, file_c]);
        assert_eq!(count, 3);
        assert_eq!(editor.cone_excerpts()[0].key.depth, 0);
        assert_eq!(editor.cone_excerpts()[0].symbol_name, "validate_token");

        let b0 = editor.cone_excerpts()[0].buffer_id;
        let b1 = editor.cone_excerpts()[1].buffer_id;
        let b2 = editor.cone_excerpts()[2].buffer_id;
        assert_eq!(
            editor.apply_composite_edits(&[
                (b0, 0, "// edit0\n"),
                (b1, 0, "// edit1\n"),
                (b2, 0, "// edit2\n")
            ]),
            3
        );
        assert!(editor.buffer(b0).unwrap().text().starts_with("// edit0"));
        assert!(editor.buffer(b2).unwrap().text().starts_with("// edit2"));

        // Single-step composite Ctrl+Z undoes all 3 files simultaneously!
        assert_eq!(editor.undo_composite(), 3);
        assert!(!editor.buffer(b0).unwrap().text().starts_with("// edit0"));
        assert!(!editor.buffer(b1).unwrap().text().starts_with("// edit1"));
        assert!(!editor.buffer(b2).unwrap().text().starts_with("// edit2"));
    }

    #[test]
    fn selection_coalescer_columnar_projector_scroll_pin_underlines_and_lsp_reconciler() {
        // 1. Pairwise-disjoint SelectionSet sweep-line coalescer
        let coalesced = SelectionSet::from_raw(vec![
            EditorSelection::range(10, 20),
            EditorSelection::range(15, 30),
            EditorSelection::caret(5),
            EditorSelection::caret(5),
            EditorSelection::range(40, 45),
        ]);
        assert_eq!(
            coalesced.selections(),
            &[
                EditorSelection::caret(5),
                EditorSelection::range(10, 30),
                EditorSelection::range(40, 45),
            ]
        );

        // 2. Rectangular ColumnarProjector over tab stops + UTF-8
        let block_src = "\tabcdef\n    123456\n";
        let block_sels = ColumnarProjector::project_block(block_src, 0..=1, (4, 7), 4);
        assert_eq!(block_sels.len(), 2);
        assert_eq!(
            &block_src[block_sels.selections()[0].start()..block_sels.selections()[0].end()],
            "abc"
        );
        assert_eq!(
            &block_src[block_sels.selections()[1].start()..block_sels.selections()[1].end()],
            "123"
        );

        // 3. 1D sweep-line diagnostic underline segmenter: Error interrupts Warning cleanly!
        let segs = segment_diagnostic_underlines(&[
            DiagnosticSpan {
                start_col: 2,
                end_col: 20,
                severity: DiagSeverity::Warning,
            },
            DiagnosticSpan {
                start_col: 8,
                end_col: 14,
                severity: DiagSeverity::Error,
            },
        ]);
        assert_eq!(
            segs,
            vec![
                UnderlineSegment {
                    start_col: 2,
                    end_col: 8,
                    severity: DiagSeverity::Warning,
                },
                UnderlineSegment {
                    start_col: 8,
                    end_col: 14,
                    severity: DiagSeverity::Error,
                },
                UnderlineSegment {
                    start_col: 14,
                    end_col: 20,
                    severity: DiagSeverity::Warning,
                },
            ]
        );

        // 4. Edit-immune ScrollPin & causal-versioned UTF-16 LSP pin reconciler (including astral emoji!)
        let mut buf = CausalBuffer::new(7, 1, "let tag = \"🚀\";\nfn target_sym() {}\n");
        let scroll = ScrollPin::pin_row(7, &buf, 1, [0.0, 3.5]);
        // Anchor LSP request at V_req targeting `target_sym` on line 1, UTF-16 cols [3, 13)
        let anchor = LspRequestAnchor::capture(101, 7, &buf);
        let req_range = Utf16Range {
            start: Utf16Pos {
                line: 1,
                character: 3,
            },
            end: Utf16Pos {
                line: 1,
                character: 13,
            },
        };

        // Insert 4 lines above line 1 while LSP is in flight!
        let _ = buf.insert(0, "// l0\n// l1\n// l2\n// l3\n");
        assert_eq!(scroll.resolve_row(&buf), 5);

        let (_, _, reconciled) = reconcile_lsp_utf16_response(&anchor, &buf, req_range);
        assert_eq!(
            reconciled,
            Utf16Range {
                start: Utf16Pos {
                    line: 5,
                    character: 3,
                },
                end: Utf16Pos {
                    line: 5,
                    character: 13,
                },
            }
        );
    }
}
