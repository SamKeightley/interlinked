//! Six-stage monoidal [`BiMeasure`] [`DisplayPipeline`] (`0:SkinLens -> 1:Inlay -> 2:Fold ->
//! 3:Tab -> 4:Wrap -> 5:Block`) and split-diff [`CompanionBalancer`] producing horizontal-aligning
//! [`SpacerBlock`]s.

use std::ops::Range;

use crate::sum_tree::{Dimension, SeekBias, SumTree, Summary, TreeItem};
use crate::text_cord::{GridPoint, TextCord};

/// Universal monoidal span-transform summary tracking consumed `domain` and emitted `codomain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BiMeasure<InM, OutM> {
    pub domain: InM,
    pub codomain: OutM,
}

impl<InM: Summary, OutM: Summary> Summary for BiMeasure<InM, OutM> {
    fn add_summary(&mut self, other: &Self) {
        self.domain.add_summary(&other.domain);
        self.codomain.add_summary(&other.codomain);
    }
}

/// Additive byte-width monoid used by byte-domain stages (`SkinLens`, `Inlay`, `Fold`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct ByteExtent(pub usize);

impl Summary for ByteExtent {
    #[inline]
    fn add_summary(&mut self, other: &Self) {
        self.0 += other.0;
    }
}

/// Additive row-height monoid used by visual-row stages (`Wrap`, `Block`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct RowExtent(pub u32);

impl Summary for RowExtent {
    #[inline]
    fn add_summary(&mut self, other: &Self) {
        self.0 = self.0.saturating_add(other.0);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct DomainBytesDim(usize);

impl<'a> Dimension<'a, BiMeasure<ByteExtent, ByteExtent>> for DomainBytesDim {
    fn from_summary(summary: &'a BiMeasure<ByteExtent, ByteExtent>) -> Self {
        Self(summary.domain.0)
    }

    fn add_assign(&mut self, other: &Self) {
        self.0 += other.0;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct CodomainBytesDim(usize);

impl<'a> Dimension<'a, BiMeasure<ByteExtent, ByteExtent>> for CodomainBytesDim {
    fn from_summary(summary: &'a BiMeasure<ByteExtent, ByteExtent>) -> Self {
        Self(summary.codomain.0)
    }

    fn add_assign(&mut self, other: &Self) {
        self.0 += other.0;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct DomainRowsDim(u32);

impl<'a> Dimension<'a, BiMeasure<RowExtent, RowExtent>> for DomainRowsDim {
    fn from_summary(summary: &'a BiMeasure<RowExtent, RowExtent>) -> Self {
        Self(summary.domain.0)
    }

    fn add_assign(&mut self, other: &Self) {
        self.0 = self.0.saturating_add(other.0);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct CodomainRowsDim(u32);

impl<'a> Dimension<'a, BiMeasure<RowExtent, RowExtent>> for CodomainRowsDim {
    fn from_summary(summary: &'a BiMeasure<RowExtent, RowExtent>) -> Self {
        Self(summary.codomain.0)
    }

    fn add_assign(&mut self, other: &Self) {
        self.0 = self.0.saturating_add(other.0);
    }
}

/// Final stage-5 visual viewport coordinate (`row`, `col`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DisplayPoint {
    pub row: u32,
    pub col: u32,
}

impl DisplayPoint {
    /// Creates a `DisplayPoint` at `(row, col)`.
    #[inline]
    #[must_use]
    pub const fn new(row: u32, col: u32) -> Self {
        Self { row, col }
    }
}

/// Explicit byte-span token/notation override in Stage 0 (`SkinLens`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkinReplacement {
    pub byte_range: Range<usize>,
    pub display_text: String,
}

/// Stage-0 personal formatting lens configuration (indent scaling, Allman braces, token aliases).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkinProfile {
    /// Canonical indent width in spaces (e.g. `4`).
    pub canonical_indent: u8,
    /// Personal visual indent width in spaces (e.g. `2`).
    pub visual_indent: u8,
    /// Projects K&R trailing ` {\n` line endings onto Allman `\n{\n` lines.
    pub allman_braces: bool,
    /// Additional explicit notation or trivia replacements.
    pub replacements: Vec<SkinReplacement>,
}

impl Default for SkinProfile {
    fn default() -> Self {
        Self {
            canonical_indent: 4,
            visual_indent: 4,
            allman_braces: false,
            replacements: Vec::new(),
        }
    }
}

/// Stage-1 zero-domain virtual hint (`domain = 0` buffer bytes, `codomain = label.len()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlayHint {
    pub byte_offset: usize,
    pub label: String,
}

/// Stage-2 collapsed range (`domain = byte_range.len()`, `codomain = placeholder.len()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldRange {
    pub byte_range: Range<usize>,
    pub placeholder: String,
}

/// Vertical placement of a Stage-5 [`CustomBlock`] or [`SpacerBlock`] relative to `anchor_wrap_row`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BlockPlacement {
    Above,
    Below,
}

/// Stage-5 integer-row UI block (sticky file header, `ShadowCapsule`, diagnostic, or spacer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomBlock {
    pub id: u32,
    pub anchor_wrap_row: u32,
    pub placement: BlockPlacement,
    pub height_rows: u32,
    pub label: String,
    pub is_spacer: bool,
}

/// Split-diff horizontal alignment spacer synthesized by [`CompanionBalancer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpacerBlock {
    pub id: u32,
    pub anchor_wrap_row: u32,
    pub placement: BlockPlacement,
    pub height_rows: u32,
}

/// Synchronized unchanged buffer line pair `(lhs_buffer_line, rhs_buffer_line)` across a split diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffSyncAnchor {
    pub lhs_buffer_line: u32,
    pub rhs_buffer_line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ByteStageSpan {
    Isomorphic(usize),
    Transform {
        domain_len: usize,
        replacement: String,
    },
}

impl TreeItem for ByteStageSpan {
    type Summary = BiMeasure<ByteExtent, ByteExtent>;

    fn summary(&self) -> Self::Summary {
        match self {
            Self::Isomorphic(len) => BiMeasure {
                domain: ByteExtent(*len),
                codomain: ByteExtent(*len),
            },
            Self::Transform {
                domain_len,
                replacement,
            } => BiMeasure {
                domain: ByteExtent(*domain_len),
                codomain: ByteExtent(replacement.len()),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WrapRowSpan {
    tab_rows: u32,
    wrapped_rows_per_line: u32,
}

impl TreeItem for WrapRowSpan {
    type Summary = BiMeasure<RowExtent, RowExtent>;

    fn summary(&self) -> Self::Summary {
        BiMeasure {
            domain: RowExtent(self.tab_rows),
            codomain: RowExtent(self.tab_rows.saturating_mul(self.wrapped_rows_per_line)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockStageSpan {
    WrapLines(u32),
    Custom { block: CustomBlock },
}

impl TreeItem for BlockStageSpan {
    type Summary = BiMeasure<RowExtent, RowExtent>;

    fn summary(&self) -> Self::Summary {
        match self {
            Self::WrapLines(n) => BiMeasure {
                domain: RowExtent(*n),
                codomain: RowExtent(*n),
            },
            Self::Custom { block } => BiMeasure {
                domain: RowExtent(0),
                codomain: RowExtent(block.height_rows),
            },
        }
    }
}

/// Six-stage `BiMeasure` coordinate mapper (`SkinLens -> Inlay -> Fold -> Tab -> Wrap -> Block`).
#[derive(Debug, Clone)]
pub struct DisplayPipeline {
    source_cord: TextCord,
    skin_profile: SkinProfile,
    inlays: Vec<InlayHint>,
    folds: Vec<FoldRange>,
    tab_size: u8,
    wrap_width: Option<u32>,
    blocks: Vec<CustomBlock>,

    stage0_skin: SumTree<ByteStageSpan>,
    skinned_cord: TextCord,
    stage1_inlay: SumTree<ByteStageSpan>,
    inlay_cord: TextCord,
    stage2_fold: SumTree<ByteStageSpan>,
    folded_cord: TextCord,
    stage4_wrap: SumTree<WrapRowSpan>,
    stage5_block: SumTree<BlockStageSpan>,
}

impl DisplayPipeline {
    /// Constructs a `DisplayPipeline` over `source` with identity defaults (`tab_size = 4`, unwrapped).
    #[must_use]
    pub fn new(source: &str) -> Self {
        let mut pipe = Self {
            source_cord: TextCord::from_str(source),
            skin_profile: SkinProfile::default(),
            inlays: Vec::new(),
            folds: Vec::new(),
            tab_size: 4,
            wrap_width: None,
            blocks: Vec::new(),
            stage0_skin: SumTree::new(),
            skinned_cord: TextCord::new(),
            stage1_inlay: SumTree::new(),
            inlay_cord: TextCord::new(),
            stage2_fold: SumTree::new(),
            folded_cord: TextCord::new(),
            stage4_wrap: SumTree::new(),
            stage5_block: SumTree::new(),
        };
        pipe.rebuild_all();
        pipe
    }

    /// Replaces the underlying buffer text and synchronizes all 6 stages.
    pub fn set_source(&mut self, source: &str) {
        self.source_cord = TextCord::from_str(source);
        self.rebuild_all();
    }

    /// Configures Stage-0 `SkinLens` personal formatting projection.
    pub fn set_skin_profile(&mut self, profile: SkinProfile) {
        self.skin_profile = profile;
        self.rebuild_all();
    }

    /// Configures Stage-1 zero-domain virtual [`InlayHint`]s (specified in buffer byte coordinates).
    pub fn set_inlays(&mut self, mut inlays: Vec<InlayHint>) {
        inlays.sort_by_key(|h| h.byte_offset);
        self.inlays = inlays;
        self.rebuild_from_stage1();
    }

    /// Configures Stage-2 collapsed [`FoldRange`]s (specified in buffer byte coordinates).
    pub fn set_folds(&mut self, mut folds: Vec<FoldRange>) {
        folds.sort_by_key(|f| f.byte_range.start);
        self.folds = folds;
        self.rebuild_from_stage2();
    }

    /// Automatically unfolds any [`FoldRange`] intersecting `edit_buffer_range`.
    pub fn unfold_intersecting(&mut self, edit_buffer_range: Range<usize>) {
        let before = self.folds.len();
        self.folds.retain(|f| {
            f.byte_range.end <= edit_buffer_range.start
                || f.byte_range.start >= edit_buffer_range.end
        });
        if self.folds.len() != before {
            self.rebuild_from_stage2();
        }
    }

    /// Configures Stage-3 tab-stop column width (`>= 1`).
    pub fn set_tab_size(&mut self, tab_size: u8) {
        self.tab_size = tab_size.max(1);
        self.rebuild_from_stage4();
    }

    /// Configures Stage-4 soft-wrap column ceiling (`None` = unwrapped).
    pub fn set_wrap_width(&mut self, wrap_width: Option<u32>) {
        self.wrap_width = wrap_width.map(|w| w.max(1));
        self.rebuild_from_stage4();
    }

    /// Configures Stage-5 custom headers, capsules, and spacer blocks.
    pub fn set_blocks(&mut self, blocks: Vec<CustomBlock>) {
        self.blocks = blocks;
        self.rebuild_stage5();
    }

    /// Returns all active [`SpacerBlock`]s currently mounted in Stage 5.
    #[must_use]
    pub fn spacer_blocks(&self) -> Vec<SpacerBlock> {
        self.blocks
            .iter()
            .filter(|b| b.is_spacer)
            .map(|b| SpacerBlock {
                id: b.id,
                anchor_wrap_row: b.anchor_wrap_row,
                placement: b.placement,
                height_rows: b.height_rows,
            })
            .collect()
    }

    /// Total visual display rows emitted out of Stage 5 (`O(1)`).
    #[inline]
    #[must_use]
    pub fn total_display_rows(&self) -> u32 {
        self.stage5_block.summary().codomain.0
    }

    /// Underlying source [`TextCord`].
    #[inline]
    #[must_use]
    pub const fn source_cord(&self) -> &TextCord {
        &self.source_cord
    }

    /// Forward 6-stage coordinate projection: `buffer_byte -> DisplayPoint`.
    #[must_use]
    pub fn buffer_byte_to_display(&self, buffer_byte: usize) -> DisplayPoint {
        let skinned_b = map_byte_forward(&self.stage0_skin, buffer_byte);
        let inlay_b = map_byte_forward(&self.stage1_inlay, skinned_b);
        let fold_b = map_byte_forward(&self.stage2_fold, inlay_b);

        let fold_pt = self.folded_cord.byte_to_point(fold_b);
        let tab_pt = self.fold_to_tab_point(fold_pt);
        let wrap_pt = self.tab_to_wrap_point(tab_pt);
        self.wrap_to_display_point(wrap_pt)
    }

    /// Inverse 6-stage coordinate projection: `DisplayPoint -> buffer_byte`.
    #[must_use]
    pub fn display_to_buffer_byte(&self, display_pt: DisplayPoint) -> usize {
        let wrap_pt = self.display_to_wrap_point(display_pt);
        let tab_pt = self.wrap_to_tab_point(wrap_pt);
        let fold_pt = self.tab_to_fold_point(tab_pt);

        let fold_b = self.folded_cord.point_to_byte(fold_pt);
        let inlay_b = map_byte_backward(&self.stage2_fold, fold_b);
        let skinned_b = map_byte_backward(&self.stage1_inlay, inlay_b);
        let raw_b = map_byte_backward(&self.stage0_skin, skinned_b);
        self.source_cord.snap_byte_to_char_boundary(raw_b)
    }

    /// Maps a 0-indexed buffer line to its Stage-4 `wrap_row` (prior to Stage-5 blocks).
    #[must_use]
    pub fn buffer_line_to_wrap_row(&self, buffer_line: u32) -> u32 {
        let b = self
            .source_cord
            .point_to_byte(GridPoint::new(buffer_line, 0));
        let skinned_b = map_byte_forward(&self.stage0_skin, b);
        let inlay_b = map_byte_forward(&self.stage1_inlay, skinned_b);
        let fold_b = map_byte_forward(&self.stage2_fold, inlay_b);
        let fold_pt = self.folded_cord.byte_to_point(fold_b);
        let tab_pt = self.fold_to_tab_point(fold_pt);
        self.tab_to_wrap_point(tab_pt).row
    }

    /// Materializes every Stage-5 visual row (including expanded tabs, soft wraps, and block rows).
    #[must_use]
    pub fn render_display_lines(&self) -> Vec<String> {
        let wrapped_lines = self.collect_wrapped_lines();
        let mut out = Vec::with_capacity(self.total_display_rows() as usize);
        let mut wrap_idx = 0usize;
        for span in self.stage5_block.iter() {
            match span {
                BlockStageSpan::WrapLines(count) => {
                    for _ in 0..*count {
                        out.push(wrapped_lines.get(wrap_idx).cloned().unwrap_or_default());
                        wrap_idx += 1;
                    }
                }
                BlockStageSpan::Custom { block } => {
                    append_custom_block_rows(block, &mut out);
                }
            }
        }
        out
    }

    fn collect_wrapped_lines(&self) -> Vec<String> {
        let mut wrapped_lines = Vec::new();
        let fold_rows = self.folded_cord.line_count() as u32;
        for r in 0..fold_rows {
            let expanded = self.expand_tabs_on_folded_row(r);
            match self.wrap_width {
                Some(w) if !expanded.is_empty() => {
                    push_soft_wrapped_chunks(&expanded, w as usize, &mut wrapped_lines);
                }
                _ => wrapped_lines.push(expanded),
            }
        }
        wrapped_lines
    }

    fn fold_to_tab_point(&self, fold_pt: GridPoint) -> GridPoint {
        let range = self.folded_cord.line_byte_range(fold_pt.row);
        let line = self.folded_cord.slice_to_string(range);
        let limit = (fold_pt.col as usize).min(line.len());
        let tab_w = self.tab_size as u32;
        let mut visual_col = 0u32;

        for (b_idx, ch) in line.char_indices() {
            if b_idx >= limit {
                break;
            }
            if ch == '\t' {
                visual_col += tab_w - (visual_col % tab_w);
            } else {
                visual_col += 1;
            }
        }
        GridPoint::new(fold_pt.row, visual_col)
    }

    fn tab_to_fold_point(&self, tab_pt: GridPoint) -> GridPoint {
        let range = self.folded_cord.line_byte_range(tab_pt.row);
        let line = self.folded_cord.slice_to_string(range);
        let tab_w = self.tab_size as u32;
        let mut visual_col = 0u32;

        for (b_idx, ch) in line.char_indices() {
            if visual_col >= tab_pt.col {
                return GridPoint::new(tab_pt.row, b_idx as u32);
            }
            let next_col = if ch == '\t' {
                visual_col + (tab_w - (visual_col % tab_w))
            } else {
                visual_col + 1
            };
            if tab_pt.col < next_col {
                return GridPoint::new(tab_pt.row, b_idx as u32);
            }
            visual_col = next_col;
        }
        GridPoint::new(tab_pt.row, line.len() as u32)
    }

    fn tab_to_wrap_point(&self, tab_pt: GridPoint) -> GridPoint {
        let Some(w) = self.wrap_width else {
            return tab_pt;
        };
        let res = self
            .stage4_wrap
            .seek(&DomainRowsDim(tab_pt.row), SeekBias::Right);
        let Some(span) = res.item else {
            let eof_row = self.stage4_wrap.summary().codomain.0.saturating_sub(1);
            return GridPoint::new(eof_row, 0);
        };
        let row_in_span = tab_pt.row.saturating_sub(res.prefix_dim.0);
        let base_wrap_row =
            res.prefix_summary.codomain.0 + row_in_span * span.wrapped_rows_per_line;
        let max_sub = span.wrapped_rows_per_line.saturating_sub(1);
        let sub_row = (tab_pt.col / w).min(max_sub);
        let wrap_col = if sub_row < (tab_pt.col / w) {
            w
        } else {
            tab_pt.col % w
        };
        GridPoint::new(base_wrap_row + sub_row, wrap_col)
    }

    fn wrap_to_tab_point(&self, wrap_pt: GridPoint) -> GridPoint {
        let Some(w) = self.wrap_width else {
            return wrap_pt;
        };
        let res = self
            .stage4_wrap
            .seek(&CodomainRowsDim(wrap_pt.row), SeekBias::Right);
        let Some(span) = res.item else {
            let last_tab = self.stage4_wrap.summary().domain.0.saturating_sub(1);
            return GridPoint::new(last_tab, wrap_pt.col);
        };
        let offset_wrap = wrap_pt.row.saturating_sub(res.prefix_dim.0);
        let per = span.wrapped_rows_per_line.max(1);
        let tab_row = res.prefix_summary.domain.0 + (offset_wrap / per);
        let sub_row = offset_wrap % per;
        GridPoint::new(tab_row, sub_row * w + wrap_pt.col.min(w))
    }

    fn wrap_to_display_point(&self, wrap_pt: GridPoint) -> DisplayPoint {
        let res = self
            .stage5_block
            .seek(&DomainRowsDim(wrap_pt.row), SeekBias::Right);
        let Some(span) = res.item else {
            let end_r = self.total_display_rows().saturating_sub(1);
            return DisplayPoint::new(end_r, wrap_pt.col);
        };
        let delta = match span {
            BlockStageSpan::WrapLines(_) => wrap_pt.row.saturating_sub(res.prefix_dim.0),
            BlockStageSpan::Custom { .. } => 0,
        };
        DisplayPoint::new(res.prefix_summary.codomain.0 + delta, wrap_pt.col)
    }

    fn display_to_wrap_point(&self, disp_pt: DisplayPoint) -> GridPoint {
        let res = self
            .stage5_block
            .seek(&CodomainRowsDim(disp_pt.row), SeekBias::Right);
        let Some(span) = res.item else {
            let end_w = self.stage5_block.summary().domain.0.saturating_sub(1);
            return GridPoint::new(end_w, disp_pt.col);
        };
        match span {
            BlockStageSpan::WrapLines(_) => {
                let delta = disp_pt.row.saturating_sub(res.prefix_dim.0);
                GridPoint::new(res.prefix_summary.domain.0 + delta, disp_pt.col)
            }
            BlockStageSpan::Custom { .. } => {
                let max_w = self.stage5_block.summary().domain.0.saturating_sub(1);
                GridPoint::new(res.prefix_summary.domain.0.min(max_w), 0)
            }
        }
    }

    fn expand_tabs_on_folded_row(&self, row: u32) -> String {
        let range = self.folded_cord.line_byte_range(row);
        let raw = self.folded_cord.slice_to_string(range);
        let tab_w = self.tab_size as usize;
        let mut out = String::with_capacity(raw.len());
        let mut col = 0usize;
        for ch in raw.chars() {
            if ch == '\t' {
                let pad = tab_w - (col % tab_w);
                for _ in 0..pad {
                    out.push(' ');
                }
                col += pad;
            } else {
                out.push(ch);
                col += 1;
            }
        }
        out
    }

    fn rebuild_all(&mut self) {
        let src = self.source_cord.to_string();
        let skin_edits = synthesize_skin_edits(&src, &self.skin_profile);
        let (s0_tree, s0_text) = apply_byte_transforms(&src, &skin_edits);
        self.stage0_skin = s0_tree;
        self.skinned_cord = TextCord::from_str(&s0_text);
        self.rebuild_from_stage1();
    }

    fn rebuild_from_stage1(&mut self) {
        let skinned_str = self.skinned_cord.to_string();
        let mut inlay_edits = Vec::with_capacity(self.inlays.len());
        for hint in &self.inlays {
            let sk_off = map_byte_forward(&self.stage0_skin, hint.byte_offset);
            inlay_edits.push((sk_off..sk_off, hint.label.clone()));
        }
        inlay_edits.sort_by_key(|(r, _)| r.start);
        let (s1_tree, s1_text) = apply_byte_transforms(&skinned_str, &inlay_edits);
        self.stage1_inlay = s1_tree;
        self.inlay_cord = TextCord::from_str(&s1_text);
        self.rebuild_from_stage2();
    }

    fn rebuild_from_stage2(&mut self) {
        let inlay_str = self.inlay_cord.to_string();
        let mut fold_edits = Vec::new();
        let mut last_end = 0usize;
        for fold in &self.folds {
            let s_sk = map_byte_forward(&self.stage0_skin, fold.byte_range.start);
            let e_sk = map_byte_forward(&self.stage0_skin, fold.byte_range.end);
            let s_in = map_byte_forward(&self.stage1_inlay, s_sk);
            let e_in = map_byte_forward(&self.stage1_inlay, e_sk).max(s_in);
            if s_in >= last_end && s_in < e_in {
                fold_edits.push((s_in..e_in, fold.placeholder.clone()));
                last_end = e_in;
            }
        }
        let (s2_tree, s2_text) = apply_byte_transforms(&inlay_str, &fold_edits);
        self.stage2_fold = s2_tree;
        self.folded_cord = TextCord::from_str(&s2_text);
        self.rebuild_from_stage4();
    }

    fn rebuild_from_stage4(&mut self) {
        let rows = self.folded_cord.line_count() as u32;
        if let Some(w) = self.wrap_width {
            let mut spans: Vec<WrapRowSpan> = Vec::new();
            for r in 0..rows {
                let end_col = self.fold_to_tab_point(GridPoint::new(r, u32::MAX / 2)).col;
                let wrapped = if end_col == 0 { 1 } else { end_col.div_ceil(w) };
                if let Some(last) = spans.last_mut()
                    && last.wrapped_rows_per_line == wrapped
                {
                    last.tab_rows += 1;
                } else {
                    spans.push(WrapRowSpan {
                        tab_rows: 1,
                        wrapped_rows_per_line: wrapped,
                    });
                }
            }
            self.stage4_wrap = spans.into_iter().collect();
        } else {
            self.stage4_wrap = SumTree::from_item(WrapRowSpan {
                tab_rows: rows.max(1),
                wrapped_rows_per_line: 1,
            });
        }
        self.rebuild_stage5();
    }

    fn rebuild_stage5(&mut self) {
        let total_wrap_rows = self.stage4_wrap.summary().codomain.0;
        let mut sorted = self.blocks.clone();
        sorted.sort_by_key(|b| {
            let pos = b.anchor_wrap_row.min(total_wrap_rows.saturating_sub(1));
            (pos, b.placement, b.id)
        });

        let mut spans: Vec<BlockStageSpan> = Vec::new();
        let mut cur_row = 0u32;

        for block in sorted {
            if block.height_rows == 0 {
                continue;
            }
            let target_after = match block.placement {
                BlockPlacement::Above => block.anchor_wrap_row.min(total_wrap_rows),
                BlockPlacement::Below => {
                    block.anchor_wrap_row.saturating_add(1).min(total_wrap_rows)
                }
            };
            if target_after > cur_row {
                spans.push(BlockStageSpan::WrapLines(target_after - cur_row));
                cur_row = target_after;
            }
            spans.push(BlockStageSpan::Custom { block });
        }
        if total_wrap_rows > cur_row {
            spans.push(BlockStageSpan::WrapLines(total_wrap_rows - cur_row));
        }
        self.stage5_block = spans.into_iter().collect();
    }
}

/// Split-diff block balancer ensuring synchronized LHS and RHS context lines align horizontally.
pub struct CompanionBalancer;

impl CompanionBalancer {
    /// Computes and installs balancing [`SpacerBlock`]s across `lhs` and `rhs` at every
    /// [`DiffSyncAnchor`] and at end-of-file so both sides share identical `total_display_rows()`.
    pub fn balance_split_diff(
        lhs: &mut DisplayPipeline,
        rhs: &mut DisplayPipeline,
        anchors: &[DiffSyncAnchor],
    ) -> (Vec<SpacerBlock>, Vec<SpacerBlock>) {
        // Strip previous balancing spacers while preserving non-spacer custom headers/capsules.
        let mut lhs_blocks: Vec<CustomBlock> = lhs
            .blocks
            .iter()
            .filter(|b| !b.is_spacer)
            .cloned()
            .collect();
        let mut rhs_blocks: Vec<CustomBlock> = rhs
            .blocks
            .iter()
            .filter(|b| !b.is_spacer)
            .cloned()
            .collect();
        lhs.set_blocks(lhs_blocks.clone());
        rhs.set_blocks(rhs_blocks.clone());

        let mut next_spacer_id = 900_000u32;
        let mut sorted_anchors = anchors.to_vec();
        sorted_anchors.sort_by_key(|a| (a.lhs_buffer_line, a.rhs_buffer_line));

        for anchor in sorted_anchors {
            let l_wrap = lhs.buffer_line_to_wrap_row(anchor.lhs_buffer_line);
            let r_wrap = rhs.buffer_line_to_wrap_row(anchor.rhs_buffer_line);
            let l_disp = lhs.wrap_to_display_point(GridPoint::new(l_wrap, 0)).row;
            let r_disp = rhs.wrap_to_display_point(GridPoint::new(r_wrap, 0)).row;

            if l_disp < r_disp {
                lhs_blocks.push(CustomBlock {
                    id: next_spacer_id,
                    anchor_wrap_row: l_wrap,
                    placement: BlockPlacement::Above,
                    height_rows: r_disp - l_disp,
                    label: String::new(),
                    is_spacer: true,
                });
                next_spacer_id += 1;
                lhs.set_blocks(lhs_blocks.clone());
            } else if r_disp < l_disp {
                rhs_blocks.push(CustomBlock {
                    id: next_spacer_id,
                    anchor_wrap_row: r_wrap,
                    placement: BlockPlacement::Above,
                    height_rows: l_disp - r_disp,
                    label: String::new(),
                    is_spacer: true,
                });
                next_spacer_id += 1;
                rhs.set_blocks(rhs_blocks.clone());
            }
        }

        // Balance final EOF total display row height across LHS and RHS.
        let l_total = lhs.total_display_rows();
        let r_total = rhs.total_display_rows();
        if l_total < r_total {
            let l_last_wrap = lhs.stage4_wrap.summary().codomain.0.saturating_sub(1);
            lhs_blocks.push(CustomBlock {
                id: next_spacer_id,
                anchor_wrap_row: l_last_wrap,
                placement: BlockPlacement::Below,
                height_rows: r_total - l_total,
                label: String::new(),
                is_spacer: true,
            });
            lhs.set_blocks(lhs_blocks);
        } else if r_total < l_total {
            let r_last_wrap = rhs.stage4_wrap.summary().codomain.0.saturating_sub(1);
            rhs_blocks.push(CustomBlock {
                id: next_spacer_id,
                anchor_wrap_row: r_last_wrap,
                placement: BlockPlacement::Below,
                height_rows: l_total - r_total,
                label: String::new(),
                is_spacer: true,
            });
            rhs.set_blocks(rhs_blocks);
        }

        (lhs.spacer_blocks(), rhs.spacer_blocks())
    }
}

fn append_custom_block_rows(block: &CustomBlock, out: &mut Vec<String>) {
    for r in 0..block.height_rows {
        if block.is_spacer {
            out.push(format!("[spacer#{} row {}]", block.id, r));
        } else {
            out.push(block.label.clone());
        }
    }
}

fn synthesize_skin_edits(src: &str, profile: &SkinProfile) -> Vec<(Range<usize>, String)> {
    let mut edits = Vec::new();
    let from_w = profile.canonical_indent.max(1) as usize;
    let to_w = profile.visual_indent.max(1) as usize;
    if from_w != to_w || profile.allman_braces {
        collect_line_skin_edits(src, from_w, to_w, profile.allman_braces, &mut edits);
    }

    for rep in &profile.replacements {
        if rep.byte_range.end <= src.len() && rep.byte_range.start <= rep.byte_range.end {
            edits.push((rep.byte_range.clone(), rep.display_text.clone()));
        }
    }
    edits.sort_by_key(|(r, _)| (r.start, r.end));

    let mut clean: Vec<(Range<usize>, String)> = Vec::with_capacity(edits.len());
    let mut cursor = 0usize;
    for (range, repl) in edits {
        if range.start >= cursor {
            cursor = range.end;
            clean.push((range, repl));
        }
    }
    clean
}

fn collect_line_skin_edits(
    src: &str,
    from_w: usize,
    to_w: usize,
    allman_braces: bool,
    edits: &mut Vec<(Range<usize>, String)>,
) {
    let rescale_indent = from_w != to_w;
    let bytes = src.as_bytes();
    let mut line_start = 0usize;
    while line_start < bytes.len() {
        let line_end = src[line_start..]
            .find('\n')
            .map_or(bytes.len(), |off| line_start + off);
        let sp = bytes[line_start..line_end]
            .iter()
            .take_while(|&&b| b == b' ')
            .count();
        let new_sp = if rescale_indent && sp >= from_w {
            (sp / from_w) * to_w + (sp % from_w)
        } else {
            sp
        };
        if rescale_indent && new_sp != sp {
            edits.push((line_start..line_start + sp, " ".repeat(new_sp)));
        }
        if allman_braces && src[line_start + sp..line_end].ends_with(" {") {
            let brace_pos = line_end - 2;
            edits.push((brace_pos..line_end, format!("\n{}{{", " ".repeat(new_sp))));
        }
        line_start = line_end.saturating_add(1);
    }
}

fn apply_byte_transforms(
    input: &str,
    edits: &[(Range<usize>, String)],
) -> (SumTree<ByteStageSpan>, String) {
    let mut spans = Vec::with_capacity(edits.len() * 2 + 1);
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    for (range, repl) in edits {
        if range.start > cursor {
            spans.push(ByteStageSpan::Isomorphic(range.start - cursor));
            out.push_str(&input[cursor..range.start]);
        }
        spans.push(ByteStageSpan::Transform {
            domain_len: range.end.saturating_sub(range.start),
            replacement: repl.clone(),
        });
        out.push_str(repl);
        cursor = range.end;
    }
    if cursor < input.len() {
        spans.push(ByteStageSpan::Isomorphic(input.len() - cursor));
        out.push_str(&input[cursor..]);
    }
    (spans.into_iter().collect(), out)
}

fn map_byte_forward(tree: &SumTree<ByteStageSpan>, domain_byte: usize) -> usize {
    let total_dom = tree.summary().domain.0;
    if domain_byte >= total_dom {
        return tree.summary().codomain.0;
    }
    let res = tree.seek(&DomainBytesDim(domain_byte), SeekBias::Right);
    let Some(span) = res.item else {
        return tree.summary().codomain.0;
    };
    let rel = domain_byte.saturating_sub(res.prefix_dim.0);
    match span {
        ByteStageSpan::Isomorphic(len) => res.prefix_summary.codomain.0 + rel.min(*len),
        ByteStageSpan::Transform { .. } => res.prefix_summary.codomain.0,
    }
}

fn map_byte_backward(tree: &SumTree<ByteStageSpan>, codomain_byte: usize) -> usize {
    let total_cod = tree.summary().codomain.0;
    if codomain_byte >= total_cod {
        return tree.summary().domain.0;
    }
    let res = tree.seek(&CodomainBytesDim(codomain_byte), SeekBias::Right);
    let Some(span) = res.item else {
        return tree.summary().domain.0;
    };
    let rel = codomain_byte.saturating_sub(res.prefix_dim.0);
    match span {
        ByteStageSpan::Isomorphic(len) => res.prefix_summary.domain.0 + rel.min(*len),
        ByteStageSpan::Transform { .. } => res.prefix_summary.domain.0,
    }
}

fn push_soft_wrapped_chunks(line: &str, width: usize, out: &mut Vec<String>) {
    let mut cur = String::new();
    let mut count = 0usize;
    for ch in line.chars() {
        if count == width {
            out.push(std::mem::take(&mut cur));
            count = 0;
        }
        cur.push(ch);
        count += 1;
    }
    if !cur.is_empty() || count == 0 {
        out.push(cur);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_stage_pipeline_skin_inlay_fold_tab_wrap_block_roundtrip() {
        let src = "fn demo() {\n    let x = compute();\n    let hidden = {\n        1 + 2\n    };\n\treturn x;\n}";
        let mut pipe = DisplayPipeline::new(src);

        // Stage 0: SkinLens 4-space -> 2-space indent + Allman brace projection!
        pipe.set_skin_profile(SkinProfile {
            canonical_indent: 4,
            visual_indent: 2,
            allman_braces: true,
            replacements: Vec::new(),
        });

        // Stage 1: Inlay type hint after `let x` (byte offset 21 in `src`).
        let x_off = src.find(" = compute").unwrap();
        pipe.set_inlays(vec![InlayHint {
            byte_offset: x_off,
            label: ": i64".to_owned(),
        }]);

        // Stage 2: Fold `{ 1 + 2 }` block.
        let fold_s = src.find("{\n        1 + 2\n    }").unwrap();
        let fold_e = fold_s + "{\n        1 + 2\n    }".len();
        pipe.set_folds(vec![FoldRange {
            byte_range: fold_s..fold_e,
            placeholder: "{...}".to_owned(),
        }]);

        // Stage 3: Tab size 4; Stage 4: Soft wrap at 20 cols; Stage 5: 2-row ShadowCapsule header!
        pipe.set_tab_size(4);
        pipe.set_wrap_width(Some(20));
        pipe.set_blocks(vec![CustomBlock {
            id: 1,
            anchor_wrap_row: 0,
            placement: BlockPlacement::Above,
            height_rows: 2,
            label: "@capsule fn demo".to_owned(),
            is_spacer: false,
        }]);

        let lines = pipe.render_display_lines();
        assert_eq!(lines[0], "@capsule fn demo");
        assert_eq!(lines[1], "@capsule fn demo");
        assert_eq!(lines[2], "fn demo()");
        assert_eq!(lines[3], "{");

        // `return x;` sits after a 4-col `\t` and all prior transforms: verify round-trip!
        let ret_byte = src.find("return x;").unwrap();
        let disp_pt = pipe.buffer_byte_to_display(ret_byte);
        assert_eq!(disp_pt.col, 4);
        let mapped_back = pipe.display_to_buffer_byte(disp_pt);
        assert_eq!(mapped_back, ret_byte);

        // Intersecting edit automatically unfolds the Stage-2 fold!
        pipe.unfold_intersecting(fold_s + 2..fold_s + 5);
        assert!(
            pipe.render_display_lines()
                .iter()
                .any(|l| l.contains("1 + 2"))
        );
    }

    #[test]
    fn companion_balancer_aligns_asymmetric_split_diff_hunks_and_wraps() {
        let lhs_src = "ctx_0\nold_short\nctx_sync_1\ntail_end";
        let rhs_src =
            "ctx_0\nnew_a\nnew_b\nnew_very_long_wrapped_line_1234567890\nctx_sync_1\ntail_end";

        let mut lhs = DisplayPipeline::new(lhs_src);
        let mut rhs = DisplayPipeline::new(rhs_src);
        lhs.set_wrap_width(Some(18));
        rhs.set_wrap_width(Some(18));

        // Add an extra 1-row diagnostic block on LHS after ctx_sync_1 to test bidirectional balancing!
        let lhs_tail_wrap = lhs.buffer_line_to_wrap_row(3);
        lhs.set_blocks(vec![CustomBlock {
            id: 7,
            anchor_wrap_row: lhs_tail_wrap,
            placement: BlockPlacement::Above,
            height_rows: 2,
            label: "[H2 Proof Note]".to_owned(),
            is_spacer: false,
        }]);

        let (lhs_spacers, rhs_spacers) = CompanionBalancer::balance_split_diff(
            &mut lhs,
            &mut rhs,
            &[
                DiffSyncAnchor {
                    lhs_buffer_line: 2,
                    rhs_buffer_line: 4,
                },
                DiffSyncAnchor {
                    lhs_buffer_line: 3,
                    rhs_buffer_line: 5,
                },
            ],
        );

        assert!(!lhs_spacers.is_empty());
        assert!(!rhs_spacers.is_empty());
        assert_eq!(lhs.total_display_rows(), rhs.total_display_rows());

        // Verify synchronized context lines land on the EXACT same display row on LHS & RHS!
        let l_sync1 = lhs.buffer_byte_to_display(lhs_src.find("ctx_sync_1").unwrap());
        let r_sync1 = rhs.buffer_byte_to_display(rhs_src.find("ctx_sync_1").unwrap());
        assert_eq!(l_sync1.row, r_sync1.row);

        let l_tail = lhs.buffer_byte_to_display(lhs_src.find("tail_end").unwrap());
        let r_tail = rhs.buffer_byte_to_display(rhs_src.find("tail_end").unwrap());
        assert_eq!(l_tail.row, r_tail.row);
    }
}
