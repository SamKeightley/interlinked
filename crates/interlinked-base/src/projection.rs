//! Multi-file [`ProjectionBuffer`] (`MultiBuffer`), [`ExcerptNode`], zero-domain read-only
//! [`DeletedBaseHunk`] with [`ProjectedPin`] `diff_base_pin` disambiguation, `@cone` [`CallCone`]
//! topological excerpt builder, and cross-buffer atomic [`CompositeTransaction`] undo.

use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

use drongo_syntax::{SymbolId, SymbolKind, parse_source};

use crate::causal_buffer::{CausalBuffer, CausalPin};
use crate::sum_tree::{Dimension, SeekBias, SumTree, Summary, TreeItem};

/// Stable identifier of a projected [`ExcerptNode`] inside a [`ProjectionBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ExcerptId(pub u32);

/// Zero-domain (`0` live editable bytes) read-only deleted base diff hunk projected inline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedBaseHunk {
    /// Zero-width anchor in the active working [`CausalBuffer`].
    pub anchor_pin: CausalPin,
    /// Backing base snapshot `buffer_id` from which `deleted_text` was sliced.
    pub base_buffer_id: u64,
    /// Start anchor in the base snapshot buffer.
    pub base_start_pin: CausalPin,
    /// End anchor in the base snapshot buffer.
    pub base_end_pin: CausalPin,
    /// Cached read-only deleted text rendered inside unified projections.
    pub deleted_text: String,
}

/// Anchor-bounded slice of a [`CausalBuffer`] mounted inside a [`ProjectionBuffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcerptNode {
    pub id: ExcerptId,
    pub buffer_id: u64,
    pub path: String,
    pub symbol_id: Option<SymbolId>,
    pub start_pin: CausalPin,
    pub end_pin: CausalPin,
    pub trailing_separator: bool,
    pub deleted_hunks: Vec<DeletedBaseHunk>,
}

/// Multi-buffer coordinate anchor using `diff_base_pin` to disambiguate lines inside
/// zero-domain [`DeletedBaseHunk`] regions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProjectedPin {
    Start,
    Slice {
        excerpt_id: ExcerptId,
        buffer_pin: CausalPin,
        diff_base_pin: Option<CausalPin>,
    },
    End,
}

/// Topological sort key ordering `@cone` [`CallCone`] excerpts across upstream callers,
/// Strongly Connected Components (`scc_id`), and downstream callees.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallConeSlot {
    /// Signed call distance from root target (`< 0` = upstream caller, `0` = target, `> 0` = callee).
    pub depth: i16,
    /// Condensed Tarjan/Kosaraju Strongly Connected Component rank.
    pub scc_id: u32,
    pub path: String,
    pub byte_range: (usize, usize),
    pub symbol_id: SymbolId,
    pub symbol_kind: SymbolKind,
    pub symbol_name: String,
    pub buffer_id: u64,
}

/// Constructed `@cone` transitive caller/callee slice descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallCone {
    pub root_symbol: String,
    pub max_depth: u16,
    pub slots: Vec<CallConeSlot>,
}

/// Single-excerpt edit specification inside a cross-buffer [`CompositeTransaction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcerptEdit {
    pub excerpt_id: ExcerptId,
    /// Byte range relative to the excerpt's live slice `[0 .. excerpt_live_len]`.
    pub local_range: Range<usize>,
    pub replacement: String,
}

/// Cross-buffer atomic edit group undone or redone in a single step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositeTransaction {
    pub id: u64,
    /// `(buffer_id, applied_op_count)` recorded in execution order.
    pub buffer_steps: Vec<(u64, usize)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IndexedExcerpt {
    node: ExcerptNode,
    live_bytes: usize,
    projected_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct ExcerptSummary {
    count: usize,
    live_bytes: usize,
    projected_bytes: usize,
}

impl Summary for ExcerptSummary {
    fn add_summary(&mut self, other: &Self) {
        self.count += other.count;
        self.live_bytes += other.live_bytes;
        self.projected_bytes += other.projected_bytes;
    }
}

impl TreeItem for IndexedExcerpt {
    type Summary = ExcerptSummary;

    fn summary(&self) -> Self::Summary {
        ExcerptSummary {
            count: 1,
            live_bytes: self.live_bytes,
            projected_bytes: self.projected_bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct ProjectedByteDim(usize);

impl<'a> Dimension<'a, ExcerptSummary> for ProjectedByteDim {
    fn from_summary(summary: &'a ExcerptSummary) -> Self {
        Self(summary.projected_bytes)
    }

    fn add_assign(&mut self, other: &Self) {
        self.0 += other.0;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RenderedSegment {
    Live {
        buf_range: Range<usize>,
        proj_range: Range<usize>,
    },
    Deleted {
        hunk_index: usize,
        proj_range: Range<usize>,
    },
    Separator {
        proj_range: Range<usize>,
    },
}

/// Multi-file & singleton `ProjectionBuffer` (`MultiBuffer`) composing disjoint [`CausalBuffer`]
/// excerpts, read-only [`DeletedBaseHunk`] projections, `@cone` slices, and atomic cross-file undo.
#[derive(Debug, Clone)]
pub struct ProjectionBuffer {
    is_singleton: bool,
    singleton_buffer_id: Option<u64>,
    buffers: BTreeMap<u64, CausalBuffer>,
    base_buffers: BTreeMap<u64, CausalBuffer>,
    excerpt_tree: SumTree<IndexedExcerpt>,
    next_excerpt_id: u32,
    next_tx_id: u64,
    composite_undo_stack: Vec<CompositeTransaction>,
    composite_redo_stack: Vec<CompositeTransaction>,
}

impl Default for ProjectionBuffer {
    fn default() -> Self {
        Self::new_multi()
    }
}

impl ProjectionBuffer {
    /// Creates a multi-file `ProjectionBuffer`.
    #[must_use]
    pub fn new_multi() -> Self {
        Self {
            is_singleton: false,
            singleton_buffer_id: None,
            buffers: BTreeMap::new(),
            base_buffers: BTreeMap::new(),
            excerpt_tree: SumTree::new(),
            next_excerpt_id: 1,
            next_tx_id: 1,
            composite_undo_stack: Vec::new(),
            composite_redo_stack: Vec::new(),
        }
    }

    /// Creates a 1-file `ProjectionBuffer` enabling the singleton fast-path.
    #[must_use]
    pub fn singleton(path: &str, buffer: CausalBuffer) -> Self {
        let buf_id = buffer.buffer_id();
        let start_pin = buffer.pin_at(0, false);
        let end_pin = buffer.pin_at(buffer.cord().len_bytes(), true);
        let live_len = buffer.cord().len_bytes();

        let mut buffers = BTreeMap::new();
        buffers.insert(buf_id, buffer);

        let node = ExcerptNode {
            id: ExcerptId(1),
            buffer_id: buf_id,
            path: path.to_owned(),
            symbol_id: None,
            start_pin,
            end_pin,
            trailing_separator: false,
            deleted_hunks: Vec::new(),
        };
        let excerpt_tree = SumTree::from_item(IndexedExcerpt {
            node,
            live_bytes: live_len,
            projected_bytes: live_len,
        });

        Self {
            is_singleton: true,
            singleton_buffer_id: Some(buf_id),
            buffers,
            base_buffers: BTreeMap::new(),
            excerpt_tree,
            next_excerpt_id: 2,
            next_tx_id: 1,
            composite_undo_stack: Vec::new(),
            composite_redo_stack: Vec::new(),
        }
    }

    /// Returns `true` when operating in single-file fast-path mode.
    #[inline]
    #[must_use]
    pub const fn is_singleton(&self) -> bool {
        self.is_singleton
    }

    /// Registers a working [`CausalBuffer`] for excerpt projection.
    pub fn register_buffer(&mut self, buffer: CausalBuffer) {
        self.buffers.insert(buffer.buffer_id(), buffer);
    }

    /// Registers a read-only base snapshot [`CausalBuffer`] for [`DeletedBaseHunk`] pin resolution.
    pub fn register_base_buffer(&mut self, base_buffer: CausalBuffer) {
        self.base_buffers
            .insert(base_buffer.buffer_id(), base_buffer);
    }

    /// Looks up a registered working [`CausalBuffer`].
    #[must_use]
    pub fn buffer(&self, buffer_id: u64) -> Option<&CausalBuffer> {
        self.buffers.get(&buffer_id)
    }

    /// Appends a new [`ExcerptNode`] spanning `byte_range` of `buffer_id`.
    pub fn push_excerpt(
        &mut self,
        buffer_id: u64,
        path: &str,
        byte_range: Range<usize>,
        symbol_id: Option<SymbolId>,
    ) -> Option<ExcerptId> {
        let buf = self.buffers.get(&buffer_id)?;
        let start_pin = buf.pin_at(byte_range.start, false);
        let end_pin = buf.pin_at(byte_range.end, true);
        if self.is_singleton {
            self.is_singleton = false;
            self.singleton_buffer_id = None;
        }

        let id = ExcerptId(self.next_excerpt_id);
        self.next_excerpt_id = self.next_excerpt_id.saturating_add(1);

        let node = ExcerptNode {
            id,
            buffer_id,
            path: path.to_owned(),
            symbol_id,
            start_pin,
            end_pin,
            trailing_separator: true,
            deleted_hunks: Vec::new(),
        };
        self.rebuild_excerpt_index_with_extra(Some(node));
        Some(id)
    }

    /// Injects a zero-domain read-only [`DeletedBaseHunk`] into `excerpt_id`.
    pub fn inject_deleted_hunk(
        &mut self,
        excerpt_id: ExcerptId,
        anchor_byte_in_working: usize,
        base_buffer: CausalBuffer,
        base_range: Range<usize>,
    ) -> bool {
        let base_id = base_buffer.buffer_id();
        let deleted_text = base_buffer.cord().slice_to_string(base_range.clone());
        let base_start_pin = base_buffer.pin_at(base_range.start, false);
        let base_end_pin = base_buffer.pin_at(base_range.end, true);
        self.base_buffers.insert(base_id, base_buffer);

        let mut all_nodes: Vec<ExcerptNode> =
            self.excerpt_tree.iter().map(|ie| ie.node.clone()).collect();
        let Some(target) = all_nodes.iter_mut().find(|n| n.id == excerpt_id) else {
            return false;
        };
        let Some(work_buf) = self.buffers.get(&target.buffer_id) else {
            return false;
        };
        let anchor_pin = work_buf.pin_at(anchor_byte_in_working, false);
        target.deleted_hunks.push(DeletedBaseHunk {
            anchor_pin,
            base_buffer_id: base_id,
            base_start_pin,
            base_end_pin,
            deleted_text,
        });
        self.replace_all_nodes(all_nodes);
        true
    }

    /// Returns all mounted [`ExcerptNode`]s in display order.
    #[must_use]
    pub fn excerpts(&self) -> Vec<ExcerptNode> {
        self.excerpt_tree.iter().map(|ie| ie.node.clone()).collect()
    }

    /// Total projected byte length (including zero-domain `DeletedBaseHunk`s and separators).
    #[inline]
    #[must_use]
    pub fn len_projected_bytes(&self) -> usize {
        self.excerpt_tree.summary().projected_bytes
    }

    /// Materializes ONLY live editable text across all mounted excerpts (skipping `DeletedBaseHunk`s).
    #[must_use]
    pub fn live_text(&self) -> String {
        if self.is_singleton
            && let Some(id) = self.singleton_buffer_id
            && let Some(buf) = self.buffers.get(&id)
        {
            return buf.text();
        }
        let mut out = String::with_capacity(self.excerpt_tree.summary().live_bytes);
        let count = self.excerpt_tree.len();
        for (idx, ie) in self.excerpt_tree.iter().enumerate() {
            if let Some(buf) = self.buffers.get(&ie.node.buffer_id) {
                let s = buf.resolve_pin(&ie.node.start_pin);
                let e = buf.resolve_pin(&ie.node.end_pin).max(s);
                out.push_str(&buf.cord().slice_to_string(s..e));
                if ie.node.trailing_separator && idx + 1 < count {
                    out.push('\n');
                }
            }
        }
        out
    }

    /// Materializes the full projected view interleaving live slices with [`DeletedBaseHunk`]s.
    #[must_use]
    pub fn projected_text(&self) -> String {
        if self.is_singleton
            && let Some(ie) = self.excerpt_tree.first()
            && ie.node.deleted_hunks.is_empty()
            && let Some(buf) = self.buffers.get(&ie.node.buffer_id)
        {
            return buf.text();
        }
        let mut out = String::with_capacity(self.len_projected_bytes());
        let count = self.excerpt_tree.len();
        for (idx, ie) in self.excerpt_tree.iter().enumerate() {
            self.append_rendered_excerpt(&ie.node, idx + 1 < count, &mut out);
        }
        out
    }

    /// Creates a [`ProjectedPin`] at `projected_byte`, populating `diff_base_pin` when pinning
    /// inside a multi-line zero-domain [`DeletedBaseHunk`].
    #[must_use]
    pub fn pin_at_projected(&self, projected_byte: usize, bias_right: bool) -> ProjectedPin {
        let total = self.len_projected_bytes();
        if total == 0 || (projected_byte == 0 && !bias_right) {
            return ProjectedPin::Start;
        }
        if projected_byte >= total && bias_right {
            return ProjectedPin::End;
        }
        let clamped = projected_byte.min(total);
        let res = self
            .excerpt_tree
            .seek(&ProjectedByteDim(clamped), SeekBias::Right);
        let Some(ie) = res.item else {
            return ProjectedPin::End;
        };
        let local_proj = clamped.saturating_sub(res.prefix_dim.0);
        let is_not_last = res.index + 1 < self.excerpt_tree.len();
        let segments = self.layout_excerpt_segments(&ie.node, is_not_last);

        let Some(work_buf) = self.buffers.get(&ie.node.buffer_id) else {
            return ProjectedPin::End;
        };

        for seg in &segments {
            match seg {
                RenderedSegment::Live {
                    buf_range,
                    proj_range,
                } if local_proj <= proj_range.end => {
                    let delta = local_proj.saturating_sub(proj_range.start);
                    let buf_byte = (buf_range.start + delta).min(buf_range.end);
                    return ProjectedPin::Slice {
                        excerpt_id: ie.node.id,
                        buffer_pin: work_buf.pin_at(buf_byte, bias_right),
                        diff_base_pin: None,
                    };
                }
                RenderedSegment::Deleted {
                    hunk_index,
                    proj_range,
                    ..
                } if local_proj < proj_range.end => {
                    let hunk = &ie.node.deleted_hunks[*hunk_index];
                    let delta = local_proj.saturating_sub(proj_range.start);
                    let diff_base_pin = self.base_buffers.get(&hunk.base_buffer_id).map(|bb| {
                        let base_s = bb.resolve_pin(&hunk.base_start_pin);
                        bb.pin_at(base_s + delta, bias_right)
                    });
                    return ProjectedPin::Slice {
                        excerpt_id: ie.node.id,
                        buffer_pin: hunk.anchor_pin,
                        diff_base_pin,
                    };
                }
                RenderedSegment::Separator { proj_range } if local_proj <= proj_range.end => {
                    let end_b = work_buf.resolve_pin(&ie.node.end_pin);
                    return ProjectedPin::Slice {
                        excerpt_id: ie.node.id,
                        buffer_pin: work_buf.pin_at(end_b, true),
                        diff_base_pin: None,
                    };
                }
                _ => {}
            }
        }
        ProjectedPin::End
    }

    /// Resolves a [`ProjectedPin`] back into an exact projected byte offset.
    #[must_use]
    pub fn resolve_projected_pin(&self, pin: &ProjectedPin) -> usize {
        match pin {
            ProjectedPin::Start => 0,
            ProjectedPin::End => self.len_projected_bytes(),
            ProjectedPin::Slice {
                excerpt_id,
                buffer_pin,
                diff_base_pin,
            } => self.resolve_slice_pin(*excerpt_id, buffer_pin, diff_base_pin.as_ref()),
        }
    }

    /// Applies edits across multiple excerpts/files as a single atomic [`CompositeTransaction`].
    pub fn apply_composite_edits(&mut self, edits: &[ExcerptEdit]) -> CompositeTransaction {
        let tx_id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.saturating_add(1);
        let mut buffer_steps: Vec<(u64, usize)> = Vec::new();

        // Snapshot current excerpt boundaries before applying edits in reverse per-buffer order.
        let nodes = self.excerpts();
        let mut per_buf_ops: BTreeMap<u64, Vec<(Range<usize>, String)>> = BTreeMap::new();

        for edit in edits {
            let Some(node) = nodes.iter().find(|n| n.id == edit.excerpt_id) else {
                continue;
            };
            let Some(buf) = self.buffers.get(&node.buffer_id) else {
                continue;
            };
            let ex_start = buf.resolve_pin(&node.start_pin);
            let ex_end = buf.resolve_pin(&node.end_pin).max(ex_start);
            let abs_start = (ex_start + edit.local_range.start).min(ex_end);
            let abs_end = (ex_start + edit.local_range.end).min(ex_end).max(abs_start);
            per_buf_ops
                .entry(node.buffer_id)
                .or_default()
                .push((abs_start..abs_end, edit.replacement.clone()));
        }

        for (buf_id, ops) in per_buf_ops {
            if let Some(buf) = self.buffers.get_mut(&buf_id) {
                let step_count = apply_descending_ops_to_buffer(buf, ops);
                if step_count > 0 {
                    buffer_steps.push((buf_id, step_count));
                }
            }
        }

        self.refresh_excerpt_measures();
        let tx = CompositeTransaction {
            id: tx_id,
            buffer_steps,
        };
        if !tx.buffer_steps.is_empty() {
            self.composite_undo_stack.push(tx.clone());
            self.composite_redo_stack.clear();
        }
        tx
    }

    /// Undoes the most recent cross-file [`CompositeTransaction`] atomically in a single step.
    pub fn undo_composite(&mut self) -> bool {
        let Some(tx) = self.composite_undo_stack.pop() else {
            return false;
        };
        for &(buf_id, steps) in tx.buffer_steps.iter().rev() {
            if let Some(buf) = self.buffers.get_mut(&buf_id) {
                for _ in 0..steps {
                    buf.undo();
                }
            }
        }
        self.refresh_excerpt_measures();
        self.composite_redo_stack.push(tx);
        true
    }

    /// Redoes the most recently undone [`CompositeTransaction`] atomically in a single step.
    pub fn redo_composite(&mut self) -> bool {
        let Some(tx) = self.composite_redo_stack.pop() else {
            return false;
        };
        for &(buf_id, steps) in &tx.buffer_steps {
            if let Some(buf) = self.buffers.get_mut(&buf_id) {
                for _ in 0..steps {
                    buf.redo();
                }
            }
        }
        self.refresh_excerpt_measures();
        self.composite_undo_stack.push(tx);
        true
    }

    /// Builds a `@cone` [`CallCone`] and multi-file `ProjectionBuffer` slicing transitive callers
    /// and callees of `target_symbol` within `max_depth` hops using `drongo_syntax::parse_source`.
    #[must_use]
    pub fn build_call_cone(
        files: &[(&str, CausalBuffer)],
        target_symbol: &str,
        max_depth: u16,
    ) -> (Self, CallCone) {
        let mut proj = Self::new_multi();
        let mut all_syms: Vec<ParsedSymEntry> = Vec::new();

        for (path, buf) in files {
            let src = buf.text();
            let parsed = parse_source(path, &src);
            let buf_id = buf.buffer_id();
            proj.register_buffer(buf.clone());
            for sym in parsed.symbols {
                all_syms.push(ParsedSymEntry {
                    path: (*path).to_owned(),
                    buffer_id: buf_id,
                    node: sym,
                });
            }
        }

        let slots = compute_call_cone_slots(&all_syms, target_symbol, max_depth);
        for slot in &slots {
            proj.push_excerpt(
                slot.buffer_id,
                &slot.path,
                slot.byte_range.0..slot.byte_range.1,
                Some(slot.symbol_id),
            );
        }

        let cone = CallCone {
            root_symbol: target_symbol.to_owned(),
            max_depth,
            slots,
        };
        (proj, cone)
    }

    fn resolve_slice_pin(
        &self,
        excerpt_id: ExcerptId,
        buffer_pin: &CausalPin,
        diff_base_pin: Option<&CausalPin>,
    ) -> usize {
        let mut prefix_proj = 0usize;
        let total_excerpts = self.excerpt_tree.len();

        for (idx, ie) in self.excerpt_tree.iter().enumerate() {
            if ie.node.id != excerpt_id {
                prefix_proj += ie.projected_bytes;
                continue;
            }
            let Some(work_buf) = self.buffers.get(&ie.node.buffer_id) else {
                return prefix_proj;
            };
            let segments = self.layout_excerpt_segments(&ie.node, idx + 1 < total_excerpts);

            if let Some(base_pin) = diff_base_pin
                && let Some(off) =
                    self.resolve_deleted_hunk_offset(&ie.node, &segments, buffer_pin, base_pin)
            {
                return prefix_proj + off;
            }

            let target_buf_byte = work_buf.resolve_pin(buffer_pin);
            for seg in &segments {
                if let RenderedSegment::Live {
                    buf_range,
                    proj_range,
                } = seg
                    && target_buf_byte <= buf_range.end
                {
                    let delta = target_buf_byte.saturating_sub(buf_range.start);
                    return prefix_proj + (proj_range.start + delta).min(proj_range.end);
                }
            }
            return prefix_proj + ie.projected_bytes;
        }
        self.len_projected_bytes()
    }

    fn resolve_deleted_hunk_offset(
        &self,
        node: &ExcerptNode,
        segments: &[RenderedSegment],
        buffer_pin: &CausalPin,
        base_pin: &CausalPin,
    ) -> Option<usize> {
        for seg in segments {
            if let RenderedSegment::Deleted {
                hunk_index,
                proj_range,
                ..
            } = seg
            {
                let hunk = node.deleted_hunks.get(*hunk_index)?;
                if hunk.anchor_pin == *buffer_pin
                    && hunk.base_buffer_id == base_pin.buffer_id
                    && let Some(bb) = self.base_buffers.get(&hunk.base_buffer_id)
                {
                    let base_s = bb.resolve_pin(&hunk.base_start_pin);
                    let target_b = bb.resolve_pin(base_pin);
                    let rel = target_b.saturating_sub(base_s);
                    return Some((proj_range.start + rel).min(proj_range.end));
                }
            }
        }
        None
    }

    fn append_rendered_excerpt(&self, node: &ExcerptNode, has_next: bool, out: &mut String) {
        let Some(buf) = self.buffers.get(&node.buffer_id) else {
            return;
        };
        let segments = self.layout_excerpt_segments(node, has_next);
        for seg in segments {
            match seg {
                RenderedSegment::Live { buf_range, .. } => {
                    out.push_str(&buf.cord().slice_to_string(buf_range));
                }
                RenderedSegment::Deleted { hunk_index, .. } => {
                    if let Some(h) = node.deleted_hunks.get(hunk_index) {
                        out.push_str(&h.deleted_text);
                    }
                }
                RenderedSegment::Separator { .. } => out.push('\n'),
            }
        }
    }

    fn layout_excerpt_segments(&self, node: &ExcerptNode, has_next: bool) -> Vec<RenderedSegment> {
        let Some(buf) = self.buffers.get(&node.buffer_id) else {
            return Vec::new();
        };
        let ex_start = buf.resolve_pin(&node.start_pin);
        let ex_end = buf.resolve_pin(&node.end_pin).max(ex_start);

        let mut anchored: Vec<(usize, usize)> = node
            .deleted_hunks
            .iter()
            .enumerate()
            .map(|(i, h)| (buf.resolve_pin(&h.anchor_pin).clamp(ex_start, ex_end), i))
            .collect();
        anchored.sort_by_key(|&(b, i)| (b, i));

        let mut segments = Vec::with_capacity(anchored.len() * 2 + 2);
        let mut buf_cur = ex_start;
        let mut proj_cur = 0usize;

        for (anchor_b, h_idx) in anchored {
            if anchor_b > buf_cur {
                let len = anchor_b - buf_cur;
                segments.push(RenderedSegment::Live {
                    buf_range: buf_cur..anchor_b,
                    proj_range: proj_cur..proj_cur + len,
                });
                buf_cur = anchor_b;
                proj_cur += len;
            }
            let d_len = node.deleted_hunks[h_idx].deleted_text.len();
            segments.push(RenderedSegment::Deleted {
                hunk_index: h_idx,
                proj_range: proj_cur..proj_cur + d_len,
            });
            proj_cur += d_len;
        }

        if ex_end >= buf_cur {
            let len = ex_end - buf_cur;
            segments.push(RenderedSegment::Live {
                buf_range: buf_cur..ex_end,
                proj_range: proj_cur..proj_cur + len,
            });
            proj_cur += len;
        }
        if node.trailing_separator && has_next {
            segments.push(RenderedSegment::Separator {
                proj_range: proj_cur..proj_cur + 1,
            });
        }
        segments
    }

    fn refresh_excerpt_measures(&mut self) {
        self.rebuild_excerpt_index_with_extra(None);
    }

    fn rebuild_excerpt_index_with_extra(&mut self, extra: Option<ExcerptNode>) {
        let mut nodes: Vec<ExcerptNode> =
            self.excerpt_tree.iter().map(|ie| ie.node.clone()).collect();
        if let Some(n) = extra {
            nodes.push(n);
        }
        self.replace_all_nodes(nodes);
    }

    fn replace_all_nodes(&mut self, nodes: Vec<ExcerptNode>) {
        let total = nodes.len();
        let mut indexed = Vec::with_capacity(total);
        for (idx, node) in nodes.into_iter().enumerate() {
            let has_next = idx + 1 < total;
            let live_len = self.buffers.get(&node.buffer_id).map_or(0, |buf| {
                let s = buf.resolve_pin(&node.start_pin);
                let e = buf.resolve_pin(&node.end_pin).max(s);
                (e - s) + usize::from(node.trailing_separator && has_next)
            });
            let del_len: usize = node
                .deleted_hunks
                .iter()
                .map(|h| h.deleted_text.len())
                .sum();
            indexed.push(IndexedExcerpt {
                node,
                live_bytes: live_len,
                projected_bytes: live_len + del_len,
            });
        }
        self.excerpt_tree = indexed.into_iter().collect();
    }
}

struct ParsedSymEntry {
    path: String,
    buffer_id: u64,
    node: drongo_syntax::SymbolNode,
}

fn apply_descending_ops_to_buffer(
    buf: &mut CausalBuffer,
    mut ops: Vec<(Range<usize>, String)>,
) -> usize {
    ops.sort_by_key(|a| std::cmp::Reverse(a.0.start));
    let mut step_count = 0usize;
    for (range, repl) in ops {
        if range.start < range.end {
            buf.delete(range.clone());
            step_count += 1;
        }
        if !repl.is_empty() {
            buf.insert(range.start, &repl);
            step_count += 1;
        }
    }
    step_count
}

fn compute_call_cone_slots(
    syms: &[ParsedSymEntry],
    target_symbol: &str,
    max_depth: u16,
) -> Vec<CallConeSlot> {
    if syms.is_empty() {
        return Vec::new();
    }
    let n = syms.len();
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, s) in syms.iter().enumerate() {
        by_name.entry(s.node.name.as_str()).or_default().push(i);
    }

    let mut outgoing: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut incoming: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, s) in syms.iter().enumerate() {
        for callee in &s.node.callees {
            if let Some(targets) = by_name.get(callee.as_str()) {
                for &t in targets {
                    outgoing[i].push(t);
                    incoming[t].push(i);
                }
            }
        }
    }

    let roots = by_name.get(target_symbol).cloned().unwrap_or_default();
    let distances = bfs_signed_cone(&roots, &incoming, &outgoing, max_depth);
    let scc_ids = kosaraju_scc(n, &outgoing, &incoming);

    let mut slots: Vec<CallConeSlot> = distances
        .into_iter()
        .map(|(idx, depth)| {
            let entry = &syms[idx];
            CallConeSlot {
                depth,
                scc_id: scc_ids[idx],
                path: entry.path.clone(),
                byte_range: entry.node.byte_range,
                symbol_id: entry.node.id,
                symbol_kind: entry.node.kind,
                symbol_name: entry.node.name.clone(),
                buffer_id: entry.buffer_id,
            }
        })
        .collect();
    slots.sort();
    slots
}

fn bfs_signed_cone(
    roots: &[usize],
    incoming: &[Vec<usize>],
    outgoing: &[Vec<usize>],
    max_depth: u16,
) -> BTreeMap<usize, i16> {
    let mut dist: BTreeMap<usize, i16> = BTreeMap::new();
    let limit = i16::try_from(max_depth).unwrap_or(i16::MAX);

    let mut down_q = VecDeque::new();
    let mut up_q = VecDeque::new();
    for &r in roots {
        dist.insert(r, 0);
        down_q.push_back((r, 0i16));
        up_q.push_back((r, 0i16));
    }

    while let Some((u, d)) = down_q.pop_front() {
        if d >= limit {
            continue;
        }
        for &v in &outgoing[u] {
            if let std::collections::btree_map::Entry::Vacant(e) = dist.entry(v) {
                e.insert(d + 1);
                down_q.push_back((v, d + 1));
            }
        }
    }

    while let Some((u, d)) = up_q.pop_front() {
        if -d >= limit {
            continue;
        }
        for &caller in &incoming[u] {
            if let std::collections::btree_map::Entry::Vacant(e) = dist.entry(caller) {
                e.insert(d - 1);
                up_q.push_back((caller, d - 1));
            }
        }
    }
    dist
}

fn kosaraju_scc(n: usize, outgoing: &[Vec<usize>], incoming: &[Vec<usize>]) -> Vec<u32> {
    let mut visited = vec![false; n];
    let mut finish_order = Vec::with_capacity(n);

    for start in 0..n {
        if !visited[start] {
            dfs_postorder(start, outgoing, &mut visited, &mut finish_order);
        }
    }

    let mut comp = vec![u32::MAX; n];
    let mut next_comp = 0u32;

    for &u in finish_order.iter().rev() {
        if comp[u] != u32::MAX {
            continue;
        }
        let mut stack = vec![u];
        comp[u] = next_comp;
        while let Some(cur) = stack.pop() {
            for &prev in &incoming[cur] {
                if comp[prev] == u32::MAX {
                    comp[prev] = next_comp;
                    stack.push(prev);
                }
            }
        }
        next_comp = next_comp.saturating_add(1);
    }
    comp
}

fn dfs_postorder(start: usize, adj: &[Vec<usize>], visited: &mut [bool], order: &mut Vec<usize>) {
    let mut stack = vec![(start, 0usize)];
    visited[start] = true;
    while let Some((u, edge_idx)) = stack.last_mut() {
        if let Some(&v) = adj[*u].get(*edge_idx) {
            *edge_idx += 1;
            if !visited[v] {
                visited[v] = true;
                stack.push((v, 0));
            }
        } else {
            let (done, _) = stack.pop().unwrap_or((0, 0));
            order.push(done);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn singleton_deleted_base_hunk_and_diff_base_pin_disambiguation() {
        let base = CausalBuffer::new(100, 1, "line0\ndel_a\ndel_b\ndel_c\nline4\n");
        let working = CausalBuffer::new(200, 1, "line0\nline4\n");

        let mut proj = ProjectionBuffer::singleton("src/lib.rs", working);
        assert!(proj.is_singleton());
        assert_eq!(proj.live_text(), "line0\nline4\n");

        // Inject deleted 3-line block ("del_a\ndel_b\ndel_c\n", bytes 6..24 of base) at working byte 6.
        assert!(proj.inject_deleted_hunk(ExcerptId(1), 6, base, 6..24));
        assert_eq!(proj.projected_text(), "line0\ndel_a\ndel_b\ndel_c\nline4\n");
        // Live editable text remains strictly untouched (zero-domain deleted hunk!).
        assert_eq!(proj.live_text(), "line0\nline4\n");

        // Pin two distinct rows INSIDE the collapsed 3-line deleted hunk:
        let pin_del_a = proj.pin_at_projected(7, true); // inside "del_a"
        let pin_del_c = proj.pin_at_projected(19, true); // inside "del_c"
        assert_ne!(pin_del_a, pin_del_c);

        if let ProjectedPin::Slice { diff_base_pin, .. } = pin_del_a {
            assert!(diff_base_pin.is_some());
        } else {
            panic!("expected Slice pin with diff_base_pin");
        }

        assert_eq!(proj.resolve_projected_pin(&pin_del_a), 7);
        assert_eq!(proj.resolve_projected_pin(&pin_del_c), 19);
    }

    #[test]
    fn call_cone_builder_and_cross_file_atomic_composite_undo() {
        let file_a = CausalBuffer::new(
            1,
            1,
            "pub fn entry_api(x: i32) -> i32 {\n    compute_core(x)\n}\n",
        );
        let file_b = CausalBuffer::new(
            2,
            1,
            "pub fn compute_core(v: i32) -> i32 {\n    helper_leaf(v)\n}\n\npub fn unrelated() {}\n",
        );
        let file_c = CausalBuffer::new(3, 1, "pub fn helper_leaf(n: i32) -> i32 {\n    n + 1\n}\n");

        let (mut proj, cone) = ProjectionBuffer::build_call_cone(
            &[
                ("src/api.rs", file_a),
                ("src/core.rs", file_b),
                ("src/leaf.rs", file_c),
            ],
            "compute_core",
            1,
        );

        // `unrelated` MUST be excluded; `entry_api` (-1), `compute_core` (0), `helper_leaf` (+1) ordered topologically!
        let names: Vec<&str> = cone.slots.iter().map(|s| s.symbol_name.as_str()).collect();
        assert_eq!(names, vec!["entry_api", "compute_core", "helper_leaf"]);
        assert_eq!(cone.slots[0].depth, -1);
        assert_eq!(cone.slots[1].depth, 0);
        assert_eq!(cone.slots[2].depth, 1);
        assert!(!proj.live_text().contains("unrelated"));

        // Perform a simultaneous rename refactor across all 3 files in ONE CompositeTransaction!
        let before_refactor = proj.live_text();
        let excerpts = proj.excerpts();
        let edits: Vec<ExcerptEdit> = excerpts
            .iter()
            .filter_map(|ex| {
                let buf = proj.buffer(ex.buffer_id)?;
                let s = buf.resolve_pin(&ex.start_pin);
                let e = buf.resolve_pin(&ex.end_pin);
                let slice = buf.cord().slice_to_string(s..e);
                let pos = slice.find("i32")?;
                Some(ExcerptEdit {
                    excerpt_id: ex.id,
                    local_range: pos..pos + 3,
                    replacement: "i64".to_owned(),
                })
            })
            .collect();
        assert_eq!(edits.len(), 3);

        let tx = proj.apply_composite_edits(&edits);
        assert_eq!(tx.buffer_steps.len(), 3);
        assert!(proj.live_text().contains("i64"));

        // Single-step `undo_composite()` reverts all 3 underlying CausalBuffers atomically!
        assert!(proj.undo_composite());
        assert_eq!(proj.live_text(), before_refactor);

        // Single-step `redo_composite()` re-applies across all 3 files atomically!
        assert!(proj.redo_composite());
        assert!(proj.live_text().contains("i64"));
    }
}
