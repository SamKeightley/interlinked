//! `f64` `VirtualTrack` (`O(1)` uniform `5,000,000+`-row virtualizer + `O(log N)` Fenwick
//! variable-height prefix-sum tree with top-item scroll-anchor pinning) and interactive `GizmoMap`.

use std::collections::BTreeMap;
use std::ops::Range;

/// Maximum item count using the dense `O(log N)` Fenwick prefix-sum array (`<= 2 MiB`);
/// tracks larger than this threshold (e.g. `5,000,000` log/commit rows) use `O(1)` uniform base +
/// sparse `BTreeMap` delta summation with zero upfront array allocation.
const MAX_DENSE_FENWICK_ITEMS: usize = 262_144;

/// Computed visible index slice and pixel positioning metrics returned by [`VirtualTrack::visible_range`].
#[derive(Debug, Clone, PartialEq)]
pub struct VirtualVisibleRange {
    /// Half-open visible item range `[start..end)` including requested overscan.
    pub range: Range<usize>,
    /// Exact `f64` track Y coordinate of `range.start`.
    pub first_item_offset_px: f64,
    /// Relative Y shift (`first_item_offset_px - scroll_offset_px`) for container translation.
    pub relative_top_px: f64,
    /// Total `f64` content height across all `item_count` rows.
    pub total_extent_px: f64,
}

/// `f64`-precision virtualized scroll track preventing `f32` `2^24` (`16.7M px`) precision collapse
/// across multi-million-row commit graphs, logs, and polymorphic `SpaceAgent` turn streams.
#[derive(Debug, Clone)]
pub struct VirtualTrack {
    item_count: usize,
    default_row_height_px: f64,
    viewport_extent_px: f64,
    scroll_offset_px: f64,
    fenwick_deltas: Vec<f64>,
    overrides: BTreeMap<usize, f64>,
    total_delta_px: f64,
}

impl Default for VirtualTrack {
    fn default() -> Self {
        Self::new(0, 20.0, 400.0)
    }
}

impl VirtualTrack {
    /// Creates a [`VirtualTrack`] with `item_count` items, uniform/estimated `row_height_px`,
    /// and `viewport_extent_px` visible window height.
    #[must_use]
    pub fn new(item_count: usize, row_height_px: f64, viewport_extent_px: f64) -> Self {
        Self {
            item_count,
            default_row_height_px: row_height_px.max(1.0),
            viewport_extent_px: viewport_extent_px.max(0.0),
            scroll_offset_px: 0.0,
            fenwick_deltas: Vec::new(),
            overrides: BTreeMap::new(),
            total_delta_px: 0.0,
        }
    }

    /// Convenience constructor for an `O(1)` uniform-height virtual track.
    #[must_use]
    pub fn uniform(item_count: usize, row_height_px: f64) -> Self {
        Self::new(item_count, row_height_px, 480.0)
    }

    /// Number of logical rows in the track.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.item_count
    }

    /// Returns `true` when the track contains zero items.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.item_count == 0
    }

    /// Current `f64` scroll offset from the top of the track in physical/logical pixels.
    #[must_use]
    pub const fn scroll_offset(&self) -> f64 {
        self.scroll_offset_px
    }

    /// Current viewport extent along the scroll axis.
    #[must_use]
    pub const fn viewport_extent(&self) -> f64 {
        self.viewport_extent_px
    }

    /// Updates the visible viewport height and clamps `scroll_offset_px` into valid bounds.
    pub fn set_viewport_extent(&mut self, viewport_px: f64) {
        self.viewport_extent_px = viewport_px.max(0.0);
        self.scroll_offset_px = self.scroll_offset_px.clamp(0.0, self.max_scroll_offset());
    }

    /// Updates the total item count while preserving measured overrides and scroll anchor.
    pub fn set_item_count(&mut self, new_count: usize) {
        if new_count < self.item_count {
            let removed: Vec<usize> = self
                .overrides
                .range(new_count..)
                .map(|(&idx, _)| idx)
                .collect();
            for idx in removed {
                if let Some(old_h) = self.overrides.remove(&idx) {
                    self.total_delta_px -= old_h - self.default_row_height_px;
                }
            }
            if !self.fenwick_deltas.is_empty() {
                self.rebuild_fenwick_for_count(new_count);
            }
        } else if !self.fenwick_deltas.is_empty() {
            if new_count <= MAX_DENSE_FENWICK_ITEMS {
                self.rebuild_fenwick_for_count(new_count);
            } else {
                self.fenwick_deltas.clear();
            }
        }
        self.item_count = new_count;
        self.scroll_offset_px = self.scroll_offset_px.clamp(0.0, self.max_scroll_offset());
    }

    /// Total `f64` height of all rows in the track.
    #[must_use]
    pub fn total_extent(&self) -> f64 {
        ((self.item_count as f64) * self.default_row_height_px + self.total_delta_px).max(0.0)
    }

    /// Maximum valid `scroll_offset_px` (`(total_extent - viewport_extent).max(0.0)`).
    #[must_use]
    pub fn max_scroll_offset(&self) -> f64 {
        (self.total_extent() - self.viewport_extent_px).max(0.0)
    }

    /// Sets `scroll_offset_px` directly, clamped to `[0.0, max_scroll_offset()]`.
    pub fn scroll_to(&mut self, offset_px: f64) {
        if offset_px.is_finite() {
            self.scroll_offset_px = offset_px.clamp(0.0, self.max_scroll_offset());
        }
    }

    /// Translates `scroll_offset_px` by signed `delta_px`.
    pub fn scroll_by(&mut self, delta_px: f64) {
        if delta_px.is_finite() {
            self.scroll_to(self.scroll_offset_px + delta_px);
        }
    }

    /// Returns the currently pinned top-of-viewport `(item_index, sub_item_offset_px)` anchor.
    #[must_use]
    pub fn scroll_anchor(&self) -> (usize, f64) {
        if self.item_count == 0 {
            return (0, 0.0);
        }
        let idx = self.index_at_offset(self.scroll_offset_px);
        let sub = (self.scroll_offset_px - self.item_offset(idx)).max(0.0);
        (idx, sub)
    }

    /// Exact height of `index` (`default_row_height_px` unless overridden).
    #[must_use]
    pub fn item_height(&self, index: usize) -> f64 {
        if index >= self.item_count {
            return 0.0;
        }
        self.overrides
            .get(&index)
            .copied()
            .unwrap_or(self.default_row_height_px)
    }

    /// Exact `f64` Y offset of `index` (`O(1)` when uniform, `O(log N)` when variable-height).
    #[must_use]
    pub fn item_offset(&self, index: usize) -> f64 {
        let clamped = index.min(self.item_count);
        let base = (clamped as f64) * self.default_row_height_px;
        if self.overrides.is_empty() || clamped == 0 {
            return base;
        }
        if !self.fenwick_deltas.is_empty() {
            return (base + self.fenwick_prefix_sum(clamped)).max(0.0);
        }
        let sparse_delta: f64 = self
            .overrides
            .range(..clamped)
            .map(|(_, &h)| h - self.default_row_height_px)
            .sum();
        (base + sparse_delta).max(0.0)
    }

    /// Updates `index`'s measured height in `O(log N)` while **pinning the top visible scroll anchor**
    /// so async expansions above the viewport keep visible content pixel-stationary!
    pub fn set_item_height(&mut self, index: usize, measured_height_px: f64) {
        if index >= self.item_count || !measured_height_px.is_finite() {
            return;
        }
        let new_h = measured_height_px.max(0.0);
        let old_h = self.item_height(index);
        let delta = new_h - old_h;
        if delta.abs() <= 1e-9 {
            return;
        }

        let (anchor_idx, anchor_sub) = self.scroll_anchor();
        if (new_h - self.default_row_height_px).abs() <= 1e-9 {
            self.overrides.remove(&index);
        } else {
            self.overrides.insert(index, new_h);
        }
        self.total_delta_px += delta;

        if self.item_count <= MAX_DENSE_FENWICK_ITEMS {
            if self.fenwick_deltas.is_empty() {
                self.rebuild_fenwick_for_count(self.item_count);
            } else {
                self.fenwick_add(index, delta);
            }
        }

        if index < anchor_idx {
            let pinned_y = self.item_offset(anchor_idx) + anchor_sub;
            self.scroll_offset_px = pinned_y.clamp(0.0, self.max_scroll_offset());
        } else {
            self.scroll_offset_px = self.scroll_offset_px.clamp(0.0, self.max_scroll_offset());
        }
    }

    /// Maps an arbitrary `f64` Y coordinate to its containing item index (`O(1)` uniform,
    /// `O(log N)` Fenwick binary lifting for variable heights).
    #[must_use]
    pub fn index_at_offset(&self, y_px: f64) -> usize {
        if self.item_count == 0 || y_px <= 0.0 {
            return 0;
        }
        let last = self.item_count - 1;
        if self.overrides.is_empty() {
            let raw = (y_px / self.default_row_height_px).floor() as usize;
            return raw.min(last);
        }
        if !self.fenwick_deltas.is_empty() {
            return self.fenwick_lift_offset(y_px).min(last);
        }
        self.binary_search_offset(y_px, last)
    }

    /// Computes the visible `[start..end)` item range + pixel anchor for the current viewport.
    #[must_use]
    pub fn visible_range(&self, overscan_rows: usize) -> VirtualVisibleRange {
        let total = self.total_extent();
        if self.item_count == 0 {
            return VirtualVisibleRange {
                range: 0..0,
                first_item_offset_px: 0.0,
                relative_top_px: 0.0,
                total_extent_px: 0.0,
            };
        }

        let vis_top = self.scroll_offset_px.max(0.0);
        let vis_bot = (vis_top + self.viewport_extent_px.max(1.0)).max(vis_top);

        let first_vis = self.index_at_offset(vis_top);
        let last_vis = self.index_at_offset((vis_bot - 1e-6).max(vis_top));

        let start = first_vis.saturating_sub(overscan_rows);
        let end = (last_vis + 1)
            .saturating_add(overscan_rows)
            .min(self.item_count);
        let first_y = self.item_offset(start);

        VirtualVisibleRange {
            range: start..end,
            first_item_offset_px: first_y,
            relative_top_px: first_y - self.scroll_offset_px,
            total_extent_px: total,
        }
    }

    /// Computes stabilized scrollbar `(thumb_top_px, thumb_height_px)` inside `track_px`.
    #[must_use]
    pub fn scrollbar_thumb(&self, track_px: f64, min_thumb_px: f64) -> (f64, f64) {
        let total = self.total_extent();
        if track_px <= 0.0 || total <= 0.0 || total <= self.viewport_extent_px {
            return (0.0, track_px.max(0.0));
        }
        let ratio = (self.viewport_extent_px / total).clamp(0.0, 1.0);
        let thumb_h = (track_px * ratio).max(min_thumb_px.min(track_px));
        let max_scroll = self.max_scroll_offset();
        let progress = if max_scroll > 0.0 {
            (self.scroll_offset_px / max_scroll).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let thumb_top = (track_px - thumb_h) * progress;
        (thumb_top, thumb_h)
    }

    fn rebuild_fenwick_for_count(&mut self, count: usize) {
        if count == 0 || count > MAX_DENSE_FENWICK_ITEMS || self.overrides.is_empty() {
            self.fenwick_deltas.clear();
            return;
        }
        self.fenwick_deltas.clear();
        self.fenwick_deltas.resize(count + 1, 0.0);
        let entries: Vec<(usize, f64)> = self
            .overrides
            .range(..count)
            .map(|(&idx, &h)| (idx, h - self.default_row_height_px))
            .collect();
        for (idx, delta) in entries {
            self.fenwick_add(idx, delta);
        }
    }

    fn fenwick_add(&mut self, zero_based_idx: usize, delta: f64) {
        let mut i = zero_based_idx + 1;
        while i < self.fenwick_deltas.len() {
            if let Some(slot) = self.fenwick_deltas.get_mut(i) {
                *slot += delta;
            }
            i += i.isolate_lowest_one();
        }
    }

    #[must_use]
    fn fenwick_prefix_sum(&self, count: usize) -> f64 {
        let mut sum = 0.0f64;
        let mut i = count.min(self.fenwick_deltas.len().saturating_sub(1));
        while i > 0 {
            sum += self.fenwick_deltas.get(i).copied().unwrap_or(0.0);
            i &= i - 1;
        }
        sum
    }

    #[must_use]
    fn fenwick_lift_offset(&self, y_px: f64) -> usize {
        let n = self.item_count;
        let highest_bit = 1usize << (usize::BITS - 1 - (n.max(1)).leading_zeros());
        let mut idx = 0usize;
        let mut acc_delta = 0.0f64;
        let mut step = highest_bit;

        while step > 0 {
            let cand = idx + step;
            if cand <= n {
                let d = self.fenwick_deltas.get(cand).copied().unwrap_or(0.0);
                let cand_extent = (cand as f64) * self.default_row_height_px + acc_delta + d;
                if cand_extent <= y_px {
                    idx = cand;
                    acc_delta += d;
                }
            }
            step >>= 1;
        }
        idx
    }

    #[must_use]
    fn binary_search_offset(&self, y_px: f64, last: usize) -> usize {
        let mut lo = 0usize;
        let mut hi = last;
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if self.item_offset(mid) <= y_px {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        lo
    }
}

/// Interactive overlay gizmo category registered inside [`GizmoMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GizmoKind {
    /// Blender corner/edge planar `ScrArea` split/join handle.
    AreaSplitter,
    /// Inline VCS `+ Stage` / `Unstage` hunk or line pill.
    StagePill,
    /// Speculative `SpaceAgent` `[ASSUMPTION]` override pill.
    AssumptionPill,
    /// Numeric `RNA` property drag-scrubber.
    RnaScrubber,
    /// Custom space-specific interactive overlay target.
    Custom(u16),
}

/// OS cursor shape hint associated with a [`GizmoEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CursorHint {
    /// Default pointer arrow.
    #[default]
    Default,
    /// Clickable hand pointer.
    Pointer,
    /// Horizontal resize (`EW`).
    ResizeHorizontal,
    /// Vertical resize (`NS`).
    ResizeVertical,
    /// Crosshair corner split/join action zone.
    Crosshair,
}

/// One spatial hit-target inside [`GizmoMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GizmoEntry {
    /// Stable caller-assigned 64-bit gizmo identifier.
    pub id: u64,
    /// Semantic gizmo class.
    pub kind: GizmoKind,
    /// Physical pixel rectangle `[x, y, w, h]`.
    pub bounds_px: [i32; 4],
    /// Recommended pointer cursor icon when hovered.
    pub cursor: CursorHint,
    /// Auxiliary 32-bit payload tag (e.g. hunk index or assumption slot).
    pub payload_tag: u32,
}

/// Tier-2 spatial hit-testing overlay map evaluated ahead of widget keymaps in the 5-tier router.
#[derive(Debug, Clone, Default)]
pub struct GizmoMap {
    entries: Vec<GizmoEntry>,
    active_id: Option<u64>,
}

impl GizmoMap {
    /// Pre-reserves a [`GizmoMap`] for per-region interactive pills and splitters.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::with_capacity(128),
            active_id: None,
        }
    }

    /// Clears transient per-frame gizmo rects while preserving any active drag `active_id`.
    pub fn clear_frame(&mut self) {
        self.entries.clear();
    }

    /// Registers a spatial gizmo hit target (later registrations win topmost Z priority).
    pub fn register(&mut self, entry: GizmoEntry) {
        self.entries.push(entry);
    }

    /// Hit-tests `(px, py)` in reverse Z order (topmost overlay gizmo wins).
    #[must_use]
    pub fn hit_test(&self, px: i32, py: i32) -> Option<&GizmoEntry> {
        self.entries.iter().rev().find(|g| {
            let [x, y, w, h] = g.bounds_px;
            w > 0
                && h > 0
                && px >= x
                && py >= y
                && px < x.saturating_add(w)
                && py < y.saturating_add(h)
        })
    }

    /// Sets or clears the currently grabbed/dragging gizmo ID.
    pub fn set_active(&mut self, id: Option<u64>) {
        self.active_id = id;
    }

    /// Returns the currently grabbed gizmo ID, if any.
    #[must_use]
    pub const fn active(&self) -> Option<u64> {
        self.active_id
    }

    /// Number of gizmos registered in the current frame.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when zero gizmos are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f64_virtual_track_handles_5_million_rows_without_f32_precision_collapse() {
        // 5,000,000 rows * 20.0 px = 100,000,000.0 px (6x beyond f32's 2^24 = 16,777,216 limit!).
        let mut track = VirtualTrack::new(5_000_000, 20.0, 400.0);
        assert_eq!(track.total_extent(), 100_000_000.0);

        // Scroll to row 4,500,123 + 7.5 sub-pixels: f32 would quantize to 8 px steps; f64 is exact!
        let target_y = 4_500_123.0 * 20.0 + 7.5;
        track.scroll_to(target_y);
        assert!((track.scroll_offset() - target_y).abs() < 1e-9);

        let vis = track.visible_range(2);
        assert_eq!(vis.range.start, 4_500_121);
        assert_eq!(vis.range.end, 4_500_146);
        assert!((vis.relative_top_px - (-47.5)).abs() < 1e-9);
    }

    #[test]
    fn variable_height_fenwick_splice_pins_top_scroll_anchor_when_above_rows_expand() {
        let mut track = VirtualTrack::new(1_000, 24.0, 240.0);
        // Scroll so item 100 is at top + 6.0 px sub-offset.
        track.scroll_to(100.0 * 24.0 + 6.0);
        assert_eq!(track.scroll_anchor(), (100, 6.0));

        // Item 20 (above viewport!) expands from 24 px to 224 px (+200 px delta).
        track.set_item_height(20, 224.0);

        // Anchor must remain locked at (100, 6.0) with zero visual jump!
        let (anchor_after, sub_after) = track.scroll_anchor();
        assert_eq!(anchor_after, 100);
        assert!((sub_after - 6.0).abs() < 1e-9);
        assert!((track.scroll_offset() - (100.0 * 24.0 + 200.0 + 6.0)).abs() < 1e-9);

        // Item 150 (below top anchor) expanding must NOT shift scroll_offset!
        let saved_scroll = track.scroll_offset();
        track.set_item_height(150, 120.0);
        assert!((track.scroll_offset() - saved_scroll).abs() < 1e-9);
    }

    #[test]
    fn gizmo_map_prioritizes_topmost_overlay_pill() {
        let mut map = GizmoMap::new();
        map.register(GizmoEntry {
            id: 1,
            kind: GizmoKind::AreaSplitter,
            bounds_px: [0, 0, 100, 100],
            cursor: CursorHint::ResizeHorizontal,
            payload_tag: 0,
        });
        map.register(GizmoEntry {
            id: 2,
            kind: GizmoKind::AssumptionPill,
            bounds_px: [20, 20, 40, 20],
            cursor: CursorHint::Pointer,
            payload_tag: 7,
        });

        let hit = map.hit_test(30, 25).unwrap();
        assert_eq!(hit.id, 2);
        assert_eq!(hit.kind, GizmoKind::AssumptionPill);
        assert_eq!(map.hit_test(10, 10).unwrap().id, 1);
        assert!(map.hit_test(150, 150).is_none());
    }
}
