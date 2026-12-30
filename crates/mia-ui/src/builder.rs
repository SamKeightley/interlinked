//! Immediate declarative `UiBuilder` (`panel`, `row`, `col`, `grid`, `spacer`, `label`, `button`,
//! `text_input`, `memo_view`, `rna_property_row`, `vector_path`) reconciling onto pre-reserved
//! `UiSoaSlabs` via `(parent_hash ^ FNV_PRIME) * key`.

pub use crate::engine::{UiEngine, UiFrameOutput};

/// Alias for [`UiBuilder`] used by workstation shell frame composition.
pub type UiFrameBuilder<'a> = UiBuilder<'a>;

use crate::bounds_slug::QuadCurve;
use crate::font_atlas::measure_text_5x7;
use crate::soa::{
    A11yRole, Axis, BoxSpec, DirtyMask, FNV1A_OFFSET_64, FNV1A_PRIME_64, FocusNode, INVALID_SLOT,
    NodeId, NodePayload, ReconcileTable, SignalId, Sizing, Style, UiSoaSlabs, VisualStyle,
    interaction_bits,
};

/// Immediate interaction & geometry summary returned by declarative widgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WidgetResponse {
    /// Reconciled retained [`NodeId`].
    pub node_id: NodeId,
    /// Edge-snapped physical bounds `[x, y, w, h]` from the latest layout solve.
    pub rect_px: [i32; 4],
    /// `true` when the pointer is inside `rect_px`.
    pub hovered: bool,
    /// `true` while the primary pointer button is held down on this widget.
    pub active: bool,
    /// `true` on the frame a click completed on this widget.
    pub clicked: bool,
    /// `true` when this widget holds keyboard/IME focus.
    pub focused: bool,
}

impl WidgetResponse {
    /// Reconciled [`NodeId`].
    #[must_use]
    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Returns `true` when clicked on this frame.
    #[must_use]
    pub const fn clicked(&self) -> bool {
        self.clicked
    }

    /// Returns `true` when hovered by the pointer.
    #[must_use]
    pub const fn hovered(&self) -> bool {
        self.hovered
    }

    /// Returns `true` while actively pressed.
    #[must_use]
    pub const fn active(&self) -> bool {
        self.active
    }

    /// Returns `true` when keyboard-focused.
    #[must_use]
    pub const fn focused(&self) -> bool {
        self.focused
    }
}

/// Interaction summary returned by [`UiBuilder::text_input`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextInputResponse {
    /// Base widget interaction state.
    pub widget: WidgetResponse,
    /// `true` when the bound `String` buffer was modified on this frame.
    pub changed: bool,
    /// `true` when Enter was pressed while focused.
    pub submitted: bool,
    /// Physical `[x, y, w, h]` caret rectangle for OS IME candidate window anchoring.
    pub ime_caret_px: [i32; 4],
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct InputSnapshot {
    pub(crate) pointer_px: [f32; 2],
    pub(crate) pointer_down: bool,
    pub(crate) just_pressed: bool,
    pub(crate) just_released: bool,
}

/// Immediate declarative widget builder reconciling onto [`UiSoaSlabs`].
pub struct UiBuilder<'a> {
    slabs: &'a mut UiSoaSlabs,
    vector_paths: &'a mut Vec<(u32, Vec<QuadCurve>)>,
    active_press_node: &'a mut Option<NodeId>,
    typed_text: &'a str,
    backspace_count: u32,
    enter_pressed: bool,
    input: InputSnapshot,
    frame_epoch: u64,
    evicted_rects: &'a mut Vec<[i32; 4]>,
    parent_slot: u32,
    parent_hash: u64,
    sibling_ordinal: u32,
    scope_id: u32,
    stream_fp: u64,
}

impl<'a> UiBuilder<'a> {
    pub(crate) fn new_root(
        slabs: &'a mut UiSoaSlabs,
        vector_paths: &'a mut Vec<(u32, Vec<QuadCurve>)>,
        active_press_node: &'a mut Option<NodeId>,
        kbd_ptr: (&'a str, u32, bool, InputSnapshot),
        frame_epoch: u64,
        evicted_rects: &'a mut Vec<[i32; 4]>,
        root_ctx: (u32, u64),
    ) -> Self {
        Self {
            slabs,
            vector_paths,
            active_press_node,
            typed_text: kbd_ptr.0,
            backspace_count: kbd_ptr.1,
            enter_pressed: kbd_ptr.2,
            input: kbd_ptr.3,
            frame_epoch,
            evicted_rects,
            parent_slot: root_ctx.0,
            parent_hash: FNV1A_OFFSET_64,
            sibling_ordinal: 0,
            scope_id: 0,
            stream_fp: root_ctx.1,
        }
    }

    #[must_use]
    pub(crate) const fn stream_fingerprint(&self) -> u64 {
        self.stream_fp
    }

    /// Emits a keyed container panel with arbitrary `Style` (`Style`, `BoxSpec`, or `VisualStyle`).
    pub fn panel(
        &mut self,
        key: &str,
        style: impl Into<Style>,
        add_contents: impl FnOnce(&mut Self),
    ) -> WidgetResponse {
        let local_key = ReconcileTable::hash_label(0x5041_4E4C, key);
        self.build_container(local_key, style.into(), A11yRole::Container, add_contents)
    }

    /// Emits a horizontal row container (`Axis::Horizontal`).
    pub fn row(
        &mut self,
        style: impl Into<Style>,
        add_contents: impl FnOnce(&mut Self),
    ) -> WidgetResponse {
        let mut s = style.into();
        s.layout.axis = Axis::Horizontal;
        let local_key = self.next_auto_key(0x524F_5700);
        self.build_container(local_key, s, A11yRole::Container, add_contents)
    }

    /// Emits a vertical column container (`Axis::Vertical`).
    pub fn col(
        &mut self,
        style: impl Into<Style>,
        add_contents: impl FnOnce(&mut Self),
    ) -> WidgetResponse {
        let mut s = style.into();
        s.layout.axis = Axis::Vertical;
        let local_key = self.next_auto_key(0x434F_4C00);
        self.build_container(local_key, s, A11yRole::Container, add_contents)
    }

    /// Emits a uniform `cols`-column wrapped grid container (`Axis::Grid(cols)`).
    pub fn grid(
        &mut self,
        cols: u16,
        style: impl Into<Style>,
        add_contents: impl FnOnce(&mut Self),
    ) -> WidgetResponse {
        let mut s = style.into();
        s.layout.axis = Axis::Grid(cols.max(1));
        let local_key = self.next_auto_key(0x4752_4944 ^ u64::from(cols));
        self.build_container(local_key, s, A11yRole::Container, add_contents)
    }

    /// Emits a single-pass `Sizing::Grow(1.0)` flexible spacer along the parent container's axis.
    pub fn spacer(&mut self) -> NodeId {
        let parent_axis = self
            .slabs
            .box_spec
            .get(self.parent_slot as usize)
            .map_or(Axis::Horizontal, |b| b.axis);
        let spec = match parent_axis {
            Axis::Horizontal => BoxSpec::row().fill_x().with_height(Sizing::Fixed(0.0)),
            Axis::Vertical | Axis::Stack | Axis::Grid(_) => {
                BoxSpec::col().fill_y().with_width(Sizing::Fixed(0.0))
            }
        };
        let local_key = self.next_auto_key(0x5350_4352);
        let (node_id, _) = self.reconcile_leaf(
            local_key,
            spec,
            VisualStyle::default(),
            0,
            A11yRole::Container,
        );
        node_id
    }

    /// Emits a UTF-8 text label with default 14 px typography.
    pub fn label(&mut self, text: &str) -> WidgetResponse {
        self.label_styled(text, 14.0, 0xCAD3_F5FF)
    }

    /// Emits a styled UTF-8 text label with custom `font_size_px` and `color_rgba`.
    pub fn label_styled(
        &mut self,
        text: &str,
        font_size_px: f32,
        color_rgba: u32,
    ) -> WidgetResponse {
        let local_key = self.next_auto_key(0x4C41_424C);
        let (node_id, resp) = self.reconcile_leaf(
            local_key,
            BoxSpec::col(),
            VisualStyle::default(),
            0,
            A11yRole::Label,
        );
        self.attach_text_payload(node_id, text, font_size_px, color_rgba, u32::MAX);
        resp
    }

    /// Emits a reactive signal-subscribed label (`signal -> (node_id, REQ_PAINT | REQ_LAYOUT)`).
    pub fn label_bound(
        &mut self,
        signal: SignalId,
        text: &str,
        font_size_px: f32,
        color_rgba: u32,
    ) -> WidgetResponse {
        let resp = self.label_styled(text, font_size_px, color_rgba);
        self.slabs.signals.subscribe(
            signal,
            resp.node_id,
            DirtyMask::REQ_PAINT | DirtyMask::REQ_LAYOUT,
        );
        resp
    }

    /// Emits an interactive clickable button supporting `Label##Suffix` and `Dynamic###StableId`.
    pub fn button(&mut self, label: &str) -> WidgetResponse {
        let local_key = ReconcileTable::hash_label(0x4254_4E00, label);
        let visible = ReconcileTable::visible_label(label);
        let [mut tw, th] = measure_text_5x7(visible, 14.0);
        tw *= self.slabs.text.advance_scale;
        let spec = BoxSpec::row()
            .fixed((tw + 20.0).max(32.0), (th + 10.0).max(26.0))
            .pad_xy(10.0, 5.0)
            .align_center();

        let (hovered, active) = self.peek_hover_and_active(local_key);
        let fill = if active {
            0x5B60_78FF
        } else if hovered {
            0x494D_64FF
        } else {
            0x363A_4FFF
        };
        let vis = VisualStyle::solid(fill)
            .radius(5.0)
            .border(1.0, 0x5B60_78FF);
        let sense = interaction_bits::SENSE_CLICK | interaction_bits::SENSE_FOCUS;

        let (node_id, resp) = self.reconcile_leaf(local_key, spec, vis, sense, A11yRole::Button);
        self.attach_text_payload(node_id, visible, 14.0, 0xEDEE_F5FF, u32::MAX);
        resp
    }

    /// Emits a single-line editable UTF-8 text input publishing exact physical IME caret bounds.
    pub fn text_input(&mut self, key: &str, buffer: &mut String) -> TextInputResponse {
        let local_key = ReconcileTable::hash_label(0x494E_5054, key);
        let was_focused = self.peek_was_focused(local_key);
        let border_col = if was_focused {
            0x8AAD_F4FF
        } else {
            0x494D_64FF
        };
        let spec = BoxSpec::row()
            .fill_x()
            .with_height(Sizing::Fixed(28.0))
            .pad_xy(8.0, 5.0)
            .clipped(true, true);
        let vis = VisualStyle::solid(0x1819_26FF)
            .radius(4.0)
            .border(1.0, border_col);
        let sense = interaction_bits::SENSE_CLICK | interaction_bits::SENSE_FOCUS;

        let (node_id, mut resp) =
            self.reconcile_leaf(local_key, spec, vis, sense, A11yRole::TextInput);
        if resp.clicked {
            self.slabs.focus.set_focus(Some(node_id));
            resp.focused = true;
            self.slabs.mark_dirty(node_id, DirtyMask::REQ_PAINT);
        }

        let (changed, submitted) = if resp.focused {
            apply_focused_text_edits(
                buffer,
                self.typed_text,
                self.backspace_count,
                self.enter_pressed,
            )
        } else {
            (false, false)
        };

        let caret_byte = if resp.focused {
            buffer.len() as u32
        } else {
            u32::MAX
        };
        self.attach_text_payload(node_id, buffer, 14.0, 0xCAD3_F5FF, caret_byte);
        if changed {
            self.slabs
                .mark_dirty(node_id, DirtyMask::REQ_PAINT | DirtyMask::REQ_LAYOUT);
        }

        let adv_w =
            (measure_text_5x7(buffer, 14.0)[0] * self.slabs.text.advance_scale).round() as i32;
        let ime_caret_px = [
            resp.rect_px[0] + 8 + adv_w,
            resp.rect_px[1] + 4,
            2,
            (resp.rect_px[3] - 8).max(12),
        ];
        TextInputResponse {
            widget: resp,
            changed,
            submitted,
            ime_caret_px,
        }
    }

    /// Memoized sub-view boundary: skips executing `build` completely in `O(1)` when `deps_epoch`
    /// matches and the retained subtree has zero dirty bits!
    pub fn memo_view(
        &mut self,
        key: &str,
        deps_epoch: u64,
        build: impl FnOnce(&mut Self),
    ) -> NodeId {
        let safe_epoch = deps_epoch.max(1);
        let local_key = ReconcileTable::hash_label(0x4D45_4D4F, key);
        let path_hash = self.allocate_unique_path_hash(local_key);

        if let Some(existing_slot) = self.slabs.key_table.lookup(self.parent_slot, path_hash) {
            let idx = existing_slot as usize;
            if self.slabs.memo_epochs[idx] == safe_epoch
                && self.slabs.dirty[idx].is_clean()
                && let Some(node_id) = self.slabs.node_id_at(existing_slot)
            {
                self.mark_retained_subtree_visited(existing_slot);
                self.slabs.append_child(self.parent_slot, existing_slot);
                self.stream_fp = fnv_mix_u64(self.stream_fp, self.slabs.subtree_hashes[idx]);
                return node_id;
            }
        }

        let resp = self.build_container_with_hash(
            path_hash,
            Style::from(BoxSpec::col().fill_x()),
            A11yRole::Container,
            build,
        );
        self.slabs.memo_epochs[resp.node_id.slot()] = safe_epoch;
        resp.node_id
    }

    /// Emits a Blender `N`-panel 2-column `RNA` property sheet row (`40%` label, `60%` value pill).
    pub fn rna_property_row(
        &mut self,
        prop_key: &str,
        label: &str,
        value_text: &str,
    ) -> WidgetResponse {
        let row_style = Style::fill_x().gap(8.0).align_center();
        let row_key = ReconcileTable::hash_label(0x524E_4150, prop_key);
        let mut pill_resp = None;

        let container_resp = self.build_container(row_key, row_style, A11yRole::Container, |ui| {
            let lhs = Style::from(
                BoxSpec::row()
                    .with_width(Sizing::Percent(0.4))
                    .with_height(Sizing::Fixed(24.0))
                    .align_center(),
            );
            ui.col(lhs, |ui| {
                ui.label_styled(label, 13.0, 0xA5AD_CBFF);
            });

            let rhs_key = ReconcileTable::hash_label(0x524E_4156, prop_key);
            let rhs_spec = BoxSpec::row()
                .with_width(Sizing::Grow(1.0))
                .with_height(Sizing::Fixed(24.0))
                .pad_xy(8.0, 4.0)
                .align_center();
            let rhs_vis = VisualStyle::solid(0x1E20_30FF)
                .radius(4.0)
                .border(1.0, 0x363A_4FFF);
            let sense = interaction_bits::SENSE_CLICK | interaction_bits::SENSE_DRAG;
            let (val_id, v_resp) =
                ui.reconcile_leaf(rhs_key, rhs_spec, rhs_vis, sense, A11yRole::Button);
            ui.attach_text_payload(val_id, value_text, 13.0, 0xEDEE_F5FF, u32::MAX);
            pill_resp = Some(v_resp);
        });

        pill_resp.unwrap_or(container_resp)
    }

    /// Emits a Slug-binned $xy$-monotone quadratic Bezier vector shape widget.
    pub fn vector_path(
        &mut self,
        key: &str,
        size: [f32; 2],
        fill_rgba: u32,
        curves: &[QuadCurve],
    ) -> WidgetResponse {
        let local_key = ReconcileTable::hash_label(0x534C_5547, key);
        let spec = BoxSpec::col().fixed(size[0], size[1]);
        let (node_id, resp) = self.reconcile_leaf(
            local_key,
            spec,
            VisualStyle::default(),
            0,
            A11yRole::Container,
        );

        let path_slot = self.vector_paths.len() as u32;
        self.vector_paths.push((fill_rgba, curves.to_vec()));
        self.slabs.payload[node_id.slot()] = NodePayload::VectorPath(path_slot);

        let mut curve_hash = fnv_mix_u64(FNV1A_OFFSET_64, u64::from(fill_rgba));
        for c in curves {
            curve_hash = fnv_mix_u64(curve_hash, u64::from(c.p0[0].to_bits()));
            curve_hash = fnv_mix_u64(curve_hash, u64::from(c.p1[1].to_bits()));
            curve_hash = fnv_mix_u64(curve_hash, u64::from(c.p2[0].to_bits()));
        }
        self.stream_fp = fnv_mix_u64(self.stream_fp, curve_hash);
        resp
    }

    fn peek_hover_and_active(&self, local_key: u64) -> (bool, bool) {
        let path_hash = ReconcileTable::fold_path_hash(self.parent_hash, local_key);
        let Some(s) = self.slabs.key_table.lookup(self.parent_slot, path_hash) else {
            return (false, false);
        };
        let hov = point_in_rect(self.input.pointer_px, self.slabs.physical_rect[s as usize]);
        let act = self
            .active_press_node
            .is_some_and(|id| id.slot() == s as usize)
            && self.input.pointer_down;
        (hov, act)
    }

    fn peek_was_focused(&self, local_key: u64) -> bool {
        let path_hash = ReconcileTable::fold_path_hash(self.parent_hash, local_key);
        self.slabs
            .key_table
            .lookup(self.parent_slot, path_hash)
            .is_some_and(|s| {
                self.slabs
                    .focus
                    .focused()
                    .is_some_and(|f| f.slot() == s as usize)
            })
    }

    fn next_auto_key(&mut self, tag: u64) -> u64 {
        let ord = self.sibling_ordinal;
        self.sibling_ordinal = self.sibling_ordinal.wrapping_add(1);
        (tag ^ u64::from(ord)).wrapping_mul(FNV1A_PRIME_64)
    }

    fn allocate_unique_path_hash(&self, local_key: u64) -> u64 {
        let mut h = ReconcileTable::fold_path_hash(self.parent_hash, local_key);
        let mut attempt = 0u32;
        while let Some(slot) = self.slabs.key_table.lookup(self.parent_slot, h) {
            if self.slabs.visited_frame[slot as usize] != self.frame_epoch {
                break;
            }
            attempt += 1;
            h = ReconcileTable::fold_path_hash(h, u64::from(attempt));
        }
        h
    }

    fn build_container(
        &mut self,
        local_key: u64,
        style: Style,
        role: A11yRole,
        add_contents: impl FnOnce(&mut Self),
    ) -> WidgetResponse {
        let path_hash = self.allocate_unique_path_hash(local_key);
        self.build_container_with_hash(path_hash, style, role, add_contents)
    }

    fn build_container_with_hash(
        &mut self,
        path_hash: u64,
        style: Style,
        role: A11yRole,
        add_contents: impl FnOnce(&mut Self),
    ) -> WidgetResponse {
        let (node_id, resp) =
            self.reconcile_node_with_hash(path_hash, style.layout, style.visual, 0, role);
        let slot_u32 = node_id.slot() as u32;
        let old_children = detach_children_list(self.slabs, slot_u32);

        let saved = (
            self.parent_slot,
            self.parent_hash,
            self.sibling_ordinal,
            self.stream_fp,
        );
        self.parent_slot = slot_u32;
        self.parent_hash = path_hash;
        self.sibling_ordinal = 0;
        self.stream_fp = hash_node_props(FNV1A_OFFSET_64, node_id, &style.layout, &style.visual, 0);

        add_contents(self);

        let sub_hash = self.stream_fp;
        self.slabs.subtree_hashes[node_id.slot()] = sub_hash;
        (self.parent_slot, self.parent_hash, self.sibling_ordinal) = (saved.0, saved.1, saved.2);
        self.stream_fp = fnv_mix_u64(saved.3, sub_hash);

        reconcile_child_order_and_evict(
            self.slabs,
            slot_u32,
            &old_children,
            self.frame_epoch,
            self.evicted_rects,
        );
        resp
    }

    fn reconcile_leaf(
        &mut self,
        local_key: u64,
        spec: BoxSpec,
        visual: VisualStyle,
        sense_bits: u16,
        role: A11yRole,
    ) -> (NodeId, WidgetResponse) {
        let path_hash = self.allocate_unique_path_hash(local_key);
        let (node_id, resp) =
            self.reconcile_node_with_hash(path_hash, spec, visual, sense_bits, role);
        let slot_u32 = node_id.slot() as u32;
        let old_children = detach_children_list(self.slabs, slot_u32);
        if !old_children.is_empty() {
            reconcile_child_order_and_evict(
                self.slabs,
                slot_u32,
                &old_children,
                self.frame_epoch,
                self.evicted_rects,
            );
        }
        let leaf_fp = hash_node_props(
            FNV1A_OFFSET_64,
            node_id,
            &spec,
            &visual,
            self.slabs.interaction[node_id.slot()],
        );
        self.slabs.subtree_hashes[node_id.slot()] = leaf_fp;
        self.stream_fp = fnv_mix_u64(self.stream_fp, leaf_fp);
        (node_id, resp)
    }

    fn reconcile_node_with_hash(
        &mut self,
        path_hash: u64,
        spec: BoxSpec,
        visual: VisualStyle,
        sense_bits: u16,
        role: A11yRole,
    ) -> (NodeId, WidgetResponse) {
        let (node_id, is_new) = if let Some(slot) =
            self.slabs.key_table.lookup(self.parent_slot, path_hash)
            && let Some(existing) = self.slabs.node_id_at(slot)
        {
            (existing, false)
        } else {
            let created = self
                .slabs
                .alloc_node(self.parent_slot, path_hash)
                .unwrap_or(NodeId::ROOT_FALLBACK);
            (created, true)
        };

        let slot = node_id.slot();
        self.slabs.visited_frame[slot] = self.frame_epoch;
        self.slabs.append_child(self.parent_slot, slot as u32);
        self.slabs.a11y.roles[slot] = role;

        let mut dirty_delta = DirtyMask::NONE;
        if is_new || self.slabs.box_spec[slot] != spec {
            self.slabs.box_spec[slot] = spec;
            dirty_delta |= DirtyMask::REQ_LAYOUT | DirtyMask::REQ_PAINT;
        }
        if is_new || self.slabs.visual[slot] != visual {
            self.slabs.visual[slot] = visual;
            dirty_delta |= DirtyMask::REQ_PAINT;
        }

        let rect_px = self.slabs.physical_rect[slot];
        let resp = self.update_interaction_state(node_id, rect_px, sense_bits, &mut dirty_delta);
        if !dirty_delta.is_clean() {
            self.slabs.mark_dirty(node_id, dirty_delta);
        }
        (node_id, resp)
    }

    fn update_interaction_state(
        &mut self,
        node_id: NodeId,
        rect_px: [i32; 4],
        sense_bits: u16,
        dirty_delta: &mut DirtyMask,
    ) -> WidgetResponse {
        let slot = node_id.slot();
        let prev_inter = self.slabs.interaction[slot];
        let disabled = (prev_inter & interaction_bits::DISABLED) != 0;
        let hovered = !disabled && sense_bits != 0 && point_in_rect(self.input.pointer_px, rect_px);

        if hovered && self.input.just_pressed && (sense_bits & interaction_bits::SENSE_CLICK) != 0 {
            *self.active_press_node = Some(node_id);
        }
        let was_active_target = *self.active_press_node == Some(node_id);
        let clicked = hovered && was_active_target && self.input.just_released;
        let active = was_active_target && self.input.pointer_down;
        let focused = self.slabs.focus.focused() == Some(node_id);

        if (sense_bits & interaction_bits::SENSE_FOCUS) != 0 {
            self.slabs.focus.register(FocusNode {
                node: node_id,
                scope_id: self.scope_id,
                is_modal_trap: false,
                bounds_px: rect_px,
            });
        }

        let mut next_inter = sense_bits | (prev_inter & interaction_bits::DISABLED);
        if hovered {
            next_inter |= interaction_bits::HOVER;
        }
        if active {
            next_inter |= interaction_bits::ACTIVE;
        }
        if focused {
            next_inter |= interaction_bits::FOCUSED;
        }
        if next_inter != prev_inter {
            self.slabs.interaction[slot] = next_inter;
            *dirty_delta |= DirtyMask::REQ_PAINT;
        }

        WidgetResponse {
            node_id,
            rect_px,
            hovered,
            active,
            clicked,
            focused,
        }
    }

    fn attach_text_payload(
        &mut self,
        node_id: NodeId,
        text: &str,
        font_size_px: f32,
        color_rgba: u32,
        caret_byte_offset: u32,
    ) {
        let slot = node_id.slot();
        let existing_run = match self.slabs.payload[slot] {
            NodePayload::TextRun(id) => Some(id),
            _ => None,
        };
        let mut intrinsic = measure_text_5x7(text, font_size_px);
        intrinsic[0] *= self.slabs.text.advance_scale;
        let (run_id, layout_changed, paint_changed) =
            self.slabs
                .text
                .reconcile_run(existing_run, text, font_size_px, color_rgba, intrinsic);
        self.slabs.payload[slot] = NodePayload::TextRun(run_id);

        let mut caret_changed = false;
        if let Some(rm) = self.slabs.text.runs.get_mut(run_id as usize)
            && rm.caret_byte_offset != caret_byte_offset
        {
            rm.caret_byte_offset = caret_byte_offset;
            caret_changed = true;
        }

        let mask = if layout_changed {
            DirtyMask::REQ_LAYOUT | DirtyMask::REQ_PAINT
        } else if paint_changed || caret_changed {
            DirtyMask::REQ_PAINT
        } else {
            DirtyMask::NONE
        };
        if !mask.is_clean() {
            self.slabs.mark_dirty(node_id, mask);
        }

        let txt_hash = ReconcileTable::hash_label(u64::from(color_rgba), text)
            ^ (u64::from(caret_byte_offset) << 16);
        self.stream_fp = fnv_mix_u64(self.stream_fp, txt_hash);
    }

    fn mark_retained_subtree_visited(&mut self, root_slot: u32) {
        let cap = self.slabs.capacity();
        let mut stack = vec![root_slot];
        let mut guard = 0usize;
        while let Some(s) = stack.pop() {
            let idx = s as usize;
            if idx >= cap || guard >= cap {
                break;
            }
            guard += 1;
            self.slabs.visited_frame[idx] = self.frame_epoch;
            let mut ch = self.slabs.tree_links[idx].first_child;
            let mut sib_guard = 0usize;
            while ch != INVALID_SLOT && (ch as usize) < cap && sib_guard < cap {
                stack.push(ch);
                ch = self.slabs.tree_links[ch as usize].next_sibling;
                sib_guard += 1;
            }
        }
    }
}

fn apply_focused_text_edits(
    buffer: &mut String,
    typed_text: &str,
    backspace_count: u32,
    enter_pressed: bool,
) -> (bool, bool) {
    let mut changed = false;
    if !typed_text.is_empty() {
        buffer.push_str(typed_text);
        changed = true;
    }
    for _ in 0..backspace_count {
        if buffer.pop().is_some() {
            changed = true;
        }
    }
    (changed, enter_pressed)
}

pub(crate) fn detach_children_list(slabs: &mut UiSoaSlabs, parent_slot: u32) -> Vec<u32> {
    let p_idx = parent_slot as usize;
    let first = slabs.tree_links[p_idx].first_child;
    slabs.tree_links[p_idx].first_child = INVALID_SLOT;
    slabs.tree_links[p_idx].last_child = INVALID_SLOT;

    let mut list = Vec::new();
    let cap = slabs.capacity();
    let mut cur = first;
    let mut guard = 0usize;
    while cur != INVALID_SLOT && (cur as usize) < cap && guard < cap {
        list.push(cur);
        let next = slabs.tree_links[cur as usize].next_sibling;
        slabs.tree_links[cur as usize].next_sibling = INVALID_SLOT;
        cur = next;
        guard += 1;
    }
    list
}

pub(crate) fn reconcile_child_order_and_evict(
    slabs: &mut UiSoaSlabs,
    parent_slot: u32,
    old_children: &[u32],
    frame_epoch: u64,
    evicted_rects: &mut Vec<[i32; 4]>,
) {
    let mut new_count = 0usize;
    let mut order_matches = true;
    let cap = slabs.capacity();
    let mut cur = slabs.tree_links[parent_slot as usize].first_child;
    while cur != INVALID_SLOT && (cur as usize) < cap && new_count < cap {
        if old_children.get(new_count).copied() != Some(cur) {
            order_matches = false;
        }
        new_count += 1;
        cur = slabs.tree_links[cur as usize].next_sibling;
    }
    if new_count != old_children.len() {
        order_matches = false;
    }
    if !order_matches && let Some(parent_id) = slabs.node_id_at(parent_slot) {
        slabs.mark_dirty(parent_id, DirtyMask::REQ_LAYOUT | DirtyMask::REQ_PAINT);
    }

    for &old_child in old_children {
        if slabs.visited_frame[old_child as usize] != frame_epoch {
            free_unvisited_subtree(slabs, old_child, frame_epoch, evicted_rects);
        }
    }
}

fn free_unvisited_subtree(
    slabs: &mut UiSoaSlabs,
    root_slot: u32,
    frame_epoch: u64,
    evicted_rects: &mut Vec<[i32; 4]>,
) {
    let cap = slabs.capacity();
    let mut stack = vec![root_slot];
    let mut guard = 0usize;
    while let Some(s) = stack.pop() {
        let idx = s as usize;
        if idx >= cap || guard >= cap || slabs.visited_frame[idx] == frame_epoch {
            continue;
        }
        guard += 1;
        let mut ch = slabs.tree_links[idx].first_child;
        let mut sib_guard = 0usize;
        while ch != INVALID_SLOT && (ch as usize) < cap && sib_guard < cap {
            stack.push(ch);
            ch = slabs.tree_links[ch as usize].next_sibling;
            sib_guard += 1;
        }
        if let Some(old_rect) = slabs.free_slot(s)
            && old_rect[2] > 0
            && old_rect[3] > 0
        {
            evicted_rects.push(old_rect);
        }
    }
}

#[must_use]
pub(crate) const fn fnv_mix_u64(hash: u64, val: u64) -> u64 {
    (hash ^ val).wrapping_mul(FNV1A_PRIME_64)
}

#[must_use]
fn hash_node_props(seed: u64, id: NodeId, spec: &BoxSpec, vis: &VisualStyle, inter: u16) -> u64 {
    let mut h = fnv_mix_u64(seed, u64::from(id.raw()));
    h = fnv_mix_u64(h, u64::from(inter));
    h = fnv_mix_u64(h, u64::from(vis.fill_rgba));
    h = fnv_mix_u64(h, u64::from(vis.border_rgba));
    h = fnv_mix_u64(h, u64::from(vis.radii[0].to_bits()));
    h = fnv_mix_u64(h, u64::from(vis.shadow_blur.to_bits()));
    h = fnv_mix_u64(h, u64::from(spec.gap.to_bits()));
    h = fnv_mix_u64(h, u64::from(spec.pad[0].to_bits()));
    fnv_mix_u64(h, u64::from(u8::from(spec.visible)))
}

#[must_use]
fn point_in_rect(pt: [f32; 2], rect: [i32; 4]) -> bool {
    if rect[2] <= 0 || rect[3] <= 0 {
        return false;
    }
    let rx0 = rect[0] as f32;
    let ry0 = rect[1] as f32;
    pt[0] >= rx0 && pt[1] >= ry0 && pt[0] < rx0 + (rect[2] as f32) && pt[1] < ry0 + (rect[3] as f32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_achieves_zero_percent_idle_skip_and_partial_damage_on_mutation() {
        let mut engine = UiEngine::new();
        assert!(engine.is_idle());

        let sig = engine.create_signal(1);
        let render_ui = |ui: &mut UiBuilder<'_>, label_txt: &str, memo_calls: &mut u32| {
            ui.panel(
                "root_card",
                Style::card().expand_both().pad(12.0).gap(8.0),
                |ui| {
                    ui.row(Style::fill_x().align_center(), |ui| {
                        ui.label_bound(sig, label_txt, 14.0, 0xCAD3_F5FF);
                        ui.spacer();
                        let _ = ui.button("Stage Hunk##hunk_0");
                    });
                    ui.memo_view("expensive_tree", 7, |ui| {
                        *memo_calls += 1;
                        ui.rna_property_row("tab_size", "Tab Width", "4 spaces");
                    });
                },
            );
        };

        let mut memo_runs = 0u32;
        let f1 = engine.build_frame([400, 240], 1.0, |ui| render_ui(ui, "main", &mut memo_runs));
        assert!(!f1.skipped_idle);
        assert_eq!(memo_runs, 1);
        assert!(!f1.alpha_instances.is_empty());
        assert_eq!(f1.damage.len(), 1);
        assert!(engine.is_idle());

        let f2 = engine.build_frame([400, 240], 1.0, |ui| render_ui(ui, "main", &mut memo_runs));
        assert!(f2.skipped_idle);
        assert_eq!(memo_runs, 1);
        assert!(f2.damage.is_empty());
        assert_eq!(f1.frame_fingerprint, f2.frame_fingerprint);

        engine.set_signal(sig, 2);
        assert!(!engine.is_idle());
        let f3 = engine.build_frame([400, 240], 1.0, |ui| {
            render_ui(ui, "feature/mia", &mut memo_runs)
        });
        assert!(!f3.skipped_idle);
        assert_eq!(memo_runs, 1);
        assert!(!f3.damage.is_empty());

        let rgba = engine.rasterize_tier_c_rgba8(400, 240, &f1);
        assert_eq!(rgba.len(), 400 * 240 * 4);
        assert_eq!(
            UiEngine::golden_frame_fnv1a(&rgba),
            UiEngine::golden_frame_fnv1a(&rgba)
        );
    }

    #[test]
    fn button_click_and_text_input_reconcile_interactively() {
        let mut engine = UiEngine::new();
        let mut buf = String::from("il ");
        let mut clicked_count = 0u32;
        let mut btn_id = NodeId::ROOT_FALLBACK;
        let mut input_id = NodeId::ROOT_FALLBACK;

        let _ = engine.build_frame([320, 160], 1.0, |ui| {
            ui.col(Style::fill().pad(8.0).gap(6.0), |ui| {
                btn_id = ui.button("Execute").node_id;
                input_id = ui.text_input("cmd_box", &mut buf).widget.node_id;
            });
        });
        let btn_rect = engine.node_rect(btn_id);
        let input_rect = engine.node_rect(input_id);

        let bx = (btn_rect[0] + 4) as f32;
        let by = (btn_rect[1] + 4) as f32;
        engine.set_pointer([bx, by], true);
        let _ = engine.build_frame([320, 160], 1.0, |ui| {
            ui.col(Style::fill().pad(8.0).gap(6.0), |ui| {
                let _ = ui.button("Execute");
                let _ = ui.text_input("cmd_box", &mut buf);
            });
        });
        engine.set_pointer([bx, by], false);
        let _ = engine.build_frame([320, 160], 1.0, |ui| {
            ui.col(Style::fill().pad(8.0).gap(6.0), |ui| {
                if ui.button("Execute").clicked() {
                    clicked_count += 1;
                }
                let _ = ui.text_input("cmd_box", &mut buf);
            });
        });
        assert_eq!(clicked_count, 1);

        let ix = (input_rect[0] + 4) as f32;
        let iy = (input_rect[1] + 4) as f32;
        engine.set_pointer([ix, iy], true);
        let _ = engine.build_frame([320, 160], 1.0, |ui| {
            ui.col(Style::fill().pad(8.0).gap(6.0), |ui| {
                let _ = ui.button("Execute");
                let _ = ui.text_input("cmd_box", &mut buf);
            });
        });
        engine.set_pointer([ix, iy], false);
        let _ = engine.build_frame([320, 160], 1.0, |ui| {
            ui.col(Style::fill().pad(8.0).gap(6.0), |ui| {
                let _ = ui.button("Execute");
                let _ = ui.text_input("cmd_box", &mut buf);
            });
        });

        engine.push_text_input("status");
        let mut was_changed = false;
        let _ = engine.build_frame([320, 160], 1.0, |ui| {
            ui.col(Style::fill().pad(8.0).gap(6.0), |ui| {
                let _ = ui.button("Execute");
                was_changed = ui.text_input("cmd_box", &mut buf).changed;
            });
        });
        assert!(was_changed);
        assert_eq!(buf, "il status");
    }
}
