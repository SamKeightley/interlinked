//! Core `mia-ui` types, generational `NodeId`, split 16-bit `DirtyMask`, layout & visual specs,
//! RGBA8 premultiplied helpers, and retained `TextSlab` arena.

use std::num::NonZeroU32;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not};

/// Pre-reserved desktop widget node capacity (`~3.15 MiB` across all hot/warm SoA columns).
pub const PRE_RESERVED_NODES: usize = 8_192;

/// Pre-reserved `SignalCell` count inside [`crate::soa::SignalSlab`].
pub const PRE_RESERVED_SIGNALS: usize = 4_096;

/// Pre-reserved intrusive subscriber edge capacity inside [`crate::soa::SignalSlab`].
pub const PRE_RESERVED_SIGNAL_EDGES: usize = 16_384;

/// Pre-reserved focusable widget capacity inside [`crate::soa::FocusGraphSlab`].
pub const PRE_RESERVED_FOCUS_NODES: usize = 2_048;

/// Sentinel slot value indicating no parent, child, or sibling link.
pub const INVALID_SLOT: u32 = u32::MAX;

/// Default maximum logical extent for unconstrained layout axes.
pub const MAX_LOGICAL_EXTENT: f32 = 1_000_000.0;

/// FNV-1a 64-bit offset basis for deterministic widget path reconciliation.
pub const FNV1A_OFFSET_64: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime multiplier.
pub const FNV1A_PRIME_64: u64 = 0x0000_0100_0000_01b3;

const NODE_SLOT_MASK: u32 = 0x000F_FFFF;
const NODE_GEN_SHIFT: u32 = 20;
const NODE_MAX_GEN: u16 = 0x0FFF;

/// 32-bit generational widget node handle:
/// - Bits `[19:0]`: 20-bit slot index (`0..=1_048_575`).
/// - Bits `[31:20]`: 12-bit non-zero generation (`1..=4095`, wrapping `4095 -> 1`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId(NonZeroU32);

impl NodeId {
    /// Maximum addressable 20-bit slot index (`1_048_575`).
    pub const MAX_SLOT: u32 = NODE_SLOT_MASK;

    /// Maximum 12-bit generation counter (`4_095`) before wrapping to `1`.
    pub const MAX_GENERATION: u16 = NODE_MAX_GEN;

    /// Infallible compile-time constant fallback `NodeId` (`slot = 0, generation = 1`).
    pub const ROOT_FALLBACK: Self =
        Self(NonZeroU32::MIN.saturating_add((1u32 << NODE_GEN_SHIFT) - 1));

    /// Packs a 20-bit `slot` and 12-bit non-zero `generation` into a [`NodeId`].
    #[must_use]
    pub const fn new(slot: u32, generation: u16) -> Option<Self> {
        if slot > NODE_SLOT_MASK || generation == 0 || generation > NODE_MAX_GEN {
            return None;
        }
        let raw = ((generation as u32) << NODE_GEN_SHIFT) | slot;
        match NonZeroU32::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Extracts the 20-bit SoA slot index (`0..=1_048_575`).
    #[must_use]
    pub const fn slot(self) -> usize {
        (self.0.get() & NODE_SLOT_MASK) as usize
    }

    /// Extracts the 12-bit non-zero generation (`1..=4095`).
    #[must_use]
    pub const fn generation(self) -> u16 {
        ((self.0.get() >> NODE_GEN_SHIFT) & (NODE_MAX_GEN as u32)) as u16
    }

    /// Returns the packed non-zero 32-bit integer representation.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0.get()
    }
}

/// Advances a 12-bit generation counter, wrapping `4095 -> 1` (never `0`).
#[must_use]
pub const fn next_generation_12bit(current: u16) -> u16 {
    let masked = current & NODE_MAX_GEN;
    if masked == 0 || masked >= NODE_MAX_GEN {
        1
    } else {
        masked + 1
    }
}

/// Split 16-bit dirty bitmask:
/// - Bits `[0..5]`: local `REQ_*` node invalidation reasons.
/// - Bits `[8..13]`: bubbled `NEEDS_*` subtree summary flags.
/// - Bit `[14]`: `NEEDS_BOUNDARY_LAYOUT` (halted layout invalidation inside a relayout boundary).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct DirtyMask(pub u16);

impl DirtyMask {
    /// Clean state with zero local or subtree dirty bits set.
    pub const NONE: Self = Self(0);
    /// Local style mutation (`1`).
    pub const REQ_STYLE: Self = Self(1 << 0);
    /// Local box layout mutation (`2`).
    pub const REQ_LAYOUT: Self = Self(1 << 1);
    /// Local scroll/composition transform mutation (`4`).
    pub const REQ_COMPOSE: Self = Self(1 << 2);
    /// Local visual paint mutation (`8`).
    pub const REQ_PAINT: Self = Self(1 << 3);
    /// Local accessibility tree mutation (`16`).
    pub const REQ_A11Y: Self = Self(1 << 4);
    /// Local active animation tick (`32`).
    pub const REQ_ANIM: Self = Self(1 << 5);

    /// Subtree contains at least one `REQ_STYLE` descendant (`256`).
    pub const NEEDS_STYLE: Self = Self(1 << 8);
    /// Subtree contains at least one `REQ_LAYOUT` descendant (`512`).
    pub const NEEDS_LAYOUT: Self = Self(1 << 9);
    /// Subtree contains at least one `REQ_COMPOSE` descendant (`1024`).
    pub const NEEDS_COMPOSE: Self = Self(1 << 10);
    /// Subtree contains at least one `REQ_PAINT` descendant (`2048`).
    pub const NEEDS_PAINT: Self = Self(1 << 11);
    /// Subtree contains at least one `REQ_A11Y` descendant (`4096`).
    pub const NEEDS_A11Y: Self = Self(1 << 12);
    /// Subtree contains at least one `REQ_ANIM` descendant (`8192`).
    pub const NEEDS_ANIM: Self = Self(1 << 13);
    /// Subtree contains a dirty relayout boundary whose exterior size is invariant (`16384`).
    pub const NEEDS_BOUNDARY_LAYOUT: Self = Self(1 << 14);

    /// Returns `true` when zero local or subtree dirty bits are set (`0.0%` idle condition).
    #[must_use]
    pub const fn is_clean(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` when all bits in `other` are present in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` when any bit in `other` is present in `self`.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Projects local `REQ_*` bits `[0..5]` onto ancestor `NEEDS_*` bits `[8..13]`.
    #[must_use]
    pub const fn to_ancestor_needs(self) -> Self {
        Self(((self.0 & 0x003F) << 8) | (self.0 & 0x7F00))
    }
}

impl BitOr for DirtyMask {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for DirtyMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for DirtyMask {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for DirtyMask {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Not for DirtyMask {
    type Output = Self;
    fn not(self) -> Self::Output {
        Self(!self.0)
    }
}

/// Container child placement axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Axis {
    /// Left-to-right main axis, top-to-bottom cross axis.
    Horizontal,
    /// Top-to-bottom main axis, left-to-right cross axis.
    #[default]
    Vertical,
    /// Overlaid Z-stacked children inside the parent's content box.
    Stack,
    /// Uniform `cols`-column wrapped grid (`cols >= 1`).
    Grid(u16),
}

/// Per-axis widget sizing rule for the 6-pass layout solver.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Sizing {
    /// Exact logical pixel extent.
    Fixed(f32),
    /// Shrink-wraps intrinsic text or child extents.
    #[default]
    Fit,
    /// Expands via Clay iterative water-filling with proportional weight (`>= 1.0` default).
    Grow(f32),
    /// Fraction `[0.0, 1.0]` of parent inner available extent.
    Percent(f32),
}

/// Main-axis or cross-axis child alignment inside a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Align {
    /// Leading edge (`left` or `top`).
    #[default]
    Start,
    /// Centered inside remaining slack.
    Center,
    /// Trailing edge (`right` or `bottom`).
    End,
}

/// Intrusive tree & relayout-boundary pointers for one SoA slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeLinks {
    /// Parent slot index, or [`INVALID_SLOT`] for roots.
    pub parent: u32,
    /// First child slot index, or [`INVALID_SLOT`].
    pub first_child: u32,
    /// Last child slot index for `O(1)` tail append, or [`INVALID_SLOT`].
    pub last_child: u32,
    /// Next sibling slot index, or [`INVALID_SLOT`].
    pub next_sibling: u32,
    /// Nearest enclosing Flutter 4-condition relayout boundary slot.
    pub relayout_boundary: u32,
    /// Tree depth (`0` at root).
    pub depth: u16,
}

impl Default for TreeLinks {
    fn default() -> Self {
        Self {
            parent: INVALID_SLOT,
            first_child: INVALID_SLOT,
            last_child: INVALID_SLOT,
            next_sibling: INVALID_SLOT,
            relayout_boundary: 0,
            depth: 0,
        }
    }
}

/// Bitmask constants stored in `UiSoaSlabs::interaction`.
pub mod interaction_bits {
    /// Pointer is hovering inside node physical bounds.
    pub const HOVER: u16 = 1 << 0;
    /// Primary pointer button is pressed on this node.
    pub const ACTIVE: u16 = 1 << 1;
    /// Node holds keyboard / IME focus.
    pub const FOCUSED: u16 = 1 << 2;
    /// Node rejects pointer and keyboard activation.
    pub const DISABLED: u16 = 1 << 3;
    /// Node responds to click interactions.
    pub const SENSE_CLICK: u16 = 1 << 4;
    /// Node responds to drag interactions.
    pub const SENSE_DRAG: u16 = 1 << 5;
    /// Node participates in Tab focus traversal.
    pub const SENSE_FOCUS: u16 = 1 << 6;
}

/// Layout box specification column stored in `UiSoaSlabs::box_spec`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BoxSpec {
    /// Child layout direction.
    pub axis: Axis,
    /// Horizontal sizing policy.
    pub width: Sizing,
    /// Vertical sizing policy.
    pub height: Sizing,
    /// Minimum `[width, height]` logical pixel floor.
    pub min_size: [f32; 2],
    /// Maximum `[width, height]` logical pixel ceiling.
    pub max_size: [f32; 2],
    /// Inner padding `[left, top, right, bottom]` in logical pixels.
    pub pad: [f32; 4],
    /// Inter-child gap in logical pixels.
    pub gap: f32,
    /// Main-axis child alignment.
    pub main_align: Align,
    /// Cross-axis child alignment.
    pub cross_align: Align,
    /// Whether horizontal overflow is clipped rather than shrunk.
    pub clip_x: bool,
    /// Whether vertical overflow is clipped rather than shrunk.
    pub clip_y: bool,
    /// Whether this node and its subtree participate in layout and paint.
    pub visible: bool,
}

impl Default for BoxSpec {
    fn default() -> Self {
        Self {
            axis: Axis::Vertical,
            width: Sizing::Fit,
            height: Sizing::Fit,
            min_size: [0.0, 0.0],
            max_size: [MAX_LOGICAL_EXTENT, MAX_LOGICAL_EXTENT],
            pad: [0.0; 4],
            gap: 0.0,
            main_align: Align::Start,
            cross_align: Align::Start,
            clip_x: false,
            clip_y: false,
            visible: true,
        }
    }
}

impl BoxSpec {
    /// Horizontal row container defaulting to `Fit` extents.
    #[must_use]
    pub fn row() -> Self {
        Self {
            axis: Axis::Horizontal,
            ..Self::default()
        }
    }

    /// Vertical column container defaulting to `Fit` extents.
    #[must_use]
    pub fn col() -> Self {
        Self::default()
    }

    /// Overlaid Z-stack container.
    #[must_use]
    pub fn stack() -> Self {
        Self {
            axis: Axis::Stack,
            ..Self::default()
        }
    }

    /// Uniform `cols`-column grid container.
    #[must_use]
    pub fn grid(cols: u16) -> Self {
        Self {
            axis: Axis::Grid(cols.max(1)),
            ..Self::default()
        }
    }

    /// Sets horizontal sizing rule.
    #[must_use]
    pub const fn with_width(mut self, width: Sizing) -> Self {
        self.width = width;
        self
    }

    /// Sets vertical sizing rule.
    #[must_use]
    pub const fn with_height(mut self, height: Sizing) -> Self {
        self.height = height;
        self
    }

    /// Sets fixed `[w, h]` logical dimensions.
    #[must_use]
    pub const fn fixed(mut self, w: f32, h: f32) -> Self {
        self.width = Sizing::Fixed(w);
        self.height = Sizing::Fixed(h);
        self
    }

    /// Grows along the horizontal axis with weight `1.0`.
    #[must_use]
    pub const fn fill_x(mut self) -> Self {
        self.width = Sizing::Grow(1.0);
        self
    }

    /// Grows along the vertical axis with weight `1.0`.
    #[must_use]
    pub const fn fill_y(mut self) -> Self {
        self.height = Sizing::Grow(1.0);
        self
    }

    /// Grows along both axes with weight `1.0`.
    #[must_use]
    pub const fn fill(self) -> Self {
        self.fill_x().fill_y()
    }

    /// Sets uniform inner padding on all four edges.
    #[must_use]
    pub const fn pad_all(mut self, p: f32) -> Self {
        let v = if p > 0.0 { p } else { 0.0 };
        self.pad = [v, v, v, v];
        self
    }

    /// Sets symmetric `[horiz, vert]` inner padding.
    #[must_use]
    pub const fn pad_xy(mut self, px: f32, py: f32) -> Self {
        let h = if px > 0.0 { px } else { 0.0 };
        let v = if py > 0.0 { py } else { 0.0 };
        self.pad = [h, v, h, v];
        self
    }

    /// Sets inter-child spacing gap in logical pixels.
    #[must_use]
    pub const fn gap(mut self, gap: f32) -> Self {
        self.gap = if gap > 0.0 { gap } else { 0.0 };
        self
    }

    /// Centers children on the cross axis.
    #[must_use]
    pub const fn align_center(mut self) -> Self {
        self.cross_align = Align::Center;
        self
    }

    /// Enables analytic clipping along horizontal and/or vertical axes.
    #[must_use]
    pub const fn clipped(mut self, clip_x: bool, clip_y: bool) -> Self {
        self.clip_x = clip_x;
        self.clip_y = clip_y;
        self
    }
}

/// Packs straight RGBA8 channels into canonical `0xRRGGBBAA` (`u32::from_be_bytes`).
#[must_use]
pub const fn pack_rgba8(r: u8, g: u8, b: u8, a: u8) -> u32 {
    u32::from_be_bytes([r, g, b, a])
}

/// Unpacks a `0xRRGGBBAA` color into `[r, g, b, a]`.
#[must_use]
pub const fn unpack_rgba8(rgba: u32) -> [u8; 4] {
    rgba.to_be_bytes()
}

/// Converts straight-alpha `0xRRGGBBAA` into premultiplied `0xRRGGBBAA`.
#[must_use]
pub const fn premultiply_rgba8(rgba: u32) -> u32 {
    let [r, g, b, a] = unpack_rgba8(rgba);
    if a == 255 {
        return rgba;
    }
    if a == 0 {
        return 0;
    }
    let aa = a as u32;
    let pr = ((r as u32 * aa + 127) / 255) as u8;
    let pg = ((g as u32 * aa + 127) / 255) as u8;
    let pb = ((b as u32 * aa + 127) / 255) as u8;
    pack_rgba8(pr, pg, pb, a)
}

/// Retained visual paint properties column stored in `UiSoaSlabs::visual`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VisualStyle {
    /// Primary surface fill (`0xRRGGBBAA`).
    pub fill_rgba: u32,
    /// Concentric border stroke (`0xRRGGBBAA`).
    pub border_rgba: u32,
    /// Optional linear gradient end stop (`0xRRGGBBAA`).
    pub gradient_end_rgba: u32,
    /// Normalized `[x0, y0, x1, y1]` gradient endpoints inside node bounds when active.
    pub gradient_rel: Option<[f32; 4]>,
    /// Independent corner radii `[top_left, top_right, bottom_right, bottom_left]` in logical px.
    pub radii: [f32; 4],
    /// Border widths `[left, top, right, bottom]` in logical px.
    pub borders: [f32; 4],
    /// Analytic `erf` Gaussian drop shadow color (`0xRRGGBBAA`).
    pub shadow_rgba: u32,
    /// Drop shadow Gaussian blur radius in logical px (`0.0` = none).
    pub shadow_blur: f32,
    /// Drop shadow spread expansion in logical px.
    pub shadow_spread: f32,
    /// Drop shadow logical offset `[dx, dy]`.
    pub shadow_offset: [f32; 2],
    /// Node opacity multiplier in `[0.0, 1.0]`.
    pub opacity: f32,
}

impl Default for VisualStyle {
    fn default() -> Self {
        Self {
            fill_rgba: 0,
            border_rgba: 0,
            gradient_end_rgba: 0,
            gradient_rel: None,
            radii: [0.0; 4],
            borders: [0.0; 4],
            shadow_rgba: 0,
            shadow_blur: 0.0,
            shadow_spread: 0.0,
            shadow_offset: [0.0, 0.0],
            opacity: 1.0,
        }
    }
}

impl VisualStyle {
    /// Solid-filled rectangle style.
    #[must_use]
    pub fn solid(fill_rgba: u32) -> Self {
        Self {
            fill_rgba,
            ..Self::default()
        }
    }

    /// Standard Blender/Forge dark rounded card style.
    #[must_use]
    pub fn card() -> Self {
        Self {
            fill_rgba: 0x2427_3AFF,
            border_rgba: 0x363A_4FFF,
            radii: [6.0; 4],
            borders: [1.0; 4],
            ..Self::default()
        }
    }

    /// Sets uniform corner radius on all four corners.
    #[must_use]
    pub const fn radius(mut self, r: f32) -> Self {
        let v = if r > 0.0 { r } else { 0.0 };
        self.radii = [v, v, v, v];
        self
    }

    /// Sets uniform concentric border width and stroke color.
    #[must_use]
    pub const fn border(mut self, width: f32, rgba: u32) -> Self {
        let w = if width > 0.0 { width } else { 0.0 };
        self.borders = [w, w, w, w];
        self.border_rgba = rgba;
        self
    }

    /// Configures an analytic `erf` Gaussian drop shadow.
    #[must_use]
    pub const fn shadow(mut self, blur: f32, spread: f32, rgba: u32) -> Self {
        self.shadow_blur = if blur > 0.0 { blur } else { 0.0 };
        self.shadow_spread = spread;
        self.shadow_rgba = rgba;
        self
    }

    /// Configures a two-stop linear gradient across normalized `[x0, y0, x1, y1]`.
    #[must_use]
    pub const fn linear_gradient(mut self, start_rgba: u32, end_rgba: u32, rel: [f32; 4]) -> Self {
        self.fill_rgba = start_rgba;
        self.gradient_end_rgba = end_rgba;
        self.gradient_rel = Some(rel);
        self
    }
}

/// Combined layout + visual style builder accepted by [`crate::UiBuilder`] containers.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Style {
    /// Box layout parameters.
    pub layout: BoxSpec,
    /// Surface paint parameters.
    pub visual: VisualStyle,
}

impl Style {
    /// Creates an elevated dark rounded card style.
    #[must_use]
    pub fn card() -> Self {
        Self {
            layout: BoxSpec::col(),
            visual: VisualStyle::card(),
        }
    }

    /// Horizontal row style filling available width.
    #[must_use]
    pub fn fill_x() -> Self {
        Self {
            layout: BoxSpec::row().fill_x(),
            visual: VisualStyle::default(),
        }
    }

    /// Vertical column style filling available height.
    #[must_use]
    pub fn fill_y() -> Self {
        Self {
            layout: BoxSpec::col().fill_y(),
            visual: VisualStyle::default(),
        }
    }

    /// Expands on both axes (`Style::fill()`).
    #[must_use]
    pub fn fill() -> Self {
        Self {
            layout: BoxSpec::col().fill(),
            visual: VisualStyle::default(),
        }
    }

    /// Expands an existing [`Style`] on both axes.
    #[must_use]
    pub const fn expand_both(mut self) -> Self {
        self.layout = self.layout.fill();
        self
    }

    /// Sets fixed `[w, h]` logical dimensions.
    #[must_use]
    pub const fn fixed(mut self, w: f32, h: f32) -> Self {
        self.layout = self.layout.fixed(w, h);
        self
    }

    /// Sets uniform inner padding on all four edges.
    #[must_use]
    pub const fn pad(mut self, p: f32) -> Self {
        self.layout = self.layout.pad_all(p);
        self
    }

    /// Sets inter-child logical gap.
    #[must_use]
    pub const fn gap(mut self, g: f32) -> Self {
        self.layout = self.layout.gap(g);
        self
    }

    /// Centers children on the cross axis.
    #[must_use]
    pub const fn align_center(mut self) -> Self {
        self.layout = self.layout.align_center();
        self
    }

    /// Sets primary fill RGBA8 (`0xRRGGBBAA`).
    #[must_use]
    pub const fn bg(mut self, rgba: u32) -> Self {
        self.visual.fill_rgba = rgba;
        self
    }

    /// Sets uniform corner radius.
    #[must_use]
    pub const fn radius(mut self, r: f32) -> Self {
        self.visual = self.visual.radius(r);
        self
    }

    /// Sets uniform border width and RGBA8 stroke.
    #[must_use]
    pub const fn border(mut self, width: f32, rgba: u32) -> Self {
        self.visual = self.visual.border(width, rgba);
        self
    }

    /// Sets analytic drop shadow blur, spread, and RGBA8 color.
    #[must_use]
    pub const fn shadow(mut self, blur: f32, spread: f32, rgba: u32) -> Self {
        self.visual = self.visual.shadow(blur, spread, rgba);
        self
    }
}

impl From<BoxSpec> for Style {
    fn from(layout: BoxSpec) -> Self {
        Self {
            layout,
            visual: VisualStyle::default(),
        }
    }
}

impl From<VisualStyle> for Style {
    fn from(visual: VisualStyle) -> Self {
        Self {
            layout: BoxSpec::default(),
            visual,
        }
    }
}

impl From<(BoxSpec, VisualStyle)> for Style {
    fn from((layout, visual): (BoxSpec, VisualStyle)) -> Self {
        Self { layout, visual }
    }
}

/// Discriminated leaf payload reference stored in `UiSoaSlabs::payload`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NodePayload {
    /// Pure container or quad without auxiliary leaf data.
    #[default]
    Empty,
    /// Index into `TextSlab::runs`.
    TextRun(u32),
    /// Index into engine `SlugPath` registry.
    VectorPath(u32),
    /// Bindless texture slot (`u16`).
    Image(u16),
    /// External custom canvas viewport pass ID.
    CustomCanvas(u32),
}

/// One soft-wrapped line span inside [`TextSlab`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WrappedLineSpan {
    /// UTF-8 byte offset relative to `RetainedTextRun::byte_offset`.
    pub rel_start: u32,
    /// UTF-8 byte length of this wrapped line.
    pub byte_len: u32,
    /// Measured logical pixel width of this line.
    pub width_px: f32,
}

/// Retained UTF-8 text run descriptor stored in [`TextSlab`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetainedTextRun {
    /// Start offset in `TextSlab::utf8_arena`.
    pub byte_offset: u32,
    /// Total UTF-8 byte length.
    pub byte_len: u32,
    /// Reserved capacity in `TextSlab::utf8_arena` for zero-alloc in-place updates.
    pub byte_cap: u32,
    /// Font size in logical pixels.
    pub font_size_px: f32,
    /// Text fill color (`0xRRGGBBAA`).
    pub color_rgba: u32,
    /// Unwrapped intrinsic single-line max width.
    pub intrinsic_w: f32,
    /// Unwrapped intrinsic height.
    pub intrinsic_h: f32,
    /// Start index in `TextSlab::wrapped_lines`.
    pub first_wrapped_line: u32,
    /// Number of wrapped lines produced during `PassFitY`.
    pub wrapped_line_count: u32,
    /// Caret byte offset when this run belongs to a focused text input (`u32::MAX` if none).
    pub caret_byte_offset: u32,
}

/// Contiguous arena for retained UTF-8 strings and wrapped line spans (`~384 KiB` pre-reserved).
#[derive(Debug, Clone)]
pub struct TextSlab {
    /// Contiguous UTF-8 byte storage.
    pub utf8_arena: Vec<u8>,
    /// Per-run metadata descriptors.
    pub runs: Vec<RetainedTextRun>,
    /// Wrapped line slices generated during layout `PassFitY`.
    pub wrapped_lines: Vec<WrappedLineSpan>,
    /// Exact per-ASCII-character (`0x20..=0x7E`) horizontal advance in ems (`advance / font_size_px`)
    /// when a [`crate::TtfFont`] is installed (`None` uses built-in `5x7` fallback metrics).
    pub ascii_advance_em: Option<Box<[f32; 95]>>,
}

impl Default for TextSlab {
    fn default() -> Self {
        Self::new()
    }
}

impl TextSlab {
    /// Allocates a pre-reserved [`TextSlab`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            utf8_arena: Vec::with_capacity(128 * 1024),
            runs: Vec::with_capacity(2_048),
            wrapped_lines: Vec::with_capacity(4_096),
            ascii_advance_em: None,
        }
    }

    /// Exact logical horizontal advance for `utf8_byte` at `font_size_px` using installed TrueType
    /// `hmtx` metrics when present, or the `5x7` fallback table otherwise.
    #[must_use]
    pub fn byte_advance(&self, utf8_byte: u8, font_size_px: f32) -> f32 {
        if font_size_px <= 0.0 {
            return 0.0;
        }
        let Some(ref table) = self.ascii_advance_em else {
            return crate::font_atlas::glyph_advance_5x7(utf8_byte, font_size_px);
        };
        if utf8_byte == b'\t' {
            return 4.0 * table[0] * font_size_px;
        }
        if utf8_byte < 32 || (utf8_byte & 0xC0) == 0x80 {
            return 0.0;
        }
        if (32..=126).contains(&utf8_byte) {
            table[usize::from(utf8_byte - 32)] * font_size_px
        } else {
            table[usize::from(b'M' - 32)] * font_size_px
        }
    }

    /// Measures unwrapped `[width, height]` of `text` using active TrueType or `5x7` metrics.
    #[must_use]
    pub fn measure_text(&self, text: &str, font_size_px: f32) -> [f32; 2] {
        let line_h = crate::font_atlas::line_height_5x7(font_size_px);
        if text.is_empty() {
            return [0.0, line_h];
        }
        let mut cur_w = 0.0f32;
        let mut max_w = 0.0f32;
        let mut lines = 1u32;
        for b in text.bytes() {
            if b == b'\n' {
                max_w = max_w.max(cur_w);
                cur_w = 0.0;
                lines += 1;
            } else if b != b'\r' {
                cur_w += self.byte_advance(b, font_size_px);
            }
        }
        max_w = max_w.max(cur_w);
        [max_w, (lines as f32) * line_h]
    }

    /// Resets transient wrapped line spans before a layout solve while keeping retained text runs.
    pub fn clear_wrapped_lines(&mut self) {
        self.wrapped_lines.clear();
    }

    /// Appends a UTF-8 text run and records its unwrapped intrinsic dimensions.
    pub fn push_run(
        &mut self,
        text: &str,
        font_size_px: f32,
        color_rgba: u32,
        intrinsic_w: f32,
        intrinsic_h: f32,
    ) -> u32 {
        let byte_offset = self.utf8_arena.len() as u32;
        self.utf8_arena.extend_from_slice(text.as_bytes());
        let len = text.len() as u32;
        let run_idx = self.runs.len() as u32;
        self.runs.push(RetainedTextRun {
            byte_offset,
            byte_len: len,
            byte_cap: len,
            font_size_px,
            color_rgba,
            intrinsic_w,
            intrinsic_h,
            first_wrapped_line: INVALID_SLOT,
            wrapped_line_count: 0,
            caret_byte_offset: u32::MAX,
        });
        run_idx
    }

    /// Reconciles an existing `run_id` in place (`(run_id, layout_changed, paint_changed)`).
    pub fn reconcile_run(
        &mut self,
        existing: Option<u32>,
        text: &str,
        font_size_px: f32,
        color_rgba: u32,
        intrinsic: [f32; 2],
    ) -> (u32, bool, bool) {
        let Some(run_id) = existing else {
            let id = self.push_run(text, font_size_px, color_rgba, intrinsic[0], intrinsic[1]);
            return (id, true, true);
        };
        let same_bytes = self.run_bytes(run_id) == text.as_bytes();
        let Some(prev) = self.runs.get(run_id as usize).copied() else {
            let id = self.push_run(text, font_size_px, color_rgba, intrinsic[0], intrinsic[1]);
            return (id, true, true);
        };
        let same_size = (prev.font_size_px - font_size_px).abs() < 1e-4;
        let same_col = prev.color_rgba == color_rgba;
        if same_bytes && same_size && same_col {
            return (run_id, false, false);
        }

        let new_len = text.len() as u32;
        let new_off = if new_len <= prev.byte_cap {
            let s = prev.byte_offset as usize;
            if let Some(dst) = self.utf8_arena.get_mut(s..s + (new_len as usize)) {
                dst.copy_from_slice(text.as_bytes());
            }
            prev.byte_offset
        } else {
            let off = self.utf8_arena.len() as u32;
            self.utf8_arena.extend_from_slice(text.as_bytes());
            off
        };
        if let Some(rm) = self.runs.get_mut(run_id as usize) {
            rm.byte_offset = new_off;
            rm.byte_len = new_len;
            rm.byte_cap = rm.byte_cap.max(new_len);
            rm.font_size_px = font_size_px;
            rm.color_rgba = color_rgba;
            rm.intrinsic_w = intrinsic[0];
            rm.intrinsic_h = intrinsic[1];
        }
        let layout_changed = !same_bytes || !same_size;
        (run_id, layout_changed, layout_changed || !same_col)
    }

    /// Borrows the raw UTF-8 bytes of `run_id`.
    #[must_use]
    pub fn run_bytes(&self, run_id: u32) -> &[u8] {
        let Some(run) = self.runs.get(run_id as usize) else {
            return &[];
        };
        let start = run.byte_offset as usize;
        let end = start.saturating_add(run.byte_len as usize);
        self.utf8_arena.get(start..end).unwrap_or(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_mask_constants_and_rgba_premultiplication_are_exact() {
        assert_eq!(DirtyMask::REQ_STYLE.0, 1);
        assert_eq!(DirtyMask::REQ_LAYOUT.0, 2);
        assert_eq!(DirtyMask::REQ_COMPOSE.0, 4);
        assert_eq!(DirtyMask::REQ_PAINT.0, 8);
        assert_eq!(DirtyMask::REQ_A11Y.0, 16);
        assert!(DirtyMask::NONE.is_clean());

        let m = DirtyMask::REQ_LAYOUT | DirtyMask::REQ_PAINT;
        assert!(!m.is_clean());
        let bubbled = m.to_ancestor_needs();
        assert!(bubbled.contains(DirtyMask::NEEDS_LAYOUT));
        assert!(bubbled.contains(DirtyMask::NEEDS_PAINT));

        assert_eq!(NodeId::ROOT_FALLBACK.slot(), 0);
        assert_eq!(NodeId::ROOT_FALLBACK.generation(), 1);

        let pm = premultiply_rgba8(pack_rgba8(200, 100, 50, 128));
        assert_eq!(unpack_rgba8(pm), [100, 50, 25, 128]);
    }

    #[test]
    fn text_slab_reconciles_identical_and_mutated_runs_in_place() {
        let mut slab = TextSlab::new();
        let (id, l1, p1) = slab.reconcile_run(None, "hello", 14.0, 0xFFFF_FFFF, [30.0, 18.0]);
        assert!(l1 && p1);
        let (id2, l2, p2) = slab.reconcile_run(Some(id), "hello", 14.0, 0xFFFF_FFFF, [30.0, 18.0]);
        assert_eq!(id, id2);
        assert!(!l2 && !p2);

        let (_, l3, p3) = slab.reconcile_run(Some(id), "hi", 14.0, 0xFFFF_FFFF, [12.0, 18.0]);
        assert!(l3 && p3);
        assert_eq!(slab.run_bytes(id), b"hi");
    }
}
