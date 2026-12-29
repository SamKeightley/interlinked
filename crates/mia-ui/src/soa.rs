//! Pre-reserved 8,192-node Structure-of-Arrays UI slabs (`UiSoaSlabs`), `SignalSlab` with
//! `O(1)` upward & relayout-boundary halting, `FocusGraphSlab`, dormant-first `A11ySlab`,
//! and open-addressed FNV-1a `ReconcileTable`.

pub use crate::soa_types::*;

/// Handle to a 64-bit reactive value cell inside [`SignalSlab`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignalId(pub u32);

#[derive(Debug, Clone, Copy)]
struct SignalCell {
    value: u64,
    epoch: u32,
    head_edge: u32,
}

#[derive(Debug, Clone, Copy)]
struct SignalEdge {
    target: NodeId,
    mask: DirtyMask,
    next_edge: u32,
}

/// Pre-reserved reactive signal slab (`4,096` 64-bit cells + `16,384` intrusive subscriber edges).
#[derive(Debug, Clone)]
pub struct SignalSlab {
    cells: Vec<SignalCell>,
    edges: Vec<SignalEdge>,
}

impl Default for SignalSlab {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalSlab {
    /// Creates a [`SignalSlab`] pre-reserving `4,096` cells and `16,384` edges.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cells: Vec::with_capacity(PRE_RESERVED_SIGNALS),
            edges: Vec::with_capacity(PRE_RESERVED_SIGNAL_EDGES),
        }
    }

    /// Allocates a new 64-bit reactive cell initialized to `initial`.
    pub fn alloc(&mut self, initial: u64) -> SignalId {
        let id = SignalId(self.cells.len() as u32);
        self.cells.push(SignalCell {
            value: initial,
            epoch: 1,
            head_edge: INVALID_SLOT,
        });
        id
    }

    /// Reads the current 64-bit value of `id`.
    #[must_use]
    pub fn get(&self, id: SignalId) -> Option<u64> {
        self.cells.get(id.0 as usize).map(|c| c.value)
    }

    /// Reads the monotonic mutation epoch of `id`.
    #[must_use]
    pub fn epoch(&self, id: SignalId) -> u32 {
        self.cells.get(id.0 as usize).map_or(0, |c| c.epoch)
    }

    /// Subscribes `target` with `mask` to mutations of `id` (idempotent on duplicate registration).
    pub fn subscribe(&mut self, id: SignalId, target: NodeId, mask: DirtyMask) -> bool {
        let Some(cell) = self.cells.get(id.0 as usize).copied() else {
            return false;
        };
        let mut edge_idx = cell.head_edge;
        while let Some(edge) = self.edges.get(edge_idx as usize) {
            if edge.target == target && edge.mask.contains(mask) {
                return true;
            }
            edge_idx = edge.next_edge;
        }
        let new_edge = self.edges.len() as u32;
        self.edges.push(SignalEdge {
            target,
            mask,
            next_edge: cell.head_edge,
        });
        if let Some(cell_mut) = self.cells.get_mut(id.0 as usize) {
            cell_mut.head_edge = new_edge;
        }
        true
    }

    /// Number of allocated signal cells.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cells.len()
    }

    /// Returns `true` when zero signal cells have been allocated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ReconcileBucket {
    occupied: bool,
    parent_slot: u32,
    path_hash: u64,
    slot: u32,
}

/// Open-addressed power-of-two FNV-1a table mapping `(parent_slot: u32, path_hash: u64) -> slot: u32`.
#[derive(Debug, Clone)]
pub struct ReconcileTable {
    buckets: Vec<ReconcileBucket>,
    mask: usize,
    len: usize,
}

impl Default for ReconcileTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ReconcileTable {
    /// Pre-reserves `16,384` buckets (`<= 0.5` load factor for `8,192` live widgets).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity_pow2(16_384)
    }

    fn with_capacity_pow2(cap: usize) -> Self {
        let size = cap.next_power_of_two().max(64);
        Self {
            buckets: vec![ReconcileBucket::default(); size],
            mask: size - 1,
            len: 0,
        }
    }

    /// Mixes a parent scope hash with a local widget key via `(parent_hash ^ FNV_PRIME) * key`.
    #[must_use]
    pub const fn fold_path_hash(parent_hash: u64, local_key: u64) -> u64 {
        let odd_key = local_key | 1;
        (parent_hash ^ FNV1A_PRIME_64).wrapping_mul(odd_key)
    }

    /// Computes an ImGui-compatible FNV-1a widget key supporting `Label##Suffix` and `Dynamic###Id`.
    #[must_use]
    pub fn hash_label(seed: u64, label: &str) -> u64 {
        let mut h = seed;
        let mut pound_run = 0u8;
        for &b in label.as_bytes() {
            if b == b'#' {
                pound_run = pound_run.saturating_add(1);
                if pound_run == 3 {
                    h = seed;
                }
            } else {
                pound_run = 0;
            }
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV1A_PRIME_64);
        }
        h
    }

    /// Strips `##Suffix` or `###StableId` metadata from a widget label for visible rendering.
    #[must_use]
    pub fn visible_label(label: &str) -> &str {
        let bytes = label.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            if bytes[i] == b'#' && bytes[i + 1] == b'#' {
                return label.get(..i).unwrap_or(label);
            }
            i += 1;
        }
        label
    }

    #[must_use]
    const fn bucket_start(&self, parent_slot: u32, path_hash: u64) -> usize {
        let mix = path_hash
            .wrapping_add((parent_slot as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
            .rotate_left(17)
            ^ path_hash;
        (mix as usize) & self.mask
    }

    /// Looks up a retained SoA slot for `(parent_slot, path_hash)` in `O(1)`.
    #[must_use]
    pub fn lookup(&self, parent_slot: u32, path_hash: u64) -> Option<u32> {
        let idx = self.find_bucket_index(parent_slot, path_hash)?;
        self.buckets.get(idx).map(|b| b.slot)
    }

    /// Inserts or updates `(parent_slot, path_hash) -> slot`.
    pub fn insert(&mut self, parent_slot: u32, path_hash: u64, slot: u32) {
        if (self.len + 1) * 2 > self.buckets.len() {
            self.grow();
        }
        let mut idx = self.bucket_start(parent_slot, path_hash);
        let mut probes = 0usize;
        while probes <= self.mask {
            if let Some(b) = self.buckets.get_mut(idx) {
                if !b.occupied {
                    *b = ReconcileBucket {
                        occupied: true,
                        parent_slot,
                        path_hash,
                        slot,
                    };
                    self.len += 1;
                    return;
                }
                if b.parent_slot == parent_slot && b.path_hash == path_hash {
                    b.slot = slot;
                    return;
                }
            }
            idx = (idx + 1) & self.mask;
            probes += 1;
        }
    }

    /// Removes `(parent_slot, path_hash)` using backward-shift deletion (zero tombstones).
    pub fn remove(&mut self, parent_slot: u32, path_hash: u64) -> bool {
        let Some(found) = self.find_bucket_index(parent_slot, path_hash) else {
            return false;
        };
        self.backward_shift_delete(found);
        self.len = self.len.saturating_sub(1);
        true
    }

    fn find_bucket_index(&self, parent_slot: u32, path_hash: u64) -> Option<usize> {
        let mut idx = self.bucket_start(parent_slot, path_hash);
        let mut probes = 0usize;
        while probes <= self.mask {
            let b = self.buckets.get(idx).copied().unwrap_or_default();
            if !b.occupied {
                return None;
            }
            if b.parent_slot == parent_slot && b.path_hash == path_hash {
                return Some(idx);
            }
            idx = (idx + 1) & self.mask;
            probes += 1;
        }
        None
    }

    fn backward_shift_delete(&mut self, empty_start: usize) {
        let mut free_idx = empty_start;
        let mut scan_idx = (free_idx + 1) & self.mask;
        let mut steps = 0usize;
        while steps <= self.mask {
            let candidate = self.buckets.get(scan_idx).copied().unwrap_or_default();
            if !candidate.occupied {
                break;
            }
            let natural = self.bucket_start(candidate.parent_slot, candidate.path_hash);
            let dist_scan = (scan_idx.wrapping_sub(natural)) & self.mask;
            let dist_free = (free_idx.wrapping_sub(natural)) & self.mask;
            if dist_free < dist_scan {
                if let Some(dst) = self.buckets.get_mut(free_idx) {
                    *dst = candidate;
                }
                free_idx = scan_idx;
            }
            scan_idx = (scan_idx + 1) & self.mask;
            steps += 1;
        }
        if let Some(cleared) = self.buckets.get_mut(free_idx) {
            *cleared = ReconcileBucket::default();
        }
    }

    fn grow(&mut self) {
        let next = Self::with_capacity_pow2(self.buckets.len().saturating_mul(2));
        let old_buckets = std::mem::replace(&mut self.buckets, next.buckets);
        self.mask = next.mask;
        self.len = 0;
        for b in old_buckets {
            if b.occupied {
                self.insert(b.parent_slot, b.path_hash, b.slot);
            }
        }
    }

    /// Clears all reconciliation bindings while retaining bucket capacity.
    pub fn clear(&mut self) {
        self.buckets.fill(ReconcileBucket::default());
        self.len = 0;
    }

    /// Number of active `(parent_slot, path_hash)` entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the table holds zero entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Focusable widget record inside [`FocusGraphSlab`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FocusNode {
    /// Target widget [`NodeId`].
    pub node: NodeId,
    /// Enclosing focus scope identifier (`0` = root window scope).
    pub scope_id: u32,
    /// Whether this scope traps Tab / Shift+Tab traversal inside `scope_id`.
    pub is_modal_trap: bool,
    /// Physical pixel rectangle `[x, y, w, h]` for 2D directional focus navigation.
    pub bounds_px: [i32; 4],
}

/// Pre-reserved focus graph supporting modal traps and per-scope remembered focus restoration.
#[derive(Debug, Clone)]
pub struct FocusGraphSlab {
    nodes: Vec<FocusNode>,
    remembered_by_scope: Vec<(u32, NodeId)>,
    active_focus: Option<NodeId>,
    modal_trap_scope: Option<u32>,
}

impl Default for FocusGraphSlab {
    fn default() -> Self {
        Self::new()
    }
}

impl FocusGraphSlab {
    /// Allocates a [`FocusGraphSlab`] pre-reserving `2,048` entries.
    #[must_use]
    pub fn new() -> Self {
        Self {
            nodes: Vec::with_capacity(PRE_RESERVED_FOCUS_NODES),
            remembered_by_scope: Vec::with_capacity(64),
            active_focus: None,
            modal_trap_scope: None,
        }
    }

    /// Clears the per-frame focusable node list while preserving `active_focus` and scope memory.
    pub fn begin_frame(&mut self) {
        self.nodes.clear();
        self.modal_trap_scope = None;
    }

    /// Registers a focusable widget during frame build.
    pub fn register(&mut self, entry: FocusNode) {
        if entry.is_modal_trap {
            self.modal_trap_scope = Some(entry.scope_id);
        }
        self.nodes.push(entry);
    }

    /// Returns the currently focused [`NodeId`].
    #[must_use]
    pub const fn focused(&self) -> Option<NodeId> {
        self.active_focus
    }

    /// Sets focus directly to `node` and records it in its scope's remembered slot.
    pub fn set_focus(&mut self, node: Option<NodeId>) {
        self.active_focus = node;
        let Some(target) = node else {
            return;
        };
        let scope = self
            .nodes
            .iter()
            .find(|n| n.node == target)
            .map_or(0, |n| n.scope_id);
        self.remember_in_scope(scope, target);
    }

    fn remember_in_scope(&mut self, scope_id: u32, node: NodeId) {
        for (s, saved) in &mut self.remembered_by_scope {
            if *s == scope_id {
                *saved = node;
                return;
            }
        }
        self.remembered_by_scope.push((scope_id, node));
    }

    /// Restores the last focused [`NodeId`] remembered in `scope_id`, if any.
    pub fn restore_scope(&mut self, scope_id: u32) -> Option<NodeId> {
        let found = self
            .remembered_by_scope
            .iter()
            .find(|(s, _)| *s == scope_id)
            .map(|(_, n)| *n);
        if found.is_some() {
            self.active_focus = found;
        }
        found
    }

    /// Advances Tab (`forward = true`) or Shift+Tab (`forward = false`), respecting modal traps.
    pub fn cycle_tab(&mut self, forward: bool) -> Option<NodeId> {
        let trap = self.modal_trap_scope;
        let mut eligible = Vec::with_capacity(self.nodes.len());
        for entry in &self.nodes {
            if trap.is_none_or(|s| entry.scope_id == s) {
                eligible.push(entry.node);
            }
        }
        if eligible.is_empty() {
            return None;
        }
        let next = match self
            .active_focus
            .and_then(|cur| eligible.iter().position(|&n| n == cur))
        {
            Some(pos) if forward => eligible[(pos + 1) % eligible.len()],
            Some(pos) => eligible[(pos + eligible.len() - 1) % eligible.len()],
            None if forward => eligible[0],
            None => eligible[eligible.len() - 1],
        };
        self.set_focus(Some(next));
        Some(next)
    }
}

/// Semantic assistive role stored in [`A11ySlab`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum A11yRole {
    /// Generic layout container.
    #[default]
    Container,
    /// Static text label.
    Label,
    /// Push button.
    Button,
    /// Editable text input box.
    TextInput,
    /// Scrollable region or virtualized list.
    ScrollRegion,
}

/// Dormant-until-queried accessibility slab (`0` per-frame overhead until activated by OS).
#[derive(Debug, Clone)]
pub struct A11ySlab {
    /// Activated only when OS screen reader queries the window (`WM_GETOBJECT` / AT-SPI2 / Cocoa).
    pub active: bool,
    /// Per-slot semantic roles (`8,192` pre-reserved).
    pub roles: Vec<A11yRole>,
    /// Incremental dirty node batch (`1,024` pre-reserved).
    pub dirty_batch: Vec<NodeId>,
}

impl Default for A11ySlab {
    fn default() -> Self {
        Self::new()
    }
}

impl A11ySlab {
    /// Pre-reserves dormant accessibility columns.
    #[must_use]
    pub fn new() -> Self {
        Self::with_roles(PRE_RESERVED_NODES)
    }

    fn with_roles(cap: usize) -> Self {
        Self {
            active: false,
            roles: vec![A11yRole::Container; cap],
            dirty_batch: Vec::with_capacity(1_024),
        }
    }
}

/// Pre-reserved `8,192`-node Structure-of-Arrays retained UI engine state (`~3.15 MiB` footprint).
#[derive(Debug, Clone)]
pub struct UiSoaSlabs {
    /// Non-zero 12-bit generation per slot (`0` = unallocated niche sentinel).
    pub generations: Vec<u16>,
    /// Split 16-bit `REQ_*` / `NEEDS_*` dirty bitmask per slot.
    pub dirty: Vec<DirtyMask>,
    /// Intrusive parent/child/sibling and `relayout_boundary` topology links.
    pub tree_links: Vec<TreeLinks>,
    /// Hover, active, focus, disabled, and interaction sense bitflags.
    pub interaction: Vec<u16>,
    /// Layout sizing, axis, padding, gap, and alignment columns.
    pub box_spec: Vec<BoxSpec>,
    /// `f64` 2D scroll offsets `[scroll_x, scroll_y]` preventing `f32` `2^24` quantization.
    pub scroll: Vec<[f64; 2]>,
    /// Unsnapped logical layout bounds `[x, y, w, h]`.
    pub logical_rect: Vec<[f32; 4]>,
    /// Independent absolute edge-snapped physical pixel bounds `[px0, py0, pw, ph]`.
    pub physical_rect: Vec<[i32; 4]>,
    /// Previous frame physical pixel bounds for incremental damage emission.
    pub prev_physical_rect: Vec<[i32; 4]>,
    /// Surface fill, border, corner radii, gradient, and `erf` drop shadow parameters.
    pub visual: Vec<VisualStyle>,
    /// Leaf payload tag (`Empty`, `TextRun`, `VectorPath`, `Image`, `CustomCanvas`).
    pub payload: Vec<NodePayload>,
    /// Retained memoization epoch per slot for `UiBuilder::memo_view` `O(1)` closure skipping.
    pub memo_epochs: Vec<u64>,
    /// Cached subtree FNV-1a fingerprint per slot for `O(1)` skipped `memo_view` hashing.
    pub subtree_hashes: Vec<u64>,
    /// Reverse `(parent_slot, path_hash)` key recorded per allocated slot for clean eviction.
    pub slot_keys: Vec<(u32, u64)>,
    /// Frame stamp (`frame_id`) marking whether each slot was visited in the current build pass.
    pub visited_frame: Vec<u64>,
    /// Reactive `SignalCell` + intrusive subscriber edge slab.
    pub signals: SignalSlab,
    /// Open-addressed FNV-1a `(parent_slot, path_hash) -> slot` reconciler.
    pub key_table: ReconcileTable,
    /// Modal-trap & scope-remembering focus graph.
    pub focus: FocusGraphSlab,
    /// Dormant-first accessibility role and delta slab.
    pub a11y: A11ySlab,
    /// Contiguous UTF-8 text run & wrapped line span slab.
    pub text: TextSlab,
    free_bitmap: Vec<u64>,
    live_count: usize,
}

impl Default for UiSoaSlabs {
    fn default() -> Self {
        Self::new()
    }
}

impl UiSoaSlabs {
    /// Pre-reserves `8,192` node slots across all SoA columns (`0` steady-state heap growth).
    #[must_use]
    pub fn new() -> Self {
        let cap = PRE_RESERVED_NODES;
        Self {
            generations: vec![0; cap],
            dirty: vec![DirtyMask::NONE; cap],
            tree_links: vec![TreeLinks::default(); cap],
            interaction: vec![0; cap],
            box_spec: vec![BoxSpec::default(); cap],
            scroll: vec![[0.0, 0.0]; cap],
            logical_rect: vec![[0.0; 4]; cap],
            physical_rect: vec![[0; 4]; cap],
            prev_physical_rect: vec![[0; 4]; cap],
            visual: vec![VisualStyle::default(); cap],
            payload: vec![NodePayload::Empty; cap],
            memo_epochs: vec![0; cap],
            subtree_hashes: vec![0; cap],
            slot_keys: vec![(INVALID_SLOT, 0); cap],
            visited_frame: vec![0; cap],
            signals: SignalSlab::new(),
            key_table: ReconcileTable::new(),
            focus: FocusGraphSlab::new(),
            a11y: A11ySlab::with_roles(cap),
            text: TextSlab::new(),
            free_bitmap: vec![0u64; cap / 64],
            live_count: 0,
        }
    }

    /// Pre-reserved slot capacity (`>= 8,192`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.generations.len()
    }

    /// Number of currently live widget nodes.
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_count
    }

    /// Validates that `id` still matches its slot's live 12-bit generation.
    #[must_use]
    pub fn is_alive(&self, id: NodeId) -> bool {
        let slot = id.slot();
        let occ = self
            .free_bitmap
            .get(slot / 64)
            .is_some_and(|w| (w & (1u64 << (slot % 64))) != 0);
        occ && self.generations.get(slot).copied() == Some(id.generation())
    }

    /// Returns the live [`NodeId`] at `slot` if currently allocated.
    #[must_use]
    pub fn node_id_at(&self, slot: u32) -> Option<NodeId> {
        let idx = slot as usize;
        let occ = self
            .free_bitmap
            .get(idx / 64)
            .is_some_and(|w| (w & (1u64 << (idx % 64))) != 0);
        if !occ {
            return None;
        }
        NodeId::new(slot, self.generations.get(idx).copied().unwrap_or(0))
    }

    /// Allocates the lowest available SoA slot, advancing its non-zero 12-bit generation.
    pub fn alloc_node(&mut self, parent_slot: u32, path_hash: u64) -> Option<NodeId> {
        let slot = self.claim_lowest_free_slot()?;
        let prev_gen = self.generations.get(slot).copied().unwrap_or(0);
        let generation = next_generation_12bit(prev_gen);
        self.reset_slot_columns(slot, generation, parent_slot, path_hash);
        self.key_table.insert(parent_slot, path_hash, slot as u32);
        self.live_count += 1;
        NodeId::new(slot as u32, generation)
    }

    fn claim_lowest_free_slot(&mut self) -> Option<usize> {
        for (word_idx, word) in self.free_bitmap.iter_mut().enumerate() {
            if *word != u64::MAX {
                let bit = (!*word).trailing_zeros() as usize;
                let slot = word_idx * 64 + bit;
                if slot <= NodeId::MAX_SLOT as usize {
                    *word |= 1u64 << bit;
                    return Some(slot);
                }
            }
        }
        self.expand_by_chunk()
    }

    fn expand_by_chunk(&mut self) -> Option<usize> {
        let base = self.generations.len();
        let new_len = (base + 1_024).min((NodeId::MAX_SLOT as usize) + 1);
        if new_len <= base {
            return None;
        }
        self.generations.resize(new_len, 0);
        self.dirty.resize(new_len, DirtyMask::NONE);
        self.tree_links.resize(new_len, TreeLinks::default());
        self.interaction.resize(new_len, 0);
        self.box_spec.resize(new_len, BoxSpec::default());
        self.scroll.resize(new_len, [0.0, 0.0]);
        self.logical_rect.resize(new_len, [0.0; 4]);
        self.physical_rect.resize(new_len, [0; 4]);
        self.prev_physical_rect.resize(new_len, [0; 4]);
        self.visual.resize(new_len, VisualStyle::default());
        self.payload.resize(new_len, NodePayload::Empty);
        self.memo_epochs.resize(new_len, 0);
        self.subtree_hashes.resize(new_len, 0);
        self.slot_keys.resize(new_len, (INVALID_SLOT, 0));
        self.visited_frame.resize(new_len, 0);
        self.a11y.roles.resize(new_len, A11yRole::Container);
        self.free_bitmap.resize(new_len.div_ceil(64), 0);
        if let Some(word) = self.free_bitmap.get_mut(base / 64) {
            *word |= 1u64 << (base % 64);
        }
        Some(base)
    }

    fn reset_slot_columns(&mut self, slot: usize, generation: u16, parent: u32, path_hash: u64) {
        let depth = if parent != INVALID_SLOT {
            self.tree_links
                .get(parent as usize)
                .map_or(0, |t| t.depth.saturating_add(1))
        } else {
            0
        };
        let boundary = if parent == INVALID_SLOT {
            slot as u32
        } else {
            0
        };
        self.generations[slot] = generation;
        self.dirty[slot] = DirtyMask::NONE;
        self.tree_links[slot] = TreeLinks {
            parent,
            first_child: INVALID_SLOT,
            last_child: INVALID_SLOT,
            next_sibling: INVALID_SLOT,
            relayout_boundary: boundary,
            depth,
        };
        self.interaction[slot] = 0;
        self.box_spec[slot] = BoxSpec::default();
        self.scroll[slot] = [0.0, 0.0];
        self.logical_rect[slot] = [0.0; 4];
        self.physical_rect[slot] = [0; 4];
        self.prev_physical_rect[slot] = [0; 4];
        self.visual[slot] = VisualStyle::default();
        self.payload[slot] = NodePayload::Empty;
        self.memo_epochs[slot] = 0;
        self.subtree_hashes[slot] = 0;
        self.slot_keys[slot] = (parent, path_hash);
    }

    /// Frees `slot` and removes its `ReconcileTable` entry, returning its last `physical_rect`.
    pub fn free_slot(&mut self, slot: u32) -> Option<[i32; 4]> {
        let idx = slot as usize;
        let word_idx = idx / 64;
        let mask = 1u64 << (idx % 64);
        let occupied = self
            .free_bitmap
            .get(word_idx)
            .is_some_and(|w| (*w & mask) != 0);
        if !occupied {
            return None;
        }
        if let Some(w) = self.free_bitmap.get_mut(word_idx) {
            *w &= !mask;
        }
        let (parent, hash) = self
            .slot_keys
            .get(idx)
            .copied()
            .unwrap_or((INVALID_SLOT, 0));
        if parent != INVALID_SLOT || hash != 0 {
            self.key_table.remove(parent, hash);
        }
        if let Some(d) = self.dirty.get_mut(idx) {
            *d = DirtyMask::NONE;
        }
        self.live_count = self.live_count.saturating_sub(1);
        self.physical_rect.get(idx).copied()
    }

    /// Appends `child_slot` to `parent_slot`'s intrusive singly-linked child list in `O(1)`.
    pub fn append_child(&mut self, parent_slot: u32, child_slot: u32) {
        let p_idx = parent_slot as usize;
        let c_idx = child_slot as usize;
        let Some(p_links) = self.tree_links.get(p_idx).copied() else {
            return;
        };
        if let Some(c_links) = self.tree_links.get_mut(c_idx) {
            c_links.parent = parent_slot;
            c_links.next_sibling = INVALID_SLOT;
            c_links.depth = p_links.depth.saturating_add(1);
        }
        if p_links.first_child == INVALID_SLOT {
            self.tree_links[p_idx].first_child = child_slot;
            self.tree_links[p_idx].last_child = child_slot;
        } else {
            let prev_last = p_links.last_child as usize;
            if let Some(sib) = self.tree_links.get_mut(prev_last) {
                sib.next_sibling = child_slot;
            }
            self.tree_links[p_idx].last_child = child_slot;
        }
    }

    /// Marks `id` with local `req_mask` and bubbles `NEEDS_*` upward in `O(1)` amortized time.
    pub fn mark_dirty(&mut self, id: NodeId, req_mask: DirtyMask) -> usize {
        if req_mask.is_clean() || !self.is_alive(id) {
            return 0;
        }
        let slot = id.slot();
        let cur_dirty = self.dirty[slot];
        let updated = cur_dirty | req_mask;
        if updated == cur_dirty {
            return 0;
        }
        self.dirty[slot] = updated;
        if self.a11y.active && req_mask.contains(DirtyMask::REQ_A11Y) {
            self.a11y.dirty_batch.push(id);
        }

        let mut bubble = req_mask.to_ancestor_needs();
        let self_links = self.tree_links[slot];
        if bubble.contains(DirtyMask::NEEDS_LAYOUT)
            && self_links.relayout_boundary == slot as u32
            && self_links.parent != INVALID_SLOT
        {
            bubble = (bubble & !DirtyMask::NEEDS_LAYOUT) | DirtyMask::NEEDS_BOUNDARY_LAYOUT;
        }
        1 + self.bubble_dirty_ancestors(self_links.parent, bubble)
    }

    fn bubble_dirty_ancestors(&mut self, mut anc: u32, mut bubble: DirtyMask) -> usize {
        let mut touched = 0usize;
        let mut guard = 0usize;
        let limit = self.generations.len();
        while anc != INVALID_SLOT && (anc as usize) < limit && guard < limit {
            let anc_idx = anc as usize;
            let anc_dirty = self.dirty[anc_idx];
            if anc_dirty.contains(bubble) {
                break;
            }
            self.dirty[anc_idx] = anc_dirty | bubble;
            touched += 1;
            let anc_links = self.tree_links[anc_idx];
            if bubble.contains(DirtyMask::NEEDS_LAYOUT)
                && anc_links.relayout_boundary == anc
                && anc_links.parent != INVALID_SLOT
            {
                bubble = (bubble & !DirtyMask::NEEDS_LAYOUT) | DirtyMask::NEEDS_BOUNDARY_LAYOUT;
            }
            anc = anc_links.parent;
            guard += 1;
        }
        touched
    }

    /// Updates reactive `signal` to `new_value`; marks subscribed nodes dirty when changed.
    pub fn set_signal(&mut self, signal: SignalId, new_value: u64) -> usize {
        let Some(cell) = self.signals.cells.get_mut(signal.0 as usize) else {
            return 0;
        };
        if cell.value == new_value {
            return 0;
        }
        cell.value = new_value;
        cell.epoch = cell.epoch.wrapping_add(1).max(1);
        let mut edge_idx = cell.head_edge;

        let mut total_touched = 0usize;
        let edge_limit = self.signals.edges.len();
        let mut steps = 0usize;
        while edge_idx != INVALID_SLOT && (edge_idx as usize) < edge_limit && steps < edge_limit {
            let Some(edge) = self.signals.edges.get(edge_idx as usize).copied() else {
                break;
            };
            total_touched += self.mark_dirty(edge.target, edge.mask);
            edge_idx = edge.next_edge;
            steps += 1;
        }
        total_touched
    }

    /// Clears all dirty flags across allocated slots at frame completion.
    pub fn clear_all_dirty(&mut self) {
        self.dirty.fill(DirtyMask::NONE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_id_packs_20bit_slot_and_12bit_wrapping_generation() {
        assert!(NodeId::new(0, 0).is_none());
        assert!(NodeId::new(NodeId::MAX_SLOT + 1, 1).is_none());
        assert!(NodeId::new(0, NodeId::MAX_GENERATION + 1).is_none());

        let first = NodeId::new(0, 1).unwrap();
        assert_eq!(first.slot(), 0);
        assert_eq!(first.generation(), 1);

        let high = NodeId::new(NodeId::MAX_SLOT, NodeId::MAX_GENERATION).unwrap();
        assert_eq!(high.slot(), 1_048_575);
        assert_eq!(high.generation(), 4_095);

        assert_eq!(next_generation_12bit(0), 1);
        assert_eq!(next_generation_12bit(1), 2);
        assert_eq!(next_generation_12bit(4_094), 4_095);
        assert_eq!(next_generation_12bit(4_095), 1);
    }

    #[test]
    fn pre_reserved_slabs_recycle_lowest_slot_with_generation_bump() {
        let mut slabs = UiSoaSlabs::new();
        assert_eq!(slabs.capacity(), PRE_RESERVED_NODES);

        let n0 = slabs.alloc_node(INVALID_SLOT, 101).unwrap();
        let n1 = slabs.alloc_node(0, 202).unwrap();
        assert_eq!(n0.slot(), 0);
        assert_eq!(n0.generation(), 1);
        assert_eq!(n1.slot(), 1);

        slabs.free_slot(0);
        assert!(!slabs.is_alive(n0));
        assert_eq!(slabs.key_table.lookup(INVALID_SLOT, 101), None);

        let n0_reused = slabs.alloc_node(INVALID_SLOT, 303).unwrap();
        assert_eq!(n0_reused.slot(), 0);
        assert_eq!(n0_reused.generation(), 2);
        assert!(slabs.is_alive(n0_reused));
        assert!(!slabs.is_alive(n0));
    }

    #[test]
    fn signal_bubbling_short_circuits_in_o1_and_halts_at_relayout_boundary() {
        let mut slabs = UiSoaSlabs::new();
        let root = slabs.alloc_node(INVALID_SLOT, 1).unwrap();
        let boundary = slabs.alloc_node(root.slot() as u32, 2).unwrap();
        let mid = slabs.alloc_node(boundary.slot() as u32, 3).unwrap();
        let leaf_a = slabs.alloc_node(mid.slot() as u32, 4).unwrap();
        let leaf_b = slabs.alloc_node(mid.slot() as u32, 5).unwrap();

        slabs.append_child(root.slot() as u32, boundary.slot() as u32);
        slabs.append_child(boundary.slot() as u32, mid.slot() as u32);
        slabs.append_child(mid.slot() as u32, leaf_a.slot() as u32);
        slabs.append_child(mid.slot() as u32, leaf_b.slot() as u32);

        slabs.tree_links[boundary.slot()].relayout_boundary = boundary.slot() as u32;
        slabs.tree_links[mid.slot()].relayout_boundary = boundary.slot() as u32;
        slabs.tree_links[leaf_a.slot()].relayout_boundary = boundary.slot() as u32;
        slabs.tree_links[leaf_b.slot()].relayout_boundary = boundary.slot() as u32;

        let touched_a = slabs.mark_dirty(leaf_a, DirtyMask::REQ_PAINT);
        assert_eq!(touched_a, 4);
        let touched_b = slabs.mark_dirty(leaf_b, DirtyMask::REQ_PAINT);
        assert_eq!(touched_b, 1);

        slabs.clear_all_dirty();

        let sig = slabs.signals.alloc(10);
        assert!(slabs.signals.subscribe(sig, leaf_a, DirtyMask::REQ_LAYOUT));
        assert_eq!(slabs.set_signal(sig, 10), 0);

        let layout_touched = slabs.set_signal(sig, 42);
        assert_eq!(layout_touched, 4);
        assert!(slabs.dirty[mid.slot()].contains(DirtyMask::NEEDS_LAYOUT));
        assert!(slabs.dirty[boundary.slot()].contains(DirtyMask::NEEDS_LAYOUT));
        assert!(!slabs.dirty[root.slot()].contains(DirtyMask::NEEDS_LAYOUT));
        assert!(slabs.dirty[root.slot()].contains(DirtyMask::NEEDS_BOUNDARY_LAYOUT));
    }

    #[test]
    fn reconcile_table_supports_label_hashing_and_tombstone_free_deletion() {
        let mut table = ReconcileTable::new();
        for i in 0..512u32 {
            let h = ReconcileTable::fold_path_hash(FNV1A_OFFSET_64, u64::from(i) * 17);
            table.insert(0, h, i);
        }
        assert_eq!(table.len(), 512);

        for i in (0..512u32).step_by(2) {
            let h = ReconcileTable::fold_path_hash(FNV1A_OFFSET_64, u64::from(i) * 17);
            assert!(table.remove(0, h));
        }
        assert_eq!(table.len(), 256);

        let h1 = ReconcileTable::hash_label(FNV1A_OFFSET_64, "FPS: 120###fps_counter");
        let h2 = ReconcileTable::hash_label(FNV1A_OFFSET_64, "FPS: 240###fps_counter");
        assert_eq!(h1, h2);
        assert_eq!(
            ReconcileTable::visible_label("Stage Hunk##row_7"),
            "Stage Hunk"
        );
    }

    #[test]
    fn focus_graph_enforces_modal_trap_and_remembers_scope() {
        let mut focus = FocusGraphSlab::new();
        let n1 = NodeId::new(1, 1).unwrap();
        let n2 = NodeId::new(2, 1).unwrap();
        let modal_a = NodeId::new(3, 1).unwrap();
        let modal_b = NodeId::new(4, 1).unwrap();

        focus.begin_frame();
        focus.register(FocusNode {
            node: n1,
            scope_id: 1,
            is_modal_trap: false,
            bounds_px: [0; 4],
        });
        focus.register(FocusNode {
            node: n2,
            scope_id: 1,
            is_modal_trap: false,
            bounds_px: [0; 4],
        });
        focus.set_focus(Some(n2));
        assert_eq!(focus.focused(), Some(n2));

        focus.register(FocusNode {
            node: modal_a,
            scope_id: 99,
            is_modal_trap: true,
            bounds_px: [0; 4],
        });
        focus.register(FocusNode {
            node: modal_b,
            scope_id: 99,
            is_modal_trap: true,
            bounds_px: [0; 4],
        });
        assert_eq!(focus.cycle_tab(true), Some(modal_a));
        assert_eq!(focus.cycle_tab(true), Some(modal_b));
        assert_eq!(focus.restore_scope(1), Some(n2));
    }
}
