//! Clean-room Qt `QAbstractItemModel` and zero-copy composable `ProxyModel` pipeline.

use std::cmp::Ordering;
use std::ops::{BitAnd, BitOr, BitOrAssign};

use drongo_cas::ObjectId;

/// Stable 64-bit row identifier surviving proxy filtering and sorting.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ModelRowId(pub u64);

/// 64-bit bitmask selecting which roles to fetch into a [`RoleSink`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RoleMask(pub u64);

impl RoleMask {
    pub const EMPTY: Self = Self(0);
    pub const DISPLAY: Self = Self(1 << 0);
    pub const DECORATION: Self = Self(1 << 1);
    pub const EDIT: Self = Self(1 << 2);
    pub const TOOLTIP: Self = Self(1 << 3);
    pub const STATUS_TIP: Self = Self(1 << 4);
    pub const SORT_KEY: Self = Self(1 << 5);
    pub const USER_0: Self = Self(1 << 32);
    pub const ALL: Self = Self(u64::MAX);

    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOr for RoleMask {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for RoleMask {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for RoleMask {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

/// Typed cell value written into a [`RoleSink`] for a given role bit.
#[derive(Debug, Clone, PartialEq)]
pub enum RoleValue {
    Empty,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Object(ObjectId),
}

impl RoleValue {
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_int(&self) -> Option<i64> {
        match *self {
            Self::Int(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_float(&self) -> Option<f64> {
        match *self {
            Self::Float(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_object(&self) -> Option<ObjectId> {
        match *self {
            Self::Object(id) => Some(id),
            _ => None,
        }
    }
}

/// Reusable scratch buffer populated by [`ItemModel::fetch_roles`] to avoid per-row allocations.
#[derive(Debug, Clone, Default)]
pub struct RoleSink {
    entries: Vec<(u64, RoleValue)>,
}

impl RoleSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Inserts or replaces the value stored for `role` (single-bit mask).
    pub fn set(&mut self, role: RoleMask, value: RoleValue) {
        if let Some((_, existing)) = self.entries.iter_mut().find(|(r, _)| *r == role.0) {
            *existing = value;
        } else {
            self.entries.push((role.0, value));
        }
    }

    #[must_use]
    pub fn get(&self, role: RoleMask) -> Option<&RoleValue> {
        self.entries
            .iter()
            .find_map(|(r, v)| (*r == role.0).then_some(v))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn entries(&self) -> &[(u64, RoleValue)] {
        &self.entries
    }
}

/// Granular change notification emitted by an [`ItemModel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelDelta {
    RowsInserted {
        start: usize,
        count: usize,
    },
    RowsRemoved {
        start: usize,
        count: usize,
    },
    DataChanged {
        start: usize,
        count: usize,
        roles: RoleMask,
    },
    LayoutChanged,
    Reset,
}

/// Composable tabular item model supporting lazy incremental paging and zero-copy proxies.
pub trait ItemModel {
    fn row_count(&self) -> usize;
    fn column_count(&self) -> usize;
    fn row_key(&self, row: usize) -> Option<ModelRowId>;
    fn fetch_roles(&self, row: usize, column: usize, mask: RoleMask, sink: &mut RoleSink);

    fn can_fetch_more(&self) -> bool {
        false
    }

    fn fetch_more(&mut self) -> usize {
        0
    }
}

type RoleFetcher<T> = Box<dyn Fn(&T, usize, RoleMask, &mut RoleSink)>;

/// In-memory `Vec`-backed [`ItemModel`] with optional incremental page loading.
pub struct VecItemModel<T> {
    items: Vec<(ModelRowId, T)>,
    columns: usize,
    visible_limit: Option<usize>,
    page_size: usize,
    next_id: u64,
    fetcher: RoleFetcher<T>,
}

impl<T> VecItemModel<T> {
    #[must_use]
    pub fn new(
        columns: usize,
        fetcher: impl Fn(&T, usize, RoleMask, &mut RoleSink) + 'static,
    ) -> Self {
        Self {
            items: Vec::new(),
            columns: columns.max(1),
            visible_limit: None,
            page_size: 0,
            next_id: 1,
            fetcher: Box::new(fetcher),
        }
    }

    /// Enables incremental paging (`can_fetch_more` / `fetch_more`) with `page_size` rows per page.
    #[must_use]
    pub fn with_page_size(mut self, page_size: usize) -> Self {
        let size = page_size.max(1);
        self.page_size = size;
        self.visible_limit = Some(size);
        self
    }

    pub fn push(&mut self, item: T) -> ModelRowId {
        let id = ModelRowId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.items.push((id, item));
        id
    }

    pub fn remove(&mut self, row: usize) -> Option<(ModelRowId, T)> {
        if row < self.items.len() {
            Some(self.items.remove(row))
        } else {
            None
        }
    }

    #[must_use]
    pub fn get(&self, row: usize) -> Option<&T> {
        if row < self.row_count() {
            self.items.get(row).map(|(_, item)| item)
        } else {
            None
        }
    }

    #[must_use]
    pub fn total_len(&self) -> usize {
        self.items.len()
    }

    pub fn clear(&mut self) {
        self.items.clear();
        if self.page_size > 0 {
            self.visible_limit = Some(self.page_size);
        }
    }
}

impl<T> ItemModel for VecItemModel<T> {
    fn row_count(&self) -> usize {
        match self.visible_limit {
            Some(limit) => limit.min(self.items.len()),
            None => self.items.len(),
        }
    }

    fn column_count(&self) -> usize {
        self.columns
    }

    fn row_key(&self, row: usize) -> Option<ModelRowId> {
        if row < self.row_count() {
            self.items.get(row).map(|(id, _)| *id)
        } else {
            None
        }
    }

    fn fetch_roles(&self, row: usize, column: usize, mask: RoleMask, sink: &mut RoleSink) {
        if row < self.row_count()
            && column < self.columns
            && let Some((_, item)) = self.items.get(row)
        {
            (self.fetcher)(item, column, mask, sink);
        }
    }

    fn can_fetch_more(&self) -> bool {
        self.visible_limit
            .is_some_and(|limit| limit < self.items.len())
    }

    fn fetch_more(&mut self) -> usize {
        let Some(limit) = self.visible_limit else {
            return 0;
        };
        let before = limit.min(self.items.len());
        let next_limit = limit.saturating_add(self.page_size);
        self.visible_limit = Some(next_limit);
        let after = next_limit.min(self.items.len());
        after.saturating_sub(before)
    }
}

/// Zero-copy filtering proxy mapping visible rows to accepted source row indices.
pub struct FilterProxy<M, F> {
    source: M,
    predicate: F,
    row_map: Vec<usize>,
}

impl<M: ItemModel, F: Fn(&M, usize) -> bool> FilterProxy<M, F> {
    #[must_use]
    pub fn new(source: M, predicate: F) -> Self {
        let mut proxy = Self {
            source,
            predicate,
            row_map: Vec::new(),
        };
        proxy.invalidate();
        proxy
    }

    pub fn invalidate(&mut self) {
        self.row_map.clear();
        let count = self.source.row_count();
        for row in 0..count {
            if (self.predicate)(&self.source, row) {
                self.row_map.push(row);
            }
        }
    }

    #[must_use]
    pub const fn source(&self) -> &M {
        &self.source
    }

    pub fn source_mut(&mut self) -> &mut M {
        &mut self.source
    }

    #[must_use]
    pub fn map_to_source(&self, proxy_row: usize) -> Option<usize> {
        self.row_map.get(proxy_row).copied()
    }

    #[must_use]
    pub fn map_from_source(&self, source_row: usize) -> Option<usize> {
        self.row_map.binary_search(&source_row).ok()
    }
}

impl<M: ItemModel, F: Fn(&M, usize) -> bool> ItemModel for FilterProxy<M, F> {
    fn row_count(&self) -> usize {
        self.row_map.len()
    }

    fn column_count(&self) -> usize {
        self.source.column_count()
    }

    fn row_key(&self, row: usize) -> Option<ModelRowId> {
        let src = self.map_to_source(row)?;
        self.source.row_key(src)
    }

    fn fetch_roles(&self, row: usize, column: usize, mask: RoleMask, sink: &mut RoleSink) {
        if let Some(src) = self.map_to_source(row) {
            self.source.fetch_roles(src, column, mask, sink);
        }
    }

    fn can_fetch_more(&self) -> bool {
        self.source.can_fetch_more()
    }

    fn fetch_more(&mut self) -> usize {
        let before = self.row_map.len();
        if self.source.fetch_more() > 0 {
            self.invalidate();
        }
        self.row_map.len().saturating_sub(before)
    }
}

/// Zero-copy stable sorting proxy reordering source rows by an arbitrary comparator.
pub struct SortProxy<M, C> {
    source: M,
    comparator: C,
    row_map: Vec<usize>,
}

impl<M: ItemModel, C: Fn(&M, usize, usize) -> Ordering> SortProxy<M, C> {
    #[must_use]
    pub fn new(source: M, comparator: C) -> Self {
        let mut proxy = Self {
            source,
            comparator,
            row_map: Vec::new(),
        };
        proxy.invalidate();
        proxy
    }

    pub fn invalidate(&mut self) {
        let count = self.source.row_count();
        self.row_map.clear();
        self.row_map.extend(0..count);
        let source = &self.source;
        let cmp = &self.comparator;
        self.row_map.sort_by(|&a, &b| cmp(source, a, b));
    }

    #[must_use]
    pub const fn source(&self) -> &M {
        &self.source
    }

    pub fn source_mut(&mut self) -> &mut M {
        &mut self.source
    }

    #[must_use]
    pub fn map_to_source(&self, proxy_row: usize) -> Option<usize> {
        self.row_map.get(proxy_row).copied()
    }

    #[must_use]
    pub fn map_from_source(&self, source_row: usize) -> Option<usize> {
        self.row_map.iter().position(|&r| r == source_row)
    }
}

impl<M: ItemModel, C: Fn(&M, usize, usize) -> Ordering> ItemModel for SortProxy<M, C> {
    fn row_count(&self) -> usize {
        self.row_map.len()
    }

    fn column_count(&self) -> usize {
        self.source.column_count()
    }

    fn row_key(&self, row: usize) -> Option<ModelRowId> {
        let src = self.map_to_source(row)?;
        self.source.row_key(src)
    }

    fn fetch_roles(&self, row: usize, column: usize, mask: RoleMask, sink: &mut RoleSink) {
        if let Some(src) = self.map_to_source(row) {
            self.source.fetch_roles(src, column, mask, sink);
        }
    }

    fn can_fetch_more(&self) -> bool {
        self.source.can_fetch_more()
    }

    fn fetch_more(&mut self) -> usize {
        let before = self.row_map.len();
        if self.source.fetch_more() > 0 {
            self.invalidate();
        }
        self.row_map.len().saturating_sub(before)
    }
}

/// 1:1 identity proxy that augments or overrides fetched roles without copying source rows.
pub struct IdentityDecoratorProxy<M, D> {
    source: M,
    decorator: D,
}

impl<M: ItemModel, D: Fn(&M, usize, usize, RoleMask, &mut RoleSink)> IdentityDecoratorProxy<M, D> {
    #[must_use]
    pub const fn new(source: M, decorator: D) -> Self {
        Self { source, decorator }
    }

    #[must_use]
    pub const fn source(&self) -> &M {
        &self.source
    }

    pub fn source_mut(&mut self) -> &mut M {
        &mut self.source
    }
}

impl<M: ItemModel, D: Fn(&M, usize, usize, RoleMask, &mut RoleSink)> ItemModel
    for IdentityDecoratorProxy<M, D>
{
    fn row_count(&self) -> usize {
        self.source.row_count()
    }

    fn column_count(&self) -> usize {
        self.source.column_count()
    }

    fn row_key(&self, row: usize) -> Option<ModelRowId> {
        self.source.row_key(row)
    }

    fn fetch_roles(&self, row: usize, column: usize, mask: RoleMask, sink: &mut RoleSink) {
        self.source.fetch_roles(row, column, mask, sink);
        if row < self.source.row_count() && column < self.source.column_count() {
            (self.decorator)(&self.source, row, column, mask, sink);
        }
    }

    fn can_fetch_more(&self) -> bool {
        self.source.can_fetch_more()
    }

    fn fetch_more(&mut self) -> usize {
        self.source.fetch_more()
    }
}
