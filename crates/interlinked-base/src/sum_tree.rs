//! Persistent Copy-on-Write (`Arc`-backed) counted B+ `SumTree<T>` (`B = 6`, fanout `6..=12`).
//!
//! Stores `child_summaries` contiguously inline inside internal nodes so root-to-leaf dimensional
//! seeks scan cache-resident summaries without dereferencing skipped child `Arc` pointers.

use std::fmt;
use std::iter::FromIterator;
use std::sync::Arc;

/// B+ tree base parameter (`B = 6`). Non-root nodes maintain `TREE_BASE..=MAX_CHILDREN` entries.
pub const TREE_BASE: usize = 6;

/// Maximum fanout (`2 * B = 12`) per internal or leaf node.
pub const MAX_CHILDREN: usize = TREE_BASE * 2;

/// Associative monoid summary aggregated bottom-up across a [`SumTree`].
pub trait Summary: Clone + Default {
    /// Folds `other` onto the right of `self` (`self = self (+) other`).
    fn add_summary(&mut self, other: &Self);
}

/// Element stored in the leaves of a [`SumTree`].
pub trait TreeItem: Clone {
    /// Associative monoid summary type for this item.
    type Summary: Summary;

    /// Computes this item's monoid summary.
    fn summary(&self) -> Self::Summary;
}

/// Homomorphic ordered projection dimension extracted from a [`Summary`].
pub trait Dimension<'a, S: Summary>: Clone + Default + Ord {
    /// Projects `summary` onto this dimension.
    fn from_summary(summary: &'a S) -> Self;

    /// Accumulates `other` onto `self`.
    fn add_assign(&mut self, other: &Self);
}

/// Boundary tie-breaking direction during [`SumTree`] coordinate seeks and splits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SeekBias {
    /// Stops at the earliest boundary where cumulative dimension `>= target`.
    #[default]
    Left,
    /// Advances past zero-width and equal boundaries while cumulative dimension `<= target`.
    Right,
}

#[inline]
fn should_advance<D: Ord>(candidate_end: &D, target: &D, bias: SeekBias) -> bool {
    match bias {
        SeekBias::Left => candidate_end < target,
        SeekBias::Right => candidate_end <= target,
    }
}

/// Result returned by [`SumTree::seek`].
#[derive(Debug, Clone)]
pub struct SeekResult<'a, T: TreeItem, D> {
    /// Cumulative `T::Summary` of all items strictly preceding `index`.
    pub prefix_summary: T::Summary,
    /// Projected dimension of `prefix_summary`.
    pub prefix_dim: D,
    /// Leaf item at `index`, or `None` when positioned at end-of-tree.
    pub item: Option<&'a T>,
    /// 0-based leaf item index (`0..=tree.len()`).
    pub index: usize,
}

#[derive(Clone)]
enum Node<T: TreeItem> {
    Leaf {
        summary: T::Summary,
        item_summaries: Vec<T::Summary>,
        items: Vec<T>,
    },
    Internal {
        height: u8,
        count: usize,
        summary: T::Summary,
        child_summaries: Vec<T::Summary>,
        children: Vec<Arc<Self>>,
    },
}

impl<T: TreeItem> Node<T> {
    fn empty_leaf() -> Arc<Self> {
        Arc::new(Self::Leaf {
            summary: T::Summary::default(),
            item_summaries: Vec::new(),
            items: Vec::new(),
        })
    }

    fn leaf_from_items(items: Vec<T>) -> Arc<Self> {
        let mut summary = T::Summary::default();
        let mut item_summaries = Vec::with_capacity(items.len());
        for item in &items {
            let s = item.summary();
            summary.add_summary(&s);
            item_summaries.push(s);
        }
        Arc::new(Self::Leaf {
            summary,
            item_summaries,
            items,
        })
    }

    fn internal_from_children(children: Vec<Arc<Self>>) -> Arc<Self> {
        let child_h = children.first().map_or(0, |c| c.height());
        let height = child_h.saturating_add(1);
        let mut count = 0usize;
        let mut summary = T::Summary::default();
        let mut child_summaries = Vec::with_capacity(children.len());
        for child in &children {
            count += child.len();
            let cs = child.summary().clone();
            summary.add_summary(&cs);
            child_summaries.push(cs);
        }
        Arc::new(Self::Internal {
            height,
            count,
            summary,
            child_summaries,
            children,
        })
    }

    #[inline]
    fn height(&self) -> u8 {
        match self {
            Self::Leaf { .. } => 0,
            Self::Internal { height, .. } => *height,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Leaf { items, .. } => items.len(),
            Self::Internal { count, .. } => *count,
        }
    }

    #[inline]
    fn summary(&self) -> &T::Summary {
        match self {
            Self::Leaf { summary, .. } | Self::Internal { summary, .. } => summary,
        }
    }
}

/// Persistent Copy-on-Write counted B+ tree (`B = 6`, fanout `6..=12`).
pub struct SumTree<T: TreeItem> {
    root: Arc<Node<T>>,
}

impl<T: TreeItem> Clone for SumTree<T> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            root: Arc::clone(&self.root),
        }
    }
}

impl<T: TreeItem> Default for SumTree<T> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<T: TreeItem + fmt::Debug> fmt::Debug for SumTree<T>
where
    T::Summary: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SumTree")
            .field("len", &self.len())
            .field("height", &self.height())
            .field("summary", self.summary())
            .finish()
    }
}

impl<T: TreeItem + PartialEq> PartialEq for SumTree<T> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl<T: TreeItem + Eq> Eq for SumTree<T> {}

impl<T: TreeItem> SumTree<T> {
    /// Creates an empty `SumTree`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            root: Node::empty_leaf(),
        }
    }

    /// Creates a singleton `SumTree` containing `item`.
    #[must_use]
    pub fn from_item(item: T) -> Self {
        Self {
            root: Node::leaf_from_items(vec![item]),
        }
    }

    /// Total number of leaf items stored in the tree (`O(1)`).
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.root.len()
    }

    /// Returns `true` when the tree contains zero leaf items (`O(1)`).
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Current B+ tree height (`0` for a single leaf).
    #[inline]
    #[must_use]
    pub fn height(&self) -> u8 {
        self.root.height()
    }

    /// Aggregated monoid summary across the entire tree (`O(1)`).
    #[inline]
    #[must_use]
    pub fn summary(&self) -> &T::Summary {
        self.root.summary()
    }

    /// Appends `item` to the right end of the tree in `O(log N)` using CoW path copying.
    pub fn push(&mut self, item: T) {
        let item_sum = item.summary();
        if let Some(split_sibling) = push_into_node(&mut self.root, item, item_sum) {
            let left = Arc::clone(&self.root);
            self.root = Node::internal_from_children(vec![left, split_sibling]);
        }
    }

    /// Concatenates `other` onto the right of `self` in `O(|h1 - h2| + B)`, preserving `6..=12` fanout.
    pub fn append(&mut self, other: Self) {
        if other.is_empty() {
            return;
        }
        if self.is_empty() {
            *self = other;
            return;
        }
        let left = Arc::clone(&self.root);
        let merged = join_nodes(left, other.root);
        self.root = collapse_roots(merged);
    }

    /// Returns a reference to the first leaf item in `O(log N)`.
    #[must_use]
    pub fn first(&self) -> Option<&T> {
        let mut cur = &*self.root;
        loop {
            match cur {
                Node::Leaf { items, .. } => return items.first(),
                Node::Internal { children, .. } => cur = children.first()?,
            }
        }
    }

    /// Returns a reference to the last leaf item in `O(log N)`.
    #[must_use]
    pub fn last(&self) -> Option<&T> {
        let mut cur = &*self.root;
        loop {
            match cur {
                Node::Leaf { items, .. } => return items.last(),
                Node::Internal { children, .. } => cur = children.last()?,
            }
        }
    }

    /// Looks up the leaf item at 0-based `index` in `O(log N)` via subtree counts.
    #[must_use]
    pub fn get(&self, mut index: usize) -> Option<&T> {
        if index >= self.len() {
            return None;
        }
        let mut cur = &*self.root;
        loop {
            match cur {
                Node::Leaf { items, .. } => return items.get(index),
                Node::Internal { children, .. } => {
                    let mut chosen = None;
                    for child in children {
                        let c_len = child.len();
                        if index < c_len {
                            chosen = Some(&**child);
                            break;
                        }
                        index -= c_len;
                    }
                    cur = chosen?;
                }
            }
        }
    }

    /// Returns an iterator over all leaf items from left to right.
    #[must_use]
    pub fn iter(&self) -> SumTreeIter<'_, T> {
        SumTreeIter::new(&self.root, self.len())
    }

    /// Creates a navigable [`Cursor`] over this tree.
    #[must_use]
    pub fn cursor(&self) -> Cursor<'_, T> {
        Cursor::new(self)
    }

    /// Creates a subtree-pruning [`FilterCursor`] that skips internal nodes failing `predicate`.
    #[must_use]
    pub fn filter_cursor<P>(&self, predicate: P) -> FilterCursor<'_, T, P>
    where
        P: Fn(&T::Summary) -> bool,
    {
        FilterCursor::new(self, predicate)
    }

    /// Single-descent root-to-leaf coordinate search along projection dimension `D`.
    #[must_use]
    pub fn seek<D>(&self, target: &D, bias: SeekBias) -> SeekResult<'_, T, D>
    where
        D: for<'s> Dimension<'s, T::Summary>,
    {
        let mut prefix_summary = T::Summary::default();
        let mut prefix_dim = D::default();
        let mut index = 0usize;
        let mut cur = &*self.root;

        while let Node::Internal {
            children,
            child_summaries,
            ..
        } = cur
        {
            let pos = descend_internal_slot(
                children,
                child_summaries,
                target,
                bias,
                &mut prefix_summary,
                &mut prefix_dim,
                &mut index,
            );
            let Some(next_child) = children.get(pos) else {
                return SeekResult {
                    prefix_summary,
                    prefix_dim,
                    item: None,
                    index,
                };
            };
            cur = next_child;
        }

        let Node::Leaf {
            items,
            item_summaries,
            ..
        } = cur
        else {
            return SeekResult {
                prefix_summary,
                prefix_dim,
                item: None,
                index,
            };
        };

        for (i, item_sum) in item_summaries.iter().enumerate() {
            let mut end_dim = prefix_dim.clone();
            end_dim.add_assign(&D::from_summary(item_sum));
            if !should_advance(&end_dim, target, bias) {
                return SeekResult {
                    prefix_summary,
                    prefix_dim,
                    item: items.get(i),
                    index: index + i,
                };
            }
            prefix_summary.add_summary(item_sum);
            prefix_dim = end_dim;
        }

        SeekResult {
            prefix_summary,
            prefix_dim,
            item: None,
            index: index + items.len(),
        }
    }

    /// Splits the tree at `target` in `O(log N)` into `(left_tree, straddling_item, right_tree, left_summary)`.
    #[must_use]
    pub fn split_at<D>(&self, target: &D, bias: SeekBias) -> (Self, Option<T>, Self, T::Summary)
    where
        D: for<'s> Dimension<'s, T::Summary>,
    {
        if self.is_empty() {
            return (Self::new(), None, Self::new(), T::Summary::default());
        }
        let mut prefix_dim = D::default();
        let (left, mid, right) = split_node_at(&self.root, target, bias, &mut prefix_dim);
        let left_sum = left.summary().clone();
        (left, mid, right, left_sum)
    }

    /// Splits the tree by 0-based leaf item index into `(left_items[..index], right_items[index..])`.
    #[must_use]
    pub fn split_at_index(&self, index: usize) -> (Self, Self) {
        if index == 0 {
            return (Self::new(), self.clone());
        }
        if index >= self.len() {
            return (self.clone(), Self::new());
        }
        split_node_by_index(&self.root, index)
    }
}

fn descend_internal_slot<T: TreeItem, D>(
    children: &[Arc<Node<T>>],
    child_summaries: &[T::Summary],
    target: &D,
    bias: SeekBias,
    prefix_summary: &mut T::Summary,
    prefix_dim: &mut D,
    index: &mut usize,
) -> usize
where
    D: for<'s> Dimension<'s, T::Summary>,
{
    for (i, child_sum) in child_summaries.iter().enumerate() {
        let mut end_dim = prefix_dim.clone();
        end_dim.add_assign(&D::from_summary(child_sum));
        if !should_advance(&end_dim, target, bias) {
            return i;
        }
        prefix_summary.add_summary(child_sum);
        *prefix_dim = end_dim;
        if let Some(ch) = children.get(i) {
            *index += ch.len();
        }
    }
    child_summaries.len()
}

fn push_into_node<T: TreeItem>(
    node: &mut Arc<Node<T>>,
    item: T,
    item_sum: T::Summary,
) -> Option<Arc<Node<T>>> {
    match Arc::make_mut(node) {
        Node::Leaf {
            summary,
            item_summaries,
            items,
        } => {
            summary.add_summary(&item_sum);
            item_summaries.push(item_sum);
            items.push(item);
            if items.len() <= MAX_CHILDREN {
                return None;
            }
            let mid = items.len() / 2;
            let right_items = items.split_off(mid);
            let right_sums = item_summaries.split_off(mid);
            *summary = fold_summaries(item_summaries);
            let right_total = fold_summaries(&right_sums);
            Some(Arc::new(Node::Leaf {
                summary: right_total,
                item_summaries: right_sums,
                items: right_items,
            }))
        }
        Node::Internal {
            height,
            count,
            summary,
            child_summaries,
            children,
        } => {
            let last_idx = children.len().saturating_sub(1);
            let split_child = push_into_node(&mut children[last_idx], item, item_sum);
            child_summaries[last_idx] = children[last_idx].summary().clone();
            if let Some(new_child) = split_child {
                child_summaries.push(new_child.summary().clone());
                children.push(new_child);
            }
            *count = children.iter().map(|c| c.len()).sum();
            *summary = fold_summaries(child_summaries);
            if children.len() <= MAX_CHILDREN {
                return None;
            }
            let mid = children.len() / 2;
            let right_children = children.split_off(mid);
            let right_sums = child_summaries.split_off(mid);
            *count = children.iter().map(|c| c.len()).sum();
            *summary = fold_summaries(child_summaries);
            let right_count = right_children.iter().map(|c| c.len()).sum();
            let right_total = fold_summaries(&right_sums);
            Some(Arc::new(Node::Internal {
                height: *height,
                count: right_count,
                summary: right_total,
                child_summaries: right_sums,
                children: right_children,
            }))
        }
    }
}

fn fold_summaries<S: Summary>(slice: &[S]) -> S {
    let mut acc = S::default();
    for s in slice {
        acc.add_summary(s);
    }
    acc
}

fn collapse_roots<T: TreeItem>(mut roots: Vec<Arc<Node<T>>>) -> Arc<Node<T>> {
    if roots.is_empty() {
        return Node::empty_leaf();
    }
    while roots.len() > 1 {
        roots = chunk_nodes_balanced(roots);
    }
    let mut root = roots.pop().unwrap_or_else(Node::empty_leaf);
    while let Node::Internal { children, .. } = &*root {
        if children.len() == 1 {
            root = Arc::clone(&children[0]);
        } else {
            break;
        }
    }
    root
}

fn is_underfull_node<T: TreeItem>(node: &Node<T>) -> bool {
    match node {
        Node::Leaf { items, .. } => items.len() < TREE_BASE,
        Node::Internal { children, .. } => children.len() < TREE_BASE,
    }
}

fn join_nodes<T: TreeItem>(left: Arc<Node<T>>, right: Arc<Node<T>>) -> Vec<Arc<Node<T>>> {
    let lh = left.height();
    let rh = right.height();
    if lh == rh {
        join_equal_height(left, right)
    } else if lh > rh {
        join_taller_left(left, right)
    } else {
        join_taller_right(left, right)
    }
}

fn join_equal_height<T: TreeItem>(left: Arc<Node<T>>, right: Arc<Node<T>>) -> Vec<Arc<Node<T>>> {
    match (&*left, &*right) {
        (Node::Leaf { items: li, .. }, Node::Leaf { items: ri, .. }) => {
            let mut combined = Vec::with_capacity(li.len() + ri.len());
            combined.extend_from_slice(li);
            combined.extend_from_slice(ri);
            if combined.len() <= MAX_CHILDREN {
                vec![Node::leaf_from_items(combined)]
            } else {
                let mid = combined.len() / 2;
                let right_half = combined.split_off(mid);
                vec![
                    Node::leaf_from_items(combined),
                    Node::leaf_from_items(right_half),
                ]
            }
        }
        (Node::Internal { children: lc, .. }, Node::Internal { children: rc, .. }) => {
            let mut combined = Vec::with_capacity(lc.len() + rc.len());
            combined.extend_from_slice(lc);
            combined.extend_from_slice(rc);
            chunk_nodes_balanced(combined)
        }
        _ => vec![left, right],
    }
}

fn join_taller_left<T: TreeItem>(left: Arc<Node<T>>, right: Arc<Node<T>>) -> Vec<Arc<Node<T>>> {
    let Node::Internal { children, .. } = &*left else {
        return vec![left, right];
    };
    let Some((last, prefix)) = children.split_last() else {
        return vec![right];
    };
    let merged_tail = join_nodes(Arc::clone(last), right);
    let mut next_children = Vec::with_capacity(prefix.len() + merged_tail.len());
    if merged_tail.len() == 1
        && is_underfull_node(&merged_tail[0])
        && let Some((prev_sib, head_prefix)) = prefix.split_last()
        && prev_sib.height() == merged_tail[0].height()
    {
        next_children.extend_from_slice(head_prefix);
        next_children.extend(join_equal_height(
            Arc::clone(prev_sib),
            Arc::clone(&merged_tail[0]),
        ));
    } else {
        next_children.extend_from_slice(prefix);
        next_children.extend(merged_tail);
    }
    chunk_nodes_balanced(next_children)
}

fn join_taller_right<T: TreeItem>(left: Arc<Node<T>>, right: Arc<Node<T>>) -> Vec<Arc<Node<T>>> {
    let Node::Internal { children, .. } = &*right else {
        return vec![left, right];
    };
    let Some((first, suffix)) = children.split_first() else {
        return vec![left];
    };
    let merged_head = join_nodes(left, Arc::clone(first));
    let mut next_children = Vec::with_capacity(merged_head.len() + suffix.len());
    if merged_head.len() == 1
        && is_underfull_node(&merged_head[0])
        && let Some((next_sib, tail_suffix)) = suffix.split_first()
        && next_sib.height() == merged_head[0].height()
    {
        next_children.extend(join_equal_height(
            Arc::clone(&merged_head[0]),
            Arc::clone(next_sib),
        ));
        next_children.extend_from_slice(tail_suffix);
    } else {
        next_children.extend(merged_head);
        next_children.extend_from_slice(suffix);
    }
    chunk_nodes_balanced(next_children)
}

fn chunk_nodes_balanced<T: TreeItem>(nodes: Vec<Arc<Node<T>>>) -> Vec<Arc<Node<T>>> {
    let total = nodes.len();
    if total <= MAX_CHILDREN {
        return vec![Node::internal_from_children(nodes)];
    }
    let bounds = balanced_chunk_bounds(total);
    let mut out = Vec::with_capacity(bounds.len());
    let mut start = 0usize;
    for end in bounds {
        out.push(Node::internal_from_children(nodes[start..end].to_vec()));
        start = end;
    }
    out
}

fn balanced_chunk_bounds(total: usize) -> Vec<usize> {
    if total == 0 {
        return Vec::new();
    }
    if total <= MAX_CHILDREN {
        return vec![total];
    }
    let mut ends = Vec::with_capacity(total / TREE_BASE + 2);
    let mut cursor = 0usize;
    while total - cursor > MAX_CHILDREN {
        let rem = total - cursor;
        let step = if rem <= MAX_CHILDREN + TREE_BASE {
            rem / 2
        } else {
            MAX_CHILDREN
        };
        cursor += step;
        ends.push(cursor);
    }
    if cursor < total {
        ends.push(total);
    }
    ends
}

fn tree_from_sibling_slice<T: TreeItem>(slice: &[Arc<Node<T>>]) -> SumTree<T> {
    match slice {
        [] => SumTree::new(),
        [only] => SumTree {
            root: Arc::clone(only),
        },
        many => SumTree {
            root: collapse_roots(chunk_nodes_balanced(many.to_vec())),
        },
    }
}

fn split_node_at<T: TreeItem, D>(
    node: &Arc<Node<T>>,
    target: &D,
    bias: SeekBias,
    prefix_dim: &mut D,
) -> (SumTree<T>, Option<T>, SumTree<T>)
where
    D: for<'s> Dimension<'s, T::Summary>,
{
    match &**node {
        Node::Leaf {
            items,
            item_summaries,
            ..
        } => {
            for (i, item_sum) in item_summaries.iter().enumerate() {
                let mut end_dim = prefix_dim.clone();
                end_dim.add_assign(&D::from_summary(item_sum));
                if !should_advance(&end_dim, target, bias) {
                    let left = tree_from_items_slice(&items[..i]);
                    let mid = items.get(i).cloned();
                    let right = tree_from_items_slice(items.get(i + 1..).unwrap_or(&[]));
                    return (left, mid, right);
                }
                *prefix_dim = end_dim;
            }
            (
                SumTree {
                    root: Arc::clone(node),
                },
                None,
                SumTree::new(),
            )
        }
        Node::Internal {
            children,
            child_summaries,
            ..
        } => {
            for (i, child_sum) in child_summaries.iter().enumerate() {
                let mut end_dim = prefix_dim.clone();
                end_dim.add_assign(&D::from_summary(child_sum));
                if !should_advance(&end_dim, target, bias) {
                    let mut left = tree_from_sibling_slice(&children[..i]);
                    let (sub_l, mid, mut sub_r) =
                        split_node_at(&children[i], target, bias, prefix_dim);
                    left.append(sub_l);
                    sub_r.append(tree_from_sibling_slice(
                        children.get(i + 1..).unwrap_or(&[]),
                    ));
                    return (left, mid, sub_r);
                }
                *prefix_dim = end_dim;
            }
            (
                SumTree {
                    root: Arc::clone(node),
                },
                None,
                SumTree::new(),
            )
        }
    }
}

fn split_node_by_index<T: TreeItem>(
    node: &Arc<Node<T>>,
    mut index: usize,
) -> (SumTree<T>, SumTree<T>) {
    match &**node {
        Node::Leaf { items, .. } => {
            let cut = index.min(items.len());
            (
                tree_from_items_slice(&items[..cut]),
                tree_from_items_slice(&items[cut..]),
            )
        }
        Node::Internal { children, .. } => {
            for (i, child) in children.iter().enumerate() {
                let c_len = child.len();
                if index < c_len {
                    let mut left = tree_from_sibling_slice(&children[..i]);
                    let (sub_l, mut sub_r) = split_node_by_index(child, index);
                    left.append(sub_l);
                    sub_r.append(tree_from_sibling_slice(
                        children.get(i + 1..).unwrap_or(&[]),
                    ));
                    return (left, sub_r);
                }
                index -= c_len;
            }
            (
                SumTree {
                    root: Arc::clone(node),
                },
                SumTree::new(),
            )
        }
    }
}

fn tree_from_items_slice<T: TreeItem>(slice: &[T]) -> SumTree<T> {
    if slice.is_empty() {
        SumTree::new()
    } else if slice.len() <= MAX_CHILDREN {
        SumTree {
            root: Node::leaf_from_items(slice.to_vec()),
        }
    } else {
        slice.iter().cloned().collect()
    }
}

impl<T: TreeItem> FromIterator<T> for SumTree<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let all: Vec<T> = iter.into_iter().collect();
        if all.is_empty() {
            return Self::new();
        }
        let bounds = balanced_chunk_bounds(all.len());
        let mut leaves = Vec::with_capacity(bounds.len());
        let mut start = 0usize;
        for end in bounds {
            leaves.push(Node::leaf_from_items(all[start..end].to_vec()));
            start = end;
        }
        Self {
            root: collapse_roots(leaves),
        }
    }
}

impl<'a, T: TreeItem> IntoIterator for &'a SumTree<T> {
    type Item = &'a T;
    type IntoIter = SumTreeIter<'a, T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Forward leaf-to-leaf iterator over a [`SumTree`].
pub struct SumTreeIter<'a, T: TreeItem> {
    stack: Vec<(&'a [Arc<Node<T>>], usize)>,
    current_leaf: &'a [T],
    leaf_idx: usize,
    remaining: usize,
}

impl<'a, T: TreeItem> SumTreeIter<'a, T> {
    fn new(root: &'a Node<T>, remaining: usize) -> Self {
        let mut it = Self {
            stack: Vec::with_capacity((root.height() as usize) + 1),
            current_leaf: &[],
            leaf_idx: 0,
            remaining,
        };
        if remaining > 0 {
            it.descend_leftmost(root);
        }
        it
    }

    fn descend_leftmost(&mut self, mut cur: &'a Node<T>) {
        loop {
            match cur {
                Node::Leaf { items, .. } => {
                    self.current_leaf = items;
                    self.leaf_idx = 0;
                    return;
                }
                Node::Internal { children, .. } => {
                    let Some(first) = children.first() else {
                        self.current_leaf = &[];
                        self.leaf_idx = 0;
                        return;
                    };
                    if children.len() > 1 {
                        self.stack.push((children, 1));
                    }
                    cur = first;
                }
            }
        }
    }

    fn advance_leaf(&mut self) -> bool {
        while let Some((children, next_idx)) = self.stack.pop() {
            if let Some(child) = children.get(next_idx) {
                if next_idx + 1 < children.len() {
                    self.stack.push((children, next_idx + 1));
                }
                self.descend_leftmost(child);
                if self.leaf_idx < self.current_leaf.len() {
                    return true;
                }
            }
        }
        false
    }
}

impl<'a, T: TreeItem> Iterator for SumTreeIter<'a, T> {
    type Item = &'a T;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        if self.leaf_idx >= self.current_leaf.len() && !self.advance_leaf() {
            self.remaining = 0;
            return None;
        }
        let item = self.current_leaf.get(self.leaf_idx)?;
        self.leaf_idx += 1;
        self.remaining -= 1;
        Some(item)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<T: TreeItem> ExactSizeIterator for SumTreeIter<'_, T> {}

/// Stateful seekable cursor over a [`SumTree`].
pub struct Cursor<'a, T: TreeItem> {
    tree: &'a SumTree<T>,
    prefix_summary: T::Summary,
    current_item: Option<&'a T>,
    index: usize,
}

impl<'a, T: TreeItem> Cursor<'a, T> {
    fn new(tree: &'a SumTree<T>) -> Self {
        Self {
            tree,
            prefix_summary: T::Summary::default(),
            current_item: tree.first(),
            index: 0,
        }
    }

    /// Positions the cursor at `target` along projection dimension `D`.
    pub fn seek<D>(&mut self, target: &D, bias: SeekBias) -> bool
    where
        D: for<'s> Dimension<'s, T::Summary>,
    {
        let res = self.tree.seek(target, bias);
        self.prefix_summary = res.prefix_summary;
        self.current_item = res.item;
        self.index = res.index;
        self.current_item.is_some()
    }

    /// Advances to the next leaf item.
    pub fn next_item(&mut self) {
        if let Some(cur) = self.current_item {
            self.prefix_summary.add_summary(&cur.summary());
            self.index += 1;
            self.current_item = self.tree.get(self.index);
        }
    }

    /// Current leaf item under the cursor, or `None` at end-of-tree.
    #[inline]
    #[must_use]
    pub fn item(&self) -> Option<&'a T> {
        self.current_item
    }

    /// Prefix summary of all items strictly before the current item.
    #[inline]
    #[must_use]
    pub fn start(&self) -> &T::Summary {
        &self.prefix_summary
    }

    /// Cumulative summary including the current item (equals `start()` at end-of-tree).
    #[must_use]
    pub fn end(&self) -> T::Summary {
        let mut s = self.prefix_summary.clone();
        if let Some(item) = self.current_item {
            s.add_summary(&item.summary());
        }
        s
    }

    /// 0-based index of the current leaf item (`tree.len()` when at end).
    #[inline]
    #[must_use]
    pub fn index(&self) -> usize {
        self.index
    }
}

/// Monotonic subtree-pruning cursor visiting only leaf items whose summaries satisfy `predicate`.
pub struct FilterCursor<'a, T: TreeItem, P> {
    stack: Vec<(&'a Node<T>, usize, T::Summary)>,
    predicate: P,
}

impl<'a, T: TreeItem, P> FilterCursor<'a, T, P>
where
    P: Fn(&T::Summary) -> bool,
{
    fn new(tree: &'a SumTree<T>, predicate: P) -> Self {
        let mut stack = Vec::new();
        if !tree.is_empty() && predicate(tree.summary()) {
            stack.push((&*tree.root, 0, T::Summary::default()));
        }
        Self { stack, predicate }
    }

    /// Yields the next matching `(prefix_summary, &item)` while skipping non-matching subtrees in `O(1)`.
    pub fn next_match(&mut self) -> Option<(T::Summary, &'a T)> {
        while let Some((node, idx, prefix)) = self.stack.pop() {
            match node {
                Node::Leaf {
                    items,
                    item_summaries,
                    ..
                } => {
                    if let Some((found_i, found_prefix)) =
                        scan_filtered_leaf(items, item_summaries, idx, prefix, &self.predicate)
                    {
                        if found_i + 1 < items.len() {
                            let mut after = found_prefix.clone();
                            after.add_summary(&item_summaries[found_i]);
                            self.stack.push((node, found_i + 1, after));
                        }
                        return items.get(found_i).map(|it| (found_prefix, it));
                    }
                }
                Node::Internal {
                    children,
                    child_summaries,
                    ..
                } => {
                    descend_filtered_internal(
                        &mut self.stack,
                        node,
                        children,
                        child_summaries,
                        idx,
                        prefix,
                        &self.predicate,
                    );
                }
            }
        }
        None
    }
}

fn scan_filtered_leaf<T: TreeItem, P>(
    items: &[T],
    item_summaries: &[T::Summary],
    start_idx: usize,
    mut prefix: T::Summary,
    predicate: &P,
) -> Option<(usize, T::Summary)>
where
    P: Fn(&T::Summary) -> bool,
{
    for (i, sum) in item_summaries
        .iter()
        .enumerate()
        .take(items.len())
        .skip(start_idx)
    {
        if predicate(sum) {
            return Some((i, prefix));
        }
        prefix.add_summary(sum);
    }
    None
}

fn descend_filtered_internal<'a, T: TreeItem, P>(
    stack: &mut Vec<(&'a Node<T>, usize, T::Summary)>,
    parent: &'a Node<T>,
    children: &'a [Arc<Node<T>>],
    child_summaries: &'a [T::Summary],
    start_idx: usize,
    mut prefix: T::Summary,
    predicate: &P,
) where
    P: Fn(&T::Summary) -> bool,
{
    for i in start_idx..children.len() {
        let c_sum = &child_summaries[i];
        if predicate(c_sum) {
            if i + 1 < children.len() {
                let mut after = prefix.clone();
                after.add_summary(c_sum);
                stack.push((parent, i + 1, after));
            }
            stack.push((&children[i], 0, prefix));
            return;
        }
        prefix.add_summary(c_sum);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    struct TestSum {
        weight: usize,
        flagged: bool,
    }

    impl Summary for TestSum {
        fn add_summary(&mut self, other: &Self) {
            self.weight += other.weight;
            self.flagged |= other.flagged;
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct TestItem {
        id: u32,
        weight: usize,
        flagged: bool,
    }

    impl TreeItem for TestItem {
        type Summary = TestSum;

        fn summary(&self) -> Self::Summary {
            TestSum {
                weight: self.weight,
                flagged: self.flagged,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
    struct WeightDim(usize);

    impl<'a> Dimension<'a, TestSum> for WeightDim {
        fn from_summary(summary: &'a TestSum) -> Self {
            Self(summary.weight)
        }

        fn add_assign(&mut self, other: &Self) {
            self.0 += other.0;
        }
    }

    fn verify_node_invariants(node: &Node<TestItem>, is_root: bool) -> u8 {
        match node {
            Node::Leaf {
                summary,
                item_summaries,
                items,
            } => {
                assert_eq!(items.len(), item_summaries.len());
                if !is_root {
                    assert!(
                        (TREE_BASE..=MAX_CHILDREN).contains(&items.len()),
                        "non-root leaf len {} outside 6..=12",
                        items.len()
                    );
                } else {
                    assert!(items.len() <= MAX_CHILDREN);
                }
                let expected = fold_summaries(item_summaries);
                assert_eq!(*summary, expected);
                0
            }
            Node::Internal {
                height,
                count,
                summary,
                child_summaries,
                children,
            } => {
                assert_eq!(children.len(), child_summaries.len());
                if is_root {
                    assert!((2..=MAX_CHILDREN).contains(&children.len()));
                } else {
                    assert!(
                        (TREE_BASE..=MAX_CHILDREN).contains(&children.len()),
                        "non-root internal fanout {} outside 6..=12",
                        children.len()
                    );
                }
                let mut total_count = 0usize;
                for (i, ch) in children.iter().enumerate() {
                    let ch_h = verify_node_invariants(ch, false);
                    assert_eq!(ch_h + 1, *height);
                    assert_eq!(child_summaries[i], *ch.summary());
                    total_count += ch.len();
                }
                assert_eq!(*count, total_count);
                assert_eq!(*summary, fold_summaries(child_summaries));
                *height
            }
        }
    }

    #[test]
    fn push_cow_clone_and_fanout_invariants() {
        let mut tree = SumTree::new();
        assert!(tree.is_empty());

        let mut snapshots = Vec::new();
        for i in 0..500u32 {
            tree.push(TestItem {
                id: i,
                weight: (i as usize % 7) + 1,
                flagged: i % 97 == 0,
            });
            verify_node_invariants(&tree.root, true);
            if i % 50 == 0 {
                snapshots.push((i as usize + 1, tree.clone()));
            }
        }

        assert_eq!(tree.len(), 500);
        assert!(tree.height() >= 2);
        for (expected_len, snap) in &snapshots {
            assert_eq!(snap.len(), *expected_len);
            verify_node_invariants(&snap.root, true);
        }

        let collected: Vec<u32> = tree.iter().map(|it| it.id).collect();
        let expected: Vec<u32> = (0..500).collect();
        assert_eq!(collected, expected);
    }

    #[test]
    fn from_iter_split_append_and_biased_seek() {
        let items: Vec<TestItem> = (0..350u32)
            .map(|i| TestItem {
                id: i,
                weight: if i == 100 { 0 } else { 5 },
                flagged: i == 42 || i == 311,
            })
            .collect();
        let tree: SumTree<TestItem> = items.iter().copied().collect();
        verify_node_invariants(&tree.root, true);
        assert_eq!(tree.len(), 350);
        assert_eq!(tree.summary().weight, 349 * 5);

        // Item 99 spans weight 495..500, item 100 has weight 0 at 500..500, item 101 spans 500..505.
        let left_seek = tree.seek(&WeightDim(500), SeekBias::Left);
        assert_eq!(left_seek.item.unwrap().id, 99);
        assert_eq!(left_seek.prefix_dim, WeightDim(495));

        let right_seek = tree.seek(&WeightDim(500), SeekBias::Right);
        assert_eq!(right_seek.item.unwrap().id, 101);
        assert_eq!(right_seek.prefix_dim, WeightDim(500));

        // Split and re-append across multiple cut points while asserting 6..=12 B+ invariants.
        for cut in [0usize, 1, 6, 12, 13, 77, 175, 348, 349, 350] {
            let (mut l, r) = tree.split_at_index(cut);
            verify_node_invariants(&l.root, true);
            verify_node_invariants(&r.root, true);
            assert_eq!(l.len(), cut);
            assert_eq!(r.len(), 350 - cut);
            l.append(r);
            verify_node_invariants(&l.root, true);
            assert_eq!(l, tree);
        }

        // Monotonic filter_cursor visits strictly the 2 flagged items in O(log N).
        let mut fc = tree.filter_cursor(|s| s.flagged);
        let first = fc.next_match().unwrap();
        assert_eq!(first.1.id, 42);
        assert_eq!(first.0.weight, 42 * 5);
        let second = fc.next_match().unwrap();
        assert_eq!(second.1.id, 311);
        assert!(fc.next_match().is_none());
    }
}
