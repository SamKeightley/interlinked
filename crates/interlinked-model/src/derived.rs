//! Clean-room Qt 6 lazy push-dirty / pull-evaluate `DerivedGraph`, GridCraft-inspired
//! `RangeIntervalIndex`, and iterative Tarjan `find_sccs()` cycle detector.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::rc::Rc;

pub use crate::range_index::{RangeIntervalIndex, RangeKey, find_sccs};

/// Compact 32-bit cell handle inside a [`DerivedGraph`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CellId(pub u32);

/// Error produced by [`DerivedGraph`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerivedError {
    CycleDetected(Vec<CellId>),
    UnknownCell(CellId),
}

impl fmt::Display for DerivedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CycleDetected(cycle) => write!(f, "dependency cycle detected: {cycle:?}"),
            Self::UnknownCell(id) => write!(f, "unknown cell id: {}", id.0),
        }
    }
}

impl std::error::Error for DerivedError {}

type EvalFn<V> = Rc<dyn Fn(&mut EvalContext<'_, V>) -> Result<V, DerivedError>>;

enum CellKind<V: Clone + PartialEq> {
    Source(V),
    Derived {
        eval: EvalFn<V>,
        cached: Option<V>,
        dirty: bool,
        eval_count: u64,
    },
}

struct CellNode<V: Clone + PartialEq> {
    kind: CellKind<V>,
    dependencies: Vec<CellId>,
    dependents: BTreeSet<CellId>,
}

/// Evaluation context passed to derived cell closures to pull dependencies automatically.
pub struct EvalContext<'a, V: Clone + PartialEq> {
    graph: &'a mut DerivedGraph<V>,
    recorded: Vec<CellId>,
}

impl<V: Clone + PartialEq> EvalContext<'_, V> {
    pub fn get(&mut self, dep: CellId) -> Result<V, DerivedError> {
        if !self.recorded.contains(&dep) {
            self.recorded.push(dep);
        }
        self.graph.get(dep)
    }
}

/// Lazy push-dirty / pull-evaluate reactive dependency graph with transactional update groups.
pub struct DerivedGraph<V: Clone + PartialEq> {
    cells: Vec<CellNode<V>>,
    batch_depth: usize,
    pending_dirty: Vec<CellId>,
    eval_stack: Vec<CellId>,
}

impl<V: Clone + PartialEq> Default for DerivedGraph<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V: Clone + PartialEq> DerivedGraph<V> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cells: Vec::new(),
            batch_depth: 0,
            pending_dirty: Vec::new(),
            eval_stack: Vec::new(),
        }
    }

    fn alloc_cell(&mut self, kind: CellKind<V>) -> CellId {
        let id = CellId(self.cells.len() as u32);
        self.cells.push(CellNode {
            kind,
            dependencies: Vec::new(),
            dependents: BTreeSet::new(),
        });
        id
    }

    pub fn add_source(&mut self, value: V) -> CellId {
        self.alloc_cell(CellKind::Source(value))
    }

    pub fn add_derived<F>(&mut self, eval: F) -> CellId
    where
        F: Fn(&mut EvalContext<'_, V>) -> Result<V, DerivedError> + 'static,
    {
        self.alloc_cell(CellKind::Derived {
            eval: Rc::new(eval),
            cached: None,
            dirty: true,
            eval_count: 0,
        })
    }

    pub fn set_source(&mut self, id: CellId, value: V) -> Result<bool, DerivedError> {
        let Some(node) = self.cells.get_mut(id.0 as usize) else {
            return Err(DerivedError::UnknownCell(id));
        };
        let CellKind::Source(slot) = &mut node.kind else {
            return Err(DerivedError::UnknownCell(id));
        };
        if *slot == value {
            return Ok(false);
        }
        *slot = value;
        if self.batch_depth > 0 {
            self.pending_dirty.push(id);
        } else {
            self.propagate_dirty_from(&[id]);
        }
        Ok(true)
    }

    pub fn begin_update_group(&mut self) {
        self.batch_depth = self.batch_depth.saturating_add(1);
    }

    pub fn end_update_group(&mut self) {
        if self.batch_depth == 0 {
            return;
        }
        self.batch_depth -= 1;
        if self.batch_depth == 0 && !self.pending_dirty.is_empty() {
            let roots = std::mem::take(&mut self.pending_dirty);
            self.propagate_dirty_from(&roots);
        }
    }

    fn propagate_dirty_from(&mut self, roots: &[CellId]) {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        for &root in roots {
            if let Some(node) = self.cells.get(root.0 as usize) {
                for &dep in &node.dependents {
                    if visited.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(node) = self.cells.get_mut(curr.0 as usize) {
                if let CellKind::Derived { dirty, .. } = &mut node.kind {
                    *dirty = true;
                }
                let next_deps: Vec<CellId> = node.dependents.iter().copied().collect();
                for dep in next_deps {
                    if visited.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }
    }

    pub fn get(&mut self, id: CellId) -> Result<V, DerivedError> {
        let idx = id.0 as usize;
        let eval_fn = {
            let Some(node) = self.cells.get(idx) else {
                return Err(DerivedError::UnknownCell(id));
            };
            match &node.kind {
                CellKind::Source(val) => return Ok(val.clone()),
                CellKind::Derived {
                    cached: Some(val),
                    dirty: false,
                    ..
                } => {
                    return Ok(val.clone());
                }
                CellKind::Derived { eval, .. } => Rc::clone(eval),
            }
        };
        if let Some(pos) = self.eval_stack.iter().position(|&c| c == id) {
            let mut cycle = self.eval_stack[pos..].to_vec();
            cycle.push(id);
            return Err(DerivedError::CycleDetected(cycle));
        }
        self.eval_stack.push(id);
        let mut ctx = EvalContext {
            graph: self,
            recorded: Vec::new(),
        };
        let result = eval_fn(&mut ctx);
        let recorded = ctx.recorded;
        self.eval_stack.pop();
        self.rewire_dependencies(id, recorded);
        let value = result?;
        if let Some(node) = self.cells.get_mut(idx)
            && let CellKind::Derived {
                cached,
                dirty,
                eval_count,
                ..
            } = &mut node.kind
        {
            *cached = Some(value.clone());
            *dirty = false;
            *eval_count = eval_count.saturating_add(1);
        }
        Ok(value)
    }

    fn rewire_dependencies(&mut self, cell: CellId, new_deps: Vec<CellId>) {
        let Some(node) = self.cells.get_mut(cell.0 as usize) else {
            return;
        };
        let old_deps = std::mem::replace(&mut node.dependencies, new_deps.clone());
        for old in old_deps {
            if let Some(dep_node) = self.cells.get_mut(old.0 as usize) {
                dep_node.dependents.remove(&cell);
            }
        }
        for dep in new_deps {
            if let Some(dep_node) = self.cells.get_mut(dep.0 as usize) {
                dep_node.dependents.insert(cell);
            }
        }
    }

    pub fn add_dependency_edge(
        &mut self,
        dependent: CellId,
        dependency: CellId,
    ) -> Result<(), DerivedError> {
        if dependent.0 as usize >= self.cells.len() {
            return Err(DerivedError::UnknownCell(dependent));
        }
        if dependency.0 as usize >= self.cells.len() {
            return Err(DerivedError::UnknownCell(dependency));
        }
        let deps = &mut self.cells[dependent.0 as usize].dependencies;
        if !deps.contains(&dependency) {
            deps.push(dependency);
        }
        self.cells[dependency.0 as usize]
            .dependents
            .insert(dependent);
        Ok(())
    }

    #[must_use]
    pub fn is_dirty(&self, id: CellId) -> Option<bool> {
        match self.cells.get(id.0 as usize)?.kind {
            CellKind::Source(_) => Some(false),
            CellKind::Derived { dirty, .. } => Some(dirty),
        }
    }

    #[must_use]
    pub fn eval_count(&self, id: CellId) -> Option<u64> {
        match self.cells.get(id.0 as usize)?.kind {
            CellKind::Source(_) => Some(0),
            CellKind::Derived { eval_count, .. } => Some(eval_count),
        }
    }

    #[must_use]
    pub fn dependencies_of(&self, id: CellId) -> Option<&[CellId]> {
        self.cells
            .get(id.0 as usize)
            .map(|n| n.dependencies.as_slice())
    }

    #[must_use]
    pub fn find_sccs(&self) -> Vec<Vec<CellId>> {
        let adj: BTreeMap<CellId, Vec<CellId>> = self
            .cells
            .iter()
            .enumerate()
            .map(|(i, n)| (CellId(i as u32), n.dependencies.clone()))
            .collect();
        find_sccs(&adj)
    }

    #[must_use]
    pub fn find_cycles(&self) -> Vec<Vec<CellId>> {
        self.find_sccs()
            .into_iter()
            .filter(|scc| {
                scc.len() > 1
                    || scc.first().is_some_and(|&id| {
                        self.cells
                            .get(id.0 as usize)
                            .is_some_and(|n| n.dependencies.contains(&id))
                    })
            })
            .collect()
    }
}
