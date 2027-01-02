//! Django-inspired deterministic schema migration DAG (`MigrationStep`, `SchemaMigrationDag`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

/// Error returned while building or planning a [`SchemaMigrationDag`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationError {
    DuplicateStep(String),
    MissingDependency { step: String, dependency: String },
    UnknownStep(String),
    CycleDetected(Vec<String>),
    UnreachableTarget { from: String, target: String },
}

impl fmt::Display for MigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateStep(id) => write!(f, "duplicate migration step: {id}"),
            Self::MissingDependency { step, dependency } => {
                write!(
                    f,
                    "migration step '{step}' depends on missing '{dependency}'"
                )
            }
            Self::UnknownStep(id) => write!(f, "unknown migration step: {id}"),
            Self::CycleDetected(nodes) => write!(f, "migration cycle detected: {nodes:?}"),
            Self::UnreachableTarget { from, target } => {
                write!(
                    f,
                    "target '{target}' is not reachable forward from '{from}'"
                )
            }
        }
    }
}

impl std::error::Error for MigrationError {}

/// Single Django-inspired schema migration node in a [`SchemaMigrationDag`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationStep {
    pub id: String,
    pub depends_on: Vec<String>,
    pub description: String,
}

impl MigrationStep {
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        depends_on: impl IntoIterator<Item = impl Into<String>>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            depends_on: depends_on.into_iter().map(Into::into).collect(),
            description: description.into(),
        }
    }
}

/// Deterministic schema migration DAG supporting topological sort, cycle detection,
/// and forward migration planning from `from_id` to `target_id`.
#[derive(Debug, Clone, Default)]
pub struct SchemaMigrationDag {
    steps: BTreeMap<String, MigrationStep>,
}

impl SchemaMigrationDag {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_step(&mut self, step: MigrationStep) -> Result<(), MigrationError> {
        if self.steps.contains_key(&step.id) {
            return Err(MigrationError::DuplicateStep(step.id));
        }
        self.steps.insert(step.id.clone(), step);
        Ok(())
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<&MigrationStep> {
        self.steps.get(id)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    fn validate_edges(&self) -> Result<(), MigrationError> {
        for step in self.steps.values() {
            for dep in &step.depends_on {
                if !self.steps.contains_key(dep) {
                    return Err(MigrationError::MissingDependency {
                        step: step.id.clone(),
                        dependency: dep.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Computes a deterministic Kahn topological ordering of all migration steps.
    pub fn topological_sort(&self) -> Result<Vec<String>, MigrationError> {
        self.validate_edges()?;
        let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (id, step) in &self.steps {
            indegree.insert(id.as_str(), step.depends_on.len());
            for dep in &step.depends_on {
                dependents
                    .entry(dep.as_str())
                    .or_default()
                    .push(id.as_str());
            }
        }
        let mut ready: BTreeSet<&str> = indegree
            .iter()
            .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
            .collect();
        let mut order = Vec::with_capacity(self.steps.len());
        while let Some(node) = ready.pop_first() {
            order.push(node.to_string());
            if let Some(children) = dependents.get(node) {
                for &child in children {
                    if let Some(deg) = indegree.get_mut(child) {
                        *deg -= 1;
                        if *deg == 0 {
                            ready.insert(child);
                        }
                    }
                }
            }
        }
        if order.len() != self.steps.len() {
            let cycle = indegree
                .into_iter()
                .filter(|&(_, deg)| deg > 0)
                .map(|(id, _)| id.to_string())
                .collect();
            return Err(MigrationError::CycleDetected(cycle));
        }
        Ok(order)
    }

    fn ancestors_of(&self, root: &str) -> BTreeSet<String> {
        let mut visited = BTreeSet::from([root.to_string()]);
        let mut queue = VecDeque::from([root]);
        while let Some(curr) = queue.pop_front() {
            if let Some(step) = self.steps.get(curr) {
                for dep in &step.depends_on {
                    if visited.insert(dep.clone()) {
                        queue.push_back(dep.as_str());
                    }
                }
            }
        }
        visited
    }

    /// Plans the ordered steps needed to migrate forward from `from_id` to `target_id`.
    pub fn plan_forward(
        &self,
        from_id: Option<&str>,
        target_id: &str,
    ) -> Result<Vec<String>, MigrationError> {
        let topo = self.topological_sort()?;
        if !self.steps.contains_key(target_id) {
            return Err(MigrationError::UnknownStep(target_id.to_string()));
        }
        let target_anc = self.ancestors_of(target_id);
        let applied = match from_id {
            None => BTreeSet::new(),
            Some(from) => {
                if !self.steps.contains_key(from) {
                    return Err(MigrationError::UnknownStep(from.to_string()));
                }
                if !target_anc.contains(from) {
                    return Err(MigrationError::UnreachableTarget {
                        from: from.to_string(),
                        target: target_id.to_string(),
                    });
                }
                self.ancestors_of(from)
            }
        };
        Ok(topo
            .into_iter()
            .filter(|id| target_anc.contains(id) && !applied.contains(id))
            .collect())
    }
}
