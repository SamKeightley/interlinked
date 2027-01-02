//! Ideon-inspired idea capture, upvoting, deterministic tag clustering, and
//! promotion into Plane work items.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use interlinked_core::PrefixedId;
use interlinked_cortex::WorkItemState;

use crate::work::WorkItem;

/// Unified error algebra for `interlinked-pm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PmError {
    InvalidId(String),
    IdeaNotFound,
    WorkItemNotFound,
    FocusQueueFull { limit: usize },
    InvalidWorkItemState(String),
    DuplicateEntry(String),
    InvalidJson(String),
}

impl fmt::Display for PmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId(msg) => write!(f, "Invalid identifier: {msg}"),
            Self::IdeaNotFound => f.write_str("Idea not found"),
            Self::WorkItemNotFound => f.write_str("Work item not found"),
            Self::FocusQueueFull { limit } => {
                write!(f, "Focus queue is full (WIP limit: {limit})")
            }
            Self::InvalidWorkItemState(msg) => write!(f, "Invalid work-item state: {msg}"),
            Self::DuplicateEntry(id) => write!(f, "Duplicate entry: {id}"),
            Self::InvalidJson(msg) => write!(f, "Invalid JSON: {msg}"),
        }
    }
}

impl std::error::Error for PmError {}

/// Captured product or engineering idea prior to promotion into a [`WorkItem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdeaCard {
    pub id: PrefixedId,
    pub title: String,
    pub summary: String,
    pub tags: Vec<String>,
    pub votes: u32,
    pub promoted_work_item: Option<PrefixedId>,
}

/// Deterministic cluster of ideas grouped by a shared tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdeaCluster {
    pub tag: String,
    pub idea_ids: Vec<PrefixedId>,
    pub total_votes: u32,
}

/// In-memory idea collation board supporting voting, clustering, and promotion.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdeaBoard {
    ideas: BTreeMap<PrefixedId, IdeaCard>,
}

impl IdeaBoard {
    /// Creates an empty [`IdeaBoard`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ideas: BTreeMap::new(),
        }
    }

    /// Captures a new idea card, deduplicating and trimming tags while preserving order.
    pub fn capture_idea(
        &mut self,
        id: PrefixedId,
        title: impl Into<String>,
        summary: impl Into<String>,
        tags: Vec<String>,
    ) -> Result<&IdeaCard, PmError> {
        let normalized_tags = normalize_tags(tags);
        match self.ideas.entry(id.clone()) {
            Entry::Occupied(_) => Err(PmError::DuplicateEntry(id.to_string())),
            Entry::Vacant(slot) => Ok(slot.insert(IdeaCard {
                id,
                title: title.into(),
                summary: summary.into(),
                tags: normalized_tags,
                votes: 0,
                promoted_work_item: None,
            })),
        }
    }

    /// Increments the vote tally for `id` using saturating arithmetic and returns the new total.
    pub fn upvote(&mut self, id: &PrefixedId) -> Result<u32, PmError> {
        let Some(card) = self.ideas.get_mut(id) else {
            return Err(PmError::IdeaNotFound);
        };
        card.votes = card.votes.saturating_add(1);
        Ok(card.votes)
    }

    /// Clusters all captured ideas by shared tags, sorted deterministically by
    /// descending `total_votes` and then ascending `tag`.
    #[must_use]
    pub fn cluster_by_shared_tags(&self) -> Vec<IdeaCluster> {
        let mut grouped: BTreeMap<String, (Vec<PrefixedId>, u32)> = BTreeMap::new();
        for card in self.ideas.values() {
            let mut seen_tags = BTreeSet::new();
            for raw_tag in &card.tags {
                let tag = raw_tag.trim();
                if tag.is_empty() || !seen_tags.insert(tag) {
                    continue;
                }
                let entry = grouped
                    .entry(tag.to_string())
                    .or_insert_with(|| (Vec::new(), 0));
                entry.0.push(card.id.clone());
                entry.1 = entry.1.saturating_add(card.votes);
            }
        }

        let mut clusters: Vec<IdeaCluster> = grouped
            .into_iter()
            .map(|(tag, (idea_ids, total_votes))| IdeaCluster {
                tag,
                idea_ids,
                total_votes,
            })
            .collect();
        clusters.sort_by(|a, b| {
            b.total_votes
                .cmp(&a.total_votes)
                .then_with(|| a.tag.cmp(&b.tag))
        });
        clusters
    }

    /// Promotes an existing idea into a new `NotStarted` [`WorkItem`], linking the idea
    /// to `work_item_id` and rejecting duplicate promotions.
    pub fn promote_to_work_item(
        &mut self,
        idea_id: &PrefixedId,
        work_item_id: PrefixedId,
    ) -> Result<WorkItem, PmError> {
        let Some(card) = self.ideas.get_mut(idea_id) else {
            return Err(PmError::IdeaNotFound);
        };
        if card.promoted_work_item.is_some() {
            return Err(PmError::DuplicateEntry(format!(
                "idea {idea_id} already promoted"
            )));
        }
        card.promoted_work_item = Some(work_item_id.clone());
        Ok(WorkItem {
            id: work_item_id,
            title: card.title.clone(),
            state: WorkItemState::NotStarted,
            cycle_id: None,
            module_id: None,
            goal_id: None,
            priority: 0,
            symbol_links: Vec::new(),
        })
    }

    /// Returns a read-only reference to the ordered map of captured ideas.
    #[must_use]
    pub const fn ideas(&self) -> &BTreeMap<PrefixedId, IdeaCard> {
        &self.ideas
    }

    /// Inserts a deserialized [`IdeaCard`] verbatim while rejecting duplicate IDs.
    pub(crate) fn insert_restored_card(&mut self, card: IdeaCard) -> Result<(), PmError> {
        match self.ideas.entry(card.id.clone()) {
            Entry::Occupied(_) => Err(PmError::DuplicateEntry(card.id.to_string())),
            Entry::Vacant(slot) => {
                slot.insert(card);
                Ok(())
            }
        }
    }
}

fn normalize_tags(tags: Vec<String>) -> Vec<String> {
    let mut normalized = Vec::new();
    for tag in tags {
        let trimmed = tag.trim();
        if !trimmed.is_empty() && !normalized.iter().any(|existing| existing == trimmed) {
            normalized.push(trimmed.to_string());
        }
    }
    normalized
}
