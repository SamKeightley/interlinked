//! 2M-commit SoA CSR topology, 5B/col lane checkpoints, DAW Layer algebra, SCC unbraid, Superposition, and ShadowCapsules.

#![forbid(unsafe_code)]

pub mod lanes;
pub mod layers;
pub mod oplog;
pub mod topology;
pub mod unbraid;

pub use lanes::{CHECKPOINT_STRIDE, HOLE_TARGET, LaneCheckpoints, RowLaneSlice};
pub use layers::{
    ContractDriftWarning, LayerTrack, MergeOutcome, SuperpositionFork, SymbolDelta, compose_layers,
    detect_contract_cone_drift,
};
pub use oplog::{OpEntry, OpLog, ShadowCapsule};
pub use topology::{CommitTopology, FANOUT_LEN};
pub use unbraid::{unbraid_dirty_edits, unbraid_with_loc_budget};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "drongo-graph"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_id_matches_manifest() {
        assert_eq!(crate_id(), "drongo-graph");
    }
}
