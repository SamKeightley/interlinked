//! 7 Shared Common Base Primitives: CoW [`SumTree`], 128B 4-bitplane [`TextCord`], CRDT
//! [`CausalBuffer`], multi-file [`ProjectionBuffer`], 6-stage [`DisplayPipeline`],
//! Histogram/`SymbolId` patch synthesis, and Smith-Waterman [`fuzzy_match_items`].

#![forbid(unsafe_code)]

pub mod causal_buffer;
pub mod diff_patch;
pub mod display_pipeline;
pub mod fuzzy;
pub mod projection;
pub mod sum_tree;
pub mod text_cord;

pub use causal_buffer::{
    CausalBuffer, CausalPin, CausalSpan, CausalSpanSummary, CrdtOp, LamportStamp, OriginByteRange,
    PositionId, UndoCounterEntry, UndoCounterTree, VersionVector,
};
pub use diff_patch::{
    DiffHunk, DiffLine, DiffLineKind, IntralineSpan, LineEnding, SymbolMove,
    apply_unified_subhunk_patch, detect_symbol_moves, histogram_diff_lines,
    synthesize_subhunk_patch,
};
pub use display_pipeline::{
    BiMeasure, BlockPlacement, ByteExtent, CompanionBalancer, CustomBlock, DiffSyncAnchor,
    DisplayPipeline, DisplayPoint, FoldRange, InlayHint, RowExtent, SkinProfile, SkinReplacement,
    SpacerBlock,
};
pub use fuzzy::fuzzy_match_items;
pub use projection::{
    CallCone, CallConeSlot, CompositeTransaction, DeletedBaseHunk, ExcerptEdit, ExcerptId,
    ExcerptNode, ProjectedPin, ProjectionBuffer,
};
pub use sum_tree::{
    Cursor, Dimension, FilterCursor, MAX_CHILDREN, SeekBias, SeekResult, SumTree, SumTreeIter,
    Summary, TREE_BASE, TreeItem,
};
pub use text_cord::{
    GridPoint, MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, TextChunk, TextCord, TextMeasure,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-base"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_id_and_root_contracts_smoke() {
        assert_eq!(crate_id(), "interlinked-base");

        let mut buf = CausalBuffer::new(1, 1, "fn alpha() {}\n");
        let seq = buf.insert(buf.cord().len_bytes(), "fn beta() {}\n");
        assert!(seq >= 2);

        let proj = ProjectionBuffer::singleton("src/lib.rs", buf);
        let pipe = DisplayPipeline::new(&proj.projected_text());
        assert_eq!(pipe.total_display_rows(), 3);

        let hunks = histogram_diff_lines("a\nb\n", "a\nc\n");
        assert_eq!(hunks.len(), 1);

        let hits = fuzzy_match_items("ab", &["alpha_beta", "zzz"], 5);
        assert_eq!(hits.len(), 1);
    }
}
