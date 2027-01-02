//! Outer Ring-2 (`AGPL-3.0-only`) desktop/application shell workspace boundary.
//!
//! Dependencies flow strictly unidirectionally from `ring2/*` into Ring-1 `crates/*`
//! (`Apache-2.0`). Ring-1 crates must never depend on `ring2/*`.

#![forbid(unsafe_code)]

/// Returns the canonical crate identifier for the Ring-2 shell boundary crate.
#[must_use]
pub fn crate_id() -> &'static str {
    "interlinked-ring2-shell"
}

/// Returns the Ring-1 `interlinked-core` crate version linked across the unidirectional
/// `ring2/* -> crates/*` boundary.
#[must_use]
pub fn ring1_core_id() -> &'static str {
    interlinked_core::VERSION
}

#[cfg(test)]
mod tests {
    use super::{crate_id, ring1_core_id};

    #[test]
    fn exposes_ring2_and_ring1_identifiers() {
        assert_eq!(crate_id(), "interlinked-ring2-shell");
        assert_eq!(ring1_core_id(), interlinked_core::VERSION);
        assert!(!ring1_core_id().is_empty());
    }
}
