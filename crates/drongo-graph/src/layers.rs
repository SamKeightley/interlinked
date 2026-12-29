//! Commutative DAW Layer algebra (`compose_layers` with `Mute`/`Solo` toggles, conflict-free
//! location/trivia commutation, and zero-marker [`SuperpositionFork`] emission) and
//! cross-layer Contract-Cone drift detection (`detect_contract_cone_drift`).

use std::collections::{BTreeMap, BTreeSet};

use drongo_syntax::SymbolId;
use interlinked_crypto::blake3_hash;

/// Atomic per-symbol delta stored on a [`LayerTrack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolDelta {
    pub symbol_id: SymbolId,
    pub location_path: Option<String>,
    pub new_contract_hash: Option<[u8; 32]>,
    pub new_body: Option<String>,
    pub new_trivia: Option<String>,
    pub callees: Vec<SymbolId>,
}

/// Named parallel DAW Layer track (`T_effective = T_0 (+) Sum_{active(S_i)} Delta(S_i)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerTrack {
    pub id: [u8; 32],
    pub name: String,
    pub muted: bool,
    pub solo: bool,
    pub deltas: BTreeMap<SymbolId, SymbolDelta>,
}

/// Marker-free superposition fork materialized when two active layers mutate the same
/// `SymbolId` body to distinct implementations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuperpositionFork {
    pub symbol_id: SymbolId,
    /// `(layer_name, body_source)` pairs across conflicting active layers.
    pub variants: Vec<(String, String)>,
}

impl SuperpositionFork {
    /// Computes a deterministic BLAKE3 digest over `(symbol_id, variants)`.
    #[must_use]
    pub fn fork_digest(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.symbol_id.0.to_le_bytes());
        for (layer, body) in &self.variants {
            buf.extend_from_slice(&(layer.len() as u64).to_le_bytes());
            buf.extend_from_slice(layer.as_bytes());
            buf.extend_from_slice(&(body.len() as u64).to_le_bytes());
            buf.extend_from_slice(body.as_bytes());
        }
        blake3_hash(&buf)
    }
}

/// Result of composing active [`LayerTrack`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    Clean(BTreeMap<SymbolId, SymbolDelta>),
    Superposition {
        clean: BTreeMap<SymbolId, SymbolDelta>,
        forks: Vec<SuperpositionFork>,
    },
}

/// Warning emitted when one layer alters `callee`'s contract hash while another layer
/// edits a `caller` referencing `callee` against the old contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractDriftWarning {
    pub callee: SymbolId,
    pub caller: SymbolId,
}

/// Composes `tracks` respecting DAW `solo` and `muted` switches.
///
/// - If any track has `solo == true`, only tracks with `solo && !muted` are active.
/// - Otherwise, all tracks with `!muted` are active.
/// - Relocating `location_path` or editing `new_trivia` commutes conflict-free with `new_body` edits.
/// - Emits a zero-marker [`SuperpositionFork`] strictly when two or more active layers mutate
///   the same `SymbolId`'s `new_body` to *different* strings.
#[must_use]
pub fn compose_layers(tracks: &[LayerTrack]) -> MergeOutcome {
    let active = filter_active_tracks(tracks);
    let mut per_symbol: BTreeMap<SymbolId, Vec<(&str, &SymbolDelta)>> = BTreeMap::new();
    for track in active {
        for (&sym_id, delta) in &track.deltas {
            per_symbol
                .entry(sym_id)
                .or_default()
                .push((track.name.as_str(), delta));
        }
    }

    let mut clean = BTreeMap::new();
    let mut forks = Vec::new();

    for (symbol_id, entries) in per_symbol {
        match merge_symbol_entries(symbol_id, &entries) {
            Ok(merged_delta) => {
                clean.insert(symbol_id, merged_delta);
            }
            Err(fork) => {
                forks.push(fork);
            }
        }
    }

    if forks.is_empty() {
        MergeOutcome::Clean(clean)
    } else {
        MergeOutcome::Superposition { clean, forks }
    }
}

/// Detects cross-layer Contract-Cone drift where one layer mutates `callee.new_contract_hash`
/// while the other layer edits a `caller` referencing `callee`.
#[must_use]
pub fn detect_contract_cone_drift(a: &LayerTrack, b: &LayerTrack) -> Vec<ContractDriftWarning> {
    let mut pairs = BTreeSet::new();
    collect_directional_drift(a, b, &mut pairs);
    collect_directional_drift(b, a, &mut pairs);
    pairs
        .into_iter()
        .map(|(callee, caller)| ContractDriftWarning { callee, caller })
        .collect()
}

fn filter_active_tracks(tracks: &[LayerTrack]) -> Vec<&LayerTrack> {
    let any_solo = tracks.iter().any(|t| t.solo);
    tracks
        .iter()
        .filter(|t| {
            if any_solo {
                t.solo && !t.muted
            } else {
                !t.muted
            }
        })
        .collect()
}

fn merge_symbol_entries(
    symbol_id: SymbolId,
    entries: &[(&str, &SymbolDelta)],
) -> Result<SymbolDelta, SuperpositionFork> {
    if let Some(fork) = detect_body_superposition(symbol_id, entries) {
        return Err(fork);
    }

    let mut location_path = None;
    let mut new_contract_hash = None;
    let mut new_body = None;
    let mut new_trivia = None;
    let mut callees: Vec<SymbolId> = Vec::new();

    for &(_, delta) in entries {
        if let Some(ref loc) = delta.location_path {
            location_path = Some(loc.clone());
        }
        if let Some(ch) = delta.new_contract_hash {
            new_contract_hash = Some(ch);
        }
        if let Some(ref body) = delta.new_body {
            new_body = Some(body.clone());
            callees.clone_from(&delta.callees);
        } else {
            extend_unique_callees(&mut callees, &delta.callees);
        }
        if let Some(ref trivia) = delta.new_trivia {
            new_trivia = Some(trivia.clone());
        }
    }

    Ok(SymbolDelta {
        symbol_id,
        location_path,
        new_contract_hash,
        new_body,
        new_trivia,
        callees,
    })
}

fn detect_body_superposition(
    symbol_id: SymbolId,
    entries: &[(&str, &SymbolDelta)],
) -> Option<SuperpositionFork> {
    let mut body_variants: Vec<(String, String)> = Vec::new();
    let mut distinct_bodies = false;

    for &(layer_name, delta) in entries {
        if let Some(ref body) = delta.new_body {
            if let Some((_, first_body)) = body_variants.first()
                && first_body != body
            {
                distinct_bodies = true;
            }
            body_variants.push((layer_name.to_string(), body.clone()));
        }
    }
    distinct_bodies.then_some(SuperpositionFork {
        symbol_id,
        variants: body_variants,
    })
}

fn extend_unique_callees(dst: &mut Vec<SymbolId>, extra: &[SymbolId]) {
    for &id in extra {
        if !dst.contains(&id) {
            dst.push(id);
        }
    }
}

fn collect_directional_drift(
    changer: &LayerTrack,
    consumer: &LayerTrack,
    out: &mut BTreeSet<(SymbolId, SymbolId)>,
) {
    for (&callee_id, callee_delta) in &changer.deltas {
        let Some(new_hash) = callee_delta.new_contract_hash else {
            continue;
        };
        let consumer_synced = consumer
            .deltas
            .get(&callee_id)
            .and_then(|d| d.new_contract_hash)
            .is_some_and(|h| h == new_hash);
        if consumer_synced {
            continue;
        }
        for (&caller_id, caller_delta) in &consumer.deltas {
            if caller_id != callee_id && caller_delta.callees.contains(&callee_id) {
                out.insert((callee_id, caller_id));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_track(name: &str, muted: bool, solo: bool, deltas: Vec<SymbolDelta>) -> LayerTrack {
        let mut map = BTreeMap::new();
        for d in deltas {
            map.insert(d.symbol_id, d);
        }
        LayerTrack {
            id: blake3_hash(name.as_bytes()),
            name: name.to_string(),
            muted,
            solo,
            deltas: map,
        }
    }

    #[test]
    fn location_move_and_trivia_commute_with_body_edit() {
        let sym = SymbolId(42);
        let callee = SymbolId(99);
        let track_move = make_track(
            "refactor-move",
            false,
            false,
            vec![SymbolDelta {
                symbol_id: sym,
                location_path: Some("src/auth/session.rs".to_string()),
                new_contract_hash: None,
                new_body: None,
                new_trivia: Some("/// Updated doc comment\n".to_string()),
                callees: vec![],
            }],
        );
        let track_body = make_track(
            "feature-body",
            false,
            false,
            vec![SymbolDelta {
                symbol_id: sym,
                location_path: None,
                new_contract_hash: None,
                new_body: Some("pub fn verify() -> bool { true }".to_string()),
                new_trivia: None,
                callees: vec![callee],
            }],
        );

        let outcome = compose_layers(&[track_move, track_body]);
        let MergeOutcome::Clean(merged) = outcome else {
            panic!("expected clean commutative merge");
        };
        let d = merged.get(&sym).unwrap();
        assert_eq!(d.location_path.as_deref(), Some("src/auth/session.rs"));
        assert_eq!(
            d.new_body.as_deref(),
            Some("pub fn verify() -> bool { true }")
        );
        assert_eq!(d.new_trivia.as_deref(), Some("/// Updated doc comment\n"));
        assert_eq!(d.callees, vec![callee]);
    }

    #[test]
    fn conflicting_body_edits_emit_marker_free_superposition_and_respect_mute_solo() {
        let sym_conflict = SymbolId(1);
        let sym_clean = SymbolId(2);

        let track_a = make_track(
            "layer-a",
            false,
            false,
            vec![
                SymbolDelta {
                    symbol_id: sym_conflict,
                    location_path: None,
                    new_contract_hash: None,
                    new_body: Some("fn calc() -> i32 { 10 }".to_string()),
                    new_trivia: None,
                    callees: vec![],
                },
                SymbolDelta {
                    symbol_id: sym_clean,
                    location_path: None,
                    new_contract_hash: None,
                    new_body: Some("fn helper() {}".to_string()),
                    new_trivia: None,
                    callees: vec![],
                },
            ],
        );
        let mut track_b = make_track(
            "layer-b",
            false,
            false,
            vec![SymbolDelta {
                symbol_id: sym_conflict,
                location_path: None,
                new_contract_hash: None,
                new_body: Some("fn calc() -> i32 { 20 }".to_string()),
                new_trivia: None,
                callees: vec![],
            }],
        );

        match compose_layers(&[track_a.clone(), track_b.clone()]) {
            MergeOutcome::Superposition { clean, forks } => {
                assert!(clean.contains_key(&sym_clean));
                assert!(!clean.contains_key(&sym_conflict));
                assert_eq!(forks.len(), 1);
                assert_eq!(forks[0].symbol_id, sym_conflict);
                assert_eq!(forks[0].variants.len(), 2);
                assert_ne!(forks[0].fork_digest(), [0u8; 32]);
            }
            MergeOutcome::Clean(_) => panic!("expected SuperpositionFork"),
        }

        // Muting track_b resolves the conflict cleanly.
        track_b.muted = true;
        assert!(matches!(
            compose_layers(&[track_a.clone(), track_b.clone()]),
            MergeOutcome::Clean(_)
        ));

        // Soloing unmuted track_b isolates only track_b.
        track_b.muted = false;
        track_b.solo = true;
        match compose_layers(&[track_a, track_b]) {
            MergeOutcome::Clean(clean) => {
                assert!(!clean.contains_key(&sym_clean));
                assert_eq!(
                    clean[&sym_conflict].new_body.as_deref(),
                    Some("fn calc() -> i32 { 20 }")
                );
            }
            MergeOutcome::Superposition { .. } => panic!("solo track must not conflict"),
        }
    }

    #[test]
    fn detects_bidirectional_contract_cone_drift() {
        let callee = SymbolId(10);
        let caller = SymbolId(20);

        let track_sig = make_track(
            "api-change",
            false,
            false,
            vec![SymbolDelta {
                symbol_id: callee,
                location_path: None,
                new_contract_hash: Some([0xAB; 32]),
                new_body: Some("pub fn auth(v2: u64) {}".to_string()),
                new_trivia: None,
                callees: vec![],
            }],
        );
        let track_caller = make_track(
            "new-endpoint",
            false,
            false,
            vec![SymbolDelta {
                symbol_id: caller,
                location_path: None,
                new_contract_hash: None,
                new_body: Some("pub fn route() { auth(1); }".to_string()),
                new_trivia: None,
                callees: vec![callee],
            }],
        );

        let warnings_ab = detect_contract_cone_drift(&track_sig, &track_caller);
        let warnings_ba = detect_contract_cone_drift(&track_caller, &track_sig);
        assert_eq!(warnings_ab, vec![ContractDriftWarning { callee, caller }]);
        assert_eq!(warnings_ab, warnings_ba);
    }
}
