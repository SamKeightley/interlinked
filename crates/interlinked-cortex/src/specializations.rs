//! 12-Pillar Molecular Specializations Catalog (`templates/specializations.json` v1.2)
//! mapping composite CS/SE crafts onto `PrimitiveSet([u64; 4])` bitmasks and anti-dogma bounds.

use std::collections::{BTreeMap, BTreeSet};

use interlinked_core::json::{JsonValue, parse_json};

use crate::CortexError;
use crate::primitives_dag::{
    PrimitiveCode, PrimitiveSet, PrimitivesDag, load_kit_template_asset, parse_string_array,
    require_non_empty_str,
};

/// Canonical count of molecular specialization pillars in `v1.2`.
pub const EXPECTED_PILLAR_COUNT: usize = 12;

/// Metadata for one of the 12 foundational CS/SE specialization pillars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecializationPillar {
    pub index: u8,
    pub id: String,
    pub name: String,
    pub theoretical_basis: String,
    pub causal_why: String,
    pub anti_dogma_boundary: String,
}

/// Compiled molecular specialization binding atomic primitives to causal laws and inversion bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecializationRecord {
    pub slug: String,
    pub pillar: String,
    pub composed_codes: Vec<PrimitiveCode>,
    pub composed_mask: PrimitiveSet,
    pub transitive_closure_mask: PrimitiveSet,
    pub theoretical_basis: String,
    pub causal_why: String,
    pub anti_dogma_boundary: String,
    pub ast_smell_signals: Vec<String>,
    pub jit_trigger_id: String,
    pub compiled_gate_ids: Vec<String>,
}

/// Validated catalog of all 12 specialization pillars and their composite craft records.
#[derive(Debug, Clone)]
pub struct SpecializationsCatalog {
    schema_version: String,
    pillars: Vec<SpecializationPillar>,
    pillars_by_id: BTreeMap<String, usize>,
    records: BTreeMap<String, SpecializationRecord>,
}

impl SpecializationsCatalog {
    /// Parses and validates `templates/specializations.json` (`v1.2`) against `dag`:
    /// - verifies all 12 pillars (`1..=12`) with non-empty `antiDogmaBoundary`,
    /// - resolves every `composedOf` `"0xHHNN:slug"` entry against `dag` into [`PrimitiveSet`],
    /// - enforces non-empty `antiDogmaBoundary` on every specialization record.
    pub fn from_json_str(raw: &str, dag: &PrimitivesDag) -> Result<Self, CortexError> {
        let root = parse_json(raw)?;
        let Some(root_obj) = root.as_object() else {
            return Err(CortexError::InvalidSchema(
                "specializations.json root must be a JSON object".to_string(),
            ));
        };
        let schema_version = root_obj
            .get("schemaVersion")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        if !schema_version.starts_with("1.2") {
            return Err(CortexError::InvalidSchema(format!(
                "expected specializations.json schemaVersion 1.2.x, got '{schema_version}'"
            )));
        }

        let (pillars, pillars_by_id) = parse_and_validate_pillars(root_obj)?;
        let Some(specs_obj) = root_obj
            .get("specializations")
            .and_then(JsonValue::as_object)
        else {
            return Err(CortexError::InvalidSchema(
                "specializations.json missing 'specializations' object".to_string(),
            ));
        };
        if specs_obj.is_empty() {
            return Err(CortexError::InvalidSchema(
                "specializations.json 'specializations' cannot be empty".to_string(),
            ));
        }

        let mut records = BTreeMap::new();
        for (slug, val) in specs_obj {
            let rec = parse_specialization_record(slug, val, &pillars_by_id, dag)?;
            records.insert(slug.clone(), rec);
        }

        Ok(Self {
            schema_version,
            pillars,
            pillars_by_id,
            records,
        })
    }

    /// Loads `templates/specializations.json` from embedded registry assets or disk fallback.
    pub fn load_embedded(dag: &PrimitivesDag) -> Result<Self, CortexError> {
        let raw = load_kit_template_asset("templates/specializations.json")?;
        Self::from_json_str(&raw, dag)
    }

    #[must_use]
    pub fn schema_version(&self) -> &str {
        &self.schema_version
    }

    #[must_use]
    pub fn pillars(&self) -> &[SpecializationPillar] {
        &self.pillars
    }

    #[must_use]
    pub fn get_pillar(&self, id: &str) -> Option<&SpecializationPillar> {
        let &idx = self.pillars_by_id.get(id)?;
        self.pillars.get(idx)
    }

    #[must_use]
    pub fn specializations(&self) -> &BTreeMap<String, SpecializationRecord> {
        &self.records
    }

    #[must_use]
    pub fn get(&self, slug: &str) -> Option<&SpecializationRecord> {
        self.records.get(slug)
    }

    /// Returns specializations overlapping `active_mask`, ordered by descending overlap bit count.
    #[must_use]
    pub fn match_by_primitives(&self, active_mask: PrimitiveSet) -> Vec<&SpecializationRecord> {
        let mut hits: Vec<(u32, &SpecializationRecord)> = self
            .records
            .values()
            .filter_map(|rec| {
                let overlap = rec.composed_mask.intersect(active_mask).count_ones();
                (overlap > 0).then_some((overlap, rec))
            })
            .collect();
        hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.slug.cmp(&b.1.slug)));
        hits.into_iter().map(|(_, rec)| rec).collect()
    }
}

fn parse_and_validate_pillars(
    root_obj: &BTreeMap<String, JsonValue>,
) -> Result<(Vec<SpecializationPillar>, BTreeMap<String, usize>), CortexError> {
    let Some(arr) = root_obj.get("pillars").and_then(JsonValue::as_array) else {
        return Err(CortexError::InvalidSchema(
            "specializations.json missing 'pillars' array".to_string(),
        ));
    };
    if arr.len() != EXPECTED_PILLAR_COUNT {
        return Err(CortexError::InvalidSchema(format!(
            "expected exactly {EXPECTED_PILLAR_COUNT} pillars, found {}",
            arr.len()
        )));
    }

    let mut pillars = Vec::with_capacity(EXPECTED_PILLAR_COUNT);
    let mut seen_indices = BTreeSet::new();
    let mut by_id = BTreeMap::new();

    for item in arr {
        let Some(obj) = item.as_object() else {
            return Err(CortexError::InvalidSchema(
                "pillar entry must be a JSON object".to_string(),
            ));
        };
        let idx_raw = obj.get("index").and_then(JsonValue::as_i64).unwrap_or(0);
        if !(1..=12).contains(&idx_raw) {
            return Err(CortexError::InvalidSchema(format!(
                "pillar index {idx_raw} outside 1..=12"
            )));
        }
        let index = idx_raw as u8;
        if !seen_indices.insert(index) {
            return Err(CortexError::InvalidSchema(format!(
                "duplicate pillar index {index}"
            )));
        }
        let id = require_non_empty_str(obj, "id", "pillar")?.to_string();
        let name = require_non_empty_str(obj, "name", &id)?.to_string();
        let theoretical_basis = require_non_empty_str(obj, "theoreticalBasis", &id)?.to_string();
        let causal_why = require_non_empty_str(obj, "causalWhy", &id)?.to_string();
        let anti_dogma_boundary = require_non_empty_str(obj, "antiDogmaBoundary", &id)?.to_string();

        if by_id.contains_key(&id) {
            return Err(CortexError::InvalidSchema(format!(
                "duplicate pillar id '{id}'"
            )));
        }
        pillars.push(SpecializationPillar {
            index,
            id,
            name,
            theoretical_basis,
            causal_why,
            anti_dogma_boundary,
        });
    }

    pillars.sort_by_key(|p| p.index);
    for (pos, p) in pillars.iter().enumerate() {
        by_id.insert(p.id.clone(), pos);
    }
    Ok((pillars, by_id))
}

fn parse_specialization_record(
    slug: &str,
    val: &JsonValue,
    pillars_by_id: &BTreeMap<String, usize>,
    dag: &PrimitivesDag,
) -> Result<SpecializationRecord, CortexError> {
    let Some(obj) = val.as_object() else {
        return Err(CortexError::InvalidSchema(format!(
            "specialization '{slug}' must be a JSON object"
        )));
    };
    let pillar = require_non_empty_str(obj, "pillar", slug)?.to_string();
    if !pillars_by_id.contains_key(&pillar) {
        return Err(CortexError::InvalidSchema(format!(
            "specialization '{slug}' references unknown pillar '{pillar}'"
        )));
    }
    let composed_entries = parse_string_array(obj, "composedOf", slug, true)?;
    if composed_entries.is_empty() {
        return Err(CortexError::InvalidSchema(format!(
            "specialization '{slug}' must compose at least one primitive"
        )));
    }

    let (composed_codes, composed_mask, transitive_closure_mask) =
        resolve_composed_primitives(slug, &composed_entries, dag)?;

    let theoretical_basis = require_non_empty_str(obj, "theoreticalBasis", slug)?.to_string();
    let causal_why = require_non_empty_str(obj, "causalWhy", slug)?.to_string();
    let anti_dogma_boundary = require_non_empty_str(obj, "antiDogmaBoundary", slug)?.to_string();
    let ast_smell_signals = parse_string_array(obj, "astSmellSignals", slug, false)?;
    let jit_trigger_id = obj
        .get("jitTriggerId")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let compiled_gate_ids = parse_string_array(obj, "compiledGateIds", slug, false)?;

    Ok(SpecializationRecord {
        slug: slug.to_string(),
        pillar,
        composed_codes,
        composed_mask,
        transitive_closure_mask,
        theoretical_basis,
        causal_why,
        anti_dogma_boundary,
        ast_smell_signals,
        jit_trigger_id,
        compiled_gate_ids,
    })
}

fn resolve_composed_primitives(
    spec_slug: &str,
    entries: &[String],
    dag: &PrimitivesDag,
) -> Result<(Vec<PrimitiveCode>, PrimitiveSet, PrimitiveSet), CortexError> {
    let mut codes = Vec::with_capacity(entries.len());
    let mut direct_mask = PrimitiveSet::EMPTY;
    let mut closure_mask = PrimitiveSet::EMPTY;

    for raw in entries {
        let Some((hex_part, prim_slug)) = raw.split_once(':') else {
            return Err(CortexError::InvalidSchema(format!(
                "specialization '{spec_slug}' composedOf '{raw}' must use '0xHHNN:slug' format"
            )));
        };
        let Some(code) = PrimitiveCode::from_hex_str(hex_part) else {
            return Err(CortexError::InvalidSchema(format!(
                "specialization '{spec_slug}' has invalid hex code in '{raw}'"
            )));
        };
        let Some(node) = dag.get_by_slug(prim_slug.trim()) else {
            return Err(CortexError::InvalidSchema(format!(
                "specialization '{spec_slug}' references unknown primitive '{prim_slug}'"
            )));
        };
        if node.code != code {
            return Err(CortexError::InvalidSchema(format!(
                "specialization '{spec_slug}' code mismatch for '{prim_slug}': expected {}, got {code}",
                node.code
            )));
        }
        codes.push(code);
        direct_mask.insert(node.bit_index);
        closure_mask.insert(node.bit_index);
        closure_mask = closure_mask.union(node.transitive_prereq_mask);
    }

    Ok((codes, direct_mask, closure_mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_all_twelve_pillars_and_resolves_composed_bitmasks() {
        let dag = PrimitivesDag::load_embedded().unwrap();
        let catalog = SpecializationsCatalog::load_embedded(&dag).unwrap();
        assert_eq!(catalog.pillars().len(), 12);
        assert!(catalog.specializations().len() >= 20);

        for (i, pillar) in catalog.pillars().iter().enumerate() {
            assert_eq!(usize::from(pillar.index), i + 1);
            assert!(!pillar.anti_dogma_boundary.is_empty());
        }

        let pqc = catalog
            .get("dual-prf-pqc-hybrid-kem-and-implicit-rejection")
            .unwrap();
        assert_eq!(pqc.composed_mask.count_ones(), 4);
        assert!(
            pqc.transitive_closure_mask
                .satisfies_prereqs(pqc.composed_mask)
        );

        let matched = catalog.match_by_primitives(pqc.composed_mask);
        assert_eq!(
            matched[0].slug,
            "dual-prf-pqc-hybrid-kem-and-implicit-rejection"
        );
    }

    #[test]
    fn rejects_missing_pillars_code_mismatch_and_empty_anti_dogma() {
        let dag = PrimitivesDag::load_embedded().unwrap();
        let raw = load_kit_template_asset("templates/specializations.json").unwrap();

        let bad_anti_dogma = raw.replace(
            "\"antiDogmaBoundary\": \"Do not wrap independent",
            "\"antiDogmaBoundary\": \"   \",\n      \"unused\": \"Do not wrap independent",
        );
        assert!(SpecializationsCatalog::from_json_str(&bad_anti_dogma, &dag).is_err());

        let bad_code = raw.replace(
            "0x1700:adt-cardinality-minimization",
            "0x1799:adt-cardinality-minimization",
        );
        assert!(SpecializationsCatalog::from_json_str(&bad_code, &dag).is_err());

        let fewer_pillars = r#"{"schemaVersion":"1.2.0","pillars":[],"specializations":{}}"#;
        assert!(SpecializationsCatalog::from_json_str(fewer_pillars, &dag).is_err());
    }
}
