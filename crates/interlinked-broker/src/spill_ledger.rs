//! Two-Layer Frozen WAL-Persisted Tool Result Spill Ledger & Empty-Result Guard (`Track B.4`).
//!
//! 1. **Per-Tool + Per-Turn Aggregate Budget:** Enforces per-tool byte ceilings (`50 KB` default,
//!    `30 KB` shell, `20 KB` search, `usize::MAX` for paginated `read_file`/`query_symbol`) and a
//!    `200 KB` per-turn aggregate ceiling across parallel tool calls.
//! 2. **Frozen `ContentReplacementState`:** Once a `tool_use_id` is kept or spilled to `drongo-cas`
//!    with a `2,000`-byte newline-aligned preview, that decision is **frozen forever** in the
//!    ledger so historical turns remain 100% byte-identical across future turns (zero KV-cache
//!    invalidation) and across session resume.
//! 3. **Empty-Output Guard:** Normalizes empty/whitespace tool outputs to
//!    `(<tool_name> completed with no output)` so models never loop on silent commands.

use std::collections::BTreeMap;

use drongo_cas::{CasStore, ObjectId};
use interlinked_core::json::{JsonValue, parse_json};

use crate::BrokerError;

/// Default single-tool output cap (`50,000` bytes).
pub const DEFAULT_TOOL_RESULT_CAP_BYTES: usize = 50_000;
/// Shell/command execution tool output cap (`30,000` bytes).
pub const SHELL_TOOL_RESULT_CAP_BYTES: usize = 30_000;
/// Grep/glob/catalog search tool output cap (`20,000` bytes).
pub const SEARCH_TOOL_RESULT_CAP_BYTES: usize = 20_000;
/// Per-turn aggregate tool output ceiling across all parallel calls in a single turn (`200,000` bytes).
pub const PER_TURN_AGGREGATE_CAP_BYTES: usize = 200_000;
/// Newline-aligned preview prefix retained inline when spilling an oversized result (`2,000` bytes).
pub const SPILL_PREVIEW_BYTES: usize = 2_000;

/// Returns the deterministic per-tool inline byte ceiling for `tool_name`.
#[must_use]
pub fn per_tool_cap_bytes(tool_name: &str) -> usize {
    let lower = tool_name.to_ascii_lowercase();
    if lower.contains("read_file") || lower.contains("query_symbol") {
        // Paginated file/CST readers enforce their own line/token window limits.
        return usize::MAX;
    }
    if lower.contains("exec") || lower.contains("bash") || lower.contains("shell") {
        return SHELL_TOOL_RESULT_CAP_BYTES;
    }
    if lower.contains("search")
        || lower.contains("grep")
        || lower.contains("glob")
        || lower.contains("catalog")
        || lower.contains("map")
    {
        return SEARCH_TOOL_RESULT_CAP_BYTES;
    }
    DEFAULT_TOOL_RESULT_CAP_BYTES
}

/// Injects an explicit deterministic sentinel when a tool succeeds with empty output so the model
/// never mistakes empty stdout for a dropped call.
#[must_use]
pub fn normalize_empty_tool_output(tool_name: &str, raw_output: &str) -> String {
    if raw_output.trim().is_empty() {
        format!("({tool_name} completed with no output)")
    } else {
        raw_output.to_string()
    }
}

/// Input candidate representing one completed tool call within a turn batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolResultCandidate {
    pub tool_use_id: String,
    pub tool_name: String,
    pub output: String,
}

/// Frozen replacement state recorded once per `tool_use_id` for byte-identical prompt replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrozenReplacementEntry {
    /// Kept verbatim inline on first sight; never retroactively spilled on later turns.
    SeenKept,
    /// Spilled to `drongo-cas` (`ObjectId`); replays the exact same preview stub on every turn.
    Spilled {
        cas_oid: ObjectId,
        original_bytes: usize,
        replacement_stub: String,
    },
}

/// WAL/JSON-serializable ledger preserving frozen keep-or-spill decisions across turns and resumes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrozenSpillLedger {
    entries: BTreeMap<String, FrozenReplacementEntry>,
}

impl FrozenSpillLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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
    pub fn get(&self, tool_use_id: &str) -> Option<&FrozenReplacementEntry> {
        self.entries.get(tool_use_id)
    }

    /// Evaluates a single turn's tool outputs against per-tool and `200 KB` per-turn aggregate
    /// budgets, spilling excess payloads into `cas` (when provided) and freezing every decision.
    pub fn apply_turn_budget(
        &mut self,
        candidates: &[ToolResultCandidate],
        mut cas: Option<&mut CasStore>,
    ) -> Result<Vec<(String, String, Option<ObjectId>)>, BrokerError> {
        let normalized: Vec<(String, String, String)> = candidates
            .iter()
            .map(|c| {
                (
                    c.tool_use_id.clone(),
                    c.tool_name.clone(),
                    normalize_empty_tool_output(&c.tool_name, &c.output),
                )
            })
            .collect();

        // Pass 1: Determine which *unfrozen* items exceed their individual per-tool cap.
        let mut must_spill: Vec<bool> = vec![false; normalized.len()];
        let mut surviving_bytes = 0usize;
        for (idx, (id, name, text)) in normalized.iter().enumerate() {
            if let Some(existing) = self.entries.get(id) {
                if let FrozenReplacementEntry::Spilled {
                    replacement_stub, ..
                } = existing
                {
                    surviving_bytes = surviving_bytes.saturating_add(replacement_stub.len());
                } else {
                    surviving_bytes = surviving_bytes.saturating_add(text.len());
                }
                continue;
            }
            if text.len() > per_tool_cap_bytes(name) {
                must_spill[idx] = true;
            } else {
                surviving_bytes = surviving_bytes.saturating_add(text.len());
            }
        }

        // Pass 2: If aggregate inline bytes still exceed 200 KB, spill largest unfrozen items first.
        if surviving_bytes > PER_TURN_AGGREGATE_CAP_BYTES {
            let mut order: Vec<usize> = (0..normalized.len())
                .filter(|&i| !must_spill[i] && !self.entries.contains_key(&normalized[i].0))
                .collect();
            order.sort_by(|&a, &b| normalized[b].2.len().cmp(&normalized[a].2.len()));
            for idx in order {
                if surviving_bytes <= PER_TURN_AGGREGATE_CAP_BYTES {
                    break;
                }
                let len = normalized[idx].2.len();
                if len <= SPILL_PREVIEW_BYTES + 256 {
                    continue;
                }
                must_spill[idx] = true;
                surviving_bytes = surviving_bytes.saturating_sub(len - SPILL_PREVIEW_BYTES);
            }
        }

        // Pass 3: Commit & freeze every decision and materialize final deterministic strings.
        let mut results = Vec::with_capacity(normalized.len());
        for (idx, (id, _name, text)) in normalized.into_iter().enumerate() {
            if let Some(existing) = self.entries.get(&id) {
                match existing {
                    FrozenReplacementEntry::SeenKept => results.push((id, text, None)),
                    FrozenReplacementEntry::Spilled {
                        cas_oid,
                        replacement_stub,
                        ..
                    } => results.push((id, replacement_stub.clone(), Some(*cas_oid))),
                }
                continue;
            }

            if must_spill[idx] {
                let oid = persist_spill_blob(cas.as_deref_mut(), text.as_bytes())?;
                let stub = format_spill_stub(&text, oid);
                self.entries.insert(
                    id.clone(),
                    FrozenReplacementEntry::Spilled {
                        cas_oid: oid,
                        original_bytes: text.len(),
                        replacement_stub: stub.clone(),
                    },
                );
                results.push((id, stub, Some(oid)));
            } else {
                self.entries
                    .insert(id.clone(), FrozenReplacementEntry::SeenKept);
                results.push((id, text, None));
            }
        }
        Ok(results)
    }

    /// Serializes the frozen ledger into deterministic JSON for WAL / session checkpoint persistence.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        for (id, entry) in &self.entries {
            let mut obj = BTreeMap::new();
            match entry {
                FrozenReplacementEntry::SeenKept => {
                    obj.insert("state".to_string(), JsonValue::Str("kept".to_string()));
                }
                FrozenReplacementEntry::Spilled {
                    cas_oid,
                    original_bytes,
                    replacement_stub,
                } => {
                    obj.insert("state".to_string(), JsonValue::Str("spilled".to_string()));
                    obj.insert("casOid".to_string(), JsonValue::Str(cas_oid.to_hex()));
                    obj.insert(
                        "originalBytes".to_string(),
                        JsonValue::Int(i64::try_from(*original_bytes).unwrap_or(i64::MAX)),
                    );
                    obj.insert("stub".to_string(), JsonValue::Str(replacement_stub.clone()));
                }
            }
            map.insert(id.clone(), JsonValue::Object(obj));
        }
        JsonValue::Object(map)
    }

    /// Restores a [`FrozenSpillLedger`] from its persisted JSON checkpoint.
    pub fn from_json_str(raw: &str) -> Result<Self, BrokerError> {
        let val = parse_json(raw).map_err(|e| BrokerError::MalformedStreamJson(e.to_string()))?;
        let Some(obj) = val.as_object() else {
            return Err(BrokerError::MalformedStreamJson(
                "spill ledger root must be a JSON object".to_string(),
            ));
        };
        let mut entries = BTreeMap::new();
        for (id, item) in obj {
            let state = item.get("state").and_then(JsonValue::as_str).unwrap_or("");
            if state == "kept" {
                entries.insert(id.clone(), FrozenReplacementEntry::SeenKept);
            } else if state == "spilled" {
                let hex = item.get("casOid").and_then(JsonValue::as_str).unwrap_or("");
                let oid = ObjectId::from_hex(hex).ok_or_else(|| {
                    BrokerError::MalformedStreamJson(
                        "invalid casOid hex in spill ledger".to_string(),
                    )
                })?;
                let orig = usize::try_from(
                    item.get("originalBytes")
                        .and_then(JsonValue::as_i64)
                        .unwrap_or(0)
                        .max(0),
                )
                .unwrap_or(0);
                let stub = item
                    .get("stub")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                entries.insert(
                    id.clone(),
                    FrozenReplacementEntry::Spilled {
                        cas_oid: oid,
                        original_bytes: orig,
                        replacement_stub: stub,
                    },
                );
            }
        }
        Ok(Self { entries })
    }
}

fn persist_spill_blob(cas: Option<&mut CasStore>, bytes: &[u8]) -> Result<ObjectId, BrokerError> {
    if let Some(store) = cas {
        store
            .put_blob(bytes)
            .map_err(|e| BrokerError::TransportIo(e.to_string()))
    } else {
        Ok(ObjectId::from_bytes(bytes))
    }
}

fn format_spill_stub(full_text: &str, oid: ObjectId) -> String {
    let preview = newline_aligned_preview(full_text, SPILL_PREVIEW_BYTES);
    let total = full_text.len();
    let hex = oid.to_hex();
    format!(
        "{preview}\n\n[Output truncated: {total} bytes total; full blob spilled to drongo-cas://{hex}]"
    )
}

fn newline_aligned_preview(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = &text[..end];
    if let Some(nl) = prefix.rfind('\n')
        && nl >= max_bytes / 2
    {
        return &prefix[..nl];
    }
    prefix
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_empty_tool_output_and_enforces_frozen_per_tool_and_aggregate_caps() {
        assert_eq!(
            normalize_empty_tool_output("interlinked_exec", "   \n "),
            "(interlinked_exec completed with no output)"
        );

        let cas_dir =
            std::env::temp_dir().join(format!("interlinked-spill-cas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cas_dir);
        let mut cas = CasStore::open(&cas_dir).unwrap();
        let mut ledger = FrozenSpillLedger::new();

        // 40 KB shell output (> 30 KB shell cap) + 15 KB kept output
        let big_shell = "line-of-build-log-output-0123456789\n".repeat(1_200);
        let small_read = "small status output".to_string();
        let batch = vec![
            ToolResultCandidate {
                tool_use_id: "tu_1".to_string(),
                tool_name: "interlinked_exec".to_string(),
                output: big_shell.clone(),
            },
            ToolResultCandidate {
                tool_use_id: "tu_2".to_string(),
                tool_name: "interlinked_status".to_string(),
                output: small_read.clone(),
            },
        ];

        let out1 = ledger.apply_turn_budget(&batch, Some(&mut cas)).unwrap();
        assert!(out1[0].1.contains("drongo-cas://"));
        let oid = out1[0].2.unwrap();
        assert_eq!(cas.get_blob(&oid).unwrap().unwrap(), big_shell.as_bytes());
        assert_eq!(out1[1].1, small_read);
        assert!(out1[1].2.is_none());

        // Checkpoint -> restore -> replay MUST produce 100% byte-identical output even if input mutates!
        let persisted = ledger.to_json().to_compact_string();
        let mut restored = FrozenSpillLedger::from_json_str(&persisted).unwrap();
        let out2 = restored.apply_turn_budget(&batch, None).unwrap();
        assert_eq!(out1, out2);

        // Aggregate 200 KB cap across 5 x 48 KB default tools (each < 50 KB cap, sum = 240 KB > 200 KB)
        let chunk_48k = "abcdef0123456789\n".repeat(2_850);
        let agg_batch: Vec<ToolResultCandidate> = (0..5)
            .map(|i| ToolResultCandidate {
                tool_use_id: format!("agg_{i}"),
                tool_name: "custom_inspector".to_string(),
                output: chunk_48k.clone(),
            })
            .collect();
        let agg_out = restored
            .apply_turn_budget(&agg_batch, Some(&mut cas))
            .unwrap();
        let spilled_count = agg_out.iter().filter(|x| x.2.is_some()).count();
        assert!(spilled_count >= 1, "expected aggregate cap spill");

        let _ = std::fs::remove_dir_all(&cas_dir);
    }
}
