//! Sans-I/O lossless JSON serialization and validated deserialization for
//! [`ProjectWorkspace`] and [`BlockDoc`].

use std::collections::{BTreeMap, BTreeSet};

use interlinked_core::PrefixedId;
use interlinked_core::json::JsonValue;
use interlinked_cortex::WorkItemState;

use crate::blocks::{Block, BlockDoc, BlockId, BlockKind, work_item_state_label};
use crate::ideas::{IdeaCard, PmError};
use crate::work::{Cycle, GoalOkr, Module, ProjectWorkspace, SymbolLink, WorkItem};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

impl ProjectWorkspace {
    /// Losslessly serializes the entire workspace into a deterministic [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "ideas".to_string(),
            JsonValue::Array(self.ideas.ideas().values().map(idea_to_json).collect()),
        );
        root.insert(
            "goals".to_string(),
            JsonValue::Array(self.goals.values().map(goal_to_json).collect()),
        );
        root.insert(
            "cycles".to_string(),
            JsonValue::Array(self.cycles.values().map(cycle_to_json).collect()),
        );
        root.insert(
            "modules".to_string(),
            JsonValue::Array(self.modules.values().map(module_to_json).collect()),
        );
        root.insert(
            "items".to_string(),
            JsonValue::Array(self.items.values().map(work_item_to_json).collect()),
        );
        root.insert(
            "focus".to_string(),
            JsonValue::Array(
                self.focus
                    .items()
                    .iter()
                    .map(|id| JsonValue::Str(id.as_str().to_string()))
                    .collect(),
            ),
        );
        JsonValue::Object(root)
    }

    /// Deserializes a [`ProjectWorkspace`] from JSON, enforcing identifier syntax,
    /// `WorkItemState::validate()`, uniqueness constraints, and `FocusQueue` WIP limits.
    pub fn from_json(val: &JsonValue) -> Result<Self, PmError> {
        let obj = require_object(val, "workspace")?;
        let mut ws = Self::new();

        for entry in require_array(obj, "ideas")? {
            let card = idea_from_json(entry)?;
            ws.ideas.insert_restored_card(card)?;
        }
        for entry in require_array(obj, "goals")? {
            ws.add_goal(goal_from_json(entry)?)?;
        }
        for entry in require_array(obj, "cycles")? {
            ws.add_cycle(cycle_from_json(entry)?)?;
        }
        for entry in require_array(obj, "modules")? {
            ws.add_module(module_from_json(entry)?)?;
        }
        for entry in require_array(obj, "items")? {
            let item = work_item_from_json(entry)?;
            if ws.items.contains_key(&item.id) {
                return Err(PmError::DuplicateEntry(item.id.to_string()));
            }
            ws.upsert_item(item)?;
        }
        for entry in require_array(obj, "focus")? {
            let raw = entry.as_str().ok_or_else(|| {
                PmError::InvalidJson("focus queue entry must be a string".to_string())
            })?;
            let id = parse_prefixed_id(raw)?;
            ws.focus.push(id)?;
        }

        Ok(ws)
    }
}

impl BlockDoc {
    /// Losslessly serializes this [`BlockDoc`] (including block IDs, all [`BlockKind`]
    /// variants, and monotonic `next_id`) into a deterministic [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("next_id".to_string(), encode_u64(self.next_id()));
        root.insert(
            "blocks".to_string(),
            JsonValue::Array(self.blocks().iter().map(block_to_json).collect()),
        );
        JsonValue::Object(root)
    }

    /// Deserializes a [`BlockDoc`] from JSON, validating block kinds, duplicate IDs,
    /// symbol hashes, and monotonic `next_id`.
    pub fn from_json(val: &JsonValue) -> Result<Self, PmError> {
        let obj = require_object(val, "block_doc")?;
        let raw_blocks = require_array(obj, "blocks")?;

        let mut blocks = Vec::with_capacity(raw_blocks.len());
        let mut seen_ids = BTreeSet::new();
        let mut max_id: Option<u64> = None;

        for entry in raw_blocks {
            let block = block_from_json(entry)?;
            if !seen_ids.insert(block.id) {
                return Err(PmError::DuplicateEntry(format!("block {}", block.id.0)));
            }
            max_id = Some(max_id.map_or(block.id.0, |prev| prev.max(block.id.0)));
            blocks.push(block);
        }

        let min_next_id = max_id.map_or(1, |m| m.saturating_add(1)).max(1);
        let next_id = match obj.get("next_id") {
            Some(raw_next) => {
                let parsed = decode_u64(raw_next, "next_id")?;
                if parsed < min_next_id {
                    return Err(PmError::InvalidJson(format!(
                        "'next_id' ({parsed}) must be at least {min_next_id}"
                    )));
                }
                parsed
            }
            None => min_next_id,
        };

        Ok(Self::from_parts(blocks, next_id))
    }
}

fn idea_to_json(card: &IdeaCard) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "id".to_string(),
        JsonValue::Str(card.id.as_str().to_string()),
    );
    obj.insert("title".to_string(), JsonValue::Str(card.title.clone()));
    obj.insert("summary".to_string(), JsonValue::Str(card.summary.clone()));
    obj.insert(
        "tags".to_string(),
        JsonValue::Array(card.tags.iter().cloned().map(JsonValue::Str).collect()),
    );
    obj.insert("votes".to_string(), JsonValue::Int(i64::from(card.votes)));
    obj.insert(
        "promoted_work_item".to_string(),
        match &card.promoted_work_item {
            Some(id) => JsonValue::Str(id.as_str().to_string()),
            None => JsonValue::Null,
        },
    );
    JsonValue::Object(obj)
}

fn idea_from_json(val: &JsonValue) -> Result<IdeaCard, PmError> {
    let obj = require_object(val, "idea")?;
    let id = parse_prefixed_id(require_str(obj, "id")?)?;
    let title = require_str(obj, "title")?.to_string();
    let summary = require_str(obj, "summary")?.to_string();
    let tags = require_str_array(obj, "tags")?;
    let votes = decode_u32(require_field(obj, "votes")?, "votes")?;
    let promoted_work_item = match optional_str(obj, "promoted_work_item")? {
        Some(raw) => Some(parse_prefixed_id(raw)?),
        None => None,
    };
    Ok(IdeaCard {
        id,
        title,
        summary,
        tags,
        votes,
        promoted_work_item,
    })
}

fn goal_to_json(goal: &GoalOkr) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("id".to_string(), JsonValue::Str(goal.id.clone()));
    obj.insert("title".to_string(), JsonValue::Str(goal.title.clone()));
    obj.insert(
        "target_units".to_string(),
        JsonValue::Int(i64::from(goal.target_units)),
    );
    obj.insert(
        "completed_units".to_string(),
        JsonValue::Int(i64::from(goal.completed_units)),
    );
    JsonValue::Object(obj)
}

fn goal_from_json(val: &JsonValue) -> Result<GoalOkr, PmError> {
    let obj = require_object(val, "goal")?;
    Ok(GoalOkr {
        id: require_str(obj, "id")?.to_string(),
        title: require_str(obj, "title")?.to_string(),
        target_units: decode_u32(require_field(obj, "target_units")?, "target_units")?,
        completed_units: decode_u32(require_field(obj, "completed_units")?, "completed_units")?,
    })
}

fn cycle_to_json(cycle: &Cycle) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("id".to_string(), JsonValue::Str(cycle.id.clone()));
    obj.insert("name".to_string(), JsonValue::Str(cycle.name.clone()));
    obj.insert("start_epoch".to_string(), encode_u64(cycle.start_epoch));
    obj.insert("end_epoch".to_string(), encode_u64(cycle.end_epoch));
    JsonValue::Object(obj)
}

fn cycle_from_json(val: &JsonValue) -> Result<Cycle, PmError> {
    let obj = require_object(val, "cycle")?;
    Ok(Cycle {
        id: require_str(obj, "id")?.to_string(),
        name: require_str(obj, "name")?.to_string(),
        start_epoch: decode_u64(require_field(obj, "start_epoch")?, "start_epoch")?,
        end_epoch: decode_u64(require_field(obj, "end_epoch")?, "end_epoch")?,
    })
}

fn module_to_json(module: &Module) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("id".to_string(), JsonValue::Str(module.id.clone()));
    obj.insert("name".to_string(), JsonValue::Str(module.name.clone()));
    JsonValue::Object(obj)
}

fn module_from_json(val: &JsonValue) -> Result<Module, PmError> {
    let obj = require_object(val, "module")?;
    Ok(Module {
        id: require_str(obj, "id")?.to_string(),
        name: require_str(obj, "name")?.to_string(),
    })
}

fn work_item_to_json(item: &WorkItem) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "id".to_string(),
        JsonValue::Str(item.id.as_str().to_string()),
    );
    obj.insert("title".to_string(), JsonValue::Str(item.title.clone()));
    obj.insert("state".to_string(), work_item_state_to_json(&item.state));
    obj.insert("cycle_id".to_string(), opt_str_to_json(&item.cycle_id));
    obj.insert("module_id".to_string(), opt_str_to_json(&item.module_id));
    obj.insert("goal_id".to_string(), opt_str_to_json(&item.goal_id));
    obj.insert(
        "priority".to_string(),
        JsonValue::Int(i64::from(item.priority)),
    );
    obj.insert(
        "symbol_links".to_string(),
        JsonValue::Array(item.symbol_links.iter().map(symbol_link_to_json).collect()),
    );
    JsonValue::Object(obj)
}

fn work_item_from_json(val: &JsonValue) -> Result<WorkItem, PmError> {
    let obj = require_object(val, "work_item")?;
    let id = parse_prefixed_id(require_str(obj, "id")?)?;
    let title = require_str(obj, "title")?.to_string();
    let state = work_item_state_from_json(require_field(obj, "state")?)?;
    let cycle_id = optional_str(obj, "cycle_id")?.map(str::to_string);
    let module_id = optional_str(obj, "module_id")?.map(str::to_string);
    let goal_id = optional_str(obj, "goal_id")?.map(str::to_string);
    let priority = decode_u8(require_field(obj, "priority")?, "priority")?;
    let raw_links = require_array(obj, "symbol_links")?;
    let mut symbol_links = Vec::with_capacity(raw_links.len());
    for entry in raw_links {
        symbol_links.push(symbol_link_from_json(entry)?);
    }

    Ok(WorkItem {
        id,
        title,
        state,
        cycle_id,
        module_id,
        goal_id,
        priority,
        symbol_links,
    })
}

fn work_item_state_to_json(state: &WorkItemState) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "kind".to_string(),
        JsonValue::Str(work_item_state_label(state).to_string()),
    );
    match state {
        WorkItemState::Waiting { unblock_event } => {
            obj.insert(
                "unblock_event".to_string(),
                JsonValue::Str(unblock_event.clone()),
            );
        }
        WorkItemState::NeedsAnswer {
            question,
            recommendation,
        } => {
            obj.insert("question".to_string(), JsonValue::Str(question.clone()));
            obj.insert(
                "recommendation".to_string(),
                JsonValue::Str(recommendation.clone()),
            );
        }
        WorkItemState::NotStarted
        | WorkItemState::Working
        | WorkItemState::OnHold
        | WorkItemState::Merged
        | WorkItemState::Closed => {}
    }
    JsonValue::Object(obj)
}

fn work_item_state_from_json(val: &JsonValue) -> Result<WorkItemState, PmError> {
    let obj = require_object(val, "work_item.state")?;
    let kind = require_str(obj, "kind")?;
    let state = match kind {
        "not_started" => WorkItemState::NotStarted,
        "working" => WorkItemState::Working,
        "waiting" => WorkItemState::Waiting {
            unblock_event: require_str(obj, "unblock_event")?.to_string(),
        },
        "needs_answer" => WorkItemState::NeedsAnswer {
            question: require_str(obj, "question")?.to_string(),
            recommendation: require_str(obj, "recommendation")?.to_string(),
        },
        "on_hold" => WorkItemState::OnHold,
        "merged" => WorkItemState::Merged,
        "closed" => WorkItemState::Closed,
        other => {
            return Err(PmError::InvalidJson(format!(
                "unknown work_item.state kind '{other}'"
            )));
        }
    };
    state
        .validate()
        .map_err(|err| PmError::InvalidWorkItemState(err.to_string()))?;
    Ok(state)
}

fn symbol_link_to_json(link: &SymbolLink) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("path".to_string(), JsonValue::Str(link.path.clone()));
    obj.insert(
        "symbol_name".to_string(),
        JsonValue::Str(link.symbol_name.clone()),
    );
    obj.insert(
        "contract_hash".to_string(),
        JsonValue::Str(encode_hash_hex(&link.contract_hash)),
    );
    JsonValue::Object(obj)
}

fn symbol_link_from_json(val: &JsonValue) -> Result<SymbolLink, PmError> {
    let obj = require_object(val, "symbol_link")?;
    Ok(SymbolLink {
        path: require_str(obj, "path")?.to_string(),
        symbol_name: require_str(obj, "symbol_name")?.to_string(),
        contract_hash: decode_hash_hex(require_str(obj, "contract_hash")?, "contract_hash")?,
    })
}

fn block_to_json(block: &Block) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("id".to_string(), encode_u64(block.id.0));
    match &block.kind {
        BlockKind::Heading { level, text } => {
            obj.insert("kind".to_string(), JsonValue::Str("heading".to_string()));
            obj.insert("level".to_string(), JsonValue::Int(i64::from(*level)));
            obj.insert("text".to_string(), JsonValue::Str(text.clone()));
        }
        BlockKind::Paragraph(text) => {
            obj.insert("kind".to_string(), JsonValue::Str("paragraph".to_string()));
            obj.insert("text".to_string(), JsonValue::Str(text.clone()));
        }
        BlockKind::Todo { text, done } => {
            obj.insert("kind".to_string(), JsonValue::Str("todo".to_string()));
            obj.insert("text".to_string(), JsonValue::Str(text.clone()));
            obj.insert("done".to_string(), JsonValue::Bool(*done));
        }
        BlockKind::Code { lang, source } => {
            obj.insert("kind".to_string(), JsonValue::Str("code".to_string()));
            obj.insert("lang".to_string(), JsonValue::Str(lang.clone()));
            obj.insert("source".to_string(), JsonValue::Str(source.clone()));
        }
        BlockKind::Callout(text) => {
            obj.insert("kind".to_string(), JsonValue::Str("callout".to_string()));
            obj.insert("text".to_string(), JsonValue::Str(text.clone()));
        }
        BlockKind::SymbolRef(link) => {
            obj.insert("kind".to_string(), JsonValue::Str("symbol_ref".to_string()));
            obj.insert("symbol".to_string(), symbol_link_to_json(link));
        }
    }
    JsonValue::Object(obj)
}

fn block_from_json(val: &JsonValue) -> Result<Block, PmError> {
    let obj = require_object(val, "block")?;
    let id = BlockId(decode_u64(require_field(obj, "id")?, "id")?);
    let kind_name = require_str(obj, "kind")?;
    let kind = match kind_name {
        "heading" => BlockKind::Heading {
            level: decode_u8(require_field(obj, "level")?, "level")?,
            text: require_str(obj, "text")?.to_string(),
        },
        "paragraph" => BlockKind::Paragraph(require_str(obj, "text")?.to_string()),
        "todo" => BlockKind::Todo {
            text: require_str(obj, "text")?.to_string(),
            done: require_bool(obj, "done")?,
        },
        "code" => BlockKind::Code {
            lang: require_str(obj, "lang")?.to_string(),
            source: require_str(obj, "source")?.to_string(),
        },
        "callout" => BlockKind::Callout(require_str(obj, "text")?.to_string()),
        "symbol_ref" => BlockKind::SymbolRef(symbol_link_from_json(require_field(obj, "symbol")?)?),
        other => {
            return Err(PmError::InvalidJson(format!(
                "unknown block kind '{other}'"
            )));
        }
    };
    Ok(Block { id, kind })
}

fn opt_str_to_json(value: &Option<String>) -> JsonValue {
    match value {
        Some(text) => JsonValue::Str(text.clone()),
        None => JsonValue::Null,
    }
}

fn require_object<'a>(
    val: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, PmError> {
    val.as_object()
        .ok_or_else(|| PmError::InvalidJson(format!("{context} must be a JSON object")))
}

fn require_field<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    field: &str,
) -> Result<&'a JsonValue, PmError> {
    obj.get(field)
        .ok_or_else(|| PmError::InvalidJson(format!("missing required field '{field}'")))
}

fn require_str<'a>(obj: &'a BTreeMap<String, JsonValue>, field: &str) -> Result<&'a str, PmError> {
    require_field(obj, field)?
        .as_str()
        .ok_or_else(|| PmError::InvalidJson(format!("field '{field}' must be a string")))
}

fn optional_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    field: &str,
) -> Result<Option<&'a str>, PmError> {
    match obj.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(PmError::InvalidJson(format!(
            "field '{field}' must be a string or null"
        ))),
    }
}

fn require_bool(obj: &BTreeMap<String, JsonValue>, field: &str) -> Result<bool, PmError> {
    require_field(obj, field)?
        .as_bool()
        .ok_or_else(|| PmError::InvalidJson(format!("field '{field}' must be a boolean")))
}

fn require_array<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    field: &str,
) -> Result<&'a [JsonValue], PmError> {
    require_field(obj, field)?
        .as_array()
        .ok_or_else(|| PmError::InvalidJson(format!("field '{field}' must be an array")))
}

fn require_str_array(
    obj: &BTreeMap<String, JsonValue>,
    field: &str,
) -> Result<Vec<String>, PmError> {
    let entries = require_array(obj, field)?;
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let s = entry
            .as_str()
            .ok_or_else(|| PmError::InvalidJson(format!("entries of '{field}' must be strings")))?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_prefixed_id(raw: &str) -> Result<PrefixedId, PmError> {
    PrefixedId::parse(raw).map_err(|err| PmError::InvalidId(err.to_string()))
}

fn decode_u8(val: &JsonValue, field: &str) -> Result<u8, PmError> {
    let Some(n) = val.as_i64() else {
        return Err(PmError::InvalidJson(format!(
            "field '{field}' must be an integer"
        )));
    };
    u8::try_from(n).map_err(|_| {
        PmError::InvalidJson(format!("field '{field}' value {n} out of range 0..=255"))
    })
}

fn decode_u32(val: &JsonValue, field: &str) -> Result<u32, PmError> {
    let Some(n) = val.as_i64() else {
        return Err(PmError::InvalidJson(format!(
            "field '{field}' must be an integer"
        )));
    };
    u32::try_from(n).map_err(|_| {
        PmError::InvalidJson(format!(
            "field '{field}' value {n} out of range 0..={}",
            u32::MAX
        ))
    })
}

fn encode_u64(value: u64) -> JsonValue {
    match i64::try_from(value) {
        Ok(n) => JsonValue::Int(n),
        Err(_) => JsonValue::Str(value.to_string()),
    }
}

fn decode_u64(val: &JsonValue, field: &str) -> Result<u64, PmError> {
    match val {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| {
            PmError::InvalidJson(format!("field '{field}' must be a non-negative integer"))
        }),
        JsonValue::Str(s) => s.parse::<u64>().map_err(|_| {
            PmError::InvalidJson(format!(
                "field '{field}' must be an unsigned 64-bit integer"
            ))
        }),
        _ => Err(PmError::InvalidJson(format!(
            "field '{field}' must be an unsigned 64-bit integer"
        ))),
    }
}

fn encode_hash_hex(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &byte in hash {
        out.push(HEX_LOWER[usize::from(byte >> 4)] as char);
        out.push(HEX_LOWER[usize::from(byte & 0x0F)] as char);
    }
    out
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hash_hex(raw: &str, field: &str) -> Result<[u8; 32], PmError> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64 {
        return Err(PmError::InvalidJson(format!(
            "field '{field}' must be a 64-character hex string, got length {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    for (dst, &[hi_byte, lo_byte]) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let hi = decode_hex_nibble(hi_byte).ok_or_else(|| {
            PmError::InvalidJson(format!("field '{field}' contains invalid hex character"))
        })?;
        let lo = decode_hex_nibble(lo_byte).ok_or_else(|| {
            PmError::InvalidJson(format!("field '{field}' contains invalid hex character"))
        })?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use interlinked_core::json::parse_json;

    use super::*;
    use crate::work::MAX_FOCUS_WIP;

    fn make_id(prefix: &str, ts: u64, byte: u8) -> Result<PrefixedId, PmError> {
        PrefixedId::from_parts(prefix, ts, [byte; 10])
            .map_err(|err| PmError::InvalidId(err.to_string()))
    }

    fn parse_raw(raw: &str) -> Result<JsonValue, PmError> {
        parse_json(raw).map_err(|err| PmError::InvalidJson(err.to_string()))
    }

    fn populate_all_state_items(ws: &mut ProjectWorkspace) -> Result<Vec<PrefixedId>, PmError> {
        let states = [
            WorkItemState::NotStarted,
            WorkItemState::Working,
            WorkItemState::Waiting {
                unblock_event: "CI green on wave-i".to_string(),
            },
            WorkItemState::NeedsAnswer {
                question: "Should we persist next_id explicitly?".to_string(),
                recommendation: "Yes, preserve exact monotonic state".to_string(),
            },
            WorkItemState::OnHold,
            WorkItemState::Merged,
            WorkItemState::Closed,
        ];
        let mut ids = Vec::with_capacity(states.len());
        for (idx, state) in states.into_iter().enumerate() {
            let n = u8::try_from(idx + 1).unwrap_or(1);
            let id = make_id("wi", 10_000 + u64::from(n), n)?;
            let mut hash = [0u8; 32];
            for (h_idx, slot) in hash.iter_mut().enumerate() {
                *slot = n
                    .wrapping_mul(17)
                    .wrapping_add(u8::try_from(h_idx).unwrap_or(0));
            }
            let item = WorkItem {
                id: id.clone(),
                title: format!("Work item #{n}"),
                state,
                cycle_id: if idx % 2 == 0 {
                    Some("cyc-1".to_string())
                } else {
                    None
                },
                module_id: if idx % 3 == 0 {
                    Some("mod-pm".to_string())
                } else {
                    None
                },
                goal_id: if idx < 4 {
                    Some("okr-1".to_string())
                } else {
                    None
                },
                priority: n,
                symbol_links: if idx == 0 || idx == 2 {
                    vec![SymbolLink {
                        path: format!("crates/interlinked-pm/src/file_{n}.rs"),
                        symbol_name: format!("fn_{n}"),
                        contract_hash: hash,
                    }]
                } else {
                    Vec::new()
                },
            };
            ws.upsert_item(item)?;
            ids.push(id);
        }
        Ok(ids)
    }

    #[test]
    fn workspace_lossless_round_trip_all_fields_and_states() -> Result<(), PmError> {
        let mut ws = ProjectWorkspace::new();

        let idea1 = make_id("idea", 1_000, 1)?;
        let idea2 = make_id("idea", 2_000, 2)?;
        ws.ideas.capture_idea(
            idea1.clone(),
            "Persistent PM JSON",
            "Lossless Sans-I/O JSON codec",
            vec!["pm".to_string(), "persistence".to_string()],
        )?;
        ws.ideas.upvote(&idea1)?;
        ws.ideas.upvote(&idea1)?;
        ws.ideas.capture_idea(
            idea2.clone(),
            "Promoted idea",
            "Already promoted to a tracked item",
            vec!["ship".to_string()],
        )?;

        ws.add_goal(GoalOkr {
            id: "okr-1".to_string(),
            title: "Ship Wave I PM Store".to_string(),
            target_units: 100,
            completed_units: 75,
        })?;
        ws.add_cycle(Cycle {
            id: "cyc-1".to_string(),
            name: "Wave I".to_string(),
            start_epoch: 1_700_000_000,
            end_epoch: u64::MAX,
        })?;
        ws.add_module(Module {
            id: "mod-pm".to_string(),
            name: "Project Management".to_string(),
        })?;

        let promoted_wi = make_id("wi", 5_000, 99)?;
        ws.promote_idea(&idea2, promoted_wi.clone())?;
        let state_ids = populate_all_state_items(&mut ws)?;

        ws.focus.push(promoted_wi)?;
        ws.focus.push(state_ids[0].clone())?;
        ws.focus.push(state_ids[1].clone())?;

        let encoded = ws.to_json();
        let text = encoded.to_pretty_string();
        let reparsed_json = parse_raw(&text)?;
        let restored = ProjectWorkspace::from_json(&reparsed_json)?;

        assert_eq!(restored, ws);
        assert_eq!(
            restored.to_json().to_compact_string(),
            encoded.to_compact_string()
        );
        Ok(())
    }

    #[test]
    fn block_doc_lossless_round_trip_all_variants() -> Result<(), PmError> {
        let mut doc = BlockDoc::new();
        doc.push_block(BlockKind::Heading {
            level: 2,
            text: "Wave I Persistence".to_string(),
        });
        doc.push_block(BlockKind::Paragraph(
            "Sans-I/O JSON representation.".to_string(),
        ));
        let todo_id = doc.push_block(BlockKind::Todo {
            text: "Round-trip BlockDoc".to_string(),
            done: false,
        });
        doc.toggle_todo(todo_id);
        doc.push_block(BlockKind::Code {
            lang: "rust".to_string(),
            source: "let v = doc.to_json();".to_string(),
        });
        doc.push_block(BlockKind::Callout("Zero unsafe, zero I/O".to_string()));
        doc.push_block(BlockKind::SymbolRef(SymbolLink {
            path: "crates/interlinked-pm/src/persist.rs".to_string(),
            symbol_name: "BlockDoc::to_json".to_string(),
            contract_hash: [0xDE; 32],
        }));

        let encoded = doc.to_json();
        let reparsed_json = parse_raw(&encoded.to_compact_string())?;
        let restored = BlockDoc::from_json(&reparsed_json)?;
        assert_eq!(restored, doc);

        // Next pushed block continues monotonically without colliding.
        let mut extended = restored;
        let next = extended.push_block(BlockKind::Paragraph("Appended".to_string()));
        assert_eq!(next, BlockId(7));
        Ok(())
    }

    #[test]
    fn block_doc_from_json_defaults_next_id_when_omitted_and_rejects_bad_docs()
    -> Result<(), PmError> {
        let minimal = parse_raw(
            r#"{
                "blocks": [
                    {"id": 5, "kind": "paragraph", "text": "Hello"}
                ]
            }"#,
        )?;
        let doc = BlockDoc::from_json(&minimal)?;
        assert_eq!(doc.blocks().len(), 1);
        assert_eq!(doc.next_id(), 6);

        let bad_next_id = parse_raw(
            r#"{
                "next_id": 5,
                "blocks": [
                    {"id": 5, "kind": "paragraph", "text": "Collision"}
                ]
            }"#,
        )?;
        assert!(matches!(
            BlockDoc::from_json(&bad_next_id),
            Err(PmError::InvalidJson(_))
        ));

        let dup_ids = parse_raw(
            r#"{
                "blocks": [
                    {"id": 2, "kind": "paragraph", "text": "A"},
                    {"id": 2, "kind": "callout", "text": "B"}
                ]
            }"#,
        )?;
        assert!(matches!(
            BlockDoc::from_json(&dup_ids),
            Err(PmError::DuplicateEntry(_))
        ));

        let unknown_kind = parse_raw(
            r#"{
                "blocks": [
                    {"id": 1, "kind": "video", "url": "https://example.invalid"}
                ]
            }"#,
        )?;
        assert!(matches!(
            BlockDoc::from_json(&unknown_kind),
            Err(PmError::InvalidJson(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_malformed_workspace_json_and_bad_hashes() -> Result<(), PmError> {
        assert!(matches!(
            ProjectWorkspace::from_json(&JsonValue::Null),
            Err(PmError::InvalidJson(_))
        ));
        assert!(matches!(
            ProjectWorkspace::from_json(&parse_raw("{}")?),
            Err(PmError::InvalidJson(_))
        ));

        let wi = make_id("wi", 42, 7)?;
        let bad_hash_json = parse_raw(&format!(
            r#"{{
                "ideas": [],
                "goals": [],
                "cycles": [],
                "modules": [],
                "items": [{{
                    "id": "{wi}",
                    "title": "Bad hash",
                    "state": {{"kind": "working"}},
                    "cycle_id": null,
                    "module_id": null,
                    "goal_id": null,
                    "priority": 1,
                    "symbol_links": [{{
                        "path": "src/lib.rs",
                        "symbol_name": "foo",
                        "contract_hash": "deadbeef"
                    }}]
                }}],
                "focus": []
            }}"#
        ))?;
        assert!(matches!(
            ProjectWorkspace::from_json(&bad_hash_json),
            Err(PmError::InvalidJson(_))
        ));

        let bad_id_json = parse_raw(
            r#"{
                "ideas": [],
                "goals": [],
                "cycles": [],
                "modules": [],
                "items": [],
                "focus": ["not-a-valid-prefixed-id"]
            }"#,
        )?;
        assert!(matches!(
            ProjectWorkspace::from_json(&bad_id_json),
            Err(PmError::InvalidId(_))
        ));

        let non_hex_64 = "z".repeat(64);
        let non_hex_json = parse_raw(&format!(
            r#"{{
                "ideas": [],
                "goals": [],
                "cycles": [],
                "modules": [],
                "items": [{{
                    "id": "{wi}",
                    "title": "Non-hex 64",
                    "state": {{"kind": "working"}},
                    "cycle_id": null,
                    "module_id": null,
                    "goal_id": null,
                    "priority": 1,
                    "symbol_links": [{{
                        "path": "src/lib.rs",
                        "symbol_name": "foo",
                        "contract_hash": "{non_hex_64}"
                    }}]
                }}],
                "focus": []
            }}"#
        ))?;
        assert!(matches!(
            ProjectWorkspace::from_json(&non_hex_json),
            Err(PmError::InvalidJson(_))
        ));

        let bad_priority_json = parse_raw(&format!(
            r#"{{
                "ideas": [],
                "goals": [],
                "cycles": [],
                "modules": [],
                "items": [{{
                    "id": "{wi}",
                    "title": "Bad priority",
                    "state": {{"kind": "working"}},
                    "cycle_id": null,
                    "module_id": null,
                    "goal_id": null,
                    "priority": 300,
                    "symbol_links": []
                }}],
                "focus": []
            }}"#
        ))?;
        assert!(matches!(
            ProjectWorkspace::from_json(&bad_priority_json),
            Err(PmError::InvalidJson(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_invalid_work_item_states_on_load() -> Result<(), PmError> {
        let wi = make_id("wi", 100, 3)?;

        let blank_waiting = parse_raw(&format!(
            r#"{{
                "ideas": [],
                "goals": [],
                "cycles": [],
                "modules": [],
                "items": [{{
                    "id": "{wi}",
                    "title": "Blank wait",
                    "state": {{"kind": "waiting", "unblock_event": "   "}},
                    "cycle_id": null,
                    "module_id": null,
                    "goal_id": null,
                    "priority": 1,
                    "symbol_links": []
                }}],
                "focus": []
            }}"#
        ))?;
        assert!(matches!(
            ProjectWorkspace::from_json(&blank_waiting),
            Err(PmError::InvalidWorkItemState(_))
        ));

        let multi_question = parse_raw(&format!(
            r#"{{
                "ideas": [],
                "goals": [],
                "cycles": [],
                "modules": [],
                "items": [{{
                    "id": "{wi}",
                    "title": "Two questions",
                    "state": {{
                        "kind": "needs_answer",
                        "question": "Pick A? Or pick B?",
                        "recommendation": "Pick A"
                    }},
                    "cycle_id": null,
                    "module_id": null,
                    "goal_id": null,
                    "priority": 1,
                    "symbol_links": []
                }}],
                "focus": []
            }}"#
        ))?;
        assert!(matches!(
            ProjectWorkspace::from_json(&multi_question),
            Err(PmError::InvalidWorkItemState(_))
        ));

        let blank_rec = parse_raw(&format!(
            r#"{{
                "ideas": [],
                "goals": [],
                "cycles": [],
                "modules": [],
                "items": [{{
                    "id": "{wi}",
                    "title": "Blank recommendation",
                    "state": {{
                        "kind": "needs_answer",
                        "question": "Proceed?",
                        "recommendation": "  "
                    }},
                    "cycle_id": null,
                    "module_id": null,
                    "goal_id": null,
                    "priority": 1,
                    "symbol_links": []
                }}],
                "focus": []
            }}"#
        ))?;
        assert!(matches!(
            ProjectWorkspace::from_json(&blank_rec),
            Err(PmError::InvalidWorkItemState(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_focus_queue_exceeding_max_wip_and_duplicates_on_load() -> Result<(), PmError> {
        let w1 = make_id("wi", 10, 1)?;
        let w2 = make_id("wi", 20, 2)?;
        let w3 = make_id("wi", 30, 3)?;
        let w4 = make_id("wi", 40, 4)?;

        let over_wip = parse_raw(&format!(
            r#"{{
                "ideas": [],
                "goals": [],
                "cycles": [],
                "modules": [],
                "items": [],
                "focus": ["{w1}", "{w2}", "{w3}", "{w4}"]
            }}"#
        ))?;
        assert_eq!(
            ProjectWorkspace::from_json(&over_wip),
            Err(PmError::FocusQueueFull {
                limit: MAX_FOCUS_WIP
            })
        );

        let dup_focus = parse_raw(&format!(
            r#"{{
                "ideas": [],
                "goals": [],
                "cycles": [],
                "modules": [],
                "items": [],
                "focus": ["{w1}", "{w1}"]
            }}"#
        ))?;
        assert_eq!(
            ProjectWorkspace::from_json(&dup_focus),
            Err(PmError::DuplicateEntry(w1.to_string()))
        );
        Ok(())
    }
}
