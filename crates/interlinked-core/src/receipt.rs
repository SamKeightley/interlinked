//! Proof-of-Use & JIT rule-fitness telemetry stored in `.agents/.receipt.json`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::CoreError;
use crate::json::{JsonValue, parse_json};
use crate::util::{atomic_write_lf, ensure_git_exclude, utc_now_iso};

pub const RECEIPT_REL_PATH: &str = ".agents/.receipt.json";
const MAX_RECENT_EVENTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptEvent {
    pub ts: String,
    pub runtime: String,
    pub event: String,
    pub decision: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Receipt {
    pub version: String,
    pub last_updated_utc: String,
    pub session_starts: u64,
    pub tool_checks: u64,
    pub allow_count: u64,
    pub ask_count: u64,
    pub deny_count: u64,
    pub jit_injections: BTreeMap<String, u64>,
    pub rule_hits: BTreeMap<String, u64>,
    pub recent_events: Vec<ReceiptEvent>,
}

impl Receipt {
    pub fn load(repo_root: &Path) -> Self {
        let path = repo_root.join(RECEIPT_REL_PATH);
        let Ok(raw) = fs::read_to_string(path) else {
            return Self {
                version: crate::VERSION.to_string(),
                ..Self::default()
            };
        };
        Self::from_json_str(&raw).unwrap_or_else(|_| Self {
            version: crate::VERSION.to_string(),
            ..Self::default()
        })
    }

    pub fn record_event(
        &mut self,
        runtime: &str,
        event: &str,
        decision: &str,
        detail: &str,
        jit_cards: &[String],
    ) {
        self.version = crate::VERSION.to_string();
        self.last_updated_utc = utc_now_iso();
        if event == "session-start" {
            self.session_starts = self.session_starts.saturating_add(1);
        } else if event == "pre-tool" {
            self.tool_checks = self.tool_checks.saturating_add(1);
            match decision {
                "allow" => self.allow_count = self.allow_count.saturating_add(1),
                "ask" => self.ask_count = self.ask_count.saturating_add(1),
                "deny" => self.deny_count = self.deny_count.saturating_add(1),
                _ => {}
            }
        }
        for card in jit_cards {
            let entry = self.jit_injections.entry(card.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        self.recent_events.push(ReceiptEvent {
            ts: self.last_updated_utc.clone(),
            runtime: runtime.to_string(),
            event: event.to_string(),
            decision: decision.to_string(),
            detail: detail.chars().take(160).collect(),
        });
        if self.recent_events.len() > MAX_RECENT_EVENTS {
            let drain = self.recent_events.len() - MAX_RECENT_EVENTS;
            self.recent_events.drain(0..drain);
        }
    }

    pub fn save(&self, repo_root: &Path) -> Result<(), CoreError> {
        ensure_git_exclude(repo_root, RECEIPT_REL_PATH);
        let dest = repo_root.join(RECEIPT_REL_PATH);
        atomic_write_lf(&dest, &self.to_json().to_pretty_string())
    }

    pub fn reset(repo_root: &Path) -> Result<(), CoreError> {
        let dest = repo_root.join(RECEIPT_REL_PATH);
        if dest.is_file() {
            fs::remove_file(dest)?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("version".to_string(), JsonValue::Str(self.version.clone()));
        root.insert(
            "lastUpdatedUtc".to_string(),
            JsonValue::Str(self.last_updated_utc.clone()),
        );
        root.insert(
            "sessionStarts".to_string(),
            JsonValue::Int(i64::try_from(self.session_starts).unwrap_or(i64::MAX)),
        );
        root.insert(
            "toolChecks".to_string(),
            JsonValue::Int(i64::try_from(self.tool_checks).unwrap_or(i64::MAX)),
        );
        root.insert(
            "allowCount".to_string(),
            JsonValue::Int(i64::try_from(self.allow_count).unwrap_or(i64::MAX)),
        );
        root.insert(
            "askCount".to_string(),
            JsonValue::Int(i64::try_from(self.ask_count).unwrap_or(i64::MAX)),
        );
        root.insert(
            "denyCount".to_string(),
            JsonValue::Int(i64::try_from(self.deny_count).unwrap_or(i64::MAX)),
        );
        let mut jit_map = BTreeMap::new();
        for (k, v) in &self.jit_injections {
            jit_map.insert(
                k.clone(),
                JsonValue::Int(i64::try_from(*v).unwrap_or(i64::MAX)),
            );
        }
        root.insert("jitInjections".to_string(), JsonValue::Object(jit_map));

        let mut hit_map = BTreeMap::new();
        for (k, v) in &self.rule_hits {
            hit_map.insert(
                k.clone(),
                JsonValue::Int(i64::try_from(*v).unwrap_or(i64::MAX)),
            );
        }
        root.insert("ruleHits".to_string(), JsonValue::Object(hit_map));

        let events = self
            .recent_events
            .iter()
            .map(|ev| {
                let mut m = BTreeMap::new();
                m.insert("ts".to_string(), JsonValue::Str(ev.ts.clone()));
                m.insert("runtime".to_string(), JsonValue::Str(ev.runtime.clone()));
                m.insert("event".to_string(), JsonValue::Str(ev.event.clone()));
                m.insert("decision".to_string(), JsonValue::Str(ev.decision.clone()));
                m.insert("detail".to_string(), JsonValue::Str(ev.detail.clone()));
                JsonValue::Object(m)
            })
            .collect();
        root.insert("recentEvents".to_string(), JsonValue::Array(events));
        JsonValue::Object(root)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, CoreError> {
        let val = parse_json(raw)?;
        let obj = val
            .as_object()
            .ok_or_else(|| CoreError::InvalidJson("receipt must be object".to_string()))?;

        let read_u64 = |k: &str| -> u64 {
            obj.get(k)
                .and_then(JsonValue::as_i64)
                .and_then(|n| u64::try_from(n).ok())
                .unwrap_or(0)
        };
        let read_map = |k: &str| -> BTreeMap<String, u64> {
            let mut out = BTreeMap::new();
            if let Some(m) = obj.get(k).and_then(JsonValue::as_object) {
                for (mk, mv) in m {
                    if let Some(n) = mv.as_i64().and_then(|v| u64::try_from(v).ok()) {
                        out.insert(mk.clone(), n);
                    }
                }
            }
            out
        };

        let mut recent = Vec::new();
        if let Some(arr) = obj.get("recentEvents").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(m) = item.as_object() {
                    recent.push(ReceiptEvent {
                        ts: m
                            .get("ts")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string(),
                        runtime: m
                            .get("runtime")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string(),
                        event: m
                            .get("event")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string(),
                        decision: m
                            .get("decision")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string(),
                        detail: m
                            .get("detail")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string(),
                    });
                }
            }
        }

        Ok(Self {
            version: obj
                .get("version")
                .and_then(JsonValue::as_str)
                .unwrap_or(crate::VERSION)
                .to_string(),
            last_updated_utc: obj
                .get("lastUpdatedUtc")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            session_starts: read_u64("sessionStarts"),
            tool_checks: read_u64("toolChecks"),
            allow_count: read_u64("allowCount"),
            ask_count: read_u64("askCount"),
            deny_count: read_u64("denyCount"),
            jit_injections: read_map("jitInjections"),
            rule_hits: read_map("ruleHits"),
            recent_events: recent,
        })
    }
}
