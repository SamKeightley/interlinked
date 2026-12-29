//! Proof-of-Use & JIT rule-fitness telemetry stored in `.agents/.receipt.json`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;
use std::thread;
use std::time::Duration;

use crate::CoreError;
use crate::json::{JsonValue, parse_json};
use crate::telemetry_safe::TelemetrySafeStr;
use crate::util::{atomic_write_lf, ensure_git_exclude, utc_now_iso};

pub const RECEIPT_REL_PATH: &str = ".agents/.receipt.json";
pub const RECEIPT_CORRUPT_REL_PATH: &str = ".agents/.receipt.json.corrupt";
pub const MAX_RECEIPT_MAP_KEYS: usize = 256;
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
    /// Loads `.agents/.receipt.json`, quarantining corrupt JSON to `.agents/.receipt.json.corrupt`
    /// and propagating transient OS read errors other than `NotFound` so callers never wipe history.
    pub fn try_load(repo_root: &Path) -> Result<Self, CoreError> {
        let path = repo_root.join(RECEIPT_REL_PATH);
        let raw = match read_receipt_with_retry(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(Self::fresh_default());
            }
            Err(err) => return Err(CoreError::Io(err)),
        };

        match Self::from_json_str(&raw) {
            Ok(receipt) => Ok(receipt),
            Err(_) => {
                quarantine_corrupt_receipt(&path);
                Ok(Self::fresh_default())
            }
        }
    }

    /// Convenience loader preserving the existing `Receipt::load(&Path) -> Self` signature.
    /// Quarantines corrupt JSON to `.agents/.receipt.json.corrupt`; prefer [`Self::try_load`]
    /// in read-modify-write paths so non-`NotFound` OS errors propagate instead of overwriting.
    pub fn load(repo_root: &Path) -> Self {
        Self::try_load(repo_root).unwrap_or_else(|_| Self::fresh_default())
    }

    fn fresh_default() -> Self {
        Self {
            version: crate::VERSION.to_string(),
            ..Self::default()
        }
    }

    /// Increments `rule_hits[rule]`, capping distinct keys at [`MAX_RECEIPT_MAP_KEYS`] (`256`).
    pub fn record_rule_hit(&mut self, rule: &str) {
        increment_capped_map(&mut self.rule_hits, rule);
    }

    /// Type-branded event recorder guaranteeing compile-time PII & secret scrubbing (`Track B.12`).
    pub fn record_event_safe(
        &mut self,
        runtime: &str,
        event: &str,
        decision: &str,
        detail: &TelemetrySafeStr,
        jit_cards: &[String],
    ) {
        self.record_event_inner(runtime, event, decision, detail.as_str(), jit_cards);
    }

    pub fn record_event(
        &mut self,
        runtime: &str,
        event: &str,
        decision: &str,
        detail: &str,
        jit_cards: &[String],
    ) {
        let safe = TelemetrySafeStr::scrub_and_hash(detail);
        self.record_event_inner(runtime, event, decision, safe.as_str(), jit_cards);
    }

    fn record_event_inner(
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
            increment_capped_map(&mut self.jit_injections, card);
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
            if jit_map.len() >= MAX_RECEIPT_MAP_KEYS && !jit_map.contains_key(k) {
                continue;
            }
            jit_map.insert(
                k.clone(),
                JsonValue::Int(i64::try_from(*v).unwrap_or(i64::MAX)),
            );
        }
        root.insert("jitInjections".to_string(), JsonValue::Object(jit_map));

        let mut hit_map = BTreeMap::new();
        for (k, v) in &self.rule_hits {
            if hit_map.len() >= MAX_RECEIPT_MAP_KEYS && !hit_map.contains_key(k) {
                continue;
            }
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
                    if out.len() >= MAX_RECEIPT_MAP_KEYS && !out.contains_key(mk) {
                        continue;
                    }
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

fn increment_capped_map(map: &mut BTreeMap<String, u64>, key: &str) {
    if let Some(count) = map.get_mut(key) {
        *count = count.saturating_add(1);
    } else if map.len() < MAX_RECEIPT_MAP_KEYS {
        map.insert(key.to_string(), 1);
    }
}

fn read_receipt_with_retry(path: &Path) -> io::Result<String> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(s),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(err),
        Err(first_err) => {
            let mut last_err = first_err;
            for delay_ms in [2_u64, 5, 10] {
                thread::sleep(Duration::from_millis(delay_ms));
                match fs::read_to_string(path) {
                    Ok(s) => return Ok(s),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(e),
                    Err(e) => last_err = e,
                }
            }
            Err(last_err)
        }
    }
}

fn quarantine_corrupt_receipt(path: &Path) {
    let corrupt_path = path.with_file_name(".receipt.json.corrupt");
    if fs::rename(path, &corrupt_path).is_err() {
        let _ = fs::remove_file(&corrupt_path);
        let _ = fs::rename(path, &corrupt_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_repo(label: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "interlinked-core-receipt-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join(".agents")).unwrap();
        p
    }

    #[test]
    fn quarantines_corrupt_receipt_to_corrupt_suffix() {
        let repo = temp_repo("corrupt");
        let receipt_path = repo.join(RECEIPT_REL_PATH);
        let corrupt_path = repo.join(RECEIPT_CORRUPT_REL_PATH);
        fs::write(&receipt_path, "{broken json").unwrap();

        let loaded = Receipt::try_load(&repo).unwrap();
        assert_eq!(loaded.session_starts, 0);
        assert!(!receipt_path.exists());
        assert_eq!(fs::read_to_string(&corrupt_path).unwrap(), "{broken json");

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn propagates_non_not_found_io_error_in_try_load() {
        let repo = temp_repo("io-err");
        // Make `.agents/.receipt.json` a directory so `read_to_string` fails with non-NotFound OS error
        fs::create_dir_all(repo.join(RECEIPT_REL_PATH)).unwrap();

        let res = Receipt::try_load(&repo);
        assert!(res.is_err());

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn caps_jit_injections_and_rule_hits_at_256_keys() {
        let mut receipt = Receipt::default();
        for i in 0..300 {
            let card = format!("card-{i:03}");
            let rule = format!("rule-{i:03}");
            receipt.record_event("claude", "post-tool", "allow", "d", &[card]);
            receipt.record_rule_hit(&rule);
        }
        assert_eq!(receipt.jit_injections.len(), MAX_RECEIPT_MAP_KEYS);
        assert_eq!(receipt.rule_hits.len(), MAX_RECEIPT_MAP_KEYS);

        // Existing keys still increment past cap
        receipt.record_event(
            "claude",
            "post-tool",
            "allow",
            "d",
            &["card-000".to_string()],
        );
        receipt.record_rule_hit("rule-000");
        assert_eq!(receipt.jit_injections.get("card-000"), Some(&2));
        assert_eq!(receipt.rule_hits.get("rule-000"), Some(&2));
    }
}
