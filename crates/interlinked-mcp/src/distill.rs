//! Proof-of-Use receipt distillation: computes autonomy allow-rate, ranks
//! hot/cold JIT micro-cards, and emits concrete tuning recommendations.

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::json::JsonValue;
use interlinked_core::receipt::Receipt;

#[derive(Debug, Clone, PartialEq)]
pub struct DistillReport {
    pub total_sessions: u64,
    pub total_checks: u64,
    pub allow_rate_pct: f64,
    pub hot_jit_cards: Vec<(String, u64)>,
    pub cold_jit_cards: Vec<String>,
    pub recommendations: Vec<String>,
}

impl DistillReport {
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "totalSessions".to_string(),
            JsonValue::Int(i64::try_from(self.total_sessions).unwrap_or(i64::MAX)),
        );
        root.insert(
            "totalChecks".to_string(),
            JsonValue::Int(i64::try_from(self.total_checks).unwrap_or(i64::MAX)),
        );
        root.insert(
            "allowRatePct".to_string(),
            JsonValue::Float(self.allow_rate_pct),
        );
        let hot = self
            .hot_jit_cards
            .iter()
            .map(|(id, hits)| {
                let mut item = BTreeMap::new();
                item.insert("id".to_string(), JsonValue::Str(id.clone()));
                item.insert(
                    "hits".to_string(),
                    JsonValue::Int(i64::try_from(*hits).unwrap_or(i64::MAX)),
                );
                JsonValue::Object(item)
            })
            .collect();
        root.insert("hotJitCards".to_string(), JsonValue::Array(hot));
        root.insert(
            "coldJitCards".to_string(),
            JsonValue::Array(
                self.cold_jit_cards
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        root.insert(
            "recommendations".to_string(),
            JsonValue::Array(
                self.recommendations
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        JsonValue::Object(root)
    }
}

/// Distills `.agents/.receipt.json` telemetry against all registered JIT cards
/// into actionable autonomy and quality-gate recommendations.
pub fn run_distill(repo_root: &Path) -> DistillReport {
    let receipt = Receipt::load(repo_root);
    let all_cards = interlinked_jit::list_all_cards();

    let allow_rate_pct = if receipt.tool_checks == 0 {
        0.0
    } else {
        let raw = (receipt.allow_count as f64) * 100.0 / (receipt.tool_checks as f64);
        (raw * 100.0).round() / 100.0
    };

    let mut hot_jit_cards: Vec<(String, u64)> = receipt
        .jit_injections
        .iter()
        .filter(|&(_, &hits)| hits >= 1)
        .map(|(id, &hits)| (id.clone(), hits))
        .collect();
    hot_jit_cards.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let cold_jit_cards: Vec<String> = all_cards
        .iter()
        .filter(|card| receipt.jit_injections.get(card.id).copied().unwrap_or(0) == 0)
        .map(|card| card.id.to_string())
        .collect();

    let mut recommendations = Vec::new();

    if receipt.session_starts == 0 && receipt.tool_checks == 0 {
        recommendations.push(
            "No hook telemetry recorded yet; run sessions with interlinked hooks active to populate .agents/.receipt.json."
                .to_string(),
        );
    }

    if receipt.ask_count > receipt.allow_count {
        recommendations.push(format!(
            "High approval friction (ask={} > allow={}); promote frequent safe commands via `interlinked autonomy allow <family>`.",
            receipt.ask_count, receipt.allow_count
        ));
    }

    if receipt.deny_count > 0 {
        recommendations.push(format!(
            "{} command check(s) were denied by policy; inspect recentEvents in .agents/.receipt.json to address recurring blocked patterns.",
            receipt.deny_count
        ));
    }

    for (card_id, hits) in &hot_jit_cards {
        if *hits >= 3 {
            recommendations.push(format!(
                "JIT card '{card_id}' fired {hits}x; graduate this recurring hazard into a deterministic gate via `interlinked compile-gates`."
            ));
        }
    }

    if recommendations.is_empty() {
        recommendations.push(
            "Telemetry looks healthy; autonomy allow-rate and JIT triggers are well balanced."
                .to_string(),
        );
    }

    DistillReport {
        total_sessions: receipt.session_starts,
        total_checks: receipt.tool_checks,
        allow_rate_pct,
        hot_jit_cards,
        cold_jit_cards,
        recommendations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-mcp-distill-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn distills_hot_cold_cards_allow_rate_and_recommendations() {
        let dir = TempDir::new("active");
        let mut receipt = Receipt::default();
        receipt.record_event("claude", "session-start", "allow", "start", &[]);
        receipt.record_event("claude", "pre-tool", "allow", "cargo test", &[]);
        for _ in 0..3 {
            receipt.record_event(
                "claude",
                "pre-tool",
                "ask",
                "edit src/lib.rs",
                &["rust-unwrap-prod".to_string()],
            );
        }
        receipt.record_event(
            "claude",
            "pre-tool",
            "deny",
            "git push --force",
            &["sql-migration-ddl".to_string()],
        );
        receipt.save(dir.path()).unwrap();

        let report = run_distill(dir.path());
        assert_eq!(report.total_sessions, 1);
        assert_eq!(report.total_checks, 5);
        assert!((report.allow_rate_pct - 20.0).abs() < f64::EPSILON);
        assert_eq!(
            report.hot_jit_cards,
            vec![
                ("rust-unwrap-prod".to_string(), 3),
                ("sql-migration-ddl".to_string(), 1),
            ]
        );
        assert_eq!(
            report.cold_jit_cards.len(),
            interlinked_jit::list_all_cards().len() - 2
        );
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("interlinked autonomy allow"))
        );
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("interlinked compile-gates") && r.contains("rust-unwrap-prod"))
        );
        assert!(report.to_json().get("hotJitCards").is_some());
    }

    #[test]
    fn handles_empty_receipt_cleanly() {
        let dir = TempDir::new("empty");
        let report = run_distill(dir.path());
        assert_eq!(report.total_sessions, 0);
        assert_eq!(report.total_checks, 0);
        assert_eq!(report.allow_rate_pct, 0.0);
        assert!(report.hot_jit_cards.is_empty());
        assert_eq!(
            report.cold_jit_cards.len(),
            interlinked_jit::list_all_cards().len()
        );
        assert!(!report.recommendations.is_empty());
    }
}
