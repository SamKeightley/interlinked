//! Stale-epoch and domain-specific `PreToolUse` JIT hazard micro-cards.
//!
//! Guards against LLM pre-training corpus gravity (legacy React Native Async Bridge,
//! Manifest V3 service-worker mutable globals), missing Row-Level Security (RLS) on
//! vibe-coded tables/BaaS queries, cyclic SaaS webhooks & unscoped NHI tokens, and
//! inline UI KPI math lacking Goodhart guardrails.

use crate::semantic_scanner::{
    DEFAULT_COOLDOWN_TURNS, SemanticHazardCard, contains_ascii_ci, contains_ident,
    contains_subword_ci, extract_active_code_lines, is_ident_byte, strip_comments_preserve_code,
};

/// Built-in domain and stale-epoch hazard micro-cards in deterministic priority order.
pub const DOMAIN_AND_EPOCH_CARDS: [SemanticHazardCard; 5] = [
    SemanticHazardCard {
        tag: "JIT:VIBE-AUTHZ-RLS",
        primitive_code: 0x0201,
        weight: 10,
        cooldown_turns: DEFAULT_COOLDOWN_TURNS,
        payload: &[
            "Enable deny-by-default ROW LEVEL SECURITY on every new table.",
            "Bind queries to verified principal tenant_id; classify PII upfront.",
        ],
    },
    SemanticHazardCard {
        tag: "JIT:RN-NEW-ARCH",
        primitive_code: 0x0301,
        weight: 9,
        cooldown_turns: DEFAULT_COOLDOWN_TURNS,
        payload: &[
            "Target React Native JSI, Fabric, TurboModules, and Hermes V1 only.",
            "Ban legacy Bridge and findNodeHandle APIs; keep UI worklets <8ms.",
        ],
    },
    SemanticHazardCard {
        tag: "JIT:SAAS-NHI",
        primitive_code: 0x0104,
        weight: 8,
        cooldown_turns: DEFAULT_COOLDOWN_TURNS,
        payload: &[
            "Set one Source-of-Truth owner per field; dedup causal event IDs.",
            "Verify webhook HMACs and scope NHI tokens with rotation hooks.",
        ],
    },
    SemanticHazardCard {
        tag: "JIT:BROWSER-EXT",
        primitive_code: 0x0203,
        weight: 8,
        cooldown_turns: DEFAULT_COOLDOWN_TURNS,
        payload: &[
            "MV3 workers are ephemeral: ban globals; use storage.session/local.",
            "Validate hostile DOM/postMessage data; minimize host_permissions.",
        ],
    },
    SemanticHazardCard {
        tag: "JIT:METRICS-EVALS",
        primitive_code: 0x0603,
        weight: 7,
        cooldown_turns: DEFAULT_COOLDOWN_TURNS,
        payload: &[
            "Read KPIs from one canonical semantic layer; ban inline UI KPI SQL.",
            "Pair target metrics with Goodhart guardrails (reopen, CSAT).",
        ],
    },
];

/// Evaluates all 5 domain and stale-epoch hazard triggers against `file_path` and
/// comment-stripped `code_or_diff`.
#[must_use]
pub fn scan_domain_and_epoch_hazards(
    file_path: Option<&str>,
    code_or_diff: &str,
) -> Vec<&'static SemanticHazardCard> {
    let active = extract_active_code_lines(code_or_diff);
    let stripped = strip_comments_preserve_code(&active);
    scan_domain_and_epoch_hazards_cleaned(file_path, &stripped)
}

pub(crate) fn scan_domain_and_epoch_hazards_cleaned(
    file_path: Option<&str>,
    stripped: &str,
) -> Vec<&'static SemanticHazardCard> {
    let sql_clean = strip_sql_dash_comments(stripped);

    let mut out = Vec::new();
    if matches_vibe_authz_rls(stripped, &sql_clean) {
        out.push(&DOMAIN_AND_EPOCH_CARDS[0]);
    }
    if matches_rn_new_arch(stripped) {
        out.push(&DOMAIN_AND_EPOCH_CARDS[1]);
    }
    if matches_saas_nhi(stripped) {
        out.push(&DOMAIN_AND_EPOCH_CARDS[2]);
    }
    if matches_browser_ext(stripped) {
        out.push(&DOMAIN_AND_EPOCH_CARDS[3]);
    }
    if matches_metrics_evals(file_path, stripped) {
        out.push(&DOMAIN_AND_EPOCH_CARDS[4]);
    }
    out
}

fn matches_vibe_authz_rls(code: &str, sql_clean: &str) -> bool {
    let has_table_or_supabase = contains_sql_words_ci(sql_clean, &["CREATE", "TABLE"])
        || contains_ascii_ci(code, "supabase.from(");
    if !has_table_or_supabase {
        return false;
    }
    !contains_sql_words_ci(sql_clean, &["ROW", "LEVEL", "SECURITY"])
}

fn matches_rn_new_arch(code: &str) -> bool {
    contains_ident(code, "NativeModules")
        || contains_ident(code, "BatchedBridge")
        || contains_ident(code, "findNodeHandle")
}

fn matches_saas_nhi(code: &str) -> bool {
    contains_subword_ci(code, "webhook")
        || contains_subword_ci(code, "webhooks")
        || contains_ascii_ci(code, "idempotency_key")
        || contains_subword_ci(code, "stripe")
        || contains_ascii_ci(code, "hubspot")
        || contains_ascii_ci(code, "service_account")
}

fn matches_browser_ext(code: &str) -> bool {
    has_manifest_version_3(code) || code.contains("chrome.runtime") || code.contains("browser.tabs")
}

fn matches_metrics_evals(file_path: Option<&str>, code: &str) -> bool {
    let has_metric = contains_subword_ci(code, "mrr")
        || contains_subword_ci(code, "churn")
        || contains_subword_ci(code, "churned")
        || contains_subword_ci(code, "containment")
        || contains_subword_ci(code, "kpi")
        || contains_subword_ci(code, "kpis");
    if !has_metric {
        return false;
    }
    code.contains("SELECT ")
        || contains_ascii_ci(code, "dashboard")
        || file_path.is_some_and(|path| contains_ascii_ci(path, "dashboard"))
}

fn has_manifest_version_3(code: &str) -> bool {
    let bytes = code.as_bytes();
    let needle = "manifest_version";
    let mut pos = 0usize;
    while let Some(rel) = code[pos..].find(needle) {
        let idx = pos + rel;
        let after = idx + needle.len();
        let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let after_ok = bytes.get(after).is_none_or(|&b| !is_ident_byte(b));
        if before_ok && after_ok && matches_colon_three(&code[after..]) {
            return true;
        }
        pos = after;
    }
    false
}

fn matches_colon_three(rest: &str) -> bool {
    let after_quote = rest
        .strip_prefix('"')
        .or_else(|| rest.strip_prefix('\''))
        .unwrap_or(rest);
    let Some(after_colon) = after_quote.trim_start().strip_prefix(':') else {
        return false;
    };
    let rhs = after_colon.trim_start();
    let Some(tail) = rhs.strip_prefix('3') else {
        return false;
    };
    tail.as_bytes()
        .first()
        .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'.')
}

/// Strips SQL `-- ...` line comments outside quotes without disturbing C/JS `i--` / `--i`.
fn strip_sql_dash_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b'"' | b'\'' | b'`') {
            let end = advance_sql_quoted_span(bytes, i + 1, b);
            out.extend_from_slice(&bytes[i..end]);
            i = end;
            continue;
        }
        if is_sql_dash_comment_start(bytes, i) {
            out.push(b' ');
            i = skip_sql_comment_line(bytes, i + 2);
            continue;
        }
        out.push(b);
        i += 1;
    }

    String::from_utf8(out).unwrap_or_default()
}

fn advance_sql_quoted_span(bytes: &[u8], mut i: usize, quote: u8) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_sql_comment_line(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn is_sql_dash_comment_start(bytes: &[u8], i: usize) -> bool {
    if bytes.get(i) != Some(&b'-') || bytes.get(i + 1) != Some(&b'-') {
        return false;
    }
    let prev_ok = i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'\r' | b'\n' | b';');
    let next = bytes.get(i + 2).copied();
    let next_ok = matches!(next, None | Some(b' ' | b'\t' | b'\r' | b'\n' | b'-'));
    prev_ok && next_ok
}

fn contains_sql_words_ci(text: &str, words: &[&str]) -> bool {
    if words.is_empty() {
        return true;
    }
    let tokens: Vec<&str> = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.len() < words.len() {
        return false;
    }
    tokens.windows(words.len()).any(|win| {
        win.iter()
            .zip(words.iter())
            .all(|(got, expected)| got.eq_ignore_ascii_case(expected))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(cards: &[&SemanticHazardCard]) -> Vec<&'static str> {
        cards.iter().map(|c| c.tag).collect()
    }

    #[test]
    fn all_five_domain_and_epoch_cards_satisfy_line_and_bpe_budgets() {
        assert_eq!(DOMAIN_AND_EPOCH_CARDS.len(), 5);
        for card in &DOMAIN_AND_EPOCH_CARDS {
            assert!(
                (2..=3).contains(&card.payload.len()),
                "card {} has {} lines",
                card.tag,
                card.payload.len()
            );
            assert_eq!(card.cooldown_turns, 8);
            let joined = card.payload.join("\n");
            let est = crate::semantic_scanner::tests_bpe_estimate_helper(&joined, card.tag);
            assert!(
                est <= 45,
                "card {} exceeded 45 BPE tokens: {est} ({joined})",
                card.tag
            );
        }
    }

    #[test]
    fn vibe_authz_rls_triggers_without_rls_and_clears_when_rls_present() {
        let missing_rls = "CREATE TABLE customer_invoices (id uuid primary key, total int);";
        assert_eq!(
            tags(&scan_domain_and_epoch_hazards(
                Some("migrations/001.sql"),
                missing_rls
            )),
            vec!["JIT:VIBE-AUTHZ-RLS"]
        );

        let commented_rls = "\
            CREATE TABLE customer_invoices (id uuid primary key);\n\
            -- ALTER TABLE customer_invoices ENABLE ROW LEVEL SECURITY;\n\
        ";
        assert_eq!(
            tags(&scan_domain_and_epoch_hazards(
                Some("migrations/001.sql"),
                commented_rls
            )),
            vec!["JIT:VIBE-AUTHZ-RLS"]
        );

        let with_rls = "\
            CREATE TABLE customer_invoices (id uuid primary key, tenant_id uuid not null);\n\
            ALTER TABLE customer_invoices ENABLE ROW LEVEL SECURITY;\n\
        ";
        assert!(scan_domain_and_epoch_hazards(Some("migrations/001.sql"), with_rls).is_empty());

        let supabase_client = "const { data } = await supabase.from('profiles').select('*');";
        assert_eq!(
            tags(&scan_domain_and_epoch_hazards(
                Some("src/api.ts"),
                supabase_client
            )),
            vec!["JIT:VIBE-AUTHZ-RLS"]
        );
    }

    #[test]
    fn react_native_legacy_bridge_triggers_and_ignores_comments() {
        for legacy in [
            "const { PayModule } = NativeModules;",
            "BatchedBridge.registerCallableModule('Foo', Foo);",
            "const tag = findNodeHandle(this.viewRef);",
        ] {
            assert_eq!(
                tags(&scan_domain_and_epoch_hazards(
                    Some("src/NativePay.tsx"),
                    legacy
                )),
                vec!["JIT:RN-NEW-ARCH"],
                "failed for: {legacy}"
            );
        }

        let clean_jsi = "// Migrated off NativeModules and findNodeHandle to TurboModules\nexport const ok = 1;";
        assert!(scan_domain_and_epoch_hazards(Some("src/NativePay.tsx"), clean_jsi).is_empty());
    }

    #[test]
    fn saas_nhi_triggers_on_webhooks_and_integrations_without_false_positives() {
        for snippet in [
            "app.post('/api/webhook', handleEvent);",
            "headers.set('Idempotency-Key', req.idempotency_key);",
            "const client = new Stripe(env.STRIPE_KEY);",
            "await hubspot.crm.contacts.basicApi.create(payload);",
            "const creds = load_service_account(path);",
        ] {
            assert_eq!(
                tags(&scan_domain_and_epoch_hazards(Some("src/sync.ts"), snippet)),
                vec!["JIT:SAAS-NHI"],
                "failed for: {snippet}"
            );
        }

        // Plural "stripes" in UI styling should not false-trigger SaaS Stripe integration
        let css_stripes = "const theme = 'zebra_stripes';";
        assert!(scan_domain_and_epoch_hazards(Some("src/Table.tsx"), css_stripes).is_empty());
    }

    #[test]
    fn browser_extension_mv3_and_webext_apis_trigger() {
        for snippet in [
            r#"{"name": "Ext", "manifest_version": 3, "version": "1.0.0"}"#,
            "const manifest = { manifest_version: 3 };",
            "chrome.runtime.onMessage.addListener((msg) => {});",
            "await browser.tabs.query({ active: true });",
        ] {
            assert_eq!(
                tags(&scan_domain_and_epoch_hazards(
                    Some("extension/manifest.json"),
                    snippet
                )),
                vec!["JIT:BROWSER-EXT"],
                "failed for: {snippet}"
            );
        }

        let mv2_or_30 = r#"{"manifest_version": 2}"#;
        assert!(scan_domain_and_epoch_hazards(Some("manifest.json"), mv2_or_30).is_empty());
    }

    #[test]
    fn metrics_evals_requires_kpi_token_paired_with_select_or_dashboard() {
        for (path, snippet) in [
            (None, "const q = 'SELECT sum(mrr) FROM subscriptions';"),
            (None, "export function ChurnDashboard({ churnRate }) {}"),
            (
                None,
                "const sql = \"SELECT containment FROM bot_sessions\";",
            ),
            (
                Some("src/dashboard/ExecutiveSummary.tsx"),
                "const primaryKpi = total / active;",
            ),
        ] {
            assert_eq!(
                tags(&scan_domain_and_epoch_hazards(path, snippet)),
                vec!["JIT:METRICS-EVALS"],
                "failed for path={path:?}, snippet={snippet}"
            );
        }

        // Unpaired metric variable without `SELECT ` or `dashboard` must NOT trigger
        assert!(
            scan_domain_and_epoch_hazards(
                Some("src/domain/model.rs"),
                "pub struct Sub { mrr: i64 }"
            )
            .is_empty()
        );
        // Substring "kpi" inside "cockpit" must NOT false-trigger
        assert!(
            scan_domain_and_epoch_hazards(
                Some("src/dashboard/view.rs"),
                "pub fn render_cockpit_dashboard() {}"
            )
            .is_empty()
        );
    }
}
