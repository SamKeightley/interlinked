//! Just-in-Time (JIT) micro-card injection engine for `interlinked`.
//!
//! Evaluates deterministic, high-signal hazard triggers against active tool
//! events and emits a compact `[interlinked:jit]` micro-block capped at 2 cards
//! per event to prevent context spam.

#![forbid(unsafe_code)]

mod cards;
mod matcher;
pub mod semantic_scanner;
pub mod stale_epoch_and_domain_cards;

use cards::ALL_CARDS;
pub use cards::JitCard;
pub use matcher::{JitInput, match_cards};
pub use semantic_scanner::{
    DEFAULT_COOLDOWN_TURNS, MAX_REFLEXIVE_CARDS, SEMANTIC_HAZARD_CARDS, SemanticHazardCard,
    WatermarkState, scan_semantic_hazards, select_reflexive_cards, strip_comments_preserve_code,
};
pub use stale_epoch_and_domain_cards::{DOMAIN_AND_EPOCH_CARDS, scan_domain_and_epoch_hazards};
use std::fmt::Write as _;

/// Returns all registered JIT micro-cards in deterministic priority order.
#[must_use]
pub fn list_all_cards() -> &'static [JitCard] {
    &ALL_CARDS
}

/// Formats matched JIT cards into a compact `[interlinked:jit]` micro-block.
///
/// Returns an empty string if `cards` is empty.
#[must_use]
pub fn format_injection(cards: &[JitCard]) -> String {
    if cards.is_empty() {
        return String::new();
    }

    let mut out = String::from("[interlinked:jit]\n");
    for card in cards {
        let _ = writeln!(out, "[{}] {}", card.id, card.title);
        for line in card.lines {
            let _ = writeln!(out, "- {line}");
        }
    }
    out
}

/// Formats reflexive semantic/domain [`SemanticHazardCard`]s into a compact
/// `[interlinked:jit]` micro-block. Returns an empty string when `cards` is empty.
#[must_use]
pub fn format_reflexive_injection(cards: &[&SemanticHazardCard]) -> String {
    if cards.is_empty() {
        return String::new();
    }

    let mut out = String::from("[interlinked:jit]\n");
    for card in cards {
        let _ = writeln!(out, "[{}]", card.tag);
        for line in card.payload {
            let _ = writeln!(out, "- {line}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(cards: &[JitCard]) -> Vec<&'static str> {
        cards.iter().map(|c| c.id).collect()
    }

    #[test]
    fn all_thirteen_cards_registered_and_strictly_two_to_three_lines() {
        let all = list_all_cards();
        assert_eq!(all.len(), 13);
        for card in all {
            assert!(
                (2..=3).contains(&card.lines.len()),
                "card {} has {} lines, expected 2..=3",
                card.id,
                card.lines.len()
            );
            assert!(!card.id.is_empty());
            assert!(!card.title.is_empty());
            assert!(!card.trigger.is_empty());
            for line in card.lines {
                assert!(!line.trim().is_empty());
            }
        }
    }

    #[test]
    fn non_matching_clean_code_yields_zero_cards() {
        let input = JitInput {
            file_path: Some("src/lib.rs"),
            content_or_diff: Some("pub fn add(a: i32, b: i32) -> i32 { a.saturating_add(b) }"),
            ..JitInput::default()
        };
        let matched = match_cards(&input, &[], &[]);
        assert!(matched.is_empty());
        assert_eq!(format_injection(&matched), "");
    }

    #[test]
    fn card_1_rust_unsafe_block_triggers_on_block_and_fn() {
        let block_input = JitInput {
            file_path: Some("src/mem.rs"),
            content_or_diff: Some("pub fn read(p: &u8) -> u8 { unsafe { *(p as *const u8) } }"),
            ..JitInput::default()
        };
        assert!(ids(&match_cards(&block_input, &[], &[])).contains(&"rust-unsafe-block"));

        let fn_input = JitInput {
            file_path: Some("src/mem.rs"),
            content_or_diff: Some("pub unsafe fn raw_op() {}"),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&fn_input, &[], &[])),
            vec!["rust-unsafe-block"]
        );

        let forbid_input = JitInput {
            file_path: Some("src/lib.rs"),
            content_or_diff: Some("#![forbid(unsafe_code)]\n// avoid unsafe { in comments\n"),
            ..JitInput::default()
        };
        assert!(match_cards(&forbid_input, &[], &[]).is_empty());
    }

    #[test]
    fn card_2_ffi_nullability_lifetime_triggers() {
        for snippet in [
            "extern \"C\" fn cb() {}",
            "extern \"system\" fn win_cb() {}",
            "fn take(p: *mut u8) {}",
            "fn peek(p: *const u8) {}",
        ] {
            let input = JitInput {
                file_path: Some("src/ffi.rs"),
                content_or_diff: Some(snippet),
                ..JitInput::default()
            };
            assert_eq!(
                ids(&match_cards(&input, &[], &[])),
                vec!["ffi-nullability-lifetime"],
                "failed for snippet: {snippet}"
            );
        }
    }

    #[test]
    fn card_3_rust_unwrap_prod_flags_prod_and_ignores_tests() {
        let prod_unwrap = JitInput {
            file_path: Some("src/parser.rs"),
            content_or_diff: Some("pub fn parse(s: &str) -> i32 { s.parse().unwrap() }"),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&prod_unwrap, &[], &[])),
            vec!["rust-unwrap-prod"]
        );

        let prod_expect = JitInput {
            file_path: Some("src/parser.rs"),
            content_or_diff: Some("pub fn parse(s: &str) -> i32 { s.parse().expect(\"int\") }"),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&prod_expect, &[], &[])),
            vec!["rust-unwrap-prod"]
        );

        let prod_panic = JitInput {
            file_path: Some("src/parser.rs"),
            content_or_diff: Some("pub fn fail() { panic!(\"boom\"); }"),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&prod_panic, &[], &[])),
            vec!["rust-unwrap-prod"]
        );

        // Inside #[cfg(test)] block (including tricky braces in strings/chars) MUST NOT trigger
        let cfg_test_only = JitInput {
            file_path: Some("src/parser.rs"),
            content_or_diff: Some(
                r#"
pub fn safe_parse(s: &str) -> Result<i32, std::num::ParseIntError> {
    s.parse()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #[test]
    fn parses_valid() {
        let tricky = "}}}";
        let ch = '}';
        assert_eq!(tricky.len(), 3);
        assert_eq!(ch, '}');
        assert_eq!("42".parse::<i32>().unwrap(), 42);
        let _ = Some(1).expect("test");
        if false { panic!("never"); }
    }
}
"#,
            ),
            ..JitInput::default()
        };
        assert!(match_cards(&cfg_test_only, &[], &[]).is_empty());

        // Prod code AFTER #[cfg(test)] mod tests; or after closed #[cfg(test)] block MUST trigger
        let prod_after_cfg_test = JitInput {
            file_path: Some("src/parser.rs"),
            content_or_diff: Some(
                r#"
#[cfg(test)]
mod tests {
    fn helper() { Some(1).unwrap(); }
}

pub fn bad_after() -> i32 {
    Some(1).unwrap()
}
"#,
            ),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&prod_after_cfg_test, &[], &[])),
            vec!["rust-unwrap-prod"]
        );

        // Prod code AFTER #[cfg(test)] mod tests; (semicolon external mod) MUST trigger
        let prod_after_ext_mod = JitInput {
            file_path: Some("src/parser.rs"),
            content_or_diff: Some(
                "#[cfg(test)]\nmod tests;\n\npub fn bad() { Some(1).unwrap(); }\n",
            ),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&prod_after_ext_mod, &[], &[])),
            vec!["rust-unwrap-prod"]
        );

        // Files under tests/ or *_test.rs MUST NOT trigger
        for test_path in [
            "tests/integration.rs",
            "crates/foo/tests/smoke.rs",
            r"crates\foo\tests\win.rs",
            "src/parser_test.rs",
        ] {
            let input = JitInput {
                file_path: Some(test_path),
                content_or_diff: Some("fn t() { Some(1).unwrap(); }"),
                ..JitInput::default()
            };
            assert!(
                match_cards(&input, &[], &[]).is_empty(),
                "test path should not trigger: {test_path}"
            );
        }
    }

    #[test]
    fn card_4_rust_async_lock_triggers_on_std_mutex_and_await() {
        let input = JitInput {
            file_path: Some("src/worker.rs"),
            content_or_diff: Some(
                "use std::sync::Mutex;\nasync fn run(m: &Mutex<u32>) { let _g = m.lock(); fetch().await; }",
            ),
            ..JitInput::default()
        };
        assert_eq!(ids(&match_cards(&input, &[], &[])), vec!["rust-async-lock"]);

        let tokio_mutex = JitInput {
            file_path: Some("src/worker.rs"),
            content_or_diff: Some(
                "use tokio::sync::Mutex;\nasync fn run(m: &Mutex<u32>) { let _g = m.lock().await; }",
            ),
            ..JitInput::default()
        };
        assert!(match_cards(&tokio_mutex, &[], &[]).is_empty());
    }

    #[test]
    fn card_5_sql_migration_ddl_triggers_and_allows_concurrent_index() {
        for ddl in [
            "ALTER TABLE users ADD COLUMN role TEXT;",
            "DROP TABLE legacy_sessions;",
            "alter table orders drop column old_flag;",
            "CREATE INDEX idx_users_email ON users (email);",
            "CREATE UNIQUE INDEX idx_users_email ON users (email);",
        ] {
            let input = JitInput {
                file_path: Some("db/migrations/0042.sql"),
                content_or_diff: Some(ddl),
                ..JitInput::default()
            };
            assert_eq!(
                ids(&match_cards(&input, &[], &[])),
                vec!["sql-migration-ddl"],
                "failed for DDL: {ddl}"
            );
        }

        let concurrent = JitInput {
            file_path: Some("db/migrations/0043.sql"),
            content_or_diff: Some("CREATE INDEX CONCURRENTLY idx_users_email ON users (email);"),
            ..JitInput::default()
        };
        assert!(match_cards(&concurrent, &[], &[]).is_empty());

        let python_migration = JitInput {
            file_path: Some("alembic/migrations/0003_add_col.py"),
            content_or_diff: Some(
                "def upgrade(): op.execute('ALTER TABLE items ADD COLUMN x INT')",
            ),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&python_migration, &[], &[])),
            vec!["sql-migration-ddl"]
        );
    }

    #[test]
    fn card_6_dependency_manifest_triggers() {
        for manifest in [
            "Cargo.toml",
            "crates/foo/Cargo.toml",
            "web/package.json",
            "ml/pyproject.toml",
            "services/api/go.mod",
        ] {
            let input = JitInput {
                file_path: Some(manifest),
                ..JitInput::default()
            };
            assert_eq!(
                ids(&match_cards(&input, &[], &[])),
                vec!["dependency-manifest"],
                "failed for manifest: {manifest}"
            );
        }
    }

    #[test]
    fn card_7_crypto_constant_time_triggers_on_domain_or_security_path() {
        let domain = vec!["crypto-and-protocols".to_owned()];
        let via_domain = JitInput {
            file_path: Some("src/verify.rs"),
            content_or_diff: Some(
                "pub fn ok(sig: &[u8], expected: &[u8]) -> bool { let signature = sig; signature == expected }",
            ),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&via_domain, &[], &domain)),
            vec!["crypto-constant-time"]
        );

        let via_sec_path = JitInput {
            file_path: Some("src/auth/hmac.rs"),
            content_or_diff: Some("pub fn buf() -> Vec<u8> { vec![0u8; 32] }"),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&via_sec_path, &[], &[])),
            vec!["crypto-constant-time"]
        );

        // Non-security path without crypto domain active should NOT fire on lexer `token ==`
        let lexer_token = JitInput {
            file_path: Some("src/lexer.rs"),
            content_or_diff: Some("pub fn is_eof(token: u8) -> bool { token == 0 }"),
            ..JitInput::default()
        };
        assert!(match_cards(&lexer_token, &[], &[]).is_empty());
    }

    #[test]
    fn card_8_python_security_sink_triggers_and_ignores_safe_loaders() {
        for bad in [
            "subprocess.run(cmd, shell=True)",
            "data = pickle.load(f)",
            "res = eval(user_expr)",
            "exec(code)",
            "cfg = yaml.load(raw)",
            "cfg = yaml.load(raw, Loader=yaml.FullLoader)",
        ] {
            let input = JitInput {
                file_path: Some("scripts/run.py"),
                content_or_diff: Some(bad),
                ..JitInput::default()
            };
            assert_eq!(
                ids(&match_cards(&input, &[], &[])),
                vec!["python-security-sink"],
                "failed for python sink: {bad}"
            );
        }

        let safe_py = JitInput {
            file_path: Some("scripts/run.py"),
            content_or_diff: Some(
                "cfg = yaml.load(raw, Loader=yaml.SafeLoader)\nmodel.eval()\n# avoid eval(x)\n",
            ),
            ..JitInput::default()
        };
        assert!(match_cards(&safe_py, &[], &[]).is_empty());
    }

    #[test]
    fn card_9_shell_ci_pinning_triggers_and_accepts_sha_pins() {
        let unpinned = JitInput {
            file_path: Some(".github/workflows/ci.yml"),
            content_or_diff: Some("steps:\n  - uses: actions/checkout@v4\n"),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&unpinned, &[], &[])),
            vec!["shell-ci-pinning"]
        );

        let untrusted_expr = JitInput {
            file_path: Some(".github/workflows/pr.yaml"),
            content_or_diff: Some("run: echo \"${{ github.event.pull_request.title }}\"\n"),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&untrusted_expr, &[], &[])),
            vec!["shell-ci-pinning"]
        );

        let pinned = JitInput {
            file_path: Some(".github/workflows/ci.yml"),
            content_or_diff: Some(
                "steps:\n  - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4\n",
            ),
            ..JitInput::default()
        };
        assert!(match_cards(&pinned, &[], &[]).is_empty());
    }

    #[test]
    fn card_10_ui_a11y_clickable_div_triggers_and_ignores_native_button() {
        let clickable_div = JitInput {
            file_path: Some("src/components/Card.tsx"),
            content_or_diff: Some("<div className=\"card\" onClick={() => open()}>Open</div>"),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&clickable_div, &[], &[])),
            vec!["ui-a11y-clickable-div"]
        );

        let vue_span = JitInput {
            file_path: Some("src/Item.vue"),
            content_or_diff: Some("<span @click=\"select\">Item</span>"),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&vue_span, &[], &[])),
            vec!["ui-a11y-clickable-div"]
        );

        let native_button_inside_div = JitInput {
            file_path: Some("src/components/Card.tsx"),
            content_or_diff: Some(
                "<div className=\"card\"><button type=\"button\" onClick={() => open()}>Open</button></div>",
            ),
            ..JitInput::default()
        };
        assert!(match_cards(&native_button_inside_div, &[], &[]).is_empty());
    }

    #[test]
    fn card_11_stuck_loop_two_hypotheses_triggers_at_two_failures() {
        let one_fail = JitInput {
            consecutive_failures: 1,
            ..JitInput::default()
        };
        assert!(match_cards(&one_fail, &[], &[]).is_empty());

        let two_fails = JitInput {
            consecutive_failures: 2,
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&two_fails, &[], &[])),
            vec!["stuck-loop-two-hypotheses"]
        );
    }

    #[test]
    fn card_12_constitution_edit_guard_triggers() {
        for path in [
            "AGENTS.md",
            r"d:\repo\AGENTS.md",
            ".agents/interlinked.toml",
            "repo/.agents/autonomy.json",
        ] {
            let input = JitInput {
                file_path: Some(path),
                ..JitInput::default()
            };
            assert_eq!(
                ids(&match_cards(&input, &[], &[])),
                vec!["constitution-edit-guard"],
                "failed for constitution path: {path}"
            );
        }
    }

    #[test]
    fn caps_output_at_two_cards_in_deterministic_priority_order() {
        let input = JitInput {
            file_path: Some("src/auth/ffi.rs"),
            content_or_diff: Some(
                "use std::sync::Mutex;\n\
                 pub unsafe fn handle(p: *mut u8, token: &[u8], expected: &[u8]) {\n\
                     if token == expected { Some(1).unwrap(); }\n\
                     let _ = p;\n\
                     async { fetch().await; };\n\
                 }",
            ),
            consecutive_failures: 3,
            ..JitInput::default()
        };
        let matched = match_cards(&input, &[], &[]);
        assert_eq!(matched.len(), 2);
        assert_eq!(
            ids(&matched),
            vec!["stuck-loop-two-hypotheses", "rust-unsafe-block"]
        );

        let rendered = format_injection(&matched);
        assert!(rendered.starts_with("[interlinked:jit]\n"));
        assert!(rendered.contains("[stuck-loop-two-hypotheses]"));
        assert!(rendered.contains("[rust-unsafe-block]"));
        assert!(
            rendered.len() <= 500,
            "injection too verbose ({} bytes): {rendered}",
            rendered.len()
        );
    }

    #[test]
    fn grouped_std_sync_mutex_and_multiline_jsx_div_trigger() {
        let grouped = JitInput {
            file_path: Some("src/pool.rs"),
            content_or_diff: Some(
                "use std::sync::{Arc, Mutex};\nasync fn poll(m: Arc<Mutex<u8>>) { let _ = m; work().await; }",
            ),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&grouped, &[], &[])),
            vec!["rust-async-lock"]
        );

        let multiline_div = JitInput {
            file_path: Some("src/Button.jsx"),
            content_or_diff: Some(
                "<div\n  className=\"btn\"\n  onClick={(e) => run(e)}\n>Go</div>",
            ),
            ..JitInput::default()
        };
        assert_eq!(
            ids(&match_cards(&multiline_div, &[], &[])),
            vec!["ui-a11y-clickable-div"]
        );
    }

    #[test]
    fn card_13_floor_guard_ratchet_triggers_and_avoids_test_allow_false_positives() {
        // Rust prod #[allow(] and test #[ignore] trigger
        for (path, snippet) in [
            ("src/engine.rs", "#[allow(dead_code)]\npub fn helper() {}\n"),
            (
                "src/engine.rs",
                "#[cfg(test)]\nmod tests {\n    #[test]\n    #[ignore]\n    fn flaky() {}\n}\n",
            ),
            (
                "tests/smoke.rs",
                "#[test]\n#[ignore = \"todo\"]\nfn skipped_it() {}\n",
            ),
            ("src/app.ts", "// @ts-ignore\nconst x: number = 'bad';\n"),
            ("src/app.tsx", "// @ts-expect-error\nrender();\n"),
            ("src/util.js", "/* eslint-disable no-eval */\n"),
            ("src/app.test.ts", "it.skip('handles auth', () => {});\n"),
            ("src/app.spec.tsx", "describe.skip('suite', () => {});\n"),
            (
                "tests/test_api.py",
                "@pytest.mark.skip(reason='broken')\ndef test_x(): pass\n",
            ),
            ("src/auth.py", "token = raw  # nosemgrep: hardcoded-token\n"),
            ("src/types.py", "val: int = 'oops'  # type: ignore\n"),
            (
                "pkg/srv.go",
                "func Run() { _ = closeConn() //nolint:errcheck\n}\n",
            ),
            (
                "pkg/srv_test.go",
                "func TestSrv(t *testing.T) { t.Skip(\"skip\") }\n",
            ),
        ] {
            let input = JitInput {
                file_path: Some(path),
                content_or_diff: Some(snippet),
                ..JitInput::default()
            };
            assert_eq!(
                ids(&match_cards(&input, &[], &[])),
                vec!["floor-guard-ratchet"],
                "expected floor-guard-ratchet for {path}: {snippet}"
            );
        }

        // #[cfg(test)] #[allow(clippy::unwrap_used)] and integration test #[allow(...)] MUST NOT trigger
        for (path, clean_snippet) in [
            (
                "src/lib.rs",
                "#[cfg(test)]\n#[allow(clippy::unwrap_used)]\nmod tests {\n    #[test]\n    fn ok() { assert_eq!(Some(1).unwrap(), 1); }\n}\n",
            ),
            (
                "tests/it.rs",
                "#![allow(clippy::unwrap_used)]\n#[test]\nfn ok() {}\n",
            ),
            (
                "src/matcher.rs",
                "pub fn msg() -> &'static str { \"never add #[allow( or #[ignore]\" }\n",
            ),
            (
                "src/app.ts",
                "export function sum(a: number, b: number) { return a + b; }\n",
            ),
            (
                "src/app.py",
                "def add(a: int, b: int) -> int:\n    return a + b\n",
            ),
            (
                "pkg/srv.go",
                "package pkg\nfunc Add(a, b int) int { return a + b }\n",
            ),
        ] {
            let input = JitInput {
                file_path: Some(path),
                content_or_diff: Some(clean_snippet),
                ..JitInput::default()
            };
            assert!(
                match_cards(&input, &[], &[]).is_empty(),
                "unexpected trigger on clean code for {path}: {clean_snippet}"
            );
        }
    }

    #[test]
    fn unified_diff_ignores_deleted_lines() {
        let diff = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,3 @@
 pub fn safe() -> Option<i32> {
-    Some(Some(1).unwrap())
+    Some(1)
 }
";
        let input = JitInput {
            file_path: Some("src/lib.rs"),
            content_or_diff: Some(diff),
            ..JitInput::default()
        };
        assert!(match_cards(&input, &[], &[]).is_empty());
    }

    #[test]
    fn reflexive_exports_and_formatting_integrate_with_baseline_catalog() {
        // Baseline 13-card catalog remains intact
        assert_eq!(list_all_cards().len(), 13);
        assert_eq!(format_reflexive_injection(&[]), "");

        let mut state = WatermarkState::new();
        let selected = select_reflexive_cards(
            Some("migrations/010_tenants.sql"),
            "CREATE TABLE org_secrets (id uuid primary key);\n// avoid unsafe",
            &mut state,
            &[],
        );
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].tag, "JIT:VIBE-AUTHZ-RLS");
        assert_eq!(selected[0].primitive_code, 0x0201);

        let rendered = format_reflexive_injection(&selected);
        assert!(rendered.starts_with("[interlinked:jit]\n[JIT:VIBE-AUTHZ-RLS]\n- "));
    }
}
