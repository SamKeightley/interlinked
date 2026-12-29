//! Three-pass persistent `SymbolId` move, rename, and body-rewrite reconciler.
//!
//! - **Pass 1:** Exact structural coordinate `(path, parent_scope, kind, name)`.
//! - **Pass 2:** Unique `$SELF` De Bruijn `body_hash` across function renames and cross-file moves.
//! - **Pass 3:** Greedy neighborhood Jaccard similarity `>= 0.75` (`4 * |A ∩ B| >= 3 * |A ∪ B|`)
//!   over `(parent_scope, kind, contract_tokens, callees)`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::lexer::extract_contract_feature_tokens;
use crate::{ParsedFile, SymbolId, SymbolKind, SymbolNode};

struct OldRef<'a> {
    path: &'a str,
    node: &'a SymbolNode,
    matched: bool,
}

struct NewCoord {
    file_idx: usize,
    sym_idx: usize,
    matched: bool,
}

type ExactKey = (String, Option<String>, SymbolKind, String);

/// Reconciles persistent 128-bit [`SymbolId`]s from `old_files` onto `new_files` across three passes.
pub fn reconcile_symbol_ids(
    old_files: &[(String, ParsedFile)],
    new_files: &mut [(String, ParsedFile)],
) {
    if old_files.is_empty() || new_files.is_empty() {
        return;
    }

    let mut old_pool: Vec<OldRef<'_>> = Vec::new();
    for (path, parsed) in old_files {
        for node in &parsed.symbols {
            old_pool.push(OldRef {
                path: path.as_str(),
                node,
                matched: false,
            });
        }
    }

    let mut new_pool: Vec<NewCoord> = Vec::new();
    for (f_idx, (_, parsed)) in new_files.iter().enumerate() {
        for s_idx in 0..parsed.symbols.len() {
            new_pool.push(NewCoord {
                file_idx: f_idx,
                sym_idx: s_idx,
                matched: false,
            });
        }
    }

    if old_pool.is_empty() || new_pool.is_empty() {
        return;
    }

    run_pass1_exact(&mut old_pool, &mut new_pool, new_files);
    run_pass2_unique_body_hash(&mut old_pool, &mut new_pool, new_files);
    run_pass3_jaccard(&mut old_pool, &mut new_pool, new_files);
    deduplicate_unmatched_ids(&new_pool, new_files);
}

fn run_pass1_exact(
    old_pool: &mut [OldRef<'_>],
    new_pool: &mut [NewCoord],
    new_files: &mut [(String, ParsedFile)],
) {
    let mut index: BTreeMap<ExactKey, VecDeque<usize>> = BTreeMap::new();
    for (o_idx, entry) in old_pool.iter().enumerate() {
        let key = (
            entry.path.to_string(),
            entry.node.parent_scope.clone(),
            entry.node.kind,
            entry.node.name.clone(),
        );
        index.entry(key).or_default().push_back(o_idx);
    }

    for n_entry in new_pool.iter_mut() {
        let key = {
            let (ref n_path, ref parsed) = new_files[n_entry.file_idx];
            let n_sym = &parsed.symbols[n_entry.sym_idx];
            (
                n_path.clone(),
                n_sym.parent_scope.clone(),
                n_sym.kind,
                n_sym.name.clone(),
            )
        };
        if let Some(o_idx) = index.get_mut(&key).and_then(VecDeque::pop_front) {
            old_pool[o_idx].matched = true;
            n_entry.matched = true;
            new_files[n_entry.file_idx].1.symbols[n_entry.sym_idx].id = old_pool[o_idx].node.id;
        }
    }
}

fn run_pass2_unique_body_hash(
    old_pool: &mut [OldRef<'_>],
    new_pool: &mut [NewCoord],
    new_files: &mut [(String, ParsedFile)],
) {
    let mut old_by_body: BTreeMap<(SymbolKind, [u8; 32]), Option<usize>> = BTreeMap::new();
    for (o_idx, entry) in old_pool.iter().enumerate() {
        if entry.matched {
            continue;
        }
        let key = (entry.node.kind, entry.node.body_hash);
        old_by_body
            .entry(key)
            .and_modify(|slot| *slot = None)
            .or_insert(Some(o_idx));
    }

    let mut new_by_body: BTreeMap<(SymbolKind, [u8; 32]), Option<usize>> = BTreeMap::new();
    for (n_idx, n_entry) in new_pool.iter().enumerate() {
        if n_entry.matched {
            continue;
        }
        let sym = &new_files[n_entry.file_idx].1.symbols[n_entry.sym_idx];
        let key = (sym.kind, sym.body_hash);
        new_by_body
            .entry(key)
            .and_modify(|slot| *slot = None)
            .or_insert(Some(n_idx));
    }

    for (key, maybe_n_idx) in new_by_body {
        if let Some(n_idx) = maybe_n_idx
            && let Some(&Some(o_idx)) = old_by_body.get(&key)
        {
            old_pool[o_idx].matched = true;
            new_pool[n_idx].matched = true;
            let coord = &new_pool[n_idx];
            new_files[coord.file_idx].1.symbols[coord.sym_idx].id = old_pool[o_idx].node.id;
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct JaccardCandidate {
    old_idx: usize,
    new_idx: usize,
    inter: usize,
    union: usize,
}

fn collect_jaccard_candidates(
    old_pool: &[OldRef<'_>],
    old_unmatched: &[(usize, BTreeSet<String>)],
    new_unmatched: &[(usize, SymbolKind, BTreeSet<String>)],
) -> Vec<JaccardCandidate> {
    let mut candidates = Vec::new();
    for &(o_idx, ref o_feats) in old_unmatched {
        let o_kind = old_pool[o_idx].node.kind;
        for &(n_idx, n_kind, ref n_feats) in new_unmatched {
            if o_kind != n_kind {
                continue;
            }
            let inter = o_feats.intersection(n_feats).count();
            let union = o_feats.len() + n_feats.len() - inter;
            // Exact rational threshold: inter / union >= 3 / 4 (0.75).
            if union > 0 && inter * 4 >= union * 3 {
                candidates.push(JaccardCandidate {
                    old_idx: o_idx,
                    new_idx: n_idx,
                    inter,
                    union,
                });
            }
        }
    }
    candidates
}

fn run_pass3_jaccard(
    old_pool: &mut [OldRef<'_>],
    new_pool: &mut [NewCoord],
    new_files: &mut [(String, ParsedFile)],
) {
    let old_unmatched: Vec<(usize, BTreeSet<String>)> = old_pool
        .iter()
        .enumerate()
        .filter(|(_, e)| !e.matched)
        .map(|(idx, e)| (idx, build_feature_set(e.node)))
        .collect();

    let new_unmatched: Vec<(usize, SymbolKind, BTreeSet<String>)> = new_pool
        .iter()
        .enumerate()
        .filter(|(_, e)| !e.matched)
        .map(|(idx, e)| {
            let sym = &new_files[e.file_idx].1.symbols[e.sym_idx];
            (idx, sym.kind, build_feature_set(sym))
        })
        .collect();

    if old_unmatched.is_empty() || new_unmatched.is_empty() {
        return;
    }

    let mut candidates = collect_jaccard_candidates(old_pool, &old_unmatched, &new_unmatched);
    candidates.sort_by(|a, b| {
        let lhs = (a.inter as u128) * (b.union as u128);
        let rhs = (b.inter as u128) * (a.union as u128);
        rhs.cmp(&lhs)
            .then_with(|| a.old_idx.cmp(&b.old_idx))
            .then_with(|| a.new_idx.cmp(&b.new_idx))
    });

    for cand in candidates {
        if old_pool[cand.old_idx].matched || new_pool[cand.new_idx].matched {
            continue;
        }
        old_pool[cand.old_idx].matched = true;
        new_pool[cand.new_idx].matched = true;
        let coord = &new_pool[cand.new_idx];
        new_files[coord.file_idx].1.symbols[coord.sym_idx].id = old_pool[cand.old_idx].node.id;
    }
}

fn build_feature_set(node: &SymbolNode) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let scope = node.parent_scope.as_deref().unwrap_or("<root>");
    set.insert(format!("scope:{scope}"));
    set.insert(format!("kind:{:?}", node.kind));

    for tok in extract_contract_feature_tokens(node) {
        set.insert(format!("ctok:{tok}"));
    }
    for callee in &node.callees {
        set.insert(format!("call:{callee}"));
    }
    set
}

/// Ensures newly added unmatched symbols never collide with a reconciled `SymbolId` inside `new_files`.
fn deduplicate_unmatched_ids(new_pool: &[NewCoord], new_files: &mut [(String, ParsedFile)]) {
    let mut claimed = BTreeSet::new();
    for entry in new_pool.iter().filter(|e| e.matched) {
        claimed.insert(new_files[entry.file_idx].1.symbols[entry.sym_idx].id);
    }
    for entry in new_pool.iter().filter(|e| !e.matched) {
        let (ref path, ref mut parsed) = new_files[entry.file_idx];
        let sym = &mut parsed.symbols[entry.sym_idx];
        if !claimed.insert(sym.id) {
            let mut salt = 1u32;
            loop {
                let fresh =
                    SymbolId::from_seed(path, sym.kind, &format!("{}#fresh{salt}", sym.name));
                if claimed.insert(fresh) {
                    sym.id = fresh;
                    break;
                }
                salt = salt.saturating_add(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_source;

    #[test]
    fn pass1_exact_coordinate_retains_id_across_full_rewrite() {
        let old_src = "pub fn authenticate(token: &str) -> bool { legacy_check(token) }\n";
        let new_src = "pub fn authenticate(jwt: &[u8], now: u64) -> Result<(), Err> { verify_pq(jwt, now) }\n";

        let old_parsed = parse_source("src/auth.rs", old_src);
        let orig_id = old_parsed.symbols[0].id;

        let mut new_files = vec![(
            "src/auth.rs".to_owned(),
            parse_source("src/auth.rs", new_src),
        )];
        reconcile_symbol_ids(&[("src/auth.rs".to_owned(), old_parsed)], &mut new_files);
        assert_eq!(new_files[0].1.symbols[0].id, orig_id);
    }

    #[test]
    fn pass2_preserves_symbol_id_across_cross_file_move_and_self_rename() {
        let old_a = r#"
pub fn fib_calc(n: u64) -> u64 {
    if n <= 1 {
        return n;
    }
    step_metric(n);
    fib_calc(n - 1) + fib_calc(n - 2)
}
"#;
        let new_b = r#"
// Relocated to math/series.rs and renamed fib_calc -> fibonacci_number
pub fn fibonacci_number(n: u64) -> u64 {
    if n <= 1 { return n; }
    step_metric(n);
    fibonacci_number(n - 1) + fibonacci_number(n - 2)
}
"#;
        let old_files = vec![(
            "src/old_a.rs".to_owned(),
            parse_source("src/old_a.rs", old_a),
        )];
        let orig_id = old_files[0].1.symbols[0].id;

        let mut new_files = vec![
            (
                "src/old_a.rs".to_owned(),
                parse_source("src/old_a.rs", "// emptied\n"),
            ),
            (
                "src/math/series.rs".to_owned(),
                parse_source("src/math/series.rs", new_b),
            ),
        ];
        assert_ne!(new_files[1].1.symbols[0].id, orig_id);

        reconcile_symbol_ids(&old_files, &mut new_files);
        assert_eq!(new_files[1].1.symbols[0].id, orig_id);
    }

    #[test]
    fn pass3_jaccard_075_matches_renamed_and_edited_symbol_while_rejecting_unrelated() {
        let old_src = r#"
pub fn settle_invoice(
    ledger: &mut Ledger,
    account: AccountId,
    amount_cents: i64,
    currency: CurrencyCode,
) -> Result<Receipt, BillingError> {
    validate_account(account);
    check_currency(currency);
    debit_balance(ledger, account, amount_cents);
    emit_receipt(account, amount_cents)
}
"#;
        // Renamed `settle_invoice` -> `finalize_invoice`, moved to `billing_v2.rs`, AND body modified
        // (added 1 new callee `audit_trail(account)` so Pass 1 and Pass 2 both miss, testing Pass 3!).
        let new_rewritten = r#"
pub fn finalize_invoice(
    ledger: &mut Ledger,
    account: AccountId,
    amount_cents: i64,
    currency: CurrencyCode,
) -> Result<Receipt, BillingError> {
    validate_account(account);
    check_currency(currency);
    audit_trail(account);
    debit_balance(ledger, account, amount_cents);
    emit_receipt(account, amount_cents)
}

pub fn parse_cli_flag(raw: &str) -> Option<bool> {
    trim_ascii(raw)
}
"#;
        let old_files = vec![(
            "src/billing.rs".to_owned(),
            parse_source("src/billing.rs", old_src),
        )];
        let orig_id = old_files[0].1.symbols[0].id;

        let mut new_files = vec![(
            "src/billing_v2.rs".to_owned(),
            parse_source("src/billing_v2.rs", new_rewritten),
        )];
        let unrelated_seed_id = new_files[0].1.symbols[1].id;

        reconcile_symbol_ids(&old_files, &mut new_files);
        assert_eq!(new_files[0].1.symbols[0].id, orig_id);
        assert_eq!(new_files[0].1.symbols[1].id, unrelated_seed_id);
        assert_ne!(new_files[0].1.symbols[1].id, orig_id);
    }
}
