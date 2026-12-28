//! `interlinked fragment` — Conflict-free Markdown changelog fragment manager.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::json::JsonValue;
use interlinked_core::markdown::parse_frontmatter;
use interlinked_core::util::{atomic_write_lf, normalize_lf, utc_now_iso};

use super::{emit_workflow_err, resolve_within_target};

const FRAGMENT_MARKER: &str = "<!-- interlinked:fragments -->";
const VALID_FRAGMENT_KINDS: &[&str] = &[
    "breaking",
    "security",
    "added",
    "changed",
    "fixed",
    "removed",
    "note",
    "decision",
    "tombstone",
];

pub(crate) enum FragmentAction {
    New {
        title: String,
        kind: String,
        id: Option<String>,
        body: Option<String>,
    },
    List,
    Preview {
        heading: Option<String>,
    },
    Rollup {
        into: String,
        heading: Option<String>,
        keep: bool,
        dry_run: bool,
    },
}

#[derive(Debug, Clone)]
struct ParsedFragment {
    id: String,
    filename: String,
    rel_path: String,
    kind: String,
    created: String,
    title: String,
    body: String,
}

impl ParsedFragment {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        for (k, v) in [
            ("id", &self.id),
            ("filename", &self.filename),
            ("path", &self.rel_path),
            ("kind", &self.kind),
            ("created", &self.created),
            ("title", &self.title),
            ("body", &self.body),
        ] {
            m.insert(k.to_string(), JsonValue::Str(v.clone()));
        }
        JsonValue::Object(m)
    }
}

pub(crate) fn run_fragment_cmd(
    target: &Path,
    dir_rel: &str,
    action: &FragmentAction,
    as_json: bool,
) -> i32 {
    let Some(frag_dir) = resolve_within_target(target, dir_rel) else {
        return emit_workflow_err(
            &format!("Invalid fragment directory (path traversal rejected): '{dir_rel}'"),
            as_json,
        );
    };

    match action {
        FragmentAction::New {
            title,
            kind,
            id,
            body,
        } => fragment_new(
            target,
            &frag_dir,
            title,
            kind,
            id.as_deref(),
            body.as_deref(),
            as_json,
        ),
        FragmentAction::List => fragment_list(target, &frag_dir, dir_rel, as_json),
        FragmentAction::Preview { heading } => {
            fragment_preview(target, &frag_dir, dir_rel, heading.as_deref(), as_json)
        }
        FragmentAction::Rollup {
            into,
            heading,
            keep,
            dry_run,
        } => fragment_rollup(
            target,
            &frag_dir,
            into,
            heading.as_deref(),
            *keep,
            *dry_run,
            as_json,
        ),
    }
}

fn fragment_new(
    target: &Path,
    frag_dir: &Path,
    raw_title: &str,
    raw_kind: &str,
    raw_id: Option<&str>,
    raw_body: Option<&str>,
    as_json: bool,
) -> i32 {
    let clean_title = raw_title
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if clean_title.is_empty() {
        return emit_workflow_err("Fragment --title must be non-empty", as_json);
    }

    let kind = raw_kind.trim().to_ascii_lowercase();
    if !VALID_FRAGMENT_KINDS.contains(&kind.as_str()) {
        return emit_workflow_err(
            &format!(
                "Invalid fragment --kind '{kind}' (expected one of {})",
                VALID_FRAGMENT_KINDS.join(", ")
            ),
            as_json,
        );
    }

    let created_iso = utc_now_iso();
    let frag_id = match resolve_fragment_id(frag_dir, raw_id, &clean_title, &created_iso) {
        Ok(id) => id,
        Err(msg) => return emit_workflow_err(&msg, as_json),
    };

    let filename = format!("{frag_id}.md");
    let dest = frag_dir.join(&filename);
    let body_clean = raw_body
        .map(normalize_lf)
        .map(|b| b.trim().to_string())
        .unwrap_or_default();
    let doc = format_fragment_markdown(&frag_id, &kind, &created_iso, &clean_title, &body_clean);

    if let Err(err) = atomic_write_lf(&dest, &doc) {
        return emit_workflow_err(&err.to_string(), as_json);
    }

    let rel_path = dest
        .strip_prefix(target)
        .unwrap_or(&dest)
        .to_string_lossy()
        .replace('\\', "/");
    let parsed = ParsedFragment {
        id: frag_id,
        filename,
        rel_path: rel_path.clone(),
        kind,
        created: created_iso,
        title: clean_title,
        body: body_clean,
    };

    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("action".to_string(), JsonValue::Str("new".to_string()));
        m.insert("fragment".to_string(), parsed.to_json());
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        println!("WRITE: {rel_path}");
    }
    0
}

fn resolve_fragment_id(
    frag_dir: &Path,
    raw_id: Option<&str>,
    clean_title: &str,
    created_iso: &str,
) -> Result<String, String> {
    if let Some(explicit) = raw_id.map(str::trim).filter(|s| !s.is_empty()) {
        let stripped = explicit.strip_suffix(".md").unwrap_or(explicit);
        if !is_valid_fragment_id(stripped) || stripped.eq_ignore_ascii_case("readme") {
            return Err(format!(
                "Invalid fragment --id '{explicit}' (must match [A-Za-z0-9][A-Za-z0-9_-]*)"
            ));
        }
        if frag_dir.join(format!("{stripped}.md")).exists() {
            return Err(format!("Fragment '{stripped}.md' already exists"));
        }
        return Ok(stripped.to_string());
    }

    let utc_compact = created_iso.replace(['-', ':'], "");
    let slug = slugify_title(clean_title);
    let base = format!("{utc_compact}_{slug}");
    let mut cand = base.clone();
    let mut suffix = 2usize;
    while frag_dir.join(format!("{cand}.md")).exists() {
        cand = format!("{base}-{suffix}");
        suffix += 1;
    }
    Ok(cand)
}

fn format_fragment_markdown(
    frag_id: &str,
    kind: &str,
    created_iso: &str,
    clean_title: &str,
    body_clean: &str,
) -> String {
    let escaped_title = clean_title.replace('\\', "\\\\").replace('"', "\\\"");
    let mut doc = format!(
        "---\nid: {frag_id}\nkind: {kind}\ncreated: {created_iso}\ntitle: \"{escaped_title}\"\n---\n\n- **[{kind}] {clean_title}**\n"
    );
    if !body_clean.is_empty() {
        doc.push('\n');
        for ln in body_clean.lines() {
            if ln.trim().is_empty() {
                doc.push('\n');
            } else {
                doc.push_str("  ");
                doc.push_str(ln);
                doc.push('\n');
            }
        }
    }
    doc
}

fn fragment_list(target: &Path, frag_dir: &Path, dir_rel: &str, as_json: bool) -> i32 {
    let items = load_fragments(target, frag_dir);
    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("action".to_string(), JsonValue::Str("list".to_string()));
        m.insert(
            "dir".to_string(),
            JsonValue::Str(dir_rel.replace('\\', "/")),
        );
        m.insert(
            "count".to_string(),
            JsonValue::Int(i64::try_from(items.len()).unwrap_or(0)),
        );
        m.insert(
            "fragments".to_string(),
            JsonValue::Array(items.iter().map(ParsedFragment::to_json).collect()),
        );
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else if items.is_empty() {
        println!("(no pending fragments)");
    } else {
        for it in &items {
            println!("[{}] {}: {}", it.kind, it.filename, it.title);
        }
    }
    0
}

fn default_unreleased_heading(heading: Option<&str>) -> String {
    let today = utc_now_iso().get(..10).unwrap_or("unreleased").to_string();
    heading
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("## Unreleased ({today})"))
}

fn fragment_preview(
    target: &Path,
    frag_dir: &Path,
    dir_rel: &str,
    heading: Option<&str>,
    as_json: bool,
) -> i32 {
    let items = load_fragments(target, frag_dir);
    let eff_heading = default_unreleased_heading(heading);
    let section = if items.is_empty() {
        String::new()
    } else {
        render_fragments_section(&items, &eff_heading)
    };

    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("action".to_string(), JsonValue::Str("preview".to_string()));
        m.insert(
            "dir".to_string(),
            JsonValue::Str(dir_rel.replace('\\', "/")),
        );
        m.insert("heading".to_string(), JsonValue::Str(eff_heading));
        m.insert(
            "count".to_string(),
            JsonValue::Int(i64::try_from(items.len()).unwrap_or(0)),
        );
        m.insert("section".to_string(), JsonValue::Str(section));
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else if section.is_empty() {
        println!("(no pending fragments)");
    } else {
        println!("{section}");
    }
    0
}

fn fragment_rollup(
    target: &Path,
    frag_dir: &Path,
    into_raw: &str,
    heading: Option<&str>,
    keep: bool,
    dry_run: bool,
    as_json: bool,
) -> i32 {
    let Some(into_path) = resolve_within_target(target, into_raw) else {
        return emit_workflow_err(
            &format!("Invalid --into path (path traversal rejected): '{into_raw}'"),
            as_json,
        );
    };
    let into_rel = into_path
        .strip_prefix(target)
        .unwrap_or(&into_path)
        .to_string_lossy()
        .replace('\\', "/");

    let files = list_fragment_files(frag_dir);
    let eff_heading = default_unreleased_heading(heading);
    if files.is_empty() {
        return emit_rollup_result(
            &into_rel,
            &eff_heading,
            &[],
            Vec::new(),
            keep,
            dry_run,
            String::new(),
            as_json,
        );
    }

    let items: Vec<ParsedFragment> = files
        .iter()
        .map(|fp| parse_fragment_file(fp, target))
        .collect();
    let section = render_fragments_section(&items, &eff_heading);
    let updated_doc = splice_section_into_doc(&into_path, &section);

    if !dry_run && let Err(err) = atomic_write_lf(&into_path, &updated_doc) {
        return emit_workflow_err(&err.to_string(), as_json);
    }

    let mut deleted = Vec::new();
    if !keep {
        for fp in &files {
            let rel = fp
                .strip_prefix(target)
                .unwrap_or(fp)
                .to_string_lossy()
                .replace('\\', "/");
            deleted.push(rel);
            if !dry_run {
                let _ = fs::remove_file(fp);
            }
        }
    }

    emit_rollup_result(
        &into_rel,
        &eff_heading,
        &items,
        deleted,
        keep,
        dry_run,
        section,
        as_json,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_rollup_result(
    into_rel: &str,
    eff_heading: &str,
    items: &[ParsedFragment],
    deleted: Vec<String>,
    keep: bool,
    dry_run: bool,
    section: String,
    as_json: bool,
) -> i32 {
    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("action".to_string(), JsonValue::Str("rollup".to_string()));
        m.insert("into".to_string(), JsonValue::Str(into_rel.to_string()));
        m.insert(
            "heading".to_string(),
            JsonValue::Str(eff_heading.to_string()),
        );
        m.insert(
            "rolledUp".to_string(),
            JsonValue::Int(i64::try_from(items.len()).unwrap_or(0)),
        );
        if !items.is_empty() {
            let paths = items
                .iter()
                .map(|it| JsonValue::Str(it.rel_path.clone()))
                .collect();
            m.insert("fragments".to_string(), JsonValue::Array(paths));
        }
        let del_vals = deleted.into_iter().map(JsonValue::Str).collect();
        m.insert("deleted".to_string(), JsonValue::Array(del_vals));
        m.insert("kept".to_string(), JsonValue::Bool(keep));
        m.insert("dryRun".to_string(), JsonValue::Bool(dry_run));
        m.insert("section".to_string(), JsonValue::Str(section));
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else if items.is_empty() {
        println!("interlinked fragment rollup: 0 pending fragments");
    } else {
        let verb = if dry_run { "WOULD ROLLUP" } else { "ROLLUP" };
        println!("{verb}: {} fragment(s) -> {into_rel}", items.len());
    }
    0
}

fn splice_section_into_doc(into_path: &Path, section: &str) -> String {
    if !into_path.is_file() {
        return format!("{section}\n");
    }
    let existing = normalize_lf(&fs::read_to_string(into_path).unwrap_or_default());
    let Some(mpos) = existing.find(FRAGMENT_MARKER) else {
        let base = existing.trim_end();
        return if base.is_empty() {
            format!("{section}\n")
        } else {
            format!("{base}\n\n{section}\n")
        };
    };

    let after_marker = mpos + FRAGMENT_MARKER.len();
    let eol = existing
        .get(after_marker..)
        .and_then(|s| s.find('\n').map(|off| after_marker + off));
    match eol {
        Some(line_end) => {
            let prefix = existing.get(..line_end).unwrap_or("");
            let suffix = existing
                .get(line_end + 1..)
                .unwrap_or("")
                .trim_start_matches('\n');
            if suffix.trim().is_empty() {
                format!("{prefix}\n\n{section}\n")
            } else {
                format!("{prefix}\n\n{section}\n\n{}\n", suffix.trim_end())
            }
        }
        None => format!("{existing}\n\n{section}\n"),
    }
}

fn is_valid_fragment_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && bytes.len() <= 120
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

fn slugify_title(title: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "fragment".to_string()
    } else {
        trimmed.to_string()
    }
}

fn list_fragment_files(frag_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(frag_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("md"))
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.eq_ignore_ascii_case("readme.md"))
        })
        .collect();
    files.sort();
    files
}

fn load_fragments(target: &Path, frag_dir: &Path) -> Vec<ParsedFragment> {
    list_fragment_files(frag_dir)
        .iter()
        .map(|fp| parse_fragment_file(fp, target))
        .collect()
}

fn parse_fragment_file(fpath: &Path, target: &Path) -> ParsedFragment {
    let raw = normalize_lf(&fs::read_to_string(fpath).unwrap_or_default());
    let fm = parse_frontmatter(&raw).unwrap_or_default();
    let stem = fpath
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("fragment");
    let frag_id = fm
        .get("id")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(stem)
        .to_string();
    let kind = fm
        .get("kind")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "changed".to_string());
    let created = fm.get("created").cloned().unwrap_or_default();
    let mut title = fm.get("title").cloned().unwrap_or_default();

    let lines: Vec<&str> = raw.lines().collect();
    let body_after_fm = if lines.len() >= 3 && lines.first().copied() == Some("---") {
        lines.iter().enumerate().skip(1).find_map(|(idx, ln)| {
            (ln.trim() == "---").then(|| lines.get(idx + 1..).unwrap_or(&[]).join("\n"))
        })
    } else {
        None
    };
    let rest = body_after_fm.as_deref().unwrap_or(&raw).trim();
    finalize_parsed_fragment(fpath, target, frag_id, kind, created, &mut title, rest)
}

fn finalize_parsed_fragment(
    fpath: &Path,
    target: &Path,
    id: String,
    kind: String,
    created: String,
    title: &mut String,
    trimmed_body: &str,
) -> ParsedFragment {
    let mut extra_body = String::new();
    if !trimmed_body.is_empty() {
        let blines: Vec<&str> = trimmed_body.lines().collect();
        let first = blines.first().copied().unwrap_or("").trim();
        if title.is_empty() {
            *title = first.trim_start_matches(['-', '*', ' ']).trim().to_string();
            extra_body = blines
                .get(1..)
                .unwrap_or(&[])
                .iter()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join("\n");
        } else if first.starts_with("- **[") {
            let dedented: Vec<&str> = blines
                .get(1..)
                .unwrap_or(&[])
                .iter()
                .map(|l| l.strip_prefix("  ").unwrap_or(l))
                .collect();
            extra_body = dedented.join("\n").trim().to_string();
        } else {
            extra_body = trimmed_body.to_string();
        }
    }

    let filename = fpath
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let rel_path = fpath
        .strip_prefix(target)
        .unwrap_or(fpath)
        .to_string_lossy()
        .replace('\\', "/");

    ParsedFragment {
        id,
        filename,
        rel_path,
        kind,
        created,
        title: title.clone(),
        body: extra_body,
    }
}

fn render_fragments_section(fragments: &[ParsedFragment], heading: &str) -> String {
    let hdr = if heading.trim_start().starts_with('#') {
        heading.trim().to_string()
    } else {
        format!("## {}", heading.trim())
    };
    let mut by_kind: BTreeMap<String, Vec<&ParsedFragment>> = BTreeMap::new();
    for f in fragments {
        by_kind.entry(f.kind.clone()).or_default().push(f);
    }

    let mut ordered_kinds: Vec<String> = VALID_FRAGMENT_KINDS
        .iter()
        .filter(|&&k| by_kind.contains_key(k))
        .map(|&k| k.to_string())
        .collect();
    for k in by_kind.keys() {
        if !ordered_kinds.contains(k) {
            ordered_kinds.push(k.clone());
        }
    }

    let mut lines = vec![hdr];
    for kind in ordered_kinds {
        lines.push(String::new());
        lines.push(format!("### {}", capitalize_ascii(&kind)));
        if let Some(group) = by_kind.get(&kind) {
            for frag in group {
                lines.push(format!("- **[{}] {}**", frag.kind, frag.title));
                for bln in frag.body.lines() {
                    if bln.trim().is_empty() {
                        lines.push(String::new());
                    } else {
                        lines.push(format!("  {bln}"));
                    }
                }
            }
        }
    }
    lines.join("\n").trim_end().to_string()
}

fn capitalize_ascii(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}
