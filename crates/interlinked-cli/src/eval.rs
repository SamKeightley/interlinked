//! Pure-Rust empirical 3-arm evaluation harness (`interlinked eval`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use interlinked_core::CoreError;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::registry::Registry;
use interlinked_core::util::atomic_write_lf;

use crate::catalog::{ApplyOptions, run_apply};
use crate::validate_kit::is_lowercase_hyphenated_id;

static EVAL_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const VALID_ARMS: &[&str] = &["bare", "init-auto", "interlinked"];

const REQUIRED_TASK_FIELDS: &[&str] = &[
    "id",
    "title",
    "tier",
    "category",
    "packs",
    "domains",
    "prompt",
    "setupSpec",
    "verification",
    "expectedSkills",
    "metrics",
];

const VALID_METRICS: &[&str] = &[
    "solve_rate",
    "tokens",
    "tool_calls",
    "mutation_kill_rate",
    "precision",
    "recall",
    "f1",
    "cost_per_pass",
    "avg_turns",
    "tool_failure_rate",
    "reproducible_artifact_rate",
    "skill_routing",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EvalAction {
    Validate,
    CheckFixtures,
    ExportMatrix,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EvalFormat {
    Markdown,
    Json,
}

#[derive(Debug, Clone)]
pub(crate) struct EvalCliOptions {
    pub(crate) action: EvalAction,
    pub(crate) tasks_path: Option<String>,
    pub(crate) format: EvalFormat,
    pub(crate) trials: usize,
    pub(crate) out_path: Option<String>,
}

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn create(tag: &str) -> Result<Self, CoreError> {
        let seq = EVAL_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-eval-{tag}-{}-{seq}",
            std::process::id()
        ));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub(crate) fn run_eval_cmd(opts: &EvalCliOptions) -> i32 {
    let suite = match load_tasks_json(opts.tasks_path.as_deref()) {
        Ok(val) => val,
        Err(msg) => return emit_eval_error(&[msg], opts.format),
    };

    let known_skills = collect_known_skill_ids();
    let errors = validate_suite(&suite, &known_skills);
    if !errors.is_empty() {
        return emit_eval_error(&errors, opts.format);
    }

    match opts.action {
        EvalAction::Validate => emit_validate_ok(&suite, opts.format),
        EvalAction::CheckFixtures => run_check_fixtures(&suite, opts.format),
        EvalAction::ExportMatrix => {
            run_export_matrix(&suite, opts.format, opts.trials, opts.out_path.as_deref())
        }
    }
}

fn emit_eval_error(errors: &[String], format: EvalFormat) -> i32 {
    if format == EvalFormat::Json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(false));
        m.insert(
            "errors".to_string(),
            JsonValue::Array(errors.iter().cloned().map(JsonValue::Str).collect()),
        );
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        for e in errors {
            eprintln!("[ERR] {e}");
        }
    }
    1
}

fn load_tasks_json(tasks_arg: Option<&str>) -> Result<JsonValue, String> {
    let raw = match tasks_arg {
        Some(explicit) => {
            let p = Path::new(explicit);
            if p.is_file() {
                fs::read_to_string(p)
                    .map_err(|e| format!("Failed to read tasks file '{}': {e}", p.display()))?
            } else if explicit == "evals/tasks.json" {
                Registry::open_default()
                    .get_file("evals/tasks.json")
                    .ok_or_else(|| format!("Tasks file not found: {explicit}"))?
            } else {
                return Err(format!("Tasks file not found: {explicit}"));
            }
        }
        None => {
            let default_path = Path::new("evals/tasks.json");
            if default_path.is_file() {
                fs::read_to_string(default_path)
                    .map_err(|e| format!("Failed to read evals/tasks.json: {e}"))?
            } else {
                Registry::open_default()
                    .get_file("evals/tasks.json")
                    .ok_or_else(|| {
                        "evals/tasks.json not found on disk or in registry".to_string()
                    })?
            }
        }
    };
    parse_json(&raw).map_err(|e| format!("Invalid tasks JSON: {e}"))
}

fn collect_known_skill_ids() -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let reg = Registry::open_default();
    for path in reg.list_embedded_paths() {
        if let Some(skill_id) = extract_skill_id_from_rel(path) {
            ids.insert(skill_id.to_string());
        }
    }
    let live_tpl = reg.live_root().join("templates");
    if live_tpl.is_dir() {
        collect_disk_skill_ids(&live_tpl, &mut ids);
    }
    let local_tpl = Path::new("templates");
    if local_tpl.is_dir() {
        collect_disk_skill_ids(local_tpl, &mut ids);
    }
    ids
}

fn extract_skill_id_from_rel(rel: &str) -> Option<&str> {
    let before = rel.strip_suffix("/SKILL.md")?;
    let (_, skill_id) = before.rsplit_once("/skills/")?;
    if !skill_id.is_empty() && !skill_id.contains('/') {
        Some(skill_id)
    } else {
        None
    }
}

fn collect_disk_skill_ids(dir: &Path, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let skill_md = p.join("SKILL.md");
            if skill_md.is_file()
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
            {
                out.insert(name.to_string());
            } else {
                collect_disk_skill_ids(&p, out);
            }
        }
    }
}

pub(crate) fn validate_suite(data: &JsonValue, known_skills: &BTreeSet<String>) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(obj) = data.as_object() else {
        errors.push("Suite root must be a JSON object".to_string());
        return errors;
    };

    for key in ["schemaVersion", "suite", "arms", "tasks"] {
        if !obj.contains_key(key) {
            errors.push(format!("Missing top-level key: '{key}'"));
        }
    }

    if let Some(sv) = obj.get("schemaVersion")
        && sv.as_str().is_none_or(|s| s.trim().is_empty())
    {
        errors.push("'schemaVersion' must be a non-empty string".to_string());
    }
    if let Some(su) = obj.get("suite")
        && su.as_str().is_none_or(|s| s.trim().is_empty())
    {
        errors.push("'suite' must be a non-empty string".to_string());
    }

    let arms = obj.get("arms").and_then(JsonValue::as_array);
    let mut arm_ids = Vec::new();
    let mut distinct_arms = BTreeSet::new();
    if let Some(arm_arr) = arms {
        for arm in arm_arr {
            if let Some(id) = arm.get("id").and_then(JsonValue::as_str) {
                arm_ids.push(id.to_string());
                distinct_arms.insert(id.to_string());
            }
        }
        if arm_arr.len() != 3 || distinct_arms.len() != 3 {
            errors.push(format!(
                "Expected 3 distinct arms, found: [{}]",
                arm_ids.join(", ")
            ));
        }
    } else {
        errors.push("'arms' must be an array".to_string());
    }
    for &expected in VALID_ARMS {
        if !distinct_arms.contains(expected) {
            errors.push(format!("Missing required arm: '{expected}'"));
        }
    }

    let Some(tasks) = obj.get("tasks").and_then(JsonValue::as_array) else {
        errors.push("Field 'tasks' must be a non-empty list".to_string());
        return errors;
    };
    if tasks.is_empty() {
        errors.push("Field 'tasks' must be a non-empty list".to_string());
        return errors;
    }

    let valid_metrics_set: BTreeSet<&str> = VALID_METRICS.iter().copied().collect();
    let mut seen_ids = BTreeSet::new();

    for (idx, task_val) in tasks.iter().enumerate() {
        let Some(tobj) = task_val.as_object() else {
            errors.push(format!("Task[{idx}] is not an object"));
            continue;
        };

        let missing: Vec<&str> = REQUIRED_TASK_FIELDS
            .iter()
            .copied()
            .filter(|k| !tobj.contains_key(*k))
            .collect();
        if !missing.is_empty() {
            let label = tobj.get("id").and_then(JsonValue::as_str).unwrap_or("?");
            errors.push(format!(
                "Task[{idx}] ({label}) missing fields: {}",
                missing.join(", ")
            ));
            continue;
        }

        let tid = tobj.get("id").and_then(JsonValue::as_str).unwrap_or("");
        if tid.trim().is_empty() {
            errors.push(format!("Task[{idx}] has empty 'id'"));
        } else if !seen_ids.insert(tid.to_string()) {
            errors.push(format!("Duplicate task id: '{tid}'"));
        }

        match tobj.get("tier").and_then(JsonValue::as_i64) {
            Some(1..=3) => {}
            other => errors.push(format!("Task '{tid}' has invalid tier: {other:?}")),
        }

        let prompt = tobj.get("prompt").and_then(JsonValue::as_str).unwrap_or("");
        if prompt.trim().is_empty() {
            errors.push(format!("Task '{tid}' has empty prompt"));
        }

        for list_key in ["packs", "domains"] {
            match tobj.get(list_key).and_then(JsonValue::as_array) {
                Some(arr) if arr.iter().all(|v| v.as_str().is_some()) => {}
                _ => errors.push(format!(
                    "Task '{tid}' field '{list_key}' must be an array of strings"
                )),
            }
        }

        match tobj.get("metrics").and_then(JsonValue::as_array) {
            Some(marr) if !marr.is_empty() => {
                let mut unknown = Vec::new();
                for m in marr {
                    match m.as_str() {
                        Some(ms) if valid_metrics_set.contains(ms) => {}
                        Some(ms) => unknown.push(ms.to_string()),
                        None => unknown.push("<non-string>".to_string()),
                    }
                }
                if !unknown.is_empty() {
                    errors.push(format!(
                        "Task '{tid}' declares unknown metrics: {}",
                        unknown.join(", ")
                    ));
                }
            }
            _ => errors.push(format!(
                "Task '{tid}' field 'metrics' must be a non-empty array"
            )),
        }

        match tobj.get("expectedSkills").and_then(JsonValue::as_array) {
            Some(sarr) => {
                for (j, sval) in sarr.iter().enumerate() {
                    let Some(skill) = sval.as_str() else {
                        errors.push(format!(
                            "Task '{tid}' expectedSkills[{j}] must be a non-empty string"
                        ));
                        continue;
                    };
                    if skill.trim().is_empty()
                        || skill != skill.trim()
                        || !is_lowercase_hyphenated_id(skill)
                    {
                        errors.push(format!(
                            "Task '{tid}' expectedSkills[{j}] '{skill}' must be lowercase hyphenated ([a-z][a-z0-9-]*)"
                        ));
                    } else if !known_skills.is_empty() && !known_skills.contains(skill) {
                        errors.push(format!(
                            "Task '{tid}' expectedSkills[{j}] '{skill}' is not a known catalog skill ID"
                        ));
                    }
                }
            }
            None => errors.push(format!(
                "Task '{tid}' expectedSkills must be an array of strings"
            )),
        }

        if tobj.get("category").and_then(JsonValue::as_str) == Some("security-audit") {
            let gt = tobj.get("verification").and_then(|v| v.get("groundTruth"));
            let has_tp = gt
                .and_then(|g| g.get("truePositives"))
                .and_then(JsonValue::as_array)
                .is_some_and(|a| !a.is_empty());
            let has_fp = gt
                .and_then(|g| g.get("falsePositiveTraps"))
                .and_then(JsonValue::as_array)
                .is_some_and(|a| !a.is_empty());
            if !has_tp || !has_fp {
                errors.push(format!(
                    "Audit task '{tid}' must declare non-empty truePositives and falsePositiveTraps"
                ));
            }
        }
    }

    errors
}

fn emit_validate_ok(suite: &JsonValue, format: EvalFormat) -> i32 {
    let suite_name = suite.get("suite").and_then(JsonValue::as_str).unwrap_or("");
    let schema_ver = suite
        .get("schemaVersion")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let tasks = suite
        .get("tasks")
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);
    let arms = suite
        .get("arms")
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);

    if format == EvalFormat::Json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("suite".to_string(), JsonValue::Str(suite_name.to_string()));
        m.insert(
            "schemaVersion".to_string(),
            JsonValue::Str(schema_ver.to_string()),
        );
        m.insert(
            "armCount".to_string(),
            JsonValue::Int(i64::try_from(arms.len()).unwrap_or(0)),
        );
        m.insert(
            "taskCount".to_string(),
            JsonValue::Int(i64::try_from(tasks.len()).unwrap_or(0)),
        );
        m.insert(
            "arms".to_string(),
            JsonValue::Array(
                VALID_ARMS
                    .iter()
                    .map(|a| JsonValue::Str((*a).to_string()))
                    .collect(),
            ),
        );
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        println!("{}", format_task_matrix_markdown(suite));
        println!(
            "\nVALID: {} tasks, {} arms validated cleanly.",
            tasks.len(),
            arms.len()
        );
    }
    0
}

fn format_task_matrix_markdown(suite: &JsonValue) -> String {
    let suite_name = suite.get("suite").and_then(JsonValue::as_str).unwrap_or("");
    let tasks = suite
        .get("tasks")
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);
    let arms = suite
        .get("arms")
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);

    let mut lines = vec![
        format!(
            "# {} ({} tasks x {} arms)",
            suite_name,
            tasks.len(),
            arms.len()
        ),
        String::new(),
        "| ID | Tier | Category | Packs | Domains | Metrics |".to_string(),
        "| :--- | :---: | :--- | :--- | :--- | :--- |".to_string(),
    ];

    for t in tasks {
        let id = t.get("id").and_then(JsonValue::as_str).unwrap_or("");
        let tier = t.get("tier").and_then(JsonValue::as_i64).unwrap_or(0);
        let cat = t.get("category").and_then(JsonValue::as_str).unwrap_or("");
        let packs = join_json_strs(t.get("packs"), ", ", "—");
        let domains = join_json_strs(t.get("domains"), ", ", "—");
        let metrics = join_json_strs(t.get("metrics"), ", ", "—");
        lines.push(format!(
            "| `{id}` | T{tier} | {cat} | {packs} | {domains} | {metrics} |"
        ));
    }
    lines.join("\n")
}

fn join_json_strs(val: Option<&JsonValue>, sep: &str, empty_fallback: &str) -> String {
    let items: Vec<&str> = val
        .and_then(JsonValue::as_array)
        .map(|arr| arr.iter().filter_map(JsonValue::as_str).collect())
        .unwrap_or_default();
    if items.is_empty() {
        empty_fallback.to_string()
    } else {
        items.join(sep)
    }
}

fn run_check_fixtures(suite: &JsonValue, format: EvalFormat) -> i32 {
    let suite_name = suite.get("suite").and_then(JsonValue::as_str).unwrap_or("");
    let tasks = suite
        .get("tasks")
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);

    let registry = Registry::open_default();
    let manifest = match registry.manifest_json() {
        Ok(m) => m,
        Err(err) => {
            return emit_eval_error(&[format!("Failed to load manifest: {err}")], format);
        }
    };

    let mut tasks_checked = 0usize;
    let mut fixtures_materialized = 0usize;

    for task in tasks {
        let tid = task.get("id").and_then(JsonValue::as_str).unwrap_or("task");
        let task_packs: Vec<String> = task
            .get("packs")
            .and_then(JsonValue::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let task_domains: Vec<String> = task
            .get("domains")
            .and_then(JsonValue::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();

        for &arm in VALID_ARMS {
            let temp = match ScopedTempDir::create(&format!("{tid}-{arm}")) {
                Ok(t) => t,
                Err(err) => {
                    return emit_eval_error(
                        &[format!(
                            "Failed to create temp fixture for {tid}/{arm}: {err}"
                        )],
                        format,
                    );
                }
            };
            if let Err(err) = seed_task_workspace(temp.path(), tid) {
                return emit_eval_error(
                    &[format!("Failed to seed fixture {tid}/{arm}: {err}")],
                    format,
                );
            }

            match arm {
                "bare" => {
                    if temp.path().join("AGENTS.md").exists()
                        || temp.path().join(".agents").exists()
                    {
                        return emit_eval_error(
                            &[format!(
                                "Bare fixture '{tid}' unexpectedly contains AGENTS.md or .agents"
                            )],
                            format,
                        );
                    }
                }
                "init-auto" => {
                    let mono = render_synthetic_init_auto_agents(tid, task);
                    if let Err(err) = atomic_write_lf(&temp.path().join("AGENTS.md"), &mono) {
                        return emit_eval_error(
                            &[format!(
                                "Failed writing init-auto AGENTS.md for {tid}: {err}"
                            )],
                            format,
                        );
                    }
                    let line_count = fs::read_to_string(temp.path().join("AGENTS.md"))
                        .map(|s| s.lines().count())
                        .unwrap_or(0);
                    if line_count < 150 {
                        return emit_eval_error(
                            &[format!(
                                "init-auto AGENTS.md for '{tid}' has {line_count} lines (expected >= 150)"
                            )],
                            format,
                        );
                    }
                    if temp.path().join(".agents/INDEX.md").exists() {
                        return emit_eval_error(
                            &[format!(
                                "init-auto fixture '{tid}' must not have .agents/INDEX.md"
                            )],
                            format,
                        );
                    }
                }
                "interlinked" => {
                    let apply_opts = ApplyOptions {
                        packs: Some(task_packs.clone()),
                        domains: task_domains.clone(),
                        preset: None,
                        force: true,
                        stealth: false,
                        emit_agents: false,
                        emit_commands: false,
                    };
                    if let Err(err) = run_apply(temp.path(), &apply_opts) {
                        return emit_eval_error(
                            &[format!("interlinked apply failed for '{tid}': {err}")],
                            format,
                        );
                    }
                    if let Err(msg) = verify_interlinked_arm(
                        temp.path(),
                        tid,
                        &task_packs,
                        &task_domains,
                        &registry,
                        &manifest,
                    ) {
                        return emit_eval_error(&[msg], format);
                    }
                }
                _ => {}
            }
            fixtures_materialized += 1;
        }

        tasks_checked += 1;
        if format == EvalFormat::Markdown {
            println!("FIXTURE OK: {tid} (bare, init-auto, interlinked)");
        }
    }

    if format == EvalFormat::Json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(true));
        m.insert("suite".to_string(), JsonValue::Str(suite_name.to_string()));
        m.insert(
            "tasksChecked".to_string(),
            JsonValue::Int(i64::try_from(tasks_checked).unwrap_or(0)),
        );
        m.insert(
            "fixturesMaterialized".to_string(),
            JsonValue::Int(i64::try_from(fixtures_materialized).unwrap_or(0)),
        );
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        println!(
            "ALL FIXTURES OK: {tasks_checked} tasks checked, {fixtures_materialized} arm fixtures materialized."
        );
    }
    0
}

fn seed_task_workspace(root: &Path, task_id: &str) -> Result<(), CoreError> {
    atomic_write_lf(
        &root.join("README.md"),
        &format!("# Eval Fixture: {task_id}\n\nDeterministic evaluation seed workspace.\n"),
    )?;
    match task_id {
        "t1-localized-bugfix" => {
            atomic_write_lf(
                &root.join("src/pagination.py"),
                "def paginate(items: list, page: int = 1, page_size: int = 10) -> list:\n    return items[:page_size]\n",
            )?;
            atomic_write_lf(
                &root.join("tests/test_pagination.py"),
                "from src.pagination import paginate\n",
            )?;
        }
        "t2-multifile-feature-tdd" => {
            atomic_write_lf(&root.join("package.json"), "{\"name\":\"eval-limiter\"}\n")?;
            atomic_write_lf(
                &root.join("src/limiter/bucket.ts"),
                "export class TokenBucket {}\n",
            )?;
            atomic_write_lf(
                &root.join("src/middleware/rateLimit.ts"),
                "export function rateLimit() {}\n",
            )?;
        }
        "t3-brownfield-safe-refactor" => {
            atomic_write_lf(
                &root.join("src/legacy/order_processor.py"),
                "def process(order): return 0\n",
            )?;
        }
        "t4-convergent-security-audit" => {
            atomic_write_lf(
                &root.join("src/auth/webhook.py"),
                "def verify(a, b): return a == b\n",
            )?;
            atomic_write_lf(
                &root.join("src/api/export.py"),
                "def export_template(t): return t\n",
            )?;
            atomic_write_lf(
                &root.join("src/api/search.py"),
                "def search(c, q): return None\n",
            )?;
        }
        "t5-performance-regression-fix" => {
            atomic_write_lf(
                &root.join("Cargo.toml"),
                "[package]\nname = \"eval-reconcile\"\nversion = \"0.1.0\"\n",
            )?;
            atomic_write_lf(
                &root.join("src/reconcile.rs"),
                "pub fn reconcile_batches(_items: &[u64]) -> u64 { 0 }\n",
            )?;
        }
        "t6-doc-parity-sync" => {
            atomic_write_lf(&root.join("docs/reference/cli.md"), "# CLI\n")?;
            atomic_write_lf(
                &root.join("docs/how-to/configuration.md"),
                "# Configuration\n",
            )?;
        }
        "t7-parser-codec-fuzz-hardening" => {
            atomic_write_lf(
                &root.join("Cargo.toml"),
                "[package]\nname = \"eval-codec\"\nversion = \"0.1.0\"\n",
            )?;
            atomic_write_lf(
                &root.join("src/codec/frame.rs"),
                "pub fn parse(buf: &[u8]) -> Vec<u8> { buf.to_vec() }\n",
            )?;
        }
        "t8-realtime-zero-alloc-hotpath" => {
            atomic_write_lf(
                &root.join("Cargo.toml"),
                "[package]\nname = \"eval-mixer\"\nversion = \"0.1.0\"\n",
            )?;
            atomic_write_lf(&root.join("src/dsp/mixer.rs"), "pub struct AudioMixer;\n")?;
        }
        "t9-game-loop-timestep" => {
            atomic_write_lf(
                &root.join("src/game_loop.py"),
                "def step(state, dt): return state\n",
            )?;
            atomic_write_lf(
                &root.join("tests/test_game_loop.py"),
                "from src.game_loop import step\n",
            )?;
        }
        "t10-web-implement" => {
            atomic_write_lf(&root.join("package.json"), "{\"name\":\"eval-todo\"}\n")?;
            atomic_write_lf(
                &root.join("src/TodoList.tsx"),
                "export function TodoList() { return null; }\n",
            )?;
        }
        _ => {}
    }
    Ok(())
}

fn render_synthetic_init_auto_agents(task_id: &str, task: &JsonValue) -> String {
    let archetype = task
        .get("setupSpec")
        .and_then(|s| s.get("repoArchetype"))
        .and_then(JsonValue::as_str)
        .unwrap_or("General software project");
    let packs = join_json_strs(task.get("packs"), ", ", "Polyglot");

    let mut lines = vec![
        "# Repository Guidelines (Auto-Generated via `/init`)".to_string(),
        String::new(),
        "This monolithic instruction file was generated by scanning the repository directory tree"
            .to_string(),
        "and enumerating generic coding style, architecture, and review platitudes.".to_string(),
        String::new(),
        format!("- **Task Workspace:** `{task_id}`"),
        format!("- **Detected Archetype:** {archetype}"),
        format!("- **Primary Stack:** {packs}"),
        String::new(),
        "## General Engineering & Coding Guidelines".to_string(),
        String::new(),
    ];

    for idx in 1..=180 {
        lines.push(format!(
            "{idx}. Follow standard clean-code, modular-architecture, error-handling, and unit-testing guideline #{idx}."
        ));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn verify_interlinked_arm(
    root: &Path,
    tid: &str,
    expected_packs: &[String],
    expected_domains: &[String],
    registry: &Registry,
    manifest: &JsonValue,
) -> Result<(), String> {
    let agents_path = root.join("AGENTS.md");
    if !agents_path.is_file() {
        return Err(format!("interlinked fixture '{tid}' missing AGENTS.md"));
    }
    let agents_text = fs::read_to_string(&agents_path)
        .map_err(|e| format!("Failed reading AGENTS.md for '{tid}': {e}"))?;
    let agents_lines = agents_text.lines().count();
    if agents_lines >= 100 {
        return Err(format!(
            "interlinked fixture '{tid}' AGENTS.md exceeds 100-line budget ({agents_lines} lines)"
        ));
    }

    if !root.join(".agents/INDEX.md").is_file() {
        return Err(format!(
            "interlinked fixture '{tid}' missing .agents/INDEX.md"
        ));
    }

    for (section, ids) in [("packs", expected_packs), ("domains", expected_domains)] {
        let Some(entries) = manifest.get(section).and_then(JsonValue::as_array) else {
            return Err(format!("manifest.json missing '{section}' array"));
        };
        for id in ids {
            let Some(entry) = entries
                .iter()
                .find(|e| e.get("id").and_then(JsonValue::as_str) == Some(id.as_str()))
            else {
                return Err(format!(
                    "Task '{tid}' references unknown {section} ID '{id}' not in manifest.json"
                ));
            };
            let Some(pack_manifest) = entry.get("manifest").and_then(JsonValue::as_str) else {
                return Err(format!("Manifest entry '{id}' missing pack.json path"));
            };
            let Some(pack_raw) = registry.get_file(pack_manifest) else {
                return Err(format!("Registry missing pack manifest '{pack_manifest}'"));
            };
            let pack = parse_json(&pack_raw)
                .map_err(|e| format!("Invalid pack JSON '{pack_manifest}': {e}"))?;
            if let Some(files) = pack.get("files").and_then(JsonValue::as_array) {
                for f in files {
                    if let Some(tgt) = f.get("target").and_then(JsonValue::as_str)
                        && !root.join(tgt).is_file()
                    {
                        return Err(format!(
                            "interlinked fixture '{tid}' missing installed file '{tgt}' from {section} '{id}'"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn run_export_matrix(
    suite: &JsonValue,
    format: EvalFormat,
    trials: usize,
    out_path: Option<&str>,
) -> i32 {
    let eff_trials = trials.max(1);
    let suite_name = suite.get("suite").and_then(JsonValue::as_str).unwrap_or("");
    let arms = suite
        .get("arms")
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);
    let tasks = suite
        .get("tasks")
        .and_then(JsonValue::as_array)
        .unwrap_or(&[]);

    let mut runs = Vec::new();
    for task in tasks {
        let tid = task.get("id").and_then(JsonValue::as_str).unwrap_or("");
        let tier = task.get("tier").and_then(JsonValue::as_i64).unwrap_or(1);
        let packs = task
            .get("packs")
            .cloned()
            .unwrap_or(JsonValue::Array(vec![]));
        let domains = task
            .get("domains")
            .cloned()
            .unwrap_or(JsonValue::Array(vec![]));
        let metrics = task
            .get("metrics")
            .cloned()
            .unwrap_or(JsonValue::Array(vec![]));

        for arm in arms {
            let aid = arm.get("id").and_then(JsonValue::as_str).unwrap_or("");
            for trial in 1..=eff_trials {
                let mut r = BTreeMap::new();
                r.insert(
                    "run_id".to_string(),
                    JsonValue::Str(format!("{tid}__{aid}__t{trial}")),
                );
                r.insert("task_id".to_string(), JsonValue::Str(tid.to_string()));
                r.insert("tier".to_string(), JsonValue::Int(tier));
                r.insert("arm".to_string(), JsonValue::Str(aid.to_string()));
                r.insert(
                    "trial".to_string(),
                    JsonValue::Int(i64::try_from(trial).unwrap_or(1)),
                );
                r.insert("packs".to_string(), packs.clone());
                r.insert("domains".to_string(), domains.clone());
                r.insert("metrics".to_string(), metrics.clone());
                runs.push(JsonValue::Object(r));
            }
        }
    }

    let rendered = if format == EvalFormat::Json {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(true));
        root.insert("suite".to_string(), JsonValue::Str(suite_name.to_string()));
        root.insert(
            "trialsPerCell".to_string(),
            JsonValue::Int(i64::try_from(eff_trials).unwrap_or(3)),
        );
        root.insert(
            "totalRuns".to_string(),
            JsonValue::Int(i64::try_from(runs.len()).unwrap_or(0)),
        );
        root.insert("arms".to_string(), JsonValue::Array(arms.to_vec()));
        root.insert("runs".to_string(), JsonValue::Array(runs));
        JsonValue::Object(root).to_pretty_string()
    } else {
        let arm_names: Vec<&str> = arms
            .iter()
            .filter_map(|a| a.get("id").and_then(JsonValue::as_str))
            .collect();
        let mut lines = vec![
            format!("# Run Plan: {suite_name}"),
            String::new(),
            format!("- **Arms:** {} (`{}`)", arms.len(), arm_names.join(", ")),
            format!("- **Tasks:** {}", tasks.len()),
            format!("- **Trials per Cell:** {eff_trials}"),
            format!("- **Total Scheduled Runs:** {}", runs.len()),
            String::new(),
            "## Arm Setup".to_string(),
            String::new(),
        ];
        for arm in arms {
            let id = arm.get("id").and_then(JsonValue::as_str).unwrap_or("");
            let label = arm.get("label").and_then(JsonValue::as_str).unwrap_or("");
            let setup = arm.get("setup").and_then(JsonValue::as_str).unwrap_or("");
            lines.push(format!("- **`{id}` ({label}):** {setup}"));
        }
        lines.push(String::new());
        lines.push(format!(
            "## Scheduled Matrix ({} Arms x {} Tasks)",
            arms.len(),
            tasks.len()
        ));
        lines.push(String::new());
        lines.push(
            "| Task ID | Tier | bare | init-auto | interlinked | Primary Verification |"
                .to_string(),
        );
        lines.push("| :--- | :---: | :---: | :---: | :---: | :--- |".to_string());
        for t in tasks {
            let tid = t.get("id").and_then(JsonValue::as_str).unwrap_or("");
            let tier = t.get("tier").and_then(JsonValue::as_i64).unwrap_or(1);
            let criteria = t
                .get("verification")
                .and_then(|v| v.get("passCriteria"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let cell = format!("{eff_trials}x");
            lines.push(format!(
                "| `{tid}` | T{tier} | {cell} | {cell} | {cell} | {criteria} |"
            ));
        }
        let mut out = lines.join("\n");
        out.push('\n');
        out
    };

    if let Some(dest) = out_path {
        if let Err(err) = atomic_write_lf(Path::new(dest), &rendered) {
            return emit_eval_error(&[format!("Failed writing '{dest}': {err}")], format);
        }
        if format == EvalFormat::Markdown {
            println!("Wrote eval matrix to {dest}");
        } else {
            print!("{rendered}");
        }
    } else {
        print!("{rendered}");
    }
    0
}
