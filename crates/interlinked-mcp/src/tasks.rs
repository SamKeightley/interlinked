//! Atomic, advisory-locked, PID-leased multi-agent task queue persisted in `.agents/tasks.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::util::{acquire_advisory_lock, atomic_write_lf, ensure_git_exclude};

pub const TASKS_REL_PATH: &str = ".agents/tasks.json";
const TASKS_LOCK_REL_PATH: &str = ".agents/.tasks.lock";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskItem {
    pub id: String,
    pub title: String,
    pub status: String,
    pub owner: Option<String>,
    pub owner_pid: Option<u32>,
    pub files: Vec<String>,
    pub depends_on: Vec<String>,
    pub evidence: Option<String>,
    pub stale_lease: bool,
}

impl TaskItem {
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("id".to_string(), JsonValue::Str(self.id.clone()));
        root.insert("title".to_string(), JsonValue::Str(self.title.clone()));
        root.insert("status".to_string(), JsonValue::Str(self.status.clone()));
        root.insert(
            "owner".to_string(),
            self.owner
                .as_ref()
                .map_or(JsonValue::Null, |o| JsonValue::Str(o.clone())),
        );
        root.insert(
            "ownerPid".to_string(),
            self.owner_pid
                .map_or(JsonValue::Null, |pid| JsonValue::Int(i64::from(pid))),
        );
        root.insert(
            "files".to_string(),
            JsonValue::Array(self.files.iter().cloned().map(JsonValue::Str).collect()),
        );
        root.insert(
            "dependsOn".to_string(),
            JsonValue::Array(
                self.depends_on
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        root.insert(
            "evidence".to_string(),
            self.evidence
                .as_ref()
                .map_or(JsonValue::Null, |ev| JsonValue::Str(ev.clone())),
        );
        root.insert("staleLease".to_string(), JsonValue::Bool(self.stale_lease));
        JsonValue::Object(root)
    }

    fn from_json(val: &JsonValue) -> Result<Self, CoreError> {
        let obj = val
            .as_object()
            .ok_or_else(|| CoreError::InvalidJson("task item must be an object".to_string()))?;
        let id = obj
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| CoreError::InvalidJson("task missing 'id'".to_string()))?
            .to_string();
        let title = obj
            .get("title")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let status = obj
            .get("status")
            .and_then(JsonValue::as_str)
            .unwrap_or("pending")
            .to_string();
        let owner = obj
            .get("owner")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        let owner_pid = obj
            .get("ownerPid")
            .and_then(JsonValue::as_i64)
            .and_then(|n| u32::try_from(n).ok());
        let files = read_string_array(obj.get("files"));
        let depends_on = read_string_array(obj.get("dependsOn"));
        let evidence = obj
            .get("evidence")
            .and_then(JsonValue::as_str)
            .map(str::to_string);

        let stale_lease = status == "in_progress"
            && owner_pid.is_some_and(|pid| !interlinked_sandbox::is_pid_alive(pid));

        Ok(Self {
            id,
            title,
            status,
            owner,
            owner_pid,
            files,
            depends_on,
            evidence,
            stale_lease,
        })
    }
}

/// Loads all tasks from `.agents/tasks.json`, computing live `stale_lease` flags
/// for any `in_progress` task whose owner PID is no longer alive.
pub fn load_tasks(repo_root: &Path) -> Result<Vec<TaskItem>, CoreError> {
    let path = repo_root.join(TASKS_REL_PATH);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path)?;
    let parsed = parse_json(&raw)?;
    let items_arr = if let Some(arr) = parsed.as_array() {
        arr
    } else if let Some(arr) = parsed.get("tasks").and_then(JsonValue::as_array) {
        arr
    } else {
        return Err(CoreError::InvalidJson(
            "tasks.json must be an array or object with 'tasks' array".to_string(),
        ));
    };

    let mut out = Vec::with_capacity(items_arr.len());
    for item in items_arr {
        out.push(TaskItem::from_json(item)?);
    }
    Ok(out)
}

/// Adds a new `pending` task under an advisory lockfile, rejecting self-dependencies
/// and dependency cycles, and persists `.agents/tasks.json` atomically with LF endings.
pub fn add_task(
    repo_root: &Path,
    id: &str,
    title: &str,
    files: Vec<String>,
    depends_on: Vec<String>,
) -> Result<TaskItem, CoreError> {
    let clean_id = id.trim();
    let clean_title = title.trim();
    if clean_id.is_empty() {
        return Err(CoreError::MalformedConfig(
            "task id must not be empty".to_string(),
        ));
    }
    if clean_title.is_empty() {
        return Err(CoreError::MalformedConfig(
            "task title must not be empty".to_string(),
        ));
    }

    let clean_deps: Vec<String> = depends_on
        .into_iter()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();
    if clean_deps.iter().any(|dep| dep == clean_id) {
        return Err(CoreError::MalformedConfig(format!(
            "task '{clean_id}' cannot depend on itself"
        )));
    }

    let _lock = acquire_advisory_lock(&repo_root.join(TASKS_LOCK_REL_PATH))?;
    let mut tasks = load_tasks(repo_root)?;
    if tasks.iter().any(|t| t.id == clean_id) {
        return Err(CoreError::MalformedConfig(format!(
            "task '{clean_id}' already exists"
        )));
    }

    let item = TaskItem {
        id: clean_id.to_string(),
        title: clean_title.to_string(),
        status: "pending".to_string(),
        owner: None,
        owner_pid: None,
        files,
        depends_on: clean_deps,
        evidence: None,
        stale_lease: false,
    };
    tasks.push(item.clone());
    if has_dependency_cycle(&tasks) {
        return Err(CoreError::MalformedConfig(format!(
            "dependency cycle detected involving task '{clean_id}'"
        )));
    }

    save_tasks(repo_root, &tasks)?;
    Ok(item)
}

/// Claims a task for `owner` and `owner_pid`, automatically reclaiming dead-PID leases
/// on `in_progress` tasks while rejecting claims held by live processes or unmet dependencies.
pub fn claim_task(
    repo_root: &Path,
    id: &str,
    owner: &str,
    owner_pid: u32,
) -> Result<TaskItem, CoreError> {
    claim_task_with_files(repo_root, id, owner, owner_pid, None)
}

/// Claims a task under an advisory lockfile and optionally updates its leased `files`
/// glob list when `files_override` is `Some`.
pub fn claim_task_with_files(
    repo_root: &Path,
    id: &str,
    owner: &str,
    owner_pid: u32,
    files_override: Option<Vec<String>>,
) -> Result<TaskItem, CoreError> {
    let _lock = acquire_advisory_lock(&repo_root.join(TASKS_LOCK_REL_PATH))?;
    let mut tasks = load_tasks(repo_root)?;
    let done_ids: BTreeSet<String> = tasks
        .iter()
        .filter(|t| t.status == "done")
        .map(|t| t.id.clone())
        .collect();

    let Some(idx) = tasks.iter().position(|t| t.id == id) else {
        return Err(CoreError::NotFound(format!("task '{id}' not found")));
    };

    validate_claimable(&tasks[idx], id, owner, owner_pid, &done_ids)?;

    let next_files = match files_override {
        Some(f) if !f.is_empty() => f,
        _ => tasks[idx].files.clone(),
    };
    let updated = TaskItem {
        id: tasks[idx].id.clone(),
        title: tasks[idx].title.clone(),
        status: "in_progress".to_string(),
        owner: Some(owner.to_string()),
        owner_pid: Some(owner_pid),
        files: next_files,
        depends_on: tasks[idx].depends_on.clone(),
        evidence: tasks[idx].evidence.clone(),
        stale_lease: !interlinked_sandbox::is_pid_alive(owner_pid),
    };
    tasks[idx] = updated.clone();
    save_tasks(repo_root, &tasks)?;
    Ok(updated)
}

fn validate_claimable(
    existing: &TaskItem,
    id: &str,
    owner: &str,
    owner_pid: u32,
    done_ids: &BTreeSet<String>,
) -> Result<(), CoreError> {
    for dep in &existing.depends_on {
        if !done_ids.contains(dep) {
            return Err(CoreError::MalformedConfig(format!(
                "task '{id}' cannot be claimed: dependency '{dep}' is not done"
            )));
        }
    }
    if existing.status == "done" {
        return Err(CoreError::MalformedConfig(format!(
            "task '{id}' is already done"
        )));
    }
    if existing.status == "in_progress" && !existing.stale_lease {
        let same_owner =
            existing.owner.as_deref() == Some(owner) && existing.owner_pid == Some(owner_pid);
        if !same_owner {
            return Err(CoreError::MalformedConfig(format!(
                "task '{id}' is actively claimed by '{}' (pid {:?})",
                existing.owner.as_deref().unwrap_or("unknown"),
                existing.owner_pid
            )));
        }
    }
    Ok(())
}

/// Marks a task as `done` and clears its stale-lease flag.
pub fn done_task(repo_root: &Path, id: &str) -> Result<TaskItem, CoreError> {
    done_task_with_evidence(repo_root, id, None)
}

/// Marks a task as `done` under an advisory lockfile, recording optional verification `evidence`.
pub fn done_task_with_evidence(
    repo_root: &Path,
    id: &str,
    evidence: Option<String>,
) -> Result<TaskItem, CoreError> {
    let _lock = acquire_advisory_lock(&repo_root.join(TASKS_LOCK_REL_PATH))?;
    let mut tasks = load_tasks(repo_root)?;
    let Some(idx) = tasks.iter().position(|t| t.id == id) else {
        return Err(CoreError::NotFound(format!("task '{id}' not found")));
    };

    tasks[idx].status = "done".to_string();
    if let Some(ev) = evidence.filter(|s| !s.trim().is_empty()) {
        tasks[idx].evidence = Some(ev);
    }
    tasks[idx].stale_lease = false;
    let finished = tasks[idx].clone();
    save_tasks(repo_root, &tasks)?;
    Ok(finished)
}

/// Returns all tasks that are claimable right now: either `pending` or `in_progress`
/// with a dead-PID `stale_lease`, and whose `depends_on` tasks are all `done`.
pub fn ready_tasks(repo_root: &Path) -> Result<Vec<TaskItem>, CoreError> {
    let tasks = load_tasks(repo_root)?;
    let done_ids: BTreeSet<&str> = tasks
        .iter()
        .filter(|t| t.status == "done")
        .map(|t| t.id.as_str())
        .collect();

    let ready = tasks
        .iter()
        .filter(|t| {
            let claimable_state =
                t.status == "pending" || (t.status == "in_progress" && t.stale_lease);
            claimable_state
                && t.depends_on
                    .iter()
                    .all(|dep| done_ids.contains(dep.as_str()))
        })
        .cloned()
        .collect();
    Ok(ready)
}

fn has_dependency_cycle(tasks: &[TaskItem]) -> bool {
    let adj: BTreeMap<&str, &[String]> = tasks
        .iter()
        .map(|t| (t.id.as_str(), t.depends_on.as_slice()))
        .collect();
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();

    for &node in adj.keys() {
        if dfs_has_cycle(node, &adj, &mut color) {
            return true;
        }
    }
    false
}

fn dfs_has_cycle<'a>(
    node: &'a str,
    adj: &BTreeMap<&'a str, &'a [String]>,
    color: &mut BTreeMap<&'a str, u8>,
) -> bool {
    match color.get(node).copied() {
        Some(1) => return true,
        Some(2) => return false,
        _ => {}
    }
    color.insert(node, 1);
    if let Some(&deps) = adj.get(node) {
        for dep in deps {
            if dfs_has_cycle(dep.as_str(), adj, color) {
                return true;
            }
        }
    }
    color.insert(node, 2);
    false
}

fn save_tasks(repo_root: &Path, tasks: &[TaskItem]) -> Result<(), CoreError> {
    let mut root = BTreeMap::new();
    root.insert(
        "version".to_string(),
        JsonValue::Str(interlinked_core::VERSION.to_string()),
    );
    root.insert(
        "tasks".to_string(),
        JsonValue::Array(tasks.iter().map(TaskItem::to_json).collect()),
    );
    let dest = repo_root.join(TASKS_REL_PATH);
    atomic_write_lf(&dest, &JsonValue::Object(root).to_pretty_string())?;
    ensure_git_exclude(repo_root, TASKS_REL_PATH);
    Ok(())
}

fn read_string_array(val: Option<&JsonValue>) -> Vec<String> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-mcp-tasks-{label}-{}-{id}",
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

    fn spawn_and_reap_dead_pid() -> u32 {
        #[cfg(windows)]
        let mut child = Command::new("cmd.exe")
            .args(["/C", "exit", "0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        #[cfg(not(windows))]
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let pid = child.id();
        let _ = child.wait().unwrap();
        drop(child);
        pid
    }

    #[test]
    fn full_lifecycle_dependencies_and_dead_pid_lease_reclaim() {
        let dir = TempDir::new("lifecycle");
        fs::create_dir_all(dir.path().join(".git/info")).unwrap();

        let t1 = add_task(
            dir.path(),
            "t1",
            "Build core",
            vec!["src/core.rs".to_string()],
            vec![],
        )
        .unwrap();
        assert_eq!(t1.status, "pending");

        add_task(
            dir.path(),
            "t2",
            "Build cli",
            vec!["src/cli.rs".to_string()],
            vec!["t1".to_string()],
        )
        .unwrap();

        assert_eq!(ready_tasks(dir.path()).unwrap().len(), 1);
        assert!(claim_task(dir.path(), "t2", "worker-b", std::process::id()).is_err());

        let dead_pid = spawn_and_reap_dead_pid();
        assert!(
            claim_task(dir.path(), "t1", "crashed", dead_pid)
                .unwrap()
                .stale_lease
        );
        assert!(load_tasks(dir.path()).unwrap()[0].stale_lease);

        let live_pid = std::process::id();
        let reclaimed = claim_task(dir.path(), "t1", "live-worker", live_pid).unwrap();
        assert!(!reclaimed.stale_lease);
        assert!(claim_task(dir.path(), "t1", "intruder", live_pid).is_err());

        assert_eq!(done_task(dir.path(), "t1").unwrap().status, "done");
        assert_eq!(ready_tasks(dir.path()).unwrap()[0].id, "t2");

        let exclude = fs::read_to_string(dir.path().join(".git/info/exclude")).unwrap();
        assert!(exclude.lines().any(|l| l.trim() == TASKS_REL_PATH));
    }

    #[test]
    fn rejects_self_dependencies_and_multi_hop_dependency_cycles() {
        let dir = TempDir::new("cycles");

        let self_err = add_task(
            dir.path(),
            "t1",
            "Self loop",
            vec![],
            vec!["t1".to_string()],
        )
        .unwrap_err();
        assert!(self_err.to_string().contains("itself"));

        // Forward reference t1 -> t2, t2 -> t3, then t3 -> t1 creates a 3-cycle
        add_task(dir.path(), "t1", "Step 1", vec![], vec!["t2".to_string()]).unwrap();
        add_task(dir.path(), "t2", "Step 2", vec![], vec!["t3".to_string()]).unwrap();
        let cyc_err =
            add_task(dir.path(), "t3", "Step 3", vec![], vec!["t1".to_string()]).unwrap_err();
        assert!(cyc_err.to_string().contains("cycle"));
        assert_eq!(load_tasks(dir.path()).unwrap().len(), 2);
    }

    #[test]
    fn advisory_lockfile_prevents_concurrent_rmw_clobber() {
        let dir = TempDir::new("parallel");
        let root = dir.path();

        thread::scope(|s| {
            for idx in 0..8 {
                s.spawn(move || {
                    let tid = format!("w-{idx}");
                    add_task(root, &tid, "Worker shard", vec![], vec![]).unwrap();
                    claim_task(root, &tid, &tid, std::process::id()).unwrap();
                    done_task_with_evidence(root, &tid, Some("cargo test ok".to_string())).unwrap();
                });
            }
        });

        let tasks = load_tasks(root).unwrap();
        assert_eq!(tasks.len(), 8);
        assert!(tasks.iter().all(|t| t.status == "done"));
    }
}
