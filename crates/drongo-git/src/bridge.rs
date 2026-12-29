//! Append-only fixed-width `52-byte` `(ObjectId, GitOid20)` `bridge.map` bijective index
//! and [`save_symbiotic_commit`] symbiotic Git + Drongo CAS commit writer.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use drongo_cas::{CasStore, GitOid20, ObjectId};
use drongo_fs::atomic_write_preserving_cache;

use crate::GitError;
use crate::odb::{
    GitCommit, GitTreeEntry, encode_commit, encode_tree, write_blob, write_commit, write_tree,
};

/// Exact fixed record size in `bridge.map`: `32-byte ObjectId + 20-byte GitOid20 = 52 bytes`.
pub const BRIDGE_RECORD_BYTES: usize = 52;

/// Bidirectional append-only `ObjectId <-> GitOid20` mapping store backed by `bridge.map`.
#[derive(Debug)]
pub struct BridgeMap {
    path: PathBuf,
    drongo_to_git: BTreeMap<ObjectId, GitOid20>,
    git_to_drongo: BTreeMap<GitOid20, ObjectId>,
}

impl BridgeMap {
    /// Opens (or creates on first insert) a `52-byte`-record `bridge.map` file at `path`.
    ///
    /// Ignores any trailing `< 52`-byte torn crash tail so power-loss recovery is automatic.
    pub fn open(path: &Path) -> Result<Self, GitError> {
        let mut drongo_to_git = BTreeMap::new();
        let mut git_to_drongo = BTreeMap::new();

        if path.is_file() {
            let raw = fs::read(path)?;
            let valid_len = (raw.len() / BRIDGE_RECORD_BYTES) * BRIDGE_RECORD_BYTES;
            for rec in raw[..valid_len].as_chunks::<BRIDGE_RECORD_BYTES>().0 {
                let mut obj_bytes = [0u8; 32];
                let mut git_bytes = [0u8; 20];
                obj_bytes.copy_from_slice(&rec[..32]);
                git_bytes.copy_from_slice(&rec[32..52]);
                let obj_id = ObjectId(obj_bytes);
                let git_id = GitOid20(git_bytes);
                drongo_to_git.insert(obj_id, git_id);
                git_to_drongo.insert(git_id, obj_id);
            }
        }

        Ok(Self {
            path: path.to_path_buf(),
            drongo_to_git,
            git_to_drongo,
        })
    }

    /// Appends a `52-byte` `(drongo_id, git_oid)` pair if not already mapped identically.
    ///
    /// Returns `Ok(true)` if a new record was appended, or `Ok(false)` if already present.
    pub fn insert(&mut self, drongo_id: ObjectId, git_oid: GitOid20) -> Result<bool, GitError> {
        if self.drongo_to_git.get(&drongo_id) == Some(&git_oid) {
            return Ok(false);
        }
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut rec = [0u8; BRIDGE_RECORD_BYTES];
        rec[..32].copy_from_slice(&drongo_id.0);
        rec[32..52].copy_from_slice(&git_oid.0);

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(&rec)?;
        file.sync_data()?;

        self.drongo_to_git.insert(drongo_id, git_oid);
        self.git_to_drongo.insert(git_oid, drongo_id);
        Ok(true)
    }

    /// Translates a 32-byte Drongo [`ObjectId`] to its corresponding 20-byte [`GitOid20`].
    #[must_use]
    pub fn to_git(&self, id: &ObjectId) -> Option<GitOid20> {
        self.drongo_to_git.get(id).copied()
    }

    /// Translates a 20-byte [`GitOid20`] to its corresponding 32-byte Drongo [`ObjectId`].
    #[must_use]
    pub fn to_drongo(&self, oid: &GitOid20) -> Option<ObjectId> {
        self.git_to_drongo.get(oid).copied()
    }

    /// Returns the number of unique mapped object pairs.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.drongo_to_git.len()
    }

    /// Returns `true` if no object pairs have been recorded.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.drongo_to_git.is_empty()
    }
}

#[derive(Default)]
struct DirTreeBuilder {
    files: BTreeMap<String, Vec<u8>>,
    subdirs: BTreeMap<String, DirTreeBuilder>,
}

impl DirTreeBuilder {
    fn insert_path(&mut self, segments: &[&str], content: Vec<u8>) -> Result<(), GitError> {
        let Some((&first, rest)) = segments.split_first() else {
            return Err(GitError::CorruptObject(
                "empty file path in commit".to_string(),
            ));
        };
        if first.is_empty() || first == "." || first == ".." {
            return Err(GitError::CorruptObject(format!(
                "invalid path component '{first}'"
            )));
        }
        if rest.is_empty() {
            self.files.insert(first.to_string(), content);
            return Ok(());
        }
        self.subdirs
            .entry(first.to_string())
            .or_default()
            .insert_path(rest, content)
    }

    fn write_recursive(
        &self,
        git_dir: &Path,
        cas: &mut CasStore,
        bridge: &mut BridgeMap,
    ) -> Result<(ObjectId, GitOid20), GitError> {
        let mut entries = Vec::with_capacity(self.files.len() + self.subdirs.len());

        for (name, bytes) in &self.files {
            let cas_id = cas.put_blob(bytes)?;
            let git_oid = write_blob(git_dir, bytes)?;
            let _ = bridge.insert(cas_id, git_oid)?;
            entries.push(GitTreeEntry {
                mode: 0o100_644,
                name: name.clone(),
                oid: git_oid,
            });
        }

        for (dir_name, sub) in &self.subdirs {
            let (_, sub_git_oid) = sub.write_recursive(git_dir, cas, bridge)?;
            entries.push(GitTreeEntry {
                mode: 0o040_000,
                name: dir_name.clone(),
                oid: sub_git_oid,
            });
        }

        let tree_bytes = encode_tree(&entries)?;
        let tree_cas_id = cas.put_blob(&tree_bytes)?;
        let tree_git_oid = write_tree(git_dir, &entries)?;
        let _ = bridge.insert(tree_cas_id, tree_git_oid)?;
        Ok((tree_cas_id, tree_git_oid))
    }
}

/// Persists `files` (`(relative_posix_path, bytes)`), nested trees, and a commit simultaneously
/// into `cas` (`drongo-cas`), `<git_dir>/objects` (Git loose ODB), and `bridge.map`, updating
/// `refs/heads/main` and GC-safe `refs/drongo/keep/latest`.
pub fn save_symbiotic_commit(
    git_dir: &Path,
    cas: &mut CasStore,
    bridge: &mut BridgeMap,
    files: &[(String, Vec<u8>)],
    parents: &[GitOid20],
    author_and_time: &str,
    message: &str,
) -> Result<(ObjectId, GitOid20), GitError> {
    let mut root_builder = DirTreeBuilder::default();
    for (rel_path, content) in files {
        let norm = rel_path.replace('\\', "/");
        let clean = norm.trim_matches('/');
        let segs: Vec<&str> = clean.split('/').collect();
        root_builder.insert_path(&segs, content.clone())?;
    }

    let (_, root_tree_git) = root_builder.write_recursive(git_dir, cas, bridge)?;
    let commit = GitCommit {
        tree: root_tree_git,
        parents: parents.to_vec(),
        author: author_and_time.to_string(),
        committer: author_and_time.to_string(),
        extra_headers: Vec::new(),
        message: message.to_string(),
    };

    let commit_bytes = encode_commit(&commit);
    let commit_cas_id = cas.put_blob(&commit_bytes)?;
    let commit_git_oid = write_commit(git_dir, &commit)?;
    let _ = bridge.insert(commit_cas_id, commit_git_oid)?;

    let ref_line = format!("{}\n", commit_git_oid.to_hex());
    let _ = atomic_write_preserving_cache(&git_dir.join("refs/heads/main"), ref_line.as_bytes())?;
    let _ = atomic_write_preserving_cache(
        &git_dir.join("refs/drongo/keep/latest"),
        ref_line.as_bytes(),
    )?;

    Ok((commit_cas_id, commit_git_oid))
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::odb::{GitObjectKind, OdbReader};

    static BRIDGE_SEQ: AtomicU64 = AtomicU64::new(0);

    fn git_binary_available() -> bool {
        Command::new("git")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[test]
    fn symbiotic_commit_bridge_roundtrips_and_passes_git_cat_file_and_fsck_full() {
        let seq = BRIDGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let repo_dir =
            std::env::temp_dir().join(format!("drongo-git-symbiotic-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&repo_dir);
        fs::create_dir_all(&repo_dir).unwrap();

        let has_git = git_binary_available();
        if has_git {
            let init = Command::new("git")
                .args(["init", "--quiet", "--initial-branch=main"])
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(init.status.success(), "git init failed: {:?}", init);
        } else {
            let gd = repo_dir.join(".git");
            fs::create_dir_all(gd.join("objects")).unwrap();
            fs::create_dir_all(gd.join("refs/heads")).unwrap();
            fs::write(gd.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        }

        let git_dir = repo_dir.join(".git");
        // Note: place Drongo CAS and bridge.map inside `.git/drongo/`? Wait: `git fsck --full`
        // ignores unknown subdirectories or wait — let's check if `git fsck --full` tolerates
        // `.git/drongo/`! Spec 3.2 explicitly requires:
        // "WHEN `drongo save` completes in `.git/drongo` mode, THE SYSTEM SHALL pass `git fsck --full` with `0` warnings."
        let drongo_dir = git_dir.join("drongo");
        let mut cas = CasStore::open(&drongo_dir.join("cas")).unwrap();
        let mut bridge = BridgeMap::open(&drongo_dir.join("bridge.map")).unwrap();

        let author = "Drongo Bot <drongo@interlinked.dev> 1767000000 +0000";
        let files_c1 = vec![
            ("README.md".to_string(), b"# Symbiotic Repo\n".to_vec()),
            ("foo.rs".to_string(), b"pub mod foo_sub;\n".to_vec()),
            (
                "foo/mod.rs".to_string(),
                b"pub fn hello() -> u32 { 1 }\n".to_vec(),
            ),
        ];
        let (c1_cas, c1_git) = save_symbiotic_commit(
            &git_dir,
            &mut cas,
            &mut bridge,
            &files_c1,
            &[],
            author,
            "feat: initial symbiotic commit\n",
        )
        .unwrap();

        let files_c2 = vec![
            ("README.md".to_string(), b"# Symbiotic Repo v2\n".to_vec()),
            ("foo.rs".to_string(), b"pub mod foo_sub;\n".to_vec()),
            (
                "foo/mod.rs".to_string(),
                b"pub fn hello() -> u32 { 2 }\n".to_vec(),
            ),
        ];
        let (c2_cas, c2_git) = save_symbiotic_commit(
            &git_dir,
            &mut cas,
            &mut bridge,
            &files_c2,
            &[c1_git],
            author,
            "feat: second symbiotic commit\n",
        )
        .unwrap();

        // Verify 52-byte fixed-width persistence on disk.
        let bridge_disk_len = fs::metadata(drongo_dir.join("bridge.map")).unwrap().len();
        assert_eq!(bridge_disk_len as usize, bridge.len() * BRIDGE_RECORD_BYTES);

        let reopened_bridge = BridgeMap::open(&drongo_dir.join("bridge.map")).unwrap();
        assert_eq!(reopened_bridge.to_git(&c1_cas), Some(c1_git));
        assert_eq!(reopened_bridge.to_drongo(&c2_git), Some(c2_cas));

        // Verify pure-Rust OdbReader & CommitTopology over the written repo.
        let mut odb = OdbReader::open(&git_dir).unwrap();
        let c2_obj = odb.read_object(&c2_git).unwrap().unwrap();
        assert_eq!(c2_obj.kind, GitObjectKind::Commit);
        let topo = odb.load_commit_topology(&[c2_git]).unwrap();
        assert_eq!(topo.commit_count(), 2);
        assert_eq!(topo.parents_of(0), &[1]);

        // Verify real C `git cat-file -p` and `git fsck --full` when `git` is on PATH!
        if has_git {
            let cat_out = Command::new("git")
                .args(["cat-file", "-p", &c2_git.to_hex()])
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(
                cat_out.status.success(),
                "git cat-file -p failed: {}",
                String::from_utf8_lossy(&cat_out.stderr)
            );
            let cat_text = String::from_utf8_lossy(&cat_out.stdout);
            assert!(cat_text.contains("feat: second symbiotic commit"));
            assert!(cat_text.contains(&format!("parent {}", c1_git.to_hex())));

            let fsck_out = Command::new("git")
                .args(["fsck", "--full"])
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(
                fsck_out.status.success(),
                "git fsck --full failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&fsck_out.stdout),
                String::from_utf8_lossy(&fsck_out.stderr)
            );
        }

        let _ = fs::remove_dir_all(&repo_dir);
    }
}
