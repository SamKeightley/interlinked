use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file() {
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            if rel_posix.ends_with(".md")
                || rel_posix.ends_with(".json")
                || rel_posix.ends_with(".toml")
                || rel_posix.ends_with(".mdc")
                || rel_posix.ends_with(".yml")
                || rel_posix.ends_with(".js")
                || rel_posix.ends_with(".sh")
                || rel_posix.ends_with(".ps1")
                || rel_posix.ends_with("rules")
            {
                out.push((rel_posix, path));
            }
        }
    }
}

fn normalize_lf(input: &str) -> String {
    if !input.contains('\r') {
        return input.to_string();
    }
    input.replace("\r\n", "\n").replace('\r', "\n")
}

fn main() {
    println!("cargo:rerun-if-changed=src");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest_dir);

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for top_rel in [
        "manifest.json",
        "pack.schema.json",
        "defaults.example.json",
        "docs/frontier-theories.md",
        "evals/tasks.json",
    ] {
        let candidate = repo_root.join(top_rel);
        if candidate.is_file() {
            println!("cargo:rerun-if-changed={}", candidate.display());
            files.push((top_rel.to_string(), candidate));
        }
    }

    let templates_dir = repo_root.join("templates");
    if templates_dir.is_dir() {
        println!("cargo:rerun-if-changed={}", templates_dir.display());
        collect_files(&repo_root, &templates_dir, &mut files);
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default());
    let staged_root = out_dir.join("lf_assets");
    let dest = out_dir.join("embedded_assets.rs");

    let mut code = String::from("pub static EMBEDDED_FILES: &[(&str, &str)] = &[\n");
    for (rel, abs) in &files {
        println!("cargo:rerun-if-changed={}", abs.display());
        let raw = match fs::read_to_string(abs) {
            Ok(text) => text,
            Err(err) => {
                eprintln!("failed to read asset {}: {err}", abs.display());
                std::process::exit(1);
            }
        };
        let normalized = normalize_lf(&raw);
        let staged_path = staged_root.join(rel);
        if let Some(parent) = staged_path.parent()
            && let Err(err) = fs::create_dir_all(parent)
        {
            eprintln!("failed to create {}: {err}", parent.display());
            std::process::exit(1);
        }
        if let Err(err) = fs::write(&staged_path, normalized.as_bytes()) {
            eprintln!(
                "failed to write staged asset {}: {err}",
                staged_path.display()
            );
            std::process::exit(1);
        }
        let staged_str = staged_path.to_string_lossy().replace('\\', "/");
        code.push_str(&format!("    ({rel:?}, include_str!({staged_str:?})),\n"));
    }
    code.push_str("];\n");

    if let Err(err) = fs::write(&dest, code) {
        eprintln!("failed to write embedded_assets.rs: {err}");
        std::process::exit(1);
    }
}
