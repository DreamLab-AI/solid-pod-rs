//! Every production `git` subprocess in the workspace goes through a
//! launcher that pins the network (`solid_pod_rs_git::hardened_git*`, or the
//! server's `install_git` for the operator's `install` command).
//!
//! The scan reads every `src/**/*.rs` of every workspace crate and refuses a
//! `Command::new("git")` outside the launcher modules, unless it sits in test
//! code: a `*_tests.rs` file, or after the file's first `#[cfg(test)]`
//! (test modules here sit at the end of their file).

use std::path::{Path, PathBuf};

/// The modules allowed to construct `git` directly: the launchers.
const LAUNCHERS: [&str; 2] = [
    "crates/solid-pod-rs-git/src/hardened.rs",
    "crates/solid-pod-rs-server/src/hardened_git.rs",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn no_production_git_spawn_bypasses_the_launcher() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/<name> sits two levels below the workspace root");
    let mut files = Vec::new();
    for crate_dir in std::fs::read_dir(workspace.join("crates"))
        .unwrap()
        .flatten()
    {
        rust_files(&crate_dir.path().join("src"), &mut files);
    }
    assert!(files.len() > 50, "scan found only {} files", files.len());
    let mut offenders = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(workspace)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if LAUNCHERS.contains(&rel.as_str()) || rel.ends_with("_tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        for (n, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("#[cfg(test)]") {
                break;
            }
            let code = line.split("//").next().unwrap_or("");
            if code.contains("Command::new(\"git\")") {
                offenders.push(format!("{rel}:{}", n + 1));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "git spawned without the hardened launcher at {offenders:?}"
    );
}
