//! Optional thin Blazar launcher.
//!
//! Resolves `.venv/bin/python` (preferred) or `python3`, then `exec`s
//! `local_agent.py` with argv passthrough. Does **not** start anonsurf/VPN
//! and does **not** replace the public default (`./.venv/bin/python local_agent.py`).

use std::env;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, exit};

fn eprint_line(msg: impl AsRef<str>) {
    let _ = writeln!(io::stderr(), "blazar: {}", msg.as_ref());
}

/// Walk upward from `start` looking for `local_agent.py`.
fn find_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    loop {
        if cur.join("local_agent.py").is_file() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn resolve_python(repo: &Path) -> PathBuf {
    let venv_py = repo.join(".venv/bin/python");
    if venv_py.is_file() {
        return venv_py;
    }
    // Fallback — operator may have system deps; still warn once.
    eprint_line("no .venv/bin/python — using python3 (create a venv: python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt)");
    PathBuf::from("python3")
}

fn main() {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let exe_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));

    let repo = find_repo_root(&cwd)
        .or_else(|| exe_dir.as_ref().and_then(|d| find_repo_root(d)))
        .or_else(|| {
            // Release binary often lives at native/target/release/blazar — walk from there.
            exe_dir
                .as_ref()
                .and_then(|d| find_repo_root(&d.join("../../..")))
        });

    let Some(repo) = repo else {
        eprint_line("cannot find local_agent.py (run from the Blazar repo root)");
        exit(1);
    };

    let agent = repo.join("local_agent.py");
    if !agent.is_file() {
        eprint_line(format!("missing {}", agent.display()));
        exit(1);
    }

    let python = resolve_python(&repo);
    let mut args: Vec<String> = env::args().skip(1).collect();
    // Prepend script path so python sees: python local_agent.py [args...]
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(agent.to_string_lossy().into_owned());
    argv.append(&mut args);

    let err = Command::new(&python)
        .args(&argv)
        .current_dir(&repo)
        .exec();

    // exec only returns on failure
    eprint_line(format!("exec {} failed: {err}", python.display()));
    exit(127);
}
