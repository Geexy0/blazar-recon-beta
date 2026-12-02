//! Optional Blazar reports watcher.
//!
//! Watches a reports directory (default `./reports`) for `*.md` create/modify
//! events, debounces, and rebuilds `gallery.html`. Does not own markdown→HTML
//! card conversion (that stays in Python).

mod gallery;

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use notify::RecursiveMode;
use notify_debouncer_mini::{new_debouncer, DebouncedEventKind};

use gallery::rebuild_gallery;

#[derive(Debug, Parser)]
#[command(
    name = "blazar-watch",
    about = "Optional Blazar reports/ watcher — rebuilds gallery.html on *.md changes"
)]
struct Args {
    /// Directory to watch for report markdown cards.
    #[arg(long, default_value = "reports")]
    dir: PathBuf,

    /// Debounce window in milliseconds for create/modify bursts.
    #[arg(long, default_value_t = 300)]
    debounce_ms: u64,
}

fn log_err(msg: impl AsRef<str>) {
    let _ = writeln!(io::stderr(), "blazar-watch: {}", msg.as_ref());
}

fn log_info(msg: impl AsRef<str>) {
    let _ = writeln!(io::stderr(), "blazar-watch: {}", msg.as_ref());
}

fn is_markdown_path(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("md"))
        .unwrap_or(false)
}

fn main() {
    let args = Args::parse();
    let dir = if args.dir.is_absolute() {
        args.dir.clone()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(&args.dir)
    };

    if let Err(err) = std::fs::create_dir_all(&dir) {
        log_err(format!("cannot create watch dir {}: {err}", dir.display()));
        std::process::exit(1);
    }

    match rebuild_gallery(&dir) {
        Ok(path) => log_info(format!("initial gallery → {}", path.display())),
        Err(err) => log_err(format!("initial gallery rebuild failed: {err}")),
    }

    let running = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&running);
    if let Err(err) = ctrlc::set_handler(move || {
        flag.store(false, Ordering::SeqCst);
    }) {
        log_err(format!("SIGINT handler unavailable: {err}"));
    }

    let (tx, rx) = mpsc::channel();
    let debounce = Duration::from_millis(args.debounce_ms.max(1));
    let mut debouncer = match new_debouncer(debounce, tx) {
        Ok(d) => d,
        Err(err) => {
            log_err(format!("failed to start debouncer: {err}"));
            std::process::exit(1);
        }
    };

    if let Err(err) = debouncer
        .watcher()
        .watch(&dir, RecursiveMode::NonRecursive)
    {
        log_err(format!("failed to watch {}: {err}", dir.display()));
        std::process::exit(1);
    }

    log_info(format!(
        "watching {} (debounce {} ms); Ctrl-C to stop",
        dir.display(),
        args.debounce_ms
    ));

    while running.load(Ordering::SeqCst) {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Ok(events)) => {
                let mut need_rebuild = false;
                for ev in events {
                    if matches!(
                        ev.kind,
                        DebouncedEventKind::Any | DebouncedEventKind::AnyContinuous
                    ) && is_markdown_path(&ev.path)
                    {
                        // Ignore our own gallery.html (not .md) and partial editors
                        // that write non-.md temps — debounce already coalesces.
                        need_rebuild = true;
                        log_info(format!("md change: {}", ev.path.display()));
                    }
                }
                if need_rebuild {
                    match rebuild_gallery(&dir) {
                        Ok(path) => log_info(format!("gallery updated → {}", path.display())),
                        Err(err) => log_err(format!("gallery rebuild failed: {err}")),
                    }
                }
            }
            Ok(Err(err)) => {
                log_err(format!("watch error: {err}"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    log_info("shutting down");
}
