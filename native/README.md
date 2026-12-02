# Optional native tools (Rust)

These crates are **optional**. The public default remains:

```bash
./.venv/bin/python local_agent.py --target …
```

You do **not** need a Rust toolchain for normal install (`pip install -r requirements.txt` + Ollama). Build these only if you want the report gallery watcher or a thin `blazar` exec wrapper.

| Package | Binary | Role |
|---------|--------|------|
| `blazar-watch` | `blazar-watch` | Watch `reports/` for `*.md` create/modify → rebuild `reports/gallery.html` |
| `blazar` | `blazar` | Thin launcher: `.venv/bin/python` (or `python3`) → `exec local_agent.py` with argv passthrough |

Neither crate owns SCOPE / CONFIRM / session / ALWAYS_BLOCK. Markdown→HTML cards stay in Python (`markdown_card_to_html`).

## Build

From this directory (`native/`):

```bash
cargo build --release -p blazar-watch -p blazar
```

Binaries land at:

- `native/target/release/blazar-watch`
- `native/target/release/blazar`

## Run — report watcher

```bash
# from repo root (or pass an absolute --dir)
./native/target/release/blazar-watch --dir reports
# optional:
./native/target/release/blazar-watch --dir reports --debounce-ms 300
```

On each debounced `*.md` create/modify under the watch dir, `reports/gallery.html` is rebuilt (title / host / mtime, links to sibling `.html` when present). Logs go to stderr; Ctrl-C exits cleanly.

## Run — thin launcher

```bash
# same argv as local_agent.py
./native/target/release/blazar --target https://lab.example/
./native/target/release/blazar --new
```

If `.venv/bin/python` is missing, the launcher prints a one-line venv hint and falls back to `python3`. It does **not** start anonsurf/VPN — keep using the Python anon guard / `ops/anonsurf-clearnet-wrapper.sh`.

## Test

```bash
cd native
cargo test -p blazar-watch
cargo build --release -p blazar-watch -p blazar
```
