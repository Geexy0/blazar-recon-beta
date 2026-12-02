# Blazar Recon Beta — notes

**Public:** [`Geexy0/blazar-recon-beta`](https://github.com/Geexy0/blazar-recon-beta)  
**Private full product:** `Geexy0/Blazar` (stays private; do not publish its history)  
**Testers:** [`TESTERS.md`](TESTERS.md)

## Removed (must not act)

Stage 2 · CONFIRM ALL · `blazar-attack` · `xss_callback` · standing · lateral · Sliver/C2 · Cursor bridge · exploit recipe trees / Access campaign.

Gates live in `blazar_core/product_edition.py` (compiled-in `recon_beta`) and are wired through policy, propose/drain, recipes, `local_agent`, `exploit_engine`, `scripts/blazar-attack`, bridge, XSS callback, standing/lateral builders, and deep toolkit wire. No `BLAZAR_PRODUCT_EDITION` override — restoring Stage 2 means forking source.

## History

This public repo is a **fresh export**, not a visibility flip of private `Blazar`. Private `main` history can still contain lab hosts and full offensive code — never publish that clone as-is.

## Keep out of git

`logs/`, `training_runs/`, `memory.jsonl`, session JSON, and `reports/*` with engagement secrets (gitignored).
