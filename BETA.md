# Blazar Recon Beta — public demo notes

**Public repo:** [`Geexy0/blazar-recon-beta`](https://github.com/Geexy0/blazar-recon-beta)  
**Edition:** `recon_beta` (compiled in — see `blazar_core/product_edition.py`)  
**Private full product:** stays private (`Geexy0/Blazar`) — not this tree’s history

## What this public cut is

A **demo / beta** of Blazar’s Stage‑1 reconnaissance path: SCOPE → allowlisted
recon → evidence → `reports/` + live dashboard. It is meant to show the rails
and operator UX, and to generate interest in **Blazar Full** (gated exploitation,
Access oracle, standing / lateral under CONFIRM) for authorized professional use.

**Want testers?** See [`TESTERS.md`](TESTERS.md) — open recon-beta feedback now;
Full is invite / waitlist only.

## Removed capabilities (must not act)

1. Stage 2 gated exploitation  
2. CONFIRM ALL campaign walk  
3. `blazar-attack` / exploit engine modules  
4. `xss_callback` (N36)  
5. Standing access (R3)  
6. Lateral movement (R4)  
7. Sliver / C2  
8. Cursor bridge / MCP job mode  
9. Exploit recipe trees / Access campaign  

Hard gates are compiled in (`product_edition.py`) and wired into policy,
propose/drain, recipes, `local_agent` Stage‑2 entry, `exploit_engine`,
`scripts/blazar-attack`, bridge go-ahead, XSS callback, standing payloads,
lateral recipes, and deep toolkit wire.

## History / export

This public repository is a **history-free orphan export** of the recon-beta
tree. Do **not** publish the private `Geexy0/Blazar` clone history as-is —
historical commits there may contain private lab hosts and full offensive code.

## Runtime artifacts (keep out of git)

Gitignored and must stay out of any export:

- `logs/`, `training_runs/`, `memory.jsonl`
- `*.session.json` / sealed session files
- `reports/*.md` / `reports/*.html` with engagement secrets

## Edition gate

`PRODUCT_EDITION = "recon_beta"` is a constant. There is no
`BLAZAR_PRODUCT_EDITION` env override and no `full` mode. Restoring Stage 2
requires forking source — not flipping an environment variable.
