# Blazar Recon Beta — product remit

**Product:** Blazar Recon Beta (authorized **Stage-1 reconnaissance** agent).  
**Edition:** `recon_beta` (see `blazar_core/product_edition.py`).  
**Status:** **public demo / beta** (`Geexy0/blazar-recon-beta`) — not a full offensive release.

**Role of this file:** Single source of truth for *what this edition is for*,
*what it can do*, and *what it must not do*. Edit this file in the same change
whenever Stage-1 behavior, safety boundaries, or playbooks change. Note edits
under **§ Change log**.

---

## 1. What it is made for

**Blazar Recon Beta** is a chat-based, authorized **recon** agent for Parrot OS
(or similar) against systems you **own or are explicitly authorized** to map.

| Goal | Meaning |
|------|---------|
| Recon hard | Stage 1 maps useful surface (web + common services) → evidence → `reports/` |
| Operator in the loop | SCOPE required; anonymity preferred for remote targets |
| No exploitation | This edition **does not** attack, dump, C2, or claim Access |

**Surface:** authorized websites (http/https + alt ports) and common service
ports for **fingerprint / inventory** only. Heavy OSINT (Recon-ng / Maltego) and
Wi‑Fi are out of product.

---

## 2. What it can do (this edition)

### Stage 1 — Recon fire

- Default / only mode: `recon_only`
- Playbooks: `web_recon`, `network_recon`, `infra_checks` (TLS)
- Allowlisted tools may auto-run under SCOPE (dig, whois, nmap connect-scan,
  whatweb, blazar-headers, blazar-surface, shallow gobuster `common.txt`, sslscan, …)
- `BLAZAR_RECON_PROFILE=fast|deep` (default **deep**; web-URL campaigns never
  force `--top-ports 1000`)
- Findings in `SessionState`; evidence under `reports/`
- Live read-only dashboard (`python3 -m blazar_core.dashboard`)
- Action brain: local Ollama (`local_agent.py`) by default

### Rails kept

- **SCOPE** — no out-of-scope hosts
- **ALWAYS_BLOCK** — operator-box protect never weakened
- Fail-closed policy decisions for destructive / shell-escape primitives

---

## 3. What was removed (must not act)

This is a **product remit change**, not a cosmetic file filter. The following
full-product capabilities are **out of this edition** and are hard-gated so they
cannot run even if leftover modules remain on disk:

| Removed capability | Notes |
|--------------------|-------|
| **Stage 2 gated exploitation** | No exploit offer / validation walk |
| **CONFIRM ALL campaign walk** | `waive_gated_confirm` never applies |
| **`blazar-attack` modules** | CLI + `exploit_engine.run_attack` refuse |
| **Exploit recipe trees** | `_exploit_path_recipes_impl` returns `[]` |
| **N36 `xss_callback`** | Session-steal listener refused |
| **R3 standing access** | Reverse-shell payloads empty / refused |
| **R4 lateral** | Lateral recipe builders return `[]` |
| **Sliver / C2** | Policy-blocked; bridge go-ahead refused |
| **Cursor bridge / MCP** | Job bridge refused in this edition |
| **Access oracle campaign** | No Access / `access_proof` pursuit |

Nuclei, hydra, sqlmap, ZAP, WPScan, ffuf/dalfox/arjun, hashcat/john, and similar
**attack / deep-vuln** binaries are **blocked** by the edition policy gate.

---

## 4. Hard nos

- Attack **unrelated** / out-of-SCOPE hosts
- Weaken `ALWAYS_BLOCK`
- Claim **Access** / proven exploit impact from this edition
- Ship operator secrets, engagement cookies, or private lab hostnames
- Restore Stage 2 at runtime: the edition is **compiled in** (no env override,
  no `full` mode). Re-enabling requires forking source, not an environment flip.

---

## 5. Public vs private

- **Public demo:** `Geexy0/blazar-recon-beta` (this edition).
- **Private full product:** `Geexy0/Blazar` — keep private; do not publish its
  `.git` history (lab hosts / full offensive code may still live there).
- Runtime dirs `logs/`, `training_runs/`, `memory.jsonl`, session JSON, and
  secret-bearing `reports/*` stay gitignored.

---

## 6. Change log

| Date | Change |
|------|--------|
| 2026-12-02 | **Recon Beta edition:** remit rewritten for Stage-1-only public-prep cut. Removed Stage 2 / CONFIRM ALL / blazar-attack / xss_callback / standing / lateral / C2 / Cursor bridge from product; hard gates in `product_edition.py` + policy/propose/recipes/engine. Attack playbooks, payloads, eval labs, Cursor rules, personal status docs removed from tree. |
