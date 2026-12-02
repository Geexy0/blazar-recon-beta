<p align="center">
  <img src="docs/assets/blazar-mark.svg" alt="Blazar" width="72" height="72"/>
</p>

<h1 align="center">Blazar Recon Beta</h1>

<p align="center">
  <strong>Authorized Stage‑1 reconnaissance</strong> — map the surface, keep the operator in the loop.<br/>
  <em>Demo · Beta · Recon only</em>
</p>

<p align="center">
  <a href="#what-this-is"><img src="https://img.shields.io/badge/edition-recon_beta-0ea5e9?style=flat-square" alt="recon_beta"/></a>
  <a href="#status"><img src="https://img.shields.io/badge/status-public%20demo-f59e0b?style=flat-square" alt="public demo"/></a>
  <a href="#safety"><img src="https://img.shields.io/badge/rails-SCOPE%20%7C%20ALWAYS__BLOCK-22c55e?style=flat-square" alt="safety rails"/></a>
  <a href="#requirements"><img src="https://img.shields.io/badge/python-3.10%2B-3776ab?style=flat-square" alt="Python 3.10+"/></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" alt="Apache-2.0"/></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-you-get">What you get</a> ·
  <a href="#blazar-full">Blazar Full</a> ·
  <a href="#safety">Safety</a> ·
  <a href="TESTERS.md">Beta testers</a> ·
  <a href="PRODUCT_REMIT.md">Product remit</a> ·
  <a href="BETA.md">Beta notes</a>
</p>

---

## What this is

**Blazar Recon Beta** is the public, recon-only cut of [Blazar](https://github.com/Geexy0) — a supervised pentesting agent built for **authorized** engagements on Parrot OS (or similar).

This repository is a **demo / beta**. It runs **Stage 1 recon fire** only:

```text
  SCOPE  →  dig · whois · nmap · whatweb · headers · surface
         →  evidence under reports/
         →  live read-only dashboard
```

It does **not** exploit, dump databases, open reverse shells, move laterally, or claim Access. Those capabilities live in the **full product** — see [Blazar Full](#blazar-full) below.

> Only assess systems you **own** or are **explicitly authorized** to test. Unauthorized use is out of scope and unsupported.

---

## Status

| | |
|--|--|
| **Edition** | `recon_beta` — compiled in; cannot be flipped with an env var |
| **Maturity** | **Beta** — public demo for evaluation and feedback |
| **Purpose** | Show how Blazar thinks about SCOPE, evidence, and operator UX — without the offensive walk |
| **Not** | An unattended internet-wide scanner · a replacement for a full engagement toolkit |

Canonical product text: [`PRODUCT_REMIT.md`](PRODUCT_REMIT.md) · prep notes: [`BETA.md`](BETA.md).

---

## Why Blazar (even in recon-only)

Most recon scripts dump stdout and leave the operator to stitch a picture. Blazar is built as an **operator-facing agent**:

- **SCOPE-first** — commands stay on approved targets
- **Evidence → reports** — structured findings, not a wall of tool noise
- **Live dashboard** — stage, coverage, mishaps, toolkit usage at a glance (`python3 -m blazar_core.dashboard`)
- **Local action brain** — Ollama by default; you keep the model on your box
- **Hard rails** — `ALWAYS_BLOCK` protects the operator machine; exploit paths are refused in this edition

This beta is the front door. The full agent is built to go further — under the same rails — when you are ready for a paid / private engagement kit.

---

## What you get

| Area | In this beta |
|------|----------------|
| DNS / whois | `dig`, `whois` |
| Ports | `nmap` connect-scan (common set; deep profile may widen on host/IP) |
| HTTP fingerprint | `whatweb`, `blazar-headers`, `blazar-surface` |
| Content | shallow `gobuster` + `common.txt` |
| TLS | `sslscan` / infra playbook |
| UX | interactive `local_agent.py` + read-only live dashboard |
| Playbooks | `web_recon`, `network_recon`, `infra_checks` |

### Explicitly out of this edition

Stage 2 gated exploitation · CONFIRM ALL campaign walk · `blazar-attack` · XSS session capture · standing access · lateral movement · Sliver / C2 · Access oracle campaign · Cursor job bridge.

Tip sheet: [`CAPABILITIES.md`](CAPABILITIES.md).

---

## Blazar Full

**Want the heavy version?** Blazar Full is the supervised offensive agent:

- Recon fire → **gated exploitation** → open routes / standing access  
- Evidence-gated recipes, coverage matrix, Access oracle (U1)  
- AuthZ / BOLA, modern web depth, CVE chain under CONFIRM  
- Operator live dashboard with campaign truth — not vanity metrics  

This public repo is the **recon demo** so you can feel the rails and the UX. The full kit is intended for **authorized professional use** and commercial / private distribution — contact the author if you want early access, a lab license, or a pilot.

> Marketing, not a download link: Full is **not** published here. Do not expect an env var or fork flip to “unlock” Stage 2 on this tree — the edition is compiled in on purpose.

---

## Requirements

- **Python 3.10+**
- Common recon tools: `nmap`, `whatweb`, `gobuster`, `dig`, `whois`, `sslscan`, …
- [Ollama](https://ollama.com/) for the local action brain
- Parrot OS (or similar) recommended; anonymity (Tor / VPN) preferred for remote targets

---

## Quick start

```bash
git clone https://github.com/Geexy0/blazar-recon-beta.git
cd blazar-recon-beta

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# Optional PATH shim for helpers
./ops/install-blazar-cli.sh install

# Action model
ollama pull huihui_ai/qwen3.5-abliterated:9b
```

### Run recon

```bash
# Prefer anonymity for remote authorized targets
sudo anonsurf start   # or your VPN
# Lab-only localhost: REQUIRE_ANON=0

./.venv/bin/python local_agent.py --target https://authorized.example/ --mode recon_only
./.venv/bin/python local_agent.py --target authorized.example --playbook playbooks/web_recon.json
```

### Live dashboard (read-only)

```bash
python3 -m blazar_core.dashboard
# → http://127.0.0.1:8787/
# or: ./ops/blazar-live-dash.sh open
```

### Smoke test

```bash
./.venv/bin/python -m unittest test_recon_beta_edition -v
```

---

## Safety

| Rail | Role |
|------|------|
| **SCOPE** | Commands must stay on approved targets |
| **ALWAYS_BLOCK** | Destructive / operator-box primitives stay blocked |
| **Recon Beta gate** | Exploit tools and Stage 2 entry are refused (`blazar_core/product_edition.py`) |
| **Authorization** | You bring the engagement paperwork — the agent does not invent permission |

Unauthorized scanning, exploitation of third-party systems, or weakening the rails is **not supported**.

---

## Project layout (high level)

```text
local_agent.py          interactive operator loop
blazar_core/            recon runtime, policy rails, live dashboard
playbooks/              web_recon · network_recon · infra_checks
ops/                    install helpers, dash launchers
reports/                assessment output (gitignored content)
PRODUCT_REMIT.md        can / cannot (source of truth)
BETA.md                 beta & export notes
TESTERS.md              call for beta testers (+ Full interest list)
SECURITY.md             reporting & authorized-use policy
```

---

## Feedback & early access

We want people to **try the recon beta** and report what breaks. Details and
what to file: **[`TESTERS.md`](TESTERS.md)**.

- **Bugs / recon UX:** open a GitHub issue on this repo  
- **Blazar Full pilots / commercial interest:** issue titled `Full interest`, or contact via [Geexy0](https://github.com/Geexy0) — waitlist only, not a public Full download  

Star the repo if the recon demo helps — it signals demand for the full agent.

---

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).

This demo is provided **as-is** for authorized evaluation. Trademarks and the Blazar Full product remain with the author.
