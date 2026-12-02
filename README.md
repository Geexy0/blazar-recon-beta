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
  <a href="#what-this-is"><img src="https://img.shields.io/badge/status-public%20demo-f59e0b?style=flat-square" alt="public demo"/></a>
  <a href="#safety"><img src="https://img.shields.io/badge/rails-SCOPE%20%7C%20ALWAYS__BLOCK-22c55e?style=flat-square" alt="safety rails"/></a>
  <a href="#requirements"><img src="https://img.shields.io/badge/python-3.10%2B-3776ab?style=flat-square" alt="Python 3.10+"/></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" alt="Apache-2.0"/></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-you-get">What you get</a> ·
  <a href="#blazar-full">Blazar Full</a> ·
  <a href="TESTERS.md">Beta testers</a> ·
  <a href="PRODUCT_REMIT.md">Remit</a> ·
  <a href="BETA.md">Beta notes</a>
</p>

---

## What this is

Public **recon-only** cut of [Blazar](https://github.com/Geexy0) for **authorized** engagements (Parrot OS or similar). Edition `recon_beta` is **compiled in** — Stage 2 cannot be flipped on with an env var.

```text
  SCOPE  →  dig · whois · nmap · whatweb · headers · surface
         →  evidence under reports/
         →  live read-only dashboard
```

Operator-facing agent (not a raw tool dump): SCOPE-first, structured reports, local Ollama brain, `ALWAYS_BLOCK` on the operator box. Exploit / Access / C2 are **out of this edition** — see [Blazar Full](#blazar-full).

> Only assess systems you **own** or are **explicitly authorized** to test.

Canonical remit: [`PRODUCT_REMIT.md`](PRODUCT_REMIT.md) · tip sheet: [`CAPABILITIES.md`](CAPABILITIES.md).

---

## What you get

| Area | In this beta |
|------|----------------|
| DNS / whois | `dig`, `whois` |
| Ports | `nmap` connect-scan (deep profile may widen on host/IP) |
| HTTP fingerprint | `whatweb`, `blazar-headers`, `blazar-surface` |
| Content | shallow `gobuster` + `common.txt` |
| TLS | `sslscan` / infra playbook |
| UX | `local_agent.py` + read-only dashboard |
| Playbooks | `web_recon`, `network_recon`, `infra_checks` |

**Not included:** Stage 2 · CONFIRM ALL · `blazar-attack` · XSS callback · standing · lateral · Sliver/C2 · Access campaign · Cursor bridge.

---

## Blazar Full

The supervised **offensive** kit (recon → gated exploitation → Access under CONFIRM) is **not** published here. Intended for authorized professional / commercial use.

Early access or pilots: open an issue titled **`Full interest`**, or contact [Geexy0](https://github.com/Geexy0). Waitlist only — not a download link. See [`TESTERS.md`](TESTERS.md).

---

## Requirements

- Python **3.10+**
- Recon tools: `nmap`, `whatweb`, `gobuster`, `dig`, `whois`, `sslscan`, …
- [Ollama](https://ollama.com/)
- Parrot OS (or similar); Tor/VPN preferred for remote targets

---

## Quick start

```bash
git clone https://github.com/Geexy0/blazar-recon-beta.git
cd blazar-recon-beta

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
./ops/install-blazar-cli.sh install   # optional PATH shim

ollama pull huihui_ai/qwen3.5-abliterated:9b
```

```bash
sudo anonsurf start   # or VPN; lab localhost: REQUIRE_ANON=0

./.venv/bin/python local_agent.py --target https://authorized.example/ --mode recon_only
./.venv/bin/python local_agent.py --target authorized.example --playbook playbooks/web_recon.json

python3 -m blazar_core.dashboard          # http://127.0.0.1:8787/
./.venv/bin/python -m unittest test_recon_beta_edition -v
```

---

## Safety

| Rail | Role |
|------|------|
| **SCOPE** | Stay on approved targets |
| **ALWAYS_BLOCK** | Operator-box primitives stay blocked |
| **Recon Beta gate** | Exploit tools / Stage 2 refused (`product_edition.py`) |

Unauthorized use is unsupported. Policy detail: [`SECURITY.md`](SECURITY.md).

---

## Layout

```text
local_agent.py    interactive loop
blazar_core/      recon runtime, rails, dashboard
playbooks/        web_recon · network_recon · infra_checks
ops/              install + dash helpers
reports/          assessment output (gitignored content)
```

Docs: `PRODUCT_REMIT.md` · `CAPABILITIES.md` · `BETA.md` · `TESTERS.md` · `SECURITY.md`

---

## Feedback

How to test and what to file: **[`TESTERS.md`](TESTERS.md)**. Star the repo if the demo helps.

---

## License

Apache License 2.0 — [`LICENSE`](LICENSE). Demo as-is for authorized evaluation; Blazar Full remains with the author.
