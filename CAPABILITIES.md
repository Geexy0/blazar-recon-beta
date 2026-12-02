# Blazar Recon Beta — capabilities tip sheet

**Audience:** operators of the recon-only beta.  
**Canonical remit:** [`PRODUCT_REMIT.md`](PRODUCT_REMIT.md).

| | |
|--|--|
| **Edition** | `recon_beta` |
| **Stages** | Stage 1 recon only |
| **Access / exploit** | Out of product |

## Stage 1 tools (allowlisted / playbook-driven)

| Area | Examples |
|------|----------|
| DNS / whois | `dig`, `whois` |
| Ports | `nmap` connect-scan (common set; deep host/IP may widen) |
| HTTP fingerprint | `whatweb`, `blazar-headers`, `blazar-surface` |
| Content | shallow `gobuster` + `common.txt` |
| TLS | `sslscan` / infra playbook |
| Dashboard | `python3 -m blazar_core.dashboard` (read-only) |

## Explicitly not available

Stage 2 walk · CONFIRM ALL · `blazar-attack` · XSS callback · standing · lateral · Sliver/C2 · Cursor bridge · Access campaign.

## Env (recon-relevant)

| Env | Role |
|-----|------|
| `BLAZAR_RECON_PROFILE` | `fast` \| `deep` (default deep) |
| `BLAZAR_MODEL` / `OLLAMA_MODEL` | Action model id |
| `REQUIRE_ANON` | Prefer Tor/VPN for remote (default on) |
| _(edition)_ | Compiled in as `recon_beta`; no env override, no `full` mode |
