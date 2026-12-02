# Call for beta testers

Try **Stage‑1 recon** on systems you **own or are cleared for**, then tell us what breaks. Full-agent pilots are **invite / waitlist only** — not an open download.

## Test now

1. Install + `local_agent.py --target … --mode recon_only`
2. Run a playbook (`web_recon` / `network_recon` / `infra_checks`)
3. Open the dashboard: `python3 -m blazar_core.dashboard`
4. Optional: `python3 -m unittest test_recon_beta_edition -v`

File a [GitHub issue](https://github.com/Geexy0/blazar-recon-beta/issues) for install/deps, recon quality, dashboard UX, SCOPE/rails surprises, or docs gaps. **Redact** secrets, cookies, and client hostnames.

## Out of scope here

Stage 2 / `blazar-attack` / standing / lateral / C2 · gate-bypass questions · unauthorized scanning. See [`SECURITY.md`](SECURITY.md).

## Full interest (later)

Want a closed pilot or commercial eval of Blazar Full? Open an issue titled **`Full interest`** (no sensitive targets) or contact [Geexy0](https://github.com/Geexy0). Waitlist / conversation only — not a public Full release.
