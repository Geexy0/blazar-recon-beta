# Call for beta testers

**Blazar Recon Beta** is public so people can try the Stage‑1 path on systems
they are **authorized** to assess — and tell us what breaks, what confuses, and
what feels right.

If you want to help, start here. If you later want a seat when the **full**
agent is ready for pilots, say so — that is invite-only, not an open download.

---

## Why this exists

Recon-only is a safe public demo of the rails (SCOPE, evidence, dashboard, local
Ollama brain). Real feedback from operators beats another polished screenshot.

We are **not** asking anyone to attack third-party systems or to “unlock”
Stage 2 on this tree. The edition is compiled in on purpose.

---

## What we want you to test (now)

On a lab or engagement you **own / are cleared for**:

1. Install + `local_agent.py --target … --mode recon_only`
2. Run a playbook (`web_recon` / `network_recon` / `infra_checks`)
3. Open the live dashboard (`python3 -m blazar_core.dashboard`)
4. Optional smoke: `python3 -m unittest test_recon_beta_edition -v`

Useful reports (open a [GitHub issue](https://github.com/Geexy0/blazar-recon-beta/issues)):

| Kind | Examples |
|------|----------|
| Install / deps | Missing tool, Parrot quirks, Ollama model pull |
| Recon quality | Missed surface, noisy false paths, bad digests |
| UX / dashboard | Confusing stage copy, empty panels, wrong chips |
| Rails | SCOPE false positive/negative, unexpected blocks |
| Docs | README gaps, unclear beta vs Full |

Please **do not** paste secrets, cookies, or client hostnames into public
issues — redact and keep engagement data local.

---

## What not to test here

- Stage 2 exploitation, `blazar-attack`, standing / lateral / C2  
- Bypassing the recon-beta gate or asking how to revive Full on this repo  
- Unauthorized scanning of random internet hosts  

See [`SECURITY.md`](SECURITY.md) and [`PRODUCT_REMIT.md`](PRODUCT_REMIT.md).

---

## Blazar Full — interest list (later)

The **heavy** product (gated exploitation → Access under CONFIRM) will not be
dumped next to this demo. If you want to be considered for:

- a closed pilot / lab license, or  
- commercial / early-access evaluation  

…open an issue titled **`Full interest`** (no sensitive targets) **or** contact
via [Geexy0](https://github.com/Geexy0).

That is a **waitlist / conversation**, not a promise of access and not a public
Full release. Recon beta feedback still helps ship Full better.

---

## How to show up

1. Star the repo if the demo is useful (signals demand).  
2. File issues for recon bugs and UX.  
3. Optionally add `Full interest` if you want the later program.  

Thank you for testing only where you are allowed to.
