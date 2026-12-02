# Skill: PTT session (Pentesting Task Tree)

Use after Stage 1 recon has findings, and before / during Stage 2 propose — when the
operator needs a clear **attack to-do tree** instead of a flat finding dump.
Applies in job-mode Cursor or public `local_agent`.

## Living session object (N53)

Runtime promotes this skill into **`session.ptt`** (`blazar_core/ptt_session.py`):

| Field | Contract |
|-------|----------|
| `open_leaves` | Evidenced `todo`/`na` leaves (capped) |
| `last_closed` | Last done leaf + truncated tool **receipt** |
| `next_leaf` | **≤1** next leaf (aligns N47 thrash ≤1 open-set rule) |
| `rationale` | Tip why-next from recipe `note` + matrix cell + last receipt |

Published into `live_trace` / N50 thought pane / slim tmux and stamped on
`propose_next_actions` tips as `rationale` (recipe-walk parity — not bare
"validation autopilot" stage labels). HUD chip `n53`.

## Goal

Maintain a layered **Pentesting Task Tree (PTT)** from evidenced surfaces only; pick
**one** next leaf toward Access priority; expand that leaf into a short Blazar recipe
(propose → CONFIRM) — never a payload catalog.

## Tree contract

```text
1. Recon / surface
  1.1 Web origin (scheme+port preserved)
    1.1.1 Login / auth wall paths          [todo|done|na]
    1.1.2 Content paths (admin/upload/…)   [todo|done|na]
  1.2 Open services (22/3306/6379/…)
    1.2.1 Service-specific recipes         [todo|done|na]
2. Exploit candidates (evidence-backed only)
  2.1 … mapped to blazar-attack / probe / hydra …
3. Access / standing / lateral (after foothold)
```

**Statuses:** `todo` | `done` | `na` (not applicable — no evidence / out of SCOPE / blocked).

## Hard rules

1. **Do not invent undiscovered services or paths.** Only promote leaves from parsers
   (`nmap`, `gobuster`, `whatweb`, headers, content_paths, fingerprints).
2. Prefer **one favorable sub-task** toward Access priority
   (RCE → standing → lateral → dump → admin) — not a speculative backlog of parallel
   hydra/sqlmap/nuclei.
3. Map leaves to existing playbooks / `blazar-attack` verbs / bridge tools when
   evidenced (`login`, `sqli`, `xss`, …).
4. Hypotheses may appear as leaves labeled **hypothesis** — never as `access_proof`.
5. Auth-wall / empty_surface / `http_unreachable` → mark related web exploit leaves
   `na` until cookie/SCOPE expand / HTTP ready.

## Operator / job loop

1. `blazar_recon` (or Stage 1 autopilot) → read `blazar_findings`.
2. Build / refresh PTT from findings (this skill).
3. Select next `todo` leaf → `blazar_propose` / `blazar_attack` / gated recipe.
4. After tool result: update leaf status; **parse full stdout first**, then short
   summary for planning.
5. Campaign go-ahead → CONFIRM ALL walk; still advance **one** vector at a time.
6. On Access: collapse exploit leaves; open Stage 3 route / standing / lateral leaves
   as evidenced.

## Identity-locked resume

When reloading a bridge session:

- Require match of SCOPE targets + campaign goal + budget/identity markers.
- Mismatch → `blazar_session_new` + `set_scope` (never silent localhost).
- Do not blindly replay actionful attempts; recover from last committed findings/routes.

## Parse-then-plan

- Always run Blazar findings parsers on **full** tool stdout/stderr before truncating
  for LLM.
- Summary role: ports+services, status+paths, auth signals — **no** confirmed CVE claims.
- Keep raw evidence in session/reports; UI excerpt is display-only.

## Do not

- Invent `/admin` because “apps usually have it” — wait for gobuster/content_paths
- Queue many hydra/sqlmap tasks at once — one leaf → CONFIRM → update tree
- Mark XSS `done` on reflection-only — leave `todo` until executable-sink oracle
- Resume a wrong-target session — `session_new` + set_scope
- Port YOLO / FULL_ACCESS leases — keep SCOPE + CONFIRM + ALWAYS_BLOCK
