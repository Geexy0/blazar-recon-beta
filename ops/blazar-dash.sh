#!/usr/bin/env bash
# Blazar live dashboard — one session, one source of truth (N50 successor).
#
#   ┌────────────────────────────────────────────────────────────┐
#   │ 0 agent (CONFIRM / SCOPE stdin — the only writable pane)   │
#   ├────────────────────────────────────────────────────────────┤
#   │ 1 dashboard (server + URL; open it in any browser)         │
#   └────────────────────────────────────────────────────────────┘
#
# Why two panes instead of the old 2×2: the dashboard is a live browser UI
# (SSE, no reload), so terminal HUD strips would be a second, competing view.
# The operator keeps one terminal pane for the agent (CONFIRM stays where it
# already lives) and one small pane for the dashboard server + URL.
# Detail now lives at http://127.0.0.1:8787/ — reports/live.html is retired.
#
# N58 one-shot: unless BLAZAR_DASH_VLLM=0, ensure vLLM on 127.0.0.1:8000
# (ops/blazar-vllm.sh ensure) and wire agent pane with BLAZAR_LLM=vllm +
# OpenAI base/key + served model. If ensure fails → clear warning + Ollama.
#
# N65 sticky: existing session / --attach still ensure+wire. When
# BLAZAR_DASH_VLLM=1 and vLLM healthy, respawn pane 0 (or --force recreate
# session) so reattach does not leave the operator on a stale Ollama brain.
# Writes logs/action_brain.json so dashboard action_brain reflects agent wiring.
#
# Usage:
#   ./ops/blazar-dash.sh --target https://in-scope.example/
#   ./ops/blazar-dash.sh --attach          # ensure+wire+reattach
#   ./ops/blazar-dash.sh --force …         # kill session then recreate
#   ./ops/blazar-dash.sh --kill            # tear down session
#
# Pass-through argv goes to local_agent.py / thin blazar launcher.
# Never sets BLAZAR_CURSOR_BRIDGE=1. Never weakens ALWAYS_BLOCK.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SESSION="${BLAZAR_DASH_SESSION:-blazar-dash}"
PYTHON="${BLAZAR_PYTHON:-}"
INTERVAL_MS="${BLAZAR_HUD_INTERVAL_MS:-300}"
DASH_PORT="${BLAZAR_DASH_PORT:-8787}"
DASH_INTERVAL="${BLAZAR_DASH_INTERVAL:-2.0}"
DASH_URL="http://127.0.0.1:${DASH_PORT}/"
VLLM_SCRIPT="${ROOT}/ops/blazar-vllm.sh"
# N58: dash autostarts vLLM unless explicitly opted out.
DASH_VLLM="${BLAZAR_DASH_VLLM:-1}"
DASH_KILL_VLLM="${BLAZAR_DASH_KILL_VLLM:-0}"
# N65: refuse Ollama agent start when ensure fails (default off = warn+fallback).
DASH_VLLM_STRICT="${BLAZAR_DASH_VLLM_STRICT:-0}"
SERVED_MODEL="${BLAZAR_VLLM_SERVED_MODEL:-huihui-qwen3.5-9b-abliterated-awq}"
VLLM_HOST="${BLAZAR_VLLM_HOST:-127.0.0.1}"
VLLM_PORT="${BLAZAR_VLLM_PORT:-8000}"
ACTION_BRAIN_JSON="${ROOT}/logs/action_brain.json"
AGENT_ARGV_JSON="${ROOT}/logs/dash_agent_argv.json"

if [[ -z "${PYTHON}" ]]; then
  if [[ -x "${ROOT}/.venv/bin/python" ]]; then
    PYTHON="${ROOT}/.venv/bin/python"
  else
    PYTHON="python3"
  fi
fi

usage() {
  cat <<EOF
Usage: $0 [--attach|--force|--kill|--help] [local_agent args...]

  (default)  Ensure vLLM (unless BLAZAR_DASH_VLLM=0), create/rewire tmux '${SESSION}', attach
  --attach   Ensure+wire existing session (respawn pane 0 when vLLM healthy), then attach
  --force    Kill existing session then recreate with current wiring/args
  --kill     Kill session '${SESSION}' (set BLAZAR_DASH_KILL_VLLM=1 to also stop vLLM)
  --help     This help

Agent pane runs:
  ${PYTHON} ${ROOT}/local_agent.py <your args>

Dashboard pane runs the live dashboard server:
  ${PYTHON} -m blazar_core.dashboard --port ${DASH_PORT} --interval ${DASH_INTERVAL}
Open ${DASH_URL} in a browser (SSE live view; no reload, read-only).

N58/N65 env (auto when vLLM healthy; skip with BLAZAR_DASH_VLLM=0):
  BLAZAR_LLM=vllm
  OPENAI_BASE_URL=http://${VLLM_HOST}:${VLLM_PORT}/v1
  OPENAI_API_KEY=\${OPENAI_API_KEY:-sk-local}
  BLAZAR_MODEL=${SERVED_MODEL}

Env:
  BLAZAR_DASH_SESSION       tmux session name (default: blazar-dash)
  BLAZAR_DASH_VLLM          1 (default) ensure+wire vLLM on every start/reattach; 0 = Ollama
  BLAZAR_DASH_VLLM_STRICT   1 = refuse agent start on Ollama when ensure fails (default 0)
  BLAZAR_DASH_KILL_VLLM     1 = --kill also stops vLLM (default 0)
  BLAZAR_PYTHON             python interpreter
  BLAZAR_HUD_INTERVAL_MS    HUD poll ms (default: 300)
  BLAZAR_DASH_PORT          dashboard port (default: 8787)
  BLAZAR_DASH_INTERVAL      dashboard refresh seconds (default: 2.0)

Rails: does NOT set BLAZAR_CURSOR_BRIDGE=1; the dashboard is read-only.
EOF
}

# Ensure vLLM + return agent-pane env args. On failure: warn and leave Ollama
# (unless BLAZAR_DASH_VLLM_STRICT=1 → exit 1).
# Sets global AGENT_LLM_ENV as bash array of KEY=VAL pairs for env.
AGENT_LLM_ENV=()
ensure_dash_vllm() {
  AGENT_LLM_ENV=()
  if [[ "${DASH_VLLM}" == "0" || "${DASH_VLLM}" == "false" || "${DASH_VLLM}" == "off" ]]; then
    echo "[dash] BLAZAR_DASH_VLLM=0 — skipping vLLM; agent pane uses Ollama default"
    return 0
  fi
  if [[ ! -x "${VLLM_SCRIPT}" ]]; then
    echo "[dash] ERROR: ${VLLM_SCRIPT} missing/not executable — cannot wire vLLM" >&2
    if [[ "${DASH_VLLM_STRICT}" == "1" || "${DASH_VLLM_STRICT}" == "true" ]]; then
      echo "[dash] BLAZAR_DASH_VLLM_STRICT=1 — refusing Ollama agent start" >&2
      exit 1
    fi
    echo "[dash] WARNING: falling back to Ollama (action brain default)" >&2
    return 0
  fi
  echo "[dash] ensuring vLLM on ${VLLM_HOST}:${VLLM_PORT} …"
  if ! "${VLLM_SCRIPT}" ensure; then
    echo "[dash] ERROR: vLLM ensure failed — agent would fall back to Ollama" >&2
    echo "[dash]   Fix GPU box serve, or re-run with BLAZAR_DASH_VLLM=0 to silence this." >&2
    echo "[dash]   Or set BLAZAR_DASH_VLLM_STRICT=1 to refuse starting on Ollama." >&2
    if [[ "${DASH_VLLM_STRICT}" == "1" || "${DASH_VLLM_STRICT}" == "true" ]]; then
      echo "[dash] BLAZAR_DASH_VLLM_STRICT=1 — refusing Ollama agent start" >&2
      exit 1
    fi
    echo "[dash] WARNING: falling back to Ollama (action brain default)" >&2
    return 0
  fi
  local base="http://${VLLM_HOST}:${VLLM_PORT}/v1"
  local key="${OPENAI_API_KEY:-sk-local}"
  local model="${BLAZAR_MODEL:-${SERVED_MODEL}}"
  AGENT_LLM_ENV=(
    "BLAZAR_LLM=vllm"
    "OPENAI_BASE_URL=${base}"
    "OPENAI_API_KEY=${key}"
    "BLAZAR_MODEL=${model}"
  )
  echo "[dash] agent pane wired: BLAZAR_LLM=vllm model=${model} base=${base}"
  return 0
}

# N65: persist agent-wired LLM env so HUD action_brain ≠ HUD-process ollama default.
write_agent_brain_snapshot() {
  mkdir -p "${ROOT}/logs"
  local llm="ollama"
  local model="${BLAZAR_MODEL:-}"
  local base=""
  local key=""
  local kv
  for kv in ${AGENT_LLM_ENV[@]+"${AGENT_LLM_ENV[@]}"}; do
    case "${kv}" in
      BLAZAR_LLM=*) llm="${kv#BLAZAR_LLM=}" ;;
      BLAZAR_MODEL=*) model="${kv#BLAZAR_MODEL=}" ;;
      OPENAI_BASE_URL=*) base="${kv#OPENAI_BASE_URL=}" ;;
      OPENAI_API_KEY=*) key="${kv#OPENAI_API_KEY=}" ;;
    esac
  done
  if [[ -z "${model}" ]]; then
    if [[ "${llm}" == "vllm" || "${llm}" == "openai" ]]; then
      model="${SERVED_MODEL}"
    else
      model="${OLLAMA_MODEL:-huihui_ai/qwen3.5-abliterated:9b}"
    fi
  fi
  # shellcheck disable=SC2086
  PYTHONPATH="${ROOT}${PYTHONPATH:+:${PYTHONPATH}}" "${PYTHON}" -c "
from blazar_core.live_hud import write_dash_wired_environ
from pathlib import Path
env = {'BLAZAR_LLM': '''${llm}''', 'BLAZAR_MODEL': '''${model}'''}
base = '''${base}'''
key = '''${key}'''
if base:
    env['OPENAI_BASE_URL'] = base
if key:
    env['OPENAI_API_KEY'] = key
write_dash_wired_environ(env, path=Path('''${ACTION_BRAIN_JSON}'''))
print('[dash] wrote', '''${ACTION_BRAIN_JSON}''', 'BLAZAR_LLM=' + env['BLAZAR_LLM'])
" || echo "[dash] WARNING: failed to write ${ACTION_BRAIN_JSON}" >&2
}

persist_agent_argv() {
  mkdir -p "${ROOT}/logs"
  "${PYTHON}" -c "
import json, sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps(sys.argv[2:]), encoding='utf-8')
" "${AGENT_ARGV_JSON}" ${AGENT_ARGS[@]+"${AGENT_ARGS[@]}"} || true
}

load_agent_argv_if_empty() {
  if [[ ${#AGENT_ARGS[@]} -gt 0 ]]; then
    return 0
  fi
  if [[ ! -f "${AGENT_ARGV_JSON}" ]]; then
    return 0
  fi
  # shellcheck disable=SC2207
  mapfile -t AGENT_ARGS < <(
    "${PYTHON}" -c "
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
try:
    raw = json.loads(p.read_text(encoding='utf-8'))
except Exception:
    raise SystemExit(0)
if isinstance(raw, list):
    for x in raw:
        print(x)
" "${AGENT_ARGV_JSON}" 2>/dev/null || true
  )
  if [[ ${#AGENT_ARGS[@]} -gt 0 ]]; then
    echo "[dash] restored agent argv from ${AGENT_ARGV_JSON} (${#AGENT_ARGS[@]} args)"
  fi
}

seed_status_right() {
  # N59/N65: BRAIN_CHIP seeds status-right; the dashboard shows it live.
  BRAIN_CHIP="brain:ollama · (detecting)"
  if [[ ${#AGENT_LLM_ENV[@]} -gt 0 ]]; then
    BRAIN_CHIP="brain:vllm · ${BLAZAR_MODEL:-${SERVED_MODEL}}"
  elif [[ -f "${ACTION_BRAIN_JSON}" ]]; then
    BRAIN_CHIP="$("${PYTHON}" -c "
import json
from pathlib import Path
try:
    d = json.loads(Path('${ACTION_BRAIN_JSON}').read_text())
    print('brain:%s · %s' % (d.get('BLAZAR_LLM') or 'ollama', d.get('BLAZAR_MODEL') or '?'))
except Exception:
    print('brain:ollama · (detecting)')
" 2>/dev/null || echo "brain:ollama · (detecting)")"
  fi
  tmux set-option -t "${SESSION}" status-left "[blazar-dash] "
  tmux set-option -t "${SESSION}" status-right "${BRAIN_CHIP} | CONFIRM pane0 | ${DASH_URL} | never bridge-default "
  tmux set-option -t "${SESSION}" status-right-length 140
}

# N65: respawn pane 0 with current AGENT_LLM_ENV + AGENT_ARGS (keeps HUD panes).
respawn_agent_pane() {
  load_agent_argv_if_empty
  persist_agent_argv
  write_agent_brain_snapshot
  echo "[dash] respawning pane 0 with sticky agent brain…"
  # shellcheck disable=SC2086
  tmux respawn-pane -k -t "${SESSION}:0.0" -- \
    env -u BLAZAR_CURSOR_BRIDGE \
    ${AGENT_LLM_ENV[@]+"${AGENT_LLM_ENV[@]}"} \
    "${PYTHON}" "${ROOT}/local_agent.py" ${AGENT_ARGS[@]+"${AGENT_ARGS[@]}"}
  seed_status_right
}

ensure_dashboard_pane() {
  # Reattach path: make sure the live dashboard pane exists (and retire any
  # legacy blazar_hud.py strips from the old 2×2 layout).
  local panes
  panes="$(tmux list-panes -t "${SESSION}:0" -F '#{pane_id} #{pane_start_command}' 2>/dev/null || true)"
  if printf '%s\n' "${panes}" | grep -q 'blazar_core\.dashboard'; then
    echo "[dash] dashboard pane already running → ${DASH_URL}"
    return 0
  fi
  local pane_id cmd
  while read -r pane_id cmd; do
    [[ -z "${pane_id}" ]] && continue
    case "${cmd}" in
      *blazar_hud.py*)
        echo "[dash] retiring legacy HUD pane ${pane_id}"
        tmux kill-pane -t "${pane_id}" 2>/dev/null || true
        ;;
    esac
  done <<<"${panes}"
  echo "[dash] starting dashboard pane → ${DASH_URL}"
  tmux split-window -v -t "${SESSION}:0.0" -c "${ROOT}" -- \
    env -u BLAZAR_CURSOR_BRIDGE \
    BLAZAR_DASH_PORT="${DASH_PORT}" \
    BLAZAR_DASH_INTERVAL="${DASH_INTERVAL}" \
    "${PYTHON}" -m blazar_core.dashboard \
    --host 127.0.0.1 --port "${DASH_PORT}" --interval "${DASH_INTERVAL}"
  tmux select-pane -t "${SESSION}:0.0"
}

create_dash_session() {
  mkdir -p "${ROOT}/logs" "${ROOT}/reports"
  : >> "${ROOT}/logs/live_trace.jsonl"
  if [[ ! -f "${ROOT}/logs/live_hud.json" ]]; then
    echo '{}' > "${ROOT}/logs/live_hud.json"
  fi

  # Best-effort: open the browser on the dashboard once it is up.
  if [[ -x "${ROOT}/ops/blazar-live-dash.sh" ]]; then
    (
      "${ROOT}/ops/blazar-live-dash.sh" open >/dev/null 2>&1 || true
    ) &
  fi

  persist_agent_argv
  write_agent_brain_snapshot

  # Pane 0 — agent (stdin / CONFIRM / SCOPE / y/n) — MAIN CHAT
  # Always strip Cursor bridge; optionally inject N58/N65 vLLM env.
  # shellcheck disable=SC2086
  tmux new-session -d -s "${SESSION}" -n dash -c "${ROOT}" -- \
    env -u BLAZAR_CURSOR_BRIDGE \
    ${AGENT_LLM_ENV[@]+"${AGENT_LLM_ENV[@]}"} \
    "${PYTHON}" "${ROOT}/local_agent.py" ${AGENT_ARGS[@]+"${AGENT_ARGS[@]}"}

  # Pane 1 — the live dashboard server (read-only; browser view is the UI).
  tmux split-window -v -t "${SESSION}:0.0" -c "${ROOT}" -- \
    env -u BLAZAR_CURSOR_BRIDGE \
    BLAZAR_DASH_PORT="${DASH_PORT}" \
    BLAZAR_DASH_INTERVAL="${DASH_INTERVAL}" \
    "${PYTHON}" -m blazar_core.dashboard \
    --host 127.0.0.1 --port "${DASH_PORT}" --interval "${DASH_INTERVAL}"

  tmux select-pane -t "${SESSION}:0.0"
  seed_status_right
  echo "[dash] dashboard → ${DASH_URL}  (live SSE view; read-only)"
}

ATTACH_ONLY=0
KILL_ONLY=0
FORCE_RECREATE=0
AGENT_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --help|-h)
      usage
      exit 0
      ;;
    --attach)
      ATTACH_ONLY=1
      shift
      ;;
    --force)
      FORCE_RECREATE=1
      shift
      ;;
    --kill)
      KILL_ONLY=1
      shift
      ;;
    *)
      AGENT_ARGS+=("$1")
      shift
      ;;
  esac
done

if [[ "${KILL_ONLY}" -eq 1 ]]; then
  tmux kill-session -t "${SESSION}" 2>/dev/null || true
  echo "killed session ${SESSION}"
  if [[ "${DASH_KILL_VLLM}" == "1" || "${DASH_KILL_VLLM}" == "true" ]]; then
    if [[ -x "${VLLM_SCRIPT}" ]]; then
      "${VLLM_SCRIPT}" stop || true
    fi
  fi
  exit 0
fi

# N65: every start / reattach ensures + wires (do not skip on existing session).
ensure_dash_vllm

if [[ "${FORCE_RECREATE}" -eq 1 ]] && tmux has-session -t "${SESSION}" 2>/dev/null; then
  echo "[dash] --force: killing session ${SESSION} before recreate"
  tmux kill-session -t "${SESSION}" 2>/dev/null || true
fi

if tmux has-session -t "${SESSION}" 2>/dev/null; then
  echo "[dash] session ${SESSION} exists — sticky ensure+wire (use --force to recreate, --kill to tear down)"
  # When BLAZAR_DASH_VLLM=1 and wired, always respawn pane 0 onto vLLM.
  # When opted out / ensure failed (Ollama path), still refresh snapshot + attach.
  if [[ ${#AGENT_LLM_ENV[@]} -gt 0 ]] || [[ "${DASH_VLLM}" == "0" || "${DASH_VLLM}" == "false" || "${DASH_VLLM}" == "off" ]]; then
    respawn_agent_pane
  else
    write_agent_brain_snapshot
    echo "[dash] WARNING: vLLM not wired — leaving existing pane 0 as-is (Ollama risk)" >&2
  fi
  ensure_dashboard_pane
  seed_status_right
  exec tmux attach-session -t "${SESSION}"
fi

if [[ "${ATTACH_ONLY}" -eq 1 ]]; then
  echo "[dash] --attach: session ${SESSION} not found — creating with sticky wire" >&2
fi

create_dash_session
exec tmux attach-session -t "${SESSION}"
