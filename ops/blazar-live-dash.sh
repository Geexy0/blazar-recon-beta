#!/usr/bin/env bash
# Blazar live dashboard helper (N50 successor — live SSE dashboard).
#
#   Server: python3 -m blazar_core.dashboard  (127.0.0.1:8787)
#   UI:     http://127.0.0.1:8787/            (no reload, SSE /events)
#   JSON:   http://127.0.0.1:8787/api/state   (curl / tests)
#
# Usage:
#   ./ops/blazar-live-dash.sh serve      # run the dashboard in the foreground
#   ./ops/blazar-live-dash.sh open       # serve in bg, open the browser
#   ./ops/blazar-live-dash.sh status     # is it up? what is the HUD age?
#   ./ops/blazar-live-dash.sh url        # print the dashboard URL
#   ./ops/blazar-live-dash.sh state      # print one /api/state snapshot
#   ./ops/blazar-live-dash.sh stop       # stop a backgrounded server
#
# The old static reports/live.html writer is retired: blazar_core.live_dash_html
# is now a thin shim that redirects here. Read-only — nothing in this script or
# the server can start a scan, an attack or a command.
#
# Never sets BLAZAR_CURSOR_BRIDGE=1. Never weakens ALWAYS_BLOCK.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PYTHON="${BLAZAR_PYTHON:-}"
PORT="${BLAZAR_DASH_PORT:-8787}"
HOST="${BLAZAR_DASH_HOST:-127.0.0.1}"
INTERVAL="${BLAZAR_DASH_INTERVAL:-2.0}"
HUD="${ROOT}/logs/live_hud.json"
PIDFILE="${ROOT}/logs/dashboard.pid"
LOGFILE="${ROOT}/logs/dashboard.log"

if [[ -z "${PYTHON}" ]]; then
  if [[ -x "${ROOT}/.venv/bin/python" ]]; then
    PYTHON="${ROOT}/.venv/bin/python"
  else
    PYTHON="python3"
  fi
fi

URL="http://${HOST}:${PORT}/"

usage() {
  cat <<EOF
Usage: $0 <serve|open|status|url|state|stop|help>

  serve   Run the dashboard in the foreground (Ctrl-C to stop)
  open    Start it in the background and open \$BROWSER (or xdg-open)
  status  Report whether the server answers + live_hud.json age
  url     Print $URL
  state   Print one snapshot from /api/state (needs the server running)
  stop    Stop a server started by 'open'

Env:
  BLAZAR_DASH_PORT       port (default ${PORT})
  BLAZAR_DASH_HOST       bind host — loopback only (default ${HOST})
  BLAZAR_DASH_INTERVAL   refresh seconds (default ${INTERVAL})
  BLAZAR_PYTHON          interpreter
  BROWSER                optional browser binary for 'open'

Rails: read-only dashboard; does NOT set BLAZAR_CURSOR_BRIDGE=1.
EOF
}

start_background() {
  mkdir -p "${ROOT}/logs"
  if [[ -f "${PIDFILE}" ]] && kill -0 "$(cat "${PIDFILE}")" 2>/dev/null; then
    echo "[dash] already running (pid $(cat "${PIDFILE}")) → ${URL}"
    return 0
  fi
  echo "[dash] starting ${URL} (interval ${INTERVAL}s, log ${LOGFILE})"
  nohup "${PYTHON}" -m blazar_core.dashboard \
    --host "${HOST}" --port "${PORT}" --interval "${INTERVAL}" \
    >"${LOGFILE}" 2>&1 &
  echo $! >"${PIDFILE}"
  # Wait briefly for the port to answer.
  local i
  for i in $(seq 1 40); do
    if curl -fsS --max-time 1 "${URL}healthz" >/dev/null 2>&1; then
      echo "[dash] up → ${URL}"
      return 0
    fi
    sleep 0.25
  done
  echo "[dash] WARNING: server did not answer yet — check ${LOGFILE}" >&2
  return 0
}

cmd="${1:-status}"
case "${cmd}" in
  help|-h|--help)
    usage
    exit 0
    ;;
  url)
    echo "${URL}"
    exit 0
    ;;
  serve)
    mkdir -p "${ROOT}/logs"
    cd "${ROOT}"
    exec "${PYTHON}" -m blazar_core.dashboard \
      --host "${HOST}" --port "${PORT}" --interval "${INTERVAL}"
    ;;
  open)
    start_background
    if [[ -n "${BROWSER:-}" ]]; then
      exec "${BROWSER}" "${URL}"
    elif command -v xdg-open >/dev/null 2>&1; then
      exec xdg-open "${URL}"
    elif command -v open >/dev/null 2>&1; then
      exec open "${URL}"
    else
      echo "open: no BROWSER/xdg-open/open — visit ${URL}"
      exit 0
    fi
    ;;
  status)
    echo "url:  ${URL}"
    if curl -fsS --max-time 2 "${URL}healthz" 2>/dev/null; then
      echo
      echo "server: UP"
    else
      echo "server: DOWN (run: $0 serve  |  $0 open)"
    fi
    if [[ -f "${HUD}" ]]; then
      echo "hud:  ${HUD}  $(date -r "${HUD}" '+%Y-%m-%dT%H:%M:%S%z' 2>/dev/null || echo '?')"
    else
      echo "hud:  ${HUD} MISSING (agent not started yet)"
    fi
    if [[ -f "${PIDFILE}" ]] && kill -0 "$(cat "${PIDFILE}")" 2>/dev/null; then
      echo "pid:  $(cat "${PIDFILE}")"
    fi
    exit 0
    ;;
  state)
    curl -fsS --max-time 5 "${URL}api/state"
    echo
    exit 0
    ;;
  stop)
    if [[ -f "${PIDFILE}" ]]; then
      pid="$(cat "${PIDFILE}")"
      if kill "${pid}" 2>/dev/null; then
        echo "[dash] stopped pid ${pid}"
      else
        echo "[dash] pid ${pid} not running"
      fi
      rm -f "${PIDFILE}"
    else
      echo "[dash] no pidfile (${PIDFILE}) — nothing to stop"
    fi
    exit 0
    ;;
  *)
    echo "unknown command: ${cmd}" >&2
    usage >&2
    exit 2
    ;;
esac
