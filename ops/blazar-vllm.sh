#!/usr/bin/env bash
# Blazar N57/N58 — opt-in vLLM OpenAI-compatible action server.
#
# Defaults match Parrot RTX 5070 Laptop (~8 GB) smoke (n57 track B):
#   HF:     nicklas373/Huihui-Qwen3.5-9B-abliterated-AWQ
#   Served: huihui-qwen3.5-9b-abliterated-awq
#   Flags:  --quantization compressed-tensors (NOT classic awq)
#           --max-model-len 2048 --cpu-offload-gb 6
#           --gpu-memory-utilization 0.92 --enforce-eager
#           --limit-mm-per-prompt '{"image":0,"video":0}'
#           --host 127.0.0.1 --port 8000
#
# Usage:
#   ./ops/blazar-vllm.sh status
#   ./ops/blazar-vllm.sh start
#   ./ops/blazar-vllm.sh ensure   # start if down; wait until /v1/models healthy
#   ./ops/blazar-vllm.sh stop
#   ./ops/blazar-vllm.sh env      # print Blazar env exports for this server
#
# Does NOT install GPU packages. Does NOT set BLAZAR_CURSOR_BRIDGE=1.
# Does NOT flip Blazar's bare local_agent default (Ollama stays default without dash).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Locked ~8 GB 5070 Laptop served ids (N58; n57 smoke winner).
# 14B AWQ OOM on 8 GB; classic --quantization awq fails (compressed-tensors config).
HF_MODEL="${BLAZAR_VLLM_MODEL:-nicklas373/Huihui-Qwen3.5-9B-abliterated-AWQ}"
SERVED_MODEL="${BLAZAR_VLLM_SERVED_MODEL:-huihui-qwen3.5-9b-abliterated-awq}"
# Optional larger-VRAM override (documented; not default — OOMs on ~8 GB).
LARGER_VRAM_MODEL="${BLAZAR_VLLM_LARGER_MODEL:-warshanks/Huihui-Qwen3-14B-abliterated-v2-AWQ}"
PORT="${BLAZAR_VLLM_PORT:-8000}"
HOST="${BLAZAR_VLLM_HOST:-127.0.0.1}"
MAX_MODEL_LEN="${BLAZAR_VLLM_MAX_MODEL_LEN:-2048}"
GPU_MEM_UTIL="${BLAZAR_VLLM_GPU_MEM_UTIL:-0.92}"
CPU_OFFLOAD_GB="${BLAZAR_VLLM_CPU_OFFLOAD_GB:-6}"
QUANTIZATION="${BLAZAR_VLLM_QUANTIZATION:-compressed-tensors}"
DTYPE="${BLAZAR_VLLM_DTYPE:-float16}"
ENFORCE_EAGER="${BLAZAR_VLLM_ENFORCE_EAGER:-1}"
LIMIT_MM="${BLAZAR_VLLM_LIMIT_MM:-{\"image\":0,\"video\":0}}"
WAIT_SECS="${BLAZAR_VLLM_WAIT_SECS:-180}"
WAIT_POLL="${BLAZAR_VLLM_WAIT_POLL:-2}"
PID_FILE="${BLAZAR_VLLM_PID:-${ROOT}/logs/blazar-vllm.pid}"
LOG_FILE="${BLAZAR_VLLM_LOG:-${ROOT}/logs/blazar-vllm.log}"
VLLM_BIN="${BLAZAR_VLLM_BIN:-}"
VLLM_VENV="${BLAZAR_VLLM_VENV:-}"

usage() {
  cat <<EOF
Usage: $0 <status|start|ensure|stop|env|help>

  status  Show whether vLLM is listening / healthy on ${HOST}:${PORT}
  start   Start vLLM serve with ~8 GB compressed-tensors flags (background)
  ensure  Start if down; wait until /v1/models is healthy (or fail)
  stop    Stop the PID recorded in ${PID_FILE} (or fuser on port)
  env     Print Blazar env exports for opt-in / dash-wired action brain

Env overrides:
  BLAZAR_VLLM_MODEL / BLAZAR_VLLM_SERVED_MODEL / BLAZAR_VLLM_LARGER_MODEL
  BLAZAR_VLLM_PORT / BLAZAR_VLLM_HOST
  BLAZAR_VLLM_MAX_MODEL_LEN / BLAZAR_VLLM_GPU_MEM_UTIL / BLAZAR_VLLM_CPU_OFFLOAD_GB
  BLAZAR_VLLM_QUANTIZATION / BLAZAR_VLLM_DTYPE / BLAZAR_VLLM_ENFORCE_EAGER
  BLAZAR_VLLM_LIMIT_MM / BLAZAR_VLLM_WAIT_SECS / BLAZAR_VLLM_WAIT_POLL
  BLAZAR_VLLM_BIN / BLAZAR_VLLM_VENV / BLAZAR_VLLM_PID / BLAZAR_VLLM_LOG

Rails: never installs CUDA/vLLM packages; never sets Cursor bridge;
bare local_agent action default remains Ollama (BLAZAR_LLM unset).
EOF
}

resolve_vllm() {
  if [[ -n "${VLLM_BIN}" ]]; then
    echo "${VLLM_BIN}"
    return 0
  fi
  local venv_candidates=()
  if [[ -n "${VLLM_VENV}" ]]; then
    venv_candidates+=("${VLLM_VENV}")
  fi
  venv_candidates+=(
    "${HOME}/vllm/.venv"
    "${ROOT}/.venv-vllm"
    "${HOME}/.venv-vllm"
  )
  local venv
  for venv in "${venv_candidates[@]}"; do
    if [[ -x "${venv}/bin/vllm" ]]; then
      echo "${venv}/bin/vllm"
      return 0
    fi
  done
  if command -v vllm >/dev/null 2>&1; then
    command -v vllm
    return 0
  fi
  return 1
}

models_healthy() {
  if ! command -v curl >/dev/null 2>&1; then
    return 1
  fi
  local body
  body="$(curl -fsS --max-time 3 "http://${HOST}:${PORT}/v1/models" 2>/dev/null || true)"
  [[ -n "${body}" ]] && [[ "${body}" == *"data"* || "${body}" == *"id"* || "${body}" == *"model"* ]]
}

port_listening() {
  if command -v ss >/dev/null 2>&1; then
    if ss -ltn 2>/dev/null | grep -qE ":${PORT}\\b"; then
      return 0
    fi
  fi
  models_healthy
}

cmd_status() {
  echo "hf_model:       ${HF_MODEL}"
  echo "served_model:   ${SERVED_MODEL}"
  echo "larger_vram:    ${LARGER_VRAM_MODEL} (override only; OOMs on ~8 GB)"
  echo "endpoint:       http://${HOST}:${PORT}/v1"
  echo "quantization:   ${QUANTIZATION}"
  echo "max_model_len:  ${MAX_MODEL_LEN}"
  echo "cpu_offload_gb: ${CPU_OFFLOAD_GB}"
  echo "pid_file:       ${PID_FILE}"
  if [[ -f "${PID_FILE}" ]]; then
    local pid
    pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      echo "pid:            ${pid} (alive)"
    else
      echo "pid:            ${pid:-?} (stale)"
    fi
  else
    echo "pid:            (none)"
  fi
  if models_healthy; then
    echo "listen:         UP + healthy on :${PORT}"
    curl -fsS --max-time 3 "http://${HOST}:${PORT}/v1/models" 2>/dev/null \
      | head -c 400 || true
    echo
    exit 0
  fi
  if port_listening; then
    echo "listen:         UP but /v1/models not ready yet"
    exit 1
  fi
  echo "listen:         DOWN"
  exit 1
}

cmd_start() {
  mkdir -p "$(dirname "${PID_FILE}")" "$(dirname "${LOG_FILE}")"
  if models_healthy; then
    echo "vLLM already healthy on ${HOST}:${PORT} (served ${SERVED_MODEL})"
    return 0
  fi
  if port_listening; then
    echo "port ${PORT} busy but /v1/models not healthy yet — waiting via ensure"
    return 0
  fi
  local bin
  if ! bin="$(resolve_vllm)"; then
    echo "vllm binary not found. Install on the GPU box (not CI), e.g.:" >&2
    echo "  mkdir -p ~/vllm && cd ~/vllm && uv venv --python 3.12 .venv" >&2
    echo "  source .venv/bin/activate && uv pip install vllm --torch-backend=auto" >&2
    echo "Or set BLAZAR_VLLM_BIN=/path/to/vllm or BLAZAR_VLLM_VENV=~/vllm/.venv" >&2
    return 2
  fi
  local eager_args=()
  if [[ "${ENFORCE_EAGER}" == "1" || "${ENFORCE_EAGER}" == "true" ]]; then
    eager_args+=(--enforce-eager)
  fi
  echo "starting: ${bin} serve ${HF_MODEL} as ${SERVED_MODEL}"
  echo "  quant=${QUANTIZATION} max-len=${MAX_MODEL_LEN} cpu-offload=${CPU_OFFLOAD_GB} util=${GPU_MEM_UTIL}"
  echo "log: ${LOG_FILE}"
  export PYTORCH_CUDA_ALLOC_CONF="${PYTORCH_CUDA_ALLOC_CONF:-expandable_segments:True}"
  # shellcheck disable=SC2086
  nohup "${bin}" serve "${HF_MODEL}" \
    --host "${HOST}" \
    --port "${PORT}" \
    --quantization "${QUANTIZATION}" \
    --dtype "${DTYPE}" \
    --max-model-len "${MAX_MODEL_LEN}" \
    --gpu-memory-utilization "${GPU_MEM_UTIL}" \
    --cpu-offload-gb "${CPU_OFFLOAD_GB}" \
    --limit-mm-per-prompt "${LIMIT_MM}" \
    --served-model-name "${SERVED_MODEL}" \
    "${eager_args[@]}" \
    >>"${LOG_FILE}" 2>&1 &
  echo $! >"${PID_FILE}"
  echo "pid $(cat "${PID_FILE}") — use: $0 ensure   (or wait for /v1/models)"
  echo "Then: BLAZAR_LLM=vllm OPENAI_BASE_URL=http://${HOST}:${PORT}/v1 \\"
  echo "  OPENAI_API_KEY=sk-local BLAZAR_MODEL=${SERVED_MODEL} ./ops/blazar-dash.sh"
  echo "Larger VRAM only: BLAZAR_VLLM_MODEL=${LARGER_VRAM_MODEL} (OOMs on ~8 GB laptop)"
  return 0
}

cmd_wait() {
  local deadline=$((SECONDS + WAIT_SECS))
  local elapsed=0
  echo "waiting up to ${WAIT_SECS}s for http://${HOST}:${PORT}/v1/models …"
  while (( SECONDS < deadline )); do
    if models_healthy; then
      echo "vLLM healthy after ${elapsed}s (served ${SERVED_MODEL})"
      return 0
    fi
    sleep "${WAIT_POLL}"
    elapsed=$((elapsed + WAIT_POLL))
  done
  echo "vLLM did not become healthy within ${WAIT_SECS}s on ${HOST}:${PORT}" >&2
  echo "  log: ${LOG_FILE}" >&2
  return 1
}

cmd_ensure() {
  if models_healthy; then
    echo "vLLM already healthy on ${HOST}:${PORT} (served ${SERVED_MODEL})"
    return 0
  fi
  if ! cmd_start; then
    return $?
  fi
  cmd_wait
}

cmd_stop() {
  local stopped=0
  if [[ -f "${PID_FILE}" ]]; then
    local pid
    pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
      sleep 1
      if kill -0 "${pid}" 2>/dev/null; then
        kill -9 "${pid}" 2>/dev/null || true
      fi
      stopped=1
      echo "stopped pid ${pid}"
    fi
    rm -f "${PID_FILE}"
  fi
  if command -v fuser >/dev/null 2>&1; then
    if fuser -k "${PORT}/tcp" >/dev/null 2>&1; then
      stopped=1
      echo "freed port ${PORT}"
    fi
  fi
  if [[ "${stopped}" -eq 0 ]]; then
    echo "nothing to stop (no pid / port free)"
  fi
}

cmd_env() {
  cat <<EOF
# N57/N58 — paste before local_agent, or let ./ops/blazar-dash.sh wire these
export BLAZAR_LLM=vllm
export OPENAI_BASE_URL=http://${HOST}:${PORT}/v1
export OPENAI_API_KEY=\${OPENAI_API_KEY:-sk-local}
export BLAZAR_MODEL=${SERVED_MODEL}
export BLAZAR_MODEL_FALLBACK=${HF_MODEL}
# optional: export BLAZAR_LLM_TIMEOUT=180
# opt-out dash autostart: export BLAZAR_DASH_VLLM=0
EOF
}

cmd="${1:-status}"
case "${cmd}" in
  help|-h|--help)
    usage
    exit 0
    ;;
  status)
    cmd_status
    ;;
  start)
    cmd_start
    ;;
  ensure|wait)
    cmd_ensure
    ;;
  stop)
    cmd_stop
    ;;
  env)
    cmd_env
    ;;
  *)
    echo "unknown command: ${cmd}" >&2
    usage >&2
    exit 2
    ;;
esac
