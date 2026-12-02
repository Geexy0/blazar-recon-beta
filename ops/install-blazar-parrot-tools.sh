#!/usr/bin/env bash
# Install / status for Blazar N29/N42/N43 Parrot extra-tools pack (fail-open).
#
# Usage:
#   ./ops/install-blazar-parrot-tools.sh status
#   ./ops/install-blazar-parrot-tools.sh dry-run
#   ./ops/install-blazar-parrot-tools.sh install
#
# Tries apt, then Go (ProjectDiscovery / dalfox / gau / waybackurls), then
# pipx, then release binaries into ~/.local/bin. Missing packages are
# reported; agent skips recipes when tool_binary_available is false.
#
# N42: gau / waybackurls / waymore (historical URLs); metabigor (ASN→CIDR).
# N43: censys CLI (opt-in BLAZAR_CENSYS_API_ID/SECRET; curl API twin fallback);
#      GHDB-lite is Google-free local path recipes (no Google bot / no extra bin).
# Never weakens ALWAYS_BLOCK / never defaults Cursor bridge.
# Burp Suite is not installed — OWASP ZAP is Blazar automated web assess.

set -euo pipefail

DEST="${BLAZAR_TOOLS_DEST:-${HOME}/.local/bin}"
GOBIN="${GOBIN:-${DEST}}"
export GOBIN

# name|apt_pkgs|go_module|pipx_pkg|notes
TOOLS=(
  "amass|amass|github.com/owasp-amass/amass/v4/...||"
  "subfinder|subfinder|github.com/projectdiscovery/subfinder/v2/cmd/subfinder||"
  "httpx|httpx|github.com/projectdiscovery/httpx/cmd/httpx||"
  "nuclei|nuclei|github.com/projectdiscovery/nuclei/v3/cmd/nuclei||"
  "masscan|masscan|||apt"
  "ffuf|ffuf|github.com/ffuf/ffuf/v2@latest||"
  "john|john|||apt"
  "hashcat|hashcat|||apt"
  "dalfox|dalfox|github.com/hahwul/dalfox/v2@latest||"
  "arjun|arjun||arjun|pipx"
  "shodan|python3-shodan||shodan|pipx; needs BLAZAR_SHODAN_API_KEY"
  "censys|python3-censys||censys|pipx; N43 needs BLAZAR_CENSYS_API_ID+SECRET"
  "netexec|netexec||netexec|pipx (prefer over crackmapexec)"
  "chisel|chisel|||release-or-apt"
  "ligolo-proxy|ligolo-ng|||release ligolo-ng proxy/agent"
  "bloodhound-python|bloodhound||bloodhound|pipx collector; GUI optional"
  "gau|gau|github.com/lc/gau/v2/cmd/gau@latest||N42 historical URLs"
  "waybackurls|waybackurls|github.com/tomnomnom/waybackurls@latest||N42 historical URLs"
  "waymore|waymore||waymore|pipx; N42 historical URLs fallback"
  "metabigor|metabigor|github.com/j3ssie/metabigor@latest||N42 ASN→CIDR"
)

usage() {
  cat <<EOF
Usage: $0 <status|dry-run|install>

  status    Report which N29 binaries are on PATH (no writes)
  dry-run   Print planned apt/go/pipx/binary steps (no writes)
  install   Best-effort install into ${DEST} + apt when available (fail-open)

Env: BLAZAR_TOOLS_DEST (default $HOME/.local/bin), GOBIN,
     BLAZAR_SHODAN_API_KEY, BLAZAR_CENSYS_API_ID, BLAZAR_CENSYS_API_SECRET
EOF
}

have() { command -v "$1" >/dev/null 2>&1; }

tool_name() { echo "$1" | cut -d'|' -f1; }
tool_apt() { echo "$1" | cut -d'|' -f2; }
tool_go() { echo "$1" | cut -d'|' -f3; }
tool_pipx() { echo "$1" | cut -d'|' -f4; }

cmd_status() {
  echo "blazar_tools_dest=${DEST}"
  echo "blazar_tools_path_note=ensure ${DEST} is on PATH"
  local row name
  for row in "${TOOLS[@]}"; do
    name="$(tool_name "$row")"
    if have "$name"; then
      echo "blazar_tool_${name}=present path=$(command -v "$name")"
    else
      # aliases
      case "$name" in
        ligolo-proxy)
          if have ligolo-ng; then
            echo "blazar_tool_${name}=present path=$(command -v ligolo-ng) alias=ligolo-ng"
            continue
          fi
          ;;
        bloodhound-python)
          if have bloodhound; then
            echo "blazar_tool_${name}=present path=$(command -v bloodhound) alias=bloodhound"
            continue
          fi
          ;;
      esac
      echo "blazar_tool_${name}=missing"
    fi
  done
  if [[ -n "${BLAZAR_SHODAN_API_KEY:-}" || -n "${SHODAN_API_KEY:-}" ]]; then
    echo "blazar_shodan_api_key=set"
  else
    echo "blazar_shodan_api_key=unset (export BLAZAR_SHODAN_API_KEY for shodan recipes)"
  fi
  if [[ -n "${BLAZAR_CENSYS_API_ID:-}${CENSYS_API_ID:-}" && -n "${BLAZAR_CENSYS_API_SECRET:-}${BLAZAR_CENSYS_SECRET:-}${CENSYS_API_SECRET:-}" ]]; then
    echo "blazar_censys_api=set"
  else
    echo "blazar_censys_api=unset (export BLAZAR_CENSYS_API_ID + BLAZAR_CENSYS_API_SECRET for N43 censys recipes)"
  fi
  echo "note=Burp Suite not in pack — OWASP ZAP stays Blazar automated web assess"
  echo "note=N42 gau/waybackurls/waymore=CONFIRM historical URLs; metabigor/amass intel=CONFIRM ASN→CIDR (add_scope before nmap)"
  echo "note=N43 censys=CONFIRM opt-in twin (ports/certs≠Access); GHDB-lite=Google-free in-SCOPE path recipes (no Google bot)"
}

plan_line() { echo "plan: $*"; }

cmd_dry_run() {
  plan_line "mkdir -p ${DEST}"
  if have apt-get; then
    plan_line "apt-get update (when sudo/root available)"
  else
    plan_line "skip apt (apt-get not found)"
  fi
  local row name aptpkg gomod pippkg
  for row in "${TOOLS[@]}"; do
    name="$(tool_name "$row")"
    aptpkg="$(tool_apt "$row")"
    gomod="$(tool_go "$row")"
    pippkg="$(tool_pipx "$row")"
    if have "$name"; then
      plan_line "skip ${name} (already on PATH)"
      continue
    fi
    if [[ -n "$aptpkg" ]]; then
      plan_line "try apt install ${aptpkg}"
    fi
    if [[ -n "$gomod" ]]; then
      plan_line "try go install ${gomod}"
    fi
    if [[ -n "$pippkg" ]]; then
      plan_line "try pipx install ${pippkg}"
    fi
    case "$name" in
      chisel)
        plan_line "fallback: download chisel release → ${DEST}/chisel"
        ;;
      ligolo-proxy)
        plan_line "fallback: download ligolo-ng proxy/agent → ${DEST}/"
        ;;
    esac
  done
  plan_line "fail-open: missing tools reported; Blazar skips recipes when binary absent"
}

apt_install() {
  local pkg="$1"
  if ! have apt-get; then
    return 1
  fi
  if [[ "$(id -u)" -eq 0 ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y "$pkg" >/dev/null 2>&1 || return 1
  elif have sudo; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "$pkg" >/dev/null 2>&1 || return 1
  else
    return 1
  fi
  return 0
}

go_install() {
  local mod="$1"
  have go || return 1
  mkdir -p "${DEST}"
  GOBIN="${DEST}" go install "${mod}" >/dev/null 2>&1 || return 1
  return 0
}

pipx_install() {
  local pkg="$1"
  if ! have pipx; then
    if have pip3; then
      pip3 install --user pipx >/dev/null 2>&1 || true
      have pipx || return 1
    else
      return 1
    fi
  fi
  pipx install "$pkg" >/dev/null 2>&1 || pipx upgrade "$pkg" >/dev/null 2>&1 || return 1
  return 0
}

install_chisel_release() {
  have curl || return 1
  mkdir -p "${DEST}"
  local arch url tmp
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) echo "note: chisel release skip unsupported arch ${arch}"; return 1 ;;
  esac
  # Best-effort latest-ish pinned pattern - fail-open.
  url="https://github.com/jpillora/chisel/releases/download/v1.9.1/chisel_${arch}.gz"
  tmp="$(mktemp)"
  if curl -fsSL "$url" -o "${tmp}.gz" 2>/dev/null; then
    gunzip -c "${tmp}.gz" >"${DEST}/chisel" 2>/dev/null || return 1
    chmod 0755 "${DEST}/chisel"
    rm -f "${tmp}.gz"
    echo "installed ${DEST}/chisel (release)"
    return 0
  fi
  rm -f "${tmp}.gz"
  return 1
}

install_ligolo_release() {
  have curl || return 1
  mkdir -p "${DEST}"
  local arch
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) echo "note: ligolo release skip unsupported arch ${arch}"; return 1 ;;
  esac
  local ver="0.6.2"
  local base="https://github.com/nicocha30/ligolo-ng/releases/download/v${ver}"
  local proxy_url="${base}/ligolo-ng_proxy_${ver}_linux_${arch}.tar.gz"
  local agent_url="${base}/ligolo-ng_agent_${ver}_linux_${arch}.tar.gz"
  local tmpdir
  tmpdir="$(mktemp -d)"
  if curl -fsSL "$proxy_url" -o "${tmpdir}/proxy.tgz" 2>/dev/null; then
    tar -xzf "${tmpdir}/proxy.tgz" -C "${tmpdir}" 2>/dev/null || true
    if [[ -f "${tmpdir}/proxy" ]]; then
      mv -f "${tmpdir}/proxy" "${DEST}/ligolo-proxy"
      chmod 0755 "${DEST}/ligolo-proxy"
      echo "installed ${DEST}/ligolo-proxy (release)"
    fi
  fi
  if curl -fsSL "$agent_url" -o "${tmpdir}/agent.tgz" 2>/dev/null; then
    tar -xzf "${tmpdir}/agent.tgz" -C "${tmpdir}" 2>/dev/null || true
    if [[ -f "${tmpdir}/agent" ]]; then
      mv -f "${tmpdir}/agent" "${DEST}/ligolo-agent"
      chmod 0755 "${DEST}/ligolo-agent"
      echo "installed ${DEST}/ligolo-agent (release)"
    fi
  fi
  rm -rf "${tmpdir}"
  have ligolo-proxy || [[ -x "${DEST}/ligolo-proxy" ]]
}

cmd_install() {
  mkdir -p "${DEST}"
  echo "blazar_tools_dest=${DEST}"
  if have apt-get && { [[ "$(id -u)" -eq 0 ]] || have sudo; }; then
    if [[ "$(id -u)" -eq 0 ]]; then
      DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
    else
      sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
    fi
  fi

  local row name aptpkg gomod pippkg ok
  for row in "${TOOLS[@]}"; do
    name="$(tool_name "$row")"
    aptpkg="$(tool_apt "$row")"
    gomod="$(tool_go "$row")"
    pippkg="$(tool_pipx "$row")"
    ok=0
    if have "$name"; then
      echo "present ${name} -> $(command -v "$name")"
      continue
    fi
    if [[ -n "$aptpkg" ]] && apt_install "$aptpkg"; then
      if have "$name"; then
        echo "installed ${name} via apt (${aptpkg})"
        ok=1
      fi
    fi
    if [[ "$ok" -eq 0 && -n "$gomod" ]] && go_install "$gomod"; then
      if [[ -x "${DEST}/${name}" ]] || have "$name"; then
        echo "installed ${name} via go"
        ok=1
      fi
    fi
    if [[ "$ok" -eq 0 && -n "$pippkg" ]] && pipx_install "$pippkg"; then
      if have "$name" || have "$pippkg"; then
        echo "installed ${name} via pipx (${pippkg})"
        ok=1
      fi
    fi
    if [[ "$ok" -eq 0 && "$name" == "chisel" ]]; then
      install_chisel_release && ok=1 || true
    fi
    if [[ "$ok" -eq 0 && "$name" == "ligolo-proxy" ]]; then
      install_ligolo_release && ok=1 || true
    fi
    if [[ "$ok" -eq 0 ]]; then
      echo "missing ${name} (fail-open - Blazar will skip recipes)"
    fi
  done

  if ! have shodan && [[ -n "${BLAZAR_SHODAN_API_KEY:-}" ]]; then
    echo "note: shodan CLI missing but BLAZAR_SHODAN_API_KEY set - install pipx shodan then: shodan init "$BLAZAR_SHODAN_API_KEY""
  fi
  if ! echo ":${PATH}:" | grep -q ":${DEST}:"; then
    echo "note: ensure ${DEST} is on PATH (export PATH=\"${DEST}:$PATH\")"
  fi
  echo "done=fail-open N29 parrot tools install finished"
}

main() {
  local verb="${1:-}"
  case "$verb" in
    status) cmd_status ;;
    dry-run|dryrun) cmd_dry_run ;;
    install) cmd_install ;;
    -h|--help|help|"") usage; [[ -n "$verb" ]] || exit 2; exit 0 ;;
    *) echo "unknown verb: ${verb}" >&2; usage; exit 2 ;;
  esac
}

main "$@"
