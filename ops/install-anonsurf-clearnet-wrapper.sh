#!/usr/bin/env bash
# Safe install / uninstall / status for Blazar's AnonSurf clearnet wrapper.
#
# Usage:
#   ./ops/install-anonsurf-clearnet-wrapper.sh status
#   ./ops/install-anonsurf-clearnet-wrapper.sh dry-run
#   sudo ./ops/install-anonsurf-clearnet-wrapper.sh install
#   sudo ./ops/install-anonsurf-clearnet-wrapper.sh uninstall
#
# Does not weaken ALWAYS_BLOCK / never adds raw iptables recipes to Blazar.
# Never claims IDS evasion — only installs the Parrot clearnet-gid bypass helper.

set -euo pipefail

MARKER="BLAZAR_ANONSURF_CLEARNET_WRAPPER=1"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WRAPPER_SRC="${SCRIPT_DIR}/anonsurf-clearnet-wrapper.sh"
DEST="${BLAZAR_ANONSURF_DEST:-/usr/local/bin/anonsurf}"
ORIG="${BLAZAR_ANONSURF_ORIG:-/usr/bin/anonsurf.orig}"
SYSTEM_ANONSURF="${BLAZAR_ANONSURF_SYSTEM:-/usr/bin/anonsurf}"

usage() {
    cat <<EOF
Usage: $0 <status|dry-run|install|uninstall>

  status    Report wrapper / .orig / clearnet group (no root)
  dry-run   Print planned install steps (no writes)
  install   Install wrapper to ${DEST} (needs root); preserves ${ORIG}
  uninstall Remove Blazar wrapper from ${DEST} only (needs root)

Env overrides: BLAZAR_ANONSURF_DEST, BLAZAR_ANONSURF_ORIG, BLAZAR_ANONSURF_SYSTEM
EOF
}

is_blazar_wrapper() {
    local path="$1"
    [[ -f "$path" ]] && grep -q "$MARKER" "$path" 2>/dev/null
}

have_clearnet_group() {
    getent group clearnet >/dev/null 2>&1
}

cmd_status() {
    local wrapper_installed=0 orig_present=0 system_present=0 clearnet=0
    if is_blazar_wrapper "$DEST"; then
        wrapper_installed=1
    fi
    if [[ -x "$ORIG" ]]; then
        orig_present=1
    fi
    if [[ -x "$SYSTEM_ANONSURF" ]]; then
        system_present=1
    fi
    if have_clearnet_group; then
        clearnet=1
    fi
    echo "blazar_anonsurf_wrapper_installed=${wrapper_installed}"
    echo "blazar_anonsurf_wrapper_path=${DEST}"
    echo "anonsurf_orig_present=${orig_present}"
    echo "anonsurf_orig_path=${ORIG}"
    echo "system_anonsurf_present=${system_present}"
    echo "system_anonsurf_path=${SYSTEM_ANONSURF}"
    echo "clearnet_group_present=${clearnet}"
    if [[ "$wrapper_installed" -eq 1 ]]; then
        echo "note=Blazar clearnet wrapper active at ${DEST}"
    elif [[ "$system_present" -eq 1 ]]; then
        echo "note=Parrot anonsurf present; run install for clearnet-bypass verb"
    else
        echo "note=anonsurf not detected (Parrot AnonSurf package optional)"
    fi
}

plan_install() {
    if [[ ! -f "$WRAPPER_SRC" ]]; then
        echo "error: missing wrapper source: $WRAPPER_SRC" >&2
        return 1
    fi
    echo "plan: source=${WRAPPER_SRC}"
    echo "plan: dest=${DEST}"
    echo "plan: orig=${ORIG}"
    if [[ -x "$ORIG" ]]; then
        echo "plan: keep existing ${ORIG}"
    elif [[ -x "$SYSTEM_ANONSURF" ]] && ! is_blazar_wrapper "$SYSTEM_ANONSURF"; then
        echo "plan: copy ${SYSTEM_ANONSURF} -> ${ORIG}"
    elif is_blazar_wrapper "$SYSTEM_ANONSURF"; then
        echo "plan: warn system anonsurf already looks like Blazar wrapper; leave ${ORIG} as-is"
    else
        echo "plan: warn no system anonsurf found; install wrapper anyway (passthrough needs ${ORIG})"
    fi
    if is_blazar_wrapper "$DEST"; then
        echo "plan: refresh wrapper at ${DEST}"
    else
        echo "plan: install wrapper at ${DEST}"
    fi
    echo "plan: chmod 0755 ${DEST}"
}

cmd_install() {
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "install requires root (sudo). Tip: $0 dry-run" >&2
        return 1
    fi
    if [[ ! -f "$WRAPPER_SRC" ]]; then
        echo "error: missing wrapper source: $WRAPPER_SRC" >&2
        return 1
    fi
    if [[ ! -x "$ORIG" ]]; then
        if [[ -x "$SYSTEM_ANONSURF" ]] && ! is_blazar_wrapper "$SYSTEM_ANONSURF"; then
            cp -a "$SYSTEM_ANONSURF" "$ORIG"
            echo "saved ${SYSTEM_ANONSURF} -> ${ORIG}"
        else
            echo "warning: ${ORIG} missing; start/change passthrough will fail until Parrot anonsurf is installed" >&2
        fi
    fi
    install -m 0755 "$WRAPPER_SRC" "$DEST"
    echo "installed Blazar anonsurf clearnet wrapper -> ${DEST}"
    echo "verbs: clearnet-bypass|blazar-restart (bypass only); restart = real Tor recycle + re-apply; start/change pass through + re-apply"
}

cmd_uninstall() {
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "uninstall requires root (sudo)" >&2
        return 1
    fi
    if [[ ! -e "$DEST" ]]; then
        echo "nothing to uninstall (${DEST} absent)"
        return 0
    fi
    if ! is_blazar_wrapper "$DEST"; then
        echo "refusing to remove ${DEST}: not a Blazar clearnet wrapper" >&2
        return 1
    fi
    rm -f "$DEST"
    echo "removed ${DEST} (left ${ORIG} intact)"
}

main() {
    local verb="${1:-}"
    case "$verb" in
        status) cmd_status ;;
        dry-run) plan_install ;;
        install) cmd_install ;;
        uninstall) cmd_uninstall ;;
        -h|--help|help|"") usage; [[ -n "$verb" ]] || return 2; return 0 ;;
        *) echo "unknown verb: $verb" >&2; usage; return 2 ;;
    esac
}

main "$@"
