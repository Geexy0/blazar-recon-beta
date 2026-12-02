#!/usr/bin/env bash
# Install Blazar CLI shims onto PATH (default: ~/.local/bin — no root).
#
# Usage:
#   ./ops/install-blazar-cli.sh status
#   ./ops/install-blazar-cli.sh dry-run
#   ./ops/install-blazar-cli.sh install
#   ./ops/install-blazar-cli.sh uninstall
#
# Env: BLAZAR_CLI_DEST (default $HOME/.local/bin)
# Does not weaken ALWAYS_BLOCK / never defaults Cursor bridge.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DEST="${BLAZAR_CLI_DEST:-${HOME}/.local/bin}"
SHIMS=(blazar-attack)

usage() {
    cat <<EOF
Usage: $0 <status|dry-run|install|uninstall>

  status    Report shim paths (no writes)
  dry-run   Print planned install steps (no writes)
  install   Symlink scripts/blazar-attack → ${DEST}/ (no root)
  uninstall Remove Blazar-managed shims from ${DEST}/ only

Env: BLAZAR_CLI_DEST (default: \$HOME/.local/bin)
EOF
}

is_blazar_shim() {
    local path="$1"
    [[ -L "$path" ]] || return 1
    local target
    target="$(readlink -f "$path" 2>/dev/null || readlink "$path")"
    [[ "$target" == "${ROOT}/scripts/"* ]]
}

cmd_status() {
    echo "blazar_cli_dest=${DEST}"
    echo "blazar_cli_root=${ROOT}"
    local name path
    for name in "${SHIMS[@]}"; do
        path="${DEST}/${name}"
        if [[ -L "$path" ]] && is_blazar_shim "$path"; then
            echo "blazar_cli_${name}=installed path=${path} -> $(readlink "$path")"
        elif [[ -e "$path" ]]; then
            echo "blazar_cli_${name}=foreign path=${path}"
        else
            echo "blazar_cli_${name}=missing"
        fi
    done
}

cmd_dry_run() {
    echo "Would mkdir -p ${DEST}"
    local name
    for name in "${SHIMS[@]}"; do
        echo "Would ln -sfn ${ROOT}/scripts/${name} ${DEST}/${name}"
    done
}

cmd_install() {
    mkdir -p "${DEST}"
    local name src
    for name in "${SHIMS[@]}"; do
        src="${ROOT}/scripts/${name}"
        if [[ ! -f "$src" ]]; then
            echo "error: missing ${src}" >&2
            exit 1
        fi
        chmod +x "$src"
        ln -sfn "$src" "${DEST}/${name}"
        echo "installed ${DEST}/${name} -> ${src}"
    done
    if ! command -v blazar-attack >/dev/null 2>&1; then
        echo "note: ensure ${DEST} is on PATH (e.g. export PATH=\"${DEST}:\$PATH\")"
    fi
}

cmd_uninstall() {
    local name path
    for name in "${SHIMS[@]}"; do
        path="${DEST}/${name}"
        if is_blazar_shim "$path"; then
            rm -f "$path"
            echo "removed ${path}"
        elif [[ -e "$path" ]]; then
            echo "skip foreign ${path}" >&2
        else
            echo "missing ${path}"
        fi
    done
}

main() {
    local verb="${1:-}"
    case "$verb" in
        status) cmd_status ;;
        dry-run|dryrun) cmd_dry_run ;;
        install) cmd_install ;;
        uninstall) cmd_uninstall ;;
        -h|--help|help|"") usage; [[ -n "$verb" ]] || exit 2; exit 0 ;;
        *) echo "unknown verb: ${verb}" >&2; usage; exit 2 ;;
    esac
}

main "$@"
