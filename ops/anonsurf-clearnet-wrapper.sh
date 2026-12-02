#!/bin/bash
# BLAZAR_ANONSURF_CLEARNET_WRAPPER=1
# Parrot AnonSurf wrapper: re-apply clearnet gid OWNER bypass so
# `sg clearnet` / BLAZAR_CLEARNET_GID=1 can reach Tor-hostile hosts
# (e.g. Gruyere) without `anonsurf stop`.
#
# Prefer install via:
#   sudo ./ops/install-anonsurf-clearnet-wrapper.sh install
# Manual (fragile): copy this file to /usr/local/bin/anonsurf after ensuring
# /usr/bin/anonsurf.orig exists.
#
# Verbs:
#   clearnet-bypass | blazar-restart  — re-apply iptables OWNER bypass only
#   restart                           — real anonsurf restart via .orig, then
#                                       re-apply clearnet bypass on success
#   start | change                    — call real anonsurf, then apply bypass
#   *                                 — pass through to real anonsurf

set -euo pipefail

MARKER="BLAZAR_ANONSURF_CLEARNET_WRAPPER=1"

resolve_real_anonsurf() {
    if [[ -n "${BLAZAR_ANONSURF_REAL:-}" && -x "${BLAZAR_ANONSURF_REAL}" ]]; then
        printf '%s\n' "${BLAZAR_ANONSURF_REAL}"
        return 0
    fi
    for candidate in /usr/bin/anonsurf.orig /usr/sbin/anonsurf.orig; do
        if [[ -x "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    # Fallback: system anonsurf when this wrapper is shadowed via PATH
    # (/usr/local/bin before /usr/bin) and .orig was never created.
    if [[ -x /usr/bin/anonsurf ]]; then
        if ! grep -q "$MARKER" /usr/bin/anonsurf 2>/dev/null; then
            printf '%s\n' /usr/bin/anonsurf
            return 0
        fi
    fi
    return 1
}

apply_clearnet_bypass() {
    iptables -t nat -I OUTPUT 1 -m owner --gid-owner clearnet -j RETURN 2>/dev/null || true
    iptables -I OUTPUT 1 -m owner --gid-owner clearnet -j ACCEPT 2>/dev/null || true
    echo -e "\e[32m[+]\e[0m Clearnet bypass rules applied for group 'clearnet'."
}

cmd="${1:-}"

# Bypass-only verbs (do not recycle Tor). Prefer these for OWNER-rule refresh.
if [[ "$cmd" == "clearnet-bypass" || "$cmd" == "blazar-restart" ]]; then
    apply_clearnet_bypass
    exit 0
fi

REAL_ANONSURF="$(resolve_real_anonsurf)" || {
    echo "anonsurf real binary not found (expected /usr/bin/anonsurf.orig)." >&2
    echo "Run: sudo ./ops/install-anonsurf-clearnet-wrapper.sh install" >&2
    exit 127
}

# ``restart`` is a real Tor recycle (pass through to .orig), then re-apply
# clearnet bypass — never silently remap restart to bypass-only.
if [[ "$cmd" == "restart" ]]; then
    echo -e "\e[33m[!]\e[0m anonsurf restart → real Tor recycle via ${REAL_ANONSURF}; then clearnet bypass."
    echo -e "\e[33m[!]\e[0m For bypass-only (no Tor kill): sudo anonsurf clearnet-bypass | blazar-restart"
fi

"$REAL_ANONSURF" "$@"
EXIT_CODE=$?

if [[ "$cmd" == "start" || "$cmd" == "change" || "$cmd" == "restart" ]]; then
    if [[ $EXIT_CODE -eq 0 ]]; then
        apply_clearnet_bypass
    fi
fi

exit $EXIT_CODE
