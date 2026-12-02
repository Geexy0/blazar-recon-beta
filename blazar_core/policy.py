"""PolicyDecision, policy_decision, confirm waive, anon routing guard.

ALWAYS_BLOCK / EXPLOIT / waive: ``policy_rails``.
``policy_decision`` + pipeline/SCOPE: ``policy_gate``.
Anon routing helpers still on runtime until carved.
"""

from __future__ import annotations

from blazar_core.policy_rails import (
    ALWAYS_BLOCK_PATTERNS,
    AUTONOMOUS_ALLOW_BINARIES,
    EXPLOIT_TOOL_PATTERNS,
    STAGE2_AUTO_GATED_BINARIES,
    confirm_waive_applies,
    is_always_blocked,
    is_exploit_tool,
    is_shallow_stage1_content_discovery,
    is_stage2_auto_gated,
)
from blazar_core.policy_gate import (
    PolicyDecision,
    is_allowed_anonsurf_sudo,
    is_confirm_all_answer,
    is_gated_confirm_answer,
    is_scope_approval_answer,
    policy_decision,
)
from blazar_core import runtime as _rt

_ANON_IFACE_PREFIXES = _rt._ANON_IFACE_PREFIXES
_SENSITIVE_AUTH_GATED_PATH_TOKENS = _rt._SENSITIVE_AUTH_GATED_PATH_TOKENS
_anonsurf_signals = _rt._anonsurf_signals
_anonsurf_status_output = _rt._anonsurf_status_output
_step_is_confirm_gated = _rt._step_is_confirm_gated
anon_mode_from_env = _rt.anon_mode_from_env
build_ftp_anon_check = _rt.build_ftp_anon_check
detect_anon_signals = _rt.detect_anon_signals
ensure_anon_routing = _rt.ensure_anon_routing
evaluate_anon_guard = _rt.evaluate_anon_guard
gated_tools_already_run = _rt.gated_tools_already_run
mode_blocks_gated = _rt.mode_blocks_gated
next_exploit_gated_command = _rt.next_exploit_gated_command
next_validation_gated_command = _rt.next_validation_gated_command
path_is_sensitive_auth_gated = _rt.path_is_sensitive_auth_gated
playbook_is_auto_gated = _rt.playbook_is_auto_gated
require_anon_env_enabled = _rt.require_anon_env_enabled
resolve_repeated_policy_block = _rt.resolve_repeated_policy_block
suggest_gated_followups = _rt.suggest_gated_followups
validate_or_rewrite_gated_command = _rt.validate_or_rewrite_gated_command

__all__ = [
    "ALWAYS_BLOCK_PATTERNS",
    "AUTONOMOUS_ALLOW_BINARIES",
    "EXPLOIT_TOOL_PATTERNS",
    "PolicyDecision",
    "STAGE2_AUTO_GATED_BINARIES",
    "_ANON_IFACE_PREFIXES",
    "_SENSITIVE_AUTH_GATED_PATH_TOKENS",
    "_anonsurf_signals",
    "_anonsurf_status_output",
    "_step_is_confirm_gated",
    "anon_mode_from_env",
    "build_ftp_anon_check",
    "confirm_waive_applies",
    "detect_anon_signals",
    "ensure_anon_routing",
    "evaluate_anon_guard",
    "gated_tools_already_run",
    "is_allowed_anonsurf_sudo",
    "is_always_blocked",
    "is_confirm_all_answer",
    "is_exploit_tool",
    "is_gated_confirm_answer",
    "is_scope_approval_answer",
    "is_shallow_stage1_content_discovery",
    "is_stage2_auto_gated",
    "mode_blocks_gated",
    "next_exploit_gated_command",
    "next_validation_gated_command",
    "path_is_sensitive_auth_gated",
    "playbook_is_auto_gated",
    "policy_decision",
    "require_anon_env_enabled",
    "resolve_repeated_policy_block",
    "suggest_gated_followups",
    "validate_or_rewrite_gated_command",
]
