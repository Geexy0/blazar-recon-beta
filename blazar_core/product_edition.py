"""Product edition — compiled-in recon-beta cut.

This tree ships **Blazar Recon Beta**: Stage-1 recon only. The removed
offensive capabilities must not act even if leftover modules remain on disk.

The edition is **compiled in**, not read from the environment: there is no
runtime toggle, no ``BLAZAR_PRODUCT_EDITION`` override, no ``full`` mode. To
restore Stage 2 you must fork and change source — it cannot be flipped on a
shipped artifact. A gate that an env var can lift is a promise, not a boundary.
"""

from __future__ import annotations

from typing import Final

EDITION_RECON_BETA: Final[str] = "recon_beta"

# Single source of truth. Not overridable at runtime.
PRODUCT_EDITION: Final[str] = EDITION_RECON_BETA

# Explicit product removals for this edition (remit change — not a file filter).
REMOVED_CAPABILITIES: Final[tuple[str, ...]] = (
    "stage2_gated_exploitation",
    "confirm_all_walk",
    "blazar_attack_modules",
    "xss_callback",
    "standing_access",
    "lateral_movement",
    "sliver_c2",
    "cursor_bridge_mcp",
    "exploit_recipe_trees",
    "access_oracle_campaign",
)


def product_edition() -> str:
    """Active edition. Compiled in — always ``recon_beta`` on this tree."""
    return PRODUCT_EDITION


def is_recon_beta() -> bool:
    return True


def recon_beta_block_reason(feature: str) -> str:
    feat = (feature or "capability").strip() or "capability"
    return (
        f"Blazar Recon Beta: {feat} is out of product. "
        "This edition is Stage-1 recon only (no Stage 2 exploit walk, "
        "blazar-attack, standing access, lateral, C2, or XSS callback)."
    )


def refuse_removed_capability(feature: str) -> tuple[int, str, str]:
    """CLI/engine refuse shape: (code, stdout, stderr)."""
    return 2, "", recon_beta_block_reason(feature)
