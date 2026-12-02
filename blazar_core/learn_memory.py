"""Promoted behavioral lessons from memory.jsonl for live Ollama prompts.

Closed-loop N14: curated ``memory.jsonl`` lesson rows (manual promote only)
may be injected into the public ``local_agent`` Ollama prompt as
``known_lessons`` — capped, redacted, fail-open. Lessons are **behavioral
hints**, never ``access_proof``.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from blazar_core.runtime import MEMORY_PATH, redact_secrets

log = logging.getLogger(__name__)

DEFAULT_LESSON_CAP_CHARS = 4000


def _is_lesson_row(row: dict[str, Any]) -> bool:
    """True for promoted lesson rows; skip route_card / non-lesson kinds."""
    kind = str(row.get("kind") or "").strip().lower()
    if kind in {"route_card", "route", "access_proof", "finding"}:
        return False
    lesson = row.get("lesson")
    if lesson is None:
        return False
    text = str(lesson).strip()
    return bool(text)


def load_promoted_lessons(
    path: Path | None = None,
    *,
    cap_chars: int = DEFAULT_LESSON_CAP_CHARS,
) -> str:
    """Return redacted promoted-lesson text for prompt injection (fail-open).

    Reads ``memory.jsonl`` lesson rows only. Caps total characters (~4k default).
    Missing/corrupt file → empty string (never raises into the agent loop).
    """
    target = Path(path) if path is not None else MEMORY_PATH
    try:
        if not target.exists():
            return ""
        chunks: list[str] = []
        used = 0
        budget = max(0, int(cap_chars))
        if budget == 0:
            return ""
        for line in target.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict) or not _is_lesson_row(row):
                continue
            cleaned = " ".join(redact_secrets(str(row.get("lesson") or "")).split())
            if not cleaned:
                continue
            # Prefer newest lessons last in file; keep walking and trim from front.
            marker = f"- {cleaned}"
            chunks.append(marker)
            used += len(marker) + 1
        if not chunks:
            return ""
        blob = "\n".join(chunks)
        if len(blob) <= budget:
            return blob
        # Keep the tail (most recently promoted) within budget.
        return blob[-budget:].lstrip("\n")
    except Exception as exc:  # noqa: BLE001 — fail-open
        log.debug("load_promoted_lessons failed (fail-open): %s", exc)
        return ""


def count_memory_lessons(path: Path | None = None) -> int:
    """Count lesson rows in memory.jsonl (fail-open → 0)."""
    target = Path(path) if path is not None else MEMORY_PATH
    try:
        if not target.exists():
            return 0
        n = 0
        for line in target.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict) and _is_lesson_row(row):
                n += 1
        return n
    except Exception:  # noqa: BLE001
        return 0
