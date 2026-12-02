"""Helpers for product-remit milestone assertions in N-suite tests.

The mdc high-water mark used to be a single ``N1–Nn done`` phrase. The real
rules now carry widened, possibly disjoint spans — ``N1–N51 done``,
``N53–N59 done``, ``N61–N79 done`` — so the parser reads arbitrary ranges.
"""

from __future__ import annotations

import re

# `N<start>–N<end> done` / `N<start>-N<end> done`. The trailing `\s+done` is
# load-bearing: prose spans such as `N16–N21 recipes` or `N42–N46 toolkit rails`
# are not completion marks. Bold wrapping (`**N61–N79 done**`) is unaffected.
_RANGE_RE = re.compile(r"N(\d+)\s*[–—-]\s*N(\d+)\s+done")


def mdc_marks_milestone_done(mdc: str, milestone: int) -> bool:
    """True if ``mdc`` marks ``milestone`` done.

    Semantics are **interval membership**, not "anything below the largest end
    mark seen":

    * a literal ``N<n> done`` anywhere in the text marks ``n`` done; or
    * ``n`` lies inside some ``N<start>–N<end> done`` range (``start <= n <= end``).

    Every range in the text is considered, so disjoint spans each count. A
    milestone that falls in a *gap* between disjoint ranges is therefore not
    implied done — with ``N1–N51 done`` and ``N53–N59 done``, ``N52`` needs its
    own literal mark (it currently reads ``N52 reverted``, i.e. not done).

    The legacy single-span shape ``N1–Nn`` behaves exactly as before: since
    ``start == 1 <= n``, any ``end >= n`` implies done. A reversed range
    (``start > end``) is ignored rather than guessed at.

    ``milestone`` may be an int or a digit string (``"79"``).
    """
    text = mdc or ""
    n = int(milestone)
    if f"N{n} done" in text:
        return True
    for match in _RANGE_RE.finditer(text):
        start, end = int(match.group(1)), int(match.group(2))
        if start <= n <= end:
            return True
    return False
