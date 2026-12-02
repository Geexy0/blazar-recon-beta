"""Unit tests for ``remit_test_util.mdc_marks_milestone_done``.

The N-suite asserts that ``.cursor/rules/product-remit.mdc`` marks a milestone
done. The mark is not a fixed shape: it grew from a single ``N1–Nn done``
high-water phrase into several widened, disjoint spans. These tests pin the
parser's semantics so a milestone buried in a span (e.g. N79 inside
``N61–N79 done``) can never silently read as not done again.

Deliberate semantic choice: membership in an interval, not "everything at or
below the largest end mark". A milestone in a *gap* between disjoint spans is
therefore not implied done — see ``TestGapSemantics``.
"""

from __future__ import annotations

import unittest

from remit_test_util import mdc_marks_milestone_done


class TestLegacySingleSpan(unittest.TestCase):
    def test_legacy_n1_to_n51_span(self) -> None:
        mdc = "**N1–N51 done**; **N52 reverted**; **N53–N59 done**"
        self.assertTrue(mdc_marks_milestone_done(mdc, 10))
        self.assertTrue(mdc_marks_milestone_done(mdc, 51))
        self.assertFalse(mdc_marks_milestone_done(mdc, 52))

    def test_bare_legacy_phrase_alone(self) -> None:
        mdc = "High-water: N1–N51 done."
        self.assertTrue(mdc_marks_milestone_done(mdc, 1))
        self.assertTrue(mdc_marks_milestone_done(mdc, 51))
        self.assertFalse(mdc_marks_milestone_done(mdc, 52))


class TestWidenedSpan(unittest.TestCase):
    def test_n61_to_n79_span(self) -> None:
        mdc = "**N61–N79 done** (DefaultCreds; PATT; KEV)"
        self.assertTrue(mdc_marks_milestone_done(mdc, 61))
        self.assertTrue(mdc_marks_milestone_done(mdc, 70))
        self.assertTrue(mdc_marks_milestone_done(mdc, 79))
        self.assertFalse(mdc_marks_milestone_done(mdc, 60))
        self.assertFalse(mdc_marks_milestone_done(mdc, 80))

    def test_hyphen_form_is_equivalent_to_en_dash(self) -> None:
        for dash in ("–", "-"):
            mdc = f"N61{dash}N79 done"
            with self.subTest(dash=dash):
                self.assertTrue(mdc_marks_milestone_done(mdc, 61))
                self.assertTrue(mdc_marks_milestone_done(mdc, 79))

    def test_future_spans_keep_working(self) -> None:
        # N81, N90, N100 must not need a parser change.
        self.assertTrue(mdc_marks_milestone_done("N61–N81 done", 81))
        self.assertTrue(mdc_marks_milestone_done("N61–N90 done", 90))
        self.assertTrue(mdc_marks_milestone_done("N79–N100 done", 100))


class TestDisjointRanges(unittest.TestCase):
    def setUp(self) -> None:
        self.mdc = (
            "**N1–N51 done**; **N52 reverted**; **N53–N59 done**; "
            "**N61–N79 done**; deferred: N80"
        )

    def test_every_span_is_considered(self) -> None:
        for n in (1, 10, 51, 53, 59, 61, 70, 79):
            with self.subTest(n=n):
                self.assertTrue(mdc_marks_milestone_done(self.mdc, n))

    def test_gaps_are_not_covered_by_neighbouring_spans(self) -> None:
        for n in (52, 60, 80):
            with self.subTest(n=n):
                self.assertFalse(mdc_marks_milestone_done(self.mdc, n))

    def test_later_range_does_not_short_circuit_an_earlier_match(self) -> None:
        # A reverse-ordered text must still match an early span.
        mdc = "**N61–N79 done**; **N53–N59 done**; **N1–N51 done**"
        for n in (7, 55, 75):
            with self.subTest(n=n):
                self.assertTrue(mdc_marks_milestone_done(mdc, n))


class TestGapSemantics(unittest.TestCase):
    def test_gap_requires_its_own_literal_mark(self) -> None:
        spans_only = "**N1–N51 done**; **N53–N59 done**"
        self.assertFalse(mdc_marks_milestone_done(spans_only, 52))
        with_literal = spans_only + "; **N52 done**"
        self.assertTrue(mdc_marks_milestone_done(with_literal, 52))


class TestLiteralMark(unittest.TestCase):
    def test_literal_n80_done_alone_matches_only_n80(self) -> None:
        mdc = "**N80 done** (cell reopen)"
        self.assertTrue(mdc_marks_milestone_done(mdc, 80))
        self.assertFalse(mdc_marks_milestone_done(mdc, 79))
        self.assertFalse(mdc_marks_milestone_done(mdc, 81))

    def test_literal_mark_inside_a_gap(self) -> None:
        mdc = "**N1–N51 done**; **N52 done**; **N53–N59 done**"
        self.assertTrue(mdc_marks_milestone_done(mdc, 52))


class TestFalsePositives(unittest.TestCase):
    def test_prose_spans_without_done_do_not_count(self) -> None:
        mdc = (
            "**N16–N21 recipes** extend the drain; "
            "**N42–N46 toolkit rails** ship as sequence"
        )
        for n in (16, 18, 21, 42, 44, 46):
            with self.subTest(n=n):
                self.assertFalse(mdc_marks_milestone_done(mdc, n))

    def test_prose_span_does_not_leak_into_a_real_mark(self) -> None:
        mdc = "**N42–N46 toolkit rails**; **N61–N79 done**"
        self.assertTrue(mdc_marks_milestone_done(mdc, 70))
        self.assertFalse(mdc_marks_milestone_done(mdc, 44))

    def test_trailing_word_other_than_done_rejects(self) -> None:
        self.assertFalse(mdc_marks_milestone_done("N61–N79 shipped", 70))
        self.assertFalse(mdc_marks_milestone_done("N61–N79done", 70))


class TestDegenerateInput(unittest.TestCase):
    def test_empty_and_none_reject(self) -> None:
        for text in ("", None):
            with self.subTest(text=text):
                self.assertFalse(mdc_marks_milestone_done(text, 1))  # type: ignore[arg-type]

    def test_digit_string_milestone(self) -> None:
        mdc = "**N61–N79 done**"
        self.assertTrue(mdc_marks_milestone_done(mdc, "79"))  # type: ignore[arg-type]
        self.assertFalse(mdc_marks_milestone_done(mdc, "80"))  # type: ignore[arg-type]


class TestInsideParagraph(unittest.TestCase):
    def test_range_in_the_middle_of_a_long_paragraph(self) -> None:
        mdc = (
            "Public `local_agent`+Ollama **unfrozen by default**. "
            "**N1–N51 done**; **N52 reverted**; **N53–N59 done**; "
            "**N61–N79 done** (DefaultCreds+expand; PATT Intruder-lite+deepen; "
            "PeiQi/Goby; Node cheatsheet; dash sticky vLLM; checklists→N20). "
            "Release **v1.3.0** remained; Rails: org-SCOPE/CONFIRM/U1."
        )
        self.assertTrue(mdc_marks_milestone_done(mdc, 79))
        self.assertTrue(mdc_marks_milestone_done(mdc, 33))
        self.assertFalse(mdc_marks_milestone_done(mdc, 80))


class TestRealRuleFile(unittest.TestCase):
    """The live rule text must resolve its shipped milestones, gaps included."""

    def test_current_mdc_resolves_known_milestones(self) -> None:
        from pathlib import Path

        mdc_path = Path(__file__).resolve().parent / ".cursor/rules/product-remit.mdc"
        if not mdc_path.exists():
            self.skipTest(
                "recon-beta public cut ships no .cursor/rules/product-remit.mdc"
            )
        mdc = mdc_path.read_text(encoding="utf-8")
        for n in (9, 31, 51, 55, 71, 73, 78):
            with self.subTest(n=n):
                self.assertTrue(
                    mdc_marks_milestone_done(mdc, n),
                    f"product-remit.mdc must mark N{n} done",
                )
        # N52 was reverted, N60 never shipped — neither is implied by a span.
        for n in (52, 60):
            with self.subTest(n=n):
                self.assertFalse(mdc_marks_milestone_done(mdc, n))


if __name__ == "__main__":
    unittest.main()
