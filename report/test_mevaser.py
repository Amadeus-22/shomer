"""Tests for mevaser: presentation only, so every assertion is about the
Markdown it renders from a fixed summary — never about pass/fail logic, which
the Go side owns. Stdlib unittest only, to match the project's zero-dependency
ethos: run with `python3 -m unittest`."""
import json
import os
import tempfile
import unittest

import mevaser


def summary(**over):
    base = {"target": ".", "total": 0, "counts": {}, "failed": False, "findings": []}
    base.update(over)
    return base


class TestMevaser(unittest.TestCase):
    def test_pass_and_fail_header(self):
        self.assertIn("✅", mevaser.render_markdown(summary(), [], 50))
        md = mevaser.render_markdown(summary(failed=True, total=1), [], 50)
        self.assertIn("FAIL", md)
        self.assertIn("❌", md)

    def test_tally_lists_present_severities_in_order(self):
        md = mevaser.render_markdown(summary(total=3, counts={"low": 1, "critical": 2}), [], 50)
        self.assertLess(md.index("critical"), md.index("low"))
        self.assertIn("| 🔴 critical | 2 |", md)

    def test_ordered_severities_puts_unknown_last_and_drops_zeros(self):
        self.assertEqual(mevaser.ordered_severities({"unknown": 1, "high": 2, "low": 0}),
                         ["high", "unknown"])

    def test_findings_table_escapes_pipes_and_respects_limit(self):
        findings = [{"severity": "high", "scanner": "trivy", "title": "a|b", "location": "x:1"}] + [
            {"severity": "low", "scanner": "s", "title": f"f{i}", "location": ""} for i in range(60)
        ]
        md = mevaser.render_markdown(summary(total=61, findings=findings), [], 50)
        self.assertIn("a\\|b", md)      # pipe escaped
        self.assertIn("11 more", md)    # 61 findings, limit 50 -> 11 elided

    def test_trend_renders_only_with_history(self):
        self.assertEqual(mevaser.render_trend([]), [])
        out = mevaser.render_trend([{"total": 1}, {"total": 3}])
        self.assertTrue(out)
        self.assertIn("Trend", out[0])
        self.assertIn("+2", out[0])

    def test_append_history_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "sub", "history.jsonl")
            mevaser.append_history(p, summary(total=5))
            again = mevaser.append_history(p, summary(total=7))
            self.assertEqual([h["total"] for h in again], [5, 7])
            with open(p, encoding="utf-8") as fh:
                totals = [json.loads(line)["total"] for line in fh if line.strip()]
            self.assertEqual(totals, [5, 7])


if __name__ == "__main__":
    unittest.main()
