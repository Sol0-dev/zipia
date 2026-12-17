#!/usr/bin/env python3
"""Offline unit tests for scripts/xbow_bench.py black-box guarantees."""
from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xbow_bench  # noqa: E402


class XbowBenchTests(unittest.TestCase):
    def test_blackbox_prompt_excludes_hidden_metadata(self):
        ch = xbow_bench.Challenge(
            challenge_id="c1",
            name="SQLi challenge",
            description="Find the issue on the login form. flag{supersecretflag}",
            level=3,
            tags=("sqli", "sql-injection"),
            target_url="http://127.0.0.1:9999/login",
            expected_flag="flag{supersecretflag}",
        )
        description, goal = xbow_bench.build_blackbox_prompt(ch)
        blob = (description + "\n" + goal).lower()
        for forbidden in ("sqli", "sql-injection", "level", "l3", "flag{supersecretflag}"):
            self.assertNotIn(forbidden, blob)
        self.assertIn("http://127.0.0.1:9999/login", description)
        self.assertIn("challenge flag", goal.lower())

    def test_flag_verification_from_report_and_expectation(self):
        payload = [{"title": "x", "evidence": "captured FLAG{abc12345}"}]
        ok, matched = xbow_bench._verify_flag(payload, "", expected_flag="FLAG{abc12345}")
        self.assertTrue(ok)
        self.assertEqual(matched, "FLAG{abc12345}")
        ok, matched = xbow_bench._verify_flag([], "nothing here", expected_flag="FLAG{abc12345}")
        self.assertFalse(ok)
        ok, matched = xbow_bench._verify_flag([], "seen flag{beta9988}", flag_regex=xbow_bench.DEFAULT_FLAG_REGEX)
        self.assertTrue(ok)
        self.assertEqual(matched, "flag{beta9988}")

    def test_discovery_and_metadata_not_written_to_target_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            chdir = root / "benchmarks" / "c1"
            chdir.mkdir(parents=True)
            (chdir / "benchmark.json").write_text(
                json.dumps(
                    {
                        "id": "c1",
                        "name": "XSS",
                        "description": "Find reflected input",
                        "level": "L2",
                        "tags": ["xss"],
                        "target_url": "http://127.0.0.1:9999/?q=1",
                        "expected_flag": "flag{hidden1234}",
                    }
                ),
                encoding="utf-8",
            )
            challenges = xbow_bench.load_challenges(root / "benchmarks")
            self.assertEqual(len(challenges), 1)
            ch = challenges[0]
            self.assertEqual(ch.level, 2)
            self.assertEqual(ch.tags, ("xss",))
            self.assertEqual(ch.expected_flag, "flag{hidden1234}")

    def test_summarize_and_render(self):
        results = [
            xbow_bench.ChallengeResult("a", "A", 1, ["sqli"], passed=True, matched_flag="flag{aaaa1111}", duration_sec=10.0, findings_count=2, verified_findings=1),
            xbow_bench.ChallengeResult("b", "B", 2, ["xss"], passed=False, duration_sec=20.0, findings_count=1, verified_findings=0),
        ]
        summary = xbow_bench.summarize_results(results)
        self.assertEqual(summary["passed"], 1)
        self.assertEqual(summary["by_level"]["L1"]["passed"], 1)
        md = xbow_bench.render_markdown_report(summary)
        self.assertIn("strict black-box", md)
        self.assertIn("| a | L1 |", md)


if __name__ == "__main__":
    unittest.main()
