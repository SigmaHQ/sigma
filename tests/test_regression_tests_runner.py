import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from regression_tests_runner import run_json_checker


class JsonMatchExpectationTests(unittest.TestCase):
    def check(self, events, output, kind="ndjson", **options):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.json"
            contents = json.dumps(events[0]) if kind == "json" else "\n".join(map(json.dumps, events))
            path.write_text(contents, encoding="utf-8")
            result = subprocess.CompletedProcess([], 0, stdout=output)
            with patch("regression_tests_runner.compile_rule_to_expr", return_value="true"), \
                 patch("regression_tests_runner.subprocess.run", return_value=result):
                success, _ = run_json_checker(kind, "rule.yml", "rule-id", dict(path=str(path), **options), "matcher")
            return success

    def test_per_event_expectations_and_count(self):
        events = [{"expected": True}, {"expected": False}]
        options = dict(expected_match_field="expected", match_count=1)
        self.assertTrue(self.check(events, "Line 0: MATCH\nLine 1: NO-MATCH", **options))
        for output in (
            "Line 0: NO-MATCH\nLine 1: NO-MATCH", "Line 0: MATCH\nLine 1: MATCH",
            "Line 0: NO-MATCH\nLine 1: MATCH", "Line 0: MATCH", "Line 1: MATCH\nLine 0: NO-MATCH",
        ):
            with self.subTest(output=output):
                self.assertFalse(self.check(events, output, **options))
        self.assertFalse(self.check(events, "Line 0: MATCH\nLine 1: NO-MATCH", expected_match_field="expected", match_count=2))

    def test_expected_field_requires_a_boolean(self):
        for event in ({}, {"expected": 0}, {"expected": "false"}):
            with self.subTest(event=event):
                self.assertFalse(self.check([event], "NO-MATCH", kind="json", expected_match_field="expected"))
        self.assertTrue(self.check([{"expected": False}], "NO-MATCH", kind="json", expected_match_field="expected"))

    def test_plain_json_counts_only_exact_matches(self):
        self.assertTrue(self.check([{}], "MATCH", kind="json", match_count=1))
        self.assertFalse(self.check([{}], "NO-MATCH", kind="json", match_count=1))
        self.assertTrue(self.check([{}], "NO-MATCH", kind="json", match_count=0))


if __name__ == "__main__":
    unittest.main()
