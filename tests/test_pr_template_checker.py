#!/usr/bin/env python3
"""Checks the pull request template checker embedded in .github/workflows/pr-template.yml.

Run using the command
# python tests/test_pr_template_checker.py
"""

import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/pr-template.yml"
TEMPLATE = ROOT / ".github/PULL_REQUEST_TEMPLATE.md"

VALID = """### Summary of the Pull Request

Two rules for a campaign.

### Changelog

new: Campaign curl download

### Example Log Event

{}

### Fixed Issues

None.

### SigmaHQ Rule Creation Conventions

- Follow the conventions.
"""


def checker_source():
    """Read the heredoc out of the workflow: one source of truth for the check."""
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = next(
        (i for i, line in enumerate(lines) if line.strip() == "python3 - <<'PY'"), None
    )
    if start is None:
        raise AssertionError(f"no heredoc found in {WORKFLOW}")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].strip() == "PY"), None)
    if end is None:
        raise AssertionError(f"unterminated heredoc in {WORKFLOW}")
    return textwrap.dedent("\n".join(lines[start + 1 : end])) + "\n"


class TestPrTemplateChecker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls._script = Path(cls._tmp.name) / "checker.py"
        cls._script.write_text(checker_source(), encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def run_checker(self, body):
        env = dict(os.environ, PR_BODY=body)
        return subprocess.run(
            [sys.executable, str(self._script)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_checker_headings_match_template(self):
        template_headings = re.findall(
            r"^### (.+)$", TEMPLATE.read_text(encoding="utf-8"), re.MULTILINE
        )
        match = re.search(r"headings = \((.*?)\)", checker_source(), re.DOTALL)
        self.assertIsNotNone(match, "headings tuple not found in the checker")
        checker_headings = re.findall(r'"([^"]+)"', match.group(1))
        self.assertEqual(checker_headings, template_headings)

    def test_valid_body_passes(self):
        result = self.run_checker(VALID)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_crlf_body_passes(self):
        result = self.run_checker(VALID.replace("\n", "\r\n"))
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_untouched_template_fails(self):
        result = self.run_checker(TEMPLATE.read_text(encoding="utf-8"))
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("section 'Summary of the Pull Request' is empty", result.stdout)
        self.assertIn("section 'Changelog' needs at least one", result.stdout)

    def test_missing_headings_fail(self):
        result = self.run_checker("A free-form body, as in pull request 6689.")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout.count("missing section: ### "), 5)

    def test_comment_splicing_fails(self):
        spliced = VALID.replace("### Changelog", "### <!--x--> Changelog").replace(
            "new: Campaign curl download", "new<!--x-->: Campaign curl download"
        )
        result = self.run_checker(spliced)
        self.assertEqual(result.returncode, 1, result.stdout)

    def test_split_heading_fails(self):
        result = self.run_checker(VALID.replace("### Changelog", "###\nChangelog"))
        self.assertEqual(result.returncode, 1, result.stdout)

    def test_fenced_template_fails(self):
        body = "```markdown\n" + TEMPLATE.read_text(encoding="utf-8") + "```\n"
        result = self.run_checker(body)
        self.assertEqual(result.returncode, 1, result.stdout)

    def test_list_prefixed_changelog_passes(self):
        body = VALID.replace(
            "new: Campaign curl download", "- new: Campaign curl download"
        ).replace("- Follow the conventions.", "1. Follow the conventions.")
        result = self.run_checker(body)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_fix_without_log_event_fails(self):
        body = (
            VALID.replace("new: Campaign curl download", "fix: False positive")
            .replace("{}", "")
        )
        result = self.run_checker(body)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("section 'Example Log Event' is empty for a fix:", result.stdout)

    def test_empty_conventions_fails(self):
        body = VALID.replace("- Follow the conventions.", "")
        result = self.run_checker(body)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("section 'SigmaHQ Rule Creation Conventions' is empty", result.stdout)


if __name__ == "__main__":
    unittest.main()
