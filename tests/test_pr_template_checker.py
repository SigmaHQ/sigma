#!/usr/bin/env python3
"""Tests for tests/pr_template_checker.py.

Run using the command
# python tests/test_pr_template_checker.py
"""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pr_template_checker import HEADINGS, check_body

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "tests" / "pr_template_checker.py"
TEMPLATE = ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md"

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

NO_TAG = "section 'Changelog' needs at least one new:/update:/fix:/remove:/chore: line"
NO_EVENT = "section 'Example Log Event' needs an example event for a fix:"


def run_cli(body, *, use_env=False):
    """Run the checker as a standalone script, as the workflow and offline use do."""
    env = {key: value for key, value in os.environ.items() if key != "PR_BODY"}
    with tempfile.TemporaryDirectory() as tmp:
        if use_env:
            env["PR_BODY"] = body
            command = [sys.executable, str(CHECKER)]
        else:
            path = Path(tmp) / "body.md"
            path.write_text(body, encoding="utf-8")
            command = [sys.executable, str(CHECKER), str(path)]
        return subprocess.run(
            command, capture_output=True, text=True, env=env, check=False
        )


class TestPrTemplateChecker(unittest.TestCase):
    def test_checker_headings_match_template(self):
        template_headings = re.findall(
            r"^### (.+)$", TEMPLATE.read_text(encoding="utf-8"), re.MULTILINE
        )
        self.assertEqual(list(HEADINGS), template_headings)

    def test_valid_body_passes(self):
        self.assertEqual(check_body(VALID), [])

    def test_crlf_body_passes(self):
        self.assertEqual(check_body(VALID.replace("\n", "\r\n")), [])

    def test_untouched_template_fails(self):
        errors = check_body(TEMPLATE.read_text(encoding="utf-8"))
        self.assertIn("section 'Summary of the Pull Request' is empty", errors)
        self.assertIn(NO_TAG, errors)

    def test_missing_headings_fail(self):
        errors = check_body("A free-form body, as in pull request 6689.")
        self.assertEqual(sum(e.startswith("missing section: ### ") for e in errors), 5)

    def test_comment_splicing_keeps_visible_structure(self):
        spliced = VALID.replace("### Changelog", "### <!--x--> Changelog").replace(
            "new: Campaign curl download", "new<!--x-->: Campaign curl download"
        )
        self.assertEqual(check_body(spliced), [])

    def test_structure_inside_comment_is_ignored(self):
        hidden = VALID.replace(
            "new: Campaign curl download",
            "<!--\n### Example Log Event\nnew: hidden\n-->",
        )
        self.assertIn(NO_TAG, check_body(hidden))

    def test_split_heading_fails(self):
        self.assertTrue(check_body(VALID.replace("### Changelog", "###\nChangelog")))

    def test_fenced_template_fails(self):
        for fence in ("```", "~~~"):
            with self.subTest(fence=fence):
                body = f"{fence}markdown\n{VALID}{fence}\n"
                self.assertTrue(check_body(body))

    def test_fix_with_fenced_log_event_passes(self):
        body = VALID.replace(
            "new: Campaign curl download", "fix: False positive"
        ).replace("{}", '```json\n{"EventID": 1}\n```')
        self.assertEqual(check_body(body), [])

    def test_list_prefixed_changelog_passes(self):
        body = VALID.replace(
            "new: Campaign curl download", "- new: Campaign curl download"
        ).replace("- Follow the conventions.", "1. Follow the conventions.")
        self.assertEqual(check_body(body), [])

    def test_fix_without_log_event_fails(self):
        body = VALID.replace(
            "new: Campaign curl download", "fix: False positive"
        ).replace("{}", "")
        self.assertIn(NO_EVENT, check_body(body))

    def test_fix_with_placeholder_log_event_fails(self):
        for placeholder in ("Not applicable", "None", "N/A"):
            with self.subTest(placeholder=placeholder):
                body = VALID.replace(
                    "new: Campaign curl download", "fix: False positive"
                ).replace("{}", placeholder)
                self.assertIn(NO_EVENT, check_body(body))

    def test_h2_heading_ends_summary(self):
        body = VALID.replace(
            "\nTwo rules for a campaign.\n", "\n## Testing\n\nSome notes.\n"
        )
        self.assertIn(
            "section 'Summary of the Pull Request' is empty", check_body(body)
        )

    def test_fence_marker_inside_comment_is_not_a_fence(self):
        body = "<!--\n```\n-->\n" + VALID
        self.assertEqual(check_body(body), [])

    def test_comment_marker_inside_inline_code_is_not_a_comment(self):
        body = VALID.replace("Two rules for a campaign.", "See `<!--` here.").replace(
            "- Follow the conventions.",
            "<!-- a real comment -->\n- Follow the conventions.",
        )
        self.assertEqual(check_body(body), [])

    def test_unclosed_comment_hides_the_rest(self):
        body = VALID.replace("### Changelog", "<!-- ### Changelog")
        self.assertIn("missing section: ### Changelog", check_body(body))

    def test_inline_comment_does_not_splice_a_heading(self):
        body = VALID.replace("Two rules for a campaign.", "foo<!--x-->### Changelog")
        self.assertEqual(check_body(body), [])

    def test_indented_code_is_not_a_changelog_entry(self):
        body = VALID.replace("new: Campaign curl download", "    new: indented example")
        self.assertIn(NO_TAG, check_body(body))

    def test_indented_fix_does_not_require_a_log_event(self):
        body = VALID.replace(
            "new: Campaign curl download",
            "chore: real entry\n\n    fix: indented example",
        ).replace("{}", "")
        self.assertEqual(check_body(body), [])

    def test_empty_conventions_fails(self):
        body = VALID.replace("- Follow the conventions.", "")
        self.assertIn(
            "section 'SigmaHQ Rule Creation Conventions' is empty", check_body(body)
        )

    def test_cli_reads_body_file(self):
        result = run_cli(VALID)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("follows .github/PULL_REQUEST_TEMPLATE.md", result.stdout)

    def test_cli_reads_pr_body_env(self):
        result = run_cli(VALID, use_env=True)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_cli_reads_body_from_stdin(self):
        env = {key: value for key, value in os.environ.items() if key != "PR_BODY"}
        result = subprocess.run(
            [sys.executable, str(CHECKER)],
            input=VALID,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("follows .github/PULL_REQUEST_TEMPLATE.md", result.stdout)

    def test_cli_reports_errors(self):
        result = run_cli("A free-form body.")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("missing section: ### Changelog", result.stdout)


if __name__ == "__main__":
    unittest.main()
