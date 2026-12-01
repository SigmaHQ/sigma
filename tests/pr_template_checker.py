#!/usr/bin/env python3
"""Validate a pull request body against .github/PULL_REQUEST_TEMPLATE.md.

.github/workflows/pr-template.yml supplies the body through PR_BODY. For an
offline check, pass a file holding the body, or pipe the body on stdin:

    python3 tests/pr_template_checker.py path/to/body.md
    PR_BODY="$(cat path/to/body.md)" python3 tests/pr_template_checker.py
"""

import os
import re
import sys
from pathlib import Path

HEADINGS = (
    "Summary of the Pull Request",
    "Changelog",
    "Example Log Event",
    "Fixed Issues",
    "SigmaHQ Rule Creation Conventions",
)


def section(body, title):
    pattern = rf"^###[ \t]+{re.escape(title)}[ \t]*$(.*?)(?=^###[ \t]|\Z)"
    match = re.search(pattern, body, re.MULTILINE | re.DOTALL)
    return match.group(1).strip() if match else None


def check_body(body):
    """Return the list of template violations in body (empty when valid)."""
    # The API can hand back a body with CRLF line endings; $ in MULTILINE
    # would then leave \r on the heading line and no section would match.
    body = body.replace("\r\n", "\n").replace("\r", "\n")
    # Mask fenced headings and tags, but let nonempty code count as content.
    lines = []
    fence = None
    for line in body.splitlines():
        if fence is not None:
            closing = rf" {{0,3}}{re.escape(fence[0])}{{{len(fence)},}}[ \t]*"
            if re.fullmatch(closing, line):
                fence = None
                lines.append("")
            else:
                lines.append("[code block]" if line.strip() else "")
            continue
        opening = re.match(r" {0,3}(`{3,}|~{3,})(.*)$", line)
        if opening and (
            opening.group(1).startswith("~") or "`" not in opening.group(2)
        ):
            fence = opening.group(1)
            lines.append("")
        else:
            lines.append(line)
    body = "\n".join(lines)
    # Remove HTML comments without splicing a heading or changelog tag.
    body = re.sub(r"<!--.*?-->", "\n", body, flags=re.DOTALL)
    errors = []

    for title in HEADINGS:
        if section(body, title) is None:
            errors.append(f"missing section: ### {title}")

    summary = section(body, "Summary of the Pull Request")
    if summary is not None and not summary:
        errors.append("section 'Summary of the Pull Request' is empty")

    entry = (
        r"^[ \t]*(?:[-*+]|\d+[.)])?[ \t]*"
        r"(?:new|update|fix|remove|chore):[ \t]*\S+"
    )
    changelog = section(body, "Changelog")
    if changelog is not None:
        if not re.findall(entry, changelog, re.MULTILINE):
            errors.append(
                "section 'Changelog' needs at least one "
                "new:/update:/fix:/remove:/chore: line"
            )
        fix = r"^[ \t]*(?:[-*+]|\d+[.)])?[ \t]*fix:[ \t]*\S+"
        if re.search(fix, changelog, re.MULTILINE):
            log_event = section(body, "Example Log Event")
            if log_event is not None and not log_event:
                errors.append("section 'Example Log Event' is empty for a fix:")

    conventions = section(body, "SigmaHQ Rule Creation Conventions")
    if conventions is not None and not conventions:
        errors.append("section 'SigmaHQ Rule Creation Conventions' is empty")

    return errors


def read_body(argv=None):
    """Read the body from a file argument, PR_BODY, or stdin, in that order."""
    argv = sys.argv[1:] if argv is None else list(argv)
    if len(argv) > 1:
        raise SystemExit("usage: pr_template_checker.py [body.md]")
    if argv:
        return Path(argv[0]).read_text(encoding="utf-8")
    env_body = os.environ.get("PR_BODY")
    if env_body is not None:
        return env_body
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise SystemExit("provide a body file, PR_BODY, or pipe the body on stdin")


def main(argv=None):
    errors = check_body(read_body(argv))
    if errors:
        print("The pull request body does not follow .github/PULL_REQUEST_TEMPLATE.md:")
        for error in errors:
            print(f"- {error}")
        return 1
    print("Pull request body follows .github/PULL_REQUEST_TEMPLATE.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
