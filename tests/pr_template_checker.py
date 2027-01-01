#!/usr/bin/env python3
"""Validate a pull request body against .github/PULL_REQUEST_TEMPLATE.md.

.github/workflows/pr-template.yml pipes the body on stdin from the event file,
so a large body never enters the environment and is never interpolated into a
run block. For an offline check, pass a file holding the body, set PR_BODY, or
pipe the body on stdin:

    python3 tests/pr_template_checker.py path/to/body.md
    PR_BODY="$(cat path/to/body.md)" python3 tests/pr_template_checker.py
    python3 tests/pr_template_checker.py < path/to/body.md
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

PLACEHOLDER = re.compile(r"(?i)\s*(?:not applicable|none|n/?a)[.!]?\s*")
INDENTED_CODE = re.compile(r"^(?: {4,}|\t)")
FENCE_OPEN = re.compile(r" {0,3}(`{3,}|~{3,})(.*)$")
ENTRY = re.compile(
    r"^ {0,3}(?:[-*+]|\d+[.)])?[ \t]*"
    r"(?:new|update|fix|remove|chore):[ \t]*\S+",
    re.MULTILINE,
)
FIX_ENTRY = re.compile(r"^ {0,3}(?:[-*+]|\d+[.)])?[ \t]*fix:[ \t]*\S+", re.MULTILINE)


def mask(body):
    """Hide comments and code so their structure cannot satisfy a check.

    Comment characters disappear without adding a line break: text joined
    across an inline comment must not turn into a heading or a changelog tag.
    A comment left open masks through the end of the input. Fenced and
    indented code keep one ``[code block]`` marker per nonempty line, so a
    real example log still counts as content without exposing its headings
    or tags.

    Comments and code are tracked in one pass: a fence marker inside a
    comment must not open a fence, and a comment marker inside inline code
    must not hide the rest of the body.
    """
    lines = []
    fence = None
    comment = False
    for line in body.splitlines():
        if fence is not None:
            closing = rf" {{0,3}}{re.escape(fence[0])}{{{len(fence)},}}[ \t]*"
            if re.fullmatch(closing, line):
                fence = None
                lines.append("")
            else:
                lines.append("[code block]" if line.strip() else "")
            continue
        out = []
        inline = False
        i = 0
        while i < len(line):
            if comment:
                if line.startswith("-->", i):
                    comment = False
                    i += 3
                else:
                    i += 1
                continue
            if inline:
                if line[i] == "`":
                    inline = False
                out.append(line[i])
                i += 1
                continue
            if line.startswith("<!--", i):
                comment = True
                i += 4
                continue
            if line[i] == "`":
                inline = True
                out.append(line[i])
                i += 1
                continue
            out.append(line[i])
            i += 1
        masked = "".join(out)
        opening = FENCE_OPEN.match(masked)
        if opening and (
            opening.group(1).startswith("~") or "`" not in opening.group(2)
        ):
            fence = opening.group(1)
            lines.append("")
        elif INDENTED_CODE.match(masked):
            lines.append("[code block]" if masked.strip() else "")
        else:
            lines.append(masked)
    return "\n".join(lines)


def section(body, title):
    """Return the content of a level-three section, or None when absent.

    A heading of the same or a higher level ends the section; a level-four
    subheading stays inside it.
    """
    pattern = rf"^###[ \t]+{re.escape(title)}[ \t]*$(.*?)(?=^#{{1,3}}[ \t]|\Z)"
    match = re.search(pattern, body, re.MULTILINE | re.DOTALL)
    return match.group(1).strip() if match else None


def check_body(body):
    """Return the list of template violations in body (empty when valid)."""
    # The API can hand back a body with CRLF line endings; $ in MULTILINE
    # would then leave \r on the heading line and no section would match.
    body = mask(body.replace("\r\n", "\n").replace("\r", "\n"))
    errors = []

    for title in HEADINGS:
        if section(body, title) is None:
            errors.append(f"missing section: ### {title}")

    summary = section(body, "Summary of the Pull Request")
    if summary is not None and not summary:
        errors.append("section 'Summary of the Pull Request' is empty")

    changelog = section(body, "Changelog")
    if changelog is not None:
        if not ENTRY.findall(changelog):
            errors.append(
                "section 'Changelog' needs at least one "
                "new:/update:/fix:/remove:/chore: line"
            )
        if FIX_ENTRY.search(changelog):
            log_event = section(body, "Example Log Event")
            if log_event is not None and (
                not log_event or PLACEHOLDER.fullmatch(log_event)
            ):
                errors.append(
                    "section 'Example Log Event' needs an example event for a fix:"
                )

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
