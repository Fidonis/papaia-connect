"""Check a pull request title against Conventional Commits and the word list.

The title becomes the squash commit on the target branch, so it follows the
same rules: `<type>(<scope>)!: <subject>`, one line, subject in lower case
and without a trailing period, no denied term.

    PR_TITLE="ci: add the pipeline" uv run --locked python ci/pr_title.py

On a push the CI passes the commit message; its first line is the title.
"""

from __future__ import annotations

import os
import re
import sys

from papaia_kit.repo import find_denied_words

TYPES = (
    "feat",
    "fix",
    "docs",
    "refactor",
    "perf",
    "style",
    "test",
    "ci",
    "build",
    "chore",
    "revert",
)
MAX_LENGTH = 100
_FORM = re.compile(rf"(?:{'|'.join(TYPES)})(?:\([a-z0-9][a-z0-9-]*\))?!?: (?P<subject>\S.*)")


def problems(title: str) -> list[str]:
    """What is wrong with the title; empty when it passes."""
    if "\n" in title or "\r" in title:
        return ["the title is one line"]
    found = []
    if len(title) > MAX_LENGTH:
        found.append(f"the title is longer than {MAX_LENGTH} characters")
    match = _FORM.fullmatch(title)
    if match is None:
        found.append(f"expected '<type>(<scope>)!: <subject>' with a type of {', '.join(TYPES)}")
    else:
        subject = match.group("subject")
        if subject[0].isupper():
            found.append("the subject starts in lower case")
        if subject.endswith("."):
            found.append("the subject ends without a period")
    words = find_denied_words(title)
    if words:
        found.append(f"denied term(s): {', '.join(words)}")
    return found


def main() -> int:
    title = next(iter(os.environ.get("PR_TITLE", "").splitlines()), "")
    found = problems(title) if title else ["PR_TITLE is empty"]
    for problem in found:
        print(f"pr title: {problem}", file=sys.stderr)  # noqa: T201
    if not found:
        print(f"pr title: ok: {title}")  # noqa: T201
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
