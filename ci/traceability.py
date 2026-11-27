"""Check the traceability of the release (docs/traceability.md).

    uv run --locked python ci/traceability.py docs/traceability.md

The document has three tables:

- the citation of the joint test run of the release candidates (field and
  value): run id, date, result, the sha256 of its report and the commit of
  each candidate are required, the protocol name, the duration and the
  sha256 of the bill of materials are optional, any other field is refused;
- the cases of that run with result and correlation id; every case passed and
  the result line counts exactly these cases;
- the requirements, one row each, with the proof: at least one module test
  `tests/<file>.py::<test>` that exists, or a case of the cited run
  `joint:<case>`.

No line may hold an absolute or home path, a URL, a host name of an internal
domain or an IP address: the citation names the run by its id and digests
only.

Exit code 0 when the document passes, 1 with one line per problem, 2 on a
usage error.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

MAX_BYTES = 256 * 1024
MAX_CELL = 2000

CITATION_HEADING = "## Joint test of the release candidates"
CASES_HEADING = "### Cases of the run"
REQUIREMENTS_HEADING = "## Requirements"

CANDIDATES = ("papaia", "papaia-me", "papaia-connections")
REQUIRED = ("Run id", "Date", "Result", "Report sha256", *CANDIDATES)
OPTIONAL = ("Protocol", "Duration", "Bill of materials sha256")

_NAME = r"[A-Za-z0-9][A-Za-z0-9-]{2,79}"
_SHA256 = r"`[0-9a-f]{64}`"
_COMMIT = r"`[0-9a-f]{40}`(?: \([0-9A-Za-z.+-]{1,40}\))?"
FORMATS = {
    "Run id": re.compile(rf"`{_NAME}`"),
    "Protocol": re.compile(rf"`{_NAME}`"),
    "Date": re.compile(r"\d{4}-\d{2}-\d{2}"),
    "Duration": re.compile(r"\d{1,6} s"),
    "Result": re.compile(r".+"),
    "Report sha256": re.compile(_SHA256),
    "Bill of materials sha256": re.compile(_SHA256),
    **{name: re.compile(_COMMIT) for name in CANDIDATES},
}
RESULT = re.compile(
    r"passed: (?P<passed>\d+) passed, (?P<failed>\d+) failed, "
    r"(?P<skipped>\d+) skipped, (?P<open>\d+) open\b.*"
)
CASE = re.compile(rf"`(?P<case>{_NAME})`")
CORRELATION = re.compile(r"`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`")
REQUIREMENT = re.compile(r"[A-Z]{2,4}-\d{2,3}")
REFERENCE = re.compile(r"`((?:tests/|joint:)[^`]*)`")
TEST_REFERENCE = re.compile(r"tests/(?P<file>test_[a-z0-9_]+\.py)::(?P<test>test_[a-z0-9_]+)")
JOINT_REFERENCE = re.compile(rf"joint:(?P<case>{_NAME})")
LEAK = re.compile(
    r"(?:^|[\s`(\"'])(?:/(?:Users|home|root|opt|var|tmp|private|etc|srv|mnt|Volumes)/"
    r"|~/|[A-Za-z]:\\)"
    r"|://"
    r"|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:internal|local|lan|intra|corp|home)\b"
    r"|\b\d{1,3}(?:\.\d{1,3}){3}\b"
)


@dataclass
class Document:
    """The three tables of the document; problems found while reading them."""

    citation: dict[str, str] = field(default_factory=dict)
    cases: dict[str, tuple[str, str]] = field(default_factory=dict)
    rows: dict[str, tuple[str, str]] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)


def _cells(line: str) -> list[str] | None:
    """The cells of a table row; None for a line that is not one or a separator."""
    stripped = line.strip()
    if not (stripped.startswith("|") and stripped.endswith("|")) or stripped == "|":
        return None
    cells = [cell.strip() for cell in stripped[1:-1].split("|")]
    if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
        return None
    return cells


def _section_rows(lines: list[str], heading: str) -> list[list[str]]:
    """The rows (without the header row) of the first table under `heading`."""
    try:
        start = lines.index(heading)
    except ValueError:
        return []
    rows: list[list[str]] = []
    seen_table = False
    for line in lines[start + 1 :]:
        if line.startswith("#"):
            break
        cells = _cells(line)
        if cells is None:
            if seen_table and not line.strip().startswith("|"):
                break
            continue
        if not seen_table:
            seen_table = True  # the header row
            continue
        rows.append(cells)
    return rows


def parse(text: str) -> Document:
    """Read the citation, the cases and the requirement rows of `text`."""
    lines = text.splitlines()
    doc = Document()
    for cells in _section_rows(lines, CITATION_HEADING):
        if len(cells) != 2:  # noqa: PLR2004 - field and value
            doc.problems.append(f"citation: row {cells!r} needs a field and a value")
            continue
        name, value = cells
        if name not in REQUIRED and name not in OPTIONAL:
            doc.problems.append(f"citation: unknown field {name!r}")
        elif name in doc.citation:
            doc.problems.append(f"citation: {name} is given twice")
        else:
            doc.citation[name] = value
    for cells in _section_rows(lines, CASES_HEADING):
        if len(cells) != 3:  # noqa: PLR2004 - case, result, correlation id
            doc.problems.append(f"case row {cells!r} needs case, result and correlation id")
            continue
        match = CASE.fullmatch(cells[0])
        name = match.group("case") if match else cells[0]
        if name in doc.cases:
            doc.problems.append(f"case {name}: listed twice")
            continue
        if not match:
            doc.problems.append(f"case name {cells[0]!r} is malformed")
            continue
        doc.cases[name] = (cells[1], cells[2])
    for cells in _section_rows(lines, REQUIREMENTS_HEADING):
        if len(cells) != 3:  # noqa: PLR2004 - requirement, scope, proof
            doc.problems.append(f"requirement row {cells!r} needs id, scope and proof")
            continue
        requirement, scope, proof = cells
        if requirement in doc.rows:
            doc.problems.append(f"{requirement}: listed twice")
            continue
        if not REQUIREMENT.fullmatch(requirement):
            doc.problems.append(f"requirement id {requirement!r} is malformed")
            continue
        doc.rows[requirement] = (scope, proof)
    return doc


def _citation_problems(doc: Document) -> list[str]:
    found = []
    for name in (*REQUIRED, *OPTIONAL):
        value = doc.citation.get(name)
        if value is None:
            if name in REQUIRED:
                found.append(f"citation: {name} is missing")
            continue
        if len(value) > MAX_CELL or not FORMATS[name].fullmatch(value):
            found.append(f"citation: {name} is malformed")
            continue
        if name == "Date":
            try:
                date.fromisoformat(value)
            except ValueError:
                found.append("citation: Date is malformed")
        if name == "Result":
            match = RESULT.fullmatch(value)
            if not (
                match
                and int(match.group("passed")) == len(doc.cases)
                and match.group("failed") == match.group("skipped") == match.group("open") == "0"
            ):
                found.append("citation: Result is not a passing run")
    return found


def _case_problems(doc: Document) -> list[str]:
    found = []
    for name, (result, correlation) in doc.cases.items():
        if result != "passed":
            found.append(f"case {name}: result {result!r}, needs passed")
        if not CORRELATION.fullmatch(correlation):
            found.append(f"case {name}: correlation id is malformed")
    return found


def _row_problems(doc: Document, root: Path) -> list[str]:
    found = []
    if not doc.rows:
        return ["no requirement rows"]
    for requirement, (scope, proof) in doc.rows.items():
        if not scope or len(scope) > MAX_CELL or len(proof) > MAX_CELL:
            found.append(f"{requirement}: scope missing or a cell too long")
        references = REFERENCE.findall(proof)
        if not references:
            found.append(f"{requirement}: no test reference")
        for reference in references:
            found.extend(_reference_problems(requirement, reference, doc, root))
    return found


def _reference_problems(requirement: str, reference: str, doc: Document, root: Path) -> list[str]:
    joint = JOINT_REFERENCE.fullmatch(reference)
    if joint:
        case = joint.group("case")
        if case not in doc.cases:
            return [f"{requirement}: joint case {case!r} is not a case of the cited run"]
        return []
    test = TEST_REFERENCE.fullmatch(reference)
    if not test:
        return [f"{requirement}: malformed test reference {reference!r}"]
    path = root / "tests" / test.group("file")
    if not path.is_file():
        return [f"{requirement}: tests/{test.group('file')} does not exist"]
    source = path.read_text(encoding="utf-8")
    if not re.search(rf"^(?:async )?def {test.group('test')}\(", source, re.M):
        return [f"{requirement}: tests/{test.group('file')} has no {test.group('test')}"]
    return []


def _leak_problems(text: str) -> list[str]:
    return [
        f"line {number}: path, host name or address in the document"
        for number, line in enumerate(text.splitlines(), start=1)
        if LEAK.search(line)
    ]


def problems(text: str, root: Path) -> list[str]:
    """Everything wrong with the document `text`; test files are looked up under `root`."""
    if len(text.encode("utf-8")) > MAX_BYTES:
        return [f"document larger than {MAX_BYTES} bytes"]
    doc = parse(text)
    return [
        *doc.problems,
        *_citation_problems(doc),
        *_case_problems(doc),
        *_row_problems(doc, root),
        *_leak_problems(text),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("document", type=Path)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args(argv)
    path: Path = args.document
    if not path.is_file() or path.stat().st_size > MAX_BYTES:
        print(f"traceability: {path} is missing or too large", file=sys.stderr)  # noqa: T201
        return 2
    text = path.read_text(encoding="utf-8")
    found = problems(text, args.root)
    for problem in found:
        print(f"traceability: {problem}", file=sys.stderr)  # noqa: T201
    if found:
        return 1
    doc = parse(text)
    print(  # noqa: T201
        f"traceability: {len(doc.rows)} requirements, {len(doc.cases)} cases of run "
        f"{doc.citation['Run id'].strip('`')}, every row with a test reference"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
