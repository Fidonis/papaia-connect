"""The traceability of the release: every requirement with its proof, the joint run cited."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest
import traceability

ROOT = Path(__file__).resolve().parent.parent
DOCUMENT = ROOT / "docs" / "traceability.md"
SCRIPT = ROOT / "ci" / "traceability.py"
REPORT = "c" * 64
BOM = "d" * 64

CITATION = {
    "Run id": "`joint-cme-20261127T025203Z`",
    "Protocol": "`joint-cme-20261127-0351`",
    "Date": "2026-11-27",
    "Result": "passed: 2 passed, 0 failed, 0 skipped, 0 open",
    "Report sha256": f"`{REPORT}`",
    "Bill of materials sha256": f"`{BOM}`",
    "papaia": "`" + "1" * 40 + "` (1.10.0-rc.1)",
    "papaia-me": "`" + "2" * 40 + "`",
    "papaia-connections": "`" + "3" * 40 + "`",
}
CASES = [
    ("install-start", "passed", "01a21aeb-1a9a-7c0c-b6cd-ae4e10eb5edb"),
    ("me-connections-reads-granted", "passed", "01a21aec-334b-7b2a-b9f8-1587df1bcf23"),
]
ROWS = [
    ("PLT-53", "One source of stored credentials", "`joint:me-connections-reads-granted`"),
    ("PLT-38", "Green CI", "`tests/test_module.py::test_it_works`"),
]


def document(
    citation: dict[str, str] | None = None,
    cases: list[tuple[str, str, str]] | None = None,
    rows: list[tuple[str, str, str]] | None = None,
    extra: str = "",
) -> str:
    fields = CITATION if citation is None else citation
    lines = [
        "# Traceability",
        "",
        "## Joint test of the release candidates",
        "",
        "| Field | Value |",
        "|---|---|",
        *(f"| {name} | {value} |" for name, value in fields.items()),
        "",
        "### Cases of the run",
        "",
        "| Case | Result | Correlation id |",
        "|---|---|---|",
        *(f"| `{c}` | {r} | `{i}` |" for c, r, i in (CASES if cases is None else cases)),
        "",
        "## Requirements",
        "",
        "| Requirement | The module answers for | Proof |",
        "|---|---|---|",
        *(f"| {r} | {w} | {p} |" for r, w, p in (ROWS if rows is None else rows)),
        "",
        extra,
    ]
    return "\n".join(lines)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_module.py").write_text("def test_it_works() -> None:\n    pass\n", "utf-8")
    return tmp_path


def problems(root: Path, text: str) -> list[str]:
    return traceability.problems(text, root)


# The document of this repository


def test_the_document_of_this_repository_passes() -> None:
    assert traceability.problems(DOCUMENT.read_text(encoding="utf-8"), ROOT) == []


def test_the_document_cites_the_passing_joint_run_of_the_release_candidates() -> None:
    parsed = traceability.parse(DOCUMENT.read_text(encoding="utf-8"))
    citation = parsed.citation
    assert citation["Run id"] == "`joint-cme-20261127T025203Z`"
    assert citation["Protocol"] == "`joint-cme-20261127-0351`"
    assert citation["Date"] == "2026-11-27"
    assert citation["Result"].startswith("passed: 27 passed, 0 failed, 0 skipped, 0 open")
    assert citation["Report sha256"] == (
        "`c20cc625b8a69ffdce84a879b86018374b4519028640678a6b5f46838063aca8`"
    )
    assert citation["Bill of materials sha256"] == (
        "`1c1ab093fc5e978768dd1530e076a32bf54ffc8e4277c2fedff25c51e331b07a`"
    )
    assert citation["papaia"].startswith("`2165772cde0c16d31363c891f26d06b273699584`")
    assert citation["papaia-me"] == "`47ebc9eb292f826a36da6b46d9c75baf8553dff2`"
    assert citation["papaia-connections"] == "`120b4e7c9cd7b279ea1468840140b5b6efe1c414`"
    assert len(parsed.cases) == 27
    assert all(result == "passed" for result, _ in parsed.cases.values())


def test_the_module_requirements_of_the_release_have_a_row() -> None:
    parsed = traceability.parse(DOCUMENT.read_text(encoding="utf-8"))
    assert {
        "PLT-07",
        "PLT-12",
        "PLT-19",
        "PLT-32",
        "PLT-35",
        "PLT-36",
        "PLT-37",
        "PLT-38",
        "PLT-39",
        "PLT-40",
        "PLT-53",
        "PLT-58",
        "PLT-65",
        "PLT-70",
        "OPS-08",
        "OPS-18",
        "ME-13",
    } <= set(parsed.rows)


def test_the_rows_of_plt_53_and_me_13_cite_the_joint_cases_of_mein_bereich() -> None:
    parsed = traceability.parse(DOCUMENT.read_text(encoding="utf-8"))
    for requirement in ("PLT-53", "ME-13"):
        proof = parsed.rows[requirement][1]
        assert "`joint:me-connections-reads-granted`" in proof
        assert "`P31-me-lists-and-ends`" in proof


def test_readme_and_changelog_link_the_document() -> None:
    for name in ("README.md", "CHANGELOG.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "](docs/traceability.md" in text, name


def test_make_lint_runs_the_check() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    lint = re.search(r"^lint:(.*?)##", makefile, re.M | re.S)
    assert lint and "check-traceability" in lint.group(1).split()
    assert re.search(
        r"^check-traceability:.*\n\t.*ci/traceability\.py docs/traceability\.md", makefile, re.M
    )


# Fixture documents


def test_a_complete_document_passes(root: Path) -> None:
    assert problems(root, document()) == []


def test_a_row_without_a_test_reference_fails(root: Path) -> None:
    rows = [*ROWS, ("PLT-40", "Licenses", "checked by hand")]
    assert problems(root, document(rows=rows)) == ["PLT-40: no test reference"]


def test_a_row_with_an_empty_proof_fails(root: Path) -> None:
    rows = [*ROWS, ("PLT-40", "Licenses", " ")]
    assert problems(root, document(rows=rows)) == ["PLT-40: no test reference"]


@pytest.mark.parametrize(
    "field",
    ["Run id", "Date", "Result", "Report sha256", "papaia", "papaia-me", "papaia-connections"],
)
def test_a_citation_without_a_required_field_fails(root: Path, field: str) -> None:
    citation = {k: v for k, v in CITATION.items() if k != field}
    assert problems(root, document(citation=citation)) == [f"citation: {field} is missing"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("Run id", "`a b`"),
        ("Run id", "joint-cme-20261127T025203Z"),
        ("Date", "27.11.2026"),
        ("Date", "2026-02-30"),
        ("Report sha256", "`" + "c" * 63 + "`"),
        ("Report sha256", "`" + "C" * 64 + "`"),
        ("Bill of materials sha256", "`sha256:" + "d" * 64 + "`"),
        ("papaia-me", "`47ebc9e`"),
    ],
)
def test_a_malformed_citation_value_fails(root: Path, field: str, value: str) -> None:
    citation = {**CITATION, field: value}
    assert problems(root, document(citation=citation)) == [f"citation: {field} is malformed"]


@pytest.mark.parametrize(
    "result",
    [
        "failed: 1 passed, 1 failed, 0 skipped, 0 open",
        "passed: 1 passed, 0 failed, 1 skipped, 0 open",
        "passed: 2 passed, 0 failed, 0 skipped, 1 open",
        "passed",
        "passed: 3 passed, 0 failed, 0 skipped, 0 open",
    ],
)
def test_a_result_other_than_a_complete_pass_of_the_listed_cases_fails(
    root: Path, result: str
) -> None:
    citation = {**CITATION, "Result": result}
    assert problems(root, document(citation=citation)) == ["citation: Result is not a passing run"]


def test_an_unknown_citation_field_is_refused(root: Path) -> None:
    citation = {**CITATION, "Runner": "`ci-1`"}
    assert problems(root, document(citation=citation)) == ["citation: unknown field 'Runner'"]


def test_a_duplicate_citation_field_is_refused(root: Path) -> None:
    text = document().replace(
        "| Date | 2026-11-27 |", "| Date | 2026-11-27 |\n| Date | 2026-11-28 |"
    )
    assert problems(root, text) == ["citation: Date is given twice"]


def test_a_document_without_the_citation_fails(root: Path) -> None:
    assert problems(root, document(citation={})) == [
        f"citation: {field} is missing" for field in traceability.REQUIRED
    ]


def test_a_joint_reference_to_a_case_outside_the_run_fails(root: Path) -> None:
    rows = [*ROWS, ("ME-13", "Mandates", "`joint:P31-me-lists-and-ends`")]
    assert problems(root, document(rows=rows)) == [
        "ME-13: joint case 'P31-me-lists-and-ends' is not a case of the cited run"
    ]


def test_a_case_that_did_not_pass_fails(root: Path) -> None:
    cases = [(CASES[0][0], "failed", CASES[0][2]), CASES[1]]
    found = problems(root, document(cases=cases))
    assert "case install-start: result 'failed', needs passed" in found


def test_a_case_without_a_correlation_id_fails(root: Path) -> None:
    cases = [(CASES[0][0], "passed", "none"), CASES[1]]
    assert problems(root, document(cases=cases)) == [
        "case install-start: correlation id is malformed"
    ]


def test_a_duplicate_case_or_requirement_fails(root: Path) -> None:
    found = problems(root, document(cases=[*CASES, CASES[0]], rows=[*ROWS, ROWS[0]]))
    assert "case install-start: listed twice" in found
    assert "PLT-53: listed twice" in found


def test_a_module_test_that_does_not_exist_fails(root: Path) -> None:
    rows = [
        ("PLT-38", "Green CI", "`tests/test_module.py::test_it_fails`"),
        ("PLT-40", "Licenses", "`tests/test_missing.py::test_it_works`"),
        ("PLT-19", "Audit", "`tests/../ci/release.py::main`"),
    ]
    assert problems(root, document(rows=rows)) == [
        "PLT-38: tests/test_module.py has no test_it_fails",
        "PLT-40: tests/test_missing.py does not exist",
        "PLT-19: malformed test reference 'tests/../ci/release.py::main'",
    ]


def test_a_malformed_requirement_id_fails(root: Path) -> None:
    rows = [*ROWS, ("plt 1", "x", "`tests/test_module.py::test_it_works`")]
    assert problems(root, document(rows=rows)) == ["requirement id 'plt 1' is malformed"]


def test_a_document_without_requirement_rows_fails(root: Path) -> None:
    assert problems(root, document(rows=[])) == ["no requirement rows"]


@pytest.mark.parametrize(
    "leak",
    [
        "see /home/someone/evidence/report.json",
        "kept in ~/protokoll",
        "served at https://ci.example.org/run/1",
        "runner host build-01.internal",
        "address 10.20.30.40",
        "C:\\evidence\\report.json",
    ],
)
def test_a_path_host_name_or_address_fails(root: Path, leak: str) -> None:
    found = problems(root, document(extra=leak))
    assert len(found) == 1 and found[0].startswith("line ")
    assert "path, host name or address" in found[0]


def test_an_oversized_document_is_refused(root: Path) -> None:
    text = document(extra="x" * traceability.MAX_BYTES)
    assert problems(root, text) == [f"document larger than {traceability.MAX_BYTES} bytes"]


def test_the_command_fails_on_a_bad_document_and_passes_on_the_repository() -> None:
    good = subprocess.run(
        [sys.executable, str(SCRIPT), str(DOCUMENT), "--root", str(ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert good.returncode == 0, good.stdout + good.stderr
    assert "traceability: " in good.stdout


def test_the_command_reports_problems_with_exit_1(root: Path) -> None:
    path = root / "traceability.md"
    path.write_text(document(rows=[*ROWS, ("PLT-40", "Licenses", "by hand")]), "utf-8")
    bad = subprocess.run(
        [sys.executable, str(SCRIPT), str(path), "--root", str(root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == 1
    assert "PLT-40: no test reference" in bad.stderr


def test_the_command_refuses_a_missing_file_with_exit_2(root: Path) -> None:
    missing = subprocess.run(
        [sys.executable, str(SCRIPT), str(root / "none.md"), "--root", str(root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing.returncode == 2
