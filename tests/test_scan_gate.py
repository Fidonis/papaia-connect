"""The vulnerability gate of the image scan (ci/scan_gate.py, `make vulns`).

A CRITICAL or HIGH finding with a fix fails, one without a fix passes and is
listed; a fixable finding of a third-party image is waived only by a
countersigned entry for its digest of at most 14 days.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from scan_gate import Entry, evaluate, load_report, main

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "scan-gate"
FIXABLE = FIXTURES / "fixable.json"
NO_FIX = FIXTURES / "no-fix.json"
EXCEPTIONS = ROOT / "security" / "exceptions.yaml"
GATE = ROOT / "ci" / "scan_gate.py"

# Third-party images the repository pins (deploy/dev/test-live.sh, compose.yaml).
POSTGRES = "postgres@sha256:7e32e9833a6fb1c92c32552794cb6ed569d51b445a54907d35fc112ef39684db"
OPENBAO = "openbao/openbao@sha256:595c83b42614a4d2b044608e4593c05b019c5db25bc9c185d8fff3ac96c03ddd"
UNPINNED = "postgres@sha256:" + "ab" * 32
TODAY = datetime.datetime.now(datetime.UTC).date()
REASON = "Debian ships the fixed package; the upstream image is not rebuilt yet."


def run(capsys: pytest.CaptureFixture[str], *args: str | Path) -> tuple[int, str]:
    code = main([str(a) for a in args])
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def write_exceptions(path: Path, entries: list[dict[str, Any]]) -> Path:
    path.write_text(yaml.safe_dump({"version": 1, "exceptions": entries}), encoding="utf-8")
    return path


def entry(
    *,
    image: str = POSTGRES,
    vuln_id: str = "CVE-2099-10001",
    package: str = "libseeded1",
    added: datetime.date = TODAY,
    days: int = 14,
    approved_by: str = f"security officer, {TODAY.isoformat()}",
) -> dict[str, Any]:
    return {
        "image": image,
        "id": vuln_id,
        "package": package,
        "reason": REASON,
        "added": added,
        "expires": added + datetime.timedelta(days=days),
        "approved_by": approved_by,
    }


def third_party_report(tmp_path: Path, source: Path, image: str = POSTGRES) -> Path:
    """The seeded findings as a scan of a third-party image by digest."""
    data = json.loads(source.read_text(encoding="utf-8"))
    data["ArtifactName"] = image.replace("@", ":18.3@", 1)
    data["Metadata"]["RepoDigests"] = [image]
    data["Metadata"]["RepoTags"] = [image.split("@", maxsplit=1)[0] + ":18.3"]
    path = tmp_path / f"third-party-{source.name}"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# Seeded findings


def test_fixable_critical_and_high_findings_fail_and_are_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = run(capsys, "--no-fix", tmp_path / "no-fix.txt", FIXABLE)
    assert code == 1
    assert re.search(r"FAIL .*CRITICAL CVE-2099-10001 libseeded1 1\.0-1 \(fixed in", out)
    assert re.search(r"FAIL .*HIGH CVE-2099-10002 seededpkg 2\.0\.0 \(fixed in", out)
    # MEDIUM is counted, not gated
    assert "CVE-2099-10003" not in out
    assert "2 failing, 0 excepted, 0 without fix, 1 not gated" in out
    assert (tmp_path / "no-fix.txt").read_text(encoding="utf-8") == ""


def test_findings_without_a_fix_pass_and_each_is_one_report_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = run(capsys, "--no-fix", tmp_path / "no-fix.txt", NO_FIX)
    assert code == 0
    lines = (tmp_path / "no-fix.txt").read_text(encoding="utf-8").splitlines()
    assert lines == [
        "/dist/image.amd64.tar\tlinux/amd64\tCVE-2099-20001\tlibseeded2\t1.0-1\tCRITICAL",
        "/dist/image.amd64.tar\tlinux/amd64\tCVE-2099-20002\tseededpkg2\t2.0.0\tHIGH",
    ]
    assert re.search(r"no fix: .*CRITICAL CVE-2099-20001 libseeded2 1\.0-1 \(no fix\)", out)
    assert re.search(r"no fix: .*HIGH CVE-2099-20002 seededpkg2 2\.0\.0 \(no fix\)", out)
    assert "CVE-2099-20003" not in out  # LOW is counted, not listed
    assert "0 failing, 0 excepted, 2 without fix, 1 not gated" in out


def test_titles_and_descriptions_are_never_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    summary = tmp_path / "summary.md"
    _, out = run(capsys, "--no-fix", tmp_path / "n.txt", "--summary", summary, FIXABLE, NO_FIX)
    written = out + summary.read_text("utf-8") + (tmp_path / "n.txt").read_text("utf-8")
    assert "SEEDED-TITLE" not in written
    assert "SEEDED-DESCRIPTION" not in written


def test_the_own_image_is_named_by_its_digest_from_the_build_metadata(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    digest = "sha256:" + "c" * 64
    metadata = tmp_path / "image-metadata.json"
    metadata.write_text(json.dumps({"containerimage.digest": digest}), encoding="utf-8")
    code, _ = run(capsys, "--metadata", metadata, "--no-fix", tmp_path / "n.txt", NO_FIX)
    assert code == 0
    first = (tmp_path / "n.txt").read_text(encoding="utf-8").splitlines()[0]
    assert first.split("\t")[:2] == [f"ghcr.io/fidonis/papaia-connections@{digest}", "linux/amd64"]


@pytest.mark.parametrize(
    "metadata", ['{"containerimage.digest": "latest"}', "[]", "not json", "{}"]
)
def test_unusable_build_metadata_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], metadata: str
) -> None:
    path = tmp_path / "image-metadata.json"
    path.write_text(metadata, encoding="utf-8")
    code, _ = run(capsys, "--metadata", path, NO_FIX)
    assert code == 2


def test_the_summary_counts_per_image_and_platform_and_appends(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    summary = tmp_path / "summary.md"
    summary.write_text("earlier step\n", encoding="utf-8")
    arm = json.loads(NO_FIX.read_text(encoding="utf-8"))
    arm["ArtifactName"] = "/dist/image.arm64.tar"
    arm["Metadata"]["ImageConfig"]["architecture"] = "arm64"
    arm_path = tmp_path / "image.arm64.json"
    arm_path.write_text(json.dumps(arm), encoding="utf-8")
    code, _ = run(capsys, "--summary", summary, FIXABLE, arm_path)
    assert code == 1
    text = summary.read_text(encoding="utf-8")
    assert text.startswith("earlier step\n")
    assert "| Image | Platform | Failing | Excepted | Without fix | Not gated |" in text
    assert "| `/dist/image.amd64.tar` | linux/amd64 | 2 | 0 | 0 | 1 |" in text
    assert "| `/dist/image.arm64.tar` | linux/arm64 | 0 | 0 | 2 | 1 |" in text


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(SchemaVersion=1),
        lambda d: d.update(Results={}),
        lambda d: d["Results"][0]["Vulnerabilities"][0].update(Severity="SEVERE"),
        lambda d: d["Results"][0]["Vulnerabilities"][0].update(VulnerabilityID="x"),
        lambda d: d["Results"][0]["Vulnerabilities"][0].update(PkgName=""),
        lambda d: d["Results"][0]["Vulnerabilities"][0].update(FixedVersion=1),
        lambda d: d.pop("ArtifactName"),
    ],
    ids=["schema", "results", "severity", "id", "package", "fixed", "name"],
)
def test_an_invalid_report_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mutate: Any
) -> None:
    data = json.loads(FIXABLE.read_text(encoding="utf-8"))
    mutate(data)
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    code, _ = run(capsys, path)
    assert code == 2


def test_an_unreadable_report_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "bad.json"
    path.write_text("{", encoding="utf-8")
    assert run(capsys, path)[0] == 2
    assert run(capsys, tmp_path / "missing.json")[0] == 2


def test_report_values_cannot_start_a_workflow_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = json.loads(NO_FIX.read_text(encoding="utf-8"))
    data["Results"][0]["Vulnerabilities"][0]["InstalledVersion"] = "1.0\n::error::x\tz"
    path = tmp_path / "inject.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    code, out = run(capsys, "--no-fix", tmp_path / "n.txt", path)
    assert code == 0
    assert not any(line.startswith("::") for line in out.splitlines())
    first = (tmp_path / "n.txt").read_text(encoding="utf-8").splitlines()[0]
    assert first.split("\t")[4] == "1.0?::error::x?z"


# Third-party entries


def test_a_14_day_entry_for_the_scanned_digest_waives_exactly_that_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exceptions = write_exceptions(tmp_path / "e.yaml", [entry()])
    report = third_party_report(tmp_path, FIXABLE)
    code, out = run(capsys, "--exceptions", exceptions, report)
    assert code == 1  # the second fixable finding is not covered
    assert re.search(r"excepted: .*CVE-2099-10001 libseeded1", out)
    assert re.search(r"FAIL .*CVE-2099-10002 seededpkg", out)
    assert "1 failing, 1 excepted" in out


def test_entries_for_every_fixable_finding_let_the_scan_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exceptions = write_exceptions(
        tmp_path / "e.yaml",
        [entry(), entry(vuln_id="CVE-2099-10002", package="seededpkg")],
    )
    code, out = run(capsys, "--exceptions", exceptions, third_party_report(tmp_path, FIXABLE))
    assert code == 0
    assert "0 failing, 2 excepted" in out


def test_a_15_day_entry_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    exceptions = write_exceptions(tmp_path / "e.yaml", [entry(days=15)])
    code, out = run(capsys, "--exceptions", exceptions, third_party_report(tmp_path, FIXABLE))
    assert code == 2
    assert "more than 14 days" in out


@pytest.mark.parametrize("image", ["postgres:18.3", "postgres", "docker.io/library/postgres"])
def test_an_entry_without_a_digest_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], image: str
) -> None:
    exceptions = write_exceptions(tmp_path / "e.yaml", [entry(image=image)])
    code, out = run(capsys, "--exceptions", exceptions, third_party_report(tmp_path, FIXABLE))
    assert code == 2
    assert "digest" in out


def test_an_entry_for_another_pinned_digest_waives_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exceptions = write_exceptions(tmp_path / "e.yaml", [entry(image=OPENBAO)])
    code, out = run(capsys, "--exceptions", exceptions, third_party_report(tmp_path, FIXABLE))
    assert code == 1
    assert "2 failing, 0 excepted" in out


def test_an_entry_for_a_digest_that_is_no_longer_pinned_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exceptions = write_exceptions(tmp_path / "e.yaml", [entry(image=UNPINNED)])
    report = third_party_report(tmp_path, FIXABLE, image=UNPINNED)
    code, out = run(capsys, "--exceptions", exceptions, report)
    assert code == 2
    assert "not pinned" in out


def test_an_expired_entry_fails_the_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old = TODAY - datetime.timedelta(days=20)
    exceptions = write_exceptions(tmp_path / "e.yaml", [entry(added=old)])
    # even a scan without any finding fails while the expired entry is listed
    code, out = run(capsys, "--exceptions", exceptions, third_party_report(tmp_path, NO_FIX))
    assert code == 1
    assert "expired on" in out


def test_an_entry_valid_until_today_still_waives(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exceptions = write_exceptions(
        tmp_path / "e.yaml",
        [
            entry(added=TODAY - datetime.timedelta(days=14)),
            entry(vuln_id="CVE-2099-10002", package="seededpkg"),
        ],
    )
    code, _ = run(capsys, "--exceptions", exceptions, third_party_report(tmp_path, FIXABLE))
    assert code == 0


def test_a_14_day_entry_added_in_the_future_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A 14-day term that starts later would waive from today until it ends.
    later = TODAY + datetime.timedelta(days=280)
    exceptions = write_exceptions(
        tmp_path / "e.yaml",
        [
            entry(added=later, approved_by=f"security officer, {TODAY.isoformat()}"),
            entry(vuln_id="CVE-2099-10002", package="seededpkg"),
        ],
    )
    code, out = run(capsys, "--exceptions", exceptions, third_party_report(tmp_path, FIXABLE))
    assert code == 2
    assert "added in the future" in out
    assert "excepted:" not in out


def test_an_entry_waives_only_from_the_day_it_was_added(tmp_path: Path) -> None:
    report = load_report(third_party_report(tmp_path, FIXABLE))
    repo, digest = "docker.io/library/postgres", POSTGRES.split("@")[1]
    assert (repo, digest) in report.identities
    tomorrow = TODAY + datetime.timedelta(days=1)
    future = Entry(
        repo,
        digest,
        "CVE-2099-10001",
        "libseeded1",
        tomorrow,
        tomorrow + datetime.timedelta(days=14),
        approved=True,
    )
    verdict = evaluate(report, [future], TODAY)
    assert not verdict.excepted
    assert len(verdict.failing) == 2


@pytest.mark.parametrize(
    "approved_by",
    [
        "TODO",
        "none",
        "n/a",
        "security officer",
        "security officer, 25.11.2026",
        "security officer, 2026-13-01",
        "TODO, {today}",
        "security officer, {tomorrow}",
        "security officer, {before_added}",
    ],
)
def test_a_countersignature_needs_a_name_and_the_signing_date(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], approved_by: str
) -> None:
    added = TODAY - datetime.timedelta(days=3)
    value = approved_by.format(
        today=TODAY.isoformat(),
        tomorrow=(TODAY + datetime.timedelta(days=1)).isoformat(),
        before_added=(added - datetime.timedelta(days=1)).isoformat(),
    )
    exceptions = write_exceptions(tmp_path / "e.yaml", [entry(added=added, approved_by=value)])
    code, out = run(capsys, "--exceptions", exceptions, third_party_report(tmp_path, FIXABLE))
    assert code == 2
    assert "approved_by" in out
    assert "excepted:" not in out


@pytest.mark.parametrize("approved_by", ["pending", "pending security officer", "Pending"])
def test_a_pending_countersignature_is_accepted_and_waives_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], approved_by: str
) -> None:
    exceptions = write_exceptions(tmp_path / "e.yaml", [entry(approved_by=approved_by)])
    code, out = run(capsys, "--exceptions", exceptions, third_party_report(tmp_path, FIXABLE))
    assert code == 1
    assert "2 failing, 0 excepted" in out


def test_a_pending_entry_waives_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    exceptions = write_exceptions(
        tmp_path / "e.yaml", [entry(approved_by="pending security officer")]
    )
    code, out = run(capsys, "--exceptions", exceptions, third_party_report(tmp_path, FIXABLE))
    assert code == 1
    assert "pending countersignature" in out
    assert "2 failing, 0 excepted" in out


def test_an_entry_that_covers_a_finding_without_a_fix_fails_the_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exceptions = write_exceptions(
        tmp_path / "e.yaml", [entry(vuln_id="CVE-2099-20001", package="libseeded2")]
    )
    code, out = run(capsys, "--exceptions", exceptions, third_party_report(tmp_path, NO_FIX))
    assert code == 1
    assert "covers a finding without a fix" in out


@pytest.mark.parametrize(
    "image",
    [
        "ghcr.io/fidonis/papaia-connections@sha256:" + "c" * 64,
        "papaia-connections@sha256:" + "c" * 64,
    ],
)
def test_an_entry_for_the_own_image_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], image: str
) -> None:
    exceptions = write_exceptions(tmp_path / "e.yaml", [entry(image=image)])
    code, out = run(capsys, "--exceptions", exceptions, FIXABLE)
    assert code == 2
    assert "own image" in out


@pytest.mark.parametrize(
    "change",
    [
        {"extra": "x"},
        {"reason": "short"},
        {"id": "not an id"},
        {"package": "two words"},
        {"added": TODAY.isoformat()},  # quoted date
        {"expires": TODAY - datetime.timedelta(days=1)},
        {"approved_by": ""},
    ],
    ids=["unknown", "reason", "id", "package", "quoted-date", "before-added", "unsigned"],
)
def test_an_invalid_entry_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], change: dict[str, Any]
) -> None:
    data = entry() | change
    exceptions = write_exceptions(tmp_path / "e.yaml", [data])
    code, _ = run(capsys, "--exceptions", exceptions, FIXABLE)
    assert code == 2


@pytest.mark.parametrize("missing", ["image", "id", "package", "reason", "added", "expires"])
def test_an_entry_without_a_field_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    data = entry()
    del data[missing]
    exceptions = write_exceptions(tmp_path / "e.yaml", [data])
    assert run(capsys, "--exceptions", exceptions, FIXABLE)[0] == 2


@pytest.mark.parametrize(
    "text",
    [
        "version: 2\nexceptions: []\n",
        "version: 1\nexceptions: []\nignore: all\n",
        "version: 1\nexceptions: {}\n",
        "[]\n",
    ],
)
def test_an_invalid_exception_file_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    path = tmp_path / "e.yaml"
    path.write_text(text, encoding="utf-8")
    assert run(capsys, "--exceptions", path, FIXABLE)[0] == 2


def test_a_duplicate_entry_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    exceptions = write_exceptions(tmp_path / "e.yaml", [entry(), entry()])
    assert run(capsys, "--exceptions", exceptions, FIXABLE)[0] == 2


# The exception file of the repository


def test_the_exception_file_is_valid_empty_and_points_to_the_monthly_review(
    capsys: pytest.CaptureFixture[str],
) -> None:
    data = yaml.safe_load(EXCEPTIONS.read_text(encoding="utf-8"))
    assert data == {"version": 1, "exceptions": []}
    text = EXCEPTIONS.read_text(encoding="utf-8")
    assert "SECURITY.md#monthly-review" in text
    assert "14 days" in text
    assert "repository@sha256:" in text
    # the default file is read and lets the seeded findings without a fix pass
    assert run(capsys, NO_FIX)[0] == 0


# The self test of the CI job


def selftest(gate: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("MAKE")}
    return subprocess.run(
        ["make", "--no-print-directory", "scan-gate-selftest", f"SCAN_GATE={gate}"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )


def test_the_self_test_passes_with_the_gate() -> None:
    result = selftest(f"{sys.executable} {GATE}")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "scan-gate-selftest: ok" in result.stdout


@pytest.mark.parametrize("gate", ["true", "false"], ids=["passes-everything", "fails-everything"])
def test_the_self_test_fails_when_the_gate_stopped_gating(gate: str) -> None:
    result = selftest(gate)
    assert result.returncode != 0
    assert "scan-gate-selftest:" in result.stdout + result.stderr
