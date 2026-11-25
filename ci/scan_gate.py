"""Decide the image scan from complete Trivy JSON reports (`make vulns`).

The scanner writes every finding (all severities, fixed and unfixed); this
gate decides per report:

* CRITICAL or HIGH with a non-empty `FixedVersion`: fails, unless a
  countersigned third-party entry of `security/exceptions.yaml` covers it.
* CRITICAL or HIGH without `FixedVersion`: passes and is listed (output,
  `--no-fix` file, step summary); reviewed once a month (SECURITY.md,
  "Monthly review").
* MEDIUM, LOW, UNKNOWN: counted, not gated.

An entry of the exception file exists only for a third-party image whose
distribution ships the fix while the upstream image is not rebuilt yet: the
image by digest (`repository@sha256:<64 hex>`), id, package, reason, `added`,
`expires` (at most 14 days later) and the security officer's countersignature
(`approved_by`; `pending ...` waives nothing). The gate refuses an entry for
the own image, without a digest, with a longer term, or for a digest that no
file of the repository pins any more. An expired entry fails every run; an
entry that matches a finding without a fix fails the run too (remove it, the
report lists the finding).

Only ids, packages, versions and severities are printed; titles and
descriptions of the report never reach the log, the list or the summary.

    scan_gate.py [--exceptions FILE] [--root DIR] [--metadata FILE]
                 [--no-fix FILE] [--summary FILE] REPORT...

Exit codes: 0 nothing to act on, 1 failing findings or entries, 2 a report,
the build metadata or the exception file is unreadable or invalid.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EXCEPTIONS = REPO_ROOT / "security" / "exceptions.yaml"
OWN_IMAGE = "ghcr.io/fidonis/papaia-connections"
OWN_NAME = OWN_IMAGE.rsplit("/", 1)[1]
# The files whose image references count as pinned (`name:tag@sha256:...`).
PIN_FILES = ("Dockerfile", "Makefile")
PIN_DIRS = ("deploy",)

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
GATED = frozenset({"CRITICAL", "HIGH"})
MAX_DAYS = 14
MIN_REASON = 20
MAX_REPORT_BYTES = 256 * 1024 * 1024
MAX_SMALL_BYTES = 256 * 1024
MAX_ENTRIES = 200
TOP_FIELDS = frozenset({"version", "exceptions"})
ENTRY_FIELDS = ("image", "id", "package", "reason", "added", "expires", "approved_by")

VULN_ID = re.compile(r"\A[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9._:-]{1,80}\Z")
PACKAGE = re.compile(r"\A[^\s\x00-\x1f\x7f]{1,214}\Z")
# `approved_by`: `pending ...` until countersigned, then "<name>, YYYY-MM-DD".
SIGNATURE = re.compile(r"\A(?P<name>[^,\x00-\x1f\x7f]{2,150}), (?P<date>\d{4}-\d{2}-\d{2})\Z")
PLACEHOLDER_NAMES = frozenset({"-", "n/a", "na", "none", "nobody", "tbd", "todo", "unknown", "x"})
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
DIGEST_REF = re.compile(
    rf"\A(?P<repo>(?:[a-z0-9.-]+(?::[0-9]{{1,5}})?/)?{_COMPONENT}(?:/{_COMPONENT})*)"
    r"@(?P<digest>sha256:[0-9a-f]{64})\Z"
)
_PINNED_REF = re.compile(r"[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}")
_DIGEST = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_UNSAFE = re.compile(r"[^\x21-\x7e]")


class GateError(Exception):
    """A report, the build metadata or the exception file cannot be used."""


def clean(value: str, limit: int = 256) -> str:
    """One printable token: whitespace and control characters become `?`."""
    return _UNSAFE.sub("?", value)[:limit] or "-"


def clean_line(text: str) -> str:
    """A message on one line that cannot start a workflow command."""
    return re.sub(r"[\x00-\x1f\x7f]", "?", text)


def canonical_repository(repo: str) -> str:
    """`postgres` and `library/postgres` -> `docker.io/library/postgres`."""
    first, _, rest = repo.partition("/")
    if not rest or ("." not in first and ":" not in first and first != "localhost"):
        repo = f"docker.io/{repo}"
        first, _, rest = repo.partition("/")
    if first in ("docker.io", "index.docker.io", "registry-1.docker.io"):
        if "/" not in rest:
            rest = f"library/{rest}"
        return f"docker.io/{rest}"
    return repo


def split_reference(ref: str) -> tuple[str, str]:
    """`repo[:tag]@digest` -> (canonical repo, digest); ("", "") without a digest."""
    name, sep, digest = ref.partition("@")
    if not sep or not _DIGEST.match(digest):
        return "", ""
    head, _, last = name.rpartition("/")
    last = last.split(":", 1)[0]
    return canonical_repository(f"{head}/{last}" if head else last), digest


def _read(path: Path, limit: int) -> str:
    try:
        if path.stat().st_size > limit:
            raise GateError(f"{path}: larger than {limit} bytes")
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise GateError(f"{path}: {exc}") from exc


def _text(value: Any, where: str, *, required: bool = True, limit: int = 1024) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value) or len(value) > limit:
        raise GateError(f"{where}: expected a string of at most {limit} characters")
    return value


def _list(value: Any, where: str) -> list[Any]:
    """A JSON list; Trivy writes null or leaves the key out for none."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise GateError(f"{where} must be a list")
    return value


# --- reports ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Finding:
    vuln_id: str
    package: str
    installed: str
    severity: str
    fixed: str

    def describe(self) -> str:
        fix = f"fixed in {clean(self.fixed)}" if self.fixed else "no fix"
        return (
            f"{self.severity} {clean(self.vuln_id)} {clean(self.package)} "
            f"{clean(self.installed)} ({fix})"
        )


@dataclasses.dataclass
class Report:
    name: str
    platform: str
    identities: frozenset[tuple[str, str]]
    findings: list[Finding]
    label: str = ""


def _platform(metadata: dict[str, Any]) -> str:
    config = metadata.get("ImageConfig")
    if not isinstance(config, dict):
        return "-"
    parts = [config.get("os"), config.get("architecture"), config.get("variant")]
    words = [p for p in parts if isinstance(p, str) and p]
    return clean("/".join(words), 64) if words else "-"


def _finding(vuln: Any, at: str) -> Finding:
    if not isinstance(vuln, dict):
        raise GateError(f"{at} must be an object")
    vuln_id = _text(vuln.get("VulnerabilityID"), f"{at}.VulnerabilityID", limit=96)
    if not VULN_ID.match(vuln_id):
        raise GateError(f"{at}.VulnerabilityID: not a vulnerability id")
    severity = _text(vuln.get("Severity"), f"{at}.Severity", limit=16)
    if severity not in SEVERITIES:
        raise GateError(f"{at}.Severity: unknown severity {clean(severity, 16)}")
    return Finding(
        vuln_id=vuln_id,
        package=_text(vuln.get("PkgName"), f"{at}.PkgName", limit=256),
        installed=_text(vuln.get("InstalledVersion"), f"{at}.InstalledVersion", required=False),
        severity=severity,
        fixed=_text(vuln.get("FixedVersion"), f"{at}.FixedVersion", required=False),
    )


def load_report(path: Path) -> Report:
    try:
        data = json.loads(_read(path, MAX_REPORT_BYTES))
    except json.JSONDecodeError as exc:
        raise GateError(f"{path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("SchemaVersion") != 2:  # noqa: PLR2004
        raise GateError(f"{path}: not a Trivy JSON report of schema version 2")
    name = _text(data.get("ArtifactName"), f"{path}: ArtifactName", limit=512)
    metadata = data.get("Metadata") or {}
    if not isinstance(metadata, dict):
        raise GateError(f"{path}: Metadata must be an object")
    identities = {split_reference(name)}
    for i, ref in enumerate(_list(metadata.get("RepoDigests"), f"{path}: Metadata.RepoDigests")):
        identities.add(split_reference(_text(ref, f"{path}: Metadata.RepoDigests[{i}]")))
    identities.discard(("", ""))
    findings: list[Finding] = []
    for i, result in enumerate(_list(data.get("Results"), f"{path}: Results")):
        where = f"{path}: Results[{i}]"
        if not isinstance(result, dict):
            raise GateError(f"{where} must be an object")
        vulns = _list(result.get("Vulnerabilities"), f"{where}.Vulnerabilities")
        findings += [_finding(v, f"{where}.Vulnerabilities[{j}]") for j, v in enumerate(vulns)]
    label = "{}@{}".format(*min(identities)) if identities else clean(name, 512)
    return Report(name, _platform(metadata), frozenset(identities), findings, label)


def own_image_label(path: Path) -> str:
    """`ghcr.io/fidonis/papaia-connections@<index digest>` from the buildx metadata."""
    try:
        data = json.loads(_read(path, MAX_SMALL_BYTES))
    except json.JSONDecodeError as exc:
        raise GateError(f"{path}: {exc}") from exc
    digest = data.get("containerimage.digest") if isinstance(data, dict) else None
    if not isinstance(digest, str) or not _DIGEST.match(digest):
        raise GateError(f"{path}: containerimage.digest is not a sha256 digest")
    return f"{OWN_IMAGE}@{digest}"


# --- exceptions ------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Entry:
    repository: str
    digest: str
    vuln_id: str
    package: str
    added: datetime.date
    expires: datetime.date
    approved: bool

    def key(self) -> tuple[str, str, str, str]:
        return (self.repository, self.digest, self.vuln_id, self.package)

    def describe(self) -> str:
        return f"{self.vuln_id} {self.package} on {self.repository}@{self.digest}"


def _date(value: Any, where: str) -> datetime.date:
    # YAML reads an unquoted ISO date as a date; a quoted one stays text and is
    # refused, so a typo cannot become a string that never expires.
    if not isinstance(value, datetime.date) or isinstance(value, datetime.datetime):
        raise GateError(f"{where}: expected an unquoted date (YYYY-MM-DD)")
    return value


def _image(value: Any, where: str, pinned: set[tuple[str, str]]) -> tuple[str, str]:
    ref = _text(value, where, limit=300)
    match = DIGEST_REF.match(ref)
    if match is None:
        raise GateError(f"{where}: expected repository@sha256:<64 hex> (image digest)")
    repo = canonical_repository(match.group("repo"))
    if repo.rsplit("/", 1)[1] == OWN_NAME:
        raise GateError(f"{where}: no exception for the own image ({repo}); fix the finding")
    digest = match.group("digest")
    if (repo, digest) not in pinned:
        raise GateError(f"{where}: {repo}@{digest} is not pinned by any file of the repository")
    return repo, digest


def _approved(value: str, where: str, added: datetime.date, today: datetime.date) -> bool:
    """False for `pending ...`; True for "<name>, YYYY-MM-DD" signed between added and today."""
    if value.lower().startswith("pending"):
        return False
    match = SIGNATURE.match(value)
    if match is None:
        raise GateError(
            f'{where}: expected `pending` or "<name>, YYYY-MM-DD" of the countersignature'
        )
    if match.group("name").strip().lower() in PLACEHOLDER_NAMES:
        raise GateError(f"{where}: name the security officer who countersigned")
    try:
        signed = datetime.date.fromisoformat(match.group("date"))
    except ValueError as exc:
        raise GateError(f"{where}: {match.group('date')} is not a date") from exc
    if not added <= signed <= today:
        raise GateError(
            f"{where}: signed on {signed.isoformat()}, outside added ({added}) to today"
        )
    return True


def _entry(raw: Any, where: str, pinned: set[tuple[str, str]], today: datetime.date) -> Entry:
    if not isinstance(raw, dict):
        raise GateError(f"{where}: expected a mapping")
    unknown = sorted(str(k) for k in set(raw) - set(ENTRY_FIELDS))
    if unknown:
        raise GateError(f"{where}: unknown field(s) {', '.join(unknown)}")
    missing = [name for name in ENTRY_FIELDS if name not in raw]
    if missing:
        raise GateError(f"{where}: missing field(s) {', '.join(missing)}")
    vuln_id = _text(raw["id"], f"{where}.id", limit=96)
    if not VULN_ID.match(vuln_id):
        raise GateError(f"{where}.id: not a vulnerability id")
    package = _text(raw["package"], f"{where}.package", limit=214)
    if not PACKAGE.match(package):
        raise GateError(f"{where}.package: not a package name")
    if len(_text(raw["reason"], f"{where}.reason", limit=2000).strip()) < MIN_REASON:
        raise GateError(f"{where}.reason: at least {MIN_REASON} characters")
    approved_by = _text(raw["approved_by"], f"{where}.approved_by", limit=200).strip()
    added = _date(raw["added"], f"{where}.added")
    expires = _date(raw["expires"], f"{where}.expires")
    if added > today:
        # The term runs from `added`; a later date would waive from today on and
        # stretch the 14 days by everything before it.
        raise GateError(
            f"{where}.added: {added.isoformat()} is after today; an entry added in the future "
            "is refused, the 14 days run from the day it is written"
        )
    if expires < added:
        raise GateError(f"{where}: expires before it was added")
    if (expires - added).days > MAX_DAYS:
        raise GateError(f"{where}: valid for more than {MAX_DAYS} days")
    repo, digest = _image(raw["image"], f"{where}.image", pinned)
    return Entry(
        repo,
        digest,
        vuln_id,
        package,
        added,
        expires,
        approved=_approved(approved_by, f"{where}.approved_by", added, today),
    )


def load_exceptions(path: Path, pinned: set[tuple[str, str]], today: datetime.date) -> list[Entry]:
    """Validate the file; expiry is judged in evaluate() so that it is reported."""
    try:
        data = yaml.safe_load(_read(path, MAX_SMALL_BYTES))
    except yaml.YAMLError as exc:
        raise GateError(f"{path}: {clean_line(str(exc))}") from exc
    if not isinstance(data, dict):
        raise GateError(f"{path}: expected a mapping with version and exceptions")
    unknown = sorted(str(k) for k in set(data) - TOP_FIELDS)
    if unknown:
        raise GateError(f"{path}: unknown field(s) {', '.join(unknown)}")
    if data.get("version") != 1:
        raise GateError(f"{path}: version must be 1")
    raw_entries = data.get("exceptions")
    if raw_entries is None:
        raw_entries = []
    if not isinstance(raw_entries, list) or len(raw_entries) > MAX_ENTRIES:
        raise GateError(f"{path}: exceptions must be a list of at most {MAX_ENTRIES} entries")
    entries: list[Entry] = []
    for i, raw in enumerate(raw_entries):
        entry = _entry(raw, f"{path}: exceptions[{i}]", pinned, today)
        if any(entry.key() == e.key() for e in entries):
            raise GateError(f"{path}: exceptions[{i}]: duplicate of an earlier entry")
        entries.append(entry)
    return entries


def pinned_images(root: Path) -> set[tuple[str, str]]:
    """(repository, digest) of every image reference with a digest in the repository's files."""
    paths = [root / name for name in PIN_FILES]
    for directory in PIN_DIRS:
        paths += sorted(p for p in (root / directory).rglob("*") if p.is_file())
    pinned: set[tuple[str, str]] = set()
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue  # an absent or binary file pins nothing
        pinned |= {split_reference(ref) for ref in _PINNED_REF.findall(text)}
    pinned.discard(("", ""))
    return pinned


# --- decision --------------------------------------------------------------------------


@dataclasses.dataclass
class Verdict:
    report: Report
    failing: list[tuple[Finding, bool]] = dataclasses.field(default_factory=list)
    excepted: list[Finding] = dataclasses.field(default_factory=list)
    unfixed: list[Finding] = dataclasses.field(default_factory=list)
    misused: list[Entry] = dataclasses.field(default_factory=list)
    not_gated: int = 0

    @property
    def ok(self) -> bool:
        return not self.failing and not self.misused


def evaluate(report: Report, entries: list[Entry], today: datetime.date) -> Verdict:
    verdict = Verdict(report)
    current = [e for e in entries if e.added <= today <= e.expires]
    for finding in report.findings:
        if finding.severity not in GATED:
            verdict.not_gated += 1
            continue
        matching = [
            e
            for e in current
            if (e.repository, e.digest) in report.identities
            and e.vuln_id == finding.vuln_id
            and e.package == finding.package
        ]
        if not finding.fixed:
            verdict.unfixed.append(finding)
            verdict.misused += [e for e in matching if e not in verdict.misused]
        elif any(e.approved for e in matching):
            verdict.excepted.append(finding)
        else:
            verdict.failing.append((finding, bool(matching)))
    return verdict


def no_fix_lines(verdicts: list[Verdict]) -> list[str]:
    """image or digest, platform, id, package, installed version, severity (tab-separated)."""
    return [
        "\t".join(
            (
                v.report.label,
                v.report.platform,
                clean(f.vuln_id),
                clean(f.package),
                clean(f.installed),
                f.severity,
            )
        )
        for v in verdicts
        for f in v.unfixed
    ]


def summary_text(verdicts: list[Verdict], expired: list[Entry]) -> str:
    lines = [
        "### Image scan",
        "",
        "| Image | Platform | Failing | Excepted | Without fix | Not gated |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for v in verdicts:
        lines.append(
            f"| `{v.report.label.replace('`', '?')}` | {v.report.platform.replace('|', '?')} "
            f"| {len(v.failing)} | {len(v.excepted)} | {len(v.unfixed)} | {v.not_gated} |"
        )
    lines += [
        "",
        "CRITICAL and HIGH findings without a fix do not fail the scan; they are listed in "
        "`no-fix.txt` of the artifact `scan-report` and reviewed monthly (SECURITY.md).",
    ]
    if expired:
        lines += ["", f"Expired exceptions: {len(expired)} (each fails the run)."]
    return "\n".join(lines) + "\n"


def _print_verdict(v: Verdict) -> None:
    label = f"{v.report.label} {v.report.platform}"
    for finding in v.unfixed:
        print(f"no fix: {label} {finding.describe()}")
    for finding in v.excepted:
        print(f"excepted: {label} {finding.describe()}")
    for finding, pending in v.failing:
        note = " (exception pending countersignature)" if pending else ""
        print(f"FAIL {label} {finding.describe()}{note}", file=sys.stderr)
    for entry in v.misused:
        print(
            f"FAIL exception {entry.describe()} covers a finding without a fix; "
            "remove the entry, the report lists the finding",
            file=sys.stderr,
        )
    print(
        f"{label}: {len(v.failing)} failing, {len(v.excepted)} excepted, "
        f"{len(v.unfixed)} without fix, {v.not_gated} not gated"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("reports", nargs="+", type=Path, help="Trivy JSON reports")
    parser.add_argument("--exceptions", type=Path, default=DEFAULT_EXCEPTIONS)
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="repository that pins images")
    parser.add_argument(
        "--metadata", type=Path, help="buildx metadata of the own image (names it by digest)"
    )
    parser.add_argument("--no-fix", type=Path, help="write the findings without a fix here")
    parser.add_argument("--summary", type=Path, help="append the counts (GITHUB_STEP_SUMMARY)")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    today = datetime.datetime.now(datetime.UTC).date()
    try:
        reports = [load_report(path) for path in args.reports]
        if args.metadata is not None:
            own = own_image_label(args.metadata)
            for report in reports:
                if not report.identities:
                    report.label = own
        entries = load_exceptions(args.exceptions, pinned_images(args.root), today)
    except GateError as exc:
        print(f"scan gate: {clean_line(str(exc))}", file=sys.stderr)
        return 2

    verdicts = [evaluate(report, entries, today) for report in reports]
    expired = [e for e in entries if e.expires < today]
    for verdict in verdicts:
        _print_verdict(verdict)
    for entry in expired:
        print(
            f"FAIL exception {entry.describe()} expired on {entry.expires.isoformat()}",
            file=sys.stderr,
        )
    for entry in entries:
        if not entry.approved and entry.expires >= today:
            print(f"exception pending countersignature: {entry.describe()}")

    if args.no_fix is not None:
        args.no_fix.write_text("".join(f"{x}\n" for x in no_fix_lines(verdicts)), "utf-8")
    if args.summary is not None:
        with args.summary.open("a", encoding="utf-8") as handle:
            handle.write(summary_text(verdicts, expired))
    return 0 if all(v.ok for v in verdicts) and not expired else 1


if __name__ == "__main__":
    sys.exit(main())
