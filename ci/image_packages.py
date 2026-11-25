"""Check that the Debian packages of a built image are at least the fixed versions.

The final image takes some Debian packages from the security archive before
the base image carries them (Dockerfile, final stage). The record
`deploy/fixed-packages.json` names each package, its lowest fixed version and
the findings it closes; `make image-packages` lists the packages of the image
of every platform with `dpkg-query` and pipes the list into this check:

    dpkg-query -W -f '${Package} ${Version}\\n' | python ci/image_packages.py \\
        --record deploy/fixed-packages.json --platform linux/amd64

Versions are compared by the rules of Debian policy (epoch, upstream version,
revision; `~` sorts before everything). Exit code 0 when every recorded
package is installed in at least its fixed version, 1 with one line per
missing or older package, 2 on a usage error or a malformed record or list.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

# Debian policy 5.6.1 (package name) and 5.6.12 (version), bounded in length.
_NAME = re.compile(r"^[a-z0-9][a-z0-9+.-]{1,99}$")
_VERSION = re.compile(r"^(?:[0-9]{1,9}:)?[0-9][A-Za-z0-9.+~-]{0,127}$")
_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,9}$")
_ENTRY_FIELDS = {"name", "minimum", "fixes"}


class RecordError(ValueError):
    """The record or the package list does not have the expected form."""


@dataclass(frozen=True)
class Fixed:
    name: str
    minimum: str
    fixes: tuple[str, ...]


def _order(char: str) -> int:
    """Sort weight of one character of a non-digit part (Debian policy)."""
    if char == "~":
        return -1
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def _compare_part(left: str, right: str) -> int:
    """Compare an upstream version or a revision by the dpkg algorithm."""
    i = j = 0
    while i < len(left) or j < len(right):
        # Non-digit prefix, character by character; the end sorts before
        # everything but `~`.
        while (i < len(left) and not left[i].isdigit()) or (
            j < len(right) and not right[j].isdigit()
        ):
            a = _order(left[i]) if i < len(left) and not left[i].isdigit() else 0
            b = _order(right[j]) if j < len(right) and not right[j].isdigit() else 0
            if a != b:
                return -1 if a < b else 1
            i += 1
            j += 1
        # Digit run, compared as a number.
        start_i, start_j = i, j
        while i < len(left) and left[i].isdigit():
            i += 1
        while j < len(right) and right[j].isdigit():
            j += 1
        a_num = int(left[start_i:i] or "0")
        b_num = int(right[start_j:j] or "0")
        if a_num != b_num:
            return -1 if a_num < b_num else 1
    return 0


def _split(version: str) -> tuple[int, str, str]:
    epoch, _, rest = version.partition(":") if ":" in version else ("", "", version)
    upstream, sep, revision = rest.rpartition("-")
    if not sep:
        upstream, revision = rest, ""
    return int(epoch or "0"), upstream, revision


def compare_versions(left: str, right: str) -> int:
    """-1, 0 or 1 as the Debian version `left` sorts before, equal to or after `right`."""
    for version in (left, right):
        if not _VERSION.match(version):
            raise RecordError(f"not a Debian version: {version!r}")
    l_epoch, l_upstream, l_revision = _split(left)
    r_epoch, r_upstream, r_revision = _split(right)
    if l_epoch != r_epoch:
        return -1 if l_epoch < r_epoch else 1
    return _compare_part(l_upstream, r_upstream) or _compare_part(l_revision, r_revision)


def load_record(text: str) -> list[Fixed]:
    """The fixed packages of the record; unknown fields and bad values are refused."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RecordError(f"record is not JSON: {exc}") from exc
    if not isinstance(data, dict) or set(data) != {"packages"}:
        raise RecordError("record must be an object with the single field 'packages'")
    entries = data["packages"]
    if not isinstance(entries, list) or not entries:
        raise RecordError("'packages' must be a non-empty list")
    fixed: list[Fixed] = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != _ENTRY_FIELDS:
            raise RecordError(f"entry must have exactly the fields {sorted(_ENTRY_FIELDS)}")
        name, minimum, fixes = entry["name"], entry["minimum"], entry["fixes"]
        if not isinstance(name, str) or not _NAME.match(name):
            raise RecordError(f"not a Debian package name: {name!r}")
        if not isinstance(minimum, str) or not _VERSION.match(minimum):
            raise RecordError(f"{name}: not a Debian version: {minimum!r}")
        if (
            not isinstance(fixes, list)
            or not fixes
            or not all(isinstance(f, str) and _CVE.match(f) for f in fixes)
        ):
            raise RecordError(f"{name}: 'fixes' must list CVE ids")
        if any(f.name == name for f in fixed):
            raise RecordError(f"{name}: listed twice")
        fixed.append(Fixed(name, minimum, tuple(fixes)))
    return fixed


def parse_installed(lines: TextIO, limit: int = 10_000) -> dict[str, str]:
    """Package name to version from `dpkg-query -W -f '${Package} ${Version}\\n'`."""
    installed: dict[str, str] = {}
    for number, raw in enumerate(lines, start=1):
        if number > limit:
            raise RecordError(f"package list longer than {limit} lines")
        text = raw.strip()
        if not text:
            continue
        name, _, version = text.partition(" ")
        if not _NAME.match(name) or not _VERSION.match(version):
            raise RecordError(f"line {number} is not '<package> <version>': {text[:200]!r}")
        installed[name] = version
    return installed


def check(fixed: list[Fixed], installed: dict[str, str]) -> list[str]:
    """One line per recorded package that is missing or older than its fixed version."""
    problems = []
    for entry in fixed:
        have = installed.get(entry.name)
        closes = ", ".join(entry.fixes)
        if have is None:
            problems.append(f"{entry.name}: not installed (fixed in {entry.minimum}, {closes})")
        elif compare_versions(have, entry.minimum) < 0:
            problems.append(f"{entry.name}: {have} is older than {entry.minimum} ({closes})")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--platform", required=True)
    args = parser.parse_args(argv)
    try:
        fixed = load_record(args.record.read_text(encoding="utf-8"))
        installed = parse_installed(sys.stdin)
        problems = check(fixed, installed)
    except (OSError, RecordError) as exc:
        print(f"image-packages: {exc}", file=sys.stderr)
        return 2
    for problem in problems:
        print(f"{args.platform}: {problem}")
    if problems:
        return 1
    for entry in fixed:
        print(f"{args.platform}: {entry.name} {installed[entry.name]} >= {entry.minimum}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
