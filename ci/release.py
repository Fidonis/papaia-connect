"""Release gate of the repository, run by `make publish` before anything is pushed.

    uv run --locked python ci/release.py check --tag v0.1.0
    uv run --locked python ci/release.py recorded-digest --tag v0.1.0
    uv run --locked python ci/release.py compare --tag v0.1.0 --metadata dist/image-metadata.json

`check` refuses a tag that is not `vX.Y.Z` of the version in pyproject.toml
and the Dockerfile default, a CHANGELOG without a dated, non-empty section of
that version or with an internal ticket id, a decision record that is not
accepted, and an exception whose countersignature is pending.

The digest of the image is recorded before the tag is pushed: whoever cuts the
release builds the release commit with `make image VERSION=X.Y.Z` and writes
the index digest into the message of the annotated tag as the trailer
`Image-Digest: sha256:<hex>`. `compare` refuses a build whose digest differs.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from datetime import date
from pathlib import Path

TAG = re.compile(r"v(\d+\.\d+\.\d+)")
VERSION = re.compile(r"\d+\.\d+\.\d+")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
TRAILER = re.compile(r"^Image-Digest:[ \t]*(\S+)[ \t]*$", re.MULTILINE)
DOCKER_ARG = re.compile(r"^ARG VERSION=(\S+)$", re.MULTILINE)
SECTION = re.compile(r"^## \[(?P<version>[^\]]+)\](?: - (?P<date>\S+))?[ \t]*$", re.MULTILINE)
# Ids of the internal plan (tickets, requirements, findings, decisions); they
# mean nothing to a reader of the release notes. Algorithm names such as
# SHA-256 or ML-KEM-1024 have other prefixes.
INTERNAL_ID = re.compile(
    r"\b(?:CONN|CONNECTIONS|MEB|ME|KIT|CORE|TOOLS|FLOW|FLO|ASSIST|ASSISTANT|ASS|STUDIO|DATA"
    r"|PLT|ISB|EXI|EXK|LIZ|E2E|E)-R?\d+\b"
)
STATUS = re.compile(r"^Status:[ \t]*(.*)$", re.MULTILINE)
EXCEPTION_FILES = ("license-exceptions.toml", "static-exceptions.toml")
MAX_TAG = 32


class ReleaseError(ValueError):
    """The release cannot go ahead; the text says why."""


def release_version(tag: str) -> str:
    """The version of a tag `vX.Y.Z`; anything else is refused."""
    match = TAG.fullmatch(tag) if len(tag) <= MAX_TAG else None
    if match is None:
        raise ReleaseError(f"tag {tag!r} is not of the form vX.Y.Z")
    return match.group(1)


def project_version(root: Path) -> str:
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    version = data.get("project", {}).get("version")
    return version if isinstance(version, str) else ""


def dockerfile_version(root: Path) -> str:
    match = DOCKER_ARG.search((root / "Dockerfile").read_text(encoding="utf-8"))
    return match.group(1) if match else ""


def version_problems(root: Path, tag: str) -> list[str]:
    version = release_version(tag)
    found = []
    project = project_version(root)
    if project != version or not VERSION.fullmatch(project):
        found.append(f"pyproject.toml has version {project!r}, the tag needs {version!r}")
    docker = dockerfile_version(root)
    if docker != version:
        found.append(f"Dockerfile has ARG VERSION={docker!r}, the tag needs {version!r}")
    return found


def changelog_problems(root: Path, tag: str) -> list[str]:
    version = release_version(tag)
    path = root / "CHANGELOG.md"
    if not path.is_file():
        return ["CHANGELOG.md is missing"]
    text = path.read_text(encoding="utf-8")
    found = []
    sections = list(SECTION.finditer(text))
    own = [s for s in sections if s.group("version") == version]
    if len(own) != 1:
        found.append(f"CHANGELOG.md needs exactly one section '## [{version}] - YYYY-MM-DD'")
    else:
        section = own[0]
        try:
            date.fromisoformat(section.group("date") or "")
        except ValueError:
            found.append(f"CHANGELOG.md: the section of {version} has no valid date")
        following = [s.start() for s in sections if s.start() > section.start()]
        body = text[section.end() : following[0] if following else len(text)]
        if not body.strip():
            found.append(f"CHANGELOG.md: the section of {version} is empty")
    match = INTERNAL_ID.search(text)
    if match:
        found.append(f"CHANGELOG.md names the internal id {match.group(0)!r}")
    return found


def decision_problems(root: Path) -> list[str]:
    """Open decisions: no release while one is proposed or a countersignature is pending."""
    found = []
    for adr in sorted((root / "docs" / "adr").glob("*.md")):
        match = STATUS.search(adr.read_text(encoding="utf-8"))
        status = match.group(1).strip().lower() if match else ""
        if not status.startswith("accepted") or "pending" in status:
            found.append(f"docs/adr/{adr.name}: status {status or 'missing'!r}, needs accepted")
    for name in EXCEPTION_FILES:
        path = root / name
        if not path.is_file():
            continue
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        for entry in data.get("exception", []):
            if "pending" in str(entry.get("approved_by", "")).lower():
                found.append(f"{name}: an exception's countersignature is pending")
                break
    return found


def problems(root: Path, tag: str) -> list[str]:
    """Everything that stops the release of `tag`; empty when it may go ahead."""
    try:
        release_version(tag)
    except ReleaseError as exc:
        return [str(exc)]
    return [
        *version_problems(root, tag),
        *changelog_problems(root, tag),
        *decision_problems(root),
    ]


def _git(root: Path, *args: str) -> str:
    result = subprocess.run(  # noqa: S603 - fixed program, the tag is checked
        ["git", *args],  # noqa: S607
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout if result.returncode == 0 else ""


def recorded_digest(root: Path, tag: str) -> str:
    """The `Image-Digest:` trailer of the annotated tag; exactly one valid digest."""
    release_version(tag)
    ref = f"refs/tags/{tag}"
    kind = _git(root, "cat-file", "-t", ref).strip()
    if not kind:
        raise ReleaseError(f"tag {tag} does not exist")
    if kind != "tag":
        raise ReleaseError(f"tag {tag} is not an annotated tag; it records no image digest")
    message = _git(root, "for-each-ref", "--format=%(contents)", ref)
    values = TRAILER.findall(message)
    if len(values) != 1:
        raise ReleaseError(f"tag {tag} needs exactly one line 'Image-Digest: sha256:<hex>'")
    if not DIGEST.fullmatch(values[0]):
        raise ReleaseError(f"tag {tag}: {values[0]!r} is not a sha256 digest")
    return str(values[0])


def built_digest(metadata: Path) -> str:
    try:
        data = json.loads(metadata.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ReleaseError(f"{metadata}: not readable ({type(exc).__name__})") from None
    digest = data.get("containerimage.digest") if isinstance(data, dict) else None
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise ReleaseError(f"{metadata}: no image digest")
    return digest


def compare(root: Path, tag: str, metadata: Path) -> list[str]:
    """Empty when the built image is the one recorded in the tag."""
    try:
        recorded = recorded_digest(root, tag)
        built = built_digest(metadata)
    except ReleaseError as exc:
        return [str(exc)]
    if built != recorded:
        return [f"built digest {built} differs from the recorded {recorded}"]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("command", choices=("check", "recorded-digest", "compare"))
    parser.add_argument("--tag", required=True)
    parser.add_argument("--metadata", type=Path)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args(argv)
    root: Path = args.root
    if args.command == "recorded-digest":
        try:
            print(recorded_digest(root, args.tag))  # noqa: T201
        except ReleaseError as exc:
            print(f"release: {exc}", file=sys.stderr)  # noqa: T201
            return 1
        return 0
    if args.command == "compare":
        if args.metadata is None:
            parser.error("compare needs --metadata")
        found = compare(root, args.tag, args.metadata)
    else:
        found = problems(root, args.tag)
    for problem in found:
        print(f"release: {problem}", file=sys.stderr)  # noqa: T201
    if found:
        return 1
    print(f"release {args.tag}: {args.command} passed")  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main())
