"""The CI definition: mandatory checks, pinned inputs, kit binding and notices."""

import hashlib
import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
MAKEFILE = ROOT / "Makefile"
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}\b")
COMMIT_PIN = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")

# Mandatory checks of every module repository and the make target each runs.
MANDATORY = {
    "lint": "lint-style",
    "typecheck": "typecheck",
    "test": "test",
    "conformance": "check-static",
    "image": "image",
    "licenses": "check-licenses",
    "vulnerabilities": "vulns",
    "secrets": "secrets",
    "words": "check-words",
    "pr-title": "check-pr-title",
}


def workflow() -> dict[str, Any]:
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def make_targets() -> set[str]:
    text = MAKEFILE.read_text(encoding="utf-8")
    return set(re.findall(r"^([a-zA-Z0-9_-]+):(?!=)", text, re.MULTILINE))


def run_lines(job: dict[str, Any]) -> list[str]:
    return [str(step["run"]).strip() for step in job.get("steps", []) if "run" in step]


def test_every_mandatory_check_is_a_job_running_its_make_target() -> None:
    jobs = workflow()["jobs"]
    for name, target in MANDATORY.items():
        assert name in jobs, f"job {name} missing"
        made = [
            t
            for line in run_lines(jobs[name])
            for t in line.split()[1:]
            if line.startswith("make ")
        ]
        assert target in made, f"job {name} does not run make {target}"


def test_every_make_target_of_the_workflow_exists() -> None:
    targets = make_targets()
    for name, job in workflow()["jobs"].items():
        for line in run_lines(job):
            assert line.startswith("make "), f"job {name}: steps run make targets only: {line!r}"
            for target in line.split()[1:]:
                assert target in targets, f"job {name}: no make target {target}"


def test_actions_are_pinned_to_a_commit() -> None:
    for name, job in workflow()["jobs"].items():
        for step in job.get("steps", []):
            if "uses" in step:
                assert COMMIT_PIN.match(step["uses"]), f"job {name}: {step['uses']} not pinned"


def test_workflow_rights_are_read_only_except_publishing_on_a_tag() -> None:
    data = workflow()
    assert data["permissions"] == {"contents": "read"}
    for name, job in data["jobs"].items():
        if name == "publish":
            assert job["if"] == "startsWith(github.ref, 'refs/tags/v')"
            assert job["permissions"] == {"contents": "read", "packages": "write"}
        else:
            assert "permissions" not in job, f"job {name} widens the rights"


def test_the_pr_title_reaches_the_check_through_the_environment_only() -> None:
    for name, job in workflow()["jobs"].items():
        for line in run_lines(job):
            assert "${{" not in line, f"job {name}: expression inside a shell line"


def referenced_images() -> list[tuple[str, str]]:
    found = []
    for path in [ROOT / "Dockerfile", *ROOT.glob("deploy/**/Dockerfile")]:
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.match(r"\s*FROM\s+(\S+)", line) or re.search(r"COPY\s+--from=(\S+/\S+)", line)
            if m:
                found.append((path.name, m.group(1)))
    for path in ROOT.glob("deploy/**/compose.yaml"):
        for m in re.finditer(r"^\s*image:\s*(\S+)", path.read_text(encoding="utf-8"), re.M):
            found.append((path.name, m.group(1)))
    for m in re.finditer(
        r"^[A-Z_]+_IMAGE\s*:?=\s*(\S+)", MAKEFILE.read_text(encoding="utf-8"), re.M
    ):
        found.append(("Makefile", m.group(1)))
    return found


def test_every_container_image_is_pinned_by_digest() -> None:
    images = referenced_images()
    assert any(where == "Makefile" for where, _ in images), "tool images of the CI missing"
    for where, image in images:
        assert DIGEST.search(image), f"{where}: {image} has no digest"


def kit_lock() -> dict[str, Any]:
    return tomllib.loads((ROOT / "kit.lock").read_text(encoding="utf-8"))


def test_the_vendored_kit_matches_kit_lock_and_uv_lock() -> None:
    lock = kit_lock()
    version = lock["version"]
    assert lock["files"], "kit.lock names no file"
    for entry in lock["files"]:
        path = ROOT / "vendor" / "papaia-kit" / version / entry["name"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"], path
    vendored = {p.name for p in (ROOT / "vendor" / "papaia-kit" / version).iterdir()}
    assert vendored == {entry["name"] for entry in lock["files"]}
    uv_lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    kit = [p for p in uv_lock["package"] if p["name"] == "papaia-kit"]
    assert [p["version"] for p in kit] == [version]


def test_the_image_carries_the_kit_version_label() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert f'org.opencontainers.image.papaia-kit="{kit_lock()["version"]}"' in dockerfile


def test_the_image_ships_license_and_notice_files() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    notices = "/usr/share/licenses/papaia-connections/"
    for name in ("LICENSE", "THIRD_PARTY_LICENSES.md", "texts/"):
        assert re.search(rf"^COPY .*{re.escape(notices + name)}\s*$", dockerfile, re.M), name
    assert 'org.opencontainers.image.licenses="MIT"' in dockerfile


@pytest.mark.parametrize("undecided", ["TBD", "to be decided", "undecided", "unentschieden"])
def test_the_license_is_decided(undecided: str) -> None:
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert text.startswith("MIT License")
    assert undecided.lower() not in text.lower()
