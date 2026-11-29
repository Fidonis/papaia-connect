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


# Release build record of the kit this repository binds: version, commit,
# SOURCE_DATE_EPOCH and the SHA-256 of the wheel of that build: the release
# v0.1.0 of the kit (its kit.lock).
KIT_RELEASE = {
    "version": "0.1.0",
    "commit": "b0d9d819b7eef89ad3efd3c9916d604c776663dc",
    "source_date_epoch": 1795884962,
    "files": {
        "papaia_kit-0.1.0-py3-none-any.whl": (
            "e95ed57af96e1514b4cc3e5f773aa5b0ffb00478c741c2237833a1b55689a7e2"
        ),
    },
}


def test_kit_lock_is_the_release_build_record_of_the_bound_kit() -> None:
    lock = kit_lock()
    assert lock["version"] == KIT_RELEASE["version"]
    assert lock["commit"] == KIT_RELEASE["commit"]
    assert lock["source_date_epoch"] == KIT_RELEASE["source_date_epoch"]
    assert {entry["name"]: entry["sha256"] for entry in lock["files"]} == KIT_RELEASE["files"]


def test_the_vendored_kit_files_are_the_release_build_files() -> None:
    folder = ROOT / "vendor" / "papaia-kit"
    assert {p.name for p in folder.iterdir()} == {KIT_RELEASE["version"]}
    files = KIT_RELEASE["files"]
    assert isinstance(files, dict)
    for name, sha256 in files.items():
        path = folder / str(KIT_RELEASE["version"]) / name
        assert hashlib.sha256(path.read_bytes()).hexdigest() == sha256, path


def test_uv_lock_binds_the_release_build_wheel() -> None:
    uv_lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    [kit] = [p for p in uv_lock["package"] if p["name"] == "papaia-kit"]
    version = KIT_RELEASE["version"]
    wheel = f"papaia_kit-{version}-py3-none-any.whl"
    assert kit["version"] == version
    assert kit["source"] == {"path": f"vendor/papaia-kit/{version}/{wheel}"}
    files = KIT_RELEASE["files"]
    assert isinstance(files, dict)
    assert kit["wheels"] == [{"filename": wheel, "hash": f"sha256:{files[wheel]}"}]
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert f"papaia-kit=={version}" in pyproject["project"]["dependencies"]
    source = pyproject["tool"]["uv"]["sources"]["papaia-kit"]
    assert source == {"path": f"vendor/papaia-kit/{version}/{wheel}"}


def test_the_conformance_job_checks_the_error_codes_against_the_kit() -> None:
    lines = run_lines(workflow()["jobs"]["conformance"])
    assert any("check-error-codes" in line.split() for line in lines)
    lint = re.search(r"^lint:(.*?)##", MAKEFILE.read_text(encoding="utf-8"), re.M | re.S)
    assert lint and "check-error-codes" in lint.group(1).split()


def test_the_kit_is_listed_under_its_license_without_a_notice_duty() -> None:
    """Kit 0.1.0 is MIT licensed and ships no NOTICE file; the list follows the lock."""
    version = kit_lock()["version"]
    third = (ROOT / "THIRD_PARTY_LICENSES.md").read_text(encoding="utf-8")
    [row] = [line for line in third.splitlines() if line.startswith("| papaia-kit |")]
    cells = [cell.strip() for cell in row.strip("|").split("|")]
    assert cells[1:3] == [version, "MIT"], cells
    assert "NOTICE" not in cells[-1]


def test_the_image_builds_use_the_buildkit_of_the_makefile() -> None:
    """The release digest is built locally (make release-builder) with the BuildKit of the CI."""
    makefile = MAKEFILE.read_text(encoding="utf-8")
    [pinned] = re.findall(r"^BUILDKIT_IMAGE := (\S+)$", makefile, re.MULTILINE)
    assert re.fullmatch(r"moby/buildkit:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}", pinned)
    data = workflow()
    assert data["env"]["BUILDKIT_IMAGE"] == pinned
    for name in ("image", "publish"):
        steps = data["jobs"][name]["steps"]
        [step] = [s for s in steps if "setup-buildx-action" in s.get("uses", "")]
        assert step["with"]["driver-opts"] == "image=${{ env.BUILDKIT_IMAGE }}", name
    assert "release-builder" in make_targets()


def test_the_image_carries_the_kit_version_label() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert f'org.opencontainers.image.papaia-kit="{kit_lock()["version"]}"' in dockerfile


def test_the_image_ships_license_and_notice_files() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    notices = "/usr/share/licenses/papaia-connect/"
    for name in ("LICENSE", "THIRD_PARTY_LICENSES.md", "texts/"):
        assert re.search(rf"^COPY .*{re.escape(notices + name)}\s*$", dockerfile, re.M), name
    assert 'org.opencontainers.image.licenses="MIT"' in dockerfile


@pytest.mark.parametrize("undecided", ["TBD", "to be decided", "undecided", "unentschieden"])
def test_the_license_is_decided(undecided: str) -> None:
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert text.startswith("MIT License")
    assert undecided.lower() not in text.lower()


# Suites against live backends: job name and make target; each starts its own
# throw-away containers, so a job needs nothing but docker on the runner.
LIVE_SUITES = {"test-live": "test-live", "test-hsm": "test-hsm", "test-s3": "test-s3"}
LIVE_SCRIPTS = [
    ROOT / "deploy" / "dev" / "test-live.sh",
    ROOT / "deploy" / "dev" / "seaweedfs" / "test-s3.sh",
]


def test_the_live_suites_are_jobs_on_every_release_push_and_pull_request() -> None:
    data: dict[Any, Any] = workflow()
    triggers: dict[str, Any] = data[True]  # YAML 1.1 reads the key `on` as true
    assert "releases/**" in triggers["push"]["branches"]
    assert "pull_request" in triggers and not triggers["pull_request"]
    jobs = data["jobs"]
    for name, target in LIVE_SUITES.items():
        assert name in jobs, f"job {name} missing"
        assert "if" not in jobs[name], f"job {name} must run on every push and pull request"
        assert run_lines(jobs[name]) == [f"make {target}"]


def test_a_release_is_published_only_after_the_live_suites_passed() -> None:
    needs = workflow()["jobs"]["publish"]["needs"]
    for name in LIVE_SUITES:
        assert name in needs, f"publish does not need {name}"


@pytest.mark.parametrize("script", LIVE_SCRIPTS, ids=lambda p: p.name)
def test_the_live_containers_get_credentials_made_for_the_run(script: Path) -> None:
    text = script.read_text(encoding="utf-8")
    assert "dev-only" not in text, "fixed development credentials in a CI script"
    assert "/dev/urandom" in text, "credentials are not generated per run"
    # values reach the containers through the environment, never the command line
    assert not re.search(r'-e [A-Z_]+="?\$', text)
    # only on the loopback interface, removed afterwards, no named volume
    for line in re.findall(r"docker run .*", text):
        assert "--rm" in line, line
    assert re.findall(r"-p \S+", text) and all(
        p.startswith('-p "127.0.0.1:') for p in re.findall(r"-p \S+", text)
    )
    assert "trap " in text and "docker rm" in text
    assert not re.search(r"--volume [a-z]", text) and "docker volume" not in text


def test_no_fixed_s3_credentials_are_tracked() -> None:
    assert not (ROOT / "deploy" / "dev" / "seaweedfs" / "s3.json").exists()


def test_the_live_tests_take_their_backends_from_the_environment() -> None:
    for name, variables in {
        "test_db_live.py": ["CONNECT_TEST_DB_URL"],
        "test_worm_live.py": ["CONNECT_TEST_DB_URL"],
        "test_openbao_live.py": ["CONNECT_TEST_BAO_URL", "CONNECT_TEST_BAO_TOKEN"],
        "test_worm_s3_live.py": [
            "CONNECT_TEST_S3_URL",
            "CONNECT_TEST_S3_ACCESS_KEY",
            "CONNECT_TEST_S3_SECRET_KEY",
        ],
    }.items():
        text = (ROOT / "tests" / name).read_text(encoding="utf-8")
        for variable in variables:
            assert variable in text, f"{name} does not read {variable}"
        assert "dev-only-svc" not in text and "dev-only-worm" not in text, name


# The vulnerability gate: fixable findings block, the rest is reported


def make_recipe(target: str) -> str:
    text = MAKEFILE.read_text(encoding="utf-8")
    match = re.search(rf"^{re.escape(target)}:.*?\n((?:\t.*\n)+)", text, re.MULTILINE)
    assert match, f"no make target {target}"
    return match.group(1)


def test_the_scanner_writes_the_complete_report_and_the_gate_decides() -> None:
    recipe = make_recipe("vulns")
    assert "$(TRIVY_IMAGE)" in recipe
    assert "--format json" in recipe
    # nothing is dropped before the gate decides, and the scanner does not decide
    for switch in (
        "--ignore-unfixed",
        "--severity",
        "--exit-code",
        "--ignorefile",
        "--ignore-policy",
    ):
        assert switch not in recipe, switch
    assert "$(SCAN_GATE)" in recipe
    assert "--no-fix $(SCAN_DIR)/no-fix.txt" in recipe
    assert '--summary "$$GITHUB_STEP_SUMMARY"' in recipe
    assert "--metadata $(DIST)/image-metadata.json" in recipe
    assert not (ROOT / ".trivyignore").exists()


def test_the_scan_report_is_kept_for_90_days_even_when_the_gate_fails() -> None:
    steps = workflow()["jobs"]["vulnerabilities"]["steps"]
    uploads = [s for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
    assert len(uploads) == 1
    upload = uploads[0]
    assert upload["if"] == "always()"
    assert upload["with"]["name"] == "scan-report"
    assert upload["with"]["path"].strip() == "dist/scan/"
    assert upload["with"]["retention-days"] == 90
    assert steps.index(upload) == len(steps) - 1


def upload_steps() -> list[tuple[str, dict[str, Any]]]:
    """Every upload-artifact step of every workflow, with its workflow file name."""
    found = []
    for path in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        for job in (data.get("jobs") or {}).values():
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("actions/upload-artifact@"):
                    found.append((path.name, step))
    return found


def test_an_uploaded_image_archive_is_kept_for_one_day_only() -> None:
    # The image archive is only handed between jobs of the same run; kept
    # longer, it fills the artifact storage of the organisation.
    image_uploads = [
        (name, step)
        for name, step in upload_steps()
        if any(
            line.strip().endswith(".tar")
            for line in str(step.get("with", {}).get("path", "")).splitlines()
        )
    ]
    assert image_uploads, "no upload of an image archive found"
    for name, step in image_uploads:
        assert step["with"].get("retention-days") == 1, (
            f"{name}: artifact {step['with'].get('name')} is not kept for one day only"
        )


def test_the_gate_self_test_runs_on_every_pull_request() -> None:
    data: dict[Any, Any] = workflow()
    assert "pull_request" in data[True]
    job = data["jobs"]["scan-gate-selftest"]
    assert "if" not in job
    assert run_lines(job) == ["make scan-gate-selftest"]
    assert "scan-gate-selftest" in data["jobs"]["publish"]["needs"]


def test_the_docs_state_the_rule_the_report_and_the_monthly_review() -> None:
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "## Image scan" in security
    assert "### Monthly review" in security
    assert "| Date | Run | Counts per image | Actions |" in security
    for word in ("scan-report", "no-fix.txt", "GITHUB_STEP_SUMMARY", "14 days", "FixedVersion"):
        assert word in security, word
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    [row] = [line for line in readme.splitlines() if line.startswith("| vulnerabilities |")]
    assert "with a fix" in row and "without a fix" in row and "scan-report" in row
    assert "| scan-gate-selftest |" in readme
    assert "SECURITY.md#monthly-review" in readme
