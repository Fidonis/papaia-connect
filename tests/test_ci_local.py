"""CI-L: the workflow's jobs run as a script sequence and leave a protocol."""

import hashlib
import json
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import ci_local
import pr_title
import pytest

WORKFLOW: dict[str, Any] = {
    "jobs": {
        "lint": {"steps": [{"uses": "actions/checkout@" + "0" * 40}, {"run": "make lint-style"}]},
        "image": {"needs": "lint", "steps": [{"run": "make image sbom"}]},
        "vulnerabilities": {"needs": ["image"], "steps": [{"run": "make vulns"}]},
        "publish": {
            "needs": ["vulnerabilities"],
            "if": "startsWith(github.ref, 'refs/tags/v')",
            "steps": [{"run": "make publish"}],
        },
    }
}


def test_jobs_follow_their_needs_and_publish_only_on_a_tag() -> None:
    jobs = ci_local.workflow_jobs(WORKFLOW, ref="refs/heads/releases/0.1.0")
    assert [(j.name, j.targets) for j in jobs] == [
        ("lint", ("lint-style",)),
        ("image", ("image", "sbom")),
        ("vulnerabilities", ("vulns",)),
    ]
    tagged = ci_local.workflow_jobs(WORKFLOW, ref="refs/tags/v0.1.0")
    assert [j.name for j in tagged][-1] == "publish"


@pytest.mark.parametrize(
    ("job", "message"),
    [
        ({"if": "github.actor == 'x'", "steps": [{"run": "make test"}]}, "condition"),
        ({"steps": [{"run": "make test; curl x"}]}, "make target"),
        ({"steps": [{"run": "pytest"}]}, "make target"),
        ({"needs": ["absent"], "steps": [{"run": "make test"}]}, "absent"),
    ],
)
def test_anything_but_make_targets_and_known_conditions_is_refused(
    job: dict[str, Any], message: str
) -> None:
    with pytest.raises(ci_local.WorkflowError, match=message):
        ci_local.workflow_jobs({"jobs": {"one": job}}, ref="refs/heads/main")


def test_a_failed_job_skips_its_dependents_and_the_run_is_not_green() -> None:
    jobs = ci_local.workflow_jobs(WORKFLOW, ref="refs/heads/main")
    calls: list[Sequence[str]] = []

    def runner(targets: Sequence[str]) -> int:
        calls.append(targets)
        return 2 if "image" in targets else 0

    results = ci_local.run_jobs(jobs, runner)
    assert [(r.name, r.result) for r in results] == [
        ("lint", "passed"),
        ("image", "failed"),
        ("vulnerabilities", "skipped"),
    ]
    assert calls == [("lint-style",), ("image", "sbom")]
    record = ci_local.protocol("a" * 40, dirty=False, jobs=results, tools={}, images={})
    assert record["result"] == "failed"


def test_a_run_is_green_only_on_a_clean_commit() -> None:
    jobs = ci_local.workflow_jobs(WORKFLOW, ref="refs/heads/main")
    results = ci_local.run_jobs(jobs, lambda targets: 0)
    clean = ci_local.protocol("a" * 40, dirty=False, jobs=results, tools={}, images={})
    assert clean["result"] == "green"
    assert clean["format"] == "papaia.ci-l/1"
    assert clean["commit"] == "a" * 40
    assert [j["result"] for j in clean["jobs"]] == ["passed"] * 3
    dirty = ci_local.protocol("a" * 40, dirty=True, jobs=results, tools={}, images={})
    assert dirty["result"] == "dirty"


def test_the_protocol_names_image_digests_and_tool_images(tmp_path: Path) -> None:
    (tmp_path / "image-metadata.json").write_text(
        json.dumps({"containerimage.digest": "sha256:" + "b" * 64, "other": 1})
    )
    (tmp_path / "sbom.arm64.cdx.json").write_bytes(b"{}")
    images = ci_local.image_digests(tmp_path)
    assert images == {
        "image": "sha256:" + "b" * 64,
        "sbom.arm64.cdx.json": "sha256:" + hashlib.sha256(b"{}").hexdigest(),
    }
    makefile = tmp_path / "Makefile"
    makefile.write_text("TRIVY_IMAGE := aquasec/trivy:1@sha256:" + "c" * 64 + "\nX := 1\n")
    assert ci_local.tool_images(makefile) == {"TRIVY_IMAGE": "aquasec/trivy:1@sha256:" + "c" * 64}


def test_a_run_writes_its_protocol_and_exits_by_result(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.org"]
    subprocess.run([*git, "init", "-q"], check=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  test:\n    steps:\n      - run: make test\n"
    )
    (repo / "Makefile").write_text("test:\n\t@true\n")
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "ci: add the pipeline"], check=True)
    out = tmp_path / "out"
    assert ci_local.main(["--root", str(repo), "--out", str(out)]) == 0
    record = json.loads((out / "last.json").read_text())
    assert record["result"] == "green"
    assert record["pr_title"] == "ci: add the pipeline"
    assert record["jobs"] == [
        {
            "name": "test",
            "targets": ["test"],
            "result": "passed",
            "seconds": record["jobs"][0]["seconds"],
        }
    ]
    (repo / "notes.txt").write_text("not committed\n")
    assert ci_local.main(["--root", str(repo), "--out", str(out)]) == 1
    assert json.loads((out / "last.json").read_text())["result"] == "dirty"
    (repo / "notes.txt").unlink()
    (repo / "Makefile").write_text("test:\n\t@false\n")
    subprocess.run([*git, "commit", "-qam", "test: break the target"], check=True)
    assert ci_local.main(["--root", str(repo), "--out", str(out)]) == 1
    assert json.loads((out / "last.json").read_text())["result"] == "failed"


@pytest.mark.parametrize(
    "title",
    [
        "ci: add ci pipeline and image build",
        "feat(journal): copy the journal to write-once storage",
        "feat!: drop the old key format",
        "fix(api)!: refuse unknown fields",
    ],
)
def test_conventional_titles_pass(title: str) -> None:
    assert pr_title.problems(title) == []


@pytest.mark.parametrize(
    ("title", "problem"),
    [
        ("Add ci pipeline", "type"),
        ("feature: add x", "type"),
        ("ci: Add ci pipeline", "lower case"),
        ("ci: add ci pipeline.", "period"),
        ("ci:add ci pipeline", "type"),
        ("ci: add the pipeline\nsecond line", "one line"),
        ("ci: " + "x" * 100, "100"),
        ("chore: tidy up after the " + "Co" + "pilot run", "denied"),
    ],
)
def test_other_titles_fail(title: str, problem: str) -> None:
    assert any(problem in p for p in pr_title.problems(title)), pr_title.problems(title)
