"""CI-L: run the jobs of the CI workflow as a script sequence on this host.

A repository without a hosted runner runs the same workflow here: every job
of `.github/workflows/ci.yml` runs its make targets in the order of `needs`,
and the run leaves a protocol with the commit, the image digests, the tool
versions and the result of every job. A run is green only when every job
passed on a clean working tree, so the protocol states "green on commit X".

    uv run --locked python ci/ci_local.py [--ref refs/tags/v0.1.0] [--pr-title TEXT]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

FORMAT = "papaia.ci-l/1"
TAG_CONDITION = "startsWith(github.ref, 'refs/tags/v')"
_TARGET = re.compile(r"[a-z][a-z0-9-]*")
_TOOL_IMAGE = re.compile(r"^([A-Z][A-Z0-9_]*_IMAGE)\s*:?=\s*(\S+)\s*$", re.MULTILINE)
# Host tools the make targets call directly; container tools are pinned in the Makefile.
_HOST_TOOLS = {
    "git": ["git", "--version"],
    "make": ["make", "--version"],
    "uv": ["uv", "--version"],
    "docker": ["docker", "--version"],
}


class WorkflowError(Exception):
    """The workflow holds something the script sequence cannot run as written."""


@dataclass(frozen=True)
class Job:
    name: str
    needs: tuple[str, ...]
    targets: tuple[str, ...]


@dataclass(frozen=True)
class JobResult:
    name: str
    targets: tuple[str, ...]
    result: str  # passed | failed | skipped
    seconds: float


def _targets(name: str, job: dict[str, Any]) -> tuple[str, ...]:
    targets: list[str] = []
    for step in job.get("steps", []):
        if "run" not in step:
            continue  # setup actions of the hosted runner; this host brings its tools
        words = str(step["run"]).split()
        command, targets_of_step = words[:1], words[1:]
        if (
            command != ["make"]
            or not targets_of_step
            or not all(map(_TARGET.fullmatch, targets_of_step))
        ):
            raise WorkflowError(f"job {name}: a step may only run make targets: {step['run']!r}")
        targets += targets_of_step
    return tuple(targets)


def workflow_jobs(workflow: dict[str, Any], *, ref: str) -> list[Job]:
    """The jobs that run for `ref`, each after the jobs it needs."""
    declared: dict[str, Job] = {}
    for name, job in workflow.get("jobs", {}).items():
        condition = job.get("if")
        if condition is not None and condition != TAG_CONDITION:
            raise WorkflowError(f"job {name}: unknown condition {condition!r}")
        if condition == TAG_CONDITION and not ref.startswith("refs/tags/v"):
            continue
        needs = job.get("needs", [])
        declared[name] = Job(
            name, tuple([needs] if isinstance(needs, str) else needs), _targets(name, job)
        )
    ordered: list[Job] = []
    visiting: set[str] = set()

    def visit(job: Job) -> None:
        if job in ordered:
            return
        if job.name in visiting:
            raise WorkflowError(f"job {job.name}: needs form a cycle")
        visiting.add(job.name)
        for need in job.needs:
            if need not in declared:
                raise WorkflowError(f"job {job.name}: needs {need}, which is absent for {ref}")
            visit(declared[need])
        ordered.append(job)

    for job in declared.values():
        visit(job)
    return ordered


def run_jobs(jobs: Sequence[Job], runner: Callable[[Sequence[str]], int]) -> list[JobResult]:
    """Run every job; a job whose needs did not pass is skipped."""
    passed: set[str] = set()
    results = []
    for job in jobs:
        if not all(need in passed for need in job.needs):
            results.append(JobResult(job.name, job.targets, "skipped", 0.0))
            continue
        start = time.monotonic()
        code = runner(job.targets)
        result = "passed" if code == 0 else "failed"
        if code == 0:
            passed.add(job.name)
        results.append(JobResult(job.name, job.targets, result, round(time.monotonic() - start, 1)))
    return results


def protocol(
    commit: str,
    *,
    dirty: bool,
    jobs: Sequence[JobResult],
    tools: dict[str, str],
    images: dict[str, str],
    **extra: str,
) -> dict[str, Any]:
    if any(j.result != "passed" for j in jobs) or not jobs:
        result = "failed"
    else:
        result = "dirty" if dirty else "green"
    return {
        "format": FORMAT,
        "commit": commit,
        "dirty": dirty,
        **extra,
        "tools": tools,
        "images": images,
        "jobs": [
            {"name": j.name, "targets": list(j.targets), "result": j.result, "seconds": j.seconds}
            for j in jobs
        ],
        "result": result,
    }


def image_digests(dist: Path) -> dict[str, str]:
    """Digest of the built image (buildx metadata) and of each SBOM, if built."""
    images = {}
    metadata = dist / "image-metadata.json"
    if metadata.is_file():
        digest = json.loads(metadata.read_text(encoding="utf-8")).get("containerimage.digest")
        if isinstance(digest, str):
            images["image"] = digest
    for sbom in sorted(dist.glob("sbom.*.cdx.json")):
        images[sbom.name] = "sha256:" + hashlib.sha256(sbom.read_bytes()).hexdigest()
    return images


def tool_images(makefile: Path) -> dict[str, str]:
    """The container images of the CI tools as the Makefile pins them."""
    return dict(_TOOL_IMAGE.findall(makefile.read_text(encoding="utf-8")))


def _output(argv: Sequence[str], root: Path) -> str:
    # Fixed argument lists without a shell; only the repository path varies.
    return subprocess.run(  # noqa: S603
        argv, cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()


def _tool_versions(root: Path) -> dict[str, str]:
    versions = {}
    for name, argv in _HOST_TOOLS.items():
        try:
            versions[name] = _output(argv, root).splitlines()[0]
        except (OSError, subprocess.CalledProcessError, IndexError):
            versions[name] = "unavailable"
    versions["python"] = sys.version.split()[0]
    return versions


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--workflow", type=Path, default=Path(".github/workflows/ci.yml"))
    parser.add_argument("--out", type=Path, default=Path("dist/ci-l"))
    parser.add_argument(
        "--ref", default=None, help="git ref the run stands for (default: HEAD's branch)"
    )
    parser.add_argument("--pr-title", default=None, help="default: subject of the HEAD commit")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    workflow = yaml.safe_load((root / args.workflow).read_text(encoding="utf-8"))
    ref = args.ref or "refs/heads/" + _output(["git", "rev-parse", "--abbrev-ref", "HEAD"], root)
    jobs = workflow_jobs(workflow, ref=ref)
    commit = _output(["git", "rev-parse", "HEAD"], root)
    title = args.pr_title or _output(["git", "log", "-1", "--format=%s"], root)
    started = datetime.now(UTC).isoformat(timespec="seconds")
    env = {**os.environ, "PR_TITLE": title}

    def runner(targets: Sequence[str]) -> int:
        print(f"ci-l: make {' '.join(targets)}", flush=True)  # noqa: T201
        return subprocess.run(["make", *targets], cwd=root, env=env, check=False).returncode  # noqa: S603, S607

    results = run_jobs(jobs, runner)
    dirty = bool(_output(["git", "status", "--porcelain", "--untracked-files=all"], root))
    record = protocol(
        commit,
        dirty=dirty,
        jobs=results,
        tools={**_tool_versions(root), **tool_images(root / "Makefile")},
        images=image_digests(root / "dist"),
        ref=ref,
        pr_title=title,
        started=started,
        finished=datetime.now(UTC).isoformat(timespec="seconds"),
    )
    out = args.out if args.out.is_absolute() else root / args.out
    out.mkdir(parents=True, exist_ok=True)
    text = json.dumps(record, indent=2) + "\n"
    (out / f"{commit[:12]}-{started.replace(':', '')}.json").write_text(text, encoding="utf-8")
    (out / "last.json").write_text(text, encoding="utf-8")
    for job in results:
        print(f"ci-l: {job.result:7} {job.name} ({job.seconds}s)")  # noqa: T201
    print(f"ci-l: {record['result']} on {commit}")  # noqa: T201
    return 0 if record["result"] == "green" else 1


if __name__ == "__main__":
    sys.exit(main())
