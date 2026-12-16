"""Fixed Debian packages of the image: record, Dockerfile step, CI job and check."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path

import pytest
import yaml
from image_packages import RecordError, check, compare_versions, load_record, main, parse_installed

ROOT = Path(__file__).resolve().parent.parent
RECORD = ROOT / "deploy" / "fixed-packages.json"
DOCKERFILE = ROOT / "Dockerfile"

# The HIGH findings of Debian 13 that this image takes the fix of.
ZSTD_FIXED = "1.5.7+dfsg-1+deb13u1"
ZLIB_FIXED = "1:1.3.dfsg+really1.3.1-1+deb13u1"
GLIBC_FIXED = "2.41-12+deb13u6"
OPENSSL_FIXED = "3.5.10-1~deb13u1"
SHADOW_FIXED = "1:4.17.5-0+deb13u1"


def record_text(packages: list[dict[str, object]]) -> str:
    return json.dumps({"packages": packages})


# Version order of Debian policy


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("1.5.7+dfsg-1", ZSTD_FIXED, -1),
        (ZSTD_FIXED, ZSTD_FIXED, 0),
        ("1.5.7+dfsg-1+deb13u2", ZSTD_FIXED, 1),
        ("1:1.3.dfsg+really1.3.1-1+b1", ZLIB_FIXED, -1),
        ("1:1.3.dfsg+really1.3.1-1+deb13u2", ZLIB_FIXED, 1),
        ("1.3.dfsg+really1.3.1-9", ZLIB_FIXED, -1),  # no epoch sorts before epoch 1
        ("1.0~rc1-1", "1.0-1", -1),  # a tilde sorts before the end
        ("1.0-1", "1.0+b1-1", -1),
        ("1.0a-1", "1.0+-1", -1),  # letters sort before other characters
        ("2.10-1", "2.9-1", 1),  # digit runs compare as numbers
        ("3.5.7-1~deb13u3", "3.5.7-1", -1),
        ("1.0", "1.0-0", 0),  # an absent revision equals revision 0
    ],
)
def test_debian_versions_compare_by_policy(left: str, right: str, expected: int) -> None:
    assert compare_versions(left, right) == expected
    assert compare_versions(right, left) == -expected


@pytest.mark.parametrize("bad", ["", "a1.0", "1.0 ", "1.0;rm", "x:1.0", "1:2:3", "1" * 200])
def test_a_malformed_version_is_refused(bad: str) -> None:
    with pytest.raises(RecordError):
        compare_versions(bad, "1.0")


# The record


def test_the_record_names_the_fixed_versions() -> None:
    fixed = {entry.name: entry for entry in load_record(RECORD.read_text(encoding="utf-8"))}
    assert fixed["libzstd1"].minimum == ZSTD_FIXED
    assert fixed["libzstd1"].fixes == ("CVE-2026-124851",)
    assert fixed["zlib1g"].minimum == ZLIB_FIXED
    assert fixed["zlib1g"].fixes == ("CVE-2026-85091",)
    for name in ("libc6", "libc-bin"):
        assert fixed[name].minimum == GLIBC_FIXED
        assert fixed[name].fixes == ("CVE-2026-136270",)
    for name in ("libssl3t64", "openssl", "openssl-provider-legacy"):
        assert fixed[name].minimum == OPENSSL_FIXED
        assert fixed[name].fixes == ("CVE-2026-107494", "CVE-2026-124709")
    for name in ("passwd", "login.defs"):
        assert fixed[name].minimum == SHADOW_FIXED
        assert fixed[name].fixes == ("CVE-2026-150246",)


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",
        json.dumps({"packages": [], "extra": 1}),
        record_text([]),
        record_text([{"name": "zlib1g", "minimum": ZLIB_FIXED}]),
        record_text([{"name": "zlib1g", "minimum": ZLIB_FIXED, "fixes": ["x"], "ignore": True}]),
        record_text([{"name": "Zlib", "minimum": ZLIB_FIXED, "fixes": ["CVE-2026-85091"]}]),
        record_text([{"name": "zlib1g", "minimum": "latest", "fixes": ["CVE-2026-85091"]}]),
        record_text([{"name": "zlib1g", "minimum": ZLIB_FIXED, "fixes": []}]),
        record_text([{"name": "zlib1g", "minimum": ZLIB_FIXED, "fixes": ["GHSA-1"]}]),
        record_text([{"name": "zlib1g", "minimum": ZLIB_FIXED, "fixes": ["CVE-2026-85091"]}] * 2),
    ],
)
def test_a_malformed_record_is_refused(text: str) -> None:
    with pytest.raises(RecordError):
        load_record(text)


# The check over the package list of an image


def package_list(zstd: str, zlib: str, glibc: str, openssl: str, shadow: str) -> str:
    return (
        f"libzstd1 {zstd}\nzlib1g {zlib}\nlibc6 {glibc}\nlibc-bin {glibc}\n"
        f"libssl3t64 {openssl}\nopenssl {openssl}\nopenssl-provider-legacy {openssl}\n"
        f"passwd {shadow}\nlogin.defs {shadow}\n"
        "bash 5.2.37-2+b10\n"
    )


OLD_IMAGE = package_list(
    "1.5.7+dfsg-1",
    "1:1.3.dfsg+really1.3.1-1+b1",
    "2.41-12+deb13u5",
    "3.5.9-1~deb13u1",
    "1:4.17.4-2",
)
FIXED_IMAGE = package_list(ZSTD_FIXED, ZLIB_FIXED, GLIBC_FIXED, OPENSSL_FIXED, SHADOW_FIXED)


def test_the_old_packages_of_the_base_image_are_reported() -> None:
    fixed = load_record(RECORD.read_text(encoding="utf-8"))
    problems = check(fixed, parse_installed(io.StringIO(OLD_IMAGE)))
    assert len(problems) == 9
    assert any(p.startswith("libzstd1: 1.5.7+dfsg-1 is older") for p in problems)
    for cve in ("CVE-2026-85091", "CVE-2026-136270", "CVE-2026-107494", "CVE-2026-150246"):
        assert any(cve in p for p in problems), cve


def test_the_fixed_packages_pass() -> None:
    fixed = load_record(RECORD.read_text(encoding="utf-8"))
    assert check(fixed, parse_installed(io.StringIO(FIXED_IMAGE))) == []


def test_a_missing_package_is_reported() -> None:
    fixed = load_record(RECORD.read_text(encoding="utf-8"))
    rest = FIXED_IMAGE.replace(f"libzstd1 {ZSTD_FIXED}\n", "")
    problems = check(fixed, parse_installed(io.StringIO(rest)))
    assert problems == [f"libzstd1: not installed (fixed in {ZSTD_FIXED}, CVE-2026-124851)"]


@pytest.mark.parametrize("line", ["libzstd1", "libzstd1 1.0 extra", "LIB 1.0", "libzstd1 $(id)"])
def test_a_malformed_package_list_is_refused(line: str) -> None:
    with pytest.raises(RecordError):
        parse_installed(io.StringIO(line + "\n"))


def test_the_command_fails_on_old_packages_and_passes_on_fixed_ones(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["--record", str(RECORD), "--platform", "linux/arm64"]
    monkeypatch.setattr("sys.stdin", io.StringIO(OLD_IMAGE))
    assert main(args) == 1
    assert "linux/arm64: libzstd1" in capsys.readouterr().out
    monkeypatch.setattr("sys.stdin", io.StringIO(FIXED_IMAGE))
    assert main(args) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("garbage line here\n"))
    assert main(args) == 2


# The Dockerfile step and the CI job


def final_stage() -> str:
    return DOCKERFILE.read_text(encoding="utf-8").rsplit("\nFROM ", 1)[1]


def test_the_final_stage_upgrades_only_recorded_packages_in_their_exact_version() -> None:
    stage = final_stage()
    [step] = re.findall(r"^RUN apt-get update.*?(?<!\\)\n", stage, re.MULTILINE | re.DOTALL)
    assert "--only-upgrade" in step
    assert "--no-install-recommends" in step
    assert "rm -rf /var/lib/apt/lists/*" in step
    # no switch that would weaken the signature checks of apt
    assert not re.search(r"allow-unauthenticated|AllowInsecure|trusted=yes|--force", step)
    pins = dict(re.findall(r"\b([a-z0-9][a-z0-9+.-]+)=([0-9][A-Za-z0-9.+~:-]*)", step))
    record = {e.name: e.minimum for e in load_record(RECORD.read_text(encoding="utf-8"))}
    assert pins, "the step names its packages with exact versions"
    for name, version in pins.items():
        assert record.get(name) == version, name
    for name in record.keys() - pins.keys():
        # a recorded package without a step comes from the base digest
        assert name == "zlib1g"


def test_only_the_final_stage_installs_debian_packages() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert text.count("apt-get install") == 1
    assert "apt-get install" in final_stage()
    assert "apt-get upgrade" not in text and "dist-upgrade" not in text


def test_the_vulnerability_job_checks_the_fixed_packages() -> None:
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    runs = [s["run"].strip() for s in workflow["jobs"]["vulnerabilities"]["steps"] if "run" in s]
    assert runs == ["make vulns", "make image-packages"]
