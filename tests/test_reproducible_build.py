"""Two builds of one commit give the same image: the steps of the build stage that write times."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = ROOT / "Dockerfile"


def helper() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "reproducible_build", ROOT / "deploy" / "reproducible_build.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def dist_info(venv: Path, name: str, with_cache: bool) -> Path:
    folder = venv / "lib" / "python3.13" / "site-packages" / f"{name}.dist-info"
    folder.mkdir(parents=True)
    lines = [f"{name}.dist-info/METADATA,sha256=abc,10\n"]
    if with_cache:
        (folder / "uv_cache.json").write_text('{"timestamp": {"secs_since_epoch": 1}}')
        lines.append(f"{name}.dist-info/uv_cache.json,sha256=def,39\n")
    lines.append(f"{name}.dist-info/RECORD,,\n")
    (folder / "RECORD").write_text("".join(lines), encoding="utf-8")
    return folder


def test_install_records_are_removed_with_their_record_line(tmp_path: Path) -> None:
    own = dist_info(tmp_path, "papaia_connect-0.1.0", with_cache=True)
    other = dist_info(tmp_path, "httpx-0.28.1", with_cache=False)
    before = (other / "RECORD").read_text(encoding="utf-8")
    removed = helper().drop_install_records(tmp_path)
    assert removed == ["papaia_connect-0.1.0.dist-info"]
    assert not (own / "uv_cache.json").exists()
    assert "uv_cache.json" not in (own / "RECORD").read_text(encoding="utf-8")
    assert "METADATA" in (own / "RECORD").read_text(encoding="utf-8")
    assert (other / "RECORD").read_text(encoding="utf-8") == before


def test_the_sbom_takes_time_and_serial_number_from_the_commit(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.cdx.json"
    original = {
        "bomFormat": "CycloneDX",
        "serialNumber": "urn:uuid:f6c8d47c-c078-42a6-b461-152926213204",
        "metadata": {"timestamp": "2026-11-28T23:04:08.307901103Z", "tools": []},
        "components": [],
    }
    texts = []
    for _ in range(2):
        sbom.write_text(json.dumps(original), encoding="utf-8")
        helper().pin_sbom(sbom, "a" * 40, "2026-11-28T22:00:00Z")
        texts.append(sbom.read_text(encoding="utf-8"))
    assert texts[0] == texts[1]
    data = json.loads(texts[0])
    assert data["metadata"]["timestamp"] == "2026-11-28T22:00:00Z"
    assert re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", data["serialNumber"])
    assert data["serialNumber"] != original["serialNumber"]
    sbom.write_text(json.dumps(original), encoding="utf-8")
    helper().pin_sbom(sbom, "b" * 40, "2026-11-28T22:00:00Z")
    assert json.loads(sbom.read_text(encoding="utf-8"))["serialNumber"] != data["serialNumber"]


def test_usage_error_without_four_arguments() -> None:
    assert helper().main([]) == 2


def build_stage() -> str:
    """From the first FROM to the second: the build stage."""
    return DOCKERFILE.read_text(encoding="utf-8").split("\nFROM ")[1]


def test_the_build_stage_writes_no_bytecode_and_pins_its_outputs() -> None:
    stage = build_stage()
    assert "ENV PYTHONDONTWRITEBYTECODE=1" in stage
    assert "ARG REVISION=" in stage and "ARG CREATED=" in stage
    [step] = re.findall(r"^RUN uv sync.*?(?<!\\)\n", stage, re.MULTILINE | re.DOTALL)
    assert step.index("uv export") < step.index("reproducible_build.py")
    assert '/app/.venv /app/sbom.cdx.json "${REVISION}" "${CREATED}"' in step


def test_the_apt_step_removes_the_logs_with_build_times() -> None:
    final = DOCKERFILE.read_text(encoding="utf-8").rsplit("\nFROM ", 1)[1]
    [step] = re.findall(r"^RUN apt-get update.*?(?<!\\)\n", final, re.MULTILINE | re.DOTALL)
    for path in ("/var/log/apt/*.log", "/var/log/dpkg.log", "/var/cache/ldconfig/aux-cache"):
        assert path in step, path
