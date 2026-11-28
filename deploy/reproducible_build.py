"""Make the environment and the SBOM of the build stage the same bytes on every build.

Run in the build stage of the Dockerfile after `uv sync` and `uv export`:

    python -I /tmp/reproducible_build.py <venv> <sbom> <revision> <created>

- `uv sync` writes `uv_cache.json` with the time of the install into the
  metadata of every package installed from a path (the registry itself and the
  vendored kit). The file only serves the cache of uv; it is removed together
  with its line in RECORD.
- `uv export` writes the CycloneDX SBOM with the time of the run and a random
  serial number. The time becomes CREATED (the commit time the build passes
  in), the serial number a name-based UUID of the revision.

The release digest is recorded from a local build and compared with the build
of the release job (ci/release.py), so two builds of one commit must agree.
"""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

ARGS = ("venv", "sbom", "revision", "created")
USAGE = "usage: reproducible_build.py " + " ".join(f"<{a}>" for a in ARGS)
CACHE_FILE = "uv_cache.json"
SERIAL_NAMESPACE = "https://github.com/Fidonis/papaia-connect/commit/"


def drop_install_records(venv: Path) -> list[str]:
    """Remove `uv_cache.json` from each dist-info of `venv` and from its RECORD."""
    removed = []
    for cache in sorted(venv.glob(f"lib/python*/site-packages/*.dist-info/{CACHE_FILE}")):
        record = cache.parent / "RECORD"
        entry = f"{cache.parent.name}/{CACHE_FILE},"
        lines = record.read_text(encoding="utf-8").splitlines(keepends=True)
        record.write_text(
            "".join(line for line in lines if not line.startswith(entry)), encoding="utf-8"
        )
        cache.unlink()
        removed.append(cache.parent.name)
    return removed


def pin_sbom(sbom: Path, revision: str, created: str) -> None:
    """Set time and serial number of the SBOM from the commit."""
    data = json.loads(sbom.read_text(encoding="utf-8"))
    data["serialNumber"] = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, SERIAL_NAMESPACE + revision)}"
    data.setdefault("metadata", {})["timestamp"] = created
    sbom.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str]) -> int:
    if len(argv) != len(ARGS):
        print(USAGE, file=sys.stderr)
        return 2
    venv, sbom, revision, created = Path(argv[0]), Path(argv[1]), argv[2], argv[3]
    removed = drop_install_records(venv)
    pin_sbom(sbom, revision, created)
    print(f"reproducible_build: {len(removed)} install record(s) removed, SBOM pinned to {created}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
