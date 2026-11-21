"""Collect the full license text of every package of the image's environment.

Run with the interpreter of the environment (build stage of the Dockerfile):
copies each distribution's license files (PEP 639 `License-File`, else the
LICENSE, COPYING and NOTICE files next to its metadata) to
<out>/<name>-<version>/, and the license of Python itself to <out>/python-<version>/.
A package without any license file stops the build.
"""

from __future__ import annotations

import shutil
import sys
import sysconfig
from importlib import metadata
from pathlib import Path

OWN = "papaia-connections"
_NAMES = ("LICEN", "COPYING", "NOTICE", "AUTHORS")


def _files(dist: metadata.Distribution) -> dict[Path, Path]:
    """License files in the dist-info as RECORD lists them: path inside the folder -> file."""
    found = {}
    for rel in dist.files or []:
        inner = rel.parts[1:]
        if not rel.parts[0].endswith(".dist-info") or not inner:
            continue
        if inner[0] == "licenses" and len(inner) > 1:
            found[Path(*inner[1:])] = Path(str(dist.locate_file(rel)))
        elif len(inner) == 1 and rel.name.upper().startswith(_NAMES):
            found[Path(rel.name)] = Path(str(dist.locate_file(rel)))
    return {inside: path for inside, path in found.items() if path.is_file()}


def main(out: Path) -> int:
    missing = []
    for dist in sorted(metadata.distributions(), key=lambda d: d.metadata["Name"].lower()):
        name = dist.metadata["Name"].lower().replace("_", "-")
        if name == OWN:
            continue
        files = _files(dist)
        if not files:
            missing.append(f"{name} {dist.version}")
            continue
        for inside, path in files.items():
            target = out / f"{name}-{dist.version}" / inside
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    python = Path(sysconfig.get_paths()["stdlib"]) / "LICENSE.txt"
    target = out / f"python-{sys.version.split()[0]}" / "LICENSE.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(python, target)
    for entry in missing:
        print(f"license_texts: no license file: {entry}", file=sys.stderr)  # noqa: T201
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
