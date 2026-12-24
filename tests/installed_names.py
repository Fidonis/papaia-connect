"""The installation register of the core, as the tests write it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from papaia_kit.names import InstallationRegister, load_installation_register

CATALOG = "catalog:https://catalog.example.test/addons.json#unsigned"


def row(
    name: str,
    owner: str,
    *,
    kind: str = "service-account",
    namespace: str | None = None,
    layer: str = "addon",
    **extra: Any,
) -> dict[str, Any]:
    """One name of an installed add-on, as the core records it."""
    return {
        "name": name,
        "kind": kind,
        "owner": owner,
        "namespace": namespace or owner,
        "layer": layer,
        "catalog": CATALOG,
        "ref": "v1.0.0",
        "content": "0" * 40,
        "confirmation": "sha256:" + "1" * 64,
        **extra,
    }


def document(*rows: dict[str, Any]) -> dict[str, Any]:
    return {"format": "papaia.names-installation/1", "entries": list(rows)}


def register(*rows: dict[str, Any]) -> InstallationRegister:
    return load_installation_register(document(*rows))


def write(folder: Path, content: Any, *, mode: int = 0o644) -> Path:
    """`names-installation.json` in `folder`, with the mode the core gives it."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "names-installation.json"
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    path.chmod(mode)
    return path
