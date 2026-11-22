"""Platform catalogs (`platform/services.json`) as the core renders them, for the tests."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from papaia_kit.catalog import ServicesReader

from papaia_connections.approvals import FourEyes


def write_catalog(path: Path, four_eyes: str | None, *, profile: str = "standard") -> Path:
    """Write a valid catalog, replaced by rename as the core does; None: no `approvals` block."""
    data: dict[str, object] = {
        "format": "papaia.platform-services/1",
        "generated_at": "2026-11-22T09:00:00Z",
        "addon_api": 7,
        "security_profile": profile,
        "identity": {
            "issuer": "https://auth.example.test/realms/papaia",
            "token_endpoint_internal": "http://keycloak:8080/realms/papaia/protocol/openid-connect/token",
            "jwks_uri_internal": "http://keycloak:8080/realms/papaia/protocol/openid-connect/certs",
        },
        "services": [],
        "models": [],
    }
    if four_eyes is not None:
        data["approvals"] = {"four_eyes": four_eyes}
    path.parent.mkdir(parents=True, exist_ok=True)
    fresh = path.with_suffix(".tmp")
    fresh.write_text(json.dumps(data))
    fresh.replace(path)
    return path


def four_eyes(
    tmp_path: Path,
    value: str | None = "off",
    *,
    profile: str = "standard",
    clock: Callable[[], float] | None = None,
) -> FourEyes:
    """The rule of an installation whose core published `value` in its catalog."""
    path = write_catalog(tmp_path / "platform" / "services.json", value)
    env = {"CONNECTIONS_PLATFORM_CATALOG": str(path), "CONNECTIONS_PROFILE": profile}
    if clock is None:
        return FourEyes.from_env(env)
    return FourEyes(ServicesReader(path, clock=clock).get, profile=profile)
