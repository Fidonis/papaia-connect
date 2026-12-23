"""Rules of the target `m365` that are neither storage nor the signing itself.

The values of the quota, the limits of the text `resources` and the check of
the ids of a Microsoft application. Nothing here talks to a key service or to
Microsoft.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass

from papaia_connect.model import RegistryError

GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
TOKEN_HOST = "login.microsoftonline.com"  # noqa: S105 - a host name, not a secret
TOKEN_PORT = 443
# The service of the registry that owns the accounts of this target (ADR 0004, decision 7).
SERVICE = "m365"
RESOURCES_MAX = 15 * 1024


def valid_guid(value: object, what: str) -> str:
    """A lower-case GUID as Entra writes tenant and client ids; upper case is folded."""
    text = value.strip().lower() if isinstance(value, str) else ""
    if not GUID.fullmatch(text):
        raise RegistryError("CONNECT-INVALID", what)
    return text


def valid_resources(value: object) -> str:
    """The mailboxes the customer released: JSON text, stored and handed over, never read."""
    if not isinstance(value, str) or not 0 < len(value.encode()) <= RESOURCES_MAX:
        raise RegistryError("CONNECT-INVALID", "resources")
    try:
        parsed = json.loads(value)
    except ValueError:
        raise RegistryError("CONNECT-INVALID", "resources") from None
    if not isinstance(parsed, dict | list):
        raise RegistryError("CONNECT-INVALID", "resources")
    return value


@dataclass(frozen=True)
class Quota:
    """Signatures per window; every attempt counts (ADR 0004, decision 8).

    The rate refuses a call (`CONNECT-RATE`). The ceiling, a larger count in a longer
    window, holds the service by itself until an administrator releases it.
    """

    rate_s: int = 60
    rate_application: int = 30
    rate_caller: int = 60
    ceiling_s: int = 3600
    ceiling_application: int = 600
    ceiling_caller: int = 1200

    def __post_init__(self) -> None:
        values = (*self.__dict__.values(),)
        if not all(isinstance(v, int) and v > 0 for v in values):
            raise RegistryError("CONNECT-INVALID", "quota")


# The profile `kritis` has narrower defaults and a maximum the operator cannot exceed.
KRITIS = Quota(rate_application=10, rate_caller=20, ceiling_application=200, ceiling_caller=400)
ENV = {
    "rate_application": "CONNECT_M365_RATE_APPLICATION",
    "rate_caller": "CONNECT_M365_RATE_CALLER",
    "ceiling_application": "CONNECT_M365_CEILING_APPLICATION",
    "ceiling_caller": "CONNECT_M365_CEILING_CALLER",
}


def quota_from_env(env: Mapping[str, str], profile: str) -> Quota:
    """The quota of this installation: defaults of the profile, overridden by the variables."""
    base = KRITIS if profile == "kritis" else Quota()
    values = dict(base.__dict__)
    for field, name in ENV.items():
        raw = env.get(name, "")
        if not raw:
            continue
        try:
            values[field] = int(raw)
        except ValueError:
            raise RegistryError("CONNECT-INVALID", f"{name} is no number") from None
        if profile == "kritis" and values[field] > KRITIS.__dict__[field]:
            raise RegistryError("CONNECT-INVALID", f"{name} is above the maximum of kritis")
    return Quota(**values)
