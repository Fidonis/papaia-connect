"""The settings of the connections of persons to Microsoft 365, read from the environment.

The function is off unless `CONNECT_M365_PERSONS=direct` says otherwise. When it is on, the
settings are checked at the start and a wrong one stops it: a redirect URI that is not exact,
a missing client of the platform session, a return address that leaves the host.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

log = logging.getLogger(__name__)

MODES = ("off", "direct")
CALLBACK_PATH = "/api/v1/m365/connect/callback"
SESSION_PATH = "/api/v1/m365/connect/session"
START_PATH = "/api/v1/m365/connect/start"
CLIENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
IDLE_DAYS = 90
IDLE_MAX_DAYS = 365
CONFIRM_DAYS = 7
CONFIRM_MAX_DAYS = 90
HOST_PORT_MAX = 65535
# Exchanges and starts per person and hour; 0, set on purpose, means no limit.
EXCHANGES_PER_HOUR = 60
# What the fixed quota of the signatures of persons (300 an hour for one person) lets through
# when an exchange signs twice (one retry): above it the quota refuses, silently for the setting.
EXCHANGES_PER_HOUR_FIT = 150


class ConfigError(ValueError):
    """A setting that is wrong; the text names the variable, never a value."""


@dataclass(frozen=True)
class PersonsConfig:
    mode: str = "off"
    public_url: str = ""
    return_path: str = "/"
    # Client of the platform's realm used for the silent check of the platform session.
    session_client: str = ""
    issuer: str = ""
    idle_days: int = IDLE_DAYS
    # A connection nobody confirmed within this time ends, with its token.
    confirm_days: int = CONFIRM_DAYS
    allow_guests: bool = False
    exchanges_per_hour: int = EXCHANGES_PER_HOUR
    lease_s: float = 30.0
    wait_s: float = 5.0
    ticket_s: float = 60.0
    pending_s: float = 600.0
    # Repeats of a failed exchange that was no explicit refusal, with jitter up to `retry_s`.
    retries: int = 1
    retry_s: float = 0.25
    dev: bool = False

    @property
    def on(self) -> bool:
        return self.mode != "off"

    @property
    def redirect_uri(self) -> str:
        return f"{self.public_url}{CALLBACK_PATH}"

    @property
    def session_uri(self) -> str:
        return f"{self.public_url}{SESSION_PATH}"

    @property
    def start_url(self) -> str:
        return f"{self.public_url}{START_PATH}"


def _exact_origin(url: str, *, dev: bool) -> str:
    parts = urlsplit(url)
    local = parts.hostname in ("localhost", "127.0.0.1", "::1")
    ok_scheme = parts.scheme == "https" or (dev and local and parts.scheme == "http")
    if (
        not ok_scheme
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or parts.path not in ("", "/")
        or "*" in url
        or (local and not dev)
    ):
        raise ConfigError("CONNECT_PUBLIC_URL")
    return f"{parts.scheme}://{parts.netloc}"


def _return_path(value: str) -> str:
    if not value.startswith("/") or value.startswith("//") or "\\" in value or "?" in value:
        raise ConfigError("CONNECT_M365_RETURN_PATH")
    if "#" in value or any(ord(c) < 0x20 for c in value):  # noqa: PLR2004
        raise ConfigError("CONNECT_M365_RETURN_PATH")
    return value


def _number(env: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    raw = env.get(name, "")
    if not raw:
        return default
    if not raw.isdigit() or not low <= int(raw) <= high:
        raise ConfigError(name)
    return int(raw)


def _exchanges_per_hour(env: Mapping[str, str]) -> int:
    name = "CONNECT_M365_PERSON_EXCHANGES_PER_HOUR"
    value = _number(env, name, EXCHANGES_PER_HOUR, 0, 100000)
    if value == 0:
        log.warning(
            "%s=0: the rate per person is unlimited; the fixed quota of signatures still applies",
            name,
        )
    elif value > EXCHANGES_PER_HOUR_FIT:
        log.warning(
            "%s is above what the fixed quota of signatures of a person allows (%d an hour): "
            "the fixed quota refuses first",
            name,
            EXCHANGES_PER_HOUR_FIT,
        )
    return value


def persons_config(env: Mapping[str, str]) -> PersonsConfig:
    """The settings; `off` (the default) reads nothing else."""
    mode = env.get("CONNECT_M365_PERSONS", "off") or "off"
    if mode not in MODES:
        raise ConfigError("CONNECT_M365_PERSONS")
    if mode == "off":
        return PersonsConfig()
    dev = env.get("CONNECT_M365_PERSONS_DEV", "") == "1"
    client = env.get("CONNECT_M365_SESSION_CLIENT", "")
    if not CLIENT.fullmatch(client):
        raise ConfigError("CONNECT_M365_SESSION_CLIENT")
    issuer = env.get("CONNECT_OIDC_ISSUER", "")
    if not (issuer.startswith("https://") or (dev and issuer.startswith("http://"))):
        raise ConfigError("CONNECT_OIDC_ISSUER")
    return PersonsConfig(
        mode=mode,
        public_url=_exact_origin(env.get("CONNECT_PUBLIC_URL", ""), dev=dev),
        return_path=_return_path(env.get("CONNECT_M365_RETURN_PATH", "/")),
        session_client=client,
        issuer=issuer,
        idle_days=_number(env, "CONNECT_M365_PERSON_IDLE_DAYS", IDLE_DAYS, 1, IDLE_MAX_DAYS),
        confirm_days=_number(
            env, "CONNECT_M365_PERSON_CONFIRM_DAYS", CONFIRM_DAYS, 1, CONFIRM_MAX_DAYS
        ),
        allow_guests=env.get("CONNECT_M365_ALLOW_GUESTS", "") == "1",
        exchanges_per_hour=_exchanges_per_hour(env),
        dev=dev,
    )
