"""Rules of the target `m365` that are neither storage nor the signing itself.

The values of the quota, the limits of the text `resources` and the check of
the ids of a Microsoft application. Nothing here talks to a key service or to
Microsoft.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from papaia_kit.halt import HaltGuard

from papaia_connect.assertion_keys import AssertionKeys, KeyRef
from papaia_connect.model import SIGNABLE, KeyVersion, RegistryError

log = logging.getLogger("papaia_connect.keys")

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


# --- the running part: key service, checks, counters ------------------------

CHECK_EVERY_S = 300.0
RENEW_RETRY_S = 60.0
RENEW_MAX_S = 6 * 3600.0
FAILED_CHECK_EVERY_S = 10.0
EXPIRY_WARNING_DAYS = 30
HALT_CODE = "PK-HALT-001"


class Signing:
    """What the running registry needs to hand over assertions: the service part of the
    key provider, its checks, the quota and the platform halt.

    `verify` is the check of a key version before it signs: the key must still be one
    that cannot leave the key service. Its answer is kept for `CHECK_EVERY_S` (a
    failure for `FAILED_CHECK_EVERY_S`), so a signature costs no extra call. A key
    service that is down fails every call closed with `CONNECT-KEYS`; nothing is
    signed locally.
    """

    def __init__(
        self,
        keys: AssertionKeys,
        provider: str,
        quota: Quota | None = None,
        *,
        halt: HaltGuard | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.keys, self.provider = keys, provider
        self.quota = quota or Quota()
        self.halt, self.clock = halt, clock
        self._checked: dict[KeyRef, tuple[float, str | None]] = {}
        self.handed = 0
        self.refused: dict[str, int] = {}
        self.check_failures = 0

    def halted(self) -> bool:
        """The platform halt is on (a missing or broken halt folder counts as on)."""
        return self.halt is not None and self.halt.check().active

    def count_refusal(self, code: str) -> None:
        self.refused[code] = self.refused.get(code, 0) + 1

    async def verify(self, ref: KeyRef) -> None:
        now = self.clock()
        known = self._checked.get(ref)
        if known is not None:
            at, error = known
            if now - at < (CHECK_EVERY_S if error is None else FAILED_CHECK_EVERY_S):
                if error is not None:
                    raise RegistryError("CONNECT-KEYS", error)
                return
        try:
            await self.keys.check(ref)
        except RegistryError as exc:
            self.check_failures += 1
            detail = str(exc).partition(": ")[2] or "key check failed"
            self._checked[ref] = (now, detail)
            raise
        self._checked[ref] = (now, None)

    async def verify_all(self, versions: Iterable[KeyVersion]) -> int:
        """Check every version that can sign; returns how many failed (logged, never raised)."""
        failed = 0
        for key in versions:
            if key.state not in SIGNABLE:
                continue
            ref = KeyRef(key.label, key.inner_version)
            self._checked.pop(ref, None)
            try:
                await self.verify(ref)
            except RegistryError as exc:
                failed += 1
                log.error("key check failed label=%s version=%d: %s", ref.label, ref.version, exc)
        return failed

    async def renew(self) -> float | None:
        """Renew the token of the key service if it can be; the seconds until the next renewal.

        None: the key service has no token to renew (a hardware module). A failure is
        counted and logged, and tried again soon.
        """
        renew = getattr(self.keys, "renew_self", None)
        if renew is None:
            return None
        try:
            ttl = float(await renew())
        except RegistryError as exc:
            log.error("renewal of the key service token failed: %s", exc)
            return RENEW_RETRY_S
        return min(max(ttl / 2, RENEW_RETRY_S), RENEW_MAX_S)

    def render(self, versions: Iterable[KeyVersion], now: datetime) -> str:
        """Counters and gauges for the scraper: ids of the registry only, never a value."""
        out = [
            "# TYPE connect_m365_signing_configured gauge",
            "connect_m365_signing_configured 1",
            "# TYPE connect_m365_assertions_handed_total counter",
            f"connect_m365_assertions_handed_total {self.handed}",
            "# TYPE connect_m365_refusals_total counter",
        ]
        for code, n in sorted(self.refused.items()):
            out.append(f'connect_m365_refusals_total{{code="{code}"}} {n}')
        out += [
            "# TYPE connect_m365_rate_refusals_total counter",
            f"connect_m365_rate_refusals_total {self.refused.get('CONNECT-RATE', 0)}",
        ]
        failures = int(getattr(self.keys, "failures", 0))
        renew_failures = int(getattr(self.keys, "renew_failures", 0))
        out += [
            "# TYPE connect_m365_key_service_failures_total counter",
            f"connect_m365_key_service_failures_total {failures}",
            "# TYPE connect_m365_key_check_failures_total counter",
            f"connect_m365_key_check_failures_total {self.check_failures}",
            "# TYPE connect_m365_token_renew_failures_total counter",
            f"connect_m365_token_renew_failures_total {renew_failures}",
            "# TYPE connect_m365_token_ttl_seconds gauge",
            f"connect_m365_token_ttl_seconds {float(getattr(self.keys, 'token_ttl', 0.0)):.0f}",
            "# TYPE connect_m365_key_check_ok gauge",
            f"connect_m365_key_check_ok {int(all(e is None for _, e in self._checked.values()))}",
            "# TYPE connect_m365_certificate_days_left gauge",
        ]
        for key in versions:
            if key.state == "active":
                days = (key.not_after - now).total_seconds() / 86400
                out.append(
                    f'connect_m365_certificate_days_left{{application="{key.application}"}}'
                    f" {days:.1f}"
                )
        return "\n".join(out) + "\n"

    def expiring(self, versions: Iterable[KeyVersion], now: datetime) -> list[KeyVersion]:
        """Versions that sign and whose certificate ends within the warning period."""
        limit = now + timedelta(days=EXPIRY_WARNING_DAYS)
        return [k for k in versions if k.state in SIGNABLE and k.not_after <= limit]


async def upkeep(
    signing_of: Callable[[], Signing | None],
    keys_of: Callable[[], Awaitable[list[KeyVersion]]],
    stop: asyncio.Event,
    *,
    tick_s: float = 30.0,
    clock: Callable[[], float] = time.monotonic,
    on_tick: Callable[[], Awaitable[None]] | None = None,
) -> None:
    """Keep the signing running: check the keys, warn of ending certificates, renew the token.

    A step that fails is logged and tried again at the next tick; this loop never ends the
    service. It does nothing while the signing keys are not set up.
    """
    next_check = next_renew = 0.0
    while not stop.is_set():
        signing, now = signing_of(), clock()
        if on_tick is not None:
            try:
                await on_tick()
            except Exception as exc:  # noqa: BLE001 - the upkeep never ends the service
                log.error("upkeep tick failed: %s", type(exc).__name__)
        if signing is not None:
            try:
                if now >= next_check:
                    versions = await keys_of()
                    await signing.verify_all(versions)
                    for key in signing.expiring(versions, datetime.now(UTC)):
                        log.warning(
                            "certificate of key %s version %d ends on %s",
                            key.label,
                            key.version,
                            key.not_after.date().isoformat(),
                        )
                    next_check = now + CHECK_EVERY_S
                if now >= next_renew:
                    delay = await signing.renew()
                    next_renew = now + (delay if delay is not None else CHECK_EVERY_S * 12)
            except Exception as exc:  # noqa: BLE001 - the upkeep never ends the service
                log.error("upkeep of the signing keys failed: %s", type(exc).__name__)
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), tick_s)
