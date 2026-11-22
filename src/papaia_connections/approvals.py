"""The four-eyes rule of the installation, read from the platform catalog (E-18).

- The core publishes one setting `approvals.four_eyes` (`on`/`off`, default
  `off`) in `platform/services.json`; the registry reads it with the kit's
  catalog reader and keeps no setting of its own.
- In the profile `kritis` four eyes are always on, whatever the catalog says.
- Fail closed: no catalog, or none valid yet, means four eyes on.
- The database setting `settings.four_eyes`, which the trigger on `targets`
  enforces as the last line of defence, follows the catalog at the start and
  within 60 s of a change (`SettingsFollower`).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping
from contextlib import suppress
from pathlib import Path

from papaia_kit.catalog import Catalog, ServicesReader, four_eyes_required
from papaia_kit.correlation import new_correlation_id

from papaia_connections.audit import config_event
from papaia_connections.model import RegistryError
from papaia_connections.store import Store

log = logging.getLogger("papaia_connections.approvals")

PROFILES = ("standard", "kritis")
# Where the core mounts its catalog read-only, unless CONNECTIONS_PLATFORM_CATALOG says otherwise.
CATALOG_PATH = "/etc/papaia/platform/services.json"
# The reader looks at the file at most every 30 s; with a step every 15 s a
# change reaches the database within 45 s.
FOLLOW_EVERY_S = 15.0


class FourEyes:
    """Whether an approval of a target needs a second person."""

    def __init__(
        self,
        catalog: Callable[[], Catalog | None],
        *,
        profile: str = "standard",
        path: Path | None = None,
    ) -> None:
        if profile not in PROFILES:
            raise RegistryError("CONNECTIONS-INVALID", f"profile {profile}")
        self._catalog, self.profile, self.path = catalog, profile, path

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> FourEyes:
        path = Path(env.get("CONNECTIONS_PLATFORM_CATALOG", "") or CATALOG_PATH)
        profile = env.get("CONNECTIONS_PROFILE", "") or "standard"
        return cls(ServicesReader(path).get, profile=profile, path=path)

    def required(self) -> bool:
        return self.profile == "kritis" or four_eyes_required(self._catalog())


class SettingsFollower:
    """Keeps `settings.four_eyes` of the database equal to the rule in force.

    `apply` writes the value as the owner of the schema and says whether it
    changed. Each change leaves a `config_changed` row; the change of the
    setting itself is the core's `four_eyes_changed` row.
    """

    def __init__(
        self,
        four_eyes: FourEyes,
        apply: Callable[[bool], Awaitable[bool]],
        store: Store,
        *,
        every: float = FOLLOW_EVERY_S,
    ) -> None:
        self.four_eyes, self.apply, self.store, self.every = four_eyes, apply, store, every
        self._applied: bool | None = None

    async def tick(self) -> bool:
        """Bring the database to the rule in force; True when its value changed."""
        wanted = self.four_eyes.required()
        if wanted is self._applied:
            return False
        changed = await self.apply(wanted)
        self._applied = wanted
        if changed:
            log.info("four eyes in the database: %s", "on" if wanted else "off")
            async with self.store.atomic():
                await self.store.audit(config_event("settings", new_correlation_id(), 1))
        return changed

    async def run(self, stop: asyncio.Event) -> None:
        """Step every `every` seconds until `stop`; a failed step is tried again."""
        while not stop.is_set():
            with suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), self.every)
            if stop.is_set():
                return
            try:
                await self.tick()
            except Exception as exc:  # noqa: BLE001 - the loop must outlive a database outage
                log.warning("four eyes not applied to the database: %s", type(exc).__name__)
