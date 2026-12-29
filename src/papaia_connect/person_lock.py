"""The operator's lock on the connections of persons to Microsoft 365.

`lock` deletes every person's refresh token, moves the connections to `locked`, ends every
process of a connection that is not finished, holds the service `m365-connect` and sets a flag that
nothing but `resume` clears: until then no connection is made or renewed, whoever asks and
whatever the platform's settings say. Releasing the hold of the service does not lift it.
It is a host command (`m365-persons`), run with the owner's login like `remove-person`; the
journal names the operator and the reason and the counts, never a person.
"""

from __future__ import annotations

import logging

from papaia_kit.correlation import new_correlation_id

from papaia_connect.audit import config_event
from papaia_connect.journal import Signer
from papaia_connect.m365 import SERVICE as M365_SERVICE
from papaia_connect.model import RegistryError
from papaia_connect.removal import valid_operator, valid_reason
from papaia_connect.store import Store

log = logging.getLogger("papaia_connect.journal")
SERVICE = M365_SERVICE
HOLD_REASON = "connections of persons locked by the operator"


async def status(store: Store) -> tuple[bool, int, int]:
    """(locked, connections, processes not finished)."""
    return (
        await store.person_locked(),
        len(await store.grants()),
        await store.pending_count(),
    )


async def _record(store: Store, signer: Signer, kind: str, facts: dict[str, object]) -> None:
    entry = await store.append(kind, "registry", facts, signer)
    await store.audit(config_event(kind.replace(".", "-"), new_correlation_id(), 1))
    log.info("journal seq=%d kind=%s digest=%s mac=%s", entry.seq, kind, entry.digest, entry.mac)


async def lock(
    store: Store, signer: Signer, *, operator: str, reason: str, now: float
) -> tuple[int, int]:
    """Lock; (connections whose token was deleted, processes deleted)."""
    operator, reason = valid_operator(operator), valid_reason(reason)
    async with store.atomic():
        connections, processes = await store.lock_persons(now, operator, reason)
        held = await store.put_hold(SERVICE, HOLD_REASON)
        await _record(
            store,
            signer,
            "m365.persons.locked",
            {
                "operator": operator,
                "reason": reason,
                "connections": connections,
                "processes": processes,
                "held": held,
            },
        )
    return connections, processes


async def resume(store: Store, signer: Signer, *, operator: str, reason: str, now: float) -> None:
    """Resume connections: clear the lock. The hold of the service stays as it is: it is
    released as ever, by a person. Connections stay `locked`; every person connects again."""
    operator, reason = valid_operator(operator), valid_reason(reason)
    async with store.atomic():
        if not await store.person_locked():
            raise RegistryError("CONNECT-STATE", "not locked")
        await store.set_person_lock(False, operator, reason, now)
        await _record(
            store, signer, "m365.persons.resumed", {"operator": operator, "reason": reason}
        )
