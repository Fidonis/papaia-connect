"""The operator's check of the stored `resources` of the accounts of the target `m365`.

Accounts written before version 1 hold the older text. It is read, never migrated by SQL
(ADR 0004, addendum); this check finds what the read cannot release in full and lifts what
version 1 names without loss. The report names accounts by id, never a mailbox.
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass

from papaia_kit.correlation import new_correlation_id

from papaia_connect.audit import config_event
from papaia_connect.journal import Signer
from papaia_connect.m365_resources import KINDS, LEGACY_OK, assess
from papaia_connect.removal import valid_operator, valid_reason
from papaia_connect.store import Store

log = logging.getLogger("papaia_connect.journal")


@dataclass(frozen=True)
class Finding:
    account: str
    kind: str
    lifted: str | None


async def scan(store: Store) -> list[Finding]:
    """One finding per account of a team application (accounts of persons hold no text)."""
    connected = {g.account_id for g in await store.grants()}
    return [
        Finding(a.id, *assess(a.resources))
        for a in await store.accounts()
        if a.application and a.id not in connected
    ]


def counts(findings: list[Finding]) -> dict[str, int]:
    seen = Counter(f.kind for f in findings)
    return {kind: seen[kind] for kind in KINDS}


async def lift(store: Store, signer: Signer, *, operator: str, reason: str) -> list[str]:
    """Raise every older text that version 1 names without loss; the ids lifted.

    An account whose text changed since it was read is left alone. One journal entry.
    """
    operator, reason = valid_operator(operator), valid_reason(reason)
    done: list[str] = []
    async with store.atomic():
        stored = {a.id: a.resources for a in await store.accounts()}
        for f in await scan(store):
            if f.kind != LEGACY_OK or f.lifted is None:
                continue
            if await store.lift_resources(f.account, stored[f.account], f.lifted):
                done.append(f.account)
        if done:
            facts = {"operator": operator, "reason": reason, "accounts": len(done), "ids": done}
            entry = await store.append("m365.resources.lifted", "registry", facts, signer)
            await store.audit(config_event("m365-resources-lifted", new_correlation_id(), 1))
            log.info("journal seq=%d kind=m365.resources.lifted digest=%s", entry.seq, entry.digest)
    return done


__all__ = ["Finding", "counts", "lift", "scan"]
