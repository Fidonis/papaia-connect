"""Properties of the store that the connection of a person relies on, written once and run
against the in-memory store (unit tests) and against PostgreSQL (live tests)."""

from __future__ import annotations

import uuid
from typing import Any

from papaia_connect.crypto import KeyProvider, seal_values
from papaia_connect.model import Account
from papaia_connect.person_model import Grant, Pending

NOW = 1_800_000_000.0


async def pending_phase_and_time(store: Any, application: str) -> None:
    """A process is consumed only in the phase of Microsoft's return, in time, and with the
    right secrets; every other consumption ends it without handing it out."""

    def pending(person: str, phase: str, expires: float = NOW + 600) -> Pending:
        return Pending(
            uuid.uuid4().hex,
            person,
            application,
            ("base",),
            phase,
            "t",
            NOW + 60,
            expires,
            bind_hash="b",
            state_hash="s",
        )

    for phase in ("ticket", "session", "checking"):
        p = pending(f"early-{phase}-{uuid.uuid4().hex[:6]}", phase)
        await store.put_pending(p)
        assert await store.consume_pending(p.id, "s", "b", NOW) is None
        assert await store.pending(p.id) is None  # the attempt ended it
    late = pending(f"late-{uuid.uuid4().hex[:6]}", "microsoft", NOW - 1)
    await store.put_pending(late)
    assert await store.consume_pending(late.id, "s", "b", NOW) is None
    assert await store.pending(late.id) is None
    wrong = pending(f"wrong-{uuid.uuid4().hex[:6]}", "microsoft")
    await store.put_pending(wrong)
    assert await store.consume_pending(wrong.id, "other", "b", NOW) is None
    assert await store.pending(wrong.id) is not None  # a wrong secret changes nothing
    assert await store.consume_pending(wrong.id, "s", "other", NOW) is None
    assert await store.pending(wrong.id) is None  # the right state with a wrong cookie ends it
    good = pending(f"good-{uuid.uuid4().hex[:6]}", "microsoft")
    await store.put_pending(good)
    got = await store.consume_pending(good.id, "s", "b", NOW)
    assert got is not None and got.id == good.id
    assert await store.consume_pending(good.id, "s", "b", NOW) is None  # once


async def rotation_needs_lease_and_generation(
    store: Any, keys: KeyProvider, target: str, application: str
) -> None:
    """A rotated token is stored only for the holder of the lease and only for the generation
    that was read; the generation counts up with every stored token."""
    who = f"rot-{uuid.uuid4().hex[:8]}"
    account = Account(
        uuid.uuid4().hex, target, f"person:{who}", "Microsoft 365", "", ("m365",),
        who, "", application, "",
    )  # fmt: skip
    envelope = await seal_values(keys, account.id, target, {"refresh_token": "first"})
    await store.create_grant(
        account,
        envelope,
        Grant(
            account.id, application, who, str(uuid.uuid4()), str(uuid.uuid4()),
            ("base",), "active", True, NOW, NOW,
        ),
    )  # fmt: skip
    leased = await store.lease_grant(account.id, "lease-1", NOW, 30.0)
    assert leased is not None
    generation = leased[0].generation
    sealed = await seal_values(keys, account.id, target, {"refresh_token": "second"})
    # The wrong generation, the wrong lease: nothing is stored, the lease stays.
    assert not await store.store_rotated(account.id, "lease-1", generation + 1, sealed, NOW)
    assert not await store.store_rotated(account.id, "lease-2", generation, sealed, NOW)
    assert (await store.grant(account.id)).generation == generation
    assert await store.lease_grant(account.id, "lease-3", NOW + 1, 30.0) is None  # still held
    assert await store.store_rotated(account.id, "lease-1", generation, sealed, NOW + 2)
    after = await store.grant(account.id)
    assert after.generation == generation + 1 and not after.lease_id
    # The same write again (a lease that ended) stores nothing.
    assert not await store.store_rotated(account.id, "lease-1", generation, sealed, NOW + 3)
    # A lease whose time is over is taken over, and then only the new holder writes.
    first = await store.lease_grant(account.id, "lease-4", NOW + 10, 30.0)
    assert first is not None
    taken = await store.lease_grant(account.id, "lease-5", NOW + 50, 30.0)
    assert taken is not None
    assert not await store.store_rotated(
        account.id, "lease-4", first[0].generation, sealed, NOW + 51
    )
    assert await store.touch_grant(account.id, "lease-5", taken[0].generation, NOW + 52)
    await store.delete_account(account.id)


async def only_the_unconfirmed_are_deleted(
    store: Any, keys: KeyProvider, target: str, application: str
) -> None:
    """The deletion of an unconfirmed connection checks the state in the same step."""
    made = []
    for state in ("pending-confirm", "active"):
        who = f"unc-{uuid.uuid4().hex[:8]}"
        account = Account(
            uuid.uuid4().hex, target, f"person:{who}", "Microsoft 365", "", ("m365",),
            who, "", application, "",
        )  # fmt: skip
        await store.create_grant(
            account,
            await seal_values(keys, account.id, target, {"refresh_token": "t"}),
            Grant(
                account.id, application, who, str(uuid.uuid4()), str(uuid.uuid4()),
                ("base",), state, state == "active", NOW, NOW,
            ),
        )  # fmt: skip
        made.append(account.id)
    unconfirmed, confirmed = made
    assert await store.delete_unconfirmed(confirmed) is False
    assert await store.grant(confirmed) is not None and await store.envelope(confirmed)
    assert await store.delete_unconfirmed(unconfirmed) is True
    assert await store.grant(unconfirmed) is None and await store.envelope(unconfirmed) is None
    assert await store.delete_unconfirmed(unconfirmed) is False
    await store.delete_account(confirmed)
