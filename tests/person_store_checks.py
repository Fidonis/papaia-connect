"""Properties of the store that the connection of a person relies on, written once and run
against the in-memory store (unit tests) and against PostgreSQL (live tests)."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from papaia_connect.crypto import KeyProvider, seal_values
from papaia_connect.model import Account, RegistryError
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
        uuid.uuid4().hex, target, f"person:{who}", "Microsoft 365", "", ("m365-connect",),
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
            uuid.uuid4().hex, target, f"person:{who}", "Microsoft 365", "", ("m365-connect",),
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


async def _accepted(call: Any) -> bool:
    """Whether the store takes what it is asked: any refusal, of the port or of the schema."""
    try:
        await call
    except Exception:  # noqa: BLE001 - which error is the store's own business here
        return False
    return True


async def the_states_are_those_of_the_schema(
    store: Any, keys: KeyProvider, target: str, application: str
) -> None:
    """A store takes the same states, phases and identities as the schema of the database and
    refuses the same ones, and a refusal leaves nothing of the step behind. Run against the
    in-memory store and against PostgreSQL with the same cases."""
    tag = uuid.uuid4().hex[:8]

    def account(who: str, *, on: str = target) -> Account:
        return Account(
            uuid.uuid4().hex, on, f"person:{who}", "Microsoft 365", "", ("m365-connect",),
            who, "", application, "",
        )  # fmt: skip

    def grant(acc: Account, **kw: Any) -> Grant:
        fields: dict[str, Any] = {
            "classes": ("base",), "state": "active", "confirmed": True,
            "connected_at": NOW, "last_ok_at": NOW,
        }  # fmt: skip
        tid, oid = str(uuid.uuid4()), str(uuid.uuid4())
        return Grant(
            acc.id, kw.pop("application", application), acc.created_by,
            kw.pop("tid", tid), kw.pop("oid", oid), **{**fields, **kw},
        )  # fmt: skip

    async def create(acc: Account, g: Grant) -> bool:
        sealed = await seal_values(keys, acc.id, target, {"refresh_token": "t"})
        return await _accepted(store.create_grant(acc, sealed, g))

    async def nothing_of(acc: Account) -> None:
        assert await store.grant(acc.id) is None and await store.envelope(acc.id) is None
        assert await store.account(acc.id) is None

    # A grant is made only in a state and a generation the schema knows, for an application
    # and a target that exist.
    for label, bad in (
        ("state", {"state": "lock"}),
        ("state", {"state": ""}),
        ("generation", {"generation": 0}),
        ("application", {"application": "no-such-application"}),
    ):
        refused = account(f"bad-{label}-{tag}")
        assert not await create(refused, grant(refused, **bad)), bad
        await nothing_of(refused)
    stray = account(f"stray-{tag}", on="no-such-target")
    assert not await create(stray, grant(stray))
    await nothing_of(stray)
    # A Microsoft account belongs to one person, and a person has one connection per application.
    first = account(f"one-{tag}")
    made = grant(first)
    assert await create(first, made)
    other = account(f"two-{tag}")
    assert not await create(other, grant(other, tid=made.tid, oid=made.oid))
    await nothing_of(other)
    again = account(first.created_by)
    assert not await create(again, grant(again))
    await nothing_of(again)
    # A renewal in an unknown state changes nothing.
    renewed = grant(first, state="lock", generation=1)
    sealed = await seal_values(keys, first.id, target, {"refresh_token": "t2"})
    assert not await _accepted(store.renew_grant(renewed, sealed))
    assert (await store.grant(first.id)).state == "active"
    assert (await store.grant(first.id)).generation == 1
    # A connection ends only in `reconnect` or `locked`, whatever else is asked for.
    for state in ("lock", "active", "pending-confirm", ""):
        assert not await _accepted(store.end_grant(first.id, 1, None, state)), state
        assert (await store.grant(first.id)).state == "active"
        assert await store.envelope(first.id) is not None  # the token was not taken either
    assert await store.end_grant(first.id, 1, None, "reconnect")
    assert (await store.grant(first.id)).state == "reconnect"
    assert await store.envelope(first.id) is None
    await store.delete_account(first.id)


async def the_phases_are_those_of_the_schema(store: Any, application: str) -> None:
    """A process is stored only in a phase and under an identifier the schema knows, for an
    application that exists, and moves only to a known phase; a refused step changes nothing."""
    tag = uuid.uuid4().hex[:8]

    # A process is stored only in a phase and with an identifier the schema knows, for an
    # application that exists; a refused one does not replace the process of the same person.
    def process(who: str, **kw: Any) -> Pending:
        fields: dict[str, Any] = {
            "id": uuid.uuid4().hex,
            "phase": "ticket",
            "application": application,
        }
        fields.update(kw)
        return Pending(
            fields["id"], who, fields["application"], ("base",), fields["phase"], "t",
            NOW + 60, NOW + 600,
        )  # fmt: skip

    who = f"proc-{tag}"
    held = process(who)
    assert await _accepted(store.put_pending(held))
    for bad in ({"phase": "lock"}, {"id": "not-an-id"}, {"application": "no-such-application"}):
        assert not await _accepted(store.put_pending(process(who, **bad))), bad
        assert await store.pending(held.id) is not None  # not replaced by a refused one
        assert await store.pending_of(who) == 1
    replacement = process(who)
    assert await _accepted(store.put_pending(replacement))
    assert await store.pending(held.id) is None and await store.pending(replacement.id)
    # A process moves only to a phase the schema knows.
    moved = await _accepted(
        store.advance_pending(
            replacement.id, key="ticket_hash", digest="t", phase="ticket", now=NOW,
            to_phase="lock", fields={},
        )
    )  # fmt: skip
    assert not moved
    assert (await store.pending(replacement.id)).phase == "ticket"
    await store.drop_pending(replacement.id)


async def a_removal_stops_the_connections_that_began_before_it(store: Any, signer: Any) -> None:
    """`admit_connection` lets a connection through while no removal of its service is newer
    than the one the registry saw at its start, and refuses it after one."""
    service = f"s{uuid.uuid4().hex[:8]}"
    before = await store.last_removal(service)
    assert before == 0
    async with store.atomic():
        await store.admit_connection(service, before)
    await store.append("service-removed", "registry", {"service": service}, signer)
    await store.append("service-removed", "registry", {"service": "another"}, signer)
    after = await store.last_removal(service)
    assert after > before
    async with store.atomic():
        await store.admit_connection(service, after)  # this process has seen it
    refused = False
    try:
        async with store.atomic():
            await store.admit_connection(service, before)
    except RegistryError as exc:
        refused = exc.code == "CONNECT-STATE"
    assert refused


async def an_identity_is_the_tenant_and_the_object_id(
    store: Any, keys: KeyProvider, target: str, application: str
) -> None:
    """The same object id in another tenant is another identity; the same pair is one person's."""
    tag, oid = uuid.uuid4().hex[:8], str(uuid.uuid4())
    tenants = [str(uuid.uuid4()), str(uuid.uuid4())]
    made: list[Account] = []

    async def connect(who: str, tid: str) -> bool:
        account = Account(
            uuid.uuid4().hex, target, f"person:{who}", "Microsoft 365", "", ("m365-connect",),
            who, "", application, "",
        )  # fmt: skip
        sealed = await seal_values(keys, account.id, target, {"refresh_token": "t"})
        grant = Grant(
            account.id, application, who, tid, oid, ("base",), "active", True, NOW, NOW,
        )  # fmt: skip
        if not await _accepted(store.create_grant(account, sealed, grant)):
            return False
        made.append(account)
        return True

    assert await connect(f"a-{tag}", tenants[0])
    assert await connect(f"b-{tag}", tenants[1])  # the same oid, another tenant: another identity
    assert not await connect(f"c-{tag}", tenants[0])  # the same pair: one person's
    first = await store.grant_by_identity(tenants[0], oid)
    second = await store.grant_by_identity(tenants[1], oid)
    assert first is not None and second is not None and first.person != second.person
    assert {g.person for g in await store.grants() if g.oid == oid} == {f"a-{tag}", f"b-{tag}"}
    for account in made:
        await store.delete_account(account.id)


async def a_nonce_is_taken_once(stores: list[Any]) -> None:
    """A client nonce is taken once within the time kept, also by many at once through every
    connection to the store, and again once that time is over."""
    digest = uuid.uuid4().hex
    got = await asyncio.gather(
        *[stores[i % len(stores)].take_nonce(digest, NOW, 100.0) for i in range(8)]
    )
    assert sorted(got) == [False] * 7 + [True]
    assert not await stores[0].take_nonce(digest, NOW + 99, 100.0)
    assert await stores[-1].take_nonce(digest, NOW + 101, 100.0)  # its time is over: taken anew
    assert not await stores[0].take_nonce(digest, NOW + 102, 100.0)
    assert await stores[0].purge_nonces(NOW + 200) >= 1
    assert await stores[0].take_nonce(digest, NOW + 201, 100.0)
    await stores[0].purge_nonces(NOW + 400)
