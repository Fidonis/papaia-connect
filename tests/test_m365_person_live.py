"""Connections of persons against a live PostgreSQL, as the service's login (`make test-live`)."""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import asyncpg
import httpx
import person_store_checks
import pytest
from catalogs import four_eyes as rule
from m365_world import M365
from memory_keys import MemoryRsa
from memory_store import ephemeral_signer
from person_world import FakePlatform
from signin_replica import AUTHORITY, Replica
from test_assertion_keys_live import DSN
from test_db_live import _service_login

from papaia_connect import person_lock
from papaia_connect import registry as registry_module
from papaia_connect.crypto import MasterKeys, seal_values
from papaia_connect.db import DbStore, migrate
from papaia_connect.keyceremony import Ceremony
from papaia_connect.m365 import Quota, Signing
from papaia_connect.model import CONSENT_MISSING, Account, Person, RegistryError
from papaia_connect.person_config import PersonsConfig
from papaia_connect.person_connections import PersonConnections
from papaia_connect.person_model import Grant
from papaia_connect.redeemer import DirectRedeemer
from papaia_connect.registry import Registry
from papaia_connect.removal import remove

pytestmark = pytest.mark.live

WHO: dict[str, Any] = {"operator": "ops-anna", "reason": "live test", "confirm": True}
CONFIG = PersonsConfig(
    mode="direct",
    public_url="https://connect.test",
    return_path="/me",
    session_client="connect-m365-session",
    issuer="https://id.test/realms/papaia",
    wait_s=10.0,
    retry_s=0.0,
)
ADMIN = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))


class Rig:
    """Two replicas of the registry over one database, one replica of the sign-in service."""

    def __init__(self) -> None:
        self.stores: list[DbStore] = []
        self.registries: list[Registry] = []
        self.persons: list[PersonConnections] = []
        self.replica: Replica
        self.platform = FakePlatform()
        self.application = ""
        self.target = ""

    async def build(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, revoke_old: bool = True
    ) -> Rig:
        await migrate(DSN)
        login = await _service_login()
        rsa = MemoryRsa()
        tenant, client = str(uuid.uuid4()), str(uuid.uuid4())
        self.replica = Replica(tenant, client, revoke_old=revoke_old)
        http = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.replica.app))
        for i in range(2):
            store = await DbStore.connect(login)
            registry = Registry(
                store,
                MasterKeys.open_or_create(tmp_path / "keys")
                if i
                else MasterKeys.create(tmp_path / "keys", kid="k1"),
                signer=ephemeral_signer(),
                services=["m365-connect"],
                four_eyes=rule(tmp_path, "off"),
                signing=Signing(rsa, "openbao", Quota(10_000, 10_000, 10**6, 10**6)),
            )
            registry.persons = PersonConnections(
                registry, CONFIG, DirectRedeemer(http, authority=AUTHORITY), self.platform
            )
            self.stores.append(store)
            self.registries.append(registry)
            self.persons.append(registry.persons)
        first = self.registries[0]
        owner = await DbStore.connect(DSN)
        try:
            target = await first.propose_target(ADMIN, {**M365})
            if target.state != "approved":
                await first.approve_target(
                    Person("erik", frozenset({"staff"}), frozenset({"connect-admin"})), target.id
                )
            application = await first.add_application(
                ADMIN,
                {"tenant_id": tenant, "client_id": client, "target": target.id, "kind": "person"},
            )
            ceremony = Ceremony(owner, rsa, "openbao", ephemeral_signer())
            await ceremony.create_version(application.id, **WHO)
            await ceremony.activate(application.id, 1, **WHO)
        finally:
            await owner.pool.close()
        self.application, self.target = application.id, target.id
        return self

    async def close(self) -> None:
        for store in self.stores:
            await store.pool.close()

    async def prepare(
        self, person: str, oid: str, *, replica: int = 0
    ) -> Callable[[], Awaitable[str]]:
        """The browser flow of one person up to Microsoft's return; the call it returns is the
        callback, and its result is the word for the browser."""
        pc = self.persons[replica]
        started = await pc.start(
            Person(person, frozenset({"staff"})), self.application, ["mail.read"]
        )
        ticket = parse_qs(urlsplit(started["start_url"]).query)["ticket"][0]
        step = await pc.begin_session(ticket)
        assert step.cookie is not None
        code = self.platform.issue(person, step.location)
        q = parse_qs(urlsplit(step.location).query)
        step = await pc.session_callback(
            code=code, state=q["state"][0], error=None, cookie=step.cookie
        )
        if step.cookie is None:
            word = urlsplit(step.location).query

            async def refused() -> str:
                return word

            return refused
        m = {k: v[0] for k, v in parse_qs(urlsplit(step.location).query).items()}
        ms_code = self.replica.authorize(
            oid=oid,
            nonce=m["nonce"],
            challenge=m["code_challenge"],
            redirect_uri=m["redirect_uri"],
            scope=m["scope"],
        )
        cookie = step.cookie

        async def callback() -> str:
            return await pc.callback(code=ms_code, state=m["state"], error=None, cookie=cookie)

        return callback

    async def flow(self, person: str, oid: str, *, replica: int = 0) -> str:
        """The whole browser flow of one person; the result word."""
        return await (await self.prepare(person, oid, replica=replica))()

    async def account_of(self, person: str) -> str:
        grant = await self.stores[0].grant_of(person, self.application)
        assert grant is not None
        return grant.account_id


def run(tmp_path: Path, mp: pytest.MonkeyPatch, body: Any, **kw: Any) -> None:
    async def go() -> None:
        rig = await Rig().build(tmp_path, mp, **kw)
        try:
            await body(rig)
        finally:
            await rig.close()

    asyncio.run(go())


def person() -> str:
    return f"p{uuid.uuid4().hex[:8]}"


def test_a_person_connects_over_the_database_and_the_attacks_find_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        anna, oid = person(), str(uuid.uuid4())
        assert await rig.flow(anna, oid) == "confirm"
        store = rig.stores[0]
        account = await rig.account_of(anna)
        grant = await store.grant(account)
        assert grant is not None and grant.state == "pending-confirm" and grant.generation == 1
        # The same Microsoft account for another person, and a second one for the same person.
        assert await rig.flow(person(), oid, replica=1) == "forbidden"
        assert await rig.flow(anna, str(uuid.uuid4())) == "forbidden"
        # Replays through the database: a ticket twice, a callback twice.
        pc = rig.persons[0]
        started = await pc.start(Person(anna, frozenset({"staff"})), rig.application, [])
        ticket = parse_qs(urlsplit(started["start_url"]).query)["ticket"][0]
        step = await pc.begin_session(ticket)
        again = await rig.persons[1].begin_session(ticket)
        assert again.cookie is None and await store.pending_of(anna) == 0
        assert step.cookie is not None
        # The connection is only the sealed envelope and the row, no clear token.
        opened = await store.envelope(account)
        assert opened is not None
        await pc.confirm(Person(anna, frozenset()), account)
        got = await store.grant(account)
        assert got is not None and got.state == "active" and got.display == ""

    run(tmp_path, monkeypatch, body)


def test_many_refreshes_from_two_replicas_are_one_chain_without_a_loss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        anna = person()
        assert await rig.flow(anna, str(uuid.uuid4())) == "confirm"
        account = await rig.account_of(anna)
        await rig.persons[0].confirm(Person(anna, frozenset()), account)
        calls = [rig.persons[i % 2].access_token(anna, account) for i in range(12)]
        results = await asyncio.gather(*calls, return_exceptions=True)
        ok = [r for r in results if not isinstance(r, BaseException)]
        refused = [r for r in results if isinstance(r, RegistryError)]
        assert len(ok) + len(refused) == 12 and not refused, results
        grant = await rig.stores[0].grant(account)
        assert grant is not None and grant.generation == 1 + 12 and grant.state == "active"
        # The sign-in service revokes the old token on use: a fork or a lost write would show
        # as `invalid_grant` and a connection that needs the person again.
        stored = await rig.stores[1].envelope(account)
        assert stored is not None
        assert len(rig.replica.requests) >= 12
        assert len(rig.replica.refresh_tokens) == 1

    run(tmp_path, monkeypatch, body, revoke_old=True)


def test_the_lock_and_a_new_connection_never_leave_a_live_token_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        other = rig.stores[1]
        store = await DbStore.connect(DSN)  # the owner's login: the lock is the operator's
        for _ in range(15):
            who, oid = person(), str(uuid.uuid4())
            account = Account(
                uuid.uuid4().hex, rig.target, f"person:{who}", "Microsoft 365", "",
                ("m365-connect",), who, "", rig.application, "",
            )  # fmt: skip
            envelope = await seal_values(
                rig.registries[0].keys, account.id, rig.target, {"refresh_token": "t"}
            )
            grant = Grant(
                account.id,
                rig.application,
                who,
                str(uuid.uuid4()),
                oid,
                ("base",),
                "active",
                True,
                1.0,
                1.0,
            )

            async def create(a: Account = account, e: Any = envelope, g: Grant = grant) -> None:
                with contextlib.suppress(RegistryError):
                    await other.create_grant(a, e, g)

            await asyncio.gather(
                create(),
                person_lock.lock(store, ephemeral_signer(), operator="ops", reason="race", now=1.0),
            )
            made = await store.grant(account.id)
            kept = await store.envelope(account.id)
            # Either the connection was refused, or it was made before the lock and the lock took
            # its token: never an active connection that survives with a token while locked.
            assert made is None or (made.state == "locked" and kept is None), (made, kept)
            assert await store.person_locked()
            await store.set_person_lock(False, "ops", "next round", 2.0)
            await store.delete_account(account.id)
        await store.drop_hold("m365-connect")
        await store.pool.close()

    run(tmp_path, monkeypatch, body)


def test_two_callbacks_with_one_microsoft_account_at_once_make_exactly_one_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        first, second, oid = person(), person(), str(uuid.uuid4())
        calls = [
            await rig.prepare(first, oid, replica=0),
            await rig.prepare(second, oid, replica=1),
        ]
        words = await asyncio.gather(*[call() for call in calls])
        assert sorted(words) == ["confirm", "forbidden"], words
        store = rig.stores[0]
        made = [g for g in await store.grants() if g.oid == oid]
        assert len(made) == 1
        loser = second if made[0].person == first else first
        # The refused one left nothing behind: no grant, no account, no sealed token.
        assert await store.grant_of(loser, rig.application) is None
        assert [a for a in await store.accounts() if a.owner == f"person:{loser}"] == []
        assert await store.pending_of(loser) == 0
        assert await store.envelope(made[0].account_id) is not None

    run(tmp_path, monkeypatch, body)


def test_two_flows_of_one_person_at_once_end_in_one_connection_and_one_renewal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        anna, oid = person(), str(uuid.uuid4())
        store = rig.stores[0]
        # A new connection: the second start replaces the process of the first.
        first = await rig.prepare(anna, oid, replica=0)
        second = await rig.prepare(anna, oid, replica=1)
        words = await asyncio.gather(first(), second())
        assert sorted(words) == ["confirm", "invalid"], words
        [made] = [g for g in await store.grants() if g.person == anna]
        assert made.generation == 1 and await store.pending_of(anna) == 0
        # A renewal: of two flows at once one ends the connection once more, the other is void.
        again = await rig.prepare(anna, oid, replica=0)
        and_again = await rig.prepare(anna, oid, replica=1)
        words = await asyncio.gather(again(), and_again())
        assert sorted(words) == ["confirm", "invalid"], words
        [renewed] = [g for g in await store.grants() if g.person == anna]
        assert renewed.account_id == made.account_id and renewed.generation == 2
        assert len([a for a in await store.accounts() if a.owner == f"person:{anna}"]) == 1
        assert await store.envelope(made.account_id) is not None

    run(tmp_path, monkeypatch, body)


def test_the_lock_during_an_exchange_leaves_no_token_and_no_active_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        anna = person()
        assert await rig.flow(anna, str(uuid.uuid4())) == "confirm"
        account = await rig.account_of(anna)
        await rig.persons[0].confirm(Person(anna, frozenset()), account)
        owner = await DbStore.connect(DSN)
        try:
            rig.replica.gate = asyncio.Event()
            exchange = asyncio.create_task(rig.persons[0].access_token(anna, account))
            while rig.replica.entered < 1:  # noqa: ASYNC110 - the exchange has no event to wait for
                await asyncio.sleep(0.01)
            # The operator locks on the owner's login while the sign-in service holds the call.
            await person_lock.lock(owner, ephemeral_signer(), operator="ops", reason="x", now=1.0)
            rig.replica.gate.set()
            [answer] = await asyncio.gather(exchange, return_exceptions=True)
            assert getattr(answer, "code", None) == CONSENT_MISSING, answer
            grant = await owner.grant(account)
            assert grant is not None and grant.state == "locked" and not grant.lease_id
            assert await owner.envelope(account) is None  # no token, not the old and not the new
            assert [g for g in await owner.grants() if g.state == "active"] == []
        finally:
            await owner.set_person_lock(False, "ops", "done", 2.0)
            await owner.drop_hold("m365-connect")
            await owner.pool.close()

    run(tmp_path, monkeypatch, body)


def test_a_confirmation_and_the_lock_at_once_end_locked_and_confirm_nothing_afterwards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        anna = person()
        assert await rig.flow(anna, str(uuid.uuid4())) == "confirm"
        account = await rig.account_of(anna)
        store, owner = rig.stores[0], await DbStore.connect(DSN)
        locked = asyncio.Event()
        real = store.confirm_grant

        async def after_the_lock(account_id: str) -> bool:
            await locked.wait()  # the confirmation has read the connection; the lock commits now
            return await real(account_id)

        store.confirm_grant = after_the_lock  # type: ignore[method-assign]
        try:
            confirming = asyncio.create_task(
                rig.persons[0].confirm(Person(anna, frozenset()), account)
            )
            await asyncio.sleep(0.2)
            await person_lock.lock(owner, ephemeral_signer(), operator="ops", reason="x", now=1.0)
            locked.set()
            outcome: Any = (await asyncio.gather(confirming, return_exceptions=True))[0]
            assert getattr(outcome, "code", None) == "CONNECT-STATE", outcome
            grant = await owner.grant(account)
            assert grant is not None and grant.state == "locked" and not grant.confirmed
            assert await owner.envelope(account) is None
            entries = [e for e in await owner.journal() if e.kind == "m365.grant.confirmed"]
            assert all(e.facts.get("account") != account for e in entries)
        finally:
            store.confirm_grant = real  # type: ignore[method-assign]
            await owner.set_person_lock(False, "ops", "done", 2.0)
            await owner.drop_hold("m365-connect")
            await owner.pool.close()

    run(tmp_path, monkeypatch, body)


def test_the_exit_removes_the_connection_in_the_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        anna = person()
        assert await rig.flow(anna, str(uuid.uuid4())) == "confirm"
        account = await rig.account_of(anna)
        await rig.registries[0].seen(Person(anna, frozenset({"staff"})))
        store = rig.stores[0]
        await rig.persons[0].start(Person(anna, frozenset()), rig.application, [])  # a process
        removal = await remove(store, ephemeral_signer(), anna, operator="dora", reason="left")
        assert removal.connections == (account,) and removal.pending == 1
        assert await store.grant(account) is None and await store.envelope(account) is None
        assert await store.account(account) is None and await store.pending_of(anna) == 0
        assert (await store.grant_of(anna, rig.application)) is None

    run(tmp_path, monkeypatch, body)


def test_the_service_login_cannot_touch_the_lock_or_the_kind() -> None:
    async def go() -> None:
        svc = await asyncpg.connect(await _service_login())
        try:
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await svc.execute("UPDATE m365_person_lock SET locked = false")
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await svc.execute("UPDATE m365_applications SET kind = 'team'")
            assert await svc.fetchval("SELECT count(*) FROM m365_person_grants") >= 0
        finally:
            await svc.close()

    asyncio.run(go())


def test_the_database_consumes_a_process_only_in_its_phase_and_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        await person_store_checks.pending_phase_and_time(rig.stores[0], rig.application)

    run(tmp_path, monkeypatch, body)


def test_the_database_rotates_only_for_the_lease_and_the_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        await person_store_checks.rotation_needs_lease_and_generation(
            rig.stores[0], rig.registries[0].keys, rig.target, rig.application
        )

    run(tmp_path, monkeypatch, body)


def test_the_database_takes_the_states_of_the_schema_and_no_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        await person_store_checks.the_states_are_those_of_the_schema(
            rig.stores[0], rig.registries[0].keys, rig.target, rig.application
        )
        await person_store_checks.the_phases_are_those_of_the_schema(rig.stores[0], rig.application)

    run(tmp_path, monkeypatch, body)


def test_the_database_stops_a_connection_that_began_before_a_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        await person_store_checks.a_removal_stops_the_connections_that_began_before_it(
            rig.stores[0], rig.registries[0].signer
        )

    run(tmp_path, monkeypatch, body)


def test_the_database_knows_an_identity_by_tenant_and_object_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        await person_store_checks.an_identity_is_the_tenant_and_the_object_id(
            rig.stores[0], rig.registries[0].keys, rig.target, rig.application
        )

    run(tmp_path, monkeypatch, body)


def test_the_database_takes_a_client_nonce_once_for_all_replicas(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        await person_store_checks.a_nonce_is_taken_once(rig.stores)

    run(tmp_path, monkeypatch, body)


def test_the_limit_per_person_is_shared_by_the_replicas_of_the_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        who = person()
        a, b = rig.stores
        now = 1_800_000_000.0
        # Eight at once from two connections, limit five: exactly five are counted.
        got = await asyncio.gather(
            *[(a, b)[i % 2].take_exchange(who, now, 3600.0, 5) for i in range(8)]
        )
        assert sorted(got) == [False] * 3 + [True] * 5
        assert not await b.take_exchange(who, now + 10, 3600.0, 5)
        assert await a.take_exchange(who, now + 3601, 3600.0, 5)  # the hour has passed
        assert await a.purge_exchanges(now + 7200) >= 1
        assert await b.drop_pending_of(who) == 0  # the exit clears the count of the person
        assert await a.take_exchange(who, now, 3600.0, 1)

    run(tmp_path, monkeypatch, body)


def test_the_database_deletes_only_what_is_unconfirmed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        await person_store_checks.only_the_unconfirmed_are_deleted(
            rig.stores[0], rig.registries[0].keys, rig.target, rig.application
        )

    run(tmp_path, monkeypatch, body)


# --- the quota of the signatures of persons, in the SQL of the store --------------------------

OPEN = {"rate_s": 60, "ceiling_s": 3600, "rate_application": 10**6, "rate_caller": 10**6}


def test_the_database_refuses_past_the_ceiling_of_one_person_and_counts_only_what_it_served(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        store, app, who = rig.stores[0], uuid.uuid4().hex, f"person:{person()}"
        served = []
        for _ in range(8):
            got = await store.record_attempt(
                "m365-connect", app, who, **OPEN, refuse_above=(10**6, 5)
            )
            served.append(not got.limited)
        assert served == [True] * 5 + [False] * 3
        # The three refused did not count: with a ceiling of six the next one is the sixth.
        sixth = await store.record_attempt(
            "m365-connect", app, who, **OPEN, refuse_above=(10**6, 6)
        )
        assert not sixth.limited and sixth.caller_ceiling == 6
        assert (
            await store.record_attempt("m365-connect", app, who, **OPEN, refuse_above=(10**6, 6))
        ).limited
        assert await store.holds() == set()  # nothing here holds the service

    run(tmp_path, monkeypatch, body)


def test_the_database_refuses_past_the_ceiling_of_the_application_without_a_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        store, app = rig.stores[0], uuid.uuid4().hex
        got = [
            await store.record_attempt(
                "m365-connect", app, f"person:{person()}", **OPEN, refuse_above=(4, 10**6)
            )
            for _ in range(7)
        ]
        assert [g.limited for g in got] == [False] * 4 + [True] * 3
        other = await store.record_attempt(  # another application is not touched
            "m365-connect", uuid.uuid4().hex, f"person:{person()}", **OPEN, refuse_above=(4, 10**6)
        )
        assert not other.limited
        assert await store.holds() == set()

    run(tmp_path, monkeypatch, body)


def test_forty_calls_at_once_get_exactly_the_ceiling_across_two_connections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        app, who = uuid.uuid4().hex, f"person:{person()}"
        got = await asyncio.gather(
            *[
                rig.stores[i % 2].record_attempt(
                    "m365-connect", app, who, **OPEN, refuse_above=(10**6, 12)
                )
                for i in range(40)
            ]
        )
        assert sum(not g.limited for g in got) == 12
        by_app = uuid.uuid4().hex
        got = await asyncio.gather(
            *[
                rig.stores[i % 2].record_attempt(
                    "m365-connect", by_app, f"person:{person()}", **OPEN, refuse_above=(15, 10**6)
                )
                for i in range(40)
            ]
        )
        assert sum(not g.limited for g in got) == 15

    run(tmp_path, monkeypatch, body)


def test_forty_assertions_of_one_person_at_once_are_the_ceiling_of_the_quota(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    quota = Quota(
        rate_s=60, rate_application=10**6, rate_caller=10**6, ceiling_s=3600,
        ceiling_application=10**6, ceiling_caller=9,
    )  # fmt: skip
    monkeypatch.setattr(registry_module, "PERSON_QUOTA", quota)

    async def body(rig: Rig) -> None:
        application = await rig.stores[0].application(rig.application)
        assert application is not None
        who = person()

        async def ask(i: int) -> str:
            try:
                await rig.registries[i % 2].person_assertion(application, who)
            except RegistryError as exc:
                return exc.code
            return "ok"

        got = await asyncio.gather(*[ask(i) for i in range(40)])
        assert got.count("ok") == 9 and got.count("CONNECT-RATE") == 31
        assert await rig.stores[0].holds() == set()

    run(tmp_path, monkeypatch, body)


def test_the_ceiling_counts_the_window_of_the_ceiling_and_not_the_rate_or_older_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        app, recent, old = uuid.uuid4().hex, f"person:{person()}", f"person:{person()}"
        owner = await asyncpg.connect(DSN)
        try:
            for who, age in ((recent, 600), (old, 7000)):  # ten minutes, nearly two hours
                for _ in range(5):
                    await owner.execute(
                        "INSERT INTO m365_signatures (application, service_account, at)"
                        " VALUES ($1, $2, now() - make_interval(secs => $3))",
                        app,
                        who,
                        float(age),
                    )
        finally:
            await owner.close()
        store = rig.stores[0]
        # five within the hour but outside the minute of the rate: they still count
        assert (
            await store.record_attempt("m365-connect", app, recent, **OPEN, refuse_above=(10**6, 5))
        ).limited
        # five older than the hour do not
        assert not (
            await store.record_attempt("m365-connect", app, old, **OPEN, refuse_above=(10**6, 5))
        ).limited

    run(tmp_path, monkeypatch, body)


@pytest.mark.parametrize(
    ("reason", "quota"),
    [
        ("person_minute", Quota(60, 10**6, 1, 3600, 10**6, 10**6)),
        ("person_hour", Quota(60, 10**6, 10**6, 3600, 10**6, 1)),
        ("application_minute", Quota(60, 1, 10**6, 3600, 10**6, 10**6)),
        ("application_hour", Quota(60, 10**6, 10**6, 3600, 1, 10**6)),
    ],
)
def test_the_database_names_the_limit_and_the_metric_counts_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: str, quota: Quota
) -> None:
    monkeypatch.setattr(registry_module, "PERSON_QUOTA", quota)

    async def body(rig: Rig) -> None:
        application = await rig.stores[0].application(rig.application)
        assert application is not None
        who = person()
        await rig.registries[0].person_assertion(application, who)
        other = who if reason.startswith("person") else person()
        with pytest.raises(RegistryError) as raised:
            await rig.registries[1].person_assertion(application, other)
        assert raised.value.code == "CONNECT-RATE"
        text = await rig.registries[1].m365_metrics()
        for each in ("person_minute", "person_hour", "application_minute", "application_hour"):
            n = 1 if each == reason else 0
            assert f'connect_m365_person_signatures_refused_total{{reason="{each}"}} {n}' in text

    run(tmp_path, monkeypatch, body)
