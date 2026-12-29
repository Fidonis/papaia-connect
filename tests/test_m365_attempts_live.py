"""Nonces and the count of attempts against a live PostgreSQL (`make test-live`)."""

from __future__ import annotations

import asyncio
import hashlib
import time
import uuid
from pathlib import Path
from typing import Any

import asyncpg
import pytest
from catalogs import four_eyes as rule
from m365_world import M365, RESOURCES, SVC, installed_names
from memory_keys import MemoryRsa
from memory_store import ephemeral_signer
from test_assertion_keys_live import DSN
from test_m365_live import WHO

from papaia_connect.crypto import MasterKeys
from papaia_connect.db import DbStore, migrate
from papaia_connect.keyceremony import Ceremony
from papaia_connect.m365 import Quota, Signing
from papaia_connect.model import Person, RegistryError
from papaia_connect.registry import Registry
from papaia_connect.sealing import recipient_key

pytestmark = pytest.mark.live

KW: dict[str, Any] = {
    "rate_s": 60,
    "ceiling_s": 3600,
    "rate_application": 1000,
    "rate_caller": 1000,
}


def _lock_sql(kind: str) -> str:
    """The lock a count takes: one for the application, one for the caller."""
    return f"hashtextextended('m365.quota.{kind}:' || $1::text, 0)"


async def _hold(kind: str, name: str) -> asyncpg.Connection:
    con = await asyncpg.connect(DSN)
    await con.execute(f"SELECT pg_advisory_lock({_lock_sql(kind)})", name)
    return con


async def _within(seconds: float, work: Any) -> bool:
    try:
        await asyncio.wait_for(work, seconds)
    except TimeoutError:
        return False
    return True


def test_an_attempt_waits_only_for_the_application_and_the_caller_it_counts_for() -> None:
    async def go() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        tag = uuid.uuid4().hex[:6]
        app_a, app_b, who_a, who_b = f"a-{tag}", f"b-{tag}", f"svc-a-{tag}", f"svc-b-{tag}"
        held = await _hold("application", app_a)
        try:
            # another application and another caller go on while the first one is held
            assert await _within(5, store.record_attempt("s", app_b, who_b, **KW))
            # the held application waits, whoever calls
            waiting = asyncio.ensure_future(store.record_attempt("s", app_a, who_b, **KW))
            await asyncio.sleep(0.5)
            assert not waiting.done()
            await held.execute("SELECT pg_advisory_unlock_all()")
            assert (await asyncio.wait_for(waiting, 5)).application_rate == 1
        finally:
            await held.close()
            await store.drop_attempts([who_a, who_b])
            await store.pool.close()

        held = await _hold("caller", who_a)
        store = await DbStore.connect(DSN)
        try:
            assert await _within(5, store.record_attempt("s", app_b, who_b, **KW))
            waiting = asyncio.ensure_future(store.record_attempt("s", app_b, who_a, **KW))
            await asyncio.sleep(0.5)
            assert not waiting.done()
        finally:
            await held.close()
            await asyncio.wait_for(waiting, 5)
            await store.drop_attempts([who_a, who_b])
            await store.pool.close()

    asyncio.run(go())


def test_the_limits_stay_exact_when_many_attempts_come_at_once_over_several_connections() -> None:
    async def go() -> None:
        await migrate(DSN)
        stores = [await DbStore.connect(DSN) for _ in range(4)]
        tag = uuid.uuid4().hex[:6]
        apps = [f"a{i}-{tag}" for i in range(2)]
        callers = [f"c{i}-{tag}" for i in range(2)]
        kw = {**KW, "rate_application": 15, "rate_caller": 20}
        try:
            # one application and one caller: exactly the rate is served
            one = await asyncio.gather(
                *[
                    stores[i % 4].record_attempt(
                        "s", apps[0], callers[0], **{**KW, "rate_application": 10}
                    )
                    for i in range(40)
                ]
            )
            assert sum(not a.limited for a in one) == 10
            await stores[0].drop_attempts(callers)
            # applications and callers crossed, taken in every order: no more than each limit,
            # and no wait that never ends
            crossed = [(apps[i % 2], callers[(i // 2) % 2]) for i in range(120)]
            done = await asyncio.wait_for(
                asyncio.gather(
                    *[
                        stores[i % 4].record_attempt("s", a, c, **kw)
                        for i, (a, c) in enumerate(crossed)
                    ]
                ),
                30,
            )
            served = [
                pair for pair, answer in zip(crossed, done, strict=True) if not answer.limited
            ]
            for app in apps:
                assert sum(1 for a, _ in served if a == app) <= 15
            for caller in callers:
                assert sum(1 for _, c in served if c == caller) <= 20
            assert len(served) >= 30  # the limits are reached: nothing is refused too early
        finally:
            await stores[0].drop_attempts(callers)
            for s in stores:
                await s.pool.close()

    asyncio.run(go())


def test_an_attempt_does_not_clean_up_and_the_purge_works_in_bounded_steps() -> None:
    async def go() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        tag = uuid.uuid4().hex[:6]
        old, fresh = f"old-{tag}", f"fresh-{tag}"
        try:
            await store.pool.execute(
                "INSERT INTO m365_signatures (application, service_account, at)"
                " SELECT $1, $1, now() - interval '3 hours' FROM generate_series(1, 25)",
                old,
            )
            await store.record_attempt("s", f"x-{tag}", fresh, **KW)
            assert (
                await store.pool.fetchval(
                    "SELECT count(*) FROM m365_signatures WHERE service_account = $1", old
                )
                == 25
            )  # an attempt leaves old rows alone
            assert await store.purge_attempts(2 * 3600, 10) == 10  # one bounded step
            while await store.purge_attempts(2 * 3600, 10):
                pass
            assert (
                await store.pool.fetchval(
                    "SELECT count(*) FROM m365_signatures WHERE service_account = $1", old
                )
                == 0
            )
            assert (
                await store.pool.fetchval(
                    "SELECT count(*) FROM m365_signatures WHERE service_account = $1", fresh
                )
                == 1
            )
        finally:
            await store.drop_attempts([old, fresh])
            await store.pool.close()

    asyncio.run(go())


def test_a_flood_of_refused_attempts_of_one_account_does_not_delay_another_account() -> None:
    async def go() -> None:
        await migrate(DSN)
        stores = [await DbStore.connect(DSN) for _ in range(4)]
        tag = uuid.uuid4().hex[:6]
        busy, quiet = (f"busy-{tag}", f"svc-busy-{tag}"), (f"quiet-{tag}", f"svc-quiet-{tag}")
        filler = f"fill-{tag}"
        kw = {**KW, "rate_application": 1, "rate_caller": 1}
        try:
            await stores[0].pool.execute(
                "INSERT INTO m365_signatures (application, service_account, at)"
                " SELECT $1 || (g % 500), $1, now() - interval '30 minutes'"
                " FROM generate_series(1, 60000) g",
                filler,
            )
            await stores[0].record_attempt("s", *busy, **kw)  # the rate of the busy account is used

            async def flood(i: int) -> None:
                for _ in range(250):
                    assert (await stores[i].record_attempt("s", *busy, **kw)).limited

            async def quiet_call(i: int) -> float:
                begun = time.monotonic()
                await stores[i % 4].record_attempt("s", quiet[0], f"{quiet[1]}{i}", **kw)
                return time.monotonic() - begun

            floods = [asyncio.ensure_future(flood(i)) for i in range(4)]
            await asyncio.sleep(0.05)
            waits = [await quiet_call(i) for i in range(10)]
            await asyncio.gather(*floods)
            assert sorted(waits)[len(waits) // 2] < 0.05, waits
        finally:
            await stores[0].pool.execute(
                "DELETE FROM m365_signatures WHERE service_account = $1 OR service_account LIKE $2",
                filler,
                f"%{tag}%",
            )
            for s in stores:
                await s.pool.close()

    asyncio.run(go())


async def _two_registries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, quota: Quota
) -> tuple[list[Registry], list[DbStore], str, Registry, Person]:
    await migrate(DSN)
    stores = [await DbStore.connect(DSN) for _ in range(2)]
    rsa = MemoryRsa()
    admin = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))
    registries = [
        Registry(
            s,
            MasterKeys.create(tmp_path / f"k{i}", kid="k1"),
            signer=ephemeral_signer(),
            services=["m365-connect"],
            four_eyes=rule(tmp_path, "off"),
            service_accounts={SVC: "m365-connect"},
            known_accounts=installed_names(),
            person_token_services=frozenset({"m365-connect"}),
            signing=Signing(rsa, "openbao", quota),
        )
        for i, s in enumerate(stores)
    ]
    first = registries[0]
    target = await first.propose_target(admin, {**M365})
    if target.state != "approved":
        await first.approve_target(
            Person("erik", frozenset({"staff"}), frozenset({"connect-admin"})), target.id
        )
    application = await first.add_application(
        admin,
        {"tenant_id": str(uuid.uuid4()), "client_id": str(uuid.uuid4()), "target": target.id},
    )
    ceremony = Ceremony(stores[0], rsa, "openbao", ephemeral_signer())
    await ceremony.create_version(application.id, **WHO)
    await ceremony.activate(application.id, 1, **WHO)
    account = await first.add_service_account(
        admin,
        target.id,
        service_account=SVC,
        label="Team",
        application=application.id,
        resources=RESOURCES,
    )
    await first.release_service(admin, "m365-connect")
    return registries, stores, account.id, first, admin


def test_two_identical_calls_at_once_are_signed_once_and_a_refused_call_leaves_no_nonce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def go() -> None:
        quota = Quota(
            rate_application=6, rate_caller=100, ceiling_application=1000, ceiling_caller=1000
        )
        registries, stores, account, first, admin = await _two_registries(
            tmp_path, monkeypatch, quota
        )
        tag = uuid.uuid4().hex

        async def call(i: int, nonce: str) -> str:
            _, public = recipient_key()
            try:
                await registries[i % 2].use_own("m365-connect", SVC, account, public, nonce)
            except RegistryError as exc:
                return exc.code
            return "ok"

        try:
            same = await asyncio.gather(*[call(i, f"{tag}-same") for i in range(2)])
            assert sorted(same) == ["CONNECT-INVALID", "ok"], same
            # both identical calls counted: four more are served, the rest is refused by the rate
            codes = await asyncio.gather(*[call(i, f"{tag}-{i}") for i in range(30)])
            assert codes.count("ok") == 6 - 2 and set(codes) <= {"ok", "CONNECT-RATE"}, codes
            kept = await stores[0].pool.fetchval(
                "SELECT count(*) FROM hand_over_nonces WHERE digest = ANY($1::text[])",
                [hashlib.sha256(f"{tag}-{i}".encode()).hexdigest() for i in range(30)],
            )
            assert kept == codes.count("ok")  # the refused calls left nothing
        finally:
            await first.release_service(admin, "m365-connect")
            for s in stores:
                await s.pool.close()

    asyncio.run(go())


def test_rows_past_the_window_that_are_not_purged_yet_count_for_no_limit() -> None:
    async def go() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        tag = uuid.uuid4().hex[:6]
        app, who = f"app-{tag}", f"svc-{tag}"
        try:
            # past the minute (rate) and past the hour (ceiling), still in the table
            await store.pool.execute(
                "INSERT INTO m365_signatures (application, service_account, at)"
                " SELECT $1, $2, now() - interval '90 minutes' FROM generate_series(1, 50)",
                app,
                who,
            )
            await store.pool.execute(
                "INSERT INTO m365_signatures (application, service_account, at)"
                " SELECT $1, $2, now() - interval '10 minutes' FROM generate_series(1, 50)",
                app,
                who,
            )
            kw = {**KW, "rate_application": 3, "rate_caller": 3}
            first = await store.record_attempt("s", app, who, **kw)
            assert not first.limited
            assert (first.application_rate, first.caller_rate) == (1, 1)  # the rate: this one only
            assert (first.application_ceiling, first.caller_ceiling) == (51, 51)  # the hour: 50 + 1
            # the ceiling refuses by its own count, as a person's attempts are
            kw = {**KW, "rate_application": 100, "rate_caller": 100}
            by_app = await store.record_attempt("s", app, who, refuse_above=(52, 1000), **kw)
            assert not by_app.limited  # 51 in the hour, the 50 of 90 minutes ago do not count
            by_app = await store.record_attempt("s", app, who, refuse_above=(52, 1000), **kw)
            assert by_app.limited and by_app.reason == "application_hour"
            by_caller = await store.record_attempt(
                "s", f"x-{tag}", who, refuse_above=(1000, 52), **kw
            )
            assert by_caller.limited and by_caller.reason == "person_hour"
            ok = await store.record_attempt("s", f"y-{tag}", f"z-{tag}", refuse_above=(1, 1), **kw)
            assert not ok.limited  # nothing of its own in the window
        finally:
            await store.drop_attempts([who, f"z-{tag}"])
            await store.pool.close()

    asyncio.run(go())
