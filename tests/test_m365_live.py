"""The target m365 against a live PostgreSQL and OpenBao (`make test-live`)."""

from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path
from typing import Any

import asyncpg
import pytest
from catalogs import four_eyes as rule
from m365_world import M365, RESOURCES, SVC, installed_names
from memory_keys import MemoryRsa
from memory_store import ephemeral_signer
from test_assertion_keys_live import DSN, EXAMPLE, POLICIES, ROOT, Bao

from papaia_connect import resources_check
from papaia_connect.crypto import MasterKeys
from papaia_connect.db import DbStore, migrate
from papaia_connect.keyceremony import Ceremony, label_of
from papaia_connect.m365 import Quota, Signing
from papaia_connect.model import Account, Application, Person, RegistryError, Target
from papaia_connect.registry import Registry
from papaia_connect.sealing import recipient_key

pytestmark = pytest.mark.live

WHO: dict[str, Any] = {"operator": "ops-anna", "reason": "live test", "confirm": True}


async def _application(store: DbStore, tag: str) -> Application:
    target = Target(
        uuid.uuid4().hex,
        "m365-connect",
        "login.microsoftonline.com",
        443,
        "internal",
        ("staff",),
        "approved",
        "dora",
        "erik",
    )
    await store.put_target(target)
    guid = uuid.uuid4()
    application = Application(
        f"{tag}{uuid.uuid4().hex[:6]}", str(uuid.uuid4()), str(guid), target.id, "PS256", "dora"
    )
    await store.put_application(application)
    return application


def test_applications_are_stored_unique_per_tenant_and_client() -> None:
    async def go() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        try:
            app = await _application(store, "a")
            assert await store.application(app.id) == app
            assert app in await store.applications()
            await store.set_application_format(app.id, "RS256")
            assert (await store.application(app.id) or app).assertion_format == "RS256"
            twin = Application(
                uuid.uuid4().hex[:8], app.tenant_id, app.client_id, app.target_id, "PS256", "dora"
            )
            with pytest.raises(RegistryError):
                await store.put_application(twin)
        finally:
            await store.pool.close()

    asyncio.run(go())


def test_the_attempts_are_counted_per_application_and_caller_and_survive_a_new_connection() -> None:
    async def go() -> None:
        await migrate(DSN)
        store, other = await DbStore.connect(DSN), await DbStore.connect(DSN)
        service = f"svc-{uuid.uuid4().hex[:6]}"
        try:
            kw: dict[str, Any] = {
                "rate_s": 60,
                "ceiling_s": 3600,
                "rate_application": 1000,
                "rate_caller": 1000,
            }
            first = await store.record_attempt(service, "app-1", "svc-a", **kw)
            assert (first.application_rate, first.caller_rate, first.held) == (1, 1, False)
            second = await other.record_attempt(service, "app-1", "svc-a", **kw)  # a replica
            assert (second.application_rate, second.application_ceiling) == (2, 2)
            third = await other.record_attempt(service, "app-2", "svc-a", **kw)
            assert (third.application_rate, third.caller_rate) == (1, 3)
            # many at once from two connections: no attempt is lost
            await asyncio.gather(
                *[
                    (store if n % 2 else other).record_attempt(service, "app-3", "svc-b", **kw)
                    for n in range(20)
                ]
            )
            last = await store.record_attempt(service, "app-3", "svc-b", **kw)
            assert last.application_rate == 21 == last.caller_ceiling
            await store.drop_attempts(["svc-a", "svc-b"])
            fresh = await store.record_attempt(service, "app-1", "svc-a", **kw)
            assert fresh.application_rate == 1
            await store.drop_attempts(["svc-a"])
        finally:
            await store.pool.close()
            await other.pool.close()

    asyncio.run(go())


def test_the_token_of_the_key_service_renews_itself_with_the_service_policy() -> None:
    bao = Bao()
    service = bao.keys(bao.sign_token)
    ttl = asyncio.run(service.renew_self())
    assert 0 < ttl <= 3600 and service.token_ttl == ttl and service.renew_failures == 0
    assert "renew-self" in (POLICIES / "connect-m365-sign.hcl").read_text()
    # the manager's token has no such path: it is not renewed through the service's code
    manager = bao.keys(bao.manage_token)
    with pytest.raises(RegistryError) as refused:
        asyncio.run(manager.renew_self())
    assert bao.manage_token not in str(refused.value) and manager.renew_failures == 1
    broken = bao.keys("s.not-a-token")
    with pytest.raises(RegistryError):
        asyncio.run(broken.renew_self())


def test_a_key_the_key_service_lost_is_marked_and_a_new_generation_takes_over() -> None:
    bao = Bao()
    application = f"t{uuid.uuid4().hex[:8]}"
    first, second = label_of(application, 1), label_of(application, 2)
    for policy, name in (
        (bao.sign_policy, "connect-m365-sign.hcl"),
        (bao.manage_policy, "connect-m365-manage.hcl"),
    ):
        # a new key label needs its own policy lines: here both labels in one policy
        text = (POLICIES / name).read_text()
        both = text.replace(EXAMPLE, first) + "\n" + text.replace(EXAMPLE, second)
        status, _ = bao.call("PUT", f"sys/policies/acl/{policy}", {"policy": both}, ROOT)
        assert status == 204, name

    async def go() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        signer = ephemeral_signer()
        ceremony = Ceremony(store, bao.keys(bao.manage_token), "openbao", signer)
        try:
            await ceremony.create_version(application, **WHO)
            await ceremony.activate(application, 1, **WHO)
            # the key service forgets the key (a new or reset instance)
            config = bao.call(
                "POST", f"transit/keys/{first}/config", {"deletion_allowed": True}, ROOT
            )
            assert config[0] in (200, 204)
            assert bao.call("DELETE", f"transit/keys/{first}", None, ROOT)[0] == 204
            with pytest.raises(RegistryError):
                await ceremony.create_version(application, **WHO)  # not a silent new key
            await ceremony.lost(application, **WHO)
            states = {
                k.version: (k.state, k.generation) for k in await store.assertion_keys(application)
            }
            assert states == {1: ("lost", 1)}
            step, cert = await ceremony.create_version(application, **WHO)
            assert step.version == 2 and cert is not None  # version numbers are never reused
            rows = {k.version: k for k in await store.assertion_keys(application)}
            assert (rows[2].generation, rows[2].label, rows[2].key_version) == (2, second, 1)
            await ceremony.activate(application, 2, **WHO)
            kinds = [
                e.kind for e in await store.journal() if e.facts.get("application") == application
            ]
            assert "m365.key.lost" in kinds and kinds[-1] == "m365.key.activated"
        finally:
            await store.pool.close()

    asyncio.run(go())


def test_the_service_role_changes_the_format_and_the_ids_of_an_application_and_no_more() -> None:
    from test_db_live import _service_login  # noqa: PLC0415 - the helper of the database suite

    async def go() -> None:
        owner = await DbStore.connect(DSN)
        app = await _application(owner, "c")
        await owner.pool.close()
        svc = await asyncpg.connect(await _service_login())
        try:
            await svc.execute(
                "UPDATE m365_applications SET assertion_format = 'RS256' WHERE id = $1", app.id
            )
            await svc.execute(  # the ids may be corrected (the registry guards it), no more
                "UPDATE m365_applications SET tenant_id = tenant_id, client_id = client_id"
                " WHERE id = $1",
                app.id,
            )
            for column in ("target_id", "cloud", "created_by"):
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    await svc.execute(
                        f"UPDATE m365_applications SET {column} = {column} WHERE id = $1",  # noqa: S608
                        app.id,
                    )
        finally:
            await svc.close()

    asyncio.run(go())


def test_sixty_calls_at_once_from_three_stores_do_not_hold_the_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rate 10 and ceiling 25 per application: 10 hand-overs, 50 refusals by the rate, no hold."""

    async def go() -> None:
        await migrate(DSN)
        stores = [await DbStore.connect(DSN) for _ in range(3)]
        rsa = MemoryRsa()
        quota = Quota(
            rate_application=10, rate_caller=100, ceiling_application=25, ceiling_caller=1000
        )
        admin = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))
        try:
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
                {
                    "tenant_id": str(uuid.uuid4()),
                    "client_id": str(uuid.uuid4()),
                    "target": target.id,
                },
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
            await first.release_service(admin, "m365-connect")  # no hold from an earlier run

            async def one(i: int) -> str:
                _, public = recipient_key()
                try:
                    await registries[i % 3].use_own(
                        "m365-connect", SVC, account.id, public, f"n{i}"
                    )
                except RegistryError as exc:
                    return exc.code
                return "ok"

            codes = list(await asyncio.gather(*[one(i) for i in range(60)]))
            assert (codes.count("ok"), codes.count("CONNECT-RATE")) == (10, 50), codes
            assert "m365-connect" not in await stores[0].holds()
        finally:
            await first.release_service(admin, "m365-connect")
            for s in stores:
                await s.pool.close()

    asyncio.run(go())


def test_the_ids_of_an_application_are_changed_only_before_a_key_was_active() -> None:
    async def go() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        try:
            app = await _application(store, "d")
            fresh = str(uuid.uuid4())
            await store.set_application_ids(app.id, app.tenant_id, fresh)
            assert (await store.application(app.id) or app).client_id == fresh
            other = await _application(store, "e")
            with pytest.raises(RegistryError, match="CONNECT-STATE"):
                await store.set_application_ids(app.id, other.tenant_id, other.client_id)
            ceremony = Ceremony(store, MemoryRsa(), "openbao", ephemeral_signer())
            await ceremony.create_version(app.id, **WHO)
            await store.set_application_ids(app.id, app.tenant_id, app.client_id)  # a successor
            await ceremony.activate(app.id, 1, **WHO)
            with pytest.raises(RegistryError, match="CONNECT-STATE"):
                await store.set_application_ids(app.id, app.tenant_id, fresh)
            with pytest.raises(RegistryError, match="CONNECT-NOT-FOUND"):
                await store.set_application_ids("nope", app.tenant_id, fresh)
        finally:
            await store.pool.close()

    asyncio.run(go())


def _key(application: str, version: int, state: str = "successor") -> Any:
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    from papaia_connect.model import KeyVersion  # noqa: PLC0415

    return KeyVersion(
        application,
        version,
        f"m365-{application}",
        "openbao",
        state,
        "-----BEGIN CERTIFICATE-----",
        f"a{version}",
        f"b{version}",
        datetime.now(UTC) + timedelta(days=300),
        1,
        version,
    )


async def _blocked(task: asyncio.Task[Any]) -> bool:
    """Whether the task is still waiting after a moment (it waits for a lock)."""
    done, _ = await asyncio.wait({task}, timeout=0.4)
    return not done


# The ways that bring a key version into a state which forbids the change of the ids.
WAYS = {
    "activate": lambda s, app: s.set_assertion_key_state(app, 1, "active"),
    "retire": lambda s, app: s.set_assertion_key_state(app, 1, "retired"),
    "lost": lambda s, app: s.set_assertion_key_state(app, 1, "lost"),
    "previous": lambda s, app: s.set_assertion_key_state(app, 1, "previous"),
    "adopt_active": lambda s, app: s.put_assertion_key(_key(app, 2, "active")),
}


@pytest.mark.parametrize("way", sorted(WAYS))
def test_a_change_of_ids_and_a_step_that_forbids_it_run_one_after_the_other_in_both_orders(
    way: str,
) -> None:
    async def go() -> None:
        await migrate(DSN)
        one, two = await DbStore.connect(DSN), await DbStore.connect(DSN)
        try:
            # Order 1: the change is written but not committed; the step waits, then runs
            app = await _application(one, "f")
            await one.put_assertion_key(_key(app.id, 1))
            fresh = str(uuid.uuid4())
            async with one.atomic():
                await one.set_application_ids(app.id, app.tenant_id, fresh)
                step = asyncio.create_task(WAYS[way](two, app.id))
                assert await _blocked(step), "the step must wait for the change"
            await step
            assert (await two.application(app.id) or app).client_id == fresh
            assert any(k.state != "successor" for k in await two.assertion_keys(app.id))
            # Order 2: the step is written but not committed; the change waits, then is refused
            app = await _application(one, "g")
            await one.put_assertion_key(_key(app.id, 1))
            async with one.atomic():
                await WAYS[way](one, app.id)
                change = asyncio.create_task(two.set_application_ids(app.id, app.tenant_id, fresh))
                assert await _blocked(change), "the change must wait for the step"
            with pytest.raises(RegistryError, match="CONNECT-STATE"):
                await change
            assert (await two.application(app.id) or app).client_id == app.client_id
        finally:
            await one.pool.close()
            await two.pool.close()

    asyncio.run(go())


def test_the_database_refuses_the_ids_after_a_use_whoever_writes() -> None:
    async def go() -> None:
        await migrate(DSN)
        owner = await asyncpg.connect(DSN)
        store = await DbStore.connect(DSN)
        try:
            app = await _application(store, "h")
            await store.put_assertion_key(_key(app.id, 1, "active"))
            with pytest.raises(asyncpg.CheckViolationError):
                await owner.execute(
                    "UPDATE m365_applications SET client_id = $2 WHERE id = $1",
                    app.id,
                    str(uuid.uuid4()),
                )
            await owner.execute(  # the format is not an id
                "UPDATE m365_applications SET assertion_format = 'RS256' WHERE id = $1", app.id
            )
        finally:
            await owner.close()
            await store.pool.close()

    asyncio.run(go())


def test_the_check_finds_the_older_texts_in_the_database_and_lifts_only_the_safe_one() -> None:
    async def go() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        made: dict[str, str] = {}
        try:
            app = await _application(store, "r")
            texts = {
                "legacy-too-many": json.dumps([f"m{i}@example.test" for i in range(150)]),
                "legacy": json.dumps({"mailboxes": ["a@example.test"]}),
            }
            for kind, text in texts.items():
                account = Account(
                    uuid.uuid4().hex, app.target_id, "service:m365", kind, "", ("m365-connect",),
                    "dora", "", app.id, text,
                )  # fmt: skip
                await store.put_account(account, None)
                made[kind] = account.id
            found = {f.account: f.kind for f in await resources_check.scan(store)}
            assert found[made["legacy-too-many"]] == "legacy-too-many"
            assert found[made["legacy"]] == "legacy"
            done = await resources_check.lift(
                store, ephemeral_signer(), operator="ops", reason="older form"
            )
            assert made["legacy"] in done and made["legacy-too-many"] not in done
            kept = {a.id: a.resources for a in await store.accounts()}
            assert kept[made["legacy-too-many"]] == texts["legacy-too-many"]
            assert json.loads(kept[made["legacy"]])["version"] == 1
            # A text that changed meanwhile is not overwritten.
            assert not await store.lift_resources(made["legacy"], texts["legacy"], "{}")
        finally:
            for account_id in made.values():
                await store.delete_account(account_id)
            await store.pool.close()

    asyncio.run(go())
