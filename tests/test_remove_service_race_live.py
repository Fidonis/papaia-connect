"""`remove-service` and a connection being made exclude each other (`make test-live`)."""

from __future__ import annotations

import asyncio
import uuid
from pathlib import Path

import pytest
from memory_store import ephemeral_signer
from test_assertion_keys_live import DSN
from test_m365_person_live import Rig, run

from papaia_connect.crypto import seal_values
from papaia_connect.db import DbStore
from papaia_connect.model import Account, Person, RegistryError
from papaia_connect.person_model import Grant
from papaia_connect.removal import end_connections, remove_service

pytestmark = pytest.mark.live


def test_a_connection_made_while_the_service_is_removed_keeps_its_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = f"s{uuid.uuid4().hex[:8]}"

    async def body(rig: Rig) -> None:
        owner = await DbStore.connect(DSN)
        who = f"p{uuid.uuid4().hex[:8]}"
        account = Account(
            uuid.uuid4().hex, rig.target, f"person:{who}", "Microsoft 365", "", (service,),
            who, "", rig.application, "",
        )  # fmt: skip
        envelope = await seal_values(
            rig.registries[0].keys, account.id, rig.target, {"refresh_token": "t"}
        )
        grant = Grant(
            account.id, rig.application, who, str(uuid.uuid4()), str(uuid.uuid4()),
            ("base",), "active", True, 1.0, 1.0,
        )  # fmt: skip
        creations: list[asyncio.Task[None]] = []
        original = owner.unbind_service

        async def unbind(name: str) -> None:
            # A connection starts to be made after the removal has planned and before it unbinds.
            creations.append(
                asyncio.create_task(rig.stores[1].create_grant(account, envelope, grant))
            )
            await asyncio.sleep(1.0)
            assert not creations[0].done(), "the connection was made during the removal"
            await original(name)

        monkeypatch.setattr(owner, "unbind_service", unbind)
        try:
            await owner.put_hold(service, "brake")  # something to remove, so the run goes on
            await remove_service(owner, ephemeral_signer(), service, operator="dora", reason="gone")
            await asyncio.gather(*creations)
            made = await owner.account(account.id)
            assert made is not None and made.services == (service,)
            assert await owner.grant(account.id) is not None
        finally:
            await owner.delete_account(account.id)
            await owner.drop_hold(service)
            await owner.pool.close()

    run(tmp_path, monkeypatch, body)


def test_a_registry_not_restarted_makes_no_connection_after_the_removal_of_its_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def body(rig: Rig) -> None:
        owner = await DbStore.connect(DSN)
        stale, later = f"p{uuid.uuid4().hex[:8]}", f"p{uuid.uuid4().hex[:8]}"
        try:
            # The first replica has seen the service and no removal; the second is not used yet.
            callback = await rig.prepare(stale, str(uuid.uuid4()))
            # What other tests of this database left hanging on the service goes first.
            await end_connections(
                owner, ephemeral_signer(), "m365-connect", operator="dora", reason="x"
            )
            await owner.put_hold("m365-connect", "brake")  # something to remove, so the run goes on
            await remove_service(
                owner, ephemeral_signer(), "m365-connect", operator="dora", reason="gone"
            )
            assert await callback() == "locked"
            assert await owner.grant_of(stale, rig.application) is None
            assert [a for a in await owner.accounts() if a.owner == f"person:{stale}"] == []
            with pytest.raises(RegistryError) as refused:
                await rig.persons[0].start(Person(stale, frozenset({"staff"})), rig.application, [])
            assert refused.value.code == "CONNECT-STATE"
            # A registry started after the removal works as one of a service installed anew.
            assert await rig.flow(later, str(uuid.uuid4()), replica=1) == "confirm"
        finally:
            for who in (stale, later):
                found = await owner.grant_of(who, rig.application)
                if found is not None:
                    await owner.delete_account(found.account_id)
            await owner.drop_hold("m365-connect")
            await owner.pool.close()

    run(tmp_path, monkeypatch, body)
