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
from papaia_connect.model import Account
from papaia_connect.person_model import Grant
from papaia_connect.removal import remove_service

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
