"""`remove-service` for a service that holds connections of persons to Microsoft 365."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from person_world import OID_ANNA, OID_BERT, PersonWorld
from test_m365_person_rotation import link

from papaia_connect import person_lock
from papaia_connect.model import RegistryError
from papaia_connect.person_connections import Access
from papaia_connect.removal import plan_service_removal, remove_service

ARGS = {"operator": "dora", "reason": "uninstalled"}


def make(tmp_path: Path, mp: pytest.MonkeyPatch) -> PersonWorld:
    return PersonWorld(tmp_path, mp, expected=link({"anna": OID_ANNA, "bert": OID_BERT}))


def take(w: PersonWorld) -> object:
    return asyncio.run(remove_service(w.store, w.signer, "m365", **ARGS))


def test_a_service_with_connections_of_persons_is_not_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    account = w.connect_anna()
    plan = asyncio.run(plan_service_removal(w.store, "m365"))
    assert "1 connections" in plan.counts()
    with pytest.raises(RegistryError, match="connections of persons") as refused:
        take(w)
    assert refused.value.code == "CONNECT-STATE"
    # Nothing changed: the connection, its sealed token and the binding are as they were.
    assert w.grants()[0].state == "active" and account in w.store._envelopes
    assert "m365" in asyncio.run(w.store.account(account)).services  # type: ignore[union-attr]
    assert not w.journal("service-removed")


def test_a_lock_does_not_clear_the_way_while_the_connections_stand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    w.connect_anna()
    asyncio.run(
        person_lock.lock(w.store, w.signer, operator="ops", reason="incident", now=w.clock.now)
    )
    with pytest.raises(RegistryError, match="connections of persons"):
        take(w)


def test_after_the_connections_end_the_service_is_removed_and_a_new_install_starts_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    old = w.connect_anna()
    old_token = w.refresh_token_of(old)
    assert w.call("DELETE", f"/api/v1/m365/connections/{old}", "dora").status_code == 204
    take(w)  # nothing left that names the service
    assert w.grants() == [] and old not in w.store._envelopes
    # The service is installed again and the person connects: a new connection, a new token.
    new = w.connect_anna()
    assert new != old and w.refresh_token_of(new) != old_token
    assert isinstance(w.token("anna", new), Access)
    assert [g.state for g in w.grants()] == ["active"]
