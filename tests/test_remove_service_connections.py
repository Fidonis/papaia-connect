"""`remove-service` for a service that holds connections of persons to Microsoft 365."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from person_world import OID_ANNA, OID_BERT, PersonWorld
from test_m365_person_rotation import link

from papaia_connect import main as main_module
from papaia_connect import person_lock
from papaia_connect.model import RegistryError
from papaia_connect.person_connections import Access
from papaia_connect.removal import (
    end_connections,
    plan_end_connections,
    plan_service_removal,
    remove_service,
)

ARGS = {"operator": "dora", "reason": "uninstalled"}


def make(tmp_path: Path, mp: pytest.MonkeyPatch) -> PersonWorld:
    return PersonWorld(tmp_path, mp, expected=link({"anna": OID_ANNA, "bert": OID_BERT}))


def take(w: PersonWorld) -> object:
    return asyncio.run(remove_service(w.store, w.signer, "m365-connect", **ARGS))


def test_a_service_with_connections_of_persons_is_not_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    account = w.connect_anna()
    plan = asyncio.run(plan_service_removal(w.store, "m365-connect"))
    assert "1 connections" in plan.counts()
    with pytest.raises(RegistryError, match="end-connections") as refused:
        take(w)
    assert refused.value.code == "CONNECT-STATE"
    # Nothing changed: the connection, its sealed token and the binding are as they were.
    assert w.grants()[0].state == "active" and account in w.store._envelopes
    assert "m365-connect" in asyncio.run(w.store.account(account)).services  # type: ignore[union-attr]
    assert not w.journal("service-removed")


def test_a_lock_does_not_clear_the_way_while_the_connections_stand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    w.connect_anna()
    asyncio.run(
        person_lock.lock(w.store, w.signer, operator="ops", reason="incident", now=w.clock.now)
    )
    with pytest.raises(RegistryError, match="end-connections"):
        take(w)


def test_after_the_connections_end_the_service_is_removed_and_a_new_install_starts_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    old = w.connect_anna()
    old_token = w.refresh_token_of(old)
    ended = asyncio.run(
        end_connections(w.store, w.signer, "m365-connect", operator="dora", reason="uninstalled")
    )
    assert ended == (old,)
    take(w)  # nothing left that names the service
    assert w.grants() == [] and old not in w.store._envelopes
    # The service is installed again and the person connects: a new connection, a new token.
    new = w.connect_anna()
    assert new != old and w.refresh_token_of(new) != old_token
    assert isinstance(w.token("anna", new), Access)
    assert [g.state for g in w.grants()] == ["active"]


def gone(w: PersonWorld, account: str) -> bool:
    return (
        asyncio.run(w.store.grant(account)) is None
        and asyncio.run(w.store.account(account)) is None
        and account not in w.store._envelopes
    )


def test_the_operator_ends_every_connection_of_the_service_with_one_entry_each(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    a = w.connect_anna()
    b = w.connect_anna("bert", OID_BERT)
    audit = len(w.store.audit_rows)
    planned = asyncio.run(plan_end_connections(w.store, "m365-connect"))
    assert planned == tuple(sorted((a, b)))
    assert len(w.grants()) == 2  # a plan changes nothing
    done = asyncio.run(end_connections(w.store, w.signer, "m365-connect", **ARGS))
    assert done == planned
    assert gone(w, a) and gone(w, b)
    entries = w.journal("m365.grant.revoked")
    assert sorted(e.facts["account"] for e in entries) == sorted((a, b))
    assert {e.facts["by"] for e in entries} == {"operator"}
    assert {e.facts["operator"] for e in entries} == {"dora"}
    assert len(w.store.audit_rows) == audit + 2
    assert asyncio.run(end_connections(w.store, w.signer, "m365-connect", **ARGS)) == ()
    assert len(w.journal("m365.grant.revoked")) == 2  # a second run writes nothing
    take(w)  # the way is clear


def test_the_command_works_with_the_switch_off_and_after_a_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    account = w.connect_anna()
    asyncio.run(
        person_lock.lock(w.store, w.signer, operator="ops", reason="incident", now=w.clock.now)
    )
    w.registry.persons = None  # the switch is off: the routes answer "not found"
    assert w.call("DELETE", f"/api/v1/m365/connections/{account}", "dora").status_code == 404
    assert asyncio.run(end_connections(w.store, w.signer, "m365-connect", **ARGS)) == (account,)
    assert gone(w, account)


def test_the_command_is_a_dry_run_unless_confirmed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    w = make(tmp_path, monkeypatch)
    account = w.connect_anna()
    run = main_module.end_service_connections
    assert asyncio.run(run(w.store, w.signer, ["m365-connect"])) == 0
    out = capsys.readouterr().out
    assert "dry run, nothing ended: 1 connections" in out and account in out
    assert w.refresh_token_of(account) not in out
    assert not gone(w, account)
    for bad in (
        ["m365-connect", "--confirm"],
        ["papaia-flow", "--confirm", "--operator", "a", "--reason", "b"],
    ):
        assert asyncio.run(run(w.store, w.signer, bad)) == 2
    confirm = ["m365-connect", "--confirm", "--operator", "dora", "--reason", "uninstalled"]
    assert asyncio.run(run(w.store, w.signer, confirm)) == 0
    assert "ended: 1 connections" in capsys.readouterr().out and gone(w, account)
