"""Ending a person's connection: by the person, an administrator, the operator and the exit."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from person_world import OID_ANNA, OID_BERT, Browser, PersonWorld
from test_m365_person_rotation import link

from papaia_connect import person_lock
from papaia_connect.main import export_exit, persons_args
from papaia_connect.model import CONSENT_MISSING, Person
from papaia_connect.person_connections import Access
from papaia_connect.removal import plan_removal, remove

ROOT = Path(__file__).resolve().parents[1]
ADMIN = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))


def make(tmp_path: Path, mp: pytest.MonkeyPatch, **kw: Any) -> PersonWorld:
    kw.setdefault("expected", link({"anna": OID_ANNA, "bert": OID_BERT}))
    return PersonWorld(tmp_path, mp, **kw)


def gone(w: PersonWorld, account: str) -> bool:
    return (
        asyncio.run(w.store.grant(account)) is None
        and asyncio.run(w.store.account(account)) is None
        and account not in w.store._envelopes
    )


def test_a_person_ends_their_own_connection_at_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    account = w.connect_anna()
    assert w.call("DELETE", f"/api/v1/me/m365/connections/{account}", "bert").status_code == 404
    assert not gone(w, account)
    assert w.call("DELETE", f"/api/v1/me/m365/connections/{account}", "anna").status_code == 204
    assert gone(w, account)
    assert w.token("anna", account) == "CONNECT-NOT-ALLOWED"
    [entry] = w.journal("m365.grant.revoked")
    assert entry.facts == {"account": account, "application": w.app_id, "by": "person"}
    assert w.call("DELETE", f"/api/v1/me/m365/connections/{account}", "anna").status_code == 404
    # The same through the generic route for accounts.
    again = w.connect_anna()
    assert w.call("DELETE", f"/api/v1/me/accounts/{again}", "anna").status_code == 204
    assert gone(w, again) and w.journal("m365.grant.revoked")[-1].facts["by"] == "person"


def test_an_administrator_lists_and_ends_connections_without_seeing_tokens_or_accounts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    account = w.connect_anna()
    assert w.call("GET", "/api/v1/m365/connections", "anna").status_code == 403
    assert w.call("DELETE", f"/api/v1/m365/connections/{account}", "anna").status_code == 403
    listed = w.call("GET", "/api/v1/m365/connections", "dora")
    [row] = listed.json()["connections"]
    assert row["person"] == "anna" and row["state"] == "active"
    text = listed.text
    assert w.refresh_token_of(account) not in text and OID_ANNA not in text
    assert w.call("DELETE", f"/api/v1/m365/connections/{account}", "dora").status_code == 204
    assert gone(w, account) and w.journal("m365.grant.revoked")[-1].facts["by"] == "admin"
    assert w.call("DELETE", f"/api/v1/m365/connections/{account}", "dora").status_code == 404


def test_the_lock_deletes_every_token_and_nothing_but_a_resume_lifts_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    a = w.connect_anna()
    b = w.connect_anna("bert", OID_BERT)
    open_start = w.start("anna").json()["start_url"]
    connections, processes = asyncio.run(
        person_lock.lock(w.store, w.signer, operator="ops", reason="incident", now=w.clock.now)
    )
    assert (connections, processes) == (2, 1)
    assert not w.store._envelopes.keys() & {a, b}
    assert {g.state for g in w.grants()} == {"locked"}
    assert "m365-connect" in asyncio.run(w.store.holds())
    assert w.token("anna", a) == "CONNECT-STATE"
    [entry] = w.journal("m365.persons.locked")
    assert entry.facts["connections"] == 2 and entry.facts["operator"] == "ops"
    # The process that was open is gone, a new one is refused.
    assert Browser(w, "anna", OID_ANNA).get(open_start).headers["location"].endswith("=invalid")
    assert w.start("anna").status_code == 409
    # Releasing the hold of the service is not enough: the lock stays.
    asyncio.run(w.registry.release_service(ADMIN, "m365-connect"))
    assert w.start("anna").status_code == 409
    asyncio.run(
        person_lock.resume(w.store, w.signer, operator="ops", reason="done", now=w.clock.now)
    )
    # Released: nobody is connected again by themselves. The person connects (generation 2);
    # one exchange makes it 3.
    assert w.token("anna", a) == CONSENT_MISSING
    assert Browser(w, "anna", OID_ANNA).connect() == "connected"
    assert isinstance(w.token("anna", a), Access)
    assert asyncio.run(w.store.grant(a)).generation == 3  # type: ignore[union-attr]
    assert w.journal("m365.persons.resumed")


def test_a_lock_during_an_exchange_leaves_no_token_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    account = w.connect_anna()

    async def main() -> Any:
        w.replica.gate = asyncio.Event()
        call = asyncio.create_task(w.registry.persons.access_token("anna", account))  # type: ignore[union-attr]
        while w.replica.entered < 1:  # noqa: ASYNC110 - the exchange has no event to wait for
            await asyncio.sleep(0.01)
        await person_lock.lock(w.store, w.signer, operator="ops", reason="x", now=w.clock.now)
        w.replica.gate.set()
        return (await asyncio.gather(call, return_exceptions=True))[0]

    answer = asyncio.run(main())
    assert getattr(answer, "code", None) == CONSENT_MISSING
    assert account not in w.store._envelopes
    assert asyncio.run(w.store.grant(account)).state == "locked"  # type: ignore[union-attr]


def test_the_lock_command_needs_its_arguments() -> None:
    assert persons_args(["status"]) == ("status", {})
    assert persons_args(["lock"]) == ("lock", {})
    assert persons_args(["lock", "--confirm", "--operator", "ops", "--reason", "x y"]) is not None
    assert persons_args(["lock", "--confirm"]) is None
    assert persons_args(["resume", "--operator", "ops"]) is None
    assert persons_args(["resume", "--operator", "ops", "--reason", "done"]) is not None
    assert persons_args(["status", "--confirm"]) is None
    assert persons_args(["drop"]) is None and persons_args([]) is None
    assert persons_args(["lock", "--confirm", "--operator", "a b", "--reason", "x"]) is None


def test_the_exit_takes_the_connection_with_the_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    account = w.connect_anna()
    w.connect_anna("bert", OID_BERT)
    asyncio.run(w.registry.seen(Person("anna", frozenset({"staff"}))))
    w.start("anna")  # an open process
    planned = asyncio.run(plan_removal(w.store, "anna"))
    assert planned.connections == (account,) and planned.pending == 1
    assert "1 connections, 1 open processes" in planned.counts()
    assert not gone(w, account)  # a dry run changes nothing
    asyncio.run(remove(w.store, w.signer, "anna", operator="dora", reason="left 2026-12-31"))
    assert gone(w, account) and w.pending() == 0
    assert [g.person for g in w.grants()] == ["bert"]  # the other person is untouched
    [entry] = w.journal("person-removed")
    assert entry.facts["connections"] == 1 and entry.facts["connection_ids"] == account
    assert entry.facts["open_processes"] == 1
    assert OID_ANNA not in json.dumps(entry.facts)
    # A service asking for her is refused, and so is the token path.
    assert w.token("anna", account) == "CONNECT-FORBIDDEN"
    assert asyncio.run(plan_removal(w.store, "anna")).empty


def test_the_export_lists_connections_without_a_token_a_tenant_or_an_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    account = w.connect_anna()
    token = w.refresh_token_of(account)
    exported = asyncio.run(export_exit(w.store))
    schema = json.loads((ROOT / "schemas" / "connect-export-1.json").read_text("utf-8"))
    assert list(Draft202012Validator(schema).iter_errors(exported)) == []
    [row] = exported["connections"]
    assert row["person"] == "anna" and row["classes"] == ["base", "mail.read"]
    text = json.dumps(exported)
    for secret in (token, OID_ANNA, "Anna Test"):
        assert secret not in text
    assert [a["kind"] for a in exported["applications"]] == ["person"]


def test_after_the_whole_life_of_a_connection_no_secret_is_anywhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    w = make(tmp_path, monkeypatch)
    account = w.connect_anna()
    tokens = {w.refresh_token_of(account)}
    for _ in range(3):
        got = w.token("anna", account)
        assert isinstance(got, Access)
        tokens |= {w.refresh_token_of(account), got.access_token}
    w.replica.failures.append((400, "invalid_grant"))
    w.token("anna", account)
    asyncio.run(person_lock.lock(w.store, w.signer, operator="ops", reason="x", now=w.clock.now))
    log_text = "\n".join(
        r.getMessage()
        for r in caplog.records
        if not (r.name == "httpx" and "connect.test" in r.getMessage())
    )
    stored = json.dumps(
        [
            [vars(e) for e in w.store._journal],
            w.store.audit_rows,
            [vars(a) for a in w.store._accounts.values()],
            [vars(g) for g in w.store._grants.values()],
            [(e.wrapped.hex(), e.ciphertext.hex()) for e in w.store._envelopes.values()],
            await_export(w),
        ],
        default=str,
    )
    for token in tokens:
        assert token not in log_text and token not in stored
    assert "AADSTS" not in log_text and "AADSTS" not in stored
    assert not w.store._envelopes  # the lock left no token


def await_export(w: PersonWorld) -> Any:
    return asyncio.run(export_exit(w.store))


def test_a_confirmation_that_the_lock_overtakes_confirms_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch, expected=link({}))
    assert Browser(w, "anna", OID_ANNA).connect() == "confirm"
    account = str(w.grants()[0].account_id)
    real = w.store.confirm_grant

    async def locked_before(account_id: str) -> bool:
        # The lock committed between the read of the connection and the confirmation: the
        # confirmation finds a connection that is no longer waiting for it.
        w.store._grants[account_id] = replace(w.store._grants[account_id], state="locked")
        return await real(account_id)

    w.store.confirm_grant = locked_before  # type: ignore[method-assign]
    answer = w.call("POST", f"/api/v1/me/m365/connections/{account}/confirm", "anna")
    assert answer.status_code == 409, answer.text
    assert not w.journal("m365.grant.confirmed")
