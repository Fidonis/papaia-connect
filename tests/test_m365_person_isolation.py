"""A connection belongs to its person: another person neither sees it, nor uses it, nor changes
it, and what they try leaves the connection as it was."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from person_world import OID_ANNA, OID_BERT, Browser, PersonWorld
from test_m365_person_rotation import link

from papaia_connect.person_connections import Access
from papaia_connect.person_model import Grant


def two(
    tmp_path: Path, mp: pytest.MonkeyPatch, *, linked: tuple[str, ...] = ("bert",)
) -> tuple[PersonWorld, str, str]:
    """Anna and bert, each with a connection; those named in `linked` have a link of the
    identity provider (their connection is active), the others wait for their confirmation."""
    table = {"anna": OID_ANNA, "bert": OID_BERT}
    w = PersonWorld(tmp_path, mp, expected=link({k: v for k, v in table.items() if k in linked}))
    for who, oid in table.items():
        Browser(w, who, oid).connect(who)
    accounts = {g.person: g.account_id for g in w.grants()}
    return w, accounts["anna"], accounts["bert"]


def grant_of(w: PersonWorld, account: str) -> Grant:
    grant = asyncio.run(w.store.grant(account))
    assert grant is not None
    return grant


def state_of(w: PersonWorld, account: str) -> dict[str, Any]:
    """Everything that is anna's: the grant, the sealed token, and the journal about it."""
    grant = asyncio.run(w.store.grant(account))
    envelope = asyncio.run(w.store.envelope(account))
    return {
        "grant": grant,
        "envelope": envelope,
        "journal": [e.seq for e in w.journal() if account in str(e.facts)],
    }


def test_another_person_sees_nothing_of_a_connection_in_any_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, anna, bert = two(tmp_path, monkeypatch)  # anna's connection waits for her confirmation
    shown = next(g.display for g in w.grants() if g.person == "anna")
    assert shown and anna != bert
    answers = {
        "my connections": w.call("GET", "/api/v1/me/m365/connections", "bert"),
        "my accounts": w.call("GET", "/api/v1/me/accounts", "bert"),
        "my mandates": w.call("GET", "/api/v1/me/mandates", "bert"),
        "my uses": w.call("GET", "/api/v1/me/uses", "bert"),
        "the accounts a service may use for bert": w.call(
            "POST", "/api/v1/use/accounts", "m365-connect", json={"person": "bert"}
        ),
        "the accounts a service owns": w.call(
            "POST", "/api/v1/use/own/accounts", "m365-connect", json={}
        ),
        "the connections of everybody": w.call("GET", "/api/v1/m365/connections", "bert"),
    }
    for name, answer in answers.items():
        assert anna not in answer.text and shown not in answer.text, name
        assert OID_ANNA not in answer.text and "anna" not in answer.text, name
    assert [c["account"] for c in answers["my connections"].json()["connections"]] == [bert]
    assert answers["the connections of everybody"].status_code == 403
    # The other way round, and anna's own list holds only hers.
    mine = w.call("GET", "/api/v1/me/m365/connections", "anna").json()["connections"]
    assert [c["account"] for c in mine] == [anna]
    assert bert not in w.call("GET", "/api/v1/me/accounts", "anna").text


def test_the_sealed_token_of_another_person_under_an_own_account_is_never_redeemed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, anna, bert = two(tmp_path, monkeypatch, linked=("anna", "bert"))
    annas = w.refresh_token_of(anna)
    envelope = asyncio.run(w.store.envelope(anna))
    assert envelope is not None
    before = len(w.replica.requests)
    # The sealed record of anna, copied under the account of bert: it opens for no one.
    w.store._envelopes[bert] = replace(envelope, account_id=bert)
    assert w.token("bert", bert) == "CONNECT-KEYS"
    assert all(r.get("refresh_token") != annas for r in w.replica.requests[before:])
    assert grant_of(w, bert).state == "active"
    # Anna's own connection goes on as before.
    assert isinstance(w.token("anna", anna), Access)


def test_what_another_person_tries_leaves_the_connection_as_it_was_and_is_journalled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, anna, bert = two(tmp_path, monkeypatch, linked=("anna", "bert"))
    base = f"/api/v1/me/accounts/{anna}"
    attempts: dict[str, Callable[[], Any]] = {
        "exchange": lambda: w.token("bert", anna),
        "confirm": lambda: w.call("POST", f"/api/v1/me/m365/connections/{anna}/confirm", "bert"),
        "revoke": lambda: w.call("DELETE", f"/api/v1/me/m365/connections/{anna}", "bert"),
        "delete": lambda: w.call("DELETE", base, "bert"),
        "services": lambda: w.call("PATCH", base, "bert", json={"services": ["assist"]}),
        "mandate": lambda: w.call("DELETE", f"/api/v1/me/mandates/{anna}/assist", "bert"),
        "use": lambda: w.call(
            "POST",
            "/api/v1/use",
            "flow",
            json={"person": "bert", "account": anna, "public_key": "x", "client_nonce": "n"},
        ),
    }
    for action, attempt in attempts.items():
        before, seen = state_of(w, anna), len(w.journal())
        attempt()
        assert state_of(w, anna) == {**before, "journal": [*before["journal"], *_new(w, seen)]}
        [entry] = [e for e in w.journal()[seen:] if e.kind == "m365.grant.foreign"]
        if action == "use":
            # A service that names bert is the one who acted; bert is not blamed for it.
            assert entry.actor != "bert"
            assert entry.facts == {"account": anna, "action": action, "service": "flow"}
        else:
            assert entry.actor == "bert"
            assert entry.facts == {"account": anna, "action": action}
        assert [e.kind for e in w.journal()[seen:]] == ["m365.grant.foreign"], action
        assert "anna" not in str(entry.facts) and OID_ANNA not in str(entry.facts)
    # The administrator's route is closed to bert by his role; it leaves the connection as it was
    # and, being no attempt on a connection but a refused role, no entry of this kind.
    before, seen = state_of(w, anna), len(w.journal())
    assert w.call("DELETE", f"/api/v1/m365/connections/{anna}", "bert").status_code == 403
    assert state_of(w, anna) == before and len(w.journal()) == seen
    # Bert's own connection was not touched by any of it, and anna's still works.
    assert grant_of(w, bert).generation == 1
    assert isinstance(w.token("anna", anna), Access)
    # An id that is nobody's is no attempt on a connection: nothing is journalled.
    seen = len(w.journal())
    assert w.token("bert", "0" * 32) == "CONNECT-NOT-ALLOWED"
    assert w.call("DELETE", f"/api/v1/me/m365/connections/{'0' * 32}", "bert").status_code == 404
    assert len(w.journal()) == seen


def _new(w: PersonWorld, seen: int) -> list[int]:
    return [e.seq for e in w.journal()[seen:]]


def test_another_person_cannot_confirm_a_connection_and_it_stays_unconfirmed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, anna, _ = two(tmp_path, monkeypatch)  # anna's connection waits for her confirmation
    before, seen = grant_of(w, anna), len(w.journal())
    assert before.state == "pending-confirm" and not before.confirmed and before.display
    refused = w.call("POST", f"/api/v1/me/m365/connections/{anna}/confirm", "bert")
    assert refused.status_code == 404
    after = grant_of(w, anna)
    assert after == before  # not active, not confirmed, display text still there
    assert w.token("anna", anna) == "CONNECT-STATE"  # and it is not usable
    assert not [e for e in w.journal()[seen:] if e.kind == "m365.grant.confirmed"]
    # Only the person can: the same call by anna changes exactly that.
    done = w.call("POST", f"/api/v1/me/m365/connections/{anna}/confirm", "anna")
    assert done.status_code == 200 and done.json()["state"] == "active"
    assert grant_of(w, anna).confirmed and grant_of(w, anna).display == ""
    assert isinstance(w.token("anna", anna), Access)
