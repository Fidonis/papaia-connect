"""The states of a connection that wait for the person: shown to them, never retried by the
registry, and taken away by the lock like any other."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from person_world import OID_ANNA, OID_BERT, Browser, PersonWorld
from test_m365_person_rotation import link

from papaia_connect import person_lock
from papaia_connect.model import CONSENT_MISSING, Person
from papaia_connect.person_connections import Access

ADMIN = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))


def grant_state(w: PersonWorld, account: str) -> tuple[str, int, bool]:
    grant = asyncio.run(w.store.grant(account))
    assert grant is not None
    return grant.state, grant.generation, asyncio.run(w.store.envelope(account)) is not None


def test_a_connection_that_needs_the_person_is_shown_so_and_is_never_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch, expected=link({"anna": OID_ANNA}))
    account = w.connect_anna()
    w.replica.failures.append((400, "invalid_grant"))
    assert w.token("anna", account) == CONSENT_MISSING
    [shown] = w.call("GET", "/api/v1/me/m365/connections", "anna").json()["connections"]
    assert shown["account"] == account and shown["state"] == "reconnect"
    # Whoever asks, however often: no further exchange at the sign-in service, no further entry.
    tried, entries = len(w.replica.requests), len(w.journal("m365.grant.reconnect"))
    for _ in range(25):
        assert w.token("anna", account) == CONSENT_MISSING
    assert len(w.replica.requests) == tried
    assert len(w.journal("m365.grant.reconnect")) == entries == 1
    assert grant_state(w, account) == ("reconnect", 1, False)
    # The person connects again: the generation rises, the connection works.
    assert Browser(w, "anna", OID_ANNA).connect() == "connected"
    assert grant_state(w, account) == ("active", 2, True)
    assert isinstance(w.token("anna", account), Access)


def test_the_lock_takes_the_token_of_a_connection_that_waits_and_of_one_that_needs_the_person(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch, expected=link({"bert": OID_BERT}))
    assert Browser(w, "anna", OID_ANNA).connect("anna") == "confirm"  # waits for confirmation
    waiting = next(g.account_id for g in w.grants() if g.person == "anna")
    needing = w.connect_anna("bert", OID_BERT)
    w.replica.failures.append((400, "invalid_grant"))
    assert w.token("bert", needing) == CONSENT_MISSING
    assert grant_state(w, waiting) == ("pending-confirm", 1, True)
    assert grant_state(w, needing) == ("reconnect", 1, False)
    connections, _ = asyncio.run(
        person_lock.lock(w.store, w.signer, operator="ops", reason="x", now=w.clock.now)
    )
    assert connections == 2
    assert grant_state(w, waiting) == ("locked", 1, False)
    assert grant_state(w, needing) == ("locked", 1, False)
    # Nothing brings either back by itself: the person's confirmation finds nothing to confirm.
    answer = w.call("POST", f"/api/v1/me/m365/connections/{waiting}/confirm", "anna")
    assert answer.status_code == 409
    assert w.token("bert", needing) == "CONNECT-STATE"  # the lock answers before anything else
    assert grant_state(w, waiting) == ("locked", 1, False)
    assert grant_state(w, needing) == ("locked", 1, False)
    asyncio.run(
        person_lock.resume(w.store, w.signer, operator="ops", reason="done", now=w.clock.now)
    )
    # The hold of the service stays until a person releases it, as ever.
    asyncio.run(w.registry.release_service(ADMIN, "m365-connect"))
    assert Browser(w, "bert", OID_BERT).connect("bert") == "connected"
    assert grant_state(w, needing) == ("active", 2, True)
