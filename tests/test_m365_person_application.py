"""The application kind `person` and the paths that must stay closed to it."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from m365_world import SVC, World

from papaia_connect.crypto import seal_values
from papaia_connect.model import Account
from papaia_connect.sealing import recipient_key

PERSON_CLIENT = "99999999-2222-4333-8444-555555555555"
REFRESH = "0.AAAAsecret-refresh-token-value"  # noqa: S105 - a marker for the secret searches


def make(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[World, str, str]:
    w = World(tmp_path, mp)
    target = w.target()
    app = w.application(target, client=PERSON_CLIENT, kind="person")
    w.key(app)
    return w, target, app


def person_account(w: World, target: str, app: str, owner: str = "person:anna") -> str:
    """A person's connection as the flow stores it: an account with an envelope."""
    account = Account(
        "p1", target, owner, "Microsoft 365", "", ("m365-connect", "flow"), "anna", "", app, ""
    )
    envelope = asyncio.run(
        seal_values(w.registry.keys, account.id, target, {"refresh_token": REFRESH})
    )
    asyncio.run(w.store.put_account(account, envelope))
    asyncio.run(w.store.put_mandate(account.id, "flow", None))
    return account.id


def test_an_application_is_a_team_application_unless_it_says_otherwise(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch)
    target = w.target()
    team = w.application(target)
    person = w.application(target, client=PERSON_CLIENT, kind="person")
    listed = {
        a["id"]: a["kind"]
        for a in w.call("GET", "/api/v1/m365/applications", "dora").json()["applications"]
    }
    assert listed == {team: "team", person: "person"}
    assert [e.facts["kind"] for e in w.journal("m365.application.created")] == ["team", "person"]


def test_an_unknown_kind_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    w = World(tmp_path, monkeypatch)
    body = {"tenant_id": "a" * 8 + "-aaaa-4aaa-8aaa-" + "a" * 12, "client_id": PERSON_CLIENT}
    r = w.call(
        "POST",
        "/api/v1/m365/applications",
        "dora",
        json={**body, "target": w.target(), "kind": "admin"},
    )
    assert r.status_code == 422 and r.json()["code"] == "CONNECT-INVALID"


def test_the_assertion_of_a_person_application_is_never_handed_over(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, target, app = make(tmp_path, monkeypatch)
    # An administrator cannot make a team account on it ...
    body = {
        "service_account": SVC,
        "target": target,
        "label": "x",
        "application": app,
        "resources": "{}",
    }
    r = w.call("POST", "/api/v1/service-owned/accounts", "dora", json=body)
    assert r.status_code == 422
    # ... and an account made by hand in the store (a bypass) is refused at the hand-over.
    account = Account(
        "t1",
        target,
        f"service:{SVC}",
        "x",
        "",
        ("m365-connect",),
        "dora",
        "",
        app,
        '{"mailboxes":[]}',
    )
    asyncio.run(w.store.put_account(account, None))
    answer, _ = w.use_own("t1")
    assert answer.status_code == 403
    assert w.assertions() == []


def test_the_generic_path_never_hands_over_the_refresh_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, target, app = make(tmp_path, monkeypatch)
    account = person_account(w, target, app)
    _, public = recipient_key()
    body = {"person": "anna", "account": account, "public_key": public, "client_nonce": "n-1"}
    for who in ("flow", "m365-connect"):
        answer = w.call("POST", "/api/v1/use", who, json=body)
        assert answer.status_code in (403, 422), answer.text
        assert REFRESH not in answer.text
    # With the person's own token as the gate presents it.
    answer = w.call(
        "POST", "/api/v1/use", "gate-anna", json={k: v for k, v in body.items() if k != "person"}
    )
    assert answer.status_code == 403 and REFRESH not in answer.text
    # The person cannot make it usable by choosing a service.
    changed = w.call(
        "PATCH", f"/api/v1/me/accounts/{account}", "anna", json={"services": ["assist"]}
    )
    assert changed.status_code in (403, 404, 405, 422)
    assert asyncio.run(w.registry.usable("assist", "anna", by_person=True)) == []
    assert asyncio.run(w.registry.usable("m365-connect", "anna", by_person=True)) == []
