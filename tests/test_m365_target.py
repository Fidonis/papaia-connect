"""The target m365: protocol, applications, accounts and the hold by hand."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from m365_world import CLIENT, M365, OTHER, RESOURCES, SVC, TENANT, World

from papaia_connect.model import PROTOCOLS

EMPTY = '{"areas":[],"mailboxes":[],"version":1}'


@pytest.fixture
def w(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    return World(tmp_path, monkeypatch)


def test_m365_is_a_protocol_and_names_the_token_endpoint_only(w: World) -> None:
    assert "m365" in PROTOCOLS
    assert w.target()
    for bad in (
        {**M365, "host": "login.microsoftonline.us"},
        {**M365, "host": "evil.example.test"},
        {**M365, "port": 8443},
        {**M365, "tls": False},
    ):
        r = w.call("POST", "/api/v1/targets", "dora", json=bad)
        assert r.status_code == 422 and r.json()["code"] == "CONNECT-INVALID", bad


def test_an_application_is_made_by_an_administrator_without_a_key(w: World) -> None:
    target = w.target()
    body = {"tenant_id": TENANT.upper(), "client_id": CLIENT, "target": target}
    assert w.call("POST", "/api/v1/m365/applications", "anna", json=body).status_code == 403
    r = w.call("POST", "/api/v1/m365/applications", "dora", json=body)
    assert r.status_code == 201
    app = r.json()
    assert (app["tenant_id"], app["client_id"], app["assertion_format"]) == (
        TENANT,
        CLIENT,
        "PS256",
    )
    assert app["cloud"] == "worldwide" and app["keys"] == []
    assert w.call("GET", "/api/v1/m365/applications", "anna").status_code == 403
    listed = w.call("GET", "/api/v1/m365/applications", "dora").json()["applications"]
    assert [a["id"] for a in listed] == [app["id"]]
    # the same tenant and client id is the same application
    again = w.call("POST", "/api/v1/m365/applications", "dora", json=body)
    assert again.status_code == 409 or again.json()["code"] == "CONNECT-STATE"


@pytest.mark.parametrize(
    "change",
    [
        {"tenant_id": "not-a-guid"},
        {"client_id": "11111111-2222-4333-8444-55555555555"},
        {"assertion_format": "none"},
        {"assertion_format": "HS256"},
        {"cloud": "usgov"},
        {"target": "nope"},
    ],
)
def test_an_application_refuses_what_is_not_closed_in_its_fields(
    w: World, change: dict[str, str]
) -> None:
    target = w.target()
    body = {"tenant_id": TENANT, "client_id": CLIENT, "target": target} | change
    r = w.call("POST", "/api/v1/m365/applications", "dora", json=body)
    assert r.status_code in (404, 422), r.text


def test_an_application_needs_an_approved_m365_target(w: World) -> None:
    other = w.call(
        "POST",
        "/api/v1/targets",
        "dora",
        json={
            "protocol": "imap",
            "host": "mail.example.test",
            "port": 993,
            "max_class": "internal",
            "groups": ["staff"],
        },
    ).json()["id"]
    body = {"tenant_id": TENANT, "client_id": CLIENT, "target": other}
    assert w.call("POST", "/api/v1/m365/applications", "dora", json=body).status_code == 422


def test_the_format_is_changed_on_the_application_and_the_keys_stay(w: World) -> None:
    target = w.target()
    app = w.application(target)
    w.key(app)
    r = w.call(
        "PATCH", f"/api/v1/m365/applications/{app}", "dora", json={"assertion_format": "RS256"}
    )
    assert r.status_code == 200 and r.json()["assertion_format"] == "RS256"
    assert [k["state"] for k in r.json()["keys"]] == ["active"]
    for bad in ({"assertion_format": "none"}, {"tenant_id": "x"}, {"aud": "x"}, {}):
        assert (
            w.call("PATCH", f"/api/v1/m365/applications/{app}", "dora", json=bad).status_code == 422
        )
    assert (
        w.call(
            "PATCH", f"/api/v1/m365/applications/{app}", "anna", json={"assertion_format": "PS256"}
        ).status_code
        == 403
    )
    assert (
        w.call(
            "PATCH", "/api/v1/m365/applications/nope", "dora", json={"assertion_format": "PS256"}
        ).status_code
        == 404
    )


def test_the_application_list_shows_public_key_data_only(w: World) -> None:
    app = w.application(w.target())
    w.key(app)
    text = w.call("GET", "/api/v1/m365/applications", "dora").text
    [listed] = json.loads(text)["applications"]
    assert [k["state"] for k in listed["keys"]] == ["active"]
    assert listed["keys"][0]["thumbprint_sha256"] and "PRIVATE" not in text and "BEGIN" not in text


def test_the_journal_of_an_application_names_registry_ids_only(w: World) -> None:
    target = w.target()
    app = w.application(target)
    w.call("PATCH", f"/api/v1/m365/applications/{app}", "dora", json={"assertion_format": "RS256"})
    entries = w.journal("m365.application.created") + w.journal("m365.application.changed")
    assert len(entries) == 2
    text = json.dumps([e.facts for e in entries])
    assert TENANT not in text and CLIENT not in text and app in text
    assert w.rows("add_m365_application") and w.rows("change_m365_application")


def test_an_account_of_the_service_has_an_application_and_resources_but_no_secret(
    w: World,
) -> None:
    target = w.target()
    app = w.application(target)
    account = w.account(target, app)
    [stored] = asyncio.run(w.store.accounts())
    assert stored.id == account and stored.owner == f"service:{SVC}"
    assert (stored.application, stored.resources, stored.username) == (app, RESOURCES, "")
    assert asyncio.run(w.store.envelope(account)) is None
    listed = w.call("POST", "/api/v1/use/own/accounts", "m365-connect", json={"protocol": "m365"})
    [mine] = listed.json()["accounts"]
    assert mine["application"] == app and mine["resources"] == RESOURCES


@pytest.mark.parametrize(
    "extra",
    [
        {"secret": {"client_secret": "x"}},
        {"secret": {"private_key": "x"}},
        {"username": "someone"},
        {"path": "/x"},
        {"resources": "not json"},
        {"resources": '"just a string"'},
        {"resources": ""},
        {"application": "nope"},
        {"application": ""},
    ],
)
def test_an_m365_account_refuses_a_secret_and_what_is_not_an_application_or_json(
    w: World, extra: dict[str, Any]
) -> None:
    target = w.target()
    app = w.application(target)
    body = {
        "service_account": SVC,
        "target": target,
        "label": "Team",
        "application": app,
        "resources": RESOURCES,
    } | extra
    r = w.call("POST", "/api/v1/service-owned/accounts", "dora", json=body)
    assert r.status_code == 422 and r.json()["code"] == "CONNECT-INVALID", r.text
    assert asyncio.run(w.store.accounts()) == []


def test_only_the_service_m365_owns_an_account_of_the_target(w: World) -> None:
    target = w.target()
    app = w.application(target)
    body = {
        "service_account": OTHER,
        "target": target,
        "label": "T",
        "application": app,
        "resources": RESOURCES,
    }
    assert w.call("POST", "/api/v1/service-owned/accounts", "dora", json=body).status_code == 422


def test_a_person_cannot_add_an_account_on_the_target(w: World) -> None:
    target = w.target()
    body = {"target": target, "label": "Mine", "username": "a", "secret": {"password": "p"}}
    r = w.call("POST", "/api/v1/me/accounts", "anna", json=body)
    assert r.status_code == 422 and asyncio.run(w.store.accounts()) == []


def test_an_account_of_another_target_takes_no_application(w: World) -> None:
    target = w.target()
    app = w.application(target)
    nextcloud = w.call(
        "POST",
        "/api/v1/targets",
        "dora",
        json={
            "protocol": "webdav",
            "kind": "nextcloud",
            "host": "cloud.example.test",
            "port": 443,
            "max_class": "internal",
            "groups": ["staff"],
        },
    ).json()["id"]
    body = {
        "service_account": OTHER,
        "target": nextcloud,
        "label": "S",
        "username": "u",
        "secret": {"password": "p"},
        "application": app,
    }
    assert w.call("POST", "/api/v1/service-owned/accounts", "dora", json=body).status_code == 422
    body.pop("application")
    assert w.call("POST", "/api/v1/service-owned/accounts", "dora", json=body).status_code == 201


def test_resources_and_label_change_in_place_and_the_key_stays(w: World) -> None:
    target = w.target()
    app = w.application(target)
    w.key(app)
    account = w.account(target, app)
    r = w.call(
        "PATCH",
        f"/api/v1/service-owned/accounts/{account}",
        "dora",
        json={"resources": EMPTY, "label": "Renamed"},
    )
    assert r.status_code == 200 and r.json()["id"] == account
    [stored] = asyncio.run(w.store.accounts())
    assert (stored.id, stored.label, stored.resources, stored.application) == (
        account,
        "Renamed",
        EMPTY,
        app,
    )
    assert [k.state for k in asyncio.run(w.store.assertion_keys(app))] == ["active"]
    [entry] = w.journal("account.changed")
    assert entry.facts == {
        "account": account,
        "changed": "label,resources",
        "mailboxes": 0,
        "areas": 0,
    }
    for bad in ({}, {"resources": "x"}, {"owner": "person:x"}, {"label": ""}):
        assert (
            w.call(
                "PATCH", f"/api/v1/service-owned/accounts/{account}", "dora", json=bad
            ).status_code
            == 422
        )
    assert (
        w.call(
            "PATCH", f"/api/v1/service-owned/accounts/{account}", "anna", json={"label": "x"}
        ).status_code
        == 403
    )
    assert (
        w.call(
            "PATCH",
            f"/api/v1/service-owned/accounts/{account}",
            "m365-connect",
            json={"label": "x"},
        ).status_code
        == 403
    )


def test_an_account_without_an_application_does_not_change_in_place(w: World) -> None:
    nextcloud = w.call(
        "POST",
        "/api/v1/targets",
        "dora",
        json={
            "protocol": "webdav",
            "kind": "nextcloud",
            "host": "cloud.example.test",
            "port": 443,
            "max_class": "internal",
            "groups": ["staff"],
        },
    ).json()["id"]
    body = {
        "service_account": OTHER,
        "target": nextcloud,
        "label": "S",
        "username": "u",
        "secret": {"password": "p"},
    }
    account = w.call("POST", "/api/v1/service-owned/accounts", "dora", json=body).json()["id"]
    r = w.call("PATCH", f"/api/v1/service-owned/accounts/{account}", "dora", json={"label": "x"})
    assert r.status_code == 422


def test_an_administrator_holds_a_service_by_hand_and_a_release_ends_it(w: World) -> None:
    target = w.target()
    assert w.call("POST", "/api/v1/services/m365-connect/hold", "anna").status_code == 403
    assert w.call("POST", "/api/v1/services/m365-connect/hold", "m365-connect").status_code == 403
    assert w.call("POST", "/api/v1/services/nope/hold", "dora").status_code == 422
    assert asyncio.run(w.store.holds()) == set()
    assert w.call("POST", "/api/v1/services/m365-connect/hold", "dora").status_code == 204
    assert asyncio.run(w.store.holds()) == {"m365-connect"}
    [entry] = w.journal("service.held")
    assert entry.actor == "dora" and entry.facts == {
        "service": "m365-connect",
        "reason": "operator",
    }
    assert w.rows("hold_service")
    assert w.call("GET", "/api/v1/services/held", "dora").json() == {"held": ["m365-connect"]}
    assert w.call("POST", "/api/v1/services/m365-connect/release", "dora").status_code == 204
    assert asyncio.run(w.store.holds()) == set()
    assert target


NEW_CLIENT = "99999999-8888-4777-8666-555555555555"


def _patch(w: World, app: str, body: dict[str, str], who: str = "dora") -> Any:
    return w.call("PATCH", f"/api/v1/m365/applications/{app}", who, json=body)


def test_the_client_id_is_corrected_until_a_key_was_active_and_never_after(w: World) -> None:
    target = w.target()
    app = w.application(target)
    # before any key: allowed, and the first certificate does not depend on it
    r = _patch(w, app, {"client_id": NEW_CLIENT})
    assert r.status_code == 200 and r.json()["client_id"] == NEW_CLIENT
    version = w.key(app, activate=False)  # a successor: the certificate is made, nothing signs
    cert_before = asyncio.run(w.store.assertion_keys(app))[0].certificate
    other_tenant = "00000000-0000-4000-8000-0000000000aa"
    assert _patch(w, app, {"client_id": CLIENT, "tenant_id": other_tenant}).status_code == 200
    assert asyncio.run(w.store.assertion_keys(app))[0].certificate == cert_before
    # a successor is not use: still allowed; after the activation never again
    asyncio.run(w.ceremony.activate(app, version, operator="ops-anna", reason="test", confirm=True))
    for body in ({"client_id": NEW_CLIENT}, {"tenant_id": TENANT}):
        r = _patch(w, app, body)
        assert r.status_code == 409 or r.json()["code"] == "CONNECT-STATE", r.text
    assert asyncio.run(w.store.application(app)).client_id == CLIENT  # type: ignore[union-attr]
    # the format is still changeable, and the same values are no change of ids
    assert _patch(w, app, {"assertion_format": "RS256"}).status_code == 200


def test_ids_cannot_be_changed_by_a_person_without_the_role_or_to_a_pair_in_use(w: World) -> None:
    target = w.target()
    app = w.application(target)
    second = w.application(target, client=NEW_CLIENT)
    assert _patch(w, app, {"client_id": NEW_CLIENT}, "anna").status_code == 403
    r = _patch(w, app, {"client_id": NEW_CLIENT})
    assert r.json()["code"] == "CONNECT-STATE"
    assert _patch(w, second, {"client_id": "not-a-guid"}).status_code == 422


def test_the_journal_of_a_change_of_ids_names_the_fields_and_no_identifier(w: World) -> None:
    app = w.application(w.target())
    _patch(w, app, {"client_id": NEW_CLIENT})
    [entry] = w.journal("m365.application.changed")
    assert entry.facts == {"application": app, "fields": ["client_id"]}
    assert NEW_CLIENT not in json.dumps(entry.facts)


def test_a_hand_over_for_an_application_without_an_active_key_is_refused_and_not_counted(
    w: World,
) -> None:
    target = w.target()
    app = w.application(target)
    account = w.account(target, app)
    _patch(w, app, {"client_id": NEW_CLIENT})
    w.key(app, activate=False)
    r, _ = w.use_own(account)
    assert r.status_code == 503 and r.json()["code"] == "CONNECT-KEYS"
    assert w.store.attempts == [] and w.assertions() == []
