"""Services use an account without anyone viewing its credentials: the
hand-over is sealed for the calling service, bound to the person, recorded,
and its value appears in no answer, log or record."""

from __future__ import annotations

import asyncio
import copy
import logging
import pickle
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from api_client import CALLERS, Client
from papaia_kit.audit import validate_event

from papaia_connections.api import Caller, create_app
from papaia_connections.client import ConnectionsClient, ConnectionsError, Credentials
from papaia_connections.sealing import recipient_key

MARK = "mark-FLO33-5c1e8b07a4"
CID = "X-Papaia-Correlation-Id"
EVERYONE = {
    **CALLERS,
    "t-gate-ben": Caller.delegated("assist", "ben", client="assist-gate"),
    "t-flow-gate-anna": Caller.delegated("flow", "anna", client="flow-gate"),
}


def registry(tmp_path: Path) -> tuple[Client, str]:
    """A registry with one account of Anna holding the test value."""
    c = Client(tmp_path)
    c.app = create_app(c.registry, EVERYONE.get)
    return c, c.account(c.target(), MARK)


def use(c: Client, account: str, who: str, person: str | None = "anna") -> httpx.Response:
    _, public = recipient_key()
    body = {"account": account, "public_key": public, "client_nonce": "n-1"}
    if person is not None:
        body["person"] = person
    return c.call("POST", "/api/v1/use", who, json=body)


def of(c: Client, operation: str) -> list[dict[str, Any]]:
    return [r for r in c.rows() if r.get("operation") == operation]


class Recording(httpx.AsyncBaseTransport):
    """Passes every call on to the application and keeps what went over the wire."""

    def __init__(self, app: Any) -> None:
        self.inner = httpx.ASGITransport(app=app)
        self.requests: list[str] = []
        self.answers: list[str] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(f"{request.url} {dict(request.headers)} {request.content.decode()}")
        response = await self.inner.handle_async_request(request)
        body = await response.aread()
        self.answers.append(f"{response.status_code} {dict(response.headers)} {body.decode()}")
        return httpx.Response(response.status_code, headers=response.headers, content=body)


def as_service(
    c: Client, service: str, token: str
) -> tuple[ConnectionsClient, Recording, httpx.AsyncClient]:
    wire = Recording(c.app)
    http = httpx.AsyncClient(transport=wire, base_url="http://r")

    async def bearer() -> str:
        return token

    return ConnectionsClient(http, bearer, service=service), wire, http


def run[T](make: Callable[[], Awaitable[T]]) -> T:
    async def go() -> T:
        return await make()

    return asyncio.run(go())


def test_the_account_of_another_person_is_refused(tmp_path: Path) -> None:
    c, account = registry(tmp_path)
    # A service names Ben, and Ben's own token reaches for it: both are refused
    # like an account that does not exist.
    for who, person in (("flow", "ben"), ("gate-ben", None)):
        r = use(c, account, who, person)
        assert r.status_code == 403 and r.json()["code"] == "CONNECTIONS-NOT-ALLOWED", who
    missing = use(c, "0" * 32, "flow", "ben")
    assert missing.status_code == 403
    # Same answer apart from the correlation id of each request.
    alike = [{k: v for k, v in x.json().items() if k != "correlation_id"} for x in (r, missing)]
    assert alike[0] == alike[1] and alike[0]["code"] == "CONNECTIONS-NOT-ALLOWED"
    # Anna's token does not open the way for a person named in the request.
    r = use(c, account, "gate-anna", "ben")
    assert r.status_code == 403 and r.json()["code"] == "CONNECTIONS-FORBIDDEN"
    listed = c.call("POST", "/api/v1/use/accounts", "flow", json={"person": "ben"})
    assert listed.json() == {"accounts": []}
    rows = of(c, "use_account")
    assert [(r["result"], r["error_code"]) for r in rows] == [
        ("denied", "CONNECTIONS-NOT-ALLOWED"),
        ("denied", "CONNECTIONS-NOT-ALLOWED"),
        ("denied", "CONNECTIONS-NOT-ALLOWED"),
        ("denied", "CONNECTIONS-FORBIDDEN"),
    ]
    assert rows[0]["object_ref"] == {"type": "account", "id": account}
    for row in rows:
        validate_event(row, stage="submission")
    assert "account.used" not in [e.kind for e in c.store._journal]
    for who in ("anna", "ben"):
        assert c.call("GET", "/api/v1/me/uses", who).json() == {"uses": []}


def test_without_the_consent_of_the_person_the_registry_refuses_with_a_code_of_its_own(
    tmp_path: Path,
) -> None:
    c, account = registry(tmp_path)
    assert use(c, account, "flow").status_code == 200
    assert c.call("DELETE", f"/api/v1/me/mandates/{account}/flow", "anna").status_code == 204

    r = use(c, account, "flow")
    assert r.status_code == 403 and r.json()["code"] == "CONNECTIONS-CONSENT-MISSING"
    row = of(c, "use_account")[-1]
    assert (row["result"], row["error_code"]) == ("denied", "CONNECTIONS-CONSENT-MISSING")
    assert row["object_ref"] == {"type": "account", "id": account}
    validate_event(row, stage="submission")
    assert [e.kind for e in c.store._journal].count("account.used") == 1
    listed = c.call("POST", "/api/v1/use/accounts", "flow", json={"person": "anna"})
    assert listed.json() == {"accounts": []}
    # The code tells nothing about the accounts of others: for Ben the account
    # looks as before, and a service Anna excluded learns nothing either.
    assert use(c, account, "flow", "ben").json()["code"] == "CONNECTIONS-NOT-ALLOWED"
    body = {"services": ["assist"]}
    assert c.call("PATCH", f"/api/v1/me/accounts/{account}", "anna", json=body).status_code == 200
    assert use(c, account, "flow").json()["code"] == "CONNECTIONS-NOT-ALLOWED"
    # Choosing the service again is the consent: a new mandate.
    body = {"services": ["assist", "flow"]}
    assert c.call("PATCH", f"/api/v1/me/accounts/{account}", "anna", json=body).status_code == 200
    assert use(c, account, "flow").status_code == 200
    # The assistant works with Anna's own token, which needs no mandate.
    assert c.call("DELETE", f"/api/v1/me/mandates/{account}/assist", "anna").status_code == 204
    assert use(c, account, "gate-anna", None).status_code == 200


def test_the_client_tells_missing_consent_apart(tmp_path: Path) -> None:
    c, account = registry(tmp_path)
    assert c.call("DELETE", f"/api/v1/me/mandates/{account}/flow", "anna").status_code == 204
    flow, _, http = as_service(c, "flow", "t-flow")

    async def go() -> None:
        with pytest.raises(ConnectionsError) as missing:
            await flow.credentials("anna", account)
        assert missing.value.code == "CONNECTIONS-CONSENT-MISSING" and missing.value.consent_missing
        with pytest.raises(ConnectionsError) as foreign:
            await flow.credentials("ben", account)
        assert foreign.value.code == "CONNECTIONS-NOT-ALLOWED"
        assert not foreign.value.consent_missing
        await http.aclose()

    run(go)


def test_the_value_is_in_no_answer_log_or_record(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    c, account = registry(tmp_path)
    flow, flow_wire, flow_http = as_service(c, "flow", "t-flow")
    assist, assist_wire, assist_http = as_service(c, "assist", "t-gate-anna")
    held: list[Credentials] = []

    async def go() -> None:
        [found] = await flow.accounts("anna", protocol="imap", correlation_id="run-7-step-2")
        assert found.id == account
        async with flow.use("anna", account, correlation_id="run-7-step-2") as credentials:
            assert credentials.secret("password") == MARK and credentials.username == "anna"
            assert credentials.account.host == "mail.example.test"
            for shown in (repr(credentials), str(credentials), f"{credentials!r:>10}"):
                assert MARK not in shown
            for serialise in (pickle.dumps, copy.copy, copy.deepcopy):
                with pytest.raises(TypeError):
                    serialise(credentials)
            assert not hasattr(credentials, "__dict__")
            held.append(credentials)
        async with assist.use("anna", account, correlation_id="turn-9") as credentials:
            assert credentials.secret("password") == MARK
        with pytest.raises(ConnectionsError) as refused:
            await flow.credentials("ben", account, correlation_id="run-8-step-1")
        assert refused.value.code == "CONNECTIONS-NOT-ALLOWED"
        assert MARK not in str(refused.value) + repr(refused.value)
        await flow_http.aclose()
        await assist_http.aclose()

    run(go)

    # After the use the service holds nothing it could show.
    [credentials] = held
    with pytest.raises(ConnectionsError) as closed:
        credentials.secret("password")
    assert closed.value.code == "CONNECTIONS-CLOSED" and MARK not in repr(credentials)
    # Every answer, every request of a service, every log line and every record.
    wire = flow_wire.requests + flow_wire.answers + assist_wire.requests + assist_wire.answers
    assert len(wire) == 8 and all(MARK not in part for part in wire)
    assert all("no-store" in answer for answer in flow_wire.answers + assist_wire.answers)
    assert MARK not in caplog.text
    journal = [vars(e) for e in c.store._journal]
    assert MARK not in str(journal) + str(c.rows())
    # Both uses are in the journal, in the audit rows of their run and in "my uses".
    used = [e["facts"] for e in journal if e["kind"] == "account.used"]
    assert [(u["service"], u["person"], u["by"]) for u in used] == [
        ("flow", "anna", "service"),
        ("assist", "anna", "person-token"),
    ]
    rows = of(c, "use_account")
    assert [(r["correlation_id"], r["result"], r["azp"]) for r in rows] == [
        ("run-7-step-2", "allowed", "flow-control"),
        ("turn-9", "allowed", "assist-gate"),
        ("run-8-step-1", "denied", "flow-control"),
    ]
    [listing] = of(c, "list_usable_accounts")
    assert listing["correlation_id"] == "run-7-step-2"
    mine = c.call("GET", "/api/v1/me/uses", "anna")
    assert sorted(u["service"] for u in mine.json()["uses"]) == ["assist", "flow"]
    assert MARK not in mine.text


def test_the_hand_over_opens_only_for_the_calling_service(tmp_path: Path) -> None:
    c, account = registry(tmp_path)
    # A service that got hold of the token of another one opens nothing: the
    # registry seals for the service of the token, not for the one that asks.
    posing, _, http = as_service(c, "assist", "t-flow")

    async def go() -> None:
        with pytest.raises(ConnectionsError) as exc:
            await posing.credentials("anna", account)
        assert exc.value.code == "CONNECTIONS-SEALING"
        with pytest.raises(ValueError, match="correlation id"):
            await posing.credentials("anna", account, correlation_id="not valid\r\nX-Other: 1")
        await http.aclose()

    run(go)
    [entry] = [e for e in c.store._journal if e.kind == "account.used"]
    assert entry.facts["service"] == "flow"


def test_no_answer_of_the_interface_may_be_stored_on_the_way(tmp_path: Path) -> None:
    c, account = registry(tmp_path)
    answers = [
        use(c, account, "flow"),
        use(c, account, "flow", "ben"),
        c.call("POST", "/api/v1/use/accounts", "flow", json={"person": "anna"}),
        c.call("GET", "/api/v1/me/accounts", "anna"),
        c.call("POST", "/api/v1/use", None),
    ]
    assert [r.status_code for r in answers] == [200, 403, 200, 200, 401]
    assert all(r.headers.get("Cache-Control") == "no-store" for r in answers)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("account", 7),
        ("account", ["0" * 32]),
        ("account", ""),
        ("account", "a" * 65),
        ("person", {"sub": "anna"}),
        ("person", "a" * 256),
        ("public_key", None),
        ("public_key", "A" * 8193),
        ("client_nonce", 1),
        ("client_nonce", "n" * 129),
    ],
)
def test_a_malformed_use_is_refused_before_any_account_is_read(
    tmp_path: Path, field: str, value: object
) -> None:
    c, account = registry(tmp_path)
    _, public = recipient_key()
    body = {"person": "anna", "account": account, "public_key": public, "client_nonce": "n-1"}
    r = c.call("POST", "/api/v1/use", "flow", json={**body, field: value})
    assert r.status_code == 422 and r.json()["code"] == "CONNECTIONS-INVALID"
    [row] = of(c, "use_account")
    assert (row["result"], row["error_code"]) == ("denied", "CONNECTIONS-INVALID")
    assert "account.used" not in [e.kind for e in c.store._journal]


def test_a_malformed_person_is_refused_in_the_listing(tmp_path: Path) -> None:
    c, _ = registry(tmp_path)
    for person in (7, "", "a" * 256):
        r = c.call("POST", "/api/v1/use/accounts", "flow", json={"person": person})
        assert r.status_code == 422, person
