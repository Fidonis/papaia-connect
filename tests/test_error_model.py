"""Every refusal and failure answers with the platform error envelope `error.v1`.

One test per error class the registry answers with: the body validates against
the kit's schema and its strict reader, carries the module code unchanged for
existing clients, the class of that code in the kit list and the correlation id
of the request, which the header repeats. No body names a target, an account,
a credential or the detail of the refusal.
"""

from __future__ import annotations

import asyncio
import json
import re
from importlib.resources import files
from pathlib import Path
from typing import Any

import httpx
import pytest
from api_client import CALLERS, IMAP, Client
from jsonschema import Draft202012Validator
from papaia_kit.errors import (
    CLASSES,
    CONTENT_TYPE,
    ErrorClass,
    class_for_code,
    is_known_code,
    parse_envelope,
)

from papaia_connections import api
from papaia_connections.api import create_app
from papaia_connections.client import ConnectionsClient, ConnectionsError
from papaia_connections.model import RegistryError
from papaia_connections.sealing import recipient_key

CORRELATION = "0192f5d4-7c1e-7a3b-9f00-c0ffee000001"
SCHEMA = json.loads(
    (files("papaia_kit") / "_data" / "schemas" / "error.v1.schema.json").read_text("utf-8")
)
# Values a body must never carry: target host, user names, passwords, details.
SECRET = "pw-not-in-any-answer"
LEAKS = (str(IMAP["host"]), "anna", "ben", "dora", SECRET, "unknown field", "Traceback")


def envelope(r: httpx.Response, code: str, error_class: ErrorClass) -> dict[str, Any]:
    """The checked body of an error answer."""
    assert r.headers["content-type"].startswith(CONTENT_TYPE), r.headers["content-type"]
    body = r.json()
    Draft202012Validator(SCHEMA).validate(body)
    parsed = parse_envelope(body)
    assert body["code"] == code, body
    assert parsed.error_class is error_class and body["class"] == error_class.value
    assert r.status_code == body["status"] and r.status_code in CLASSES[error_class].statuses
    assert body["correlation_id"] == r.headers[api.CORRELATION_HEADER]
    assert r.headers["cache-control"] == "no-store"
    for leak in LEAKS:
        assert not re.search(rf"\b{re.escape(leak)}\b", r.text), leak
    return dict(body)


def call(c: Client, method: str, url: str, who: str | None, **kw: Any) -> httpx.Response:
    headers = {api.CORRELATION_HEADER: CORRELATION} | kw.pop("headers", {})
    return c.call(method, url, who, headers=headers, **kw)


def account(c: Client, target: str, who: str = "anna") -> str:
    return c.account(target, SECRET, who)


def test_unauthenticated(tmp_path: Path) -> None:
    c = Client(tmp_path)
    r = call(c, "GET", "/api/v1/me/accounts", None)
    body = envelope(r, "CONNECTIONS-UNAUTHENTICATED", ErrorClass.UNAUTHENTICATED)
    assert body["correlation_id"] == CORRELATION and r.status_code == 401


def test_forbidden_or_not_found(tmp_path: Path) -> None:
    c = Client(tmp_path)
    acc = account(c, c.target())
    # Another person's account and an account that does not exist look alike.
    other = call(c, "DELETE", f"/api/v1/me/accounts/{acc}", "ben")
    missing = call(c, "DELETE", "/api/v1/me/accounts/no-such-account", "ben")
    a = envelope(other, "CONNECTIONS-NOT-FOUND", ErrorClass.FORBIDDEN_OR_NOT_FOUND)
    b = envelope(missing, "CONNECTIONS-NOT-FOUND", ErrorClass.FORBIDDEN_OR_NOT_FOUND)
    assert other.status_code == missing.status_code == 404
    assert {k: v for k, v in a.items()} == {k: v for k, v in b.items()}
    assert a["correlation_id"] == CORRELATION
    # A person without the administrator right proposes no target.
    r = call(c, "POST", "/api/v1/targets", "anna", json=IMAP)
    envelope(r, "CONNECTIONS-FORBIDDEN", ErrorClass.FORBIDDEN_OR_NOT_FOUND)


def test_refusals_with_a_reason_stay_in_the_class_of_a_refusal(tmp_path: Path) -> None:
    c = Client(tmp_path)
    acc = account(c, c.target())
    assert call(c, "DELETE", f"/api/v1/me/mandates/{acc}/flow", "anna").status_code == 204
    _, public = recipient_key()
    body = {"person": "anna", "account": acc, "public_key": public, "client_nonce": "n"}
    r = call(c, "POST", "/api/v1/use", "flow", json=body)
    envelope(r, "CONNECTIONS-CONSENT-MISSING", ErrorClass.FORBIDDEN_OR_NOT_FOUND)
    assert r.status_code == 403


def test_invalid_input(tmp_path: Path) -> None:
    c = Client(tmp_path)
    t = c.target()
    body = {"target": t, "label": "P", "username": "anna", "secret": {"password": SECRET}}
    r = call(c, "POST", "/api/v1/me/accounts", "anna", json={**body, "colour": "red"})
    envelope(r, "CONNECTIONS-INVALID", ErrorClass.INVALID_INPUT)
    big = call(c, "POST", "/api/v1/me/accounts", "anna", content=b" " * (api.BODY_MAX + 1))
    envelope(big, "CONNECTIONS-TOO-LARGE", ErrorClass.INVALID_INPUT)


def test_conflict(tmp_path: Path) -> None:
    c = Client(tmp_path)
    t = c.target()  # approved on creation
    r = call(c, "POST", f"/api/v1/targets/{t}/approve", "dora")
    envelope(r, "CONNECTIONS-STATE", ErrorClass.CONFLICT)


def test_rate_limited(tmp_path: Path) -> None:
    c = Client(tmp_path)
    c.app = create_app(c.registry, CALLERS.get, use_rate=(1, 0.001))
    assert call(c, "POST", "/api/v1/use/accounts", "flow", json={"person": "anna"}).is_success
    r = call(c, "POST", "/api/v1/use/accounts", "flow", json={"person": "anna"})
    body = envelope(r, "CONNECTIONS-RATE", ErrorClass.RATE_LIMITED)
    assert body["retryable"] is True and r.headers["retry-after"] == str(body["retry_after"])


def test_budget_exceeded(tmp_path: Path) -> None:
    c = Client(tmp_path)
    c.registry.persons_per_hour = 1
    t = c.target()
    _, public = recipient_key()
    last = None
    for who in ("anna", "ben"):
        acc = account(c, t, who)
        body = {"person": who, "account": acc, "public_key": public, "client_nonce": "n"}
        last = call(c, "POST", "/api/v1/use", "flow", json=body)
    assert last is not None
    envelope(last, "CONNECTIONS-SERVICE-HELD", ErrorClass.BUDGET_EXCEEDED)


@pytest.mark.parametrize(
    ("code", "error_class"),
    [
        ("CONNECTIONS-KEYS", ErrorClass.UPSTREAM_UNAVAILABLE),
        ("CONNECTIONS-TLS", ErrorClass.UPSTREAM_UNAVAILABLE),
        ("CONNECTIONS-JOURNAL", ErrorClass.UPSTREAM_UNAVAILABLE),
        ("CONNECTIONS-SEALING", ErrorClass.CONTRACT_MISMATCH),
    ],
)
def test_failures_of_backends_and_contracts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: str, error_class: ErrorClass
) -> None:
    c = Client(tmp_path)

    async def failing(*args: object, **kwargs: object) -> None:
        raise RegistryError(code, f"detail of {IMAP['host']}")

    monkeypatch.setattr(c.registry, "accounts_of", failing)
    r = call(c, "GET", "/api/v1/me/accounts", "anna")
    body = envelope(r, code, error_class)
    assert body["retryable"] is CLASSES[error_class].retryable
    assert c.rows()[-1]["correlation_id"] == CORRELATION


def test_an_unexpected_failure_is_an_internal_error_without_its_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = Client(tmp_path)

    async def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError(f"connection to {IMAP['host']} lost for anna")

    monkeypatch.setattr(c.registry, "accounts_of", broken)
    r = call(c, "GET", "/api/v1/me/accounts", "anna")
    envelope(r, "CONNECTIONS-ERROR", ErrorClass.INTERNAL_ERROR)
    assert c.rows()[-1]["correlation_id"] == CORRELATION


def test_unknown_routes_and_methods_answer_with_the_envelope(tmp_path: Path) -> None:
    c = Client(tmp_path)
    r = call(c, "GET", "/api/v1/nothing-here", None)
    envelope(r, "CONNECTIONS-NOT-FOUND", ErrorClass.FORBIDDEN_OR_NOT_FOUND)
    r = call(c, "PUT", "/api/v1/targets", "dora")
    envelope(r, "CONNECTIONS-INVALID", ErrorClass.INVALID_INPUT)
    assert r.json()["correlation_id"] == CORRELATION


def test_a_malformed_correlation_id_is_replaced_in_header_and_body(tmp_path: Path) -> None:
    c = Client(tmp_path)
    r = c.call("GET", "/api/v1/me/accounts", None, headers={api.CORRELATION_HEADER: "a b\x01"})
    body = envelope(r, "CONNECTIONS-UNAUTHENTICATED", ErrorClass.UNAUTHENTICATED)
    assert body["correlation_id"] != "a b\x01"


def test_the_language_follows_accept_language(tmp_path: Path) -> None:
    c = Client(tmp_path)
    de = call(c, "GET", "/api/v1/me/accounts", None).json()
    en = call(c, "GET", "/api/v1/me/accounts", None, headers={"Accept-Language": "en-GB"}).json()
    assert de["code"] == en["code"] and de["class"] == en["class"]
    assert de["message"] != en["message"] and de["title"] != en["title"]
    other = call(c, "GET", "/api/v1/me/accounts", None, headers={"Accept-Language": "fr"}).json()
    assert other["message"] == de["message"]


def test_every_status_of_the_registry_is_allowed_for_the_class_of_its_code() -> None:
    for code, status in api.STATUS.items():
        assert is_known_code(code), code
        assert status in CLASSES[class_for_code(code)].statuses, (code, status)


def test_the_python_client_still_reads_the_code() -> None:
    """Existing clients read `code`; the envelope keeps it at the top level."""

    def handler(request: httpx.Request) -> httpx.Response:
        body = {"code": "CONNECTIONS-CONSENT-MISSING", "class": "forbidden_or_not_found"}
        return httpx.Response(403, json=body, headers={"Content-Type": CONTENT_TYPE})

    async def token() -> str:
        return "service-token"

    async def go() -> ConnectionsError:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport, base_url="http://r") as http:
            client = ConnectionsClient(http, token, service="flow")
            try:
                await client.accounts("anna")
            except ConnectionsError as exc:
                return exc
        raise AssertionError("no refusal")

    refused = asyncio.run(go())
    assert refused.code == "CONNECTIONS-CONSENT-MISSING" and refused.consent_missing
