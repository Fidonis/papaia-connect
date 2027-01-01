"""Tokens of the identity provider: audience, persons from allowed clients, services by name."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from papaia_connect.auth import TokenVerifier
from papaia_connect.jwks import Jwks

ISSUER = "http://kc/realms/papaia"
AUD = "papaia-connect"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def token(key: Any = KEY, kid: str = "k", alg: str = "RS256", **claims: Any) -> str:
    body = {
        "iss": ISSUER,
        "aud": AUD,
        "exp": int(time.time()) + 300,
        "iat": int(time.time()),
        **claims,
    }
    return jwt.encode(body, key, algorithm=alg, headers={"kid": kid})


class StaticKeys:
    async def key(self, kid: str) -> Any:
        return KEY.public_key() if kid == "k" else None


def verifier() -> TokenVerifier:
    return TokenVerifier(
        ISSUER,
        audience=AUD,
        keys=StaticKeys(),
        person_clients={"assist-web", "flow-console"},
        service_clients={"flow-control": "flow", "svc-flow-events": "flow"},
        delegate_clients={"assist-gate": "assist"},
    )


def check(tok: str) -> Any:
    return asyncio.run(verifier()(tok))


def test_a_person_from_an_allowed_client() -> None:
    c = check(
        token(
            sub="anna",
            azp="assist-web",
            realm_access={"roles": ["staff"]},
            groups=["/sales/team-sales"],
        )
    )
    assert c is not None and c.kind == "person" and c.name == "anna"
    assert (c.client, c.acting()) == ("assist-web", ("anna", None))  # as the audit names them
    assert c.groups == frozenset({"staff", "/sales/team-sales"})  # groups keep their full path
    assert not c.as_person().admin


def test_the_administrator_comes_only_from_the_realm_role() -> None:
    dora = check(token(sub="dora", azp="assist-web", realm_access={"roles": ["connect-admin"]}))
    assert dora is not None and dora.as_person().admin
    # a group or a flat claim of the same name does not make an administrator
    extras: tuple[dict[str, Any], ...] = (
        {"groups": ["/x/connect-admin"]},
        {"groups": ["connect-admin"]},
        {"roles": ["connect-admin"]},
    )
    for claims in extras:
        c = check(token(KEY, "k", "RS256", sub="eve", azp="assist-web", **claims))
        assert c is not None and not c.as_person().admin, claims


@pytest.mark.parametrize("typ", ["ID", "Refresh", "Offline", "Logout"])
def test_a_token_that_is_not_an_access_token_is_refused(typ: str) -> None:
    assert check(token(sub="anna", azp="assist-web", typ=typ)) is None
    assert check(token(sub="sa-1", azp="flow-control", typ=typ)) is None
    assert check(token(sub="anna", azp="assist-web", typ="Bearer")) is not None


def test_a_service_by_its_client() -> None:
    c = check(token(sub="sa-1", azp="flow-control"))
    assert c is not None and c.kind == "service" and c.name == "flow"
    # subject and the registered service account, for journal and audit
    assert c.acting() == ("sa-1", "flow-control")
    events = check(token(sub="sa-2", azp="svc-flow-events"))
    assert events is not None and events.acting() == ("sa-2", "svc-flow-events")


def test_a_client_the_register_does_not_list_is_refused() -> None:
    # the assistant's core used to call with its client id; the register has no such account
    assert check(token(sub="sa-1", azp="assist-core")) is None
    # a service account named in the token's claims does not count, only the client
    assert check(token(sub="sa-1", azp="assist-core", service_account="flow-control")) is None


@pytest.mark.parametrize(
    "claims",
    [
        {"sub": "anna", "azp": "unknown-client"},  # client not allowed
        {"sub": "anna"},  # no client
        {"sub": "anna", "azp": "assist-web", "iss": "http://evil/realms/papaia"},
        {"sub": "anna", "azp": "assist-web", "exp": int(time.time()) - 10},
        {"sub": "anna", "azp": "assist-web", "aud": "assist-web"},  # meant for another service
        {"sub": "anna", "azp": "assist-web", "aud": None},
    ],
)
def test_other_tokens_are_refused(claims: dict[str, Any]) -> None:
    claims = {k: v for k, v in claims.items()}
    tok = token(**{k: v for k, v in claims.items() if v is not None})
    if claims.get("aud", "") is None:
        body = jwt.decode(tok, options={"verify_signature": False})
        body.pop("aud")
        tok = jwt.encode(body, KEY, algorithm="RS256", headers={"kid": "k"})
    assert check(tok) is None


def test_symmetric_and_unknown_keys_are_refused() -> None:
    assert check(token(key="secret-of-32-bytes-long-enough!!", alg="HS256", sub="a")) is None
    assert check(token(kid="other", sub="anna", azp="assist-web")) is None


def test_garbage_is_refused() -> None:
    assert check("not-a-token") is None


def test_the_key_set_is_fetched_off_the_request_path_and_kept() -> None:
    calls: list[str] = []
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
    up = {"ok": True}

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if not up["ok"]:
            return httpx.Response(503)
        return httpx.Response(200, json={"keys": [{**jwk, "kid": "k", "use": "sig"}]})

    async def go() -> None:
        http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        keys = Jwks("http://kc/certs", http, min_refresh_s=60)
        assert await keys.key("k") is not None
        assert await keys.key("k") is not None
        assert len(calls) == 1  # cached
        assert await keys.key("unknown") is None  # no refetch within the interval
        assert len(calls) == 1
        # The interval has passed. Age the last fetch rather than setting it to 0: the
        # monotonic clock of a freshly started machine can be below the interval.
        keys.last_fetch -= keys.min_refresh_s + 1
        assert await keys.key("unknown") is None
        assert len(calls) == 2  # one refetch for an unknown key id
        up["ok"] = False
        keys.last_fetch -= keys.min_refresh_s + 1
        assert await keys.key("rotated") is None  # identity provider down
        assert await keys.key("k") is not None  # the last good set is kept
        await http.aclose()

    asyncio.run(go())


def test_a_service_acting_with_the_token_of_a_person() -> None:
    c = check(token(sub="anna", azp="assist-gate"))
    assert c is not None and (c.kind, c.name, c.on_behalf) == ("delegated", "assist", "anna")
    assert (c.client, c.acting()) == ("assist-gate", ("anna", None))
    # a token of the gate with more than the registry as audience is refused
    assert check(token(sub="anna", azp="assist-gate", aud=[AUD, "mcp-wiki"])) is None
