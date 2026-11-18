"""Tokens of the identity provider: persons from allowed clients, services by name."""

from __future__ import annotations

import time
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from papaia_connections.auth import TokenVerifier

ISSUER = "http://kc/realms/papaia"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def token(**claims: Any) -> str:
    body = {"iss": ISSUER, "exp": int(time.time()) + 300, "iat": int(time.time()), **claims}
    return jwt.encode(body, KEY, algorithm="RS256", headers={"kid": "k"})


def verifier() -> TokenVerifier:
    return TokenVerifier(
        ISSUER,
        key=lambda _: KEY.public_key(),
        person_clients={"assist-web", "flow-console"},
        service_clients={"assist-core": "assist", "flow-control": "flow"},
    )


def test_a_person_from_an_allowed_client() -> None:
    c = verifier()(
        token(
            sub="anna", azp="assist-web", realm_access={"roles": ["staff"]}, groups=["/team-sales"]
        )
    )
    assert c is not None and c.kind == "person" and c.name == "anna"
    assert c.groups == frozenset({"staff", "team-sales"})


def test_roles_also_from_a_flat_roles_claim() -> None:
    c = verifier()(token(sub="dora", azp="assist-web", roles=["connections-admin", "user"]))
    assert c is not None and "connections-admin" in c.groups


def test_a_service_by_its_client() -> None:
    c = verifier()(token(sub="sa-1", azp="assist-core"))
    assert c is not None and c.kind == "service" and c.name == "assist"


@pytest.mark.parametrize(
    "claims",
    [
        {"sub": "anna", "azp": "unknown-client"},  # client not allowed
        {"sub": "anna"},  # no client
        {"sub": "anna", "azp": "assist-web", "iss": "http://evil/realms/papaia"},
        {"sub": "anna", "azp": "assist-web", "exp": int(time.time()) - 10},
    ],
)
def test_other_tokens_are_refused(claims: dict[str, Any]) -> None:
    assert verifier()(token(**claims)) is None


def test_garbage_is_refused() -> None:
    assert verifier()("not-a-token") is None
