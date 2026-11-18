"""Tokens of the platform's identity provider.

A person token counts only from a client on the allow list (the pages of the
services); a service token only from the client of a known service, mapped to
the service's name. Groups of a person are its realm roles and its groups.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

import jwt

from papaia_connections.api import Caller

KeyFor = Callable[[str], Any]


class TokenVerifier:
    def __init__(
        self,
        issuer: str,
        *,
        key: KeyFor,
        person_clients: set[str] | frozenset[str],
        service_clients: Mapping[str, str],
    ) -> None:
        self.issuer, self.key = issuer, key
        self.person_clients = frozenset(person_clients)
        self.service_clients = dict(service_clients)

    @classmethod
    def from_jwks(cls, issuer: str, **kw: Any) -> TokenVerifier:
        jwks = jwt.PyJWKClient(f"{issuer}/protocol/openid-connect/certs", cache_keys=True)
        return cls(issuer, key=lambda token: jwks.get_signing_key_from_jwt(token).key, **kw)

    def __call__(self, token: str) -> Caller | None:
        try:
            claims = jwt.decode(
                token,
                self.key(token),
                algorithms=["RS256", "ES256"],
                issuer=self.issuer,
                options={"verify_aud": False, "require": ["exp", "iss", "sub"]},
            )
        except (jwt.PyJWTError, ValueError):
            return None
        client = str(claims.get("azp", ""))
        if client in self.service_clients:
            return Caller.service(self.service_clients[client])
        if client in self.person_clients:
            # Realm roles as Keycloak sets them, or flat when a client maps them to `roles`.
            roles = [*claims.get("realm_access", {}).get("roles", []), *claims.get("roles", [])]
            groups = [str(g).rsplit("/", 1)[-1] for g in claims.get("groups", [])]
            return Caller.person(str(claims["sub"]), {*map(str, roles), *groups})
        return None
