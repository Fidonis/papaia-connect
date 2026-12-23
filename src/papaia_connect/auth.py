"""Tokens of the platform's identity provider.

- A token counts only with the registry as audience (`aud`), so a token a
  person or service holds for another service cannot be replayed here.
- A person token counts only from a client on the allow list (the pages of the
  services); a service token only from the client of a known service, mapped
  to the service's name. That client must be a service account of the
  service's module in the kit's naming register, and a gate a registered
  client with token exchange; the verifier refuses any other configuration.
- The administrator right comes only from the realm role `connect-admin`
  in `realm_access.roles`. Groups keep their full path, so `/a/x` and `/b/x`
  stay apart and no group can pose as a role.
- Signature keys come from a key set fetched asynchronously, at most once per
  interval and with a short timeout; the last good set is kept when the
  identity provider is down. Only asymmetric algorithms are accepted.
"""

from __future__ import annotations

import time
from collections.abc import Collection, Mapping
from typing import Any, Protocol

import httpx
import jwt

from papaia_connect.api import Caller
from papaia_connect.service_accounts import (
    PLATFORM_ACCOUNTS,
    ServiceAccounts,
    check_gates,
)

ALGORITHMS = ["RS256", "PS256", "ES256", "ES384", "PS384", "EdDSA"]
FETCH_TIMEOUT_S = 3.0


class Keys(Protocol):
    async def key(self, kid: str) -> Any: ...


class Jwks:
    """The identity provider's signing keys by key id."""

    def __init__(self, url: str, http: httpx.AsyncClient, *, min_refresh_s: float = 60.0) -> None:
        self.url, self.http, self.min_refresh_s = url, http, min_refresh_s
        self.keys: dict[str, Any] = {}
        self.last_fetch = 0.0

    async def _refresh(self) -> None:
        if time.monotonic() - self.last_fetch < self.min_refresh_s and self.keys:
            return
        self.last_fetch = time.monotonic()
        try:
            r = await self.http.get(self.url, timeout=FETCH_TIMEOUT_S)
            r.raise_for_status()
            found = jwt.PyJWKSet.from_dict(r.json())
        except (httpx.HTTPError, ValueError, jwt.PyJWTError):
            return  # keep the last good set
        self.keys = {k.key_id: k.key for k in found.keys if k.key_id}

    async def key(self, kid: str) -> Any:
        if kid not in self.keys:
            await self._refresh()
        return self.keys.get(kid)


# Services whose token must name the registry as its only audience. A token with more
# audiences also works at another recipient; for the target m365, which hands out a
# signed assertion, that is not taken. The other services keep the rule of the library.
EXACT_AUDIENCE_SERVICES = frozenset({"m365"})


class TokenVerifier:
    def __init__(
        self,
        issuer: str,
        *,
        audience: str,
        keys: Keys,
        person_clients: set[str] | frozenset[str],
        service_clients: Mapping[str, str],
        delegate_clients: Mapping[str, str] | None = None,
        known_accounts: ServiceAccounts = PLATFORM_ACCOUNTS,
        exact_audience_clients: Collection[str] = (),
    ) -> None:
        known_accounts.check_service_clients(service_clients)
        check_gates(delegate_clients or {})
        self.issuer, self.audience, self.keys = issuer, audience, keys
        self.person_clients = frozenset(person_clients)
        self.service_clients = dict(service_clients)
        self.known_accounts = known_accounts
        # Gates of services that exchange a person's grant for a token meant
        # only for this registry: the person is `sub`, the service the gate's.
        self.delegate_clients = dict(delegate_clients or {})
        # Service accounts that may hold a service by hand: a single audience, like `m365`.
        self.exact_audience_clients = frozenset(exact_audience_clients)

    @classmethod
    def from_issuer(cls, issuer: str, http: httpx.AsyncClient, **kw: Any) -> TokenVerifier:
        return cls(issuer, keys=Jwks(f"{issuer}/protocol/openid-connect/certs", http), **kw)

    async def __call__(self, token: str) -> Caller | None:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") not in ALGORITHMS:
                return None
            key = await self.keys.key(str(header.get("kid", "")))
            if key is None:
                return None
            claims = jwt.decode(
                token,
                key,
                algorithms=ALGORITHMS,
                issuer=self.issuer,
                audience=self.audience,
                options={"require": ["exp", "iss", "sub", "aud"]},
            )
        except (jwt.PyJWTError, ValueError):
            return None
        client = str(claims.get("azp", ""))
        if client in self.delegate_clients:
            aud = claims["aud"]
            if (aud if isinstance(aud, list) else [aud]) != [self.audience]:
                return None
            return Caller.delegated(
                self.delegate_clients[client], str(claims["sub"]), client=client
            )
        if client in self.service_clients:
            if (
                self.service_clients[client] in EXACT_AUDIENCE_SERVICES
                or client in self.exact_audience_clients
            ):
                aud = claims["aud"]
                if (aud if isinstance(aud, list) else [aud]) != [self.audience]:
                    return None  # a token also meant for another recipient is not taken here
            caller = Caller.service(
                self.service_clients[client],
                client=client,
                subject=str(claims["sub"]),
                known_accounts=self.known_accounts,
            )
            return caller if caller.account else None
        if client in self.person_clients:
            access = claims.get("realm_access")
            roles = access.get("roles", []) if isinstance(access, dict) else []
            groups = claims.get("groups", [])
            if not isinstance(roles, list) or not isinstance(groups, list):
                return None
            return Caller.person(
                str(claims["sub"]),
                {str(g) for g in groups},
                {str(r) for r in roles},
                client=client,
            )
        return None
