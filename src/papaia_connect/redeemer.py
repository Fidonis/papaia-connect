"""The seam to the sign-in service of Microsoft: who redeems a code and a refresh token.

The registry decides what to ask for; a `Redeemer` only carries a request to the
token endpoint of the tenant and returns what came back. Everything the rest of the
registry knows about the sign-in service is in this module's types, so the way the
call is made (from the registry itself, or by another component later) is replaced
without touching the flow, the grant store or the lifecycle.

Two implementations exist: `DirectRedeemer`, which calls the sign-in service from
the registry's process, and the replica of the tests. The client assertion is made by
the registry and passed in; a redeemer never holds a key.

Outcome classes (`RedeemError.kind`): `reconnect` is an explicit refusal that needs
the person (`invalid_grant`, `interaction_required`, `consent_required`);
every other failure is `transient` and changes nothing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx
import jwt

from papaia_connect.assertion import GUID, LOGIN_HOST
from papaia_connect.auth import Jwks

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
AUTHORITY = f"https://{LOGIN_HOST}"
RECONNECT_ERRORS = frozenset({"invalid_grant", "interaction_required", "consent_required"})
ERROR_CODE = re.compile(r"^[a-z][a-z_]{0,39}$")
TIMEOUT_S = 10.0
RESPONSE_MAX = 65536
OK = 200


class RedeemError(Exception):
    """A refusal or a failure of the sign-in service. The text is the short `error` code only:
    a description of Microsoft can name a person, so it is never kept."""

    def __init__(self, kind: str, error: str) -> None:
        super().__init__(error)
        self.kind, self.error = kind, error


@dataclass(frozen=True)
class TokenSet:
    """What a token endpoint returned. Every token stays out of `repr`."""

    access_token: str = field(repr=False)
    refresh_token: str | None = field(repr=False)
    id_token: str | None = field(repr=False)
    expires_in: int
    scope: str


@dataclass(frozen=True)
class CodeRequest:
    tenant_id: str
    client_id: str
    client_assertion: str = field(repr=False)
    code: str = field(repr=False)
    code_verifier: str = field(repr=False)
    redirect_uri: str
    scope: str


@dataclass(frozen=True)
class RefreshRequest:
    tenant_id: str
    client_id: str
    client_assertion: str = field(repr=False)
    refresh_token: str = field(repr=False)
    scope: str


class Redeemer(Protocol):
    async def redeem_code(self, request: CodeRequest) -> TokenSet: ...

    async def refresh(self, request: RefreshRequest) -> TokenSet: ...

    async def signing_key(self, tenant_id: str, kid: str) -> Any:
        """The public key of the tenant's key set with this id, or None."""
        ...


def classify(error: object, status: int) -> RedeemError:
    """The outcome class of an error answer; only a short code is ever kept."""
    code = error if isinstance(error, str) and ERROR_CODE.fullmatch(error) else "unknown"
    if code in RECONNECT_ERRORS:
        return RedeemError("reconnect", code)
    if status >= 500 or code == "temporarily_unavailable":  # noqa: PLR2004
        return RedeemError("transient", code if code != "unknown" else "server_error")
    return RedeemError("transient", code)


class DirectRedeemer:
    """The registry calls the token endpoint of the tenant itself.

    One host and the exact path of the tenant; the tenant is a GUID (never `common` or
    `organizations`), redirects are not followed and TLS is verified. `authority` is
    replaceable only so a test can point it at a replica.
    """

    def __init__(
        self, http: httpx.AsyncClient | None = None, *, authority: str = AUTHORITY
    ) -> None:
        self.http = http or httpx.AsyncClient(
            follow_redirects=False, trust_env=False, verify=True, timeout=TIMEOUT_S
        )
        self.authority = authority
        self._keys: dict[str, Jwks] = {}

    def _url(self, tenant_id: str, tail: str) -> str:
        if not GUID.fullmatch(tenant_id):
            raise RedeemError("transient", "invalid_tenant")
        return f"{self.authority}/{tenant_id}/{tail}"

    async def _post(self, request_tenant: str, form: dict[str, str]) -> TokenSet:
        url = self._url(request_tenant, "oauth2/v2.0/token")
        try:
            response = await self.http.post(url, data=form, follow_redirects=False)
            body = response.content[: RESPONSE_MAX + 1]
            data = response.json() if len(body) <= RESPONSE_MAX else None
        except (httpx.HTTPError, ValueError):
            raise RedeemError("transient", "unreachable") from None
        if not isinstance(data, dict):
            raise RedeemError("transient", "unreadable")
        if response.status_code != OK:
            raise classify(data.get("error"), response.status_code)
        access, refresh, expires = (
            data.get("access_token"),
            data.get("refresh_token"),
            data.get("expires_in"),
        )
        ident = data.get("id_token")
        if (
            not isinstance(access, str)
            or not access
            or data.get("token_type", "").lower() != "bearer"
            or not isinstance(expires, int | str)
            or not str(expires).isdigit()
            or (refresh is not None and not isinstance(refresh, str))
            or (ident is not None and not isinstance(ident, str))
        ):
            raise RedeemError("transient", "unreadable")
        return TokenSet(access, refresh or None, ident, int(expires), str(data.get("scope", "")))

    async def redeem_code(self, request: CodeRequest) -> TokenSet:
        return await self._post(
            request.tenant_id,
            {
                "grant_type": "authorization_code",
                "client_id": request.client_id,
                "client_assertion_type": ASSERTION_TYPE,
                "client_assertion": request.client_assertion,
                "code": request.code,
                "code_verifier": request.code_verifier,
                "redirect_uri": request.redirect_uri,
                "scope": request.scope,
            },
        )

    async def refresh(self, request: RefreshRequest) -> TokenSet:
        return await self._post(
            request.tenant_id,
            {
                "grant_type": "refresh_token",
                "client_id": request.client_id,
                "client_assertion_type": ASSERTION_TYPE,
                "client_assertion": request.client_assertion,
                "refresh_token": request.refresh_token,
                "scope": request.scope,
            },
        )

    async def signing_key(self, tenant_id: str, kid: str) -> Any:
        if tenant_id not in self._keys:
            url = self._url(tenant_id, "discovery/v2.0/keys")
            self._keys[tenant_id] = Jwks(url, self.http)
        try:
            return await self._keys[tenant_id].key(kid)
        except (jwt.PyJWTError, ValueError):
            return None
