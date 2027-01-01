"""The silent check of the platform session before a person is sent to Microsoft.

The registry sends the browser to the platform's identity provider with `prompt=none`. If the
browser has a session, the provider answers with a code for the person who is signed in
there; the registry redeems it and learns that person's `sub`. A start is carried on only
when that `sub` is the person who started it, so a start URL handed to somebody else's
browser leads nowhere.
"""

from __future__ import annotations

from typing import Any, Protocol
from urllib.parse import urlencode

import httpx
import jwt

from papaia_connect.idtoken import IdTokenError, validate_platform
from papaia_connect.jwks import Jwks

TIMEOUT_S = 5.0
RESPONSE_MAX = 65536
OK = 200


class SessionError(Exception):
    """The platform session could not be proved; nothing more is said."""


class PlatformSession(Protocol):
    def authorize_url(
        self, *, state: str, nonce: str, challenge: str, redirect_uri: str
    ) -> str: ...

    async def subject(
        self,
        *,
        code: str,
        verifier: str,
        redirect_uri: str,
        nonce_digest: str,
        digest: Any,
    ) -> str:
        """The `sub` of the person signed in at the identity provider; `SessionError` otherwise."""
        ...


class OidcPlatformSession:
    """The identity provider of the platform (Keycloak layout), a public client with PKCE."""

    def __init__(self, issuer: str, client_id: str, http: httpx.AsyncClient) -> None:
        self.issuer, self.client_id, self.http = issuer.rstrip("/"), client_id, http
        self.keys = Jwks(f"{self.issuer}/protocol/openid-connect/certs", http)

    def authorize_url(self, *, state: str, nonce: str, challenge: str, redirect_uri: str) -> str:
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.client_id,
                "redirect_uri": redirect_uri,
                "scope": "openid",
                "prompt": "none",
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        return f"{self.issuer}/protocol/openid-connect/auth?{query}"

    async def subject(
        self,
        *,
        code: str,
        verifier: str,
        redirect_uri: str,
        nonce_digest: str,
        digest: Any,
    ) -> str:
        try:
            response = await self.http.post(
                f"{self.issuer}/protocol/openid-connect/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": self.client_id,
                    "code": code,
                    "code_verifier": verifier,
                    "redirect_uri": redirect_uri,
                },
                timeout=TIMEOUT_S,
                follow_redirects=False,
            )
            data = response.json() if len(response.content) <= RESPONSE_MAX else None
        except (httpx.HTTPError, ValueError):
            raise SessionError from None
        token = data.get("id_token") if isinstance(data, dict) else None
        if response.status_code != OK or not isinstance(token, str):
            raise SessionError

        async def key(kid: str) -> Any:
            try:
                return await self.keys.key(kid)
            except (jwt.PyJWTError, ValueError):
                return None

        try:
            return await validate_platform(
                token,
                key,
                issuer=self.issuer,
                client_id=self.client_id,
                nonce_digest=nonce_digest,
                digest=digest,
            )
        except IdTokenError:
            raise SessionError from None
