"""A replica of the sign-in service of Microsoft for the tests: token endpoint, key set and the
codes a browser would receive. It keeps what it was asked, so a test can check what left the
registry, and it can fail on demand."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import time
from typing import Any
from urllib.parse import parse_qs

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from jwt.algorithms import RSAAlgorithm

AUTHORITY = "https://signin.test"


def challenge_of(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


class Replica:
    def __init__(self, tenant: str, client_id: str, *, revoke_old: bool = False) -> None:
        self.tenant, self.client_id, self.revoke_old = tenant, client_id, revoke_old
        self.key = rsa.generate_private_key(65537, 2048)
        self.codes: dict[str, dict[str, Any]] = {}
        self.spent: set[str] = set()
        self.refresh_tokens: dict[str, str] = {}  # token -> user oid (valid ones)
        self.counter = 0
        self.requests: list[dict[str, str]] = []
        self.failures: list[tuple[int, str]] = []
        self.gate: asyncio.Event | None = None  # a refresh waits here when set
        self.entered = 0
        self.revoked_users: set[str] = set()
        self.omit_refresh = False  # answer a refresh without a new refresh token
        self.refresh_pad = 0  # characters added to every refresh token issued from now on
        self.app = self._app()

    def _next(self, prefix: str) -> str:
        self.counter += 1
        return (
            f"{prefix}-{self.counter}-{hashlib.sha256(str(self.counter).encode()).hexdigest()[:16]}"
        )

    def id_token(self, oid: str, nonce: str, *, tid: str | None = None, **extra: Any) -> str:
        tenant = tid or self.tenant
        now = int(time.time())
        claims = {
            "iss": f"https://login.microsoftonline.com/{tenant}/v2.0",
            "aud": self.client_id,
            "sub": f"pair-{oid}",
            "oid": oid,
            "tid": tenant,
            "nonce": nonce,
            "iat": now,
            "nbf": now,
            "exp": now + 3600,
            "name": "Anna Test",
            "preferred_username": "anna@example.test",
        } | extra
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "k1"})

    def authorize(  # noqa: PLR0913
        self,
        *,
        oid: str,
        nonce: str,
        challenge: str,
        redirect_uri: str,
        scope: str = "openid profile offline_access User.Read",
        **claims: Any,
    ) -> str:
        """What the sign-in service does after the person signed in: it issues a code."""
        code = self._next("code")
        self.codes[code] = {
            "oid": oid,
            "nonce": nonce,
            "challenge": challenge,
            "redirect_uri": redirect_uri,
            "scope": scope,
            "claims": claims,
        }
        return code

    def issue(self, oid: str) -> str:
        token = self._next("rt") + "x" * self.refresh_pad
        self.refresh_tokens[token] = oid
        return token

    def jwks(self) -> dict[str, Any]:
        jwk = RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        return {"keys": [{**jwk, "kid": "k1", "use": "sig", "alg": "RS256"}]}

    def _app(self) -> FastAPI:
        app = FastAPI()

        @app.get("/{tenant}/discovery/v2.0/keys")
        async def keys(tenant: str) -> JSONResponse:
            return JSONResponse(self.jwks())

        @app.post("/{tenant}/oauth2/v2.0/token")
        async def token(tenant: str, request: Request) -> JSONResponse:
            form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
            self.requests.append({"tenant": tenant, **form})
            if self.failures:
                status, error = self.failures.pop(0)
                return JSONResponse(
                    {"error": error, "error_description": "AADSTS secret person"}, status
                )
            if tenant != self.tenant or form.get("client_id") != self.client_id:
                return JSONResponse({"error": "invalid_client"}, 401)
            assertion = form.get("client_assertion", "")
            try:
                claims = jwt.decode(assertion, options={"verify_signature": False})
            except jwt.PyJWTError:
                return JSONResponse({"error": "invalid_client"}, 401)
            aud = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
            if claims.get("iss") != self.client_id or claims.get("aud") != aud:
                return JSONResponse({"error": "invalid_client"}, 401)
            if form.get("grant_type") == "authorization_code":
                return self._code(form)
            if form.get("grant_type") == "refresh_token":
                return await self._refresh(form)
            return JSONResponse({"error": "unsupported_grant_type"}, 400)

        return app

    def _code(self, form: dict[str, str]) -> JSONResponse:
        code = form.get("code", "")
        issued = self.codes.pop(code, None)
        if issued is None:
            self.spent.add(code)
            return JSONResponse({"error": "invalid_grant"}, 400)
        if (
            form.get("redirect_uri") != issued["redirect_uri"]
            or challenge_of(form.get("code_verifier", "")) != issued["challenge"]
        ):
            return JSONResponse({"error": "invalid_grant"}, 400)
        return JSONResponse(
            {
                "token_type": "Bearer",
                "scope": issued["scope"],
                "expires_in": 3599,
                "access_token": self._next("at"),
                "refresh_token": self.issue(issued["oid"]),
                "id_token": self.id_token(issued["oid"], issued["nonce"], **issued["claims"]),
            }
        )

    async def _refresh(self, form: dict[str, str]) -> JSONResponse:
        self.entered += 1
        if self.gate is not None:
            await self.gate.wait()
        old = form.get("refresh_token", "")
        oid = self.refresh_tokens.get(old)
        if oid is None or oid in self.revoked_users:
            return JSONResponse({"error": "invalid_grant"}, 400)
        if self.revoke_old:
            del self.refresh_tokens[old]
        body = {
            "token_type": "Bearer",
            "scope": form.get("scope", ""),
            "expires_in": 3599,
            "access_token": self._next("at"),
        }
        if not self.omit_refresh:
            body["refresh_token"] = self.issue(oid)
        return JSONResponse(body)
