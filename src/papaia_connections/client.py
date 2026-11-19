"""Client for the services of the platform.

A service lists the accounts a person lets it use and fetches credentials for
one call. The credentials arrive sealed to a key made for that call and are
opened here; they are kept only as long as the caller holds the object.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from papaia_connections.sealing import SealingError, new_nonce, open_sealed, recipient_key

Token = Callable[[], Awaitable[str]]


class ConnectionsError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class AccountInfo:
    id: str
    label: str
    username: str
    owner: str
    protocol: str
    host: str
    port: int
    tls: bool
    max_class: str
    path: str = ""

    @classmethod
    def of(cls, body: dict[str, Any]) -> AccountInfo:
        t = body["target"]
        return cls(
            body["id"],
            body["label"],
            body["username"],
            body["owner"],
            t["protocol"],
            t["host"],
            int(t["port"]),
            bool(t["tls"]),
            t["max_class"],
            str(body.get("path", "")),
        )


@dataclass(frozen=True)
class Credentials:
    account: AccountInfo
    username: str
    _values: dict[str, str] = field(repr=False)

    def secret(self, name: str) -> str:
        return self._values[name]


class ConnectionsClient:
    def __init__(self, http: httpx.AsyncClient, token: Token, *, service: str) -> None:
        self.http, self.token, self.service = http, token, service

    async def _call(self, method: str, url: str, **kw: Any) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {await self.token()}"}
        try:
            r = await self.http.request(method, url, headers=headers, **kw)
        except httpx.HTTPError:
            raise ConnectionsError("CONNECTIONS-UNREACHABLE") from None
        if r.status_code != 200:  # noqa: PLR2004
            try:
                code = str(r.json().get("code", "CONNECTIONS-ERROR"))
            except ValueError:
                code = "CONNECTIONS-ERROR"
            raise ConnectionsError(code)
        body = r.json()
        if not isinstance(body, dict):
            raise ConnectionsError("CONNECTIONS-ERROR")
        return body

    async def accounts(self, person: str, *, protocol: str | None = None) -> list[AccountInfo]:
        body: dict[str, str] = {"person": person}
        if protocol:
            body["protocol"] = protocol
        found = await self._call("POST", "/api/v1/use/accounts", json=body)
        return [AccountInfo.of(a) for a in found["accounts"]]

    async def credentials(self, person: str, account: str) -> Credentials:
        private, public = recipient_key()
        nonce = new_nonce()
        body = await self._call(
            "POST",
            "/api/v1/use",
            json={
                "person": person,
                "account": account,
                "public_key": public,
                "client_nonce": nonce,
            },
        )
        try:
            claims = open_sealed(
                body["sealed"],
                private,
                reference=str(body["reference"]),
                service=self.service,
                account=account,
                person=person,
                client_nonce=nonce,
            )
        except (SealingError, KeyError):
            raise ConnectionsError("CONNECTIONS-SEALING") from None
        # The destination comes from the sealed claims only.
        info = AccountInfo.of({**body, "target": {**body["target"], **claims["target"]}})
        values = {str(k): str(v) for k, v in claims["values"].items()}
        return Credentials(info, values.get("username", ""), values)
