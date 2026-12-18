"""Client for the services of the platform.

A service lists the accounts a person lets it use and fetches credentials for
one call. The credentials arrive sealed to a key made for that call and are
opened here, so no service carries code of its own for the hand-over.

The values are for the connection to the destination and nothing else:

    async with client.use(person, account, correlation_id=run) as credentials:
        await connect(credentials.account.host, credentials.secret("password"))

A service that owns company accounts itself (a document ingester reading its
sources) fetches them with its own token and no person:

    client = ConnectClient(http, token, service="rag", service_account="svc-rag-ingest")
    async with client.use_own(account, correlation_id=run) as credentials:
        await sync(credentials.account.host, credentials.username, credentials.secret("password"))

Inside the block `secret()` gives a value; when the block ends the object
holds none. It shows no value when printed, is not copied and not serialised,
so it reaches no log, no queue and no state of a run by accident. The
correlation id of the run or turn goes with every call and ends up in the
registry's audit row of the use.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, NoReturn

import httpx
from papaia_kit.correlation import correlation_headers

from papaia_connect.model import CONSENT_MISSING, SERVICE_OWNER
from papaia_connect.sealing import SealingError, new_nonce, open_sealed, recipient_key

Token = Callable[[], Awaitable[str]]


class ConnectError(Exception):
    """A call the registry refused or that failed; only its code, never a value."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code

    @property
    def consent_missing(self) -> bool:
        """The person lets the service use the account, but not without them:
        the mandate ended or ran out. One that ran out runs again once the
        person works with the service themselves; one the person ended only
        once they remove the service and choose it for the account anew."""
        return self.code == CONSENT_MISSING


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
    kind: str = ""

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
            str(t.get("kind", "")),
        )


class Credentials:
    """The opened credentials of one account for one call.

    Printing it names the account only. It cannot be copied or serialised, and
    after `close()` it holds no value.
    """

    __slots__ = ("_values", "account", "username")

    def __init__(self, account: AccountInfo, username: str, values: dict[str, str]) -> None:
        self.account, self.username = account, username
        self._values: dict[str, str] | None = dict(values)

    def secret(self, name: str) -> str:
        if self._values is None:
            raise ConnectError("CONNECT-CLOSED")
        return self._values[name]

    def close(self) -> None:
        """Drop the values; the object stays as the name of the account."""
        if self._values is not None:
            self._values.clear()
        self._values = None

    def __repr__(self) -> str:
        return f"Credentials(account={self.account.id!r})"

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("credentials are not copied or serialised")


class ConnectClient:
    def __init__(
        self,
        http: httpx.AsyncClient,
        token: Token,
        *,
        service: str,
        service_account: str | None = None,
    ) -> None:
        self.http, self.token, self.service = http, token, service
        # The service account the token is issued to; needed for own accounts only.
        self.service_account = service_account

    async def _call(
        self, method: str, url: str, correlation_id: str | None, **kw: Any
    ) -> dict[str, Any]:
        # An id that does not hold is refused here, before anything is sent.
        headers = correlation_headers(correlation_id) if correlation_id is not None else {}
        headers["Authorization"] = f"Bearer {await self.token()}"
        try:
            r = await self.http.request(method, url, headers=headers, **kw)
        except httpx.HTTPError:
            raise ConnectError("CONNECT-UNREACHABLE") from None
        if r.status_code != 200:  # noqa: PLR2004
            try:
                code = str(r.json().get("code", "CONNECT-ERROR"))
            except ValueError:
                code = "CONNECT-ERROR"
            raise ConnectError(code)
        body = r.json()
        if not isinstance(body, dict):
            raise ConnectError("CONNECT-ERROR")
        return body

    async def accounts(
        self, person: str, *, protocol: str | None = None, correlation_id: str | None = None
    ) -> list[AccountInfo]:
        body: dict[str, str] = {"person": person}
        if protocol:
            body["protocol"] = protocol
        found = await self._call("POST", "/api/v1/use/accounts", correlation_id, json=body)
        return [AccountInfo.of(a) for a in found["accounts"]]

    @asynccontextmanager
    async def use(
        self, person: str, account: str, *, correlation_id: str | None = None
    ) -> AsyncIterator[Credentials]:
        """The credentials for the time of one connection; afterwards they are gone."""
        credentials = await self.credentials(person, account, correlation_id=correlation_id)
        try:
            yield credentials
        finally:
            credentials.close()

    async def credentials(
        self, person: str, account: str, *, correlation_id: str | None = None
    ) -> Credentials:
        """The credentials of one call; the caller closes them. Prefer `use`."""
        return await self._hand_over(
            "/api/v1/use", person, account, {"person": person}, correlation_id
        )

    async def own_accounts(
        self, *, protocol: str | None = None, correlation_id: str | None = None
    ) -> list[AccountInfo]:
        """The accounts the service account of this client owns."""
        body: dict[str, str] = {"protocol": protocol} if protocol else {}
        found = await self._call("POST", "/api/v1/use/own/accounts", correlation_id, json=body)
        return [AccountInfo.of(a) for a in found["accounts"]]

    @asynccontextmanager
    async def use_own(
        self, account: str, *, correlation_id: str | None = None
    ) -> AsyncIterator[Credentials]:
        """The credentials of an own account for the time of one connection."""
        credentials = await self.own_credentials(account, correlation_id=correlation_id)
        try:
            yield credentials
        finally:
            credentials.close()

    async def own_credentials(
        self, account: str, *, correlation_id: str | None = None
    ) -> Credentials:
        """The credentials of an own account for one call; the caller closes them."""
        if not self.service_account:
            raise ValueError("own accounts need the service account of the client")
        owner = f"{SERVICE_OWNER}{self.service_account}"
        return await self._hand_over("/api/v1/use/own", owner, account, {}, correlation_id)

    async def _hand_over(
        self,
        url: str,
        person: str,
        account: str,
        fields: dict[str, str],
        correlation_id: str | None,
    ) -> Credentials:
        """Ask for the credentials sealed to a key of this call and open them.

        `person` is the one the sealed claims must name: the person the
        service acts for, or `service:<service account>` for an own account.
        """
        private, public = recipient_key()
        nonce = new_nonce()
        body = await self._call(
            "POST",
            url,
            correlation_id,
            json={**fields, "account": account, "public_key": public, "client_nonce": nonce},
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
            raise ConnectError("CONNECT-SEALING") from None
        # The destination comes from the sealed claims only.
        info = AccountInfo.of({**body, "target": {**body["target"], **claims["target"]}})
        values = {str(k): str(v) for k, v in claims["values"].items()}
        return Credentials(info, values.get("username", ""), values)
