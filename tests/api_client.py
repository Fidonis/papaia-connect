"""An application over the in-process store, with callers as the token check names them."""

from __future__ import annotations

import asyncio
import itertools
from pathlib import Path
from typing import Any

import httpx
from catalogs import four_eyes
from memory_store import MemoryStore, ephemeral_signer

from papaia_connect.api import Caller, create_app
from papaia_connect.crypto import MasterKeys
from papaia_connect.registry import Registry

_NONCES = itertools.count(1)


def fresh_nonce() -> str:
    """A client nonce that no earlier call of the test run has named: the registry takes
    each nonce once."""
    return f"n-{next(_NONCES)}"


CALLERS = {
    "t-dora": Caller.person("dora", {"staff"}, {"connect-admin"}, client="connect-web"),
    "t-anna": Caller.person("anna", {"staff"}, client="connect-web"),
    "t-ben": Caller.person("ben", {"staff"}, client="connect-web"),
    # services by their registered service account; the assistant only through its gate
    "t-flow": Caller.service("flow", client="flow-control", subject="f3a1c0de"),
    "t-gate-anna": Caller.delegated("assist", "anna", client="assist-gate"),
}
ROLES = tuple(name.removeprefix("t-") for name in CALLERS)
IMAP = {
    "protocol": "imap",
    "host": "mail.example.test",
    "port": 993,
    "max_class": "personal",
    "groups": ["staff"],
}


class Client:
    def __init__(self, tmp_path: Path, store: MemoryStore | None = None) -> None:
        self.store = store or MemoryStore()
        self.registry = Registry(
            self.store,
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=ephemeral_signer(),
            services=["assist", "flow"],
            four_eyes=four_eyes(tmp_path),
            service_accounts={"flow-control": "flow"},
        )
        self.app = create_app(self.registry, CALLERS.get)

    def call(self, method: str, url: str, who: str | None, **kw: Any) -> httpx.Response:
        headers = {"Authorization": f"Bearer t-{who}"} if who else {}
        headers |= kw.pop("headers", {})

        async def go() -> httpx.Response:
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://r") as c:
                return await c.request(method, url, headers=headers, **kw)

        return asyncio.run(go())

    def target(self) -> str:
        r = self.call("POST", "/api/v1/targets", "dora", json=IMAP)
        assert r.status_code == 201, r.text
        return str(r.json()["id"])

    def account(self, target: str, secret: str, who: str = "anna") -> str:
        body = {"target": target, "label": "Post", "username": who, "secret": {"password": secret}}
        r = self.call("POST", "/api/v1/me/accounts", who, json=body)
        assert r.status_code == 201, r.text
        return str(r.json()["id"])

    def rows(self) -> list[dict[str, Any]]:
        """The audit rows in the outbox of the store, oldest first."""
        return list(self.store.audit_rows)
