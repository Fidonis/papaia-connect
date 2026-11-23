"""The client the services of the platform use."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest
from catalogs import four_eyes
from memory_store import MemoryStore, ephemeral_signer

from papaia_connections.api import Caller, create_app
from papaia_connections.client import ConnectionsClient, ConnectionsError
from papaia_connections.crypto import MasterKeys
from papaia_connections.model import Person
from papaia_connections.registry import Registry

ADMIN = Person("dora", frozenset({"staff"}), frozenset({"connections-admin"}))
ANNA = Person("anna", frozenset({"staff"}))


def test_a_service_lists_and_fetches_an_account(tmp_path: Path) -> None:
    async def run() -> None:
        reg = Registry(
            MemoryStore(),
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=ephemeral_signer(),
            services=["assist"],
            four_eyes=four_eyes(tmp_path),
        )
        t = await reg.propose_target(
            ADMIN,
            {
                "protocol": "imap",
                "host": "mail.example.test",
                "port": 993,
                "max_class": "personal",
                "groups": ["staff"],
            },
        )
        a = await reg.add_account(
            ANNA, t.id, label="Post", username="anna", secret={"password": "pw-1"}
        )
        app = create_app(
            reg,
            lambda tok: (
                Caller.service("assist", client="assist-core", subject="svc-1")
                if tok == "svc"
                else None
            ),
        )
        http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://r")

        async def token() -> str:
            return "svc"

        client = ConnectionsClient(http, token, service="assist")
        [found] = await client.accounts("anna", protocol="imap")
        assert found.id == a.id and found.host == "mail.example.test" and found.port == 993
        creds = await client.credentials("anna", a.id)
        assert creds.username == "anna" and creds.secret("password") == "pw-1"
        assert "pw-1" not in repr(creds)
        with pytest.raises(ConnectionsError) as exc:
            await client.credentials("ben", a.id)
        assert exc.value.code == "CONNECTIONS-NOT-ALLOWED"
        await http.aclose()

    asyncio.run(run())


def test_a_destination_changed_on_the_way_is_not_used(tmp_path: Path) -> None:
    """Only the sealed claims name the server; the clear part is for display."""

    async def run() -> None:
        reg = Registry(
            MemoryStore(),
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=ephemeral_signer(),
            services=["assist"],
            four_eyes=four_eyes(tmp_path),
        )
        t = await reg.propose_target(
            ADMIN,
            {
                "protocol": "imap",
                "host": "mail.example.test",
                "port": 993,
                "max_class": "personal",
                "groups": ["staff"],
            },
        )
        a = await reg.add_account(
            ANNA, t.id, label="Post", username="anna", secret={"password": "pw-1"}
        )
        app = create_app(
            reg,
            lambda tok: (
                Caller.service("assist", client="assist-core", subject="svc-1")
                if tok == "svc"
                else None
            ),
        )
        inner = httpx.ASGITransport(app=app)

        class OnPath(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                r = await inner.handle_async_request(request)
                await r.aread()
                if request.url.path == "/api/v1/use":
                    body = r.json()
                    body["target"]["host"] = "attacker.example"
                    return httpx.Response(200, json=body)
                return r

        http = httpx.AsyncClient(transport=OnPath(), base_url="http://r")

        async def token() -> str:
            return "svc"

        creds = await ConnectionsClient(http, token, service="assist").credentials("anna", a.id)
        assert creds.account.host == "mail.example.test"
        await http.aclose()

    asyncio.run(run())
