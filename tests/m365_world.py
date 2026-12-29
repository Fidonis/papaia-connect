"""The target m365 over the in-process store.

The add-on `m365-connect` brings its own names: its service account
`svc-m365-connect-graph` comes from the installation register of the core, as in an
installation, and the registry judges it with the same rule as for any installed add-on.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import httpx
import pytest
from api_client import fresh_nonce
from catalogs import four_eyes
from installed_names import register, row
from memory_keys import MemoryRsa
from memory_store import MemoryStore, ephemeral_signer
from papaia_kit.halt import HaltGuard

from papaia_connect.api import HOLD_CALLERS, Caller, create_app
from papaia_connect.crypto import MasterKeys
from papaia_connect.keyceremony import Ceremony
from papaia_connect.m365 import Quota, Signing
from papaia_connect.model import Person
from papaia_connect.registry import Registry
from papaia_connect.sealing import open_sealed, recipient_key
from papaia_connect.service_accounts import ServiceAccounts

SVC = "svc-m365-connect-graph"
OTHER = "svc-flow-events"  # a registered account of another module
TENANT = "00000000-0000-4000-8000-000000000001"
CLIENT = "11111111-2222-4333-8444-555555555555"
TOKEN_HOST = "login.microsoftonline.com"  # noqa: S105
M365 = {
    "protocol": "m365",
    "host": TOKEN_HOST,
    "port": 443,
    "max_class": "confidential",
    "groups": ["staff"],
}
SITE = (
    "example.sharepoint.com,2c712604-1370-44e7-a1f5-426573fda80a,"
    "2d2244c3-251a-49ea-93a8-39e1c3a060fe"
)
DRIVE = "b!-RIj2DuyvEyV1T4NlOaMHk8XkS_I8MdFlUCq1BlcjgmhRfAj3-Z8RY2VpuvV_tpd"
FOLDER = "01NKDM7HMOJTVYMDOSXFDK2QJDXCDI3WUK"
# The canonical text of version 1: what the registry stores and hands over, byte for byte.
RESOURCES = (
    '{"areas":[{"drive":"'
    + DRIVE
    + '","effects":["read","write"],"folder":"'
    + FOLDER
    + '","site":"'
    + SITE
    + '"}],"mailboxes":["team@example.test"],"version":1}'
)
# The text of accounts made before version 1.
LEGACY_RESOURCES = '{"mailboxes": ["team@example.test"]}'
ADMIN = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))


def callers() -> dict[str, Caller]:
    """A service caller takes its account from the register of the names it is given."""
    return {
        "t-dora": Caller.person("dora", {"staff"}, {"connect-admin"}, client="connect-web"),
        "t-anna": Caller.person("anna", {"staff"}, client="connect-web"),
        "t-bert": Caller.person("bert", {"staff"}, client="connect-web"),
        "t-m365-connect": Caller.service(
            "m365-connect", client=SVC, subject="a1b2c3d4", known_accounts=installed_names()
        ),
        "t-flow": Caller.service("flow", client=OTHER, subject="9b0e17aa"),
        "t-gate-anna": Caller.delegated("assist", "anna", client="assist-gate"),
    }


def installed_names() -> ServiceAccounts:
    """The names of the installed add-on `m365-connect`, as the core records them."""
    return ServiceAccounts(
        register(
            row(SVC, "m365-connect"),
            row("mcp-m365-connect", "m365-connect", kind="audience"),
        )
    )


class World:
    """A registry with an approved target m365, an application, a ceremony and the callers."""

    def __init__(  # noqa: PLR0913
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        *,
        quota: Quota | None = None,
        halt: HaltGuard | None = None,
        signing: bool = True,
        hold_callers: frozenset[str] | None = None,
        store: MemoryStore | None = None,
        rsa: MemoryRsa | None = None,
        **registry: Any,
    ) -> None:
        self.store = store or MemoryStore()
        self.rsa = rsa or MemoryRsa()
        self.signer = ephemeral_signer()
        self._nonce_of: dict[int, str] = {}
        self.signing = Signing(self.rsa, "openbao", quota, halt=halt) if signing else None
        self.registry = Registry(
            self.store,
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=self.signer,
            services=["assist", "flow", "m365-connect"],
            four_eyes=four_eyes(tmp_path),
            service_accounts={SVC: "m365-connect", OTHER: "flow"},
            known_accounts=installed_names(),
            person_token_services=frozenset({"m365-connect"}),
            signing=self.signing,
            **registry,
        )
        self.ceremony = Ceremony(self.store, self.rsa, "openbao", self.signer)
        self.app = create_app(
            self.registry, callers().get, hold_callers=hold_callers or HOLD_CALLERS
        )

    def call(self, method: str, url: str, who: str, **kw: Any) -> httpx.Response:
        async def go() -> httpx.Response:
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://r") as c:
                headers = {"Authorization": f"Bearer t-{who}", **kw.pop("headers", {})}
                return await c.request(method, url, headers=headers, **kw)

        return asyncio.run(go())

    def target(self, spec: dict[str, Any] = M365) -> str:
        r = self.call("POST", "/api/v1/targets", "dora", json=spec)
        assert r.status_code == 201, r.text
        return str(r.json()["id"])

    def application(
        self, target: str, *, tenant: str = TENANT, client: str = CLIENT, kind: str | None = None
    ) -> str:
        body = {"tenant_id": tenant, "client_id": client, "target": target}
        if kind is not None:
            body["kind"] = kind
        r = self.call("POST", "/api/v1/m365/applications", "dora", json=body)
        assert r.status_code == 201, r.text
        return str(r.json()["id"])

    def account(self, target: str, application: str, owner: str = SVC) -> str:
        body = {
            "service_account": owner,
            "target": target,
            "label": "Team mailboxes",
            "application": application,
            "resources": RESOURCES,
        }
        r = self.call("POST", "/api/v1/service-owned/accounts", "dora", json=body)
        assert r.status_code == 201, r.text
        return str(r.json()["id"])

    def key(self, application: str, *, activate: bool = True) -> int:
        """Make a key version through the ceremony; the first one is activated."""
        who: dict[str, Any] = {"operator": "ops-anna", "reason": "test", "confirm": True}
        step, _ = asyncio.run(self.ceremony.create_version(application, **who))
        if activate:
            asyncio.run(self.ceremony.activate(application, step.version, **who))
        return step.version

    def assertions(self) -> list[int]:
        """The key versions that signed an assertion (not a certificate), in order."""
        return [ref.version for ref, _, message in self.rsa.signed if message.startswith(b"eyJ")]

    def use_own(
        self, account: str, who: str = "m365-connect", nonce: str | None = None
    ) -> tuple[httpx.Response, Any]:
        """A call of the add-on; without a nonce of its own it names a new one, as a client
        does (the registry takes each nonce once)."""
        private, public = recipient_key()
        nonce = nonce or fresh_nonce()
        self._nonce_of[id(private)] = nonce
        body = {"account": account, "public_key": public, "client_nonce": nonce}
        return self.call("POST", "/api/v1/use/own", who, json=body), private

    def values(
        self, response: httpx.Response, private: Any, account: str, nonce: str | None = None
    ) -> dict[str, str]:
        """The sealed values of an answer, opened by the add-on's key of this call."""
        nonce = nonce or self._nonce_of[id(private)]
        data = response.json()
        opened = open_sealed(
            data["sealed"],
            private,
            reference=data["reference"],
            service="m365-connect",
            account=account,
            person=f"service:{SVC}",
            client_nonce=nonce,
        )
        return dict(opened["values"])

    def journal(self, kind: str | None = None) -> list[Any]:
        found = asyncio.run(self.store.journal())
        return [e for e in found if kind is None or e.kind == kind]

    def rows(self, operation: str) -> list[dict[str, Any]]:
        return [r for r in self.store.audit_rows if r.get("operation") == operation]
