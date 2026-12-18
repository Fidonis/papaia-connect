"""Document sources: file protocols and company accounts owned by a service account."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from catalogs import four_eyes
from jsonschema import Draft202012Validator
from memory_store import MemoryStore, ephemeral_signer

from papaia_connect.api import Caller, create_app
from papaia_connect.client import ConnectClient, ConnectError
from papaia_connect.crypto import MasterKeys
from papaia_connect.main import export_exit
from papaia_connect.model import PROTOCOLS, Person, RegistryError
from papaia_connect.registry import Registry
from papaia_connect.sealing import SealingError, open_sealed, recipient_key

ROOT = Path(__file__).resolve().parents[1]
MARK = "mark-src-4c1d9e"
INGEST = "svc-flow-events"  # a registered service account of the module papaia-flow
OWNER = f"service:{INGEST}"
CALLERS = {
    "t-dora": Caller.person("dora", {"staff"}, {"connect-admin"}, client="connect-web"),
    "t-anna": Caller.person("anna", {"staff"}, client="connect-web"),
    "t-ingest": Caller.service("flow", client=INGEST, subject="9b0e17aa"),
    # the same service with another service account, and another service
    "t-flow": Caller.service("flow", client="flow-control", subject="f3a1c0de"),
    "t-notify": Caller.service("assist", client="svc-assist-notify", subject="5d2e8b01"),
    "t-gate-anna": Caller.delegated("assist", "anna", client="assist-gate"),
}
NEXTCLOUD = {
    "protocol": "webdav",
    "kind": "nextcloud",
    "host": "cloud.example.test",
    "port": 443,
    "max_class": "confidential",
    "groups": ["staff"],
}
ADMIN = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))


class Client:
    def __init__(self, tmp_path: Path) -> None:
        self.store = MemoryStore()
        self.registry = Registry(
            self.store,
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=ephemeral_signer(),
            services=["assist", "flow"],
            four_eyes=four_eyes(tmp_path),
            service_accounts={
                INGEST: "flow",
                "flow-control": "flow",
                "svc-assist-notify": "assist",
                # not of the module of its service: never an owner
                "svc-studio-notify": "flow",
            },
        )
        self.app = create_app(self.registry, CALLERS.get)

    def call(self, method: str, url: str, who: str, **kw: Any) -> httpx.Response:
        async def go() -> httpx.Response:
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://r") as c:
                return await c.request(
                    method, url, headers={"Authorization": f"Bearer t-{who}"}, **kw
                )

        return asyncio.run(go())

    def target(self, spec: dict[str, Any] = NEXTCLOUD) -> str:
        r = self.call("POST", "/api/v1/targets", "dora", json=spec)
        assert r.status_code == 201, r.text
        return str(r.json()["id"])

    def source(self, target: str, owner: str = INGEST, secret: str = MARK) -> str:
        body = {
            "service_account": owner,
            "target": target,
            "label": "Documents",
            "username": "ingest",
            "path": "/remote.php/dav/files/ingest/Documents",
            "secret": {"password": secret},
        }
        r = self.call("POST", "/api/v1/service-owned/accounts", "dora", json=body)
        assert r.status_code == 201, r.text
        return str(r.json()["id"])

    def use_own(self, who: str, account: str, nonce: str = "n-1") -> tuple[httpx.Response, Any]:
        private, public = recipient_key()
        body = {"account": account, "public_key": public, "client_nonce": nonce}
        return self.call("POST", "/api/v1/use/own", who, json=body), private

    def rows(self, operation: str) -> list[dict[str, Any]]:
        return [r for r in self.store.audit_rows if r.get("operation") == operation]


def test_the_file_protocols_are_known() -> None:
    assert {"webdav", "smb", "s3", "sftp"} <= set(PROTOCOLS)


@pytest.mark.parametrize("kind", ["nextcloud", "owncloud", "sharepoint"])
def test_a_webdav_target_names_its_server_kind(tmp_path: Path, kind: str) -> None:
    c = Client(tmp_path)
    r = c.call("POST", "/api/v1/targets", "dora", json={**NEXTCLOUD, "kind": kind})
    assert r.status_code == 201 and r.json()["kind"] == kind


@pytest.mark.parametrize(
    "spec",
    [
        {**NEXTCLOUD, "kind": ""},
        {key: value for key, value in NEXTCLOUD.items() if key != "kind"},
        {**NEXTCLOUD, "kind": "gdrive"},
        {**NEXTCLOUD, "protocol": "sftp", "port": 22},
        {**NEXTCLOUD, "protocol": "imap", "port": 993},
    ],
)
def test_a_server_kind_only_with_webdav_and_one_of_the_known(
    tmp_path: Path, spec: dict[str, Any]
) -> None:
    c = Client(tmp_path)
    r = c.call("POST", "/api/v1/targets", "dora", json=spec)
    assert r.status_code == 422 and r.json()["code"] == "CONNECT-INVALID"


@pytest.mark.parametrize(
    ("protocol", "port", "secret"),
    [
        ("smb", 445, {"password": "p"}),
        ("s3", 443, {"secret_access_key": "k"}),
        ("sftp", 22, {"private_key": "-----BEGIN OPENSSH PRIVATE KEY-----", "passphrase": "p"}),
    ],
)
def test_smb_s3_and_sftp_take_their_credentials(
    tmp_path: Path, protocol: str, port: int, secret: dict[str, str]
) -> None:
    c = Client(tmp_path)
    spec = {key: value for key, value in NEXTCLOUD.items() if key != "kind"}
    target = c.target({**spec, "protocol": protocol, "port": port})
    body = {
        "service_account": INGEST,
        "target": target,
        "label": protocol,
        "username": "ingest",
        "path": "/share/documents",
        "secret": secret,
    }
    r = c.call("POST", "/api/v1/service-owned/accounts", "dora", json=body)
    assert r.status_code == 201, r.text
    r, private = c.use_own("ingest", r.json()["id"])
    assert r.status_code == 200 and r.json()["target"]["protocol"] == protocol
    claims = open_sealed(
        r.json()["sealed"],
        private,
        reference=r.json()["reference"],
        service="flow",
        account=r.json()["id"],
        person=OWNER,
        client_nonce="n-1",
    )
    assert claims["values"] == {**secret, "username": "ingest"}
    assert claims["target"]["path"] == "/share/documents"


def test_a_webdav_company_account_is_read_by_its_service_account_only(tmp_path: Path) -> None:
    c = Client(tmp_path)
    account = c.source(c.target())

    r, private = c.use_own("ingest", account)
    assert r.status_code == 200, r.text
    assert r.json()["owner"] == OWNER and MARK not in r.text
    claims = open_sealed(
        r.json()["sealed"],
        private,
        reference=r.json()["reference"],
        service="flow",
        account=account,
        person=OWNER,
        client_nonce="n-1",
    )
    assert claims["values"]["password"] == MARK
    assert claims["target"]["kind"] == "nextcloud"
    assert claims["target"]["host"] == "cloud.example.test"

    # Another service account of the same service, another service: not allowed.
    for who in ("flow", "notify"):
        r, _ = c.use_own(who, account)
        assert (r.status_code, r.json()["code"]) == (403, "CONNECT-NOT-ALLOWED"), who
    # A person, an administrator and a gate acting as a person: no service token.
    for who in ("anna", "dora", "gate-anna"):
        r, _ = c.use_own(who, account)
        assert (r.status_code, r.json()["code"]) == (403, "CONNECT-FORBIDDEN"), who
    # The way for persons' accounts does not reach it either, whoever is named.
    _, public = recipient_key()
    for person in ("anna", "dora", INGEST, OWNER):
        body = {"person": person, "account": account, "public_key": public, "client_nonce": "n"}
        r = c.call("POST", "/api/v1/use", "ingest", json=body)
        assert r.json()["code"] == "CONNECT-NOT-ALLOWED", person
    r = c.call("POST", "/api/v1/use", "gate-anna", json={**body, "person": "anna"})
    assert r.json()["code"] == "CONNECT-NOT-ALLOWED"


def test_a_sealed_own_account_opens_only_for_its_owner(tmp_path: Path) -> None:
    c = Client(tmp_path)
    account = c.source(c.target())
    r, private = c.use_own("ingest", account)
    with pytest.raises(SealingError):
        open_sealed(
            r.json()["sealed"],
            private,
            reference=r.json()["reference"],
            service="flow",
            account=account,
            person="service:flow-control",
            client_nonce="n-1",
        )


def test_only_the_owner_lists_it_and_no_person_sees_it_as_hers(tmp_path: Path) -> None:
    c = Client(tmp_path)
    target = c.target()
    account = c.source(target)
    other = c.source(target, owner="flow-control")

    r = c.call("POST", "/api/v1/use/own/accounts", "ingest", json={})
    assert [a["id"] for a in r.json()["accounts"]] == [account]
    r = c.call("POST", "/api/v1/use/own/accounts", "ingest", json={"protocol": "webdav"})
    assert [a["target"]["kind"] for a in r.json()["accounts"]] == ["nextcloud"]
    r = c.call("POST", "/api/v1/use/own/accounts", "ingest", json={"protocol": "smb"})
    assert r.json()["accounts"] == []
    r = c.call("POST", "/api/v1/use/own/accounts", "flow", json={})
    assert [a["id"] for a in r.json()["accounts"]] == [other]
    assert c.call("POST", "/api/v1/use/own/accounts", "notify", json={}).json()["accounts"] == []
    for who in ("anna", "dora", "gate-anna"):
        r = c.call("POST", "/api/v1/use/own/accounts", who, json={})
        assert r.json()["code"] == "CONNECT-FORBIDDEN", who
    for who in ("anna", "dora"):
        assert c.call("GET", "/api/v1/me/accounts", who).json()["accounts"] == []
    r = c.call("POST", "/api/v1/use/accounts", "ingest", json={"person": "anna"})
    assert r.json()["accounts"] == []


def test_only_an_administrator_manages_them_and_never_sees_a_credential(tmp_path: Path) -> None:
    c = Client(tmp_path)
    target = c.target()
    body = {
        "service_account": INGEST,
        "target": target,
        "label": "Documents",
        "username": "ingest",
        "secret": {"password": MARK},
    }
    for who in ("anna", "ingest", "gate-anna"):
        r = c.call("POST", "/api/v1/service-owned/accounts", who, json=body)
        assert r.json()["code"] == "CONNECT-FORBIDDEN", who
    account = c.source(target)

    r = c.call("GET", "/api/v1/service-owned/accounts", "dora")
    assert r.status_code == 200 and MARK not in r.text
    assert [(a["id"], a["owner"]) for a in r.json()["accounts"]] == [(account, OWNER)]
    assert r.json()["service_accounts"] == ["flow-control", "svc-assist-notify", INGEST]
    for who in ("anna", "ingest"):
        r = c.call("GET", "/api/v1/service-owned/accounts", who)
        assert r.json()["code"] == "CONNECT-FORBIDDEN", who

    # A person cannot delete it as one of hers; an administrator can.
    assert c.call("DELETE", f"/api/v1/me/accounts/{account}", "dora").status_code == 404
    r = c.call("DELETE", f"/api/v1/service-owned/accounts/{account}", "anna")
    assert r.json()["code"] == "CONNECT-FORBIDDEN"
    r = c.call("DELETE", f"/api/v1/service-owned/accounts/{account}", "dora")
    assert r.status_code == 204
    r, _ = c.use_own("ingest", account)
    assert r.json()["code"] == "CONNECT-NOT-ALLOWED"
    assert c.store._envelopes == {}


@pytest.mark.parametrize("owner", ["svc-studio-notify", "svc-unknown-x", "anna", ""])
def test_the_owner_is_a_service_account_of_its_own_service(tmp_path: Path, owner: str) -> None:
    c = Client(tmp_path)
    body = {
        "service_account": owner,
        "target": c.target(),
        "label": "Documents",
        "username": "ingest",
        "secret": {"password": "p"},
    }
    r = c.call("POST", "/api/v1/service-owned/accounts", "dora", json=body)
    assert (r.status_code, r.json()["code"]) == (422, "CONNECT-INVALID")


def test_no_account_of_a_service_on_a_target_that_is_not_approved(tmp_path: Path) -> None:
    c = Client(tmp_path)
    target = c.target()
    account = c.source(target)
    assert c.call("POST", f"/api/v1/targets/{target}/withdraw", "dora").status_code == 200
    r, _ = c.use_own("ingest", account)
    assert r.json()["code"] == "CONNECT-TARGET-NOT-APPROVED"
    assert c.call("POST", "/api/v1/use/own/accounts", "ingest", json={}).json()["accounts"] == []
    with pytest.raises(RegistryError, match="CONNECT-TARGET-NOT-APPROVED"):
        asyncio.run(
            c.registry.add_service_account(
                ADMIN,
                target,
                service_account=INGEST,
                label="Documents",
                username="ingest",
                secret={"password": "p"},
            )
        )


def test_every_read_is_journalled_and_audited(tmp_path: Path) -> None:
    c = Client(tmp_path)
    account = c.source(c.target())
    [added] = [e for e in c.store._journal if e.kind == "account.added"]
    assert added.actor == "dora" and added.facts["owner"] == OWNER

    assert c.use_own("ingest", account, nonce="n-1")[0].status_code == 200
    assert c.use_own("flow", account, nonce="n-2")[0].status_code == 403
    assert c.use_own("anna", account, nonce="n-3")[0].status_code == 403

    [used] = [e for e in c.store._journal if e.kind == "account.used"]
    assert used.actor == INGEST
    assert used.facts == {"account": account, "service": "flow", "owner": OWNER, "by": "owner"}
    rows = c.rows("use_own_account")
    assert [(r["result"], r.get("error_code"), r["service_account"]) for r in rows] == [
        ("allowed", None, INGEST),
        ("denied", "CONNECT-NOT-ALLOWED", "flow-control"),
        ("denied", "CONNECT-FORBIDDEN", None),
    ]
    assert all(r["object_ref"] == {"type": "account", "id": account} for r in rows[:2])
    assert [r["result"] for r in c.rows("list_own_accounts")] == []
    c.call("POST", "/api/v1/use/own/accounts", "ingest", json={})
    assert [r["result"] for r in c.rows("list_own_accounts")] == ["allowed"]
    assert [r["result"] for r in c.rows("add_service_owned_account")] == ["allowed"]


def test_a_held_service_gets_nothing(tmp_path: Path) -> None:
    c = Client(tmp_path)
    account = c.source(c.target())
    asyncio.run(c.store.put_hold("flow", "held by hand"))
    r, _ = c.use_own("ingest", account)
    assert (r.status_code, r.json()["code"]) == (429, "CONNECT-SERVICE-HELD")
    assert [r["error_code"] for r in c.rows("use_own_account")] == ["CONNECT-SERVICE-HELD"]


def test_a_key_change_keeps_the_account_of_a_service_usable(tmp_path: Path) -> None:
    c = Client(tmp_path)
    account = c.source(c.target())
    old = c.store._envelopes[account]
    count, retired = asyncio.run(c.registry.rotate_keys())
    assert (count, retired) == (1, ["k1"])
    assert c.store._envelopes[account].ciphertext != old.ciphertext
    r, private = c.use_own("ingest", account)
    claims = open_sealed(
        r.json()["sealed"],
        private,
        reference=r.json()["reference"],
        service="flow",
        account=account,
        person=OWNER,
        client_nonce="n-1",
    )
    assert claims["values"]["password"] == MARK


def test_the_exit_export_holds_them_without_credentials(tmp_path: Path) -> None:
    c = Client(tmp_path)
    account = c.source(c.target())
    exported = asyncio.run(export_exit(c.store))
    schema = (ROOT / "schemas" / "connect-export-1.json").read_text(encoding="utf-8")
    Draft202012Validator(json.loads(schema)).validate(exported)
    [row] = exported["accounts"]
    assert (row["id"], row["owner"]) == (account, OWNER)
    assert exported["targets"][0]["kind"] == "nextcloud"
    assert MARK not in str(exported)


def test_the_client_fetches_an_own_account(tmp_path: Path) -> None:
    c = Client(tmp_path)
    account = c.source(c.target())

    async def run() -> None:
        http = httpx.AsyncClient(transport=httpx.ASGITransport(app=c.app), base_url="http://r")

        async def token() -> str:
            return "t-ingest"

        client = ConnectClient(http, token, service="flow", service_account=INGEST)
        [found] = await client.own_accounts(protocol="webdav")
        assert (found.id, found.kind, found.owner) == (account, "nextcloud", OWNER)
        async with client.use_own(account) as credentials:
            assert credentials.secret("password") == MARK
            assert credentials.username == "ingest"
            assert credentials.account.path == "/remote.php/dav/files/ingest/Documents"
        with pytest.raises(ConnectError, match="CONNECT-CLOSED"):
            credentials.secret("password")

        # A client that names another service account opens nothing.
        wrong = ConnectClient(http, token, service="flow", service_account="flow-control")
        with pytest.raises(ConnectError, match="CONNECT-SEALING"):
            await wrong.own_credentials(account)
        with pytest.raises(ValueError, match="service account"):
            await ConnectClient(http, token, service="flow").own_credentials(account)
        await http.aclose()

    asyncio.run(run())


def test_a_service_listed_as_person_token_only_never_reaches_persons_accounts(
    tmp_path: Path,
) -> None:
    """The setting an installation gives a service that only reads its own accounts."""
    store = MemoryStore()
    registry = Registry(
        store,
        MasterKeys.create(tmp_path / "k", kid="k1"),
        signer=ephemeral_signer(),
        services=["assist", "flow"],
        four_eyes=four_eyes(tmp_path),
        service_accounts={INGEST: "flow"},
        person_token_services=frozenset({"flow"}),
    )
    c = Client(tmp_path / "c")
    c.store, c.registry = store, registry
    c.app = create_app(registry, CALLERS.get)
    target = c.target()
    own = c.source(target)
    # A person's account with the default choice of services, the owning one included.
    body = {"target": target, "label": "Mine", "username": "anna", "secret": {"password": "p"}}
    r = c.call("POST", "/api/v1/me/accounts", "anna", json=body)
    assert r.status_code == 201 and "flow" in r.json()["services"]
    mine = r.json()["id"]

    r = c.call("POST", "/api/v1/use/accounts", "ingest", json={"person": "anna"})
    assert r.json()["accounts"] == []
    _, public = recipient_key()
    body = {"person": "anna", "account": mine, "public_key": public, "client_nonce": "n"}
    r = c.call("POST", "/api/v1/use", "ingest", json=body)
    assert r.status_code == 403 and r.json()["code"] == "CONNECT-CONSENT-MISSING"
    assert c.use_own("ingest", own)[0].status_code == 200
