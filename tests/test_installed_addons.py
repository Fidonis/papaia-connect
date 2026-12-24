"""Service accounts of add-ons installed from a catalog (PLT-12, PLT-19).

The kit's register lists the accounts of the platform. The names an installed
add-on holds are in the installation register of the core, read-only next to
the registry. A service account listed there may act for the service of the
add-on's own name, and for no other one.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

import httpx
import pytest
from catalogs import four_eyes
from installed_names import document, register, row, write
from memory_store import MemoryStore, ephemeral_signer
from test_auth import AUD, ISSUER, StaticKeys, token

from papaia_connect.api import Caller, create_app
from papaia_connect.auth import TokenVerifier
from papaia_connect.crypto import MasterKeys
from papaia_connect.installation import MAX_BYTES, read_installed, refusal_of
from papaia_connect.main import installed_accounts, registered_callers
from papaia_connect.model import Account, Person, RegistryError
from papaia_connect.registry import Registry
from papaia_connect.sealing import recipient_key
from papaia_connect.service_accounts import ServiceAccounts, service_account

SYNC = "svc-acme-sync"  # of the installed add-on `acme`
OTHER = "svc-beta-sync"  # of the installed add-on `beta`
INSTALLED = register(row(SYNC, "acme"), row(OTHER, "beta"), row("acme-user", "acme", kind="role"))
KNOWN = ServiceAccounts(INSTALLED)
CLIENTS = {SYNC: "acme", OTHER: "beta", "flow-control": "flow"}


def run(coro: Any) -> Any:
    return asyncio.run(coro)


# --- the file --------------------------------------------------------------


def test_the_register_of_the_installation_is_read(tmp_path: Path) -> None:
    path = write(tmp_path, document(row(SYNC, "acme")))
    [entry] = read_installed(path).entries
    assert (entry.name, entry.owner) == (SYNC, "acme")


def test_an_installation_without_the_file_has_no_add_ons(tmp_path: Path) -> None:
    assert read_installed(tmp_path / "names-installation.json").entries == ()
    assert read_installed(tmp_path / "no-folder" / "names-installation.json").entries == ()


@pytest.mark.parametrize("mode", [0o664, 0o646, 0o666])
def test_a_file_that_group_or_others_may_write_is_refused(tmp_path: Path, mode: int) -> None:
    path = write(tmp_path, document(row(SYNC, "acme")), mode=mode)
    with pytest.raises(RegistryError, match="writable by group or others"):
        read_installed(path)


def test_a_link_in_place_of_the_file_is_refused(tmp_path: Path) -> None:
    target = write(tmp_path / "elsewhere", document(row(SYNC, "acme")))
    link = tmp_path / "names-installation.json"
    link.symlink_to(target)
    with pytest.raises(RegistryError, match="link"):
        read_installed(link)


def test_a_folder_in_place_of_the_file_is_refused(tmp_path: Path) -> None:
    (tmp_path / "names-installation.json").mkdir()
    with pytest.raises(RegistryError, match="not a regular file"):
        read_installed(tmp_path / "names-installation.json")


def test_a_file_too_large_is_refused(tmp_path: Path) -> None:
    path = write(tmp_path, " " * (MAX_BYTES + 1))
    with pytest.raises(RegistryError, match="larger than"):
        read_installed(path)


def stat_of(uid: int, mode: int = 0o100644) -> os.stat_result:
    return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))


@pytest.mark.parametrize(
    ("uid", "owners"),
    [(0, {0}), (1000, {0, 1000})],  # e.g. a folder made by root, the catalog not
)
def test_the_file_may_belong_to_root_or_to_the_account_of_the_core(
    uid: int, owners: set[int]
) -> None:
    assert refusal_of(stat_of(uid), owners) is None


def test_a_file_of_another_account_is_refused() -> None:
    assert refusal_of(stat_of(4242), {0, 1000}) == "belongs to another account"


def test_the_owner_of_the_platform_catalog_may_own_the_file(tmp_path: Path) -> None:
    path = write(tmp_path / "names", document(row(SYNC, "acme")))
    catalog = tmp_path / "services.json"
    catalog.write_text("{}", encoding="utf-8")
    assert read_installed(path, also=catalog).entries
    assert read_installed(path, also=tmp_path / "no-catalog").entries


@pytest.mark.parametrize(
    "content",
    [
        "no json",
        "[]",
        "{}",
        {"format": "papaia.names-installation/2", "entries": []},
        # a token exchange is nothing an add-on may hold
        document({**row(SYNC, "acme"), "token_exchange": True}),
        document(row("acme-web", "acme", kind="client")),
        # a module of the platform, and a reserved prefix
        document(row("svc-flow-extra", "flow")),
        document(row("svc-papaia-extra", "papaia-extra")),
        # a name of the platform register
        document(row("svc-rag-ingest", "rag")),
        # not in the namespace of its add-on
        document(row(SYNC, "beta")),
        document(row(SYNC, "acme"), row(SYNC, "acme")),
    ],
)
def test_a_register_the_kit_refuses_is_refused_as_a_whole(tmp_path: Path, content: Any) -> None:
    path = write(tmp_path, content)
    with pytest.raises(RegistryError) as exc:
        read_installed(path)
    assert exc.value.code == "CONNECT-INVALID"


# --- which account belongs to which service ---------------------------------


def test_an_installed_account_belongs_to_its_add_on_only() -> None:
    assert KNOWN.account(SYNC) == SYNC
    assert KNOWN.belongs_to(SYNC, "acme")
    for service in ("beta", "flow", "assist", "acme-crm", "ac", ""):
        assert not KNOWN.belongs_to(SYNC, service), service
    assert not KNOWN.belongs_to(OTHER, "acme")


def test_the_accounts_of_the_platform_are_unchanged() -> None:
    assert KNOWN.account("flow-control") == "flow-control"
    assert KNOWN.belongs_to("flow-control", "flow")
    assert not KNOWN.belongs_to("flow-control", "acme")


def test_only_an_installed_name_of_the_kind_service_account_is_an_account() -> None:
    assert KNOWN.account("acme-user") is None  # a role of the add-on
    assert KNOWN.account("svc-acme-other") is None
    assert service_account(SYNC) is None  # without the installation register, unknown


@pytest.mark.parametrize("name", ["rag", "people", "audit"])
def test_an_add_on_cannot_take_the_service_of_a_platform_module(name: str) -> None:
    # The kit accepts such a name; the registry still keeps the service to the platform.
    account = f"svc-{name}-extra"
    known = ServiceAccounts(register(row(account, name)))
    assert known.account(account) == account
    assert not known.belongs_to(account, name)


# --- the start --------------------------------------------------------------


def test_the_registry_starts_with_the_accounts_of_installed_add_ons(tmp_path: Path) -> None:
    path = write(tmp_path, document(row(SYNC, "acme")))
    known = installed_accounts({}, path=path)
    registered_callers({SYNC: "acme"}, {}, known)


@pytest.mark.parametrize(
    "clients",
    [
        {"svc-acme-unknown": "acme"},  # in neither register
        {SYNC: "beta"},  # of another add-on
        {SYNC: "flow"},  # of the add-on, not of the platform
    ],
)
def test_an_unknown_or_foreign_client_still_stops_the_start(
    caplog: pytest.LogCaptureFixture, clients: dict[str, str]
) -> None:
    with pytest.raises(SystemExit) as stopped:
        registered_callers(clients, {}, KNOWN)
    assert stopped.value.code == 1
    assert "not started" in caplog.text


def test_a_refused_register_stops_the_start(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = write(tmp_path, document(row(SYNC, "acme")), mode=0o666)
    with pytest.raises(SystemExit) as stopped:
        installed_accounts({}, path=path)
    assert stopped.value.code == 1
    assert "not started" in caplog.text and "installation register" in caplog.text


def test_an_add_on_has_no_gate() -> None:
    with pytest.raises(SystemExit):
        registered_callers({SYNC: "acme"}, {SYNC: "acme"}, KNOWN)


# --- tokens and requests ----------------------------------------------------


def verifier() -> TokenVerifier:
    return TokenVerifier(
        ISSUER,
        audience=AUD,
        keys=StaticKeys(),
        person_clients={"connect-web"},
        service_clients=CLIENTS,
        known_accounts=KNOWN,
    )


def test_the_token_of_an_installed_add_on_names_its_account() -> None:
    caller = run(verifier()(token(sub="sa-acme", azp=SYNC)))
    assert caller is not None and (caller.kind, caller.name) == ("service", "acme")
    assert caller.acting() == ("sa-acme", SYNC)


def test_the_token_check_refuses_an_add_on_client_without_its_register() -> None:
    with pytest.raises(RegistryError):
        TokenVerifier(
            ISSUER,
            audience=AUD,
            keys=StaticKeys(),
            person_clients=set(),
            service_clients={SYNC: "acme"},
        )


class App:
    """The registry with the two installed add-ons, over HTTP with signed tokens."""

    def __init__(self, tmp_path: Path) -> None:
        self.store = MemoryStore()
        self.registry = Registry(
            self.store,
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=ephemeral_signer(),
            services=["acme", "beta", "flow"],
            four_eyes=four_eyes(tmp_path),
            service_accounts=CLIENTS,
            known_accounts=KNOWN,
        )
        verify = verifier()

        async def check(bearer: str) -> Any:
            if bearer == "t-dora":
                return Caller.person("dora", {"staff"}, {"connect-admin"}, client="connect-web")
            return await verify(bearer)

        self.app = create_app(self.registry, check)

    def call(self, method: str, url: str, bearer: str, **kw: Any) -> Any:
        async def go() -> httpx.Response:
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://r") as c:
                return await c.request(
                    method, url, headers={"Authorization": f"Bearer {bearer}"}, **kw
                )

        return run(go())

    def source(self, owner: str) -> str:
        target = self.call(
            "POST",
            "/api/v1/targets",
            "t-dora",
            json={
                "protocol": "imap",
                "host": "mail.example.test",
                "port": 993,
                "max_class": "personal",
                "groups": ["staff"],
            },
        )
        assert target.status_code == 201, target.text
        made = self.call(
            "POST",
            "/api/v1/service-owned/accounts",
            "t-dora",
            json={
                "service_account": owner,
                "target": target.json()["id"],
                "label": "Documents",
                "username": "ingest",
                "secret": {"password": "pw-1"},
            },
        )
        assert made.status_code == 201, made.text
        return str(made.json()["id"])


def bearer(account: str) -> str:
    return token(sub=f"sa-{account}", azp=account)


def test_an_installed_add_on_gets_its_own_keys(tmp_path: Path) -> None:
    a = App(tmp_path)
    account = a.source(SYNC)
    listed = a.call("POST", "/api/v1/use/own/accounts", bearer(SYNC), json={})
    assert listed.status_code == 200, listed.text
    assert [x["id"] for x in listed.json()["accounts"]] == [account]
    _, public = recipient_key()
    body = {"account": account, "public_key": public, "client_nonce": "n-1"}
    used = a.call("POST", "/api/v1/use/own", bearer(SYNC), json=body)
    assert used.status_code == 200, used.text
    [entry] = [e for e in run(a.registry.journal()) if e.kind == "account.used"]
    assert entry.actor == SYNC
    [sent] = [x for x in a.store.audit_rows if x.get("operation") == "use_own_account"]
    assert (sent["service_account"], sent["azp"], sent["identity_kind"]) == (SYNC, SYNC, "service")


def test_the_account_of_another_add_on_is_refused(tmp_path: Path) -> None:
    a = App(tmp_path)
    account = a.source(SYNC)
    before = run(a.registry.journal())
    _, public = recipient_key()
    body = {"account": account, "public_key": public, "client_nonce": "n-1"}
    refused = a.call("POST", "/api/v1/use/own", bearer(OTHER), json=body)
    assert refused.status_code == 403 and refused.json()["code"] == "CONNECT-NOT-ALLOWED"
    listed = a.call("POST", "/api/v1/use/own/accounts", bearer(OTHER), json={})
    assert listed.json()["accounts"] == []
    assert run(a.registry.journal()) == before


IMAP = {
    "protocol": "imap",
    "host": "mail.example.test",
    "port": 993,
    "max_class": "personal",
    "groups": ["staff"],
}


def test_an_add_on_is_chosen_for_a_persons_account_only_when_named(tmp_path: Path) -> None:
    a = App(tmp_path)
    reg = a.registry
    admin = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))
    anna = Person("anna", frozenset({"staff"}))
    target = run(reg.propose_target(admin, IMAP)).id
    run(reg.seen(anna))

    def add(label: str, services: list[str] | None) -> Account:
        secret = {"password": "pw-2"}
        made: Account = run(
            reg.add_account(
                anna, target, label=label, username=label, secret=secret, services=services
            )
        )
        return made

    unasked, asked = add("unasked", None), add("asked", ["acme"])
    assert unasked.services == ("flow",)
    assert [m["service"] for m in run(reg.mandates_of(anna)) if m["account"] == unasked.id] == [
        "flow"
    ]
    _, public = recipient_key()
    with pytest.raises(RegistryError) as exc:
        run(reg.use("acme", "anna", unasked.id, public, "n-1", actor=SYNC))
    assert exc.value.code == "CONNECT-NOT-ALLOWED"
    assert run(reg.use("acme", "anna", asked.id, public, "n-2", actor=SYNC)).reference


def test_a_service_account_that_passes_to_another_add_on_takes_no_keys(tmp_path: Path) -> None:
    store, signer = MemoryStore(), ephemeral_signer()
    keys = MasterKeys.create(tmp_path / "k", kid="k1")
    admin = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))

    def registry(owner: str) -> Registry:
        """The registry while the add-on `owner` of the catalog holds the account."""
        held = register(row(SYNC, owner, namespace="acme", layer="catalog"))
        return Registry(
            store,
            keys,
            signer=signer,
            services=[owner],
            four_eyes=four_eyes(tmp_path),
            service_accounts={SYNC: owner},
            known_accounts=ServiceAccounts(held),
        )

    first = registry("acme-crm")
    target = run(first.propose_target(admin, IMAP)).id
    made = run(
        first.add_service_account(
            admin,
            target,
            service_account=SYNC,
            label="docs",
            username="docs",
            secret={"password": "pw-1"},
        )
    )
    second = registry("acme-wiki")
    assert run(second.own_accounts("acme-wiki", SYNC)) == []
    _, public = recipient_key()
    with pytest.raises(RegistryError) as exc:
        run(second.use_own("acme-wiki", SYNC, made.id, public, "n-1"))
    assert exc.value.code == "CONNECT-NOT-ALLOWED"
    # an administrator still sees the account and can delete it
    assert [a.id for a in run(second.service_owned(admin))] == [made.id]
    assert run(first.use_own("acme-crm", SYNC, made.id, public, "n-2")).reference


def test_the_administrator_is_offered_the_accounts_of_installed_add_ons(tmp_path: Path) -> None:
    a = App(tmp_path)
    offered = a.call("GET", "/api/v1/service-owned/accounts", "t-dora")
    assert offered.json()["service_accounts"] == sorted(CLIENTS)
