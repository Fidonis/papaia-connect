"""Journal and audit name a service by its registered service account (PLT-12, PLT-19).

The service account comes from the naming register of the vendored kit and
from the client the token was issued to; never from a field of the request.
A client the register does not list as a service account is refused.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from catalogs import four_eyes
from memory_store import MemoryStore, ephemeral_signer
from papaia_kit.names import InstallationRegister, InstalledName, Kind, lookup

from papaia_connect.api import Caller, create_app
from papaia_connect.auth import TokenVerifier
from papaia_connect.crypto import MasterKeys
from papaia_connect.model import Person, RegistryError
from papaia_connect.registry import Registry
from papaia_connect.sealing import recipient_key
from papaia_connect.service_accounts import (
    AWAITED_ACCOUNTS,
    ServiceAccounts,
    check_gates,
    check_service_clients,
    is_service_account,
    service_account,
)

ADMIN = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))
PERSONS = {"anna", "ben", "dora"}
IMAP = {
    "protocol": "imap",
    "host": "mail.example.test",
    "port": 993,
    "max_class": "personal",
    "groups": ["staff"],
}
CALLERS = {
    "t-anna": Caller.person("anna", {"staff"}, client="connect-web"),
    "t-flow": Caller.service("flow", client="flow-control", subject="f3a1c0de"),
    "t-gate-anna": Caller.delegated("assist", "anna", client="assist-gate"),
    # the client id the assistant's core used to call with; not in the register
    "t-assist-core": Caller.service("assist", client="assist-core", subject="a7b2c9d4"),
}


def run(coro: Any) -> Any:
    return asyncio.run(coro)


class App:
    def __init__(self, tmp_path: Path, *, persons_per_hour: int = 0) -> None:
        self.store = MemoryStore()
        self.registry = Registry(
            self.store,
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=ephemeral_signer(),
            services=["assist", "flow"],
            four_eyes=four_eyes(tmp_path),
            persons_per_hour=persons_per_hour,
        )
        self.app = create_app(self.registry, CALLERS.get)

    def call(self, method: str, url: str, who: str, **kw: Any) -> Any:
        import httpx  # noqa: PLC0415

        async def go() -> httpx.Response:
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://r") as c:
                return await c.request(
                    method, url, headers={"Authorization": f"Bearer t-{who}"}, **kw
                )

        return run(go())

    def account(self) -> str:
        target = run(self.registry.propose_target(ADMIN, IMAP))
        body = {
            "target": target.id,
            "label": "Post",
            "username": "anna",
            "secret": {"password": "pw-1"},
        }
        r = self.call("POST", "/api/v1/me/accounts", "anna", json=body)
        assert r.status_code == 201, r.text
        return str(r.json()["id"])

    def use(self, who: str, account: str, nonce: str = "n-1", **extra: Any) -> Any:
        _, public = recipient_key()
        body = {"account": account, "public_key": public, "client_nonce": nonce, **extra}
        if not who.startswith("gate"):
            body.setdefault("person", "anna")
        return self.call("POST", "/api/v1/use", who, json=body)

    def used(self) -> list[Any]:
        return [e for e in run(self.registry.journal()) if e.kind == "account.used"]


def names_a_registered_account_or_a_person(actor: str) -> bool:
    return is_service_account(actor) or actor in PERSONS


# --- the register ----------------------------------------------------------


def test_a_registered_service_account_is_its_own_name() -> None:
    assert service_account("flow-control") == "flow-control"
    assert service_account("svc-flow-events") == "svc-flow-events"
    assert lookup("flow-control", Kind.SERVICE_ACCOUNT) is not None


@pytest.mark.parametrize(
    "client",
    [
        "assist-core",  # a client id, not a registered service account
        "assist-gate",  # a registered client, but no service account
        "svc-assist-prefs",  # removed from the register
        "svc-unknown-thing",  # follows the rule, but is not registered
        "",
        "flow-control ",
        "FLOW-CONTROL",
        "x" * 300,
    ],
)
def test_a_client_the_register_does_not_list_has_no_service_account(client: str) -> None:
    assert service_account(client) is None
    assert not is_service_account(client)


@pytest.mark.parametrize("client", [None, 7, ["flow-control"], b"flow-control"])
def test_only_a_text_names_a_service_account(client: Any) -> None:
    assert service_account(client) is None
    assert not is_service_account(client)


def test_the_service_clients_of_the_installation_are_checked_against_the_register() -> None:
    check_service_clients({"flow-control": "flow", "svc-flow-events": "flow"})
    for wrong in (
        {"assist-core": "assist"},  # not registered: refused
        {"flow-control": "assist"},  # registered for Flow, not the assistant
        {"assist-gate": "assist"},  # a gate is no service account
    ):
        with pytest.raises(RegistryError) as exc:
            check_service_clients(wrong)
        assert exc.value.code == "CONNECT-INVALID"


# --- an account the kit's register does not list yet -------------------------


def test_the_account_of_the_messenger_belongs_to_its_service_only() -> None:
    accounts = ServiceAccounts()
    assert service_account("svc-messenger-connect") == "svc-messenger-connect"
    assert accounts.belongs_to("svc-messenger-connect", "messenger")
    for other in ("papaia-messenger", "flow", "assist", "connect", ""):
        assert not accounts.belongs_to("svc-messenger-connect", other)
    check_service_clients({"svc-messenger-connect": "messenger"})
    with pytest.raises(RegistryError):
        check_service_clients({"svc-messenger-connect": "flow"})


@pytest.mark.parametrize(
    "client",
    ["svc-messenger", "svc-messenger-events", "svc-messenger-connect-2", "papaia-messenger-gate"],
)
def test_no_other_name_of_the_messenger_is_an_account(client: str) -> None:
    assert service_account(client) is None


def test_no_account_of_another_module_acts_as_the_messenger() -> None:
    assert not ServiceAccounts().belongs_to("flow-control", "messenger")
    assert not ServiceAccounts().belongs_to("svc-flow-events", "messenger")


def test_the_messenger_is_a_module_of_the_platform_not_an_installed_add_on() -> None:
    register = InstallationRegister(
        (
            InstalledName(
                name="svc-messenger-other",
                kind=Kind.SERVICE_ACCOUNT,
                owner="messenger",
                namespace="messenger",
                layer="addon",
                catalog="",
                ref="",
                content="",
                confirmation="",
            ),
        )
    )
    accounts = ServiceAccounts(register)
    assert not accounts.of_add_on("messenger")
    assert not accounts.belongs_to("svc-messenger-other", "messenger")


def test_the_list_goes_when_the_kit_lists_the_accounts() -> None:
    """Remove `AWAITED_ACCOUNTS` when this fails: the vendored kit carries the names."""
    listed = [name for name in AWAITED_ACCOUNTS if lookup(name, Kind.SERVICE_ACCOUNT)]
    assert listed == [], "the kit lists them, AWAITED_ACCOUNTS has to go"


def test_the_gates_of_the_installation_are_checked_against_the_register() -> None:
    check_gates({"assist-gate": "assist", "flow-engine": "flow"})
    for wrong in (
        {"assist-core": "assist"},  # not registered
        {"assist-api": "assist"},  # registered, but without token exchange
        {"assist-gate": "flow"},  # the assistant's gate, not Flow's
        {"flow-control": "flow"},  # a service account, not a gate
    ):
        with pytest.raises(RegistryError) as exc:
            check_gates(wrong)
        assert exc.value.code == "CONNECT-INVALID"


def test_the_token_check_refuses_a_configuration_with_an_unregistered_client() -> None:
    class NoKeys:
        async def key(self, kid: str) -> Any:
            return None

    with pytest.raises(RegistryError):
        TokenVerifier(
            "https://auth.example.test/realms/papaia",
            audience="papaia-connect",
            keys=NoKeys(),
            person_clients={"connect-web"},
            service_clients={"assist-core": "assist"},
        )


# --- callers ---------------------------------------------------------------


def test_the_caller_takes_its_service_account_from_the_register() -> None:
    flow = Caller.service("flow", client="flow-control", subject="f3a1c0de")
    assert flow.account == "flow-control"
    assert flow.acting() == ("f3a1c0de", "flow-control")
    assert Caller.service("assist", client="assist-core", subject="a7b2c9d4").account == ""


# --- journal rows ------------------------------------------------------------


def test_a_flow_use_names_the_service_account_of_flow(tmp_path: Path) -> None:
    a = App(tmp_path)
    account = a.account()
    r = a.use("flow", account)
    assert r.status_code == 200, r.text
    [entry] = a.used()
    assert entry.actor == "flow-control"
    assert entry.facts == {"account": account, "service": "flow", "person": "anna", "by": "service"}
    [row] = [x for x in a.store.audit_rows if x.get("operation") == "use_account"]
    assert (row["service_account"], row["azp"], row["identity_kind"]) == (
        "flow-control",
        "flow-control",
        "service",
    )


def test_an_assistant_use_with_the_persons_token_names_the_person(tmp_path: Path) -> None:
    a = App(tmp_path)
    account = a.account()
    r = a.use("gate-anna", account)
    assert r.status_code == 200, r.text
    [entry] = a.used()
    assert entry.actor == "anna"
    assert entry.facts["service"] == "assist" and entry.facts["by"] == "person-token"
    [row] = [x for x in a.store.audit_rows if x.get("operation") == "use_account"]
    assert (row["sub"], row["service_account"], row["azp"]) == ("anna", None, "assist-gate")


def test_an_unregistered_client_is_refused_and_leaves_no_journal_entry(tmp_path: Path) -> None:
    a = App(tmp_path)
    account = a.account()
    before = run(a.registry.journal())
    r = a.use("assist-core", account)
    assert r.status_code == 401
    assert r.json()["code"] == "CONNECT-UNAUTHENTICATED"
    assert run(a.registry.journal()) == before
    listed = a.call("POST", "/api/v1/use/accounts", "assist-core", json={"person": "anna"})
    assert listed.status_code == 401


def test_a_field_of_the_request_does_not_name_the_service_account(tmp_path: Path) -> None:
    a = App(tmp_path)
    account = a.account()
    for field in ("service_account", "actor", "azp", "client"):
        r = a.use("flow", account, **{field: "svc-flow-events"})
        assert r.status_code == 422, field
    assert a.used() == []


def test_the_brake_names_the_service_account_that_tripped_it(tmp_path: Path) -> None:
    a = App(tmp_path, persons_per_hour=1)
    account = a.account()
    assert a.use("flow", account, "n-1").status_code == 200
    r = a.use("flow", account, "n-2", person="ben")
    assert r.status_code == 429
    [held] = [e for e in run(a.registry.journal()) if e.kind == "service.held"]
    assert held.actor == "flow-control"
    assert held.facts["service"] == "flow"


def test_every_journal_row_names_a_registered_service_account_or_a_person(
    tmp_path: Path,
) -> None:
    a = App(tmp_path, persons_per_hour=1)
    account = a.account()
    assert a.use("flow", account, "n-1").status_code == 200
    assert a.use("gate-anna", account, "n-2").status_code == 200
    assert a.use("assist-core", account, "n-3").status_code == 401
    assert a.use("flow", account, "n-4", person="ben").status_code == 429
    entries = run(a.registry.journal())
    assert {e.kind for e in entries} >= {"account.used", "service.held", "account.added"}
    assert [e.actor for e in entries if not names_a_registered_account_or_a_person(e.actor)] == []


# --- the registry itself ----------------------------------------------------


def _ready(tmp_path: Path) -> tuple[Registry, str, str]:
    reg = Registry(
        MemoryStore(),
        MasterKeys.create(tmp_path / "k", kid="k1"),
        signer=ephemeral_signer(),
        services=["assist", "flow"],
        four_eyes=four_eyes(tmp_path),
    )
    target = run(reg.propose_target(ADMIN, IMAP))
    anna = Person("anna", frozenset({"staff"}))
    account = run(
        reg.add_account(anna, target.id, label="P", username="a", secret={"password": "pw-1"})
    )
    _, public = recipient_key()
    return reg, account.id, public


@pytest.mark.parametrize("actor", [None, "", "flow", "assist-core", "svc-assist-prefs"])
def test_the_registry_hands_nothing_to_a_service_without_a_registered_account(
    tmp_path: Path, actor: str | None
) -> None:
    reg, account, public = _ready(tmp_path)
    before = run(reg.journal())
    with pytest.raises(RegistryError) as exc:
        run(reg.use("flow", "anna", account, public, "n-1", actor=actor))
    assert exc.value.code == "CONNECT-FORBIDDEN"
    assert run(reg.journal()) == before


def test_the_registry_refuses_the_service_account_of_another_module(tmp_path: Path) -> None:
    reg, account, public = _ready(tmp_path)
    with pytest.raises(RegistryError) as exc:
        run(reg.use("assist", "anna", account, public, "n-1", actor="flow-control"))
    assert exc.value.code == "CONNECT-FORBIDDEN"
    assert run(reg.use("flow", "anna", account, public, "n-1", actor="flow-control")).reference


def test_the_registry_names_the_person_for_a_use_with_the_persons_token(tmp_path: Path) -> None:
    reg, account, public = _ready(tmp_path)
    assert run(reg.use("assist", "anna", account, public, "n-1", by_person=True)).reference
    [entry] = [e for e in run(reg.journal()) if e.kind == "account.used"]
    assert entry.actor == "anna"


# --- the start -----------------------------------------------------------------


def _env_example() -> dict[str, str]:
    path = Path(__file__).resolve().parents[1] / ".env.example"
    pairs = (
        line.split("=", 1)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#") and "=" in line
    )
    return {name: value for name, value in pairs}


def test_the_callers_of_the_example_configuration_are_registered() -> None:
    from papaia_connect.main import _pairs, registered_callers  # noqa: PLC0415

    env = _env_example()
    services = _pairs(env["CONNECT_SERVICE_CLIENTS"])
    gates = _pairs(env["CONNECT_DELEGATE_CLIENTS"])
    assert services == {"flow-control": "flow"}
    registered_callers(services, gates)


def test_the_registry_does_not_start_with_an_unregistered_caller(
    caplog: pytest.LogCaptureFixture,
) -> None:
    from papaia_connect.main import registered_callers  # noqa: PLC0415

    with pytest.raises(SystemExit) as stopped:
        registered_callers({"assist-core": "assist"}, {})
    assert stopped.value.code == 1
    assert "assist-core" in caplog.text and "not started" in caplog.text
    with pytest.raises(SystemExit):
        registered_callers({"flow-control": "flow"}, {"assist-core": "assist"})
