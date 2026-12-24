"""Removal of what a service holds in the registry: `remove-service <service>`.

The add-on `acme` is uninstalled for good. Its service accounts' accounts go
with their credentials; the persons' and team accounts stay and no longer name
it; its mandates and a hold go. The add-on `acme-crm` of the same publisher,
the platform's Flow and the persons are untouched.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from catalogs import four_eyes as rule
from installed_names import register, row
from memory_store import MemoryStore, ephemeral_signer

from papaia_connect.crypto import MasterKeys
from papaia_connect.journal import verify_journal
from papaia_connect.main import command, configured_services, remove_service
from papaia_connect.model import Person, RegistryError
from papaia_connect.registry import Registry
from papaia_connect.removal import remove_service as remove
from papaia_connect.sealing import recipient_key
from papaia_connect.service_accounts import ServiceAccounts

ADMIN = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))
ANNA = Person("anna", frozenset({"staff", "team-sales"}))
BEN = Person("ben", frozenset({"staff", "team-sales"}))
SERVICES = ("acme", "acme-crm", "assist", "flow")
ACCOUNTS = {
    "svc-acme-sync": "acme",
    "svc-acme-crm-sync": "acme-crm",
    "svc-flow-events": "flow",
}
KNOWN = ServiceAccounts(
    register(
        row("svc-acme-sync", "acme", layer="catalog"),
        row("svc-acme-crm-sync", "acme-crm", namespace="acme", layer="catalog"),
    )
)
IMAP = {
    "protocol": "imap",
    "host": "mail.example.test",
    "port": 993,
    "max_class": "personal",
    "groups": ["staff", "team-sales"],
}
SECRET = "pw-of-anna-7f3c"
CONFIRM = ("--confirm", "--operator", "dora", "--reason", "add-on uninstalled")


def run(coro: Any) -> Any:
    return asyncio.run(coro)


class Setup:
    """Accounts of two persons and of three services, mandates and two holds."""

    def __init__(self, tmp_path: Path) -> None:
        self.store = MemoryStore()
        self.signer = ephemeral_signer()
        self.reg = Registry(
            self.store,
            MasterKeys.create(tmp_path / "keys", kid="k1"),
            signer=self.signer,
            services=SERVICES,
            four_eyes=rule(tmp_path, "off"),
            service_accounts=ACCOUNTS,
            known_accounts=KNOWN,
        )
        self.target = run(self.reg.propose_target(ADMIN, IMAP)).id
        for person in (ANNA, BEN):
            run(self.reg.seen(person))

        def add(by: Person, label: str, **kw: Any) -> str:
            account = run(
                self.reg.add_account(
                    by,
                    self.target,
                    label=label,
                    username=label,
                    secret={"password": SECRET},
                    **kw,
                )
            )
            return str(account.id)

        def source(owner: str, label: str) -> str:
            account = run(
                self.reg.add_service_account(
                    ADMIN,
                    self.target,
                    service_account=owner,
                    label=label,
                    username=label,
                    secret={"password": SECRET},
                )
            )
            return str(account.id)

        self.anna_mail = add(ANNA, "anna-mail", services=list(SERVICES))  # every service
        self.anna_cal = add(ANNA, "anna-cal", services=["flow"])
        self.team = add(BEN, "team-mail", team="team-sales", services=["acme"])
        self.acme_docs = source("svc-acme-sync", "acme-docs")
        self.crm_docs = source("svc-acme-crm-sync", "crm-docs")
        self.flow_docs = source("svc-flow-events", "flow-docs")
        run(self.reg.end_mandate(ANNA, self.anna_mail, "acme"))
        run(self.store.put_hold("acme", "brake"))
        run(self.store.put_hold("acme-crm", "brake"))

    def state(self) -> tuple[Any, ...]:
        return (
            {a.id: a for a in run(self.store.accounts())},
            {e.account_id: e for e in run(self.store.envelopes())},
            run(self.store.mandates([a.id for a in run(self.store.accounts())])),
            run(self.store.holds()),
            run(self.store.journal()),
        )

    def services(self, account_id: str) -> tuple[str, ...]:
        return tuple(run(self.store.account(account_id)).services)


@pytest.fixture
def setup(tmp_path: Path) -> Setup:
    return Setup(tmp_path)


def take(setup: Setup, service: str = "acme") -> Any:
    return run(remove(setup.store, setup.signer, service, operator="dora", reason="uninstalled"))


def test_the_keys_of_the_service_go_and_no_others(setup: Setup) -> None:
    accounts, envelopes, *_ = setup.state()
    removal = take(setup)
    assert removal.accounts == (setup.acme_docs,)
    left, sealed, *_ = setup.state()
    assert set(left) == set(accounts) - {setup.acme_docs}
    assert set(sealed) == set(envelopes) - {setup.acme_docs}
    assert all(sealed[i] == envelopes[i] for i in sealed)


def test_the_bindings_of_the_service_go_and_the_accounts_stay(setup: Setup) -> None:
    removal = take(setup)
    assert removal.unbound == tuple(sorted((setup.anna_mail, setup.team)))
    assert setup.services(setup.anna_mail) == ("acme-crm", "assist", "flow")
    assert setup.services(setup.anna_cal) == ("flow",)
    assert setup.services(setup.team) == ()  # the team's account stays, without a service
    assert setup.services(setup.crm_docs) == ("acme-crm",)
    assert setup.services(setup.flow_docs) == ("flow",)
    accounts = {a.id: a for a in run(setup.store.accounts())}
    assert accounts[setup.team].owner == "group:team-sales"
    assert accounts[setup.crm_docs].owner == "service:svc-acme-crm-sync"


def test_only_the_mandates_and_the_hold_of_the_service_go(setup: Setup) -> None:
    before = setup.state()[2]
    ran = run(setup.store.mandate(setup.anna_mail, "acme-crm"))
    removal = take(setup)
    after = setup.state()[2]
    assert after == [m for m in before if m[1] != "acme"]
    assert removal.mandates == len(before) - len(after) == 2  # one of them ended
    assert run(setup.store.mandate(setup.anna_mail, "acme-crm")) == ran
    assert run(setup.store.holds()) == {"acme-crm"}
    assert removal.held is True


def test_persons_and_targets_stay(setup: Setup) -> None:
    take(setup)
    assert run(setup.store.person_groups("anna")) == ANNA.groups
    assert [t.id for t in run(setup.store.targets())] == [setup.target]


def test_the_service_starts_without_them_when_installed_again(setup: Setup) -> None:
    take(setup)
    assert run(setup.reg.own_accounts("acme", "svc-acme-sync")) == []
    assert run(setup.reg.usable("acme", "anna")) == []
    _, public = recipient_key()
    with pytest.raises(RegistryError) as exc:
        run(setup.reg.use("acme", "anna", setup.anna_mail, public, "n-1", actor="svc-acme-sync"))
    assert exc.value.code == "CONNECT-NOT-ALLOWED"
    # the neighbour still works once its own hold is lifted
    run(setup.store.drop_hold("acme-crm"))
    assert run(
        setup.reg.use("acme-crm", "anna", setup.anna_mail, public, "n-2", actor="svc-acme-crm-sync")
    ).reference


def test_a_service_with_nothing_but_a_hold_loses_it(setup: Setup) -> None:
    run(setup.store.put_hold("assist-like", "brake"))
    removal = take(setup, "assist-like")
    assert (removal.accounts, removal.unbound, removal.mandates, removal.held) == ((), (), 0, True)
    assert "assist-like" not in run(setup.store.holds())


def test_the_journal_holds_one_entry_without_any_secret(setup: Setup) -> None:
    before = len(run(setup.store.journal()))
    take(setup)
    journal = run(setup.store.journal())
    [entry] = journal[before:]
    assert entry.kind == "service-removed"
    assert entry.facts == {
        "service": "acme",
        "accounts": 1,
        "account_ids": setup.acme_docs,
        "credentials": 1,
        "unbound": 2,
        "mandates": 2,
        "held": True,
        "operator": "dora",
        "reason": "uninstalled",
    }
    assert SECRET not in json.dumps(entry.facts)
    assert run(verify_journal(journal, setup.signer)) == (True, len(journal))
    [made] = [r for r in setup.store.audit_rows if r.get("event") == "config_changed"]
    assert made["writer"] == "papaia-connect/remove-service"
    assert made["detail"] == {"count": 1}


def test_a_failed_journal_entry_removes_nothing(setup: Setup) -> None:
    class Broken:
        async def mac(self, digest: str) -> str:
            raise RegistryError("CONNECT-KEYS", "key service refused hmac")

        async def check(self, digest: str, mac: str) -> bool:
            return False

    before = setup.state()
    with pytest.raises(RegistryError):
        run(remove(setup.store, Broken(), "acme", operator="dora", reason="uninstalled"))
    assert setup.state() == before


@pytest.mark.parametrize(
    "service",
    ["", "Acme", " acme", "acme ", "acme\n", "-acme", "acme-", "../acme", "acme,flow"]
    + ["a" * 65, "papaia-acme", "papaia-flow"],
)
def test_an_invalid_service_name_is_refused(setup: Setup, service: str) -> None:
    before = setup.state()
    assert cmd(setup, service, *CONFIRM) == 2
    with pytest.raises(RegistryError) as exc:
        take(setup, service)
    assert exc.value.code == "CONNECT-INVALID"
    assert setup.state() == before


# --- the command -------------------------------------------------------------


def cmd(setup: Setup, *args: str, configured: frozenset[str] = frozenset()) -> int:
    return int(run(remove_service(setup.store, setup.signer, list(args), configured=configured)))


def test_the_dry_run_is_the_default_and_removes_nothing(
    setup: Setup, capsys: pytest.CaptureFixture[str]
) -> None:
    before = setup.state()
    assert cmd(setup, "acme") == 0
    assert cmd(setup, "acme", "--dry-run") == 0
    assert setup.state() == before
    out = capsys.readouterr().out
    assert "dry run" in out and "--confirm" in out
    assert "1 accounts, 1 credentials, 2 mandates, 2 accounts unbound, 1 hold" in out
    for ident in (setup.acme_docs, setup.anna_mail, setup.team):
        assert ident in out
    for ident in (setup.anna_cal, setup.crm_docs, setup.flow_docs):
        assert ident not in out
    assert SECRET not in out and "anna-mail" not in out and "acme-docs" not in out


def test_confirmed_removal_and_a_second_run(
    setup: Setup, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cmd(setup, "acme", *CONFIRM) == 0
    assert "removed: 1 accounts, 1 credentials" in capsys.readouterr().out
    journal = run(setup.store.journal())
    assert cmd(setup, "acme", *CONFIRM) == 0
    assert "nothing to remove" in capsys.readouterr().out
    assert run(setup.store.journal()) == journal
    assert [e.kind for e in journal].count("service-removed") == 1


def test_a_service_that_is_still_configured_is_not_removed(
    setup: Setup, capsys: pytest.CaptureFixture[str]
) -> None:
    before = setup.state()
    assert cmd(setup, "acme", *CONFIRM, configured=frozenset({"acme"})) == 1
    assert setup.state() == before
    assert "still configured" in capsys.readouterr().out
    # the dry run shows the plan and says why a confirmed run would be refused
    assert cmd(setup, "acme", configured=frozenset({"acme"})) == 0
    assert "still configured" in capsys.readouterr().out
    assert cmd(setup, "acme", *CONFIRM, configured=frozenset({"acme-crm"})) == 0


def test_the_configured_services_are_those_of_clients_and_gates() -> None:
    env = {
        "CONNECT_SERVICE_CLIENTS": "svc-acme-sync=acme, flow-control=flow",
        "CONNECT_DELEGATE_CLIENTS": "assist-gate=assist",
    }
    assert configured_services(env) == {"acme", "flow", "assist"}
    assert configured_services({}) == frozenset()


@pytest.mark.parametrize(
    "args",
    [
        ["acme", "--confirm", "--dry-run", "--operator", "dora", "--reason", "x"],
        ["acme", "--force"],
        ["acme", "flow"],
        ["acme", "--confirm"],
        ["acme", "--confirm", "--operator", "dora"],
        ["acme", "--confirm", "--reason", "x"],
        ["acme", "--confirm", "--operator", "bad name", "--reason", "x"],
        ["acme", "--confirm", "--operator", "dora", "--reason", " "],
        [],
    ],
)
def test_wrong_arguments_are_refused(setup: Setup, args: list[str]) -> None:
    before = setup.state()
    assert cmd(setup, *args) == 2
    assert setup.state() == before


def test_the_command_needs_the_owner_login(capsys: pytest.CaptureFixture[str]) -> None:
    env = {"CONNECT_DB_URL": "postgresql://connect_service@db/connect"}
    assert command(["remove-service", "acme"], env) == 1
    out = capsys.readouterr().out
    assert "CONNECT_MIGRATE_DB_URL" in out and "postgresql://" not in out


def test_the_command_checks_its_arguments_before_it_connects(
    capsys: pytest.CaptureFixture[str],
) -> None:
    env = {"CONNECT_MIGRATE_DB_URL": "postgresql://owner:never-used@127.0.0.1:1/x"}
    assert command(["remove-service", "papaia-acme"], env) == 2
    assert command(["remove-service", "acme", "--force"], env) == 2
    out = capsys.readouterr().out
    assert "usage: remove-service" in out and "never-used" not in out
