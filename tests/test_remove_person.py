"""Removal of a person who left: `remove-person <subject>` of the operator.

Anna leaves. Her own accounts, their credentials and mandates and her entry
in `persons` go; Ben and Cem are untouched, and the team account Cem still
shares stays. The removal is one journal entry and one audit row.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from catalogs import four_eyes as rule
from memory_store import MemoryStore, ephemeral_signer

from papaia_connections.crypto import MasterKeys
from papaia_connections.journal import verify_journal
from papaia_connections.main import command, remove_person
from papaia_connections.model import Person, RegistryError
from papaia_connections.registry import Registry
from papaia_connections.removal import plan_removal, remove
from papaia_connections.sealing import recipient_key

ADMIN = Person("dora", frozenset({"staff"}), frozenset({"connections-admin"}))
ANNA = Person("anna", frozenset({"staff", "team-sales", "team-legal"}))
BEN = Person("ben", frozenset({"staff"}))
CEM = Person("cem", frozenset({"staff", "team-sales"}))
SERVICES = ("assist", "flow")
IMAP = {
    "protocol": "imap",
    "host": "mail.example.test",
    "port": 993,
    "max_class": "personal",
    "groups": ["staff", "team-sales", "team-legal"],
}
SECRET = "pw-of-anna-7f3c"


def run(coro: Any) -> Any:
    return asyncio.run(coro)


class Setup:
    """Anna, Ben and Cem with own and team accounts and mandates."""

    def __init__(self, tmp_path: Path) -> None:
        self.store = MemoryStore()
        self.signer = ephemeral_signer()
        self.reg = Registry(
            self.store,
            MasterKeys.create(tmp_path / "keys", kid="k1"),
            signer=self.signer,
            services=SERVICES,
            four_eyes=rule(tmp_path, "off"),
        )
        target = run(self.reg.propose_target(ADMIN, IMAP)).id
        for person in (ANNA, BEN, CEM):
            run(self.reg.seen(person))

        def add(by: Person, label: str, team: str | None = None) -> str:
            account = run(
                self.reg.add_account(
                    by, target, label=label, username=label, secret={"password": SECRET}, team=team
                )
            )
            return str(account.id)

        self.anna_mail = add(ANNA, "anna-mail")
        self.anna_cal = add(ANNA, "anna-cal")
        # Only Anna is known in team-legal: her team account there goes with her.
        self.legal = add(ANNA, "legal", team="team-legal")
        # Cem shares team-sales: the account stays although Anna made it.
        self.sales = add(ANNA, "sales", team="team-sales")
        self.ben_mail = add(BEN, "ben-mail")
        self.cem_mail = add(CEM, "cem-mail")


@pytest.fixture
def setup(tmp_path: Path) -> Setup:
    return Setup(tmp_path)


def test_the_removal_takes_exactly_the_person_and_her_own_accounts(setup: Setup) -> None:
    store = setup.store
    removal = run(remove(store, setup.signer, "anna", operator="dora", reason="left 2026-11-30"))
    assert set(removal.accounts) == {setup.anna_mail, setup.anna_cal, setup.legal}
    assert removal.kept == (setup.sales,)
    assert (removal.credentials, removal.mandates, removal.person) == (3, 6, True)
    left = {a.id for a in run(store.accounts())}
    assert left == {setup.sales, setup.ben_mail, setup.cem_mail}
    assert {e.account_id for e in run(store.envelopes())} == left
    assert {a for a, _, _ in run(store.mandates(list(removal.accounts)))} == set()
    assert len(run(store.mandates([setup.sales, setup.ben_mail, setup.cem_mail]))) == 6
    assert run(store.person_groups("anna")) is None
    assert run(store.person_groups("ben")) == BEN.groups
    assert run(store.person_groups("cem")) == CEM.groups


def test_a_team_account_stays_while_another_known_member_shares_it(setup: Setup) -> None:
    run(remove(setup.store, setup.signer, "anna", operator="dora", reason="left"))
    _, public = recipient_key()
    handed = run(
        setup.reg.use("assist", "cem", setup.sales, public, "n-1", actor="svc-assist-notify")
    )
    assert handed.account.id == setup.sales


def test_a_team_account_another_person_made_is_never_removed(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    run(s.store.put_person("cem", frozenset({"staff"})))  # Cem left team-sales
    target = run(s.store.targets())[0].id
    cems = run(
        s.reg.add_account(
            Person("cem", frozenset({"staff", "team-sales"})),
            target,
            label="cem-sales",
            username="c",
            secret={"password": "p"},
            team="team-sales",
        )
    )
    removal = run(plan_removal(s.store, "anna"))
    # No other known member: Anna's own team account goes, Cem's stays.
    assert s.sales in removal.accounts and cems.id in removal.kept


def test_a_service_is_refused_the_credentials_of_a_removed_person(
    setup: Setup, monkeypatch: pytest.MonkeyPatch
) -> None:
    run(remove(setup.store, setup.signer, "anna", operator="dora", reason="left"))

    async def no_decryption(*_: Any, **__: Any) -> Any:
        raise AssertionError("nothing may be decrypted for a removed person")

    monkeypatch.setattr("papaia_connections.registry.open_values", no_decryption)
    _, public = recipient_key()
    for account in (setup.anna_mail, setup.legal, setup.sales):
        for service, actor in (("assist", "svc-assist-notify"), ("flow", "flow-control")):
            with pytest.raises(RegistryError) as exc:
                run(setup.reg.use(service, "anna", account, public, "n-1", actor=actor))
            assert exc.value.code == "CONNECTIONS-FORBIDDEN"
    assert run(setup.reg.usable("assist", "anna")) == []


def test_a_person_who_signs_in_again_is_no_longer_refused(setup: Setup) -> None:
    run(remove(setup.store, setup.signer, "anna", operator="dora", reason="by mistake"))
    run(setup.reg.seen(ANNA))
    _, public = recipient_key()
    with pytest.raises(RegistryError) as exc:
        run(
            setup.reg.use(
                "assist", "anna", setup.anna_mail, public, "n-1", actor="svc-assist-notify"
            )
        )
    assert exc.value.code == "CONNECTIONS-NOT-ALLOWED"  # the account is gone for good


def test_the_journal_holds_one_entry_without_any_secret(setup: Setup) -> None:
    before = len(run(setup.store.journal()))
    run(remove(setup.store, setup.signer, "anna", operator="dora", reason="left 2026-11-30"))
    journal = run(setup.store.journal())
    [entry] = journal[before:]
    assert entry.kind == "person-removed"
    assert entry.facts["subject"] == "anna"
    assert entry.facts["operator"] == "dora"
    assert entry.facts["reason"] == "left 2026-11-30"
    assert (entry.facts["accounts"], entry.facts["credentials"]) == (3, 3)
    assert (entry.facts["mandates"], entry.facts["kept"]) == (6, 1)
    text = json.dumps(entry.facts)
    assert SECRET not in text and "password" not in text
    assert run(verify_journal(journal, setup.signer)) == (True, len(journal))
    [row] = [r for r in setup.store.audit_rows if r.get("event") == "config_changed"]
    assert row["writer"] == "papaia-connections/remove-person"
    assert row["detail"] == {"count": 3}
    assert SECRET not in json.dumps(row)


def test_a_failed_journal_entry_removes_nothing(setup: Setup) -> None:
    class Broken:
        async def mac(self, digest: str) -> str:
            raise RegistryError("CONNECTIONS-KEYS", "key service refused hmac")

        async def check(self, digest: str, mac: str) -> bool:
            return False

    with pytest.raises(RegistryError):
        run(remove(setup.store, Broken(), "anna", operator="dora", reason="left"))
    assert len(run(setup.store.accounts())) == 6
    assert run(setup.store.person_groups("anna")) == ANNA.groups


# --- the command -------------------------------------------------------------


def cmd(setup: Setup, *args: str) -> int:
    return int(run(remove_person(setup.store, setup.signer, list(args))))


def test_the_dry_run_is_the_default_and_removes_nothing(
    setup: Setup, capsys: pytest.CaptureFixture[str]
) -> None:
    before = (run(setup.store.journal()), run(setup.store.accounts()))
    assert cmd(setup, "anna") == 0
    assert cmd(setup, "anna", "--dry-run") == 0
    assert (run(setup.store.journal()), run(setup.store.accounts())) == before
    out = capsys.readouterr().out
    assert "dry run" in out and "--confirm" in out
    for ident in (setup.anna_mail, setup.anna_cal, setup.legal, setup.sales):
        assert ident in out
    assert "3 accounts, 3 credentials, 6 mandates, 1 person entry" in out
    assert "kept" in out and setup.sales in out
    assert SECRET not in out and "anna-mail" not in out  # ids only, no labels or user names


def test_confirm_needs_operator_and_reason(
    setup: Setup, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cmd(setup, "anna", "--confirm") == 2
    assert cmd(setup, "anna", "--confirm", "--operator", "dora") == 2
    assert cmd(setup, "anna", "--confirm", "--reason", "left") == 2
    assert len(run(setup.store.accounts())) == 6
    assert "usage" in capsys.readouterr().out


def test_confirmed_removal_and_a_second_run(
    setup: Setup, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ("anna", "--confirm", "--operator", "dora", "--reason", "left 2026-11-30")
    assert cmd(setup, *args) == 0
    assert (
        "removed: 3 accounts, 3 credentials, 6 mandates, 1 person entry" in capsys.readouterr().out
    )
    journal = run(setup.store.journal())
    assert cmd(setup, *args) == 0
    assert "nothing to remove" in capsys.readouterr().out
    assert run(setup.store.journal()) == journal
    assert [e.kind for e in journal].count("person-removed") == 1


@pytest.mark.parametrize(
    "args",
    [
        ["anna", "--confirm", "--dry-run", "--operator", "dora", "--reason", "x"],
        ["anna", "--force"],
        ["anna", "bob"],
        ["anna", "--operator"],
        ["anna", "--confirm", "--operator", "dora", "--reason", "x", "--reason", "y"],
        ["anna", "--confirm", "--operator", "bad name", "--reason", "x"],
        ["anna", "--confirm", "--operator", "dora", "--reason", "two\nlines"],
        ["anna", "--confirm", "--operator", "dora", "--reason", "x" * 201],
        ["anna", "--confirm", "--operator", "dora", "--reason", " "],
        [],
    ],
)
def test_wrong_arguments_are_refused(setup: Setup, args: list[str]) -> None:
    assert cmd(setup, *args) == 2
    assert len(run(setup.store.accounts())) == 6


@pytest.mark.parametrize(
    "subject", ["", " anna", "anna smith", "anna\n", "../anna", "a" * 256, "-anna", "anna,ben"]
)
def test_an_invalid_subject_is_refused(setup: Setup, subject: str) -> None:
    args = (subject, "--confirm", "--operator", "dora", "--reason", "left")
    assert cmd(setup, *args) == 2
    assert len(run(setup.store.accounts())) == 6
    with pytest.raises(RegistryError) as exc:
        run(remove(setup.store, setup.signer, subject, operator="dora", reason="left"))
    assert exc.value.code == "CONNECTIONS-INVALID"


def test_the_command_needs_the_owner_login(capsys: pytest.CaptureFixture[str]) -> None:
    env = {"CONNECTIONS_DB_URL": "postgresql://connections_service@db/connections"}
    assert command(["remove-person", "anna"], env) == 1
    out = capsys.readouterr().out
    assert "CONNECTIONS_MIGRATE_DB_URL" in out and "postgresql://" not in out


def test_the_command_checks_its_arguments_before_it_connects(
    capsys: pytest.CaptureFixture[str],
) -> None:
    env = {"CONNECTIONS_MIGRATE_DB_URL": "postgresql://owner:never-used@127.0.0.1:1/x"}
    assert command(["remove-person", "anna smith"], env) == 2
    assert command(["remove-person", "anna", "--force"], env) == 2
    assert "never-used" not in capsys.readouterr().out
