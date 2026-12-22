"""The registry: approved targets, accounts, use by the services of the platform."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from catalogs import four_eyes as rule
from memory_store import MemoryStore, ephemeral_signer

from papaia_connect.crypto import MasterKeys
from papaia_connect.model import Person, RegistryError
from papaia_connect.registry import Registry, verify_chain
from papaia_connect.sealing import open_sealed, recipient_key

ADMIN = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))
ADMIN2 = Person("erik", frozenset({"staff"}), frozenset({"connect-admin"}))
ANNA = Person("anna", frozenset({"staff", "team-sales"}))
BEN = Person("ben", frozenset({"staff"}))
SERVICES = ("assist", "flow", "studio", "data")
IMAP = {"protocol": "imap", "host": "mail.example.test", "port": 993, "max_class": "personal"}


def registry(tmp_path: Path, *, four_eyes: bool = False) -> Registry:
    keys = MasterKeys.create(tmp_path / "keys", kid="k1")
    setting = "on" if four_eyes else "off"
    return Registry(
        MemoryStore(),
        keys,
        signer=ephemeral_signer(),
        services=SERVICES,
        four_eyes=rule(tmp_path, setting),
    )


def run(coro: Any) -> Any:
    return asyncio.run(coro)


# Registered service accounts of the modules (the kit's naming register); the
# interface passes the one of the calling client for a call with the
# service's own token. A use with the person's token names the person.
ACCOUNTS = {"assist": "svc-assist-notify", "flow": "flow-control", "studio": "svc-studio-notify"}


def use(reg: Registry, service: str, *args: str, by_person: bool = False) -> Any:
    """`Registry.use` with the service account of `service` (person, account, key, nonce)."""
    actor = None if by_person else ACCOUNTS.get(service)
    return reg.use(service, *args, by_person=by_person, actor=actor)


def opened(handed: Any, private: Any, person: str = "anna", service: str = "assist") -> Any:
    return open_sealed(
        handed.sealed,
        private,
        reference=handed.reference,
        service=service,
        account=handed.account.id,
        person=person,
        client_nonce="n-1",
    )


def approved(reg: Registry, **over: Any) -> str:
    target = run(reg.propose_target(ADMIN, {**IMAP, "groups": ["staff"], **over}))
    assert target.state == "approved"
    return str(target.id)


def test_one_administrator_suffices_with_four_eyes_off(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = run(reg.propose_target(ADMIN, {**IMAP, "groups": ["staff"]}))
    assert (target.state, target.proposed_by, target.approved_by) == ("approved", "dora", "dora")
    assert [e.kind for e in run(reg.journal())] == ["target.proposed", "target.approved"]
    with pytest.raises(RegistryError) as again:
        run(reg.approve_target(ADMIN2, target.id))
    assert again.value.code == "CONNECT-STATE"


def test_with_four_eyes_a_target_needs_a_second_administrator(tmp_path: Path) -> None:
    reg = registry(tmp_path, four_eyes=True)
    target = run(reg.propose_target(ADMIN, {**IMAP, "groups": ["staff"]}))
    with pytest.raises(RegistryError) as own:
        run(reg.approve_target(ADMIN, target.id))
    assert own.value.code == "CONNECT-FOUR-EYES"
    with pytest.raises(RegistryError) as person:
        run(reg.approve_target(ANNA, target.id))
    assert person.value.code == "CONNECT-FORBIDDEN"
    assert run(reg.approve_target(ADMIN2, target.id)).state == "approved"


def test_only_an_administrator_proposes_a_target(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    with pytest.raises(RegistryError) as exc:
        run(reg.propose_target(ANNA, {**IMAP, "groups": ["staff"]}))
    assert exc.value.code == "CONNECT-FORBIDDEN"


@pytest.mark.parametrize(
    "bad",
    [
        {"protocol": "gopher"},
        {"host": "mail.example.test/path"},
        {"host": "*.example.test"},
        {"port": 0},
        {"max_class": "top"},
        {"groups": []},
    ],
)
def test_a_malformed_target_is_refused(tmp_path: Path, bad: dict[str, Any]) -> None:
    reg = registry(tmp_path)
    with pytest.raises(RegistryError) as exc:
        run(reg.propose_target(ADMIN, {**IMAP, "groups": ["staff"], **bad}))
    assert exc.value.code == "CONNECT-INVALID"


def test_a_person_adds_an_own_account_without_further_approval(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    account = run(
        reg.add_account(
            ANNA, target, label="Mein Postfach", username="anna", secret={"password": "pw-1"}
        )
    )
    assert account.owner == "person:anna" and set(account.services) == set(SERVICES)
    mine = run(reg.accounts_of(ANNA))
    assert [a.label for a in mine] == ["Mein Postfach"]
    assert "pw-1" not in repr(mine) and "pw-1" not in str(mine)


def test_no_account_on_a_target_that_is_not_approved(tmp_path: Path) -> None:
    reg = registry(tmp_path, four_eyes=True)
    target = run(reg.propose_target(ADMIN, {**IMAP, "groups": ["staff"]}))
    with pytest.raises(RegistryError) as exc:
        run(
            reg.add_account(ANNA, str(target.id), label="x", username="a", secret={"password": "p"})
        )
    assert exc.value.code == "CONNECT-TARGET-NOT-APPROVED"


def test_no_account_on_a_target_of_other_groups(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg, groups=["team-hr"])
    with pytest.raises(RegistryError) as exc:
        run(reg.add_account(ANNA, target, label="x", username="a", secret={"password": "p"}))
    assert exc.value.code == "CONNECT-TARGET-NOT-APPROVED"


def test_a_service_gets_the_credentials_sealed_for_one_call(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    account = run(
        reg.add_account(ANNA, target, label="Post", username="anna", secret={"password": "pw-1"})
    )
    private, public = recipient_key()
    handed = run(use(reg, "assist", "anna", account.id, public, "n-1"))
    assert "pw-1" not in repr(handed)
    claims = opened(handed, private)
    assert claims["values"] == {"password": "pw-1", "username": "anna"}
    assert claims["target"]["host"] == "mail.example.test"
    assert handed.target.host == "mail.example.test"
    # another key cannot open it
    other, _ = recipient_key()
    with pytest.raises(ValueError):
        opened(handed, other)
    [entry] = [e for e in run(reg.journal()) if e.kind == "account.used"]
    assert entry.facts == {
        "account": account.id,
        "service": "assist",
        "person": "anna",
        "by": "service",
    }
    assert all("pw-1" not in str(e) for e in run(reg.journal()))


def test_a_service_the_person_excluded_gets_nothing(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    account = run(reg.add_account(ANNA, target, label="P", username="a", secret={"password": "p"}))
    run(reg.set_services(ANNA, account.id, ["assist"]))
    _, public = recipient_key()
    with pytest.raises(RegistryError) as exc:
        run(use(reg, "flow", "anna", account.id, public, "n-1"))
    assert exc.value.code == "CONNECT-NOT-ALLOWED"
    assert run(use(reg, "assist", "anna", account.id, public, "n-1")).reference


def test_a_service_cannot_use_the_account_of_another_person(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    account = run(reg.add_account(ANNA, target, label="P", username="a", secret={"password": "p"}))
    _, public = recipient_key()
    with pytest.raises(RegistryError) as exc:
        run(use(reg, "assist", "ben", account.id, public, "n-1"))
    assert exc.value.code == "CONNECT-NOT-ALLOWED"


def test_an_unknown_service_gets_nothing(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    account = run(reg.add_account(ANNA, target, label="P", username="a", secret={"password": "p"}))
    _, public = recipient_key()
    with pytest.raises(RegistryError):
        run(use(reg, "unknown", "anna", account.id, public, "n-1"))


def test_a_team_account_serves_the_members_of_the_team(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg, groups=["team-sales"])
    account = run(
        reg.add_account(
            ANNA,
            target,
            label="Vertrieb",
            username="vertrieb",
            secret={"password": "p"},
            team="team-sales",
        )
    )
    assert account.owner == "group:team-sales"
    _, public = recipient_key()
    # memberships come from the person's own token, never from the service
    with pytest.raises(RegistryError):
        run(use(reg, "assist", "anna", account.id, public, "n-1"))
    run(reg.seen(ANNA))
    run(reg.seen(BEN))
    assert run(use(reg, "assist", "anna", account.id, public, "n-1")).reference
    with pytest.raises(RegistryError):
        run(use(reg, "assist", "ben", account.id, public, "n-1"))


def test_only_a_member_creates_a_team_account(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg, groups=["staff"])
    with pytest.raises(RegistryError) as exc:
        run(
            reg.add_account(
                BEN, target, label="x", username="x", secret={"password": "p"}, team="team-sales"
            )
        )
    assert exc.value.code == "CONNECT-FORBIDDEN"


def test_the_owner_deletes_the_account_and_no_service_gets_it_again(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    account = run(reg.add_account(ANNA, target, label="P", username="a", secret={"password": "p"}))
    with pytest.raises(RegistryError):
        run(reg.delete_account(BEN, account.id))
    run(reg.delete_account(ANNA, account.id))
    _, public = recipient_key()
    with pytest.raises(RegistryError) as exc:
        run(use(reg, "assist", "anna", account.id, public, "n-1"))
    assert exc.value.code == "CONNECT-NOT-ALLOWED"


def test_a_service_lists_the_accounts_a_person_lets_it_use(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    a = run(reg.add_account(ANNA, target, label="A", username="a", secret={"password": "p"}))
    b = run(reg.add_account(ANNA, target, label="B", username="b", secret={"password": "p"}))
    run(reg.set_services(ANNA, b.id, ["flow"]))
    usable = run(reg.usable("assist", "anna", protocol="imap"))
    assert [x.id for x in usable] == [a.id]


def test_withdrawing_a_target_stops_its_accounts(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    account = run(reg.add_account(ANNA, target, label="P", username="a", secret={"password": "p"}))
    run(reg.withdraw_target(ADMIN, target))
    _, public = recipient_key()
    with pytest.raises(RegistryError) as exc:
        run(use(reg, "assist", "anna", account.id, public, "n-1"))
    assert exc.value.code == "CONNECT-TARGET-NOT-APPROVED"


def test_the_master_key_rotates_while_values_stay_readable(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    account = run(
        reg.add_account(ANNA, target, label="P", username="a", secret={"password": "pw-1"})
    )
    keys = reg.keys
    assert isinstance(keys, MasterKeys)
    keys.add("k2", activate=True)
    assert run(reg.rotate_master()) == 1
    run(reg.retire_master("k1"))
    private, public = recipient_key()
    handed = run(use(reg, "assist", "anna", account.id, public, "n-1"))
    assert opened(handed, private)["values"]["password"] == "pw-1"


def test_the_journal_is_a_chain(tmp_path: Path) -> None:
    reg = registry(tmp_path, four_eyes=True)
    target = run(reg.propose_target(ADMIN, {**IMAP, "groups": ["staff"]}))
    run(reg.approve_target(ADMIN2, target.id))
    entries = run(reg.journal())
    assert [e.kind for e in entries] == ["target.proposed", "target.approved"]
    assert entries[1].prev == entries[0].digest


def test_credentials_are_bound_to_their_account(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    a = run(reg.add_account(ANNA, target, label="A", username="a", secret={"password": "pw-a"}))
    b = run(reg.add_account(ANNA, target, label="B", username="b", secret={"password": "pw-b"}))
    store = reg.store
    assert isinstance(store, MemoryStore)
    # an envelope copied to another account does not open there
    store._envelopes[b.id] = replace(store._envelopes[a.id], account_id=b.id)
    _, public = recipient_key()
    with pytest.raises(RegistryError) as exc:
        run(use(reg, "assist", "anna", b.id, public, "n-1"))
    assert exc.value.code == "CONNECT-KEYS"


def test_a_master_key_still_in_use_cannot_be_retired(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    account = run(reg.add_account(ANNA, target, label="P", username="a", secret={"password": "p"}))
    keys = reg.keys
    assert isinstance(keys, MasterKeys)
    keys.add("k2", activate=True)
    with pytest.raises(RegistryError) as exc:
        run(reg.retire_master("k1"))  # not rotated yet
    assert exc.value.code == "CONNECT-KEYS"
    _, public = recipient_key()
    assert run(use(reg, "assist", "anna", account.id, public, "n-1")).reference


def test_a_calendar_account_names_the_path_of_its_collection(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg, protocol="caldav", port=443)
    account = run(
        reg.add_account(
            ANNA,
            target,
            label="Kalender",
            username="anna",
            secret={"password": "p"},
            path="/dav/calendars/anna/default/",
        )
    )
    assert account.path == "/dav/calendars/anna/default/"
    escaped = "/dav/anna%40example.org/Vertr%C3%A4ge%20alt/..hidden/"
    account = run(
        reg.add_account(
            ANNA, target, label="K2", username="anna", secret={"password": "p"}, path=escaped
        )
    )
    assert account.path == escaped
    encoded = ("/a/%2e%2e/b", "/a%2F..%2Fb", "/a/..%5Cb", "/a%00b", "/a%0Ab")
    for bad in ("dav/no-slash", "/a/../b", "/a?x=1", "/" + "x" * 600, *encoded):
        with pytest.raises(RegistryError) as exc:
            run(
                reg.add_account(
                    ANNA, target, label="K", username="a", secret={"password": "p"}, path=bad
                )
            )
        assert exc.value.code == "CONNECT-INVALID"


def test_the_chain_of_the_journal_can_be_checked(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    run(reg.add_account(ANNA, target, label="P", username="a", secret={"password": "p"}))
    entries = run(reg.journal())
    assert verify_chain(entries)
    forged = [*entries[:1], replace(entries[1], actor="mallory"), *entries[2:]]
    assert not verify_chain(forged)


def test_concurrent_changes_keep_one_gap_free_chain(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)

    async def many() -> None:
        await asyncio.gather(
            *(
                reg.add_account(ANNA, target, label=f"P{i}", username="a", secret={"password": "p"})
                for i in range(30)
            )
        )

    run(many())
    entries = run(reg.journal())
    assert [e.seq for e in entries] == list(range(1, len(entries) + 1))
    assert verify_chain(entries)


def test_a_failed_change_leaves_no_journal_entry(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    before = len(run(reg.journal()))
    with pytest.raises(RegistryError):
        run(reg.add_account(ANNA, target, label="", username="a", secret={"password": "p"}))
    assert len(run(reg.journal())) == before


def test_critical_infrastructure_needs_four_eyes_and_tls(tmp_path: Path) -> None:
    keys = MasterKeys.create(tmp_path / "keys", kid="k1")
    reg = Registry(
        MemoryStore(), keys, signer=ephemeral_signer(), services=SERVICES, profile="kritis"
    )
    assert reg.four_eyes  # cannot be switched off in this profile
    target = run(reg.propose_target(ADMIN, {**IMAP, "groups": ["staff"]}))
    assert target.state == "proposed"
    with pytest.raises(RegistryError) as exc:
        run(reg.propose_target(ADMIN, {**IMAP, "groups": ["staff"], "tls": False}))
    assert exc.value.code == "CONNECT-INVALID"


class NoFullScan(MemoryStore):
    """A store that refuses to hand out every account at once."""

    async def accounts(self) -> list[Any]:
        raise AssertionError("full scan of all accounts")


def test_listings_ask_only_for_the_accounts_of_the_person(tmp_path: Path) -> None:
    keys = MasterKeys.create(tmp_path / "keys", kid="k1")
    reg = Registry(
        NoFullScan(), keys, signer=ephemeral_signer(), services=SERVICES, four_eyes=rule(tmp_path)
    )
    target = approved(reg)
    run(reg.seen(ANNA))
    run(reg.add_account(ANNA, target, label="P", username="a", secret={"password": "p"}))
    run(
        reg.add_account(
            ANNA, target, label="T", username="t", secret={"password": "p"}, team="team-sales"
        )
    )
    assert len(run(reg.accounts_of(ANNA))) == 2  # noqa: PLR2004
    assert len(run(reg.usable("assist", "anna"))) == 2  # noqa: PLR2004
    assert run(reg.usable("assist", "ben")) == []


def test_a_service_reaching_for_too_many_persons_is_held_until_released(tmp_path: Path) -> None:
    keys = MasterKeys.create(tmp_path / "keys", kid="k1")
    reg = Registry(
        MemoryStore(),
        keys,
        signer=ephemeral_signer(),
        services=SERVICES,
        persons_per_hour=2,
        four_eyes=rule(tmp_path),
    )
    target = approved(reg)
    _, public = recipient_key()
    ids = []
    for name in ("anna", "ben", "carl"):
        p = Person(name, frozenset({"staff"}))
        run(reg.seen(p))
        ids.append(
            run(reg.add_account(p, target, label="P", username=name, secret={"password": "p"})).id
        )
    run(use(reg, "assist", "anna", ids[0], public, "n-1"))
    run(use(reg, "assist", "anna", ids[0], public, "n-2"))  # same person again: no new count
    run(use(reg, "assist", "ben", ids[1], public, "n-3"))
    with pytest.raises(RegistryError) as held:
        run(use(reg, "assist", "carl", ids[2], public, "n-4"))
    assert held.value.code == "CONNECT-SERVICE-HELD"
    with pytest.raises(RegistryError):  # held for everyone now, also known persons
        run(use(reg, "assist", "anna", ids[0], public, "n-5"))
    assert run(use(reg, "flow", "anna", ids[0], public, "n-6")).reference  # other services go on
    assert "service.held" in [e.kind for e in run(reg.journal())]
    with pytest.raises(RegistryError):
        run(reg.release_service(ANNA, "assist"))  # only an administrator
    run(reg.release_service(ADMIN, "assist"))
    assert run(use(reg, "assist", "carl", ids[2], public, "n-7")).reference


def test_a_person_sees_which_service_used_their_accounts(tmp_path: Path) -> None:
    reg = registry(tmp_path)
    target = approved(reg)
    run(reg.seen(ANNA))
    account = run(reg.add_account(ANNA, target, label="P", username="a", secret={"password": "p"}))
    _, public = recipient_key()
    run(use(reg, "assist", "anna", account.id, public, "n-1"))
    run(use(reg, "flow", "anna", account.id, public, "n-2"))
    uses = run(reg.uses_of(ANNA))
    assert [(u["service"], u["account"]) for u in uses] == [
        ("flow", account.id),
        ("assist", account.id),
    ]
    assert all(u["at"] for u in uses)
    assert run(reg.uses_of(Person("ben", frozenset()))) == []


def mandated(tmp_path: Path, **kw: Any) -> tuple[Registry, Any, list[float]]:
    now = [1_000_000.0]
    keys = MasterKeys.create(tmp_path / "keys", kid="k1")
    reg = Registry(
        MemoryStore(),
        keys,
        services=SERVICES,
        signer=ephemeral_signer(),
        wall=lambda: now[0],
        four_eyes=rule(tmp_path),
        **kw,
    )
    target = approved(reg)
    run(reg.seen(ANNA))
    account = run(reg.add_account(ANNA, target, label="P", username="a", secret={"password": "p"}))
    return reg, account, now


def test_with_the_persons_token_the_service_needs_no_standing_mandate(tmp_path: Path) -> None:
    reg, account, now = mandated(tmp_path, mandate_days=30)
    _, public = recipient_key()
    now[0] += 31 * 86400  # the mandate for use without the person ran out
    with pytest.raises(RegistryError) as alone:
        run(use(reg, "assist", "anna", account.id, public, "n-1"))
    assert alone.value.code == "CONNECT-CONSENT-MISSING"
    assert run(use(reg, "assist", "anna", account.id, public, "n-2", by_person=True)).reference
    entry = run(reg.journal())[-1]
    assert entry.kind == "account.used" and entry.facts["by"] == "person-token"
    # using it with the person renews the mandate for later work without them
    assert run(use(reg, "assist", "anna", account.id, public, "n-3")).reference


def test_a_mandate_runs_out_unless_the_person_is_active(tmp_path: Path) -> None:
    reg, account, now = mandated(tmp_path, mandate_days=30)
    _, public = recipient_key()
    [m] = [m for m in run(reg.mandates_of(ANNA)) if m["service"] == "assist"]
    assert m["account"] == account.id and m["expires_at"]
    now[0] += 20 * 86400
    run(reg.seen(ANNA))  # the person signs in: mandates renew
    now[0] += 20 * 86400
    assert run(use(reg, "assist", "anna", account.id, public, "n-1")).reference


def test_without_a_limit_a_mandate_does_not_run_out(tmp_path: Path) -> None:
    reg, account, now = mandated(tmp_path)
    _, public = recipient_key()
    now[0] += 3650 * 86400
    assert run(use(reg, "assist", "anna", account.id, public, "n-1")).reference
    assert all(m["expires_at"] == "" for m in run(reg.mandates_of(ANNA)))


def test_the_person_ends_the_mandate_but_keeps_the_service(tmp_path: Path) -> None:
    reg, account, _ = mandated(tmp_path)
    _, public = recipient_key()
    with pytest.raises(RegistryError):
        run(reg.end_mandate(BEN, account.id, "assist"))
    run(reg.end_mandate(ANNA, account.id, "assist"))
    with pytest.raises(RegistryError):
        run(use(reg, "assist", "anna", account.id, public, "n-1"))
    assert run(use(reg, "assist", "anna", account.id, public, "n-2", by_person=True)).reference
    assert "mandate.ended" in [e.kind for e in run(reg.journal())]


def test_services_named_need_the_persons_token_always(tmp_path: Path) -> None:
    reg, account, _ = mandated(tmp_path, person_token_services=frozenset({"assist"}))
    _, public = recipient_key()
    with pytest.raises(RegistryError):
        run(use(reg, "assist", "anna", account.id, public, "n-1"))
    assert run(reg.usable("assist", "anna")) == []
    assert [a.id for a in run(reg.usable("assist", "anna", by_person=True))] == [account.id]
    assert run(use(reg, "assist", "anna", account.id, public, "n-2", by_person=True)).reference
    assert run(use(reg, "flow", "anna", account.id, public, "n-3")).reference


def test_removing_a_service_removes_its_mandate(tmp_path: Path) -> None:
    reg, account, _ = mandated(tmp_path)
    run(reg.set_services(ANNA, account.id, ["flow"]))
    assert {m["service"] for m in run(reg.mandates_of(ANNA))} == {"flow"}


def test_an_ended_mandate_stays_ended_when_the_person_comes_back(tmp_path: Path) -> None:
    reg, account, now = mandated(tmp_path, mandate_days=30)
    _, public = recipient_key()
    run(reg.end_mandate(ANNA, account.id, "assist"))
    now[0] += 3600
    run(reg.seen(ANNA))  # the person's next request renews running mandates only
    with pytest.raises(RegistryError) as seen:
        run(use(reg, "assist", "anna", account.id, public, "n-1"))
    assert seen.value.code == "CONNECT-CONSENT-MISSING"
    # working with the person's own token does not give the mandate back either
    assert run(use(reg, "assist", "anna", account.id, public, "n-2", by_person=True)).reference
    with pytest.raises(RegistryError) as used:
        run(use(reg, "assist", "anna", account.id, public, "n-3"))
    assert used.value.code == "CONNECT-CONSENT-MISSING"
    assert run(reg.usable("assist", "anna")) == []
    # the other services keep their mandates and are renewed
    assert run(use(reg, "flow", "anna", account.id, public, "n-4")).reference


def test_keeping_the_service_chosen_does_not_give_the_mandate_back(tmp_path: Path) -> None:
    reg, account, now = mandated(tmp_path, mandate_days=30)
    _, public = recipient_key()
    run(reg.end_mandate(ANNA, account.id, "assist"))
    run(reg.set_services(ANNA, account.id, list(account.services)))  # same choice again
    run(reg.seen(ANNA))
    with pytest.raises(RegistryError) as kept:
        run(use(reg, "assist", "anna", account.id, public, "n-1"))
    assert kept.value.code == "CONNECT-CONSENT-MISSING"


def test_choosing_the_service_again_gives_a_new_mandate(tmp_path: Path) -> None:
    reg, account, now = mandated(tmp_path, mandate_days=30)
    _, public = recipient_key()
    run(reg.end_mandate(ANNA, account.id, "assist"))
    run(reg.set_services(ANNA, account.id, ["flow"]))
    before = len([e for e in run(reg.journal()) if e.kind == "account.services"])
    run(reg.set_services(ANNA, account.id, ["assist", "flow"]))
    changes = [e for e in run(reg.journal()) if e.kind == "account.services"]
    assert len(changes) == before + 1
    assert changes[-1].facts == {"account": account.id, "services": "assist,flow"}
    now[0] += 20 * 86400
    run(reg.seen(ANNA))  # the new mandate is renewed like any running one
    now[0] += 20 * 86400
    assert run(use(reg, "assist", "anna", account.id, public, "n-1")).reference


def test_ending_a_mandate_the_account_does_not_have_changes_nothing(tmp_path: Path) -> None:
    reg, account, _ = mandated(tmp_path, mandate_days=30)
    _, public = recipient_key()
    run(reg.set_services(ANNA, account.id, ["flow"]))
    run(reg.end_mandate(ANNA, account.id, "assist"))
    run(reg.set_services(ANNA, account.id, ["assist", "flow"]))
    assert run(use(reg, "assist", "anna", account.id, public, "n-1")).reference
