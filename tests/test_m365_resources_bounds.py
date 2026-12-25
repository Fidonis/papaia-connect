"""The bounds of version 1 for the older text: at the limits, in the hand-over, in the lift,
in the command and in the journal."""

from __future__ import annotations

import asyncio
import json
import logging
import random
from pathlib import Path
from typing import Any

import pytest
from m365_world import World
from memory_store import MemoryStore
from person_world import PersonWorld
from test_m365_resources import break_resources, handed, make_world

from papaia_connect import main as main_module
from papaia_connect import resources_check
from papaia_connect.m365_resources import (
    LEGACY_LONG,
    LEGACY_OK,
    MAILBOXES_MAX,
    RESOURCES_MAX,
    assess,
    read_resources,
)
from papaia_connect.registry import CAUSE_WINDOW_S


def address(i: int, tail: int, extra: int = 0) -> str:
    """A valid, long address; `tail` sets the length of the domain, `extra` the local part."""
    return f"{i:03d}" + "u" * (40 + extra) + "@" + "d" * tail + "." + "e" * tail + ".example.test"


def long_list(count: int, tail: int, extra_for: int = 0) -> str:
    items = [address(i, tail, int(i < extra_for)) for i in range(count)]
    return json.dumps(items, separators=(",", ":"))


def at_the_edge() -> str:
    """100 valid addresses; the older text fits in 15360 bytes, version 1 does not."""
    for tail in range(1, 60):
        for extra_for in range(MAILBOXES_MAX + 1):
            text = long_list(MAILBOXES_MAX, tail, extra_for)
            body = {"areas": [], "mailboxes": sorted(json.loads(text)), "version": 1}
            lifted = json.dumps(body, sort_keys=True, separators=(",", ":"))
            if len(text.encode()) <= RESOURCES_MAX < len(lifted.encode()):
                return text
    raise AssertionError("no text at the edge")


def released(w: World, account: str, nonce: str) -> str:
    return handed(w, account, nonce)["resources"]


# --- the bound of 100 on the hand-over ---------------------------------------------------


@pytest.mark.parametrize("count", [MAILBOXES_MAX, MAILBOXES_MAX + 1])
def test_the_older_text_is_handed_over_with_exactly_100_and_refused_with_101(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int
) -> None:
    w, _, _, account = make_world(tmp_path, monkeypatch)
    break_resources(w, json.dumps([f"m{i}@example.test" for i in range(count)]))
    r, _ = w.use_own(account, nonce="n-1")
    if count <= MAILBOXES_MAX:
        assert r.status_code == 200, r.text
    else:
        assert r.status_code == 409 and r.json()["code"] == "CONNECT-STATE"


# --- the lift loses nothing --------------------------------------------------------------


def test_a_text_that_version_1_would_make_too_long_is_not_lifted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, _, account = make_world(tmp_path, monkeypatch)
    text = at_the_edge()
    assert len(text.encode()) <= RESOURCES_MAX
    break_resources(w, text)
    before = released(w, account, "n-1")  # the older text works
    assert assess(text)[0] == LEGACY_LONG
    assert asyncio.run(resources_check.lift(w.store, w.signer, operator="ops", reason="x")) == []
    [stored] = asyncio.run(w.store.accounts())
    assert stored.resources == text  # nothing was written
    assert released(w, account, "n-2") == before
    assert w.journal("m365.resources.lifted") == []


def test_for_every_text_reported_as_liftable_the_hand_over_is_the_same_after_the_lift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, _, account = make_world(tmp_path, monkeypatch)
    rng = random.Random(7)  # noqa: S311 - a fixed sequence for a test
    cases = [long_list(MAILBOXES_MAX, tail) for tail in range(1, 40)]
    cases += [long_list(rng.choice([1, 50, 99, 100]), rng.randrange(1, 40)) for _ in range(40)]
    cases += [at_the_edge(), '["a@example.test", "A@Example.test"]']
    lifted_some = False
    for n, text in enumerate(cases):
        break_resources(w, text)
        kind, _ = assess(text)
        before = read_resources(text)
        asyncio.run(resources_check.lift(w.store, w.signer, operator="ops", reason="x"))
        [stored] = asyncio.run(w.store.accounts())
        # Whatever happened, what the account releases is what it released, and it is readable.
        assert read_resources(stored.resources) == before and before is not None, (n, kind)
        if kind == LEGACY_OK:
            lifted_some = True
            assert stored.resources != text and len(stored.resources.encode()) <= RESOURCES_MAX
        else:
            assert stored.resources == text
    assert lifted_some
    break_resources(w, long_list(MAILBOXES_MAX, 10))
    before_text = released(w, account, "n-1")
    asyncio.run(resources_check.lift(w.store, w.signer, operator="ops", reason="x"))
    assert released(w, account, "n-2") == before_text


def test_the_lift_checks_again_right_before_it_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, _, _ = make_world(tmp_path, monkeypatch)
    break_resources(w, '["a@example.test"]')
    # The text changes after it was read and is not liftable any more: nothing is written.
    real = w.store.lift_resources
    seen: list[str] = []

    async def late(account_id: str, old: str, new: str) -> bool:
        seen.append(new)
        return await real(account_id, old, new)

    w.store.lift_resources = late  # type: ignore[method-assign]
    monkeypatch.setattr(resources_check, "liftable", lambda text: None)
    assert asyncio.run(resources_check.lift(w.store, w.signer, operator="ops", reason="x")) == []
    assert seen == []


# --- the command ---------------------------------------------------------------------------


class _Pool:
    async def close(self) -> None:
        return None


class _Db:
    pool = _Pool()


def command(
    monkeypatch: pytest.MonkeyPatch, w: World, args: list[str], *, owner: bool = True
) -> int:
    store = w.store
    store.pool = _Pool()  # type: ignore[attr-defined]

    async def connect(*a: Any, **kw: Any) -> MemoryStore:
        return store

    async def signer(env: Any, st: Any) -> Any:
        return w.signer

    monkeypatch.setattr(
        main_module.DbStore,  # type: ignore[attr-defined]
        "connect",
        connect,
    )
    monkeypatch.setattr(main_module, "signer_from_env", signer)
    env = {main_module.OWNER_URL: "postgresql://owner"} if owner else {}
    return asyncio.run(main_module.resources_command(env, args))


LIFT = ["lift", "--confirm", "--operator", "ops", "--reason", "older form"]


def test_the_command_without_confirm_only_shows_and_names_no_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    w, _, _, account = make_world(tmp_path, monkeypatch)
    break_resources(w, '["secret.person@example.test"]')
    assert command(monkeypatch, w, ["lift"]) == 0
    out = capsys.readouterr().out
    assert "dry run" in out and account in out and "secret.person" not in out
    assert command(monkeypatch, w, ["check"]) == 0
    assert "secret.person" not in capsys.readouterr().out
    [stored] = asyncio.run(w.store.accounts())
    assert stored.resources == '["secret.person@example.test"]'


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["lift", "--operator", "ops", "--reason", "x"],  # no --confirm
        ["lift", "--x", "--operator", "ops", "--reason", "x"],  # a flag in place of --confirm
        ["lift", "--confirm", "--reason", "x", "--operator", "ops"],  # wrong order
        ["lift", "--confirm", "--operator", "ops"],  # no reason
        ["lift", "--confirm", "--reason", "x"],  # no operator
        ["check", "--confirm"],
        ["drop"],
    ],
)
def test_the_command_needs_the_whole_confirmation_to_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    w, _, _, _ = make_world(tmp_path, monkeypatch)
    break_resources(w, '["a@example.test"]')
    code = command(monkeypatch, w, args)
    [stored] = asyncio.run(w.store.accounts())
    assert stored.resources == '["a@example.test"]'
    assert code in (0, 2) and (code == 2 or args[:1] in (["check"], ["lift"]))
    assert w.journal("m365.resources.lifted") == []
    assert "a@example.test" not in capsys.readouterr().out


def test_the_command_with_the_whole_confirmation_lifts_and_needs_the_owner_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    w, _, _, account = make_world(tmp_path, monkeypatch)
    break_resources(w, '["a@example.test"]')
    assert command(monkeypatch, w, LIFT, owner=False) == 1
    assert json.loads(asyncio.run(w.store.accounts())[0].resources) == ["a@example.test"]
    assert command(monkeypatch, w, LIFT) == 0
    out = capsys.readouterr().out
    assert "lifted to version 1: 1" in out and "a@example.test" not in out
    assert json.loads(asyncio.run(w.store.accounts())[0].resources)["version"] == 1
    assert [e.facts["ids"] for e in w.journal("m365.resources.lifted")] == [[account]]


# --- the tick --------------------------------------------------------------------------------


def test_a_failing_scan_does_not_stop_the_other_steps_and_the_other_way_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    persons = w.registry.persons
    assert persons is not None
    ran: list[str] = []

    async def housekeeping() -> None:
        ran.append("housekeeping")

    async def flush(*, force: bool = False) -> None:
        ran.append("flush")

    async def broken() -> None:
        raise RuntimeError("database")

    persons.housekeeping = housekeeping  # type: ignore[method-assign]
    w.registry.flush_refusals = flush  # type: ignore[method-assign]
    w.registry.scan_resources = broken  # type: ignore[method-assign]
    asyncio.run(w.registry.periodic())
    assert ran == ["flush", "housekeeping"]
    ran.clear()
    persons.housekeeping = broken  # type: ignore[method-assign]
    scanned: list[bool] = []

    async def scan() -> None:
        scanned.append(True)

    w.registry.scan_resources = scan  # type: ignore[method-assign]
    asyncio.run(w.registry.periodic())
    assert ran == ["flush"] and scanned == [True]


# --- the journal of a lasting refusal -------------------------------------------------------


class Clock:
    now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


def test_a_polling_caller_writes_one_entry_an_hour_for_a_cause_and_a_new_cause_at_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = Clock()
    w = World(tmp_path, monkeypatch, wall=clock)
    target = w.target()
    app = w.application(target)
    w.key(app)
    account = w.account(target, app)
    break_resources(w, json.dumps([f"m{i}@example.test" for i in range(150)]))
    answers = []
    for n in range(24):  # a poll every 5 minutes for two hours
        r, _ = w.use_own(account, nonce=f"n-{n}")
        answers.append(r.status_code)
        clock.now += 300
        asyncio.run(w.registry.flush_refusals())
    assert set(answers) == {409}
    entries = w.journal("m365.assertion.refused")
    assert 2 <= len(entries) <= 4, len(entries)
    assert {e.facts["cause"] for e in entries} == {"legacy-too-many"}
    counted = len(entries) + sum(int(e.facts.get("suppressed", 0)) for e in entries)
    assert counted >= 20  # nothing is lost to the count
    # Another cause is written at once, inside the hour.
    break_resources(w, "not json")
    before = len(w.journal("m365.assertion.refused"))
    r, _ = w.use_own(account, nonce="n-new")
    assert r.status_code == 409
    fresh = w.journal("m365.assertion.refused")
    assert len(fresh) == before + 1 and fresh[-1].facts["cause"] == "unreadable"
    assert CAUSE_WINDOW_S >= 3600


def test_the_periodic_log_names_the_step_the_run_and_the_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)

    async def broken() -> None:
        raise RuntimeError("tenant 00000000-0000-4000-8000-000000000001 secret-token")

    w.registry.scan_resources = broken  # type: ignore[method-assign]
    with caplog.at_level(logging.DEBUG, logger="papaia_connect.journal"):
        asyncio.run(w.registry.periodic())
        asyncio.run(w.registry.periodic())
    lines = [r.getMessage() for r in caplog.records if "periodic" in r.getMessage()]
    assert "periodic run=1 step=flush_refusals result=ok" in lines
    assert "periodic run=1 step=housekeeping result=ok" in lines
    assert "periodic run=1 step=scan_resources result=error type=RuntimeError" in lines
    assert "periodic run=2 step=scan_resources result=error type=RuntimeError" in lines
    # Only the name of the step and the type of the failure: nothing from the failure itself.
    assert "secret-token" not in caplog.text and "00000000-0000" not in caplog.text
