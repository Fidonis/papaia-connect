"""A call the quota refuses did nothing: it leaves no nonce behind and may be sent again."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from test_m365_handover import make

from papaia_connect.m365 import Quota

TWO = Quota(rate_application=2, rate_caller=100, ceiling_application=1000, ceiling_caller=1000)


def test_a_call_refused_by_the_rate_leaves_no_nonce_and_may_come_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch, quota=TWO)
    assert [w.use_own(account, nonce=f"n{i}")[0].status_code for i in range(2)] == [200, 200]
    for i in range(20):
        refused = w.use_own(account, nonce=f"refused-{i}")[0]
        assert (refused.status_code, refused.json()["code"]) == (429, "CONNECT-RATE")
    assert len(w.store._nonces) == 2  # the two that were served, not the twenty refused
    # after the window the very nonce of a refused call is taken, as it is new
    now = [w.store.attempt_clock() + 61]
    w.store.attempt_clock = lambda: now[0]
    assert w.use_own(account, nonce="refused-3")[0].status_code == 200
    assert len(w.store._nonces) == 3


def test_a_nonce_that_was_served_is_still_refused_when_the_call_is_sent_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch, quota=TWO)
    assert w.use_own(account, nonce="once")[0].status_code == 200
    again = w.use_own(account, nonce="once")[0]
    assert (again.status_code, again.json()["code"]) == (400, "CONNECT-INVALID")
    assert len(w.assertions()) == 1  # nothing was signed for the second one


def test_two_identical_calls_at_once_are_signed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from m365_world import SVC  # noqa: PLC0415 - the names below belong to this one test
    from papaia_connect.model import RegistryError  # noqa: PLC0415
    from papaia_connect.sealing import recipient_key  # noqa: PLC0415

    w, _, account = make(tmp_path, monkeypatch, quota=TWO)

    async def one() -> str:
        _, public = recipient_key()
        try:
            await w.registry.use_own("m365", SVC, account, public, "same")
        except RegistryError as exc:
            return exc.code
        return "ok"

    async def go() -> list[str]:
        return list(await asyncio.gather(*[one() for _ in range(2)]))

    assert sorted(asyncio.run(go())) == ["CONNECT-INVALID", "ok"]
    assert len(w.assertions()) == 1


def test_old_attempts_stay_until_they_are_purged_and_do_not_count_meanwhile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch, quota=TWO)
    t0 = w.store.attempt_clock()
    for i in range(2):
        assert w.use_own(account, nonce=f"a{i}")[0].status_code == 200
    now = [t0 + 3 * 3600]  # far past the longest window
    w.store.attempt_clock = lambda: now[0]
    assert w.use_own(account, nonce="late")[0].status_code == 200
    assert len(w.store.attempts) == 3  # an attempt does not clean up
    assert asyncio.run(w.store.purge_attempts(2 * 3600, 100)) == 2
    assert len(w.store.attempts) == 1
