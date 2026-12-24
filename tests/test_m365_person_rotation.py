"""The refresh token of a connection: one exchange at a time, a write that cannot revive a
connection that ended, and what is kept when something fails."""

from __future__ import annotations

import asyncio
import random
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from person_world import OID_ANNA, OID_BERT, Browser, PersonWorld

from papaia_connect.model import CONSENT_MISSING, RegistryError
from papaia_connect.person_connections import Access, scope_of
from papaia_connect.redeemer import RefreshRequest

DAY = 86400.0


def link(table: dict[str, str]) -> Callable[[str], Awaitable[str | None]]:
    async def expected(person: str) -> str | None:
        return table.get(person)

    return expected


def make(tmp_path: Path, mp: pytest.MonkeyPatch, **kw: Any) -> tuple[PersonWorld, str]:
    kw.setdefault("expected", link({"anna": OID_ANNA, "bert": OID_BERT}))
    w = PersonWorld(tmp_path, mp, **kw)
    return w, w.connect_anna()


def grant_of(w: PersonWorld, account: str) -> Any:
    return asyncio.run(w.store.grant(account))


def test_a_refresh_stores_the_next_token_and_raises_the_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch, revoke_old=True)
    first = w.refresh_token_of(account)
    got = w.token("anna", account)
    assert isinstance(got, Access) and got.expires_in == 3599 and got.access_token not in repr(got)
    second = w.refresh_token_of(account)
    assert (
        second != first
        and second in w.replica.refresh_tokens
        and first not in w.replica.refresh_tokens
    )
    assert grant_of(w, account).generation == 2
    # The new token is the one used next: the old one is dead at the sign-in service.
    assert isinstance(w.token("anna", account), Access) and grant_of(w, account).generation == 3
    assert w.replica.requests[-1]["refresh_token"] != first
    assert w.journal("m365.grant.refreshed")[-1].facts.keys() == {"account", "application"}


def test_the_request_carries_the_granted_scopes_and_a_fresh_assertion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch)
    w.token("anna", account)
    w.token("anna", account)
    a, b = w.replica.requests[-2:]
    assert a["scope"] == scope_of(("base", "mail.read")) and a["grant_type"] == "refresh_token"
    assert a["client_assertion"] != b["client_assertion"]
    assert len(w.assertions()) >= 3  # the ceremony's certificate aside, one per request


def test_a_response_without_a_new_token_keeps_the_old_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch)
    before = w.refresh_token_of(account)
    w.replica.omit_refresh = True
    assert isinstance(w.token("anna", account), Access)
    assert w.refresh_token_of(account) == before and grant_of(w, account).generation == 1


def test_two_refreshes_at_once_make_one_exchange_and_the_other_waits_or_is_asked_to_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch, revoke_old=True, wait_s=0.3)

    async def main() -> list[Any]:
        w.replica.gate = asyncio.Event()
        first = asyncio.create_task(w.registry.persons.access_token("anna", account))  # type: ignore[union-attr]
        while w.replica.entered < 1:  # noqa: ASYNC110 - the exchange has no event to wait for
            await asyncio.sleep(0.01)
        second = asyncio.create_task(w.registry.persons.access_token("anna", account))  # type: ignore[union-attr]
        refused = await asyncio.gather(second, return_exceptions=True)
        w.replica.gate.set()
        return [*refused, await first]

    answers = asyncio.run(main())
    assert isinstance(answers[0], RegistryError) and answers[0].code == "CONNECT-RATE"
    assert isinstance(answers[1], Access)
    assert w.replica.entered == 1 and grant_of(w, account).generation == 2


def test_a_second_refresh_that_waits_long_enough_uses_the_token_the_first_stored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch, revoke_old=True, wait_s=5.0)

    async def main() -> list[Any]:
        w.replica.gate = asyncio.Event()
        calls = [
            asyncio.create_task(w.registry.persons.access_token("anna", account))  # type: ignore[union-attr]
            for _ in range(5)
        ]
        while w.replica.entered < 1:  # noqa: ASYNC110 - the exchange has no event to wait for
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.1)
        assert w.replica.entered == 1  # the others wait for the lease
        w.replica.gate.set()
        return await asyncio.gather(*calls, return_exceptions=True)

    answers = asyncio.run(main())
    assert all(isinstance(a, Access) for a in answers), answers
    # Five exchanges one after the other, none lost, none from a dead token.
    assert grant_of(w, account).generation == 6 and w.replica.entered == 5
    assert w.refresh_token_of(account) in w.replica.refresh_tokens
    assert all(r["refresh_token"] for r in w.replica.requests[-5:])


@pytest.mark.parametrize("ending", ["remove", "lock", "reconnect"])
def test_a_connection_that_ends_during_an_exchange_is_not_brought_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ending: str
) -> None:
    w, account = make(tmp_path, monkeypatch)

    async def main() -> Any:
        w.replica.gate = asyncio.Event()
        call = asyncio.create_task(w.registry.persons.access_token("anna", account))  # type: ignore[union-attr]
        while w.replica.entered < 1:  # noqa: ASYNC110 - the exchange has no event to wait for
            await asyncio.sleep(0.01)
        g = await w.store.grant(account)
        assert g is not None
        if ending == "remove":
            await w.store.delete_account(account)
        else:
            assert await w.store.end_grant(account, g.generation, None, ending)
        w.replica.gate.set()
        return (await asyncio.gather(call, return_exceptions=True))[0]

    answer = asyncio.run(main())
    assert isinstance(answer, RegistryError)  # no access token for a connection that ended
    assert answer.code == ("CONNECT-NOT-ALLOWED" if ending == "remove" else CONSENT_MISSING)
    assert account not in w.store._envelopes  # nothing stored, nothing revived
    remaining = grant_of(w, account)
    assert remaining is None or remaining.state == ending


def test_an_explicit_refusal_ends_the_connection_and_deletes_the_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch)
    for error in ("invalid_grant", "interaction_required", "consent_required"):
        w.replica.failures.append((400, error))
        assert w.token("anna", account) == CONSENT_MISSING
        assert grant_of(w, account).state == "reconnect" and account not in w.store._envelopes
        assert w.journal("m365.grant.reconnect")[-1].facts["reason"] == error
        assert w.token("anna", account) == CONSENT_MISSING  # and stays so, with no new request
        # A new connection by the person starts it again.
        w2, account = make(tmp_path / error, monkeypatch)
        w = w2
    assert all("AADSTS" not in str(e.facts) for e in w.journal())


def test_a_failure_that_is_no_explicit_refusal_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch, retry_s=0.0)
    token = w.refresh_token_of(account)
    before = len(w.replica.requests)
    for failure in (
        (503, "temporarily_unavailable"),
        (500, "server_error"),
        (401, "invalid_client"),
    ):
        w.replica.failures += [failure, failure]
        assert w.token("anna", account) == "CONNECT-KEYS"
        g = grant_of(w, account)
        assert (g.state, g.generation, g.lease_id) == ("active", 1, "")
        assert w.refresh_token_of(account) == token
    assert len(w.replica.requests) == before + 6  # one repeat each
    # The sign-in service is back: the same connection works.
    assert isinstance(w.token("anna", account), Access)


def test_a_crash_before_the_write_keeps_the_old_token_and_the_lease_ends_by_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch)
    token = w.refresh_token_of(account)
    real = w.store.store_rotated

    class Crash(BaseException):
        pass

    async def crashing(*a: Any, **kw: Any) -> bool:
        raise Crash

    w.store.store_rotated = crashing  # type: ignore[method-assign]
    with pytest.raises(Crash):
        asyncio.run(w.registry.persons.access_token("anna", account))  # type: ignore[union-attr]
    w.store.store_rotated = real  # type: ignore[method-assign]
    assert w.refresh_token_of(account) == token and grant_of(w, account).lease_id
    # The lease of a dead exchange blocks for thirty seconds, no longer.
    assert w.token("anna", account) == "CONNECT-RATE" or isinstance(
        w.token("anna", account), Access
    )
    w.clock.now += 31
    assert isinstance(w.token("anna", account), Access)


def test_a_connection_unused_for_the_idle_period_must_be_made_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch, idle_days=30)
    w.clock.now += 29 * DAY
    assert isinstance(w.token("anna", account), Access)
    w.clock.now += 31 * DAY
    before = len(w.replica.requests)
    assert w.token("anna", account) == CONSENT_MISSING
    assert grant_of(w, account).state == "reconnect" and account not in w.store._envelopes
    assert len(w.replica.requests) == before  # not even tried at Microsoft
    assert w.journal("m365.grant.reconnect")[-1].facts["reason"] == "idle"


def test_the_checks_before_an_exchange(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    w, account = make(tmp_path, monkeypatch, exchanges_per_hour=2)
    assert w.token("bert", account) == "CONNECT-NOT-ALLOWED"  # another person's connection
    assert w.token("anna", "nope") == "CONNECT-NOT-ALLOWED"
    assert w.token("anna", account, ("mail.write",)) == "CONNECT-NOT-ALLOWED"  # class not granted
    assert not w.replica.requests[1:]
    assert isinstance(w.token("anna", account, ("mail.read",)), Access)
    assert isinstance(w.token("anna", account), Access)
    assert w.token("anna", account) == "CONNECT-RATE"  # the third within the hour
    w.registry.clock = lambda: time.monotonic() + 7200.0
    assert isinstance(w.token("anna", account), Access)
    asyncio.run(w.registry.hold_service("svc-m365-graph", "m365"))
    assert w.token("anna", account) == "CONNECT-SERVICE-HELD"
    asyncio.run(w.registry.store.drop_hold("m365"))
    asyncio.run(w.store.set_person_lock(True, "ops", "test", 0.0))
    assert w.token("anna", account) == "CONNECT-STATE"


def test_a_connection_that_waits_for_the_persons_confirmation_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _ = make(tmp_path, monkeypatch, expected=link({"anna": OID_ANNA}))
    # Bert connects without a link: pending-confirm.
    assert Browser(w, "bert", OID_BERT).connect("bert") == "confirm"
    account = next(g.account_id for g in w.grants() if g.person == "bert")
    assert w.token("bert", account) == "CONNECT-STATE"


def test_a_key_change_while_a_token_rotates_never_writes_the_old_token_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch, revoke_old=True)
    old = w.store._envelopes[account]
    assert isinstance(w.token("anna", account), Access)
    rotated = w.refresh_token_of(account)
    resealed = asyncio.run(
        __import__("papaia_connect.crypto", fromlist=["x"]).seal_values(
            w.registry.keys, account, w.target_id, {"refresh_token": "OLD"}
        )
    )
    assert not asyncio.run(w.store.swap_envelope(old, resealed))  # the stored one moved on
    assert w.refresh_token_of(account) == rotated
    # A reseal for a connection that ended does not bring its token back.
    g = grant_of(w, account)
    assert asyncio.run(w.store.end_grant(account, g.generation, None, "reconnect"))
    current = w.store._envelopes.get(account)
    assert current is None
    assert (
        not asyncio.run(w.store.swap_envelope(old, resealed)) and account not in w.store._envelopes
    )


def test_a_key_change_re_encrypts_a_connection_and_it_still_works(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch)
    before = w.store._envelopes[account]
    token = w.refresh_token_of(account)
    count, _ = asyncio.run(w.registry.rotate_keys())
    assert count >= 1 and w.store._envelopes[account].kid != before.kid
    assert w.refresh_token_of(account) == token and isinstance(w.token("anna", account), Access)


class Crash(BaseException):
    """A process that dies: nothing after the point runs, no cleanup."""


POINTS = ("before_exchange", "after_exchange", "before_write", "after_write")


def _script(seed: int) -> list[tuple[str, str]]:
    rng = random.Random(seed)  # noqa: S311 - a reproducible script
    ops = ["call"] * 6 + ["crash"] * 5 + ["tick"] * 3 + ["lock", "reconnect", "remove", "call"]
    return [(op, rng.choice(POINTS)) for op in (rng.choice(ops) for _ in range(25))]


@pytest.mark.parametrize("revoke_old", [False, True])
def test_whatever_crashes_and_ends_the_stored_token_is_never_an_old_one_and_never_revived(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, revoke_old: bool
) -> None:
    for seed in range(40):
        w, account = make(
            tmp_path / f"s{seed}-{revoke_old}",
            monkeypatch,
            revoke_old=revoke_old,
            wait_s=0.0,
            retry_s=0.0,
        )
        w.config = w.config  # the world's config is the registry's
        run_script(w, account, seed, revoke_old=revoke_old)


def run_script(w: PersonWorld, account: str, seed: int, *, revoke_old: bool) -> None:  # noqa: PLR0915
    persons = w.registry.persons
    assert persons is not None
    real_refresh, real_write = persons.redeemer.refresh, w.store.store_rotated
    point: list[str | None] = [None]
    committed = [0]
    issued_order: list[str] = [w.refresh_token_of(account)]  # every token ever stored, in order
    ended = [False]

    async def refresh(request: RefreshRequest) -> Any:
        if point[0] == "before_exchange":
            raise Crash
        tokens = await real_refresh(request)
        if point[0] == "after_exchange":
            raise Crash
        return tokens

    async def write(*a: Any, **kw: Any) -> bool:
        if point[0] == "before_write":
            raise Crash
        done = await real_write(*a, **kw)
        committed[0] += int(done)
        if point[0] == "after_write":
            raise Crash
        return done

    persons.redeemer.refresh = refresh  # type: ignore[method-assign]
    w.store.store_rotated = write  # type: ignore[method-assign]
    lost_chain = False
    for step, (op, where) in enumerate(_script(seed)):
        point[0] = where if op == "crash" else None
        if op == "tick":
            w.clock.now += 31
        elif op in ("lock", "reconnect"):
            g = grant_of(w, account)
            if (
                g is not None
                and g.state == "active"
                and asyncio.run(
                    w.store.end_grant(
                        account, g.generation, None, "locked" if op == "lock" else "reconnect"
                    )
                )
            ):
                ended[0] = True
        elif op == "remove":
            asyncio.run(w.store.delete_account(account))
            ended[0] = True
        else:
            try:
                got = w.token("anna", account)
            except Crash:
                got = "crash"
                if revoke_old and where in ("after_exchange", "before_write"):
                    lost_chain = True
            if got == CONSENT_MISSING and not ended[0]:
                # Only a refusal by the sign-in service ends a live connection by itself.
                assert revoke_old and lost_chain, (seed, step)
                lost_chain = False
                ended[0] = True
        point[0] = None
        g = grant_of(w, account)
        envelope = w.store._envelopes.get(account)
        context = (seed, step, op, where)
        if g is None or g.state != "active":
            assert envelope is None, context  # nothing revived, nothing left behind
            continue
        assert not ended[0], context
        assert envelope is not None, context
        assert g.generation == 1 + committed[0], context
        stored = w.refresh_token_of(account)
        if stored not in issued_order:
            issued_order.append(stored)
        # Never an older token than one stored before.
        assert issued_order.index(stored) == len(issued_order) - 1, context
        if not revoke_old or not lost_chain:
            assert stored in w.replica.refresh_tokens, context
    persons.redeemer.refresh = real_refresh  # type: ignore[method-assign]
    w.store.store_rotated = real_write  # type: ignore[method-assign]
