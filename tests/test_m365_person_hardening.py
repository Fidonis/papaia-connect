"""What a stranger who knows only the name of a process cannot do, the limit per person across
replicas, what is kept when a rotated token is too long, and the lifetime of a connection
nobody confirmed."""

from __future__ import annotations

import asyncio
import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import jwt
import person_store_checks
import pytest
from memory_store import MemoryStore
from papaia_kit.halt import HaltGuard
from person_world import COOKIE, OID_ANNA, OID_BERT, Browser, PersonWorld
from test_m365_person_rotation import grant_of, link, make
from test_m365_signin import CLIENT, OID, TENANT, digest, env, run
from test_m365_signin import make as make_replica

from papaia_connect import registry
from papaia_connect.idtoken import IdTokenError, validate_platform
from papaia_connect.m365 import Quota
from papaia_connect.model import RegistryError
from papaia_connect.person_config import PersonsConfig, persons_config
from papaia_connect.person_connections import (
    UNPROVEN_LOGGED,
    UNPROVEN_LOGGED_PER_MINUTE,
    UNPROVEN_TRACKED,
    Access,
    PersonConnections,
    pending_id_of,
)

DAY = 86400.0
STRANGER_STATE = "{id}.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


def _process_id(url: str) -> str:
    ticket = parse_qs(urlsplit(url).query)["ticket"][0]
    pid = pending_id_of(ticket)
    assert pid is not None
    return pid


# --- a stranger who knows the name of a process -------------------------------------------


def test_a_stranger_with_only_the_name_of_a_process_ends_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    started = w.start().json()["start_url"]
    pid = _process_id(started)
    victim = Browser(w, "anna", OID_ANNA)
    location = victim.step_start(started)
    state2 = parse_qs(urlsplit(location).query)["state"][0]
    assert state2.startswith(pid)
    stranger = STRANGER_STATE.format(id=pid)
    # The name is in every address; with it and no secret, nothing is ended or changed.
    for url in (
        f"/api/v1/m365/connect/session?code=x&state={stranger}",
        f"/api/v1/m365/connect/session?error=login_required&state={stranger}",
        f"/api/v1/m365/connect/callback?code=x&state={stranger}",
    ):
        for cookies in ({}, {COOKIE: "guess"}, dict(victim.cookies)):
            r = w.raw(url, cookies)
            assert r.status_code == 303
    assert w.pending() == 1
    # The person whose process it is goes on and connects.
    back = victim.get(victim.step_platform(location)).headers["location"]
    done = victim.get(victim.step_microsoft(back)).headers["location"]
    assert victim.word(done) in ("confirm", "connected") and len(w.grants()) == 1


def test_the_secret_of_the_process_with_a_wrong_cookie_still_ends_it_and_asks_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    victim = Browser(w, "anna", OID_ANNA)
    location = victim.step_start(w.start().json()["start_url"])
    victim.cookies[COOKIE] = "not-the-cookie"
    back = victim.get(victim.step_platform(location))
    assert victim.word(back.headers["location"]) == "session"
    # The right state with a wrong cookie ends the process, and the platform was not asked.
    assert w.pending() == 0 and w.platform.checked == 0 and w.replica.requests == []


def test_many_calls_without_the_secret_are_not_logged_without_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    started = w.start().json()["start_url"]
    pid = _process_id(started)
    stranger = STRANGER_STATE.format(id=pid)
    with caplog.at_level(logging.WARNING, logger="papaia_connect.persons"):
        for _ in range(30):
            w.raw(f"/api/v1/m365/connect/session?code=x&state={stranger}")
    assert w.pending() == 1
    warnings = [r for r in caplog.records if r.name == "papaia_connect.persons"]
    assert len(warnings) == UNPROVEN_LOGGED
    assert pid not in caplog.text
    # The process still works for its person after the calls.
    assert Browser(w, "anna", OID_ANNA).step_start(started)


def test_invented_names_cannot_flood_the_log_or_the_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    persons = w.registry.persons
    assert persons is not None
    with caplog.at_level(logging.WARNING, logger="papaia_connect.persons"):
        for i in range(UNPROVEN_TRACKED + 500):
            name = f"{i:032x}"
            w.raw(f"/api/v1/m365/connect/session?code=x&state={name}.{'A' * 43}")
    lines = [r for r in caplog.records if r.name == "papaia_connect.persons"]
    assert len(lines) == UNPROVEN_LOGGED_PER_MINUTE
    # What the table keeps is bounded, and every call was counted.
    assert len(persons._unproven_calls) == UNPROVEN_TRACKED  # noqa: SLF001
    assert persons.outcomes["unproven"] == UNPROVEN_TRACKED + 500


# --- the check of the platform's id token ------------------------------------------------


def test_the_id_token_of_the_platform_must_carry_the_nonce_asked_for() -> None:
    replica, redeemer = make_replica()
    issuer = f"https://login.microsoftonline.com/{TENANT}/v2.0"

    async def keys(kid: str):  # type: ignore[no-untyped-def]
        return await redeemer.signing_key(TENANT, kid)

    def check(token: str) -> str:
        return str(
            run(
                validate_platform(
                    token,
                    keys,
                    issuer=issuer,
                    client_id=CLIENT,
                    nonce_digest=digest("n1"),
                    digest=digest,
                )
            )
        )

    assert check(replica.id_token(OID, "n1")) == f"pair-{OID}"
    for other in ("n2", ""):
        with pytest.raises(IdTokenError):
            check(replica.id_token(OID, other))
    no_nonce = replica.id_token(OID, "n1")
    claims = _without(no_nonce, replica, "nonce")
    with pytest.raises(IdTokenError):
        check(claims)


def _without(token: str, replica, claim: str) -> str:  # type: ignore[no-untyped-def]
    body = jwt.decode(token, options={"verify_signature": False})
    body.pop(claim)
    return jwt.encode(body, replica.key, algorithm="RS256", headers={"kid": "k1"})


# --- the limit per person is in the database ---------------------------------------------


def _replica_of(w: PersonWorld) -> PersonConnections:
    """Another process on the same database: its own memory, the same store."""
    return PersonConnections(
        w.registry, w.config, w.redeemer, w.platform, expected_oid=link({"anna": OID_ANNA})
    )


def test_the_limit_per_person_holds_across_replicas_and_a_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch, exchanges_per_hour=3)
    first, second = w.registry.persons, _replica_of(w)
    assert first is not None

    async def one(replica: PersonConnections) -> object:
        try:
            return await replica.access_token("anna", account)
        except RegistryError as exc:
            return exc.code

    async def go() -> list[object]:
        got = [await one(first), await one(second), await one(first)]
        got.append(await one(second))  # the fourth in the hour, on the replica that saw one
        got.append(await one(_replica_of(w)))  # a restart: a process that saw none
        return got

    got = asyncio.run(go())
    assert all(isinstance(g, Access) for g in got[:3])
    assert got[3:] == ["CONNECT-RATE", "CONNECT-RATE"]
    # Only the exchanges made are counted: the hour passes and the person may go on.
    w.clock.now += 3601
    assert isinstance(asyncio.run(one(second)), Access)


def test_the_count_of_a_refused_person_does_not_use_up_the_limit_of_another(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch, exchanges_per_hour=1)
    assert isinstance(w.token("anna", account), Access)
    assert w.token("anna", account) == "CONNECT-RATE"
    other = w.connect_anna("bert", OID_BERT)
    assert isinstance(w.token("bert", other), Access)


def test_housekeeping_drops_old_counts_and_ends_connections_nobody_confirmed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch, confirm_days=7, expected=link({"bert": OID_BERT}))
    assert Browser(w, "anna", OID_ANNA).connect() == "confirm"
    [grant] = w.grants()
    token = w.refresh_token_of(grant.account_id)
    assert token
    persons = w.registry.persons
    assert persons is not None
    w.clock.now += 6 * DAY
    asyncio.run(persons.housekeeping())
    assert [g.state for g in w.grants()] == ["pending-confirm"]
    w.clock.now += 2 * DAY
    asyncio.run(persons.housekeeping())
    # The connection ends with its token; the journal names the account, not the person's.
    assert w.grants() == [] and asyncio.run(w.store.envelope(grant.account_id)) is None
    [entry] = w.journal("m365.grant.revoked")
    assert entry.facts["by"] == "expired" and entry.facts["account"] == grant.account_id
    # A confirmed connection is not touched.
    other = w.connect_anna("bert", OID_BERT)
    assert grant_of(w, other).state == "active"
    w.clock.now += 30 * DAY
    asyncio.run(persons.housekeeping())
    assert len(w.grants()) == 1


def test_a_connection_is_unconfirmed_to_the_last_second_of_its_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch, confirm_days=7)
    assert Browser(w, "anna", OID_ANNA).connect() == "confirm"
    persons = w.registry.persons
    assert persons is not None
    start = w.clock.now
    w.clock.now = start + 7 * DAY - 1
    asyncio.run(persons.housekeeping())
    assert len(w.grants()) == 1
    w.clock.now = start + 7 * DAY  # exactly the time: it ends
    asyncio.run(persons.housekeeping())
    assert w.grants() == []


def test_a_person_who_confirms_while_the_old_ones_are_ended_keeps_the_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch, confirm_days=7)
    assert Browser(w, "anna", OID_ANNA).connect() == "confirm"
    [grant] = w.grants()
    persons = w.registry.persons
    assert persons is not None
    w.clock.now += 8 * DAY
    real = w.store.grants

    async def read_then_confirm() -> list[object]:
        seen = await real()  # housekeeping has read the list: the connection is unconfirmed
        assert await w.store.confirm_grant(grant.account_id)  # and now the person confirms
        return list(seen)

    w.store.grants = read_then_confirm  # type: ignore[method-assign,assignment]
    asyncio.run(persons.housekeeping())
    w.store.grants = real  # type: ignore[method-assign]
    kept = grant_of(w, grant.account_id)
    assert kept is not None and kept.state == "active"
    assert asyncio.run(w.store.envelope(grant.account_id)) is not None
    assert w.journal("m365.grant.revoked") == []


# --- a rotated token that is too long is not kept ----------------------------------------


def test_a_rotated_token_that_is_too_long_is_not_stored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch)
    before = w.refresh_token_of(account)
    w.replica.refresh_pad = 9000  # longer than the limit
    assert isinstance(w.token("anna", account), Access)
    # The old token stays, the lease is gone, and the connection works on.
    assert w.refresh_token_of(account) == before
    g = grant_of(w, account)
    assert g.lease_id == "" and g.generation == 1
    w.replica.refresh_pad = 0
    assert isinstance(w.token("anna", account), Access)
    assert w.refresh_token_of(account) != before and grant_of(w, account).generation == 2


# --- every assertion is journalled with its jti ------------------------------------------


def test_every_assertion_for_a_person_is_journalled_with_its_jti(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, account = make(tmp_path, monkeypatch)
    assert isinstance(w.token("anna", account), Access)
    entries = w.journal("m365.assertion.signed")
    assert len(entries) == 2  # the code exchange and the refresh
    assert "account" not in entries[0].facts and entries[1].facts["account"] == account
    sent = [r["client_assertion"] for r in w.replica.requests]
    jtis = [jwt.decode(t, options={"verify_signature": False})["jti"] for t in sent]
    assert [e.facts["jti"] for e in entries] == jtis
    assert all(
        e.facts.keys() >= {"application", "jti", "key", "key_version", "alg"} for e in entries
    )
    assert all(t not in str([e.facts for e in entries]) for t in sent)


# --- the properties of the store, here against the in-memory store -------------------------


def test_the_store_consumes_a_process_only_in_its_phase_and_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    asyncio.run(person_store_checks.pending_phase_and_time(w.store, w.app_id))


def test_the_store_rotates_only_for_the_lease_and_the_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    asyncio.run(
        person_store_checks.rotation_needs_lease_and_generation(
            w.store, w.registry.keys, w.target_id, w.app_id
        )
    )


def test_the_store_deletes_only_what_is_unconfirmed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    asyncio.run(
        person_store_checks.only_the_unconfirmed_are_deleted(
            w.store, w.registry.keys, w.target_id, w.app_id
        )
    )


def test_the_store_takes_the_states_of_the_schema_and_no_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    asyncio.run(
        person_store_checks.the_states_are_those_of_the_schema(
            w.store, w.registry.keys, w.target_id, w.app_id
        )
    )
    asyncio.run(person_store_checks.the_phases_are_those_of_the_schema(w.store, w.app_id))


def test_the_store_stops_a_connection_that_began_before_a_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    asyncio.run(
        person_store_checks.a_removal_stops_the_connections_that_began_before_it(w.store, w.signer)
    )


def test_the_store_knows_an_identity_by_tenant_and_object_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    asyncio.run(
        person_store_checks.an_identity_is_the_tenant_and_the_object_id(
            w.store, w.registry.keys, w.target_id, w.app_id
        )
    )


def test_the_store_takes_a_client_nonce_once() -> None:
    asyncio.run(person_store_checks.a_nonce_is_taken_once([MemoryStore()]))


# --- the signatures of persons ---------------------------------------------------------------


def test_a_halt_set_while_the_key_service_signs_stops_the_assertion_of_a_person(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "state"
    folder.mkdir()
    (folder / "halt.json").write_text(
        '{"active": false, "by": "host:ops", "reason": "test", "since": 1790000000}'
    )
    w = PersonWorld(tmp_path, monkeypatch, halt=HaltGuard(folder))
    original = w.rsa.sign

    async def sign_then_halt(*args: Any, **kw: Any) -> bytes:
        made = await original(*args, **kw)
        (folder / "halt.json").write_text(
            '{"active": true, "by": "host:ops", "reason": "test", "since": 1790000001}'
        )
        return made

    monkeypatch.setattr(w.rsa, "sign", sign_then_halt)
    application = asyncio.run(w.store.application(w.app_id))
    assert application is not None
    with pytest.raises(RegistryError) as raised:
        asyncio.run(w.registry.person_assertion(application, "anna"))
    assert raised.value.code == "PK-HALT-001"


def test_the_signatures_of_persons_are_counted_like_those_of_teams(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch, expected=link({"anna": OID_ANNA}))
    assert Browser(w, "anna", OID_ANNA).connect() == "connected"
    counted = [caller for _, caller, _ in w.store.attempts]
    assert counted and set(counted) == {"person:anna"}  # shown apart from the service accounts


def test_the_start_of_a_connection_has_a_rate_per_person(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch, exchanges_per_hour=2)
    assert [w.start("anna").status_code for _ in range(2)] == [200, 200]
    refused = w.start("anna")
    assert refused.status_code != 200 and refused.json()["code"] == "CONNECT-RATE"
    assert w.start("bert").status_code == 200  # another person is not held back
    w.clock.now += 3601
    assert w.start("anna").status_code == 200


def test_the_rate_per_person_is_on_by_default_and_off_only_when_set_to_zero(
    caplog: pytest.LogCaptureFixture,
) -> None:
    assert PersonsConfig().exchanges_per_hour == 60
    assert persons_config(env()).exchanges_per_hour == 60
    with caplog.at_level(logging.WARNING):
        assert persons_config(env()).exchanges_per_hour == 60
    assert "unlimited" not in caplog.text
    with caplog.at_level(logging.WARNING):
        config = persons_config(env(CONNECT_M365_PERSON_EXCHANGES_PER_HOUR="0"))
    assert config.exchanges_per_hour == 0
    assert "CONNECT_M365_PERSON_EXCHANGES_PER_HOUR" in caplog.text and "unlimited" in caplog.text


def _flood(w: PersonWorld, person: str, times: int) -> list[str]:
    """Assertions asked for one person; what each got: "ok" or the code of the refusal."""
    application = asyncio.run(w.store.application(w.app_id))
    assert application is not None
    got = []
    for _ in range(times):
        try:
            asyncio.run(w.registry.person_assertion(application, person))
            got.append("ok")
        except RegistryError as exc:
            got.append(exc.code)
    return got


def _team_account(w: PersonWorld) -> str:
    app = w.application(w.target_id, client="10000000-0000-4000-8000-0000000000aa")
    w.key(app)
    return w.account(w.target_id, app)


def test_a_person_who_asks_too_often_gets_the_rate_and_never_holds_the_team_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    team = _team_account(w)
    got = _flood(w, "anna", 400)  # far past any rate and any ceiling of one person
    assert got[0] == "ok" and set(got) == {"ok", "CONNECT-RATE"}
    assert asyncio.run(w.store.holds()) == set()
    assert w.use_own(team)[0].status_code == 200  # the hand-over of the team goes on


def test_persons_asking_for_hours_at_the_pace_of_the_rate_never_hold_the_team_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    team = _team_account(w)
    now = [w.store.attempt_clock()]
    w.store.attempt_clock = lambda: now[0]
    for _ in range(60):  # an hour, a minute at a time, six persons each asking ten times
        for person in ("p1", "p2", "p3", "p4", "p5", "p6"):
            _flood(w, person, 10)
        now[0] += 60
    assert asyncio.run(w.store.holds()) == set()
    assert w.use_own(team)[0].status_code == 200


def test_a_person_who_asks_too_often_does_not_starve_another(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    assert "CONNECT-RATE" in _flood(w, "anna", 400)
    assert _flood(w, "bert", 3) == ["ok", "ok", "ok"]


def test_the_ceiling_of_the_person_application_is_out_of_reach_of_one_person() -> None:
    quota = registry.PERSON_QUOTA
    assert quota.ceiling_application >= 20 * quota.ceiling_caller
    assert quota.rate_application >= 20 * quota.rate_caller


def test_the_redemption_of_a_code_has_its_own_rate_per_person(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch, exchanges_per_hour=2, expected=link({"anna": OID_ANNA}))
    now = w.clock.now
    for _ in range(2):  # the redemptions of this person in the hour are used up
        assert asyncio.run(w.store.take_exchange("redeem:anna", now, 3600.0, 2))
    assert Browser(w, "anna", OID_ANNA).connect() == "failed"
    assert w.grants() == []
    w.clock.now += 3601
    assert Browser(w, "anna", OID_ANNA).connect() == "connected"


def test_a_refused_start_says_when_to_come_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch, exchanges_per_hour=1)
    assert w.start("anna").status_code == 200
    refused = w.start("anna")
    body = refused.json()
    assert refused.status_code == 429 and body["code"] == "CONNECT-RATE"
    assert body["retryable"] is True and 1 <= body["retry_after"] <= 3600
    assert refused.headers["retry-after"] == str(body["retry_after"])


def _ask(
    w: PersonWorld, person: str, times: int, per_minute: int, minutes: int
) -> tuple[list[str], list[float], float]:
    """`times` assertions a minute for `minutes` minutes, the clock moving on; all answers."""
    now = w.store.attempt_clock
    start = now()
    clock = [start]
    w.store.attempt_clock = lambda: clock[0]
    got: list[str] = []
    for _ in range(minutes):
        got += _flood(w, person, min(times, per_minute))
        clock[0] += 60
    return got, clock, start


def test_refused_attempts_do_not_count_so_a_person_is_served_again_after_the_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    ceiling = registry.PERSON_QUOTA.ceiling_caller
    # 30 a minute for 20 minutes: the first ten minutes use up the ceiling, the next ten are
    # refused, and the person keeps asking all the time
    got, clock, start = _ask(w, "anna", 30, 30, 20)
    assert got.count("ok") == ceiling and got[-1] == "CONNECT-RATE"
    # When the served minutes have left the window, what was refused in between must not
    # be what keeps the person out.
    clock[0] = start + 4150
    assert _flood(w, "anna", 1) == ["ok"]


def test_the_ceiling_of_one_person_is_300_an_hour(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    got, _, _ = _ask(w, "anna", 29, 29, 12)
    assert got.count("ok") == 300 and got.count("CONNECT-RATE") == 12 * 29 - 300


def test_the_ceiling_of_the_person_application_refuses_everyone_but_does_not_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    small = Quota(
        rate_s=60, rate_application=1000, rate_caller=1000, ceiling_s=3600,
        ceiling_application=5, ceiling_caller=1000,
    )  # fmt: skip
    monkeypatch.setattr(registry, "PERSON_QUOTA", small)
    w = PersonWorld(tmp_path, monkeypatch)
    assert _flood(w, "anna", 3) == ["ok"] * 3
    assert _flood(w, "bert", 4) == ["ok", "ok", "CONNECT-RATE", "CONNECT-RATE"]
    assert asyncio.run(w.store.holds()) == set()


def test_a_setting_above_what_the_fixed_quota_allows_is_warned_about(
    caplog: pytest.LogCaptureFixture,
) -> None:
    fit = registry.PERSON_QUOTA.ceiling_caller // 2  # an exchange may sign twice
    with caplog.at_level(logging.WARNING):
        persons_config(env(CONNECT_M365_PERSON_EXCHANGES_PER_HOUR=str(fit)))
    assert "fixed quota" not in caplog.text
    with caplog.at_level(logging.WARNING):
        persons_config(env(CONNECT_M365_PERSON_EXCHANGES_PER_HOUR=str(fit + 1)))
    assert "CONNECT_M365_PERSON_EXCHANGES_PER_HOUR" in caplog.text and "fixed quota" in caplog.text


def _metrics(w: PersonWorld) -> str:
    return asyncio.run(w.registry.m365_metrics())


def test_refused_signatures_of_persons_are_counted_never_by_person(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    got = _flood(w, "anna-secret-subject", 40)
    refused = got.count("CONNECT-RATE")
    assert refused > 0
    text = _metrics(w)
    assert (
        f'connect_m365_person_signatures_refused_total{{reason="person_minute"}} {refused}' in text
    )
    assert "anna-secret-subject" not in text


BIG = 10**6
REASONS = ("person_minute", "person_hour", "application_minute", "application_hour")


@pytest.mark.parametrize(
    ("reason", "quota"),
    [
        (
            "person_minute",
            Quota(60, BIG, 1, 3600, BIG, BIG),
        ),
        (
            "person_hour",
            Quota(60, BIG, BIG, 3600, BIG, 1),
        ),
        (
            "application_minute",
            Quota(60, 1, BIG, 3600, BIG, BIG),
        ),
        (
            "application_hour",
            Quota(60, BIG, BIG, 3600, 1, BIG),
        ),
    ],
)
def test_a_refusal_is_counted_under_the_limit_that_caused_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: str, quota: Quota
) -> None:
    monkeypatch.setattr(registry, "PERSON_QUOTA", quota)
    w = PersonWorld(tmp_path, monkeypatch)
    assert _flood(w, "anna", 1) == ["ok"]
    assert _flood(w, "anna" if reason.startswith("person") else "bert", 1) == ["CONNECT-RATE"]
    text = _metrics(w)
    for each in REASONS:
        n = 1 if each == reason else 0
        assert f'connect_m365_person_signatures_refused_total{{reason="{each}"}} {n}' in text


def test_refusals_of_persons_leave_a_few_log_lines_without_the_person(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    with caplog.at_level(logging.WARNING, logger="papaia_connect"):
        _flood(w, "anna-secret-subject", 400)
    lines = [r.getMessage() for r in caplog.records if "refused" in r.getMessage()]
    assert 1 <= len(lines) <= 2  # a burst makes one line, not one per refusal
    assert all("anna-secret-subject" not in line and "person" in line for line in lines)


def test_the_alert_rule_is_for_the_hourly_ceiling_only_and_matches_the_metric(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rules = (Path(__file__).parent.parent / "deploy" / "alerts" / "m365.rules.yaml").read_text()
    block = rules[rules.index("alert: ConnectM365PersonApplicationQuotaReached") :]
    match = re.search(
        r"expr: (?:>-)?\s*sum\(increase\((connect_m365_person_signatures_refused_total\{[^}]*\})",
        block,
    )
    assert match is not None  # summed over the replicas: one message
    selector = re.sub(r"\s+", "", match.group(1))
    assert 'reason="application_hour"' in selector
    assert re.search(r"\n\s+for: \d+m", block.split("- alert:")[0]) is not None
    monkeypatch.setattr(registry, "PERSON_QUOTA", Quota(60, BIG, BIG, 3600, 1, BIG))
    w = PersonWorld(tmp_path, monkeypatch)
    _flood(w, "anna", 1)
    _flood(w, "bert", 1)
    # the series the rule selects exists in what the scraper reads, with a value above zero
    name, labels = selector.rstrip("}").split("{")
    line = next(ln for ln in _metrics(w).splitlines() if ln.startswith(name) and labels in ln)
    assert float(line.rsplit(" ", 1)[1]) >= 1
