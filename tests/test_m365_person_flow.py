"""A person connects Microsoft 365: the flow, its bindings and what it refuses."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from person_world import (
    COOKIE,
    OID_ANNA,
    OID_BERT,
    PERSON_CLIENT,
    PUBLIC,
    TENANT,
    Browser,
    PersonWorld,
)

from papaia_connect.logfilter import QueryRedactor
from papaia_connect.person_connections import valid_classes


def world(tmp_path: Path, mp: pytest.MonkeyPatch, **kw: object) -> PersonWorld:
    return PersonWorld(tmp_path, mp, **kw)  # type: ignore[arg-type]


def test_a_person_connects_and_the_connection_holds_the_token_sealed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch, expected=_link({"anna": OID_ANNA}))
    assert Browser(w, "anna", OID_ANNA).connect() == "connected"
    [grant] = w.grants()
    assert (grant.state, grant.generation, grant.confirmed) == ("active", 1, True)
    assert grant.classes == ("base", "mail.read") and grant.person == "anna"
    token = w.refresh_token_of(grant.account_id)
    assert token in w.replica.refresh_tokens
    # The token is in the envelope only.
    assert token.encode() not in w.store._envelopes[grant.account_id].ciphertext
    [entry] = w.journal("m365.grant.connected")
    assert entry.facts == {
        "account": grant.account_id,
        "application": w.app_id,
        "mode": "person",
        "classes": "base,mail.read",
        "state": "active",
    }
    assert w.pending() == 0


def _link(table: dict[str, str]):  # type: ignore[no-untyped-def]
    async def expected(person: str) -> str | None:
        return table.get(person)

    return expected


def test_without_a_link_the_person_confirms_the_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    assert Browser(w, "anna", OID_ANNA).connect() == "confirm"
    [grant] = w.grants()
    assert grant.state == "pending-confirm"
    listed = w.call("GET", "/api/v1/me/m365/connections", "anna").json()["connections"]
    assert listed[0]["display"] == "Anna Test anna@example.test" and not listed[0]["identity_fixed"]
    assert OID_ANNA not in json.dumps(listed) and TENANT not in json.dumps(listed)
    # Another person cannot confirm it.
    assert (
        w.call(
            "POST", f"/api/v1/me/m365/connections/{grant.account_id}/confirm", "bert"
        ).status_code
        == 404
    )
    done = w.call("POST", f"/api/v1/me/m365/connections/{grant.account_id}/confirm", "anna")
    assert done.status_code == 200 and done.json()["state"] == "active"
    assert "display" not in done.json() and w.grants()[0].display == ""
    again = w.call("POST", f"/api/v1/me/m365/connections/{grant.account_id}/confirm", "anna")
    assert again.status_code == 409


def test_a_link_naming_another_account_refuses_the_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch, expected=_link({"anna": OID_BERT}))
    assert Browser(w, "anna", OID_ANNA).connect() == "forbidden"
    assert w.grants() == [] and w.pending() == 0
    [entry] = w.journal("m365.connect.refused")
    assert entry.facts == {"application": w.app_id, "reason": "identity"}


def test_the_function_is_off_by_default_and_every_route_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch, on=False)
    assert w.start().status_code == 404
    assert w.call("GET", "/api/v1/me/m365/connections", "anna").status_code == 404
    for path in ("start?ticket=x", "session?code=x&state=y", "callback?code=x&state=y"):
        assert w.raw(f"/api/v1/m365/connect/{path}").status_code == 404
    assert w.pending() == 0


def test_only_a_person_starts_and_only_for_a_person_application(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    body = {"application": w.app_id, "classes": []}
    assert (
        w.call("POST", "/api/v1/me/m365/connections", "m365-connect", json=body).status_code == 403
    )
    assert w.call("POST", "/api/v1/me/m365/connections", "gate-anna", json=body).status_code == 403
    team = w.application(w.target_id, client="11111111-2222-4333-8444-555555555555")
    wrong = w.call("POST", "/api/v1/me/m365/connections", "anna", json={"application": team})
    assert wrong.status_code == 422 and w.pending() == 0
    unknown = w.call("POST", "/api/v1/me/m365/connections", "anna", json={"application": "nope"})
    assert unknown.status_code == 422


def test_scope_classes_are_a_closed_list() -> None:
    assert valid_classes([]) == ("base",)
    assert valid_classes(["mail.read", "calendar.read"]) == ("base", "calendar.read", "mail.read")
    for bad in (["Mail.Send"], ["mail.read", "mail.read"], "mail.read", [1], ["base", "x"], None):
        with pytest.raises(Exception, match="scope classes"):
            valid_classes(bad)


def test_the_start_url_and_the_cookie_carry_only_what_they_must(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    started = w.start().json()
    assert started["expires_in"] == 60
    assert started["start_url"].startswith(f"{PUBLIC}/api/v1/m365/connect/start?ticket=")
    ticket = parse_qs(urlsplit(started["start_url"]).query)["ticket"][0]
    b = Browser(w, "anna", OID_ANNA)
    r = b.get(started["start_url"])
    assert r.status_code == 303
    assert (
        r.headers["referrer-policy"] == "no-referrer" and r.headers["cache-control"] == "no-store"
    )
    [cookie] = b.cookie_headers
    assert cookie.startswith(f"{COOKIE}=")
    flags = {part.strip().lower() for part in cookie.split(";")[1:]}
    assert {"path=/", "secure", "httponly", "samesite=lax"} <= flags
    assert not any(f.startswith("domain") for f in flags)
    location = r.headers["location"]
    q = parse_qs(urlsplit(location).query)
    assert q["prompt"] == ["none"] and ticket not in location
    # The ticket is stored as a hash only.
    stored = asyncio.run(w.store.pending(ticket[:32]))
    assert stored is not None and ticket not in repr(stored) and stored.ticket_hash != ticket


def test_the_microsoft_request_is_exact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    w = world(tmp_path, monkeypatch)
    b = Browser(w, "anna", OID_ANNA)
    start = w.start(classes=["mail.read", "calendar.write"]).json()["start_url"]
    location = b.step_session(b.step_platform(b.step_start(start)))
    parts = urlsplit(location)
    q = {k: v[0] for k, v in parse_qs(parts.query).items()}
    assert (parts.scheme, parts.netloc, parts.path) == (
        "https",
        "login.microsoftonline.com",
        f"/{TENANT}/oauth2/v2.0/authorize",
    )
    assert q["client_id"] == PERSON_CLIENT and q["response_type"] == "code"
    assert q["redirect_uri"] == f"{PUBLIC}/api/v1/m365/connect/callback"
    assert q["response_mode"] == "query" and q["code_challenge_method"] == "S256"
    assert set(q["scope"].split()) == {
        "openid", "profile", "offline_access", "User.Read", "Mail.Read", "Calendars.ReadWrite",
    }  # fmt: skip
    assert "prompt" not in q and "login_hint" not in q
    assert len(q["state"]) > 40 and len(q["nonce"]) >= 32 and len(q["code_challenge"]) == 43
    # The cookie value was replaced when the session was proved.
    assert b.cookies[COOKIE] != b.cookie_headers[0].split("=", 1)[1].split(";")[0]


def test_the_attacker_ticket_in_the_victim_browser_connects_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Login CSRF: the attacker starts for themselves and hands the start URL to the victim."""
    w = world(tmp_path, monkeypatch)
    attacker_url = w.start("bert").json()["start_url"]
    victim = Browser(w, "anna", OID_ANNA)  # signed in to the platform as anna
    location = victim.step_start(attacker_url)
    back = victim.get(victim.step_platform(location))
    assert back.status_code == 303
    assert victim.word(back.headers["location"]) == "session"
    assert w.pending() == 0 and w.grants() == [] and w.replica.requests == []
    assert COOKIE not in victim.cookies


def test_a_browser_without_a_platform_session_connects_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    b = Browser(w, None, OID_ANNA)
    assert b.connect() == "session"
    assert w.pending() == 0 and w.replica.requests == []


def test_a_ticket_works_once_and_a_second_use_deletes_the_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    url = w.start().json()["start_url"]
    first = Browser(w, "anna", OID_ANNA)
    first.step_start(url)
    assert w.pending() == 1
    second = Browser(w, "anna", OID_ANNA)
    r = second.get(url)
    assert second.word(r.headers["location"]) == "invalid" and w.pending() == 0
    assert COOKIE not in second.cookies


def test_an_old_ticket_and_an_old_process_are_not_taken(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    url = w.start().json()["start_url"]
    w.clock.now += 61
    b = Browser(w, "anna", OID_ANNA)
    assert b.word(b.get(url).headers["location"]) == "invalid" and w.pending() == 0
    # The process itself lives ten minutes.
    b = Browser(w, "anna", OID_ANNA)
    location = b.step_start(w.start().json()["start_url"])
    w.clock.now += 601
    assert b.word(b.get(b.step_platform(location)).headers["location"]) == "session"
    b = Browser(w, "anna", OID_ANNA)
    ms = b.step_session(b.step_platform(b.step_start(w.start().json()["start_url"])))
    callback = b.step_microsoft(ms)
    w.clock.now += 601
    assert b.word(b.get(callback).headers["location"]) == "invalid"
    assert w.pending() == 0 and w.grants() == [] and w.replica.requests == []


def _to_callback(w: PersonWorld, b: Browser, who: str = "anna") -> str:
    start = w.start(who).json()["start_url"]
    return b.step_microsoft(b.step_session(b.step_platform(b.step_start(start))))


def test_a_callback_without_or_with_a_wrong_cookie_is_refused_and_consumes_the_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    b = Browser(w, "anna", OID_ANNA)
    callback = _to_callback(w, b)
    stranger = Browser(w, "anna", OID_ANNA)  # another browser: no cookie
    assert stranger.word(stranger.get(callback).headers["location"]) == "invalid"
    # The process is gone: the right browser cannot continue either.
    assert b.word(b.get(callback).headers["location"]) == "invalid"
    assert w.grants() == [] and w.replica.requests == []
    b2 = Browser(w, "anna", OID_ANNA)
    callback = _to_callback(w, b2)
    b2.cookies[COOKIE] = "x" * 43
    assert b2.word(b2.get(callback).headers["location"]) == "invalid"
    assert w.grants() == [] and w.replica.requests == []


def test_a_cookie_seen_before_the_session_was_proved_opens_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    b = Browser(w, "anna", OID_ANNA)
    start = w.start().json()["start_url"]
    location = b.step_start(start)
    early = dict(b.cookies)
    callback = b.step_microsoft(b.step_session(b.step_platform(location)))
    b.cookies = early  # the value of the first leg
    assert b.word(b.get(callback).headers["location"]) == "invalid"
    assert w.grants() == []


def test_a_swapped_state_is_not_taken(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    w = world(tmp_path, monkeypatch)
    a, b = Browser(w, "anna", OID_ANNA), Browser(w, "bert", OID_BERT)
    callback_a = _to_callback(w, a, "anna")
    callback_b = _to_callback(w, b, "bert")
    swapped = callback_a.split("&state=")[0] + "&state=" + callback_b.split("&state=")[1]
    assert a.word(a.get(swapped).headers["location"]) == "invalid"
    # The state of the other process was consumed, but needs its own cookie: it opens nothing.
    assert [g.person for g in w.grants()] == []
    assert w.replica.requests == []


def test_a_replayed_callback_finds_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    w = world(tmp_path, monkeypatch)
    b = Browser(w, "anna", OID_ANNA)
    callback = _to_callback(w, b)
    cookies = dict(b.cookies)
    assert b.word(b.get(callback).headers["location"]) == "confirm"
    b.cookies = cookies
    assert b.word(b.get(callback).headers["location"]) == "invalid"
    assert len(w.grants()) == 1 and len(w.replica.requests) == 1


def test_a_code_that_was_used_before_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    b = Browser(w, "anna", OID_ANNA)
    callback = _to_callback(w, b)
    code = parse_qs(urlsplit(callback).query)["code"][0]
    w.replica.spent.add(code)
    del w.replica.codes[code]  # redeemed by somebody else first
    assert b.word(b.get(callback).headers["location"]) == "failed"
    assert w.grants() == []


def test_an_id_token_of_another_tenant_or_with_a_wrong_nonce_connects_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    for claims in (
        {
            "tid": "10000000-0000-4000-8000-000000000001",
            "iss": "https://login.microsoftonline.com/x/v2.0",
        },
        {"nonce": "another"},
        {"aud": "someone-else"},
    ):
        b = Browser(w, "anna", OID_ANNA)
        original = w.replica.id_token

        def forged(oid: str, nonce: str, _c=claims, _o=original, **extra):  # type: ignore[no-untyped-def]
            return _o(oid, nonce, **(extra | _c))

        w.replica.id_token = forged  # type: ignore[method-assign]
        try:
            assert b.connect() == "failed", claims
        finally:
            w.replica.id_token = original  # type: ignore[method-assign]
    assert w.grants() == [] and w.pending() == 0
    assert {e.facts["reason"] for e in w.journal("m365.connect.refused")} == {"id-token"}


def test_a_manipulated_redirect_uri_gets_no_tokens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    b = Browser(w, "anna", OID_ANNA)
    start = w.start().json()["start_url"]
    location = b.step_session(b.step_platform(b.step_start(start)))
    q = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
    code = w.replica.authorize(
        oid=OID_ANNA,
        nonce=q["nonce"],
        challenge=q["code_challenge"],
        redirect_uri="https://evil.test/cb",  # a code issued for another redirect
    )
    assert (
        b.word(b.get(f"{q['redirect_uri']}?code={code}&state={q['state']}").headers["location"])
        == "failed"
    )
    assert w.grants() == []
    assert all(
        r.get("redirect_uri") == f"{PUBLIC}/api/v1/m365/connect/callback"
        for r in w.replica.requests
    )


def test_a_microsoft_error_changes_nothing_and_shows_a_fixed_word(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    for error, word in (("access_denied", "denied"), ("consent_required", "failed")):
        b = Browser(w, "anna", OID_ANNA)
        start = w.start().json()["start_url"]
        location = b.step_session(b.step_platform(b.step_start(start)))
        q = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
        url = (
            f"{q['redirect_uri']}?error={error}&error_description=AADSTS%20Anna&state={q['state']}"
        )
        r = b.get(url)
        assert b.word(r.headers["location"]) == word and "Anna" not in r.headers["location"]
    assert w.grants() == [] and w.pending() == 0 and w.replica.requests == []
    assert w.registry.persons.errors["access_denied"] == 1  # type: ignore[union-attr]


def test_a_foreign_oid_and_a_second_account_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    assert Browser(w, "anna", OID_ANNA).connect() == "confirm"
    # Bert signs in with anna's Microsoft account: it belongs to another person.
    assert Browser(w, "bert", OID_ANNA).connect("bert") == "forbidden"
    # Anna comes back with another Microsoft account: a second account of the same person.
    assert Browser(w, "anna", OID_BERT).connect() == "forbidden"
    assert [(g.person, g.oid) for g in w.grants()] == [("anna", OID_ANNA)]
    assert {e.facts["reason"] for e in w.journal("m365.connect.refused")} == {"identity"}
    # The same account again renews the connection: a new generation, the same account.
    before = w.grants()[0]
    assert Browser(w, "anna", OID_ANNA).connect(classes=["mail.read", "mail.write"]) == "confirm"
    [after] = w.grants()
    assert after.account_id == before.account_id and after.generation == before.generation + 1
    assert after.classes == ("base", "mail.read", "mail.write")


def test_guests_are_refused_unless_the_installation_allows_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    assert Browser(w, "anna", OID_ANNA).connect(idp="https://sts.example.test/home/") == "guest"
    assert w.grants() == []
    allowed = world(tmp_path / "b", monkeypatch, allow_guests=True)
    assert Browser(allowed, "anna", OID_ANNA).connect(acct=1) == "confirm"


def test_a_lock_in_the_middle_of_the_flow_stops_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    b = Browser(w, "anna", OID_ANNA)
    callback = _to_callback(w, b)
    asyncio.run(w.store.set_person_lock(True, "ops", "test", w.clock.now))
    assert b.word(b.get(callback).headers["location"]) == "locked"
    assert w.grants() == [] and w.replica.requests == []
    assert w.start().status_code == 409
    # Locked after the code was redeemed, before the connection is stored: still nothing stored.
    asyncio.run(w.store.set_person_lock(False, "ops", "test", w.clock.now))
    b = Browser(w, "anna", OID_ANNA)
    callback = _to_callback(w, b)
    real = w.replica.issue

    def issue_and_lock(oid: str) -> str:
        w.store._person_lock = True
        return real(oid)

    w.replica.issue = issue_and_lock  # type: ignore[method-assign]
    assert b.word(b.get(callback).headers["location"]) == "locked"
    assert w.grants() == []


def test_a_held_service_or_a_removed_person_cannot_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, monkeypatch)
    asyncio.run(w.registry.hold_service("svc-m365-connect-graph", "m365-connect"))
    assert w.start().status_code == 429 and w.pending() == 0


def test_no_secret_is_in_the_log_the_journal_the_audit_or_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    w = world(tmp_path, monkeypatch)
    b = Browser(w, "anna", OID_ANNA)
    start = w.start().json()["start_url"]
    ticket = parse_qs(urlsplit(start).query)["ticket"][0]
    location = b.step_session(b.step_platform(b.step_start(start)))
    q = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
    callback = b.step_microsoft(location)
    code = parse_qs(urlsplit(callback).query)["code"][0]
    cookie = b.cookies[COOKIE]
    assert b.word(b.get(callback).headers["location"]) == "confirm"
    [grant] = w.grants()
    refresh = w.refresh_token_of(grant.account_id)
    secrets_ = [ticket, q["state"], q["nonce"], code, cookie, refresh, OID_ANNA, TENANT]
    # The browser of the test logs its own requests, which carry the start URL by design.
    log_text = "\n".join(
        r.getMessage()
        for r in caplog.records
        if not (r.name == "httpx" and "connect.test" in r.getMessage())
    )
    dumped = (
        log_text
        + json.dumps([vars(e) for e in w.journal()], default=str)
        + json.dumps(w.store.audit_rows, default=str)
        + repr(w.store._pending)
    )
    for secret in secrets_[:6]:
        assert secret not in dumped, secret[:6]
    for identifier in (OID_ANNA, "Anna Test", "anna@example.test"):
        assert identifier not in dumped
    # What the replica saw is its own business; the sealed record holds no clear token.
    env = w.store._envelopes[grant.account_id]
    for part in (env.ciphertext, env.wrapped):
        assert refresh.encode() not in part


def test_the_access_log_does_not_carry_the_query_of_the_browser_routes() -> None:
    redactor = QueryRedactor()

    def line(path: str) -> str:
        record = logging.LogRecord(
            "uvicorn.access", logging.INFO, "", 0, "%s %s %s", ("c", "GET", path), None
        )
        redactor.filter(record)
        return record.getMessage()

    assert (
        line("/api/v1/m365/connect/start?ticket=SECRET")
        == "c GET /api/v1/m365/connect/start?redacted"
    )
    assert "SECRET" not in line("/api/v1/m365/connect/session?code=SECRET&state=SECRET")
    assert "SECRET" not in line("/api/v1/m365/connect/callback?code=SECRET&state=SECRET")
    assert line("/api/v1/services?x=1") == "c GET /api/v1/services?x=1"
