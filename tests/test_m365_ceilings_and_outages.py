"""Further cases: ceiling, journal window, outages, hold callers, token audience."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import jwt
import pytest
from api_client import fresh_nonce
from cryptography.hazmat.primitives.asymmetric import rsa
from m365_world import OTHER, SVC, World, callers, installed_names
from test_m365_handover import make

from papaia_connect.api import allowed_to_hold, hold_accounts, parse_hold_callers
from papaia_connect.auth import TokenVerifier
from papaia_connect.m365 import Quota
from papaia_connect.main import checked_hold_callers
from papaia_connect.model import RegistryError
from papaia_connect.sealing import recipient_key

SERVICE = "m365-connect"


def burst(w: World, account: str, n: int) -> list[str]:
    """`n` calls at once; the code of each answer (`ok` for a hand-over)."""

    async def one(i: int) -> str:
        _, public = recipient_key()
        try:
            await w.registry.use_own(SERVICE, SVC, account, public, f"b{i}")
        except RegistryError as exc:
            return exc.code
        return "ok"

    async def go() -> list[str]:
        return list(await asyncio.gather(*[one(i) for i in range(n)]))

    return asyncio.run(go())


# --- M1: only calls that reach the key service count against the ceiling -------------------


def test_a_burst_of_refused_calls_does_not_hold_the_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    quota = Quota(rate_application=10, rate_caller=100, ceiling_application=25, ceiling_caller=1000)
    w, _, account = make(tmp_path, monkeypatch, quota=quota)
    codes = burst(w, account, 60)
    assert codes.count("ok") == 10 and codes.count("CONNECT-RATE") == 50
    assert asyncio.run(w.store.holds()) == set()  # a burst does not hold the service itself
    assert len(w.store.attempts) == 10 and len(w.assertions()) == 10
    assert "connect_m365_rate_refusals_total 50" in w.call("GET", "/metrics", "dora").text
    # and the service goes on after the window
    now = [w.store.attempt_clock() + 61]
    w.store.attempt_clock = lambda: now[0]
    assert w.use_own(account, nonce="later")[0].status_code == 200


def test_calls_that_reach_the_key_service_still_hold_the_service_at_the_ceiling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    quota = Quota(rate_application=100, rate_caller=100, ceiling_application=5, ceiling_caller=1000)
    w, _, account = make(tmp_path, monkeypatch, quota=quota)
    codes = burst(w, account, 12)
    assert codes.count("ok") == 5 and asyncio.run(w.store.holds()) == {SERVICE}
    assert len(w.journal("service.held")) == 1  # one hold, one entry (also under a race)
    assert len(w.assertions()) == 5  # nothing was signed and thrown away after the hold


def test_a_hold_set_before_the_signature_stops_it_and_one_set_during_it_leaves_a_jti(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch)
    original = w.store.holds

    async def held_late() -> set[str]:
        # the first reads (owner step, admit) see no hold; the one before the signature does
        held_late.reads += 1  # type: ignore[attr-defined]
        return {SERVICE} if held_late.reads >= 2 else set()  # type: ignore[attr-defined]

    held_late.reads = 0  # type: ignore[attr-defined]
    w.store.holds = held_late  # type: ignore[method-assign]
    r, _ = w.use_own(account)
    assert r.json()["code"] == "CONNECT-SERVICE-HELD" and w.assertions() == []
    w.store.holds = original  # type: ignore[method-assign]

    async def held_after_signing() -> set[str]:
        return {SERVICE} if w.assertions() else set()

    w.store.holds = held_after_signing  # type: ignore[method-assign]
    r, _ = w.use_own(account, nonce=fresh_nonce())
    assert r.json()["code"] == "CONNECT-SERVICE-HELD" and len(w.assertions()) == 1
    assert w.journal("m365.assertion.refused")[-1].facts["jti"]  # signed, discarded, recorded


# --- M2: refusals in the journal once for each window ---------------------------------------


def test_a_foreign_service_writes_one_entry_per_window_and_the_next_counts_the_rest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch)
    now = [1_000_000.0]
    w.registry.wall = lambda: now[0]
    for _ in range(30):
        assert w.use_own(account, "flow")[0].status_code == 403
    entries = w.journal("m365.assertion.refused")
    assert len(entries) == 1 and "suppressed" not in entries[0].facts
    assert entries[0].actor == OTHER
    now[0] += 61
    w.use_own(account, "flow")
    entries = w.journal("m365.assertion.refused")
    assert len(entries) == 2 and entries[1].facts["suppressed"] == 29
    # another reason or another account is its own entry
    w.call("POST", "/api/v1/services/m365-connect/hold", "dora")
    w.use_own(account, "m365-connect")
    assert w.journal("m365.assertion.refused")[-1].facts["code"] == "CONNECT-SERVICE-HELD"
    assert "connect_m365_refusals_total" in w.call("GET", "/metrics", "dora").text


# --- L1, L2: no 500 on this path -----------------------------------------------------------


def test_an_unreachable_database_answers_503_and_signs_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch)

    async def broken(*_: Any, **__: Any) -> Any:
        raise OSError("connection refused")

    w.store.account = broken  # type: ignore[method-assign]
    r, _ = w.use_own(account)
    assert r.status_code == 503 and r.json()["code"] == "CONNECT-KEYS"
    assert w.assertions() == [] and "refused" not in r.text


def test_a_failure_while_building_the_assertion_is_a_counted_503_in_the_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch)

    async def odd(*_: Any, **__: Any) -> Any:
        raise ValueError("a value the key service should not return")

    w.rsa.sign = odd  # type: ignore[method-assign]
    r, _ = w.use_own(account)
    assert r.status_code == 503 and r.json()["code"] == "CONNECT-KEYS"
    assert "a value" not in r.text
    assert [e.facts["code"] for e in w.journal("m365.assertion.refused")] == ["CONNECT-KEYS"]
    assert (
        'connect_m365_refusals_total{code="CONNECT-KEYS"} 1'
        in w.call("GET", "/metrics", "dora").text
    )


def test_a_signing_that_cannot_be_set_up_for_a_missing_file_is_a_503_not_a_500(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch, signing=False)

    async def build() -> Any:
        raise FileNotFoundError("/run/secrets/token")

    w.registry._signing_factory = build
    target = w.target()
    app = w.application(target)
    w.key(app)
    account = w.account(target, app)
    r, _ = w.use_own(account)
    assert r.status_code == 503 and r.json()["code"] == "CONNECT-KEYS"
    assert "/run/secrets" not in r.text
    assert [e.facts["code"] for e in w.journal("m365.assertion.refused")] == ["CONNECT-KEYS"]


# --- L4: unknown and foreign accounts answer alike, in every state ---------------------------


def test_an_unknown_and_a_foreign_account_answer_alike_even_when_the_caller_is_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch)
    for held in (False, True):
        if held:
            w.call("POST", "/api/v1/services/flow/hold", "dora")
        unknown = w.use_own("0" * 32, "flow")[0]
        foreign = w.use_own(account, "flow")[0]
        assert (unknown.status_code, unknown.json()["code"]) == (403, "CONNECT-NOT-ALLOWED")
        assert (foreign.status_code, foreign.json()["code"]) == (403, "CONNECT-NOT-ALLOWED")


# --- L5: a key twice in the body ------------------------------------------------------------


def test_a_key_twice_in_the_body_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch)
    _, public = recipient_key()
    raw = (
        f'{{"account": "{"0" * 32}", "account": "{account}", '
        f'"public_key": "{public}", "client_nonce": "n"}}'
    )
    r = w.call(
        "POST",
        "/api/v1/use/own",
        "m365-connect",
        content=raw,
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 422 and r.json()["code"] == "CONNECT-INVALID"
    assert w.assertions() == [] and w.store.attempts == []


# --- L7: the service token of m365 names the registry as its only audience --------------------


class OneKey:
    def __init__(self, key: Any) -> None:
        self.key_ = key

    async def key(self, kid: str) -> Any:
        return self.key_.public_key() if kid == "k" else None


def _verifier(
    monkeypatch: pytest.MonkeyPatch, exact: set[str] | None = None
) -> tuple[TokenVerifier, Any]:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    verifier = TokenVerifier(
        "https://sso.example.test/realms/p",
        audience="papaia-connect",
        keys=OneKey(private),
        person_clients=set(),
        service_clients={SVC: "m365-connect", "svc-flow-events": "flow"},
        known_accounts=installed_names(),
        exact_audience_clients=exact or (),
    )
    return verifier, private


def _token(private: Any, client: str, aud: Any) -> str:
    claims = {
        "iss": "https://sso.example.test/realms/p",
        "sub": "s",
        "aud": aud,
        "azp": client,
        "exp": 4_000_000_000,
    }
    return jwt.encode(claims, private, algorithm="RS256", headers={"kid": "k"})


def test_a_token_for_m365_with_more_than_one_audience_is_not_taken(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    verifier, private = _verifier(monkeypatch)
    one = asyncio.run(verifier(_token(private, SVC, "papaia-connect")))
    assert one is not None and one.name == "m365-connect"
    assert asyncio.run(verifier(_token(private, SVC, ["papaia-connect"]))) is not None
    assert asyncio.run(verifier(_token(private, SVC, ["papaia-connect", "other"]))) is None
    # other services keep the rule of the library: a list that holds the audience is taken
    other = asyncio.run(verifier(_token(private, "svc-flow-events", ["papaia-connect", "other"])))
    assert other is not None and other.name == "flow"


# --- the hold route: a list of permitted callers ------------------------------------------------


def test_the_hold_callers_default_to_the_administrator_and_a_service_account_holds_its_service_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin, plain, service = callers()["t-dora"], callers()["t-anna"], callers()["t-m365-connect"]
    default = parse_hold_callers("")
    assert allowed_to_hold(admin, default, "flow") == "dora"
    for refused in (plain, service):
        with pytest.raises(RegistryError, match="CONNECT-FORBIDDEN"):
            allowed_to_hold(refused, default, SERVICE)
    listed = parse_hold_callers(f"admin, service:{SVC}={SERVICE}")
    assert allowed_to_hold(service, listed, SERVICE) == SVC
    assert allowed_to_hold(admin, listed, "flow") == "dora"
    for other in ("flow", "assist"):  # never more than the service it is bound to
        with pytest.raises(RegistryError, match="CONNECT-FORBIDDEN"):
            allowed_to_hold(service, listed, other)
    only_service = parse_hold_callers(f"service:{SVC}={SERVICE}")
    with pytest.raises(RegistryError, match="CONNECT-FORBIDDEN"):
        allowed_to_hold(admin, only_service, SERVICE)
    assert hold_accounts(listed) == {SVC} and hold_accounts(default) == frozenset()
    for bad in (
        "root",
        "service:",
        f"service:{SVC}",
        "service:=m365-connect",
        "person:dora=m365-connect",
    ):
        with pytest.raises(RegistryError, match="CONNECT-INVALID"):
            parse_hold_callers(bad)


def test_an_entry_with_an_unknown_account_or_service_stops_the_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    services, accounts = {"m365-connect", "flow"}, installed_names()

    def parse(text: str) -> frozenset[str]:
        return parse_hold_callers(
            text,
            services=services,
            is_account=lambda name: accounts.account(name) is not None,
            belongs=accounts.belongs_to,
        )

    ok = parse(f"service:{SVC}={SERVICE}")
    assert ok == {f"service:{SVC}={SERVICE}"}
    for text, message in (
        (f"service:svc-nobody-here={SERVICE}", "no registered service account"),
        (f"service:{SVC}=nothing", "no service of this registry"),
        (f"service:{SVC}=flow", "does not belong to service 'flow'"),
    ):
        with pytest.raises(RegistryError, match=message):
            parse(text)
    env = {"CONNECT_HOLD_CALLERS": f"service:svc-nobody-here={SERVICE}"}
    with pytest.raises(SystemExit) as stop:
        checked_hold_callers(env, {SVC: SERVICE}, {}, accounts)
    assert stop.value.code == 1


def test_a_permitted_service_account_holds_its_service_through_the_route_and_cannot_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(
        tmp_path, monkeypatch, hold_callers=frozenset({"admin", f"service:{SVC}=m365-connect"})
    )
    assert w.call("POST", "/api/v1/services/m365-connect/hold", "flow").status_code == 403
    assert (
        w.call("POST", "/api/v1/services/flow/hold", "m365-connect").status_code == 403
    )  # not its service
    assert w.call("POST", "/api/v1/services/assist/hold", "m365-connect").status_code == 403
    assert asyncio.run(w.store.holds()) == set()
    assert w.call("POST", "/api/v1/services/m365-connect/hold", "m365-connect").status_code == 204
    assert asyncio.run(w.store.holds()) == {SERVICE}
    [entry] = w.journal("service.held")
    assert entry.actor == SVC and entry.facts == {"service": SERVICE, "reason": "operator"}
    assert (
        w.call("POST", "/api/v1/services/m365-connect/release", "m365-connect").status_code == 403
    )
    assert w.call("POST", "/api/v1/services/m365-connect/release", "dora").status_code == 204


def test_a_service_that_may_hold_needs_a_single_audience_in_its_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    verifier, private = _verifier(monkeypatch, exact={"svc-flow-events"})
    two = _token(private, "svc-flow-events", ["papaia-connect", "other"])
    assert asyncio.run(verifier(two)) is None
    assert asyncio.run(verifier(_token(private, "svc-flow-events", "papaia-connect"))) is not None


# --- the left-out refusals reach the journal without a later refusal ------------------------


def test_the_number_of_left_out_refusals_is_written_when_the_window_closes_and_at_the_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch)
    now = [1_000_000.0]
    w.registry.wall = lambda: now[0]
    for _ in range(5):
        w.use_own(account, "flow")
    asyncio.run(w.registry.flush_refusals())  # window still open: nothing
    assert len(w.journal("m365.assertion.refused")) == 1
    now[0] += 61
    asyncio.run(w.registry.flush_refusals())  # window closed: the four left out
    entries = w.journal("m365.assertion.refused")
    assert len(entries) == 2 and entries[1].facts["suppressed"] == 4
    asyncio.run(w.registry.flush_refusals())  # written once only
    assert len(w.journal("m365.assertion.refused")) == 2
    for _ in range(3):  # a new window, then an orderly end
        w.use_own(account, "flow")
    asyncio.run(w.registry.flush_refusals(force=True))
    last = w.journal("m365.assertion.refused")[-1]
    assert last.facts["suppressed"] == 2 and last.actor == OTHER
