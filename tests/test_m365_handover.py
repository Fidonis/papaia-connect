"""The hand-over of a client assertion, its quota, journal and stops."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from jsonschema import Draft202012Validator
from m365_world import CLIENT, M365, RESOURCES, SVC, TENANT, World
from papaia_kit.halt import HaltGuard

from papaia_connect.assertion import verify_signature
from papaia_connect.assertion_keys import KeyRef, key_error
from papaia_connect.keyceremony import key_in_use
from papaia_connect.m365 import Quota
from papaia_connect.sealing import recipient_key

HELD_STATUS = 429
WIDE = Quota(
    rate_application=1000, rate_caller=1000, ceiling_application=10000, ceiling_caller=10000
)


def make(tmp_path: Path, mp: pytest.MonkeyPatch, **kw: Any) -> tuple[World, str, str]:
    w = World(tmp_path, mp, **({"quota": WIDE} | kw))
    target = w.target()
    app = w.application(target)
    w.key(app)
    return w, app, w.account(target, app)


def parts(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    head, body, sig = token.split(".")

    def load(segment: str) -> Any:
        return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))

    return (
        load(head),
        load(body),
        base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)),
        f"{head}.{body}".encode(),
    )


def handed(w: World, account: str, nonce: str = "n-1") -> tuple[dict[str, str], str]:
    r, private = w.use_own(account, nonce=nonce)
    assert r.status_code == 200, r.text
    values = w.values(r, private, account, nonce)
    return values, values["client_assertion"]


# --- the hand-over -----------------------------------------------------------------


def test_use_own_hands_over_a_sealed_assertion_signed_by_the_key_of_the_application(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, app, account = make(tmp_path, monkeypatch)
    values, token = handed(w, account)
    assert set(values) == {"client_assertion", "client_id", "tenant_id", "cloud", "resources"}
    assert (values["client_id"], values["tenant_id"], values["cloud"]) == (
        CLIENT,
        TENANT,
        "worldwide",
    )
    assert values["resources"] == RESOURCES
    header, claims, signature, signed = parts(token)
    key = key_in_use(asyncio.run(w.store.assertion_keys(app)))
    cert = x509.load_pem_x509_certificate(key.certificate.encode())
    assert header == {"alg": "PS256", "typ": "JWT", "x5t#S256": key.thumbprint_sha256}
    assert set(claims) == {"aud", "iss", "sub", "jti", "iat", "nbf", "exp"}
    assert claims["aud"] == f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
    assert claims["iss"] == claims["sub"] == CLIENT
    assert claims["exp"] - claims["nbf"] == 120 and claims["iat"] == claims["nbf"]
    assert verify_signature(cert.public_key(), "PS256", signature, signed)  # type: ignore[arg-type]
    ours = [(ref, alg) for ref, alg, m in w.rsa.signed if m.startswith(b"eyJ")]
    assert ours == [(KeyRef("m365-" + app, 1), "PS256")]


def test_the_format_of_the_application_decides_algorithm_and_thumbprint_header(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, app, account = make(tmp_path, monkeypatch)
    w.call("PATCH", f"/api/v1/m365/applications/{app}", "dora", json={"assertion_format": "RS256"})
    header, _, _, _ = parts(handed(w, account)[1])
    key = key_in_use(asyncio.run(w.store.assertion_keys(app)))
    assert header == {"alg": "RS256", "typ": "JWT", "x5t": key.thumbprint_sha1}


@pytest.mark.parametrize(
    "field",
    [
        "aud",
        "audience",
        "iss",
        "sub",
        "exp",
        "lifetime",
        "alg",
        "algorithm",
        "format",
        "key_version",
        "tenant_id",
        "client_id",
        "application",
        "resources",
        "header",
    ],
)
def test_the_caller_names_neither_audience_nor_issuer_nor_lifetime_nor_format(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    w, _, account = make(tmp_path, monkeypatch)
    _, public = recipient_key()
    body = {"account": account, "public_key": public, "client_nonce": "n", field: "x"}
    r = w.call("POST", "/api/v1/use/own", "m365-connect", json=body)
    assert r.status_code == 422 and w.assertions() == []


def test_only_the_service_account_of_the_owner_gets_an_assertion_never_a_person(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch)
    for who in ("dora", "anna", "gate-anna"):
        r, _ = w.use_own(account, who)
        assert r.status_code == 403, who
    assert w.assertions() == []
    r, _ = w.use_own(account, "flow")  # another service with its own account
    assert r.status_code == 403 and r.json()["code"] == "CONNECT-NOT-ALLOWED"
    assert w.assertions() == []
    r, _ = w.use_own("0" * 32, "m365-connect")
    assert r.status_code == 403 and r.json()["code"] == "CONNECT-NOT-ALLOWED"
    # a person cannot reach it as a person's account either
    assert w.call(
        "POST",
        "/api/v1/use",
        "gate-anna",
        json={"account": account, "public_key": "x", "client_nonce": "n"},
    ).status_code in (403, 422)
    assert w.assertions() == []


def test_every_refusal_of_a_known_account_is_in_the_journal_with_registry_ids_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, app, account = make(tmp_path, monkeypatch)
    w.use_own(account, "flow")  # not the owner
    w.call("POST", "/api/v1/services/m365-connect/hold", "dora")
    w.use_own(account, "m365-connect")  # held
    entries = w.journal("m365.assertion.refused")
    assert [(e.actor, e.facts["code"]) for e in entries] == [
        ("svc-flow-events", "CONNECT-NOT-ALLOWED"),
        (SVC, "CONNECT-SERVICE-HELD"),
    ]
    for e in entries:
        assert set(e.facts) <= {
            "code",
            "account",
            "service_account",
            "application",
            "key",
            "key_version",
            "jti",
        }
        assert e.facts["account"] == account
    assert w.rows("use_own_account")[-1]["error_code"] == "CONNECT-SERVICE-HELD"
    assert w.assertions() == []


# --- the key in use comes from the database --------------------------------------------


def test_only_the_active_version_signs_never_a_previous_or_retired_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, app, account = make(tmp_path, monkeypatch)
    handed(w, account)
    w.key(app)  # version 2 activated, version 1 previous
    handed(w, account, "n-2")
    who: dict[str, Any] = {"operator": "ops-anna", "reason": "r", "confirm": True}
    asyncio.run(w.ceremony.retire(app, 1, db_only=True, **who))  # retired in the database only
    assert KeyRef("m365-" + app, 1) in w.rsa.keys  # the key service still has it and would sign
    handed(w, account, "n-3")
    assert w.assertions() == [1, 2, 2]


def test_the_version_follows_the_activation_of_the_ceremony(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, app, account = make(tmp_path, monkeypatch)
    who: dict[str, Any] = {"operator": "ops-anna", "reason": "r", "confirm": True}
    asyncio.run(w.ceremony.create_version(app, **who))
    handed(w, account)  # the successor does not sign for the service
    asyncio.run(w.ceremony.activate(app, 2, **who))
    handed(w, account, "n-2")
    asyncio.run(w.ceremony.activate(app, 1, **who))  # switched back
    handed(w, account, "n-3")
    assert w.assertions() == [1, 2, 1]


def test_without_an_active_version_or_with_an_expired_certificate_nothing_is_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch, quota=WIDE)
    target = w.target()
    app = w.application(target)
    account = w.account(target, app)
    r, _ = w.use_own(account)
    assert r.status_code == 503 and r.json()["code"] == "CONNECT-KEYS"  # no key at all
    w.key(app)
    key = key_in_use(asyncio.run(w.store.assertion_keys(app)))
    w.store._keys[(app, 1)] = replace(key, not_after=key.not_after.replace(year=2001))
    r, _ = w.use_own(account)
    assert r.status_code == 503 and r.json()["code"] == "CONNECT-KEYS"
    assert w.assertions() == []
    assert {e.facts["code"] for e in w.journal("m365.assertion.refused")} == {"CONNECT-KEYS"}


def test_a_key_of_another_provider_than_the_service_has_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, app, account = make(tmp_path, monkeypatch)
    key = key_in_use(asyncio.run(w.store.assertion_keys(app)))
    w.store._keys[(app, 1)] = replace(key, provider="pkcs11")
    r, _ = w.use_own(account)
    assert r.status_code == 503 and w.assertions() == []


# --- journal per signature -----------------------------------------------------------------


def test_every_signature_is_one_journal_entry_with_jti_application_key_and_caller(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, app, account = make(tmp_path, monkeypatch)
    jtis = []
    for n in range(3):
        _, token = handed(w, account, f"n-{n}")
        jtis.append(parts(token)[1]["jti"])
    used = w.journal("account.used")
    assert [e.facts["jti"] for e in used] == jtis and len(set(jtis)) == 3
    for e in used:
        assert e.actor == SVC
        assert e.facts == {
            "account": account,
            "service": "m365-connect",
            "owner": f"service:{SVC}",
            "by": "owner",
            "application": app,
            "jti": e.facts["jti"],
            "key": f"m365-{app}",
            "key_version": 1,
            "alg": "PS256",
        }
    assert [
        r["operation"] for r in w.store.audit_rows if r.get("operation") == "use_own_account"
    ] == ["use_own_account"] * 3
    listed = w.call("POST", "/api/v1/use/own/signatures", "m365-connect", json={}).json()[
        "signatures"
    ]
    assert sorted(s["jti"] for s in listed) == sorted(jtis)
    assert all(set(s) == {"account", "jti", "at"} for s in listed)
    assert (
        w.call(
            "POST", "/api/v1/use/own/signatures", "m365-connect", json={"account": "x"}
        ).status_code
        == 403
    )
    assert w.call("POST", "/api/v1/use/own/signatures", "anna", json={}).status_code == 403
    assert w.call("POST", "/api/v1/use/own/signatures", "flow", json={}).json() == {
        "signatures": []
    }


def test_no_assertion_and_no_token_in_logs_audit_journal_metrics_or_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    w, app, account = make(tmp_path, monkeypatch)
    r, private = w.use_own(account)
    values = w.values(r, private, account)
    token = values["client_assertion"]
    signature = token.rsplit(".", 1)[1]
    secrets = [token, signature, token.split(".")[0], token.split(".")[1]]
    # refusals and a failing key service as well
    w.rsa.down = True
    refused, _ = w.use_own(account, nonce="n-2")
    w.rsa.down = False
    w.use_own(account, "flow")
    metrics = w.call("GET", "/metrics", "m365-connect").text
    assert "connect_m365_assertions_handed_total 1" in metrics
    clear = (
        metrics
        + r.text
        + refused.text
        + json.dumps(dict(r.headers))
        + json.dumps(dict(refused.headers))
    )
    everything = json.dumps(w.store.audit_rows, default=str) + json.dumps(
        [(e.kind, e.actor, e.facts) for e in w.journal()], default=str
    )
    for secret in secrets:
        assert secret not in clear and secret not in everything and secret not in caplog.text
    assert TENANT not in everything and CLIENT not in everything and RESOURCES not in everything
    assert "team@example.test" not in everything + caplog.text


# --- fail closed ---------------------------------------------------------------------


def test_an_unreachable_key_service_fails_closed_and_the_attempt_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, app, account = make(tmp_path, monkeypatch)
    w.rsa.down = True
    r, _ = w.use_own(account)
    assert r.status_code == 503 and r.json()["code"] == "CONNECT-KEYS"
    assert "client_assertion" not in r.text and w.journal("account.used") == []
    assert len(w.store.attempts) == 1  # counted although nothing was signed
    [e] = w.journal("m365.assertion.refused")
    assert e.facts["code"] == "CONNECT-KEYS" and "jti" not in e.facts


def test_a_key_that_fails_its_check_is_refused_without_a_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch)

    async def leaks(ref: KeyRef) -> None:
        raise key_error(f"key {ref.label} can leave the key service")

    w.rsa.check = leaks  # type: ignore[method-assign]
    r, _ = w.use_own(account)
    assert r.status_code == 503 and w.assertions() == []
    assert w.store.attempts == []  # no signature was asked for


def test_a_registry_without_the_signing_keys_refuses_the_target_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch, signing=False)
    target = w.target()
    app = w.application(target)
    w.key(app)
    account = w.account(target, app)
    r, _ = w.use_own(account)
    assert r.status_code == 503 and r.json()["code"] == "CONNECT-KEYS"


def test_a_recipient_key_that_cannot_be_sealed_to_signs_and_counts_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch)
    body = {"account": account, "public_key": "bm90LWEta2V5", "client_nonce": "n"}
    r = w.call("POST", "/api/v1/use/own", "m365-connect", json=body)
    assert r.status_code == 422 and w.assertions() == [] and w.store.attempts == []


# --- platform halt -------------------------------------------------------------------------


def _halt(folder: Path, active: bool | None) -> HaltGuard:
    folder.mkdir(parents=True, exist_ok=True)
    if active is not None:
        (folder / "halt.json").write_text(
            json.dumps({"active": active, "by": "host:ops", "reason": "test", "since": 1790000000})
        )
    return HaltGuard(folder)


@pytest.mark.parametrize(("state", "status"), [(None, 200), (False, 200), (True, 503)])
def test_the_platform_halt_stops_the_hand_over(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: bool | None, status: int
) -> None:
    w, _, account = make(tmp_path, monkeypatch, halt=_halt(tmp_path / "state", state))
    r, _ = w.use_own(account)
    assert r.status_code == status
    if status == 503:
        assert r.json()["code"] == "PK-HALT-001" and w.assertions() == [] and w.store.attempts == []
        assert w.journal("m365.assertion.refused")[0].facts["code"] == "PK-HALT-001"


def test_a_halt_set_while_the_key_service_signs_still_stops_the_hand_over(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "state"
    w, _, account = make(tmp_path, monkeypatch, halt=_halt(folder, False))
    original = w.rsa.sign

    async def sign_then_halt(*args: Any, **kw: Any) -> bytes:
        made = await original(*args, **kw)
        _halt(folder, True)  # the halt arrives during the signature
        return made

    monkeypatch.setattr(w.rsa, "sign", sign_then_halt)
    r, _ = w.use_own(account)
    assert r.status_code == 503 and r.json()["code"] == "PK-HALT-001"
    assert w.journal("account.used") == []


def test_a_missing_halt_folder_counts_as_a_halt_and_the_end_of_a_halt_ends_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch, halt=HaltGuard(tmp_path / "not-mounted"))
    assert w.use_own(account)[0].status_code == 503
    folder = tmp_path / "state"
    w2, _, account2 = make(tmp_path / "two", monkeypatch, halt=_halt(folder, True))
    assert w2.use_own(account2)[0].status_code == 503
    _halt(folder, False)
    assert w2.use_own(account2)[0].status_code == 200


def test_the_hold_of_the_service_and_the_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, account = make(tmp_path, monkeypatch)
    assert w.use_own(account)[0].status_code == 200
    w.call("POST", "/api/v1/services/m365-connect/hold", "dora")
    r, _ = w.use_own(account)
    assert (
        r.status_code == 429 and r.json()["code"] == "CONNECT-SERVICE-HELD" or r.status_code == 503
    )
    assert len(w.assertions()) == 1
    w.call("POST", "/api/v1/services/m365-connect/release", "dora")
    assert w.use_own(account)[0].status_code == 200
    assert M365


# --- quota ----------------------------------------------------------------------------


def test_the_rate_refuses_with_a_retry_after_and_a_refused_call_does_not_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    quota = Quota(
        rate_application=3, rate_caller=100, ceiling_application=1000, ceiling_caller=1000
    )
    w, _, account = make(tmp_path, monkeypatch, quota=quota)
    codes = [w.use_own(account, nonce=f"n-{i}")[0] for i in range(5)]
    assert [r.status_code for r in codes] == [200, 200, 200, 429, 429]
    assert codes[3].json()["code"] == "CONNECT-RATE" and "retry-after" in codes[3].headers
    assert len(w.assertions()) == 3 and len(w.store.attempts) == 3
    # one entry for the reason in the window; the second refusal is only counted (decision 16)
    assert [e.facts["code"] for e in w.journal("m365.assertion.refused")] == ["CONNECT-RATE"]


def test_the_rate_is_a_window_and_new_calls_pass_after_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    quota = Quota(
        rate_application=2, rate_caller=100, ceiling_application=1000, ceiling_caller=1000
    )
    w, _, account = make(tmp_path, monkeypatch, quota=quota)
    now = [1_000_000.0]
    w.store.attempt_clock = lambda: now[0]
    assert [w.use_own(account, nonce=f"a{i}")[0].status_code for i in range(3)] == [200, 200, 429]
    now[0] += 61
    assert w.use_own(account, nonce="b")[0].status_code == 200


def test_the_rate_is_per_caller_across_applications(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    quota = Quota(
        rate_application=100, rate_caller=3, ceiling_application=1000, ceiling_caller=1000
    )
    w, _, first = make(tmp_path, monkeypatch, quota=quota)
    target = w.target({**M365, "groups": ["staff", "x"]})
    app2 = w.application(target, tenant="00000000-0000-4000-8000-000000000002")
    w.key(app2)
    second = w.account(target, app2)
    statuses = [
        w.use_own(a, nonce=f"n{i}")[0].status_code for i, a in enumerate([first, second] * 2)
    ]
    assert statuses == [200, 200, 200, 429]


def test_the_ceiling_holds_the_service_by_itself_and_only_a_release_ends_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    quota = Quota(rate_application=100, rate_caller=100, ceiling_application=4, ceiling_caller=100)
    w, _, account = make(tmp_path, monkeypatch, quota=quota)
    statuses = [w.use_own(account, nonce=f"n{i}")[0] for i in range(6)]
    assert [r.status_code for r in statuses[:4]] == [200] * 4
    assert statuses[4].json()["code"] == "CONNECT-SERVICE-HELD"
    assert statuses[5].json()["code"] == "CONNECT-SERVICE-HELD"
    assert asyncio.run(w.store.holds()) == {"m365-connect"} and len(w.assertions()) == 4
    [held] = w.journal("service.held")
    assert held.actor == SVC and "more than 4 signatures" in held.facts["reason"]
    # nothing but a person releases it, and the window starts again
    assert (
        w.call("POST", "/api/v1/services/m365-connect/release", "m365-connect").status_code == 403
    )
    assert w.call("POST", "/api/v1/services/m365-connect/release", "dora").status_code == 204
    assert w.journal("service.released")[0].facts == {
        "service": "m365-connect",
        "quota_reset": True,
    }
    assert w.use_own(account, nonce="again")[0].status_code == 200


def test_a_refusal_before_the_key_is_asked_does_not_use_up_the_quota(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    quota = Quota(rate_application=2, rate_caller=2, ceiling_application=1000, ceiling_caller=1000)
    w, _, account = make(tmp_path, monkeypatch, quota=quota)
    for _ in range(5):
        w.use_own(account, "flow")
    assert w.store.attempts == []
    assert [w.use_own(account, nonce=f"n{i}")[0].status_code for i in range(2)] == [200, 200]


def test_two_registries_over_one_store_share_the_count_and_a_restart_keeps_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    quota = Quota(
        rate_application=3, rate_caller=100, ceiling_application=1000, ceiling_caller=1000
    )
    w, app, account = make(tmp_path, monkeypatch, quota=quota)
    twin = World(tmp_path / "twin", monkeypatch, quota=quota, store=w.store, rsa=w.rsa)
    assert [
        w.use_own(account, nonce="a")[0].status_code,
        twin.use_own(account, nonce="b")[0].status_code,
        w.use_own(account, nonce="c")[0].status_code,
        twin.use_own(account, nonce="d")[0].status_code,
    ] == [200, 200, 200, 429]
    restarted = World(tmp_path / "again", monkeypatch, quota=quota, store=w.store, rsa=w.rsa)
    assert restarted.use_own(account, nonce="e")[0].status_code == 429
    assert app


def test_the_exit_export_holds_the_applications_and_the_accounts_of_m365_without_any_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from papaia_connect.main import export_exit  # noqa: PLC0415

    w, app, account = make(tmp_path, monkeypatch)
    exported = asyncio.run(export_exit(w.store))
    schema = json.loads(
        (Path(__file__).parent.parent / "schemas" / "connect-export-1.json").read_text()
    )
    assert list(Draft202012Validator(schema).iter_errors(exported)) == []
    [application] = exported["applications"]
    assert (application["id"], application["tenant_id"], application["client_id"]) == (
        app,
        TENANT,
        CLIENT,
    )
    [row] = exported["accounts"]
    assert (
        row["id"] == account
        and row["application"] == app
        and json.loads(row["resources"]) == json.loads(RESOURCES)
    )
    key = key_in_use(asyncio.run(w.store.assertion_keys(app)))
    text = json.dumps(exported)
    assert "BEGIN" not in text and key.thumbprint_sha256 not in text


def test_the_table_of_refusals_codes_and_statuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every refusal of the hand-over, triggered, with the code and status a caller sees."""
    seen: dict[str, tuple[int, str]] = {}

    def note(name: str, r: Any) -> None:
        seen[name] = (r.status_code, str(r.json().get("code")))

    quota = Quota(
        rate_application=2, rate_caller=100, ceiling_application=1000, ceiling_caller=1000
    )
    w, app, account = make(tmp_path, monkeypatch, quota=quota)
    _, public = recipient_key()
    body = {"account": account, "public_key": public, "client_nonce": "n-t"}
    note("no token", w.call("POST", "/api/v1/use/own", "nobody", json=body))
    note("a person", w.use_own(account, "anna")[0])
    note("another service account", w.use_own(account, "flow")[0])
    note("unknown account", w.use_own("0" * 32)[0])
    note(
        "body names the audience",
        w.call("POST", "/api/v1/use/own", "m365-connect", json={**body, "aud": "x"}),
    )
    note(
        "recipient key unusable",
        w.call("POST", "/api/v1/use/own", "m365-connect", json={**body, "public_key": "AA"}),
    )
    assert w.use_own(account, nonce="n-1")[0].status_code == 200
    assert w.use_own(account, nonce="n-2")[0].status_code == 200
    note("rate", w.use_own(account, nonce="n-3")[0])
    w.rsa.down = True
    other = World(tmp_path / "o", monkeypatch, quota=WIDE)
    t2 = other.target()
    a2 = other.application(t2)
    other.key(a2)
    acc2 = other.account(t2, a2)
    other.rsa.down = True
    note("key service down", other.use_own(acc2)[0])
    other.rsa.down = False
    other.call("POST", "/api/v1/services/m365-connect/hold", "dora")
    note("service held", other.use_own(acc2)[0])
    halted = make(tmp_path / "h", monkeypatch, halt=_halt(tmp_path / "halt", True))
    note("platform halt", halted[0].use_own(halted[2])[0])
    nokeys = World(tmp_path / "k", monkeypatch, quota=WIDE, signing=False)
    t3 = nokeys.target()
    a3 = nokeys.application(t3)
    nokeys.key(a3)
    note("signing not set up", nokeys.use_own(nokeys.account(t3, a3))[0])
    assert seen == TABLE, seen


TABLE = {
    "no token": (401, "CONNECT-UNAUTHENTICATED"),
    "a person": (403, "CONNECT-FORBIDDEN"),
    "another service account": (403, "CONNECT-NOT-ALLOWED"),
    "unknown account": (403, "CONNECT-NOT-ALLOWED"),
    "body names the audience": (422, "CONNECT-INVALID"),
    "recipient key unusable": (422, "CONNECT-INVALID"),
    "rate": (429, "CONNECT-RATE"),
    "key service down": (503, "CONNECT-KEYS"),
    "service held": (429, "CONNECT-SERVICE-HELD"),
    "platform halt": (503, "PK-HALT-001"),
    "signing not set up": (503, "CONNECT-KEYS"),
}
