"""The signing of the target m365 in the running service: start, checks, renewal, metrics."""

from __future__ import annotations

import ast
import asyncio
import datetime as dt
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from api_client import fresh_nonce
from m365_world import CLIENT, DRIVE, FOLDER, SITE, SVC, TENANT, World
from memory_keys import MemoryRsa

from papaia_connect import main as service
from papaia_connect.assertion_keys import KeyRef, key_error
from papaia_connect.m365 import KRITIS, Quota, Signing, quota_from_env, upkeep
from papaia_connect.model import RegistryError


def run(coro: Any) -> Any:
    return asyncio.run(coro)


class BoomError(AssertionError):
    """The signing was built although the installation has no Microsoft application."""


async def never() -> Signing:
    raise BoomError


# --- wiring at the start: only when an application exists -----------------------------


def test_a_standard_installation_without_an_application_never_builds_the_signing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch, signing=False)
    touched: list[str] = []

    async def spy(*args: Any, **kwargs: Any) -> Any:
        touched.append("assertion_keys_from_env")
        raise BoomError

    monkeypatch.setattr(service, "assertion_keys_from_env", spy)
    run(service.start_signing(w.registry, w.store, never))
    assert w.registry.signing is None and touched == []
    # the target exists but no application: still nothing is built
    w.target()
    run(service.start_signing(w.registry, w.store, never))
    assert w.registry.signing is None and touched == []


def test_an_installation_without_the_target_serves_everything_else_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch, signing=False)
    w.registry._signing_factory = never
    nextcloud = w.call(
        "POST",
        "/api/v1/targets",
        "dora",
        json={
            "protocol": "webdav",
            "kind": "nextcloud",
            "host": "cloud.example.test",
            "port": 443,
            "max_class": "internal",
            "groups": ["staff"],
        },
    ).json()["id"]
    body = {
        "service_account": "svc-flow-events",
        "target": nextcloud,
        "label": "S",
        "username": "u",
        "secret": {"password": "p"},
    }
    account = w.call("POST", "/api/v1/service-owned/accounts", "dora", json=body).json()["id"]
    r, _ = w.use_own(account, "flow")
    assert r.status_code == 200 and w.registry.signing is None  # the factory was not called
    assert "connect_m365_signing_configured 0" in w.call("GET", "/metrics", "dora").text


def test_with_an_application_the_start_builds_the_signing_and_checks_the_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch, signing=False)
    app = w.application(w.target())
    w.key(app)
    built = Signing(w.rsa, "openbao", Quota())

    async def build() -> Signing:
        return built

    run(service.start_signing(w.registry, w.store, build))
    assert w.registry.signing is built
    assert built._checked and all(error is None for _, error in built._checked.values())


def test_a_start_with_an_application_stops_on_the_manager_credentials_and_on_a_missing_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch, signing=False)
    w.application(w.target())
    token = tmp_path / "t"
    token.write_text("x")
    token.chmod(0o600)
    for env in (
        {
            "CONNECT_KEY_PROVIDER": "openbao",
            "CONNECT_OPENBAO_URL": "http://bao.test",
            "CONNECT_M365_SIGN_TOKEN_FILE": str(token),
            "CONNECT_M365_MANAGER_TOKEN_FILE": str(token),
        },
        {"CONNECT_KEY_PROVIDER": "openbao", "CONNECT_OPENBAO_URL": "http://bao.test"},
        {"CONNECT_KEY_PROVIDER": "pkcs11", "CONNECT_M365_MANAGER_PKCS11_PIN_FILE": str(token)},
    ):
        with pytest.raises(SystemExit) as stop:
            run(service.start_signing(w.registry, w.store, service.signing_factory(env)))
        assert stop.value.code == 1, env
        assert w.registry.signing is None


def unsuited(tmp_path: Path) -> tuple[dict[str, str], ...]:
    """Environments whose provider cannot hold signing keys; each one is otherwise complete,
    so only the provider check can be what refuses (a token file exists, mode 0600)."""
    token = tmp_path / "sign-token"
    token.write_text("service-token")
    token.chmod(0o600)
    return (
        {"CONNECT_KEY_PROVIDER": "file"},
        {},  # the default provider is `file`
        {
            "CONNECT_KEY_PROVIDER": "openbao",
            "CONNECT_PROFILE": "kritis",
            "CONNECT_OPENBAO_URL": "https://bao.test",
            "CONNECT_M365_SIGN_TOKEN_FILE": str(token),
        },
    )


def _metric(text: str, name: str) -> float:
    line = next(ln for ln in text.splitlines() if ln.startswith(name))
    return float(line.rsplit(" ", 1)[1])


def test_a_provider_that_cannot_hold_signing_keys_does_not_take_the_registry_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An application row can outlive a provider change; m365 then refuses, nothing else stops."""
    for n, env in enumerate(unsuited(tmp_path)):
        w = World(tmp_path / str(n), monkeypatch, signing=False)
        target = w.target()
        app = w.application(target)
        w.key(app)
        account = w.account(target, app)
        w.registry._signing_factory = service.signing_factory(env)
        run(service.start_signing(w.registry, w.store, service.signing_factory(env)))  # no exit
        assert w.registry.signing is None, env
        assert w.call("GET", "/api/v1/targets", "dora").status_code == 200
        r, _ = w.use_own(account)
        assert r.status_code == 503 and r.json()["code"] == "CONNECT-KEYS", env
        # refused by the explicit check, not by a failure that the catch-all turned into it
        assert "hand-over of m365 failed" not in caplog.text
        assert w.assertions() == [], env  # never signed, with no file key either
        # visible to monitoring: applications exist, nothing can sign, the refusal is counted
        text = w.call("GET", "/metrics", "dora").text
        assert _metric(text, "connect_m365_signing_configured") == 0
        assert _metric(text, "connect_m365_applications") == 1
        assert _metric(text, 'connect_m365_refusals_total{code="CONNECT-KEYS"}') == 1


def test_an_installation_with_nothing_to_sign_shows_no_application(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch, signing=False)
    text = w.call("GET", "/metrics", "dora").text
    assert _metric(text, "connect_m365_signing_configured") == 0
    assert _metric(text, "connect_m365_applications") == 0


def test_the_alert_for_applications_without_signing_matches_the_metrics() -> None:
    rules = (Path(__file__).parent.parent / "deploy" / "alerts" / "m365.rules.yaml").read_text()
    block = rules[rules.index("alert: ConnectM365SigningNotConfigured") :].split("- alert:")[0]
    assert "connect_m365_applications > 0" in block
    assert "connect_m365_signing_configured == 0" in block
    assert "severity: critical" in block and "for:" in block


def test_an_application_is_not_made_while_the_provider_cannot_hold_signing_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for n, env in enumerate(unsuited(tmp_path)):
        w = World(
            tmp_path / str(n),
            monkeypatch,
            signing=False,
            application_check=lambda env=env: service.check_signing_provider(env),
        )
        target = w.target()
        body = {"tenant_id": TENANT, "client_id": CLIENT, "target": target}
        r = w.call("POST", "/api/v1/m365/applications", "dora", json=body)
        assert r.status_code == 503 and r.json()["code"] == "CONNECT-KEYS", env
        assert run(w.store.applications()) == [], env
    suited = {"CONNECT_KEY_PROVIDER": "openbao", "CONNECT_OPENBAO_URL": "http://bao.test"}
    w = World(
        tmp_path / "ok",
        monkeypatch,
        signing=False,
        application_check=lambda: service.check_signing_provider(suited),
    )
    assert w.application(w.target())


def test_the_service_gives_the_registry_the_check_of_the_provider_and_the_factory() -> None:
    """`serve()` cannot run in a test; what it passes to `Registry(...)` is read from its code."""
    tree = ast.parse(Path(service.__file__).read_text())
    main = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "main")
    calls = [
        c
        for c in ast.walk(main)
        if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == "Registry"
    ]
    assert len(calls) == 1
    passed = {k.arg for k in calls[0].keywords}
    assert {"signing_factory", "application_check"} <= passed


def test_a_valid_environment_builds_the_service_part_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = tmp_path / "t"
    token.write_text("service-token")
    token.chmod(0o600)
    env = {
        "CONNECT_KEY_PROVIDER": "openbao",
        "CONNECT_OPENBAO_URL": "http://bao.test",
        "CONNECT_M365_SIGN_TOKEN_FILE": str(token),
        "CONNECT_M365_RATE_APPLICATION": "7",
    }
    signing = run(service.signing_factory(env)())
    assert signing.provider == "openbao" and signing.quota.rate_application == 7
    assert signing.halt is not None and not signing.halt.enabled  # stand-alone: no halt folder


def test_in_the_suite_without_a_halt_folder_the_signing_is_refused(
    tmp_path: Path,
) -> None:
    token = tmp_path / "t"
    token.write_text("service-token")
    token.chmod(0o600)
    env = {
        "CONNECT_KEY_PROVIDER": "openbao",
        "CONNECT_OPENBAO_URL": "http://bao.test",
        "CONNECT_M365_SIGN_TOKEN_FILE": str(token),
        "PAPAIA_MODE": "suite",
    }
    with pytest.raises(RegistryError):
        run(service.signing_factory(env)())


def test_the_first_application_made_at_run_time_gets_its_signing_on_the_first_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch, signing=False)
    calls: list[int] = []

    async def build() -> Signing:
        calls.append(1)
        return Signing(w.rsa, "openbao", Quota(rate_application=100, rate_caller=100))

    w.registry._signing_factory = build
    target = w.target()
    app = w.application(target)
    w.key(app)
    account = w.account(target, app)
    assert calls == []
    assert w.use_own(account)[0].status_code == 200
    assert w.use_own(account, nonce=fresh_nonce())[0].status_code == 200
    assert calls == [1]  # built once, with the same checks as at the start


def test_a_signing_that_cannot_be_built_at_run_time_refuses_every_use_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch, signing=False)

    async def build() -> Signing:
        raise RegistryError("CONNECT-INVALID", "manager credentials in the service")

    w.registry._signing_factory = build
    target = w.target()
    app = w.application(target)
    w.key(app)
    account = w.account(target, app)
    r, _ = w.use_own(account)
    assert r.status_code == 503 and r.json()["code"] == "CONNECT-KEYS" and w.assertions() == []


# --- quota values ----------------------------------------------------------------------


def test_the_quota_takes_the_variables_and_kritis_has_a_lower_maximum() -> None:
    assert quota_from_env({}, "standard") == Quota()
    assert (
        quota_from_env({}, "kritis") == KRITIS
        and KRITIS.rate_application < Quota().rate_application
    )
    q = quota_from_env({"CONNECT_M365_CEILING_CALLER": "50"}, "standard")
    assert q.ceiling_caller == 50 and q.rate_application == Quota().rate_application
    assert quota_from_env({"CONNECT_M365_RATE_CALLER": "5"}, "kritis").rate_caller == 5
    for env, profile in (
        ({"CONNECT_M365_RATE_CALLER": str(KRITIS.rate_caller + 1)}, "kritis"),
        ({"CONNECT_M365_CEILING_APPLICATION": "x"}, "standard"),
        ({"CONNECT_M365_RATE_APPLICATION": "0"}, "standard"),
        ({"CONNECT_M365_RATE_APPLICATION": "-3"}, "standard"),
    ):
        with pytest.raises(RegistryError):
            quota_from_env(env, profile)


# --- checks, renewal, metrics ------------------------------------------------------------


def test_a_check_is_kept_for_a_while_and_a_failure_is_counted_and_fails_closed() -> None:
    rsa = MemoryRsa()
    ref = KeyRef("m365-x", 1)
    run(rsa.create_version("m365-x", 1))
    now = [0.0]
    signing = Signing(rsa, "openbao", clock=lambda: now[0])
    checks: list[int] = []
    original = rsa.check

    async def counting(r: KeyRef) -> None:
        checks.append(1)
        await original(r)

    rsa.check = counting  # type: ignore[method-assign,assignment]
    run(signing.verify(ref))
    run(signing.verify(ref))
    assert checks == [1]  # one check serves the calls of the next minutes
    now[0] += 301
    run(signing.verify(ref))
    assert checks == [1, 1]
    del rsa.keys[ref]
    now[0] += 301
    for _ in range(2):
        with pytest.raises(RegistryError, match="not available"):
            run(signing.verify(ref))
    assert checks == [1, 1, 1] and signing.check_failures == 1  # the failure is kept 10 s
    now[0] += 11
    run(rsa.create_version("m365-x", 1))
    run(signing.verify(ref))  # the key is back: the check passes again


def test_the_start_check_counts_failures_and_leaves_the_start_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch)
    app = w.application(w.target())
    w.key(app)

    async def leaks(ref: KeyRef) -> None:
        raise key_error(f"key {ref.label} can leave the key service")

    w.rsa.check = leaks  # type: ignore[method-assign]
    assert w.signing is not None
    assert run(w.signing.verify_all(run(w.store.assertion_keys()))) == 1
    assert "connect_m365_key_check_ok 0" in w.call("GET", "/metrics", "dora").text


def test_the_metrics_name_registry_ids_and_counts_only_and_warn_of_an_ending_certificate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch, quota=Quota(rate_application=1, rate_caller=1))
    target = w.target()
    app = w.application(target)
    w.key(app)
    account = w.account(target, app)
    w.use_own(account)
    refused, _ = w.use_own(account, nonce=fresh_nonce())
    assert refused.json()["code"] == "CONNECT-RATE"  # by the rate, not by the nonce
    w.rsa.down = True
    text = w.call("GET", "/metrics", "dora").text
    assert "connect_m365_assertions_handed_total 1" in text
    assert 'connect_m365_refusals_total{code="CONNECT-RATE"} 1' in text
    assert f'connect_m365_certificate_days_left{{application="{app}"}} 3' in text  # about a year
    assert "connect_m365_key_service_failures_total" in text
    keys = run(w.store.assertion_keys())
    assert w.signing is not None
    now = dt.datetime.now(dt.UTC)
    assert w.signing.expiring(keys, now) == []
    soon = [replace(k, not_after=now + dt.timedelta(days=29)) for k in keys]
    assert w.signing.expiring(soon, now) == soon
    assert w.signing.expiring([replace(soon[0], state="retired")], now) == []


def test_the_metrics_hold_no_content_and_no_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = World(tmp_path, monkeypatch, quota=Quota(rate_application=1, rate_caller=1))
    target = w.target()
    app = w.application(target)
    w.key(app)
    account = w.account(target, app)
    w.use_own(account)
    refused, _ = w.use_own(account, nonce=fresh_nonce())
    assert refused.json()["code"] == "CONNECT-RATE"  # by the rate, not by the nonce
    text = w.call("GET", "/metrics", "dora").text
    # nothing a customer released or a person is named: no mailbox, tenant, client, site,
    # drive, folder, person or service account
    for secret in ("team@example.test", "example.test", TENANT, CLIENT, SITE, DRIVE, FOLDER):
        assert secret not in text
    for name in ("dora", "anna", "bert", SVC):
        assert name not in text
    # every sample is a name, labels of a known kind and a number; a route is the template
    # of the path, never a path with an id in it
    sample = re.compile(r"^([a-z0-9_]+)(?:\{(.*)\})? (-?[0-9.e+]+|[+-]?Inf|NaN)$")
    label = re.compile(r'([a-z_]+)="([^"]*)"')
    kinds = {"code", "application", "reason", "route", "le", "source", "kind", "method"}
    lines = [x for x in text.splitlines() if x and not x.startswith("#")]
    assert lines
    for line in lines:
        found = sample.fullmatch(line)
        assert found, line
        for key, value in label.findall(found.group(2) or ""):
            assert key in kinds, line
            assert "@" not in value, line
            if key == "route":
                assert re.fullmatch(r"/[A-Za-z0-9_/{}.-]*", value), line


class Renewing(MemoryRsa):
    """A key service with a token that renews or does not."""

    def __init__(self, ttls: list[float | None]) -> None:
        super().__init__()
        self.ttls, self.renew_failures, self.token_ttl = ttls, 0, 0.0

    async def renew_self(self) -> float:
        ttl = self.ttls.pop(0)
        if ttl is None:
            self.renew_failures += 1
            raise key_error("the token of the key service could not be renewed")
        self.token_ttl = ttl
        return ttl


def test_the_token_is_renewed_at_half_its_life_and_a_failure_is_counted_and_tried_soon() -> None:
    signing = Signing(Renewing([86400.0, None, 200.0, 1e9]), "openbao")
    assert run(signing.renew()) == 6 * 3600  # capped
    assert run(signing.renew()) == 60.0  # failed: soon again
    assert run(signing.renew()) == 100.0
    assert run(signing.renew()) == 6 * 3600
    assert "connect_m365_token_renew_failures_total 1" in signing.render(
        [], dt.datetime.now(dt.UTC)
    )
    assert run(Signing(MemoryRsa(), "openbao").renew()) is None  # a hardware module has none


def test_the_upkeep_checks_renews_and_never_ends_the_service() -> None:
    rsa = Renewing([3600.0, 3600.0])
    signing = Signing(rsa, "openbao")
    stop = asyncio.Event()
    seen: list[str] = []

    async def keys_of() -> list[Any]:
        seen.append("keys")
        if len(seen) == 1:
            raise RuntimeError("database away")  # must not end the loop
        stop.set()
        return []

    run(
        upkeep(
            lambda: signing, keys_of, stop, tick_s=0.01, clock=iter(range(0, 10**6, 400)).__next__
        )
    )
    assert seen == ["keys", "keys"]  # the first failed, the loop went on
    assert rsa.token_ttl == 3600.0 and rsa.renew_failures == 0
