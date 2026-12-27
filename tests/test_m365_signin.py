"""The redeemer, the validation of id tokens and the settings of person connections."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Callable
from typing import Any

import httpx
import jwt
import pytest
from signin_replica import AUTHORITY, Replica, challenge_of

from papaia_connect.idtoken import IdTokenError, validate_microsoft
from papaia_connect.person_config import ConfigError, persons_config
from papaia_connect.redeemer import CodeRequest, DirectRedeemer, RedeemError, RefreshRequest

TENANT = "00000000-0000-4000-8000-000000000001"
CLIENT = "99999999-2222-4333-8444-555555555555"
OID = "aaaaaaaa-1111-4222-8333-444444444444"
REDIRECT = "https://connect.example.test/api/v1/m365/connect/callback"
VERIFIER = "v" * 64


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def assertion(tenant: str = TENANT) -> str:
    aud = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
    return jwt.encode({"iss": CLIENT, "aud": aud}, "k" * 32, algorithm="HS256")


def make() -> tuple[Replica, DirectRedeemer]:
    replica = Replica(TENANT, CLIENT)
    http = httpx.AsyncClient(transport=httpx.ASGITransport(app=replica.app))
    return replica, DirectRedeemer(http, authority=AUTHORITY)


def code_request(code: str, **kw: Any) -> CodeRequest:
    fields: dict[str, Any] = {
        "tenant_id": TENANT,
        "client_id": CLIENT,
        "client_assertion": assertion(),
        "code": code,
        "code_verifier": VERIFIER,
        "redirect_uri": REDIRECT,
        "scope": "openid",
    }
    return CodeRequest(**(fields | kw))


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def test_a_code_is_redeemed_once_with_the_verifier_and_the_exact_redirect() -> None:
    replica, redeemer = make()
    code = replica.authorize(
        oid=OID, nonce="n1", challenge=challenge_of(VERIFIER), redirect_uri=REDIRECT
    )
    tokens = run(redeemer.redeem_code(code_request(code)))
    assert tokens.refresh_token and tokens.id_token and tokens.expires_in == 3599
    assert "secret" not in repr(tokens) and tokens.access_token not in repr(tokens)
    with pytest.raises(RedeemError) as again:  # a reused code
        run(redeemer.redeem_code(code_request(code)))
    assert again.value.error == "invalid_grant"


def test_a_wrong_verifier_or_redirect_gets_nothing() -> None:
    replica, redeemer = make()
    for bad in ({"code_verifier": "w" * 64}, {"redirect_uri": REDIRECT + "/x"}):
        code = replica.authorize(
            oid=OID, nonce="n1", challenge=challenge_of(VERIFIER), redirect_uri=REDIRECT
        )
        with pytest.raises(RedeemError):
            run(redeemer.redeem_code(code_request(code, **bad)))


def test_errors_are_classified_and_only_the_code_is_kept() -> None:
    replica, redeemer = make()
    request = RefreshRequest(TENANT, CLIENT, assertion(), "rt", "openid")
    cases = [
        ((400, "invalid_grant"), "reconnect"),
        ((400, "interaction_required"), "reconnect"),
        ((400, "consent_required"), "reconnect"),
        ((503, "temporarily_unavailable"), "transient"),
        ((500, "server_error"), "transient"),
        ((401, "invalid_client"), "transient"),
        ((400, "Not A Code With Spaces"), "transient"),
    ]
    for failure, kind in cases:
        replica.failures.append(failure)
        with pytest.raises(RedeemError) as raised:
            run(redeemer.refresh(request))
        assert raised.value.kind == kind
        assert "AADSTS" not in str(raised.value) and "person" not in str(raised.value)


def test_the_tenant_is_a_guid_never_a_wildcard_tenant() -> None:
    _, redeemer = make()
    for tenant in ("common", "organizations", "consumers", TENANT + "/x", "../x"):
        with pytest.raises(RedeemError):
            run(redeemer.refresh(RefreshRequest(tenant, CLIENT, assertion(), "rt", "openid")))


def test_redirects_are_not_followed_and_a_dead_host_is_transient() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.test/"})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    redeemer = DirectRedeemer(http, authority=AUTHORITY)
    with pytest.raises(RedeemError) as raised:
        run(redeemer.refresh(RefreshRequest(TENANT, CLIENT, assertion(), "rt", "openid")))
    assert raised.value.kind == "transient"

    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    redeemer = DirectRedeemer(httpx.AsyncClient(transport=httpx.MockTransport(broken)))
    with pytest.raises(RedeemError) as raised:
        run(redeemer.refresh(RefreshRequest(TENANT, CLIENT, assertion(), "rt", "openid")))
    assert raised.value.kind == "transient"


def validate(
    token: str, redeemer: DirectRedeemer, *, nonce: str = "n1", tenant: str = TENANT
) -> Any:
    async def keys(kid: str) -> Any:
        return await redeemer.signing_key(tenant, kid)

    return run(
        validate_microsoft(
            token,
            keys,
            tenant_id=tenant,
            client_id=CLIENT,
            nonce_digest=digest(nonce),
            digest=digest,
        )
    )


def test_a_good_id_token_gives_tenant_and_object_id() -> None:
    replica, redeemer = make()
    who = validate(replica.id_token(OID, "n1"), redeemer)
    assert (who.tenant_id, who.object_id, who.guest) == (TENANT, OID, False)
    assert who.display == "Anna Test anna@example.test"


@pytest.mark.parametrize(
    "text",
    [
        "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",  # Persian, ZWNJ
        "\u0915\u094d\u200c\u0937",  # Hindi, ZWNJ
        "\u0d28\u0d4d\u200d\u0d28",  # Malayalam, ZWJ
        "\U0001f469\u200d\U0001f4bb",  # emoji sequence, ZWJ
        "\u05e9\u05dc\u05d5\u05dd\u200f",  # Hebrew, RLM
        "x\u200ey",  # LRM
        "Anna\u00adTest",  # soft hyphen
    ],
)
def test_the_display_text_keeps_the_names_a_script_needs(text: str) -> None:
    replica, redeemer = make()
    who = validate(replica.id_token(OID, "n1", name=text), redeemer)
    assert who.display == f"{text} anna@example.test"


@pytest.mark.parametrize(
    "text",
    [
        "rechnung\u202efdp",  # override
        "x\u202ay",  # embedding
        "x\u2066y",  # isolate
        "x\u2069y",
        "a\u200bb",  # zero width space
        "a\u2060b",  # word joiner
        "a\ufeffb",
        "a\u3164b",  # hangul filler
        "x\u2028y",  # line separator
        "x\ny",
        "a\u206ab",  # deprecated format characters
        "a\u206fb",
        "a\ufff9b",  # interlinear annotation
        "a\ufffbb",
        "a\U000e0041b",  # a tag character
        # The flag of England is a black flag and tag characters. It is dropped on purpose:
        # tag characters can carry text no one sees, and a name needs no flag.
        "x\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007fy",
    ],
)
def test_the_display_text_carries_no_direction_or_invisible_characters(text: str) -> None:
    replica, redeemer = make()
    who = validate(replica.id_token(OID, "n1", name=text), redeemer)
    assert who.display == "anna@example.test"  # the unsafe value is left out, the rest stays


@pytest.mark.parametrize(
    "tamper",
    [
        lambda r: r.id_token(OID, "other"),  # nonce
        lambda r: r.id_token(OID, "n1", tid="10000000-0000-4000-8000-000000000001"),  # tenant
        lambda r: r.id_token(OID, "n1", aud="someone-else"),  # audience
        lambda r: r.id_token(OID, "n1", iss="https://evil.test/x/v2.0"),  # issuer
        lambda r: r.id_token(OID, "n1", exp=1),  # expired
        lambda r: r.id_token("not-a-guid", "n1"),  # object id
    ],
)
def test_a_bad_id_token_is_refused(tamper: Callable[[Replica], str]) -> None:
    replica, redeemer = make()
    with pytest.raises(IdTokenError):
        validate(tamper(replica), redeemer)


def test_an_id_token_of_another_key_or_algorithm_is_refused() -> None:
    replica, redeemer = make()
    other = Replica(TENANT, CLIENT)
    with pytest.raises(IdTokenError):
        validate(other.id_token(OID, "n1"), redeemer)
    forged = jwt.encode(
        {"iss": "x", "aud": CLIENT}, "k" * 32, algorithm="HS256", headers={"kid": "k1"}
    )
    with pytest.raises(IdTokenError):
        validate(forged, redeemer)
    none = jwt.encode({"aud": CLIENT}, "", algorithm="none")
    with pytest.raises(IdTokenError):
        validate(none, redeemer)


def test_guests_are_recognised() -> None:
    replica, redeemer = make()
    iss = "https://sts.example.test/home/"
    assert validate(replica.id_token(OID, "n1", idp=iss), redeemer).guest
    assert validate(replica.id_token(OID, "n1", acct=1), redeemer).guest
    assert validate(
        replica.id_token(OID, "n1", preferred_username="a_x#EXT#@t.test"), redeemer
    ).guest


def env(**kw: str) -> dict[str, str]:
    base = {
        "CONNECT_M365_PERSONS": "direct",
        "CONNECT_PUBLIC_URL": "https://connect.example.test",
        "CONNECT_M365_SESSION_CLIENT": "connect-m365-session",
        "CONNECT_OIDC_ISSUER": "https://id.example.test/realms/papaia",
    }
    return base | kw


def test_the_function_is_off_by_default() -> None:
    assert not persons_config({}).on
    assert not persons_config({"CONNECT_M365_PERSONS": "off", "CONNECT_PUBLIC_URL": "x"}).on


def test_the_redirect_uri_is_derived_exactly() -> None:
    config = persons_config(env())
    assert config.redirect_uri == "https://connect.example.test/api/v1/m365/connect/callback"
    assert config.on and not config.allow_guests and config.idle_days == 90


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("CONNECT_PUBLIC_URL", "http://connect.example.test"),
        ("CONNECT_PUBLIC_URL", "https://connect.example.test/path"),
        ("CONNECT_PUBLIC_URL", "https://connect.example.test?x=1"),
        ("CONNECT_PUBLIC_URL", "https://connect.example.test#f"),
        ("CONNECT_PUBLIC_URL", "https://*.example.test"),
        ("CONNECT_PUBLIC_URL", "https://u:p@connect.example.test"),
        ("CONNECT_PUBLIC_URL", "https://localhost"),
        ("CONNECT_PUBLIC_URL", ""),
        ("CONNECT_M365_SESSION_CLIENT", ""),
        ("CONNECT_M365_RETURN_PATH", "//evil.test"),
        ("CONNECT_M365_RETURN_PATH", "https://evil.test/"),
        ("CONNECT_M365_RETURN_PATH", "/a?b"),
        ("CONNECT_M365_PERSON_IDLE_DAYS", "0"),
        ("CONNECT_M365_PERSON_IDLE_DAYS", "x"),
        ("CONNECT_M365_PERSONS", "mock"),
    ],
)
def test_a_wrong_setting_stops_the_start(name: str, value: str) -> None:
    with pytest.raises(ConfigError) as raised:
        persons_config(env(**{name: value}))
    assert value not in str(raised.value) or not value


def test_localhost_only_in_the_development_stack() -> None:
    config = persons_config(
        env(CONNECT_PUBLIC_URL="http://localhost:8080", CONNECT_M365_PERSONS_DEV="1")
    )
    assert config.redirect_uri.startswith("http://localhost:8080/")
