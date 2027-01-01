"""The client assertion: claims, formats, signature, refusals (no key service needed)."""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import inspect
import json
import time
from contextlib import ExitStack
from typing import Any
from unittest.mock import patch

import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from memory_keys import MemoryRsa

from papaia_connect import assertion
from papaia_connect.assertion import (
    FORMATS,
    LIFETIME_S,
    LOGIN_HOST,
    audience,
    build_assertion,
    claims_of,
    new_jti,
    thumbprint,
    verify_signature,
)
from papaia_connect.assertion_keys import PS256, RS256, KeyRef
from papaia_connect.certificate import self_signed_certificate
from papaia_connect.model import RegistryError

TENANT = "00000000-0000-4000-8000-000000000001"
CLIENT = "11111111-2222-4333-8444-555555555555"
NOW = int(time.time()) + 10  # inside the window around the system clock
REF = KeyRef("m365-test", 1)


def run(coro: Any) -> Any:
    return asyncio.run(coro)


async def _setup(ref: KeyRef = REF) -> tuple[MemoryRsa, bytes]:
    keys = MemoryRsa()
    await keys.create_version(ref.label, ref.version)
    cert = await self_signed_certificate(keys, ref, "m365-connect-test")
    return keys, cert.der


def _public(der: bytes) -> rsa.RSAPublicKey:
    key = x509.load_der_x509_certificate(der).public_key()
    assert isinstance(key, rsa.RSAPublicKey)
    return key


def _parts(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes]:
    h, p, s = token.split(".")

    def dec(x: str) -> bytes:
        return base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))

    return json.loads(dec(h)), json.loads(dec(p)), dec(s)


def _assertion(
    fmt: str = PS256, now: int | None = None, jti: str | None = None
) -> tuple[MemoryRsa, bytes, Any]:
    """An assertion; only a test can fix the time and the `jti`, by replacing the sources."""
    keys, der = run(_setup())
    with ExitStack() as stack:
        if now is not None:
            stack.enter_context(patch.object(assertion, "clock", lambda: now))
        if jti is not None:
            stack.enter_context(patch.object(assertion, "new_jti", lambda: jti))
        a = run(build_assertion(keys, REF, der, tenant_id=TENANT, client_id=CLIENT, fmt=fmt))
    return keys, der, a


def test_the_claims_are_exactly_the_seven_of_the_adr_and_live_two_minutes() -> None:
    _, _, a = _assertion(now=NOW, jti="J")
    _, claims, _ = _parts(a.token)
    assert claims == {
        "aud": f"https://{LOGIN_HOST}/{TENANT}/oauth2/v2.0/token",
        "iss": CLIENT,
        "sub": CLIENT,
        "jti": "J",
        "iat": NOW - 5,
        "nbf": NOW - 5,
        "exp": NOW - 5 + 120,
    }
    assert claims["exp"] - claims["nbf"] == LIFETIME_S == 120
    assert a.exp == claims["exp"]


def test_a_longer_life_than_two_minutes_or_none_is_refused() -> None:
    aud = audience(LOGIN_HOST, TENANT)
    for life in (121, 0, -1, 3600):
        with pytest.raises(RegistryError):
            claims_of(aud=aud, client_id=CLIENT, jti="x", now=NOW, lifetime=life)
    assert claims_of(aud=aud, client_id=CLIENT, jti="x", now=NOW, lifetime=120)["exp"] == NOW + 115


def test_the_jti_is_128_random_bits_and_never_repeats() -> None:
    seen = {new_jti() for _ in range(200)}
    assert len(seen) == 200
    raw = base64.urlsafe_b64decode(next(iter(seen)) + "==")
    assert len(raw) == 16
    keys, der, a = _assertion()
    b = run(build_assertion(keys, REF, der, tenant_id=TENANT, client_id=CLIENT))
    assert a.jti != b.jti


@pytest.mark.parametrize(
    ("fmt", "header_name", "digest"),
    [(PS256, "x5t#S256", hashlib.sha256), (RS256, "x5t", hashlib.sha1)],
)
def test_the_two_formats_carry_their_header_and_no_other(
    fmt: str, header_name: str, digest: Any
) -> None:
    _, der, a = _assertion(fmt)
    header, _, _ = _parts(a.token)
    expected = base64.urlsafe_b64encode(digest(der).digest()).rstrip(b"=").decode()
    assert header == {"alg": fmt, "typ": "JWT", header_name: expected}
    assert thumbprint(der, header_name) == expected


def test_no_other_algorithm_or_header_can_be_set() -> None:
    assert set(FORMATS) == {"PS256", "RS256"}
    keys, der = run(_setup())
    before = len(keys.signed)  # the certificate was signed
    for fmt in ("none", "HS256", "ES256", "PS384", "", "ps256"):
        with pytest.raises(RegistryError):
            run(build_assertion(keys, REF, der, tenant_id=TENANT, client_id=CLIENT, fmt=fmt))
    assert len(keys.signed) == before  # nothing was signed for a refused format


@pytest.mark.parametrize("fmt", [PS256, RS256])
def test_the_signature_verifies_with_the_public_key_of_the_certificate(fmt: str) -> None:
    _, der, a = _assertion(fmt)
    public = _public(der)
    h, p, sig = _parts(a.token)
    message = a.token.rsplit(".", 1)[0].encode()
    assert verify_signature(public, fmt, sig, message)
    # an independent library takes it too (PyJWT checks PSS with the hash length as salt)
    decoded = jwt.decode(
        a.token,
        public,
        algorithms=[fmt],
        audience=audience(LOGIN_HOST, TENANT),
        options={"require": ["exp", "nbf", "iat", "aud", "iss", "sub", "jti"]},
    )
    assert decoded["iss"] == CLIENT and h["alg"] == fmt and p["sub"] == CLIENT


def test_pss_is_made_with_a_salt_of_the_hash_length_and_no_other() -> None:
    _, der, a = _assertion(PS256)
    public = _public(der)
    sig = _parts(a.token)[2]
    message = a.token.rsplit(".", 1)[0].encode()
    for salt, ok in ((32, True), (222, False), (20, False)):
        scheme = padding.PSS(padding.MGF1(hashes.SHA256()), salt)
        try:
            public.verify(sig, message, scheme, hashes.SHA256())
            valid = True
        except Exception:
            valid = False
        assert valid is ok


@pytest.mark.parametrize("fmt", [PS256, RS256])
def test_a_changed_payload_or_header_is_refused(fmt: str) -> None:
    _, der, a = _assertion(fmt)
    public = _public(der)
    h, p, sig = a.token.split(".")
    other = base64.urlsafe_b64encode(
        json.dumps({**_parts(a.token)[1], "sub": "someone-else"}).encode()
    ).rstrip(b"=")
    assert not verify_signature(public, fmt, sig_bytes(sig), f"{h}.{other.decode()}".encode())
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(
            f"{h}.{other.decode()}.{sig}",
            public,
            algorithms=[fmt],
            audience=audience(LOGIN_HOST, TENANT),
        )


def sig_bytes(sig: str) -> bytes:
    return base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))


def test_audience_issuer_and_subject_come_from_the_application_and_the_target() -> None:
    keys, der = run(_setup())
    before = len(keys.signed)
    with pytest.raises(RegistryError):  # another host is not an approved token endpoint
        run(
            build_assertion(keys, REF, der, tenant_id=TENANT, client_id=CLIENT, host="evil.example")
        )
    with pytest.raises(RegistryError):
        run(build_assertion(keys, REF, der, tenant_id=TENANT + "/../x", client_id=CLIENT))
    with pytest.raises(RegistryError):
        run(build_assertion(keys, REF, der, tenant_id=TENANT, client_id="not-a-guid"))
    assert len(keys.signed) == before


def test_a_key_version_that_does_not_belong_to_the_certificate_never_signs_out() -> None:
    keys, der = run(_setup())
    run(keys.create_version("m365-test", 2))
    with pytest.raises(RegistryError) as e:
        run(build_assertion(keys, KeyRef("m365-test", 2), der, tenant_id=TENANT, client_id=CLIENT))
    assert e.value.code == "CONNECT-KEYS"


def test_a_provider_failure_stops_the_call_without_a_value_in_the_text() -> None:
    keys, der = run(_setup())
    keys.down = True
    with pytest.raises(RegistryError) as e:
        run(build_assertion(keys, REF, der, tenant_id=TENANT, client_id=CLIENT))
    assert e.value.code == "CONNECT-KEYS" and CLIENT not in str(e.value)


def test_the_token_is_not_part_of_repr_or_the_error_of_a_wrong_certificate() -> None:
    _, _, a = _assertion()
    assert a.token not in repr(a) and a.token.split(".")[2] not in repr(a)
    keys, _ = run(_setup())
    with pytest.raises(RegistryError) as e:
        run(build_assertion(keys, REF, b"not a certificate", tenant_id=TENANT, client_id=CLIENT))
    assert "not a certificate" not in str(e.value)


def test_a_clock_that_runs_five_seconds_ahead_still_sees_a_valid_assertion() -> None:
    keys, der = run(_setup())
    a = run(build_assertion(keys, REF, der, tenant_id=TENANT, client_id=CLIENT))
    _, claims, _ = _parts(a.token)
    assert claims["nbf"] <= time.time() - 4  # backdated, not "now"
    assert claims["exp"] > time.time()
    assert dt.datetime.now(dt.UTC).timestamp() - claims["iat"] < 10


def test_a_caller_cannot_pass_the_time_or_the_jti() -> None:
    keys, der = run(_setup())
    for extra in ({"now": NOW}, {"jti": "J"}):
        with pytest.raises(TypeError):
            run(build_assertion(keys, REF, der, tenant_id=TENANT, client_id=CLIENT, **extra))
    assert not {"now", "jti"} & set(inspect.signature(build_assertion).parameters)


def test_a_time_far_from_the_system_clock_is_refused_before_anything_is_signed() -> None:
    keys, der = run(_setup())
    before = len(keys.signed)  # the setup signed the certificate
    for offset in (-3600, -(assertion.CLOCK_WINDOW_S + 5), assertion.CLOCK_WINDOW_S + 5, 86_400):
        with (
            patch.object(assertion, "clock", lambda offset=offset: int(time.time()) + offset),
            pytest.raises(RegistryError, match="system clock"),
        ):
            run(build_assertion(keys, REF, der, tenant_id=TENANT, client_id=CLIENT))
    assert len(keys.signed) == before
    with patch.object(assertion, "clock", lambda: int(time.time()) + 5):
        run(build_assertion(keys, REF, der, tenant_id=TENANT, client_id=CLIENT))  # inside: fine


def test_every_call_draws_a_new_jti_and_signs_once() -> None:
    keys, der = run(_setup())
    before = len(keys.signed)
    tokens = [
        run(build_assertion(keys, REF, der, tenant_id=TENANT, client_id=CLIENT)) for _ in range(20)
    ]
    assert len({a.jti for a in tokens}) == 20
    assert len(keys.signed) - before == 20  # one signature per call
