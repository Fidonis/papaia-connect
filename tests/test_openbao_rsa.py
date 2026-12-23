"""The Transit provider of the assertion keys, against a recorded server (no container).

What the provider sends is fixed here; the live suite (`make test-live`) shows
that a real OpenBao accepts it under the policy of the service.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from papaia_connect.assertion_keys import (
    ATTEMPTS,
    PS256,
    RS256,
    KeyRef,
    OpenBaoRsa,
    check_algorithm,
    valid_label,
)
from papaia_connect.model import RegistryError

SECRET_TOKEN = "s.token-that-must-never-appear"
REF = KeyRef("m365-acme", 2)
KEY = rsa.generate_private_key(65537, 2048)
PEM = (
    KEY.public_key()
    .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    .decode()
)


def run(coro: Any) -> Any:
    return asyncio.run(coro)


class Bao:
    """A Transit server that records requests and answers from a script."""

    def __init__(self, **state: Any) -> None:
        self.requests: list[httpx.Request] = []
        self.state = {
            "type": "rsa-2048",
            "exportable": False,
            "allow_plaintext_backup": False,
            "imported_key": False,
            "auto_rotate_period": 0,
            "latest_version": 2,
            "min_decryption_version": 1,
            "keys": {"1": {"public_key": PEM}, "2": {"public_key": PEM}},
            **state,
        }
        self.sign_status = 200
        self.signature = base64.b64encode(b"\x01" * 256).decode()
        self.prefix = "vault:v2:"
        self.raises: dict[str, Exception] = {}  # by path suffix: what the transport does

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        for suffix, exc in self.raises.items():
            if path.endswith(suffix):
                raise exc
        if "/sign/" in path:
            if self.sign_status != 200:
                return httpx.Response(self.sign_status, json={"errors": ["x"]})
            return httpx.Response(200, json={"data": {"signature": self.prefix + self.signature}})
        if request.method == "GET":
            return httpx.Response(200, json={"data": self.state})
        return httpx.Response(204)

    def provider(self) -> OpenBaoRsa:
        http = httpx.AsyncClient(
            base_url="http://bao.invalid", transport=httpx.MockTransport(self.handler)
        )
        return OpenBaoRsa(http, token=SECRET_TOKEN)

    def body(self, index: int = -1) -> dict[str, Any]:
        return json.loads(self.requests[index].content)  # type: ignore[no-any-return]


def test_a_ps256_call_sets_every_parameter_and_never_a_default() -> None:
    bao = Bao()
    sig = run(bao.provider().sign(REF, PS256, b"header.payload"))
    assert len(sig) == 256
    req = bao.requests[-1]
    assert (
        req.method == "POST" and req.url.path == "/v1/transit/sign/m365-acme"
    )  # no hash in the path
    assert req.headers["X-Vault-Token"] == SECRET_TOKEN
    assert bao.body() == {
        "input": base64.b64encode(b"header.payload").decode(),
        "hash_algorithm": "sha2-256",
        "signature_algorithm": "pss",
        "salt_length": "hash",
        "key_version": 2,
    }


def test_an_rs256_call_is_pkcs1v15_with_the_version_and_nothing_else() -> None:
    bao = Bao()
    run(bao.provider().sign(REF, RS256, b"m"))
    assert bao.body() == {
        "input": base64.b64encode(b"m").decode(),
        "hash_algorithm": "sha2-256",
        "signature_algorithm": "pkcs1v15",
        "key_version": 2,
    }


@pytest.mark.parametrize("alg", [PS256, RS256])
def test_a_call_never_batches_and_never_asks_for_a_marshaling(alg: str) -> None:
    bao = Bao()
    run(bao.provider().sign(REF, alg, b"m"))
    body = bao.body()
    assert not {"batch_input", "marshaling_algorithm", "prehashed", "context"} & set(body)
    assert isinstance(body["input"], str)  # one message, not a list


def test_an_unknown_algorithm_is_refused_before_a_call() -> None:
    bao = Bao()
    for alg in ("none", "HS256", "PS384", "ps256"):
        with pytest.raises(RegistryError):
            run(bao.provider().sign(REF, alg, b"m"))
    assert bao.requests == []
    with pytest.raises(RegistryError):
        check_algorithm("")


def test_a_signature_of_another_version_or_of_the_wrong_size_is_refused() -> None:
    bao = Bao()
    bao.prefix = "vault:v1:"
    with pytest.raises(RegistryError, match="another version"):
        run(bao.provider().sign(REF, PS256, b"m"))
    bao = Bao()
    bao.signature = base64.b64encode(b"short").decode()
    with pytest.raises(RegistryError, match="no signature"):
        run(bao.provider().sign(REF, PS256, b"m"))


def test_a_server_that_does_not_answer_fails_closed_after_bounded_tries_and_leaks_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls = []

    def dead(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise httpx.ConnectError(f"refused for {request.headers['X-Vault-Token']}")

    http = httpx.AsyncClient(base_url="http://bao.invalid", transport=httpx.MockTransport(dead))
    keys = OpenBaoRsa(http, token=SECRET_TOKEN)
    with caplog.at_level(logging.DEBUG), pytest.raises(RegistryError) as e:
        run(keys.sign(REF, PS256, b"super-secret-message"))
    assert e.value.code == "CONNECT-KEYS" and "unavailable" in str(e.value)
    assert len(calls) == ATTEMPTS == 2 and keys.failures == 1
    everything = str(e.value) + caplog.text + repr(e.value.__cause__)
    assert SECRET_TOKEN not in everything and "super-secret-message" not in everything


def test_a_refusing_server_is_not_asked_twice_and_the_text_has_no_value(
    caplog: pytest.LogCaptureFixture,
) -> None:
    bao = Bao()
    bao.sign_status = 403
    keys = bao.provider()
    with caplog.at_level(logging.DEBUG), pytest.raises(RegistryError) as e:
        run(keys.sign(REF, PS256, b"m"))
    assert len(bao.requests) == 1 and keys.failures == 1
    assert SECRET_TOKEN not in str(e.value) + caplog.text
    assert str(e.value) == "CONNECT-KEYS: key service refused sign"


def test_a_signature_is_never_repeated_after_the_request_went_out() -> None:
    # 5xx or a lost answer: the key service may have signed, so no second request
    bao = Bao()
    bao.sign_status = 503
    keys = bao.provider()
    with pytest.raises(RegistryError):
        run(keys.sign(REF, PS256, b"m"))
    assert len(bao.requests) == 1 and keys.calls == 1
    for exc in (httpx.ReadTimeout("x"), httpx.ReadError("x"), httpx.WriteTimeout("x")):
        bao = Bao()
        bao.raises["/sign/m365-acme"] = exc
        with pytest.raises(RegistryError):
            run(bao.provider().sign(REF, PS256, b"m"))
        assert len(bao.requests) == 1


def test_a_signature_is_tried_again_only_when_the_connection_was_never_made() -> None:
    for exc in (httpx.ConnectError("x"), httpx.ConnectTimeout("x")):
        bao = Bao()
        bao.raises["/sign/m365-acme"] = exc
        with pytest.raises(RegistryError):
            run(bao.provider().sign(REF, PS256, b"m"))
        assert len(bao.requests) == ATTEMPTS  # nothing was sent, so nothing can be signed twice


def test_a_read_is_tried_once_more_on_a_server_error() -> None:
    bao = Bao()
    bao.raises["/keys/m365-acme"] = httpx.ReadTimeout("x")
    with pytest.raises(RegistryError):
        run(bao.provider().public(REF))
    assert len(bao.requests) == ATTEMPTS


def test_the_public_key_is_read_once_and_a_blocked_version_is_not_served() -> None:
    bao = Bao()
    keys = bao.provider()
    one = run(keys.public(REF))
    two = run(keys.public(REF))
    assert one.public_numbers() == KEY.public_key().public_numbers() == two.public_numbers()
    assert len(bao.requests) == 1  # only public data is cached
    blocked = Bao(min_decryption_version=3)
    with pytest.raises(RegistryError, match="not available"):
        run(blocked.provider().public(REF))
    with pytest.raises(RegistryError, match="not available"):
        run(Bao().provider().public(KeyRef("m365-acme", 9)))


def test_a_key_that_shows_the_exportable_flag_is_refused() -> None:
    run(Bao().provider().check(REF))
    for flag in ("exportable", "allow_plaintext_backup"):
        with pytest.raises(RegistryError, match="can leave"):
            run(Bao(**{flag: True}).provider().check(REF))
    with pytest.raises(RegistryError):  # a key of another type
        run(Bao(type="aes256-gcm96").provider().check(REF))


def test_an_imported_key_and_a_key_that_rotates_by_itself_are_refused() -> None:
    for state in ({"imported_key": True}, {"imported_key": None}, {"auto_rotate_period": 3600}):
        with pytest.raises(RegistryError, match="not made here"):
            run(Bao(**state).provider().check(REF))
    keys = Bao(imported_key=True).provider()
    with pytest.raises(RegistryError):  # the ceremony checks the new version as well
        run(keys.check(REF))


def test_a_write_is_never_repeated_and_a_lost_answer_leaves_the_version_to_resume() -> None:
    # case b: the rotate request went out and its answer was lost
    for exc in (httpx.ReadTimeout("x"), httpx.ConnectError("x"), httpx.ReadError("x")):
        bao = Bao(latest_version=1)
        bao.raises["/rotate"] = exc
        with pytest.raises(RegistryError):
            run(bao.provider().create_version("m365-acme", 2))
        assert [r.url.path for r in bao.requests].count("/v1/transit/keys/m365-acme/rotate") == 1
    for status in (502, 503, 504):  # a 5xx on a write is final as well
        bao = Bao(latest_version=1)

        def handler(request: httpx.Request, bao: Bao = bao, status: int = status) -> httpx.Response:
            bao.requests.append(request)
            if request.url.path.endswith("/rotate"):
                return httpx.Response(status)
            return httpx.Response(200, json={"data": bao.state})

        keys = OpenBaoRsa(
            httpx.AsyncClient(
                base_url="http://bao.invalid", transport=httpx.MockTransport(handler)
            ),
            token=SECRET_TOKEN,
        )
        with pytest.raises(RegistryError):
            run(keys.create_version("m365-acme", 2))
        assert [r.url.path for r in bao.requests].count("/v1/transit/keys/m365-acme/rotate") == 1


def test_latest_reports_the_highest_version_or_none() -> None:
    assert run(Bao(latest_version=3).provider().latest("m365-acme")) == 3


def test_labels_are_checked() -> None:
    for bad in ("", "A", "a/b", "../x", "a" * 65, "a b"):
        with pytest.raises(RegistryError):
            valid_label(bad)
    assert valid_label("m365-acme") == "m365-acme"
    with pytest.raises(RegistryError):
        KeyRef("m365-acme", 0)


def test_retiring_blocks_below_the_floor_then_trims_and_says_when_trim_failed() -> None:
    bao = Bao()
    removed = run(bao.provider().retire(KeyRef("m365-acme", 1), keep_from=2))
    assert removed is True
    assert [(r.method, r.url.path) for r in bao.requests] == [
        ("POST", "/v1/transit/keys/m365-acme/config"),
        ("POST", "/v1/transit/keys/m365-acme/trim"),
    ]
    assert json.loads(bao.requests[0].content) == {
        "min_decryption_version": 2,
        "min_encryption_version": 2,
    }
    assert json.loads(bao.requests[1].content) == {"min_available_version": 2}

    def trim_refused(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/trim"):
            return httpx.Response(400, json={"errors": ["no"]})
        return httpx.Response(204)

    http = httpx.AsyncClient(
        base_url="http://bao.invalid", transport=httpx.MockTransport(trim_refused)
    )
    assert run(OpenBaoRsa(http, token=SECRET_TOKEN).retire(REF, keep_from=3)) is False
    # only the lowest version can be retired: the floor must lie above it
    for keep in (None, 2, 1):
        with pytest.raises(RegistryError, match="lowest version"):
            run(Bao().provider().retire(REF, keep_from=keep))
