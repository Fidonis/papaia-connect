"""Hand-over sealed with hybrid post-quantum HPKE, bound to call, service and destination."""

from __future__ import annotations

import base64
import time
from typing import Any

import pytest
from cryptography.hazmat.primitives import hpke

from papaia_connections.sealing import (
    SUITE_NAME,
    SealingError,
    open_sealed,
    recipient_key,
    seal,
)

VALUES = {"username": "anna", "password": "pw-1"}
TARGET = {"protocol": "imap", "host": "mail.example.test", "port": 993, "tls": True, "path": ""}


def claims(**over: Any) -> dict[str, Any]:
    now = int(time.time())
    return {
        "account": "a1",
        "person": "anna",
        "service": "assist",
        "client_nonce": "n-1",
        "target": TARGET,
        "values": VALUES,
        "iat": now,
        "exp": now + 60,
        **over,
    }


def open_(sealed: Any, private: Any, **expect: Any) -> dict[str, Any]:
    want = {
        "reference": "ref-1",
        "service": "assist",
        "account": "a1",
        "person": "anna",
        "client_nonce": "n-1",
        **expect,
    }
    return open_sealed(sealed, private, **want)


def test_only_the_key_of_the_call_opens_the_values() -> None:
    private, public = recipient_key()
    sealed = seal(claims(), public, "ref-1", "assist")
    assert "pw-1" not in str(sealed) and "mail.example.test" not in str(sealed)
    opened = open_(sealed, private)
    assert opened["values"] == VALUES and opened["target"] == TARGET
    other, _ = recipient_key()
    with pytest.raises(SealingError):
        open_(sealed, other)


@pytest.mark.parametrize(
    "expect",
    [
        {"reference": "ref-2"},
        {"service": "flow"},
        {"account": "a2"},
        {"person": "ben"},
        {"client_nonce": "n-2"},
    ],
)
def test_the_seal_is_bound_to_call_service_account_person_and_nonce(
    expect: dict[str, Any],
) -> None:
    private, public = recipient_key()
    sealed = seal(claims(), public, "ref-1", "assist")
    with pytest.raises(SealingError):
        open_(sealed, private, **expect)


def test_an_expired_hand_over_does_not_open() -> None:
    private, public = recipient_key()
    sealed = seal(claims(exp=int(time.time()) - 1), public, "ref-1", "assist")
    with pytest.raises(SealingError):
        open_(sealed, private)


def test_the_hand_over_is_plain_hpke_with_the_documented_hybrid_suite() -> None:
    """ML-KEM-1024 with P-384 (CNSA 2.0, hybrid as BSI TR-02102 recommends)."""
    private, public = recipient_key()
    sealed = seal(claims(), public, "ref-1", "assist")
    assert sealed["suite"] == SUITE_NAME == "hpke-mlkem1024-p384-hkdf-sha384-aes-256-gcm"
    suite = hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)
    plain = suite.decrypt(
        base64.b64decode(sealed["ciphertext"]),
        private,
        info=b"papaia-connections/hand-over/v3\x00ref-1\x00assist",
    )
    assert b"pw-1" in plain


@pytest.mark.parametrize(
    "sealed",
    [
        None,
        {},
        {"suite": "hpke-x25519-hkdf-sha256-aes-256-gcm", "ciphertext": "AAAA"},  # v2 refused
        {"suite": SUITE_NAME, "ciphertext": "not base64!"},
        {"suite": SUITE_NAME, "ciphertext": "AAAA"},
    ],
)
def test_a_malformed_answer_is_refused(sealed: object) -> None:
    private, _ = recipient_key()
    with pytest.raises(SealingError):
        open_(sealed, private)


@pytest.mark.parametrize(
    "public", ["", "AAAA", "not base64!", base64.b64encode(b"x" * 32).decode()]
)
def test_a_malformed_recipient_key_is_refused(public: str) -> None:
    with pytest.raises(SealingError):
        seal(claims(), public, "ref-1", "assist")
