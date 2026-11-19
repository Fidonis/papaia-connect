"""Hand-over sealed with HPKE (RFC 9180), bound to the call and the service."""

from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives import hpke

from papaia_connections.sealing import SealingError, open_sealed, recipient_key, seal

VALUES = {"username": "anna", "password": "pw-1"}


def test_only_the_key_of_the_call_opens_the_values() -> None:
    private, public = recipient_key()
    sealed = seal(VALUES, public, "ref-1", "assist")
    assert "pw-1" not in str(sealed)
    assert open_sealed(sealed, private, "ref-1", "assist") == VALUES
    other, _ = recipient_key()
    with pytest.raises(SealingError):
        open_sealed(sealed, other, "ref-1", "assist")


@pytest.mark.parametrize(("reference", "service"), [("ref-2", "assist"), ("ref-1", "flow")])
def test_the_values_are_bound_to_reference_and_service(reference: str, service: str) -> None:
    private, public = recipient_key()
    sealed = seal(VALUES, public, "ref-1", "assist")
    with pytest.raises(SealingError):
        open_sealed(sealed, private, reference, service)


def test_the_hand_over_is_plain_hpke_with_the_documented_suite() -> None:
    """A service may open it with any HPKE implementation of RFC 9180."""
    private, public = recipient_key()
    sealed = seal(VALUES, public, "ref-1", "assist")
    assert sealed["suite"] == "hpke-x25519-hkdf-sha256-aes-256-gcm"
    suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
    plain = suite.decrypt(
        base64.b64decode(sealed["ciphertext"]),
        private,
        info=b"papaia-connections/hand-over/v2\x00ref-1\x00assist",
    )
    assert b"pw-1" in plain


@pytest.mark.parametrize(
    "sealed",
    [
        None,
        {},
        {"suite": "other", "ciphertext": "AAAA"},
        {"suite": "hpke-x25519-hkdf-sha256-aes-256-gcm", "ciphertext": "not base64!"},
        {"suite": "hpke-x25519-hkdf-sha256-aes-256-gcm", "ciphertext": "AAAA"},
    ],
)
def test_a_malformed_answer_is_refused(sealed: object) -> None:
    private, _ = recipient_key()
    with pytest.raises(SealingError):
        open_sealed(sealed, private, "ref-1", "assist")


@pytest.mark.parametrize(
    "public", ["", "AAAA", "not base64!", base64.b64encode(b"x" * 33).decode()]
)
def test_a_malformed_recipient_key_is_refused(public: str) -> None:
    with pytest.raises(SealingError):
        seal(VALUES, public, "ref-1", "assist")
