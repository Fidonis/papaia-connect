"""Certificate and request over a key that signs through a provider (no key service needed)."""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from memory_keys import MemoryRsa

from papaia_connect.assertion_keys import RS256, KeyRef
from papaia_connect.certificate import (
    VALID_DAYS,
    certificate_request,
    load_certificate,
    self_signed_certificate,
)

REF = KeyRef("m365-test", 1)


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def _keys() -> MemoryRsa:
    keys = MemoryRsa()
    run(keys.create_version(REF.label, REF.version))
    return keys


def test_the_self_signed_certificate_is_valid_for_twelve_months_and_checks_out() -> None:
    keys = _keys()
    now = dt.datetime(2027, 1, 15, 12, 0, 30, 999, tzinfo=dt.UTC)
    issued = run(self_signed_certificate(keys, REF, "m365-connect-acme", now=now))
    cert = x509.load_der_x509_certificate(issued.der)
    assert VALID_DAYS == 365
    assert cert.not_valid_after_utc - cert.not_valid_before_utc == dt.timedelta(days=365)
    assert cert.not_valid_before_utc <= now < cert.not_valid_after_utc
    assert cert.subject == cert.issuer
    assert cert.subject.rfc4514_string() == "CN=m365-connect-acme"
    cert.verify_directly_issued_by(cert)  # self-signed, valid signature
    assert cert.signature_hash_algorithm is not None
    assert cert.signature_hash_algorithm.name == "sha256"
    basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert basic.ca is False
    public = cert.public_key()
    assert isinstance(public, rsa.RSAPublicKey)
    assert public.public_numbers() == run(keys.public(REF)).public_numbers()
    # the key signed once, with the scheme of a certificate, and nothing else
    assert [(r, a) for r, a, _ in keys.signed] == [(REF, RS256)]


def test_the_thumbprints_are_those_of_the_der_and_load_back_from_the_pem() -> None:
    issued = run(self_signed_certificate(_keys(), REF, "m365-connect-acme"))
    assert issued.sha256_hex == hashlib.sha256(issued.der).hexdigest().upper()
    assert issued.sha1_hex == hashlib.sha1(issued.der).hexdigest().upper()  # noqa: S324
    assert len(issued.sha256) == 43 and len(issued.sha1) == 27  # base64url without padding
    again = load_certificate(issued.pem)
    assert (again.der, again.sha256, again.not_after) == (
        issued.der,
        issued.sha256,
        issued.not_after,
    )
    assert issued.pem.startswith("-----BEGIN CERTIFICATE-----") and "PRIVATE" not in issued.pem


def test_every_certificate_has_a_serial_of_its_own() -> None:
    keys = _keys()
    one = run(self_signed_certificate(keys, REF, "m365-connect-a"))
    two = run(self_signed_certificate(keys, REF, "m365-connect-a"))
    assert one.sha256 != two.sha256


def test_the_request_is_signed_by_the_key_and_names_its_public_key() -> None:
    keys = _keys()
    pem = run(certificate_request(keys, REF, "m365-connect-acme"))
    csr = x509.load_pem_x509_csr(pem.encode())
    assert csr.is_signature_valid
    assert csr.subject.rfc4514_string() == "CN=m365-connect-acme"
    public = csr.public_key()
    assert isinstance(public, rsa.RSAPublicKey)
    assert public.public_numbers() == run(keys.public(REF)).public_numbers()


def test_a_provider_that_is_down_makes_no_certificate() -> None:
    keys = _keys()
    keys.down = True
    with pytest.raises(Exception, match="CONNECT-KEYS"):
        run(self_signed_certificate(keys, REF, "m365-connect-acme"))


def test_the_stand_in_refuses_other_schemes_than_the_certificate_one() -> None:
    from papaia_connect.certificate import _Stand  # noqa: PLC0415

    stand = _Stand(run(_keys().public(REF)), None, None)
    with pytest.raises(Exception, match="CONNECT-KEYS"):
        stand.sign(b"x", padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())
    with pytest.raises(NotImplementedError):
        stand.private_bytes()
