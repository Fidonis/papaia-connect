"""Certificate and certificate request for a key that stays in the key service.

The private key signs through the provider; `cryptography` builds the
structure around it. `builder.sign` calls a synchronous method, the provider
is asynchronous, so the build runs twice with fixed inputs: the first pass
only records what is to be signed, the provider signs it, the second pass
replays that signature into the identical structure. Certificate and request
are signed with PKCS#1 v1.5 and SHA-256 (RS256 of the provider).
"""

from __future__ import annotations

import datetime as dt
import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from papaia_connect.assertion import b64url
from papaia_connect.assertion_keys import RS256, AssertionKeys, KeyRef, key_error

VALID_DAYS = 365
BACKDATE = dt.timedelta(minutes=5)


class _Stand(rsa.RSAPrivateKey):
    """The shape of an RSA private key without the key.

    First pass: records the data to sign and answers with a dummy of the right
    length. Second pass: answers the recorded data with the real signature.
    """

    def __init__(
        self, public: rsa.RSAPublicKey, signature: bytes | None, data: bytes | None
    ) -> None:
        self._public, self._signature, self.data = public, signature, data
        self.replayed = False

    @property
    def key_size(self) -> int:
        return self._public.key_size

    def public_key(self) -> rsa.RSAPublicKey:
        return self._public

    def sign(self, data: bytes, scheme: Any, algorithm: Any) -> bytes:
        if not isinstance(scheme, padding.PKCS1v15) or algorithm.name != "sha256":
            raise key_error("certificates are signed with PKCS#1 v1.5 and SHA-256")
        if self._signature is None:
            self.data = bytes(data)
            return bytes(self.key_size // 8)
        if bytes(data) != self.data:
            raise key_error("the structure changed between the two passes")
        self.replayed = True
        return self._signature

    def decrypt(self, *args: Any, **kwargs: Any) -> bytes:
        raise NotImplementedError

    def private_numbers(self) -> rsa.RSAPrivateNumbers:
        raise NotImplementedError

    def private_bytes(self, *args: Any, **kwargs: Any) -> bytes:
        raise NotImplementedError

    def __copy__(self) -> _Stand:
        return self

    def __deepcopy__(self, memo: Any) -> _Stand:
        return self


@dataclass(frozen=True)
class IssuedCertificate:
    """A certificate and its thumbprints; all public."""

    pem: str
    der: bytes
    not_before: dt.datetime
    not_after: dt.datetime

    @property
    def sha256(self) -> str:
        """`x5t#S256`: SHA-256 of the DER, base64url."""
        return b64url(hashlib.sha256(self.der).digest())

    @property
    def sha1(self) -> str:
        """`x5t`: SHA-1 of the DER, base64url."""
        return b64url(hashlib.sha1(self.der).digest())  # noqa: S324 - the name of the header

    @property
    def sha1_hex(self) -> str:
        """The thumbprint as the Entra portal shows it."""
        return hashlib.sha1(self.der).hexdigest().upper()  # noqa: S324

    @property
    def sha256_hex(self) -> str:
        return hashlib.sha256(self.der).hexdigest().upper()


def load_certificate(pem: str) -> IssuedCertificate:
    cert = x509.load_pem_x509_certificate(pem.encode())
    return IssuedCertificate(
        cert.public_bytes(serialization.Encoding.PEM).decode(),
        cert.public_bytes(serialization.Encoding.DER),
        cert.not_valid_before_utc,
        cert.not_valid_after_utc,
    )


async def _signed[T](
    keys: AssertionKeys, ref: KeyRef, build: Callable[[rsa.RSAPrivateKey], T]
) -> T:
    public = await keys.public(ref)
    first = _Stand(public, None, None)
    build(first)
    if first.data is None:
        raise key_error("nothing was signed")
    signature = await keys.sign(ref, RS256, first.data)
    second = _Stand(public, signature, first.data)
    result = build(second)
    if not second.replayed:
        raise key_error("the signature was not used")
    return result


def subject_of(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


async def self_signed_certificate(
    keys: AssertionKeys,
    ref: KeyRef,
    common_name: str,
    *,
    now: dt.datetime | None = None,
    days: int = VALID_DAYS,
) -> IssuedCertificate:
    """A self-signed certificate over the public key of `ref`, valid for `days` (12 months)."""
    public = await keys.public(ref)
    start = (now or dt.datetime.now(dt.UTC)).replace(microsecond=0) - BACKDATE
    name = subject_of(common_name)
    serial = x509.random_serial_number()

    def build(key: rsa.RSAPrivateKey) -> x509.Certificate:
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(public)
            .serial_number(serial)
            .not_valid_before(start)
            .not_valid_after(start + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
            .sign(key, hashes.SHA256())
        )

    cert = await _signed(keys, ref, build)
    return load_certificate(cert.public_bytes(serialization.Encoding.PEM).decode())


async def certificate_request(keys: AssertionKeys, ref: KeyRef, common_name: str) -> str:
    """A PEM certificate request signed by the key in the key service."""
    name = subject_of(common_name)

    def build(key: rsa.RSAPrivateKey) -> x509.CertificateSigningRequest:
        return x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, hashes.SHA256())

    csr = await _signed(keys, ref, build)
    return csr.public_bytes(serialization.Encoding.PEM).decode()
