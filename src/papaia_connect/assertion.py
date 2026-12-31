"""The client assertion of the target `m365` (RFC 7523), built over a key provider.

A pure function of its inputs and of the signature of the provider: no
storage, no account, no quota, no connection to Microsoft. The caller says
which application and which key version; the audience comes from the host of
the approved target, never from a request.

Claims, and nothing else: `aud`, `iss`, `sub`, `jti`, `iat`, `nbf`, `exp`.
`iat` and `nbf` are a few seconds before the call, so a clock that runs
ahead does not make Entra refuse the assertion; `exp` is `nbf` plus two
minutes. Two formats, a closed list: PS256 with `x5t#S256` (the default) and
RS256 with `x5t` (the fallback). The header carries no other field.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from papaia_connect.assertion_keys import PS256, RS256, SALT_BYTES, AssertionKeys, KeyRef, key_error
from papaia_connect.model import RegistryError

LOGIN_HOST = "login.microsoftonline.com"
LIFETIME_S = 120
BACKDATE_S = 5
GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
DEFAULT_FORMAT = "PS256"
CLOCK_WINDOW_S = 30  # how far the time of an assertion may be from the system clock


@dataclass(frozen=True)
class AssertionFormat:
    alg: str
    thumbprint: str  # name of the header field


# A closed list; no `none`, no `HS*`. The platform also accepts other combinations
# (ADR 0004, Addendum on the measured behaviour); none is needed, so none is listed.
FORMATS: dict[str, AssertionFormat] = {
    PS256: AssertionFormat(PS256, "x5t#S256"),
    RS256: AssertionFormat(RS256, "x5t"),
}


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def thumbprint(der: bytes, header: str) -> str:
    """The value of the header `x5t` (SHA-1) or `x5t#S256` (SHA-256) of a certificate."""
    if header == "x5t#S256":
        return b64url(hashlib.sha256(der).digest())
    if header == "x5t":
        return b64url(hashlib.sha1(der).digest())  # noqa: S324 - the name of the header
    raise key_error("unknown thumbprint header")


@dataclass(frozen=True)
class Assertion:
    """A signed assertion. The token is a bearer token: it is not in `repr`."""

    token: str = field(repr=False)
    jti: str
    alg: str
    exp: int
    key: KeyRef


def valid_format(name: str) -> AssertionFormat:
    try:
        return FORMATS[name]
    except (KeyError, TypeError):
        raise RegistryError("CONNECT-INVALID", "assertion format") from None


def audience(host: str, tenant_id: str) -> str:
    if host != LOGIN_HOST:
        raise RegistryError("CONNECT-INVALID", "token endpoint host")
    if not GUID.fullmatch(tenant_id):
        raise RegistryError("CONNECT-INVALID", "tenant id")
    return f"https://{host}/{tenant_id}/oauth2/v2.0/token"


def header_of(fmt: AssertionFormat, certificate_der: bytes) -> dict[str, str]:
    return {
        "alg": fmt.alg,
        "typ": "JWT",
        fmt.thumbprint: thumbprint(certificate_der, fmt.thumbprint),
    }


def claims_of(
    *, aud: str, client_id: str, jti: str, now: int, lifetime: int = LIFETIME_S
) -> dict[str, Any]:
    """The seven claims; `lifetime` counts from `nbf` and never exceeds two minutes."""
    if not GUID.fullmatch(client_id):
        raise RegistryError("CONNECT-INVALID", "client id")
    if not 0 < lifetime <= LIFETIME_S:
        raise RegistryError("CONNECT-INVALID", "assertion lifetime")
    nbf = now - BACKDATE_S
    return {
        "aud": aud,
        "iss": client_id,
        "sub": client_id,
        "jti": jti,
        "iat": nbf,
        "nbf": nbf,
        "exp": nbf + lifetime,
    }


# The clock and the randomness of an assertion. A caller cannot pass a time or a
# `jti`: these two names are the only place to change, and only tests do. The
# time is still checked against the system clock, so a replaced clock is no way
# to date an assertion far away from now.
def clock() -> int:
    return int(time.time())


def random_bytes(count: int) -> bytes:
    return secrets.token_bytes(count)


def new_jti() -> str:
    """128 random bits (`uuid4` has 122)."""
    return b64url(random_bytes(16))


def _segment(obj: dict[str, Any]) -> str:
    return b64url(json.dumps(obj, separators=(",", ":"), sort_keys=True).encode())


def verify_signature(public: rsa.RSAPublicKey, alg: str, signature: bytes, message: bytes) -> bool:
    """Whether `signature` is valid for `message`; PS256 only with a salt of 32 bytes."""
    try:
        if alg == PS256:
            public.verify(
                signature,
                message,
                padding.PSS(padding.MGF1(hashes.SHA256()), SALT_BYTES),
                hashes.SHA256(),
            )
        else:
            public.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True


async def build_assertion(
    keys: AssertionKeys,
    ref: KeyRef,
    certificate_der: bytes,
    *,
    tenant_id: str,
    client_id: str,
    host: str = LOGIN_HOST,
    fmt: str = DEFAULT_FORMAT,
) -> Assertion:
    """Sign the assertion of `client_id` for the token endpoint of `tenant_id`.

    `ref` is the key version of the certificate, `certificate_der` that
    certificate: its thumbprint goes in the header. The signature is checked
    against the public key of the certificate before it is returned, so a key
    version that does not belong to the certificate never leaves.

    One call makes at most one signature request, and the key service is asked
    again only when the connection was never made: no two signatures carry the
    same `jti`, and a caller that counts per call counts per signature.
    """
    spec = valid_format(fmt)
    aud = audience(host, tenant_id)
    now = clock()
    if abs(now - int(time.time())) > CLOCK_WINDOW_S:
        raise key_error("the clock of the assertion is not the system clock")
    jti = new_jti()
    claims = claims_of(aud=aud, client_id=client_id, jti=jti, now=now)
    try:
        public = x509.load_der_x509_certificate(certificate_der).public_key()
    except ValueError:
        raise key_error("the certificate does not load") from None
    if not isinstance(public, rsa.RSAPublicKey):
        raise key_error("the certificate holds no RSA key")
    signing_input = f"{_segment(header_of(spec, certificate_der))}.{_segment(claims)}"
    signature = await keys.sign(ref, spec.alg, signing_input.encode("ascii"))
    if not verify_signature(public, spec.alg, signature, signing_input.encode("ascii")):
        raise key_error("the signature does not match the certificate")
    return Assertion(f"{signing_input}.{b64url(signature)}", jti, spec.alg, claims["exp"], ref)
