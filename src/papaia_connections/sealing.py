"""Hand-over of credentials to a service, sealed for one call (hand-over v3).

The service creates an ephemeral hybrid key per call (ML-KEM-1024 and P-384)
and sends its public half with a nonce of its own. The registry seals a
claim set to it with HPKE (RFC 9180, base mode) as implemented by
`cryptography`: KEM ML-KEM-1024+P-384, HKDF-SHA384, AES-256-GCM, the suite of
CNSA 2.0 and hybrid as BSI TR-02102-1 recommends; recorded traffic stays
closed to a future quantum computer. The HPKE info binds the reference of the
call and the service.

The sealed claims carry everything the service acts on: account, person,
service, the client's nonce, the destination (protocol, host, port, TLS,
path), the values and a short expiry. A service takes the destination only
from the opened claims, never from the clear part of the answer, so a party
on the path cannot redirect the password to another host.
"""

from __future__ import annotations

import base64
import binascii
import json
import secrets
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CONTEXT = b"papaia-connections/hand-over/v3"
SUITE_NAME = "hpke-mlkem1024-p384-hkdf-sha384-aes-256-gcm"
SUITE = hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)
MLKEM_BYTES = 1568
P384_BYTES = 97  # uncompressed point
SEALED_MAX_BYTES = 64 * 1024
LIFETIME_S = 60
SKEW_S = 30


class SealingError(ValueError):
    """A key or sealed answer that does not hold."""


def new_reference() -> str:
    return secrets.token_urlsafe(32)


def new_nonce() -> str:
    return secrets.token_urlsafe(32)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(value: Any, what: str) -> bytes:
    if not isinstance(value, str):
        raise SealingError(f"{what} missing")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise SealingError(f"{what} is not base64") from None


def _info(reference: str, service: str) -> bytes:
    return CONTEXT + b"\x00" + reference.encode() + b"\x00" + service.encode()


def recipient_key() -> tuple[hpke.MLKEM1024P384PrivateKey, str]:
    """Service side: an ephemeral hybrid key for one call and its public half to send.

    The public half is the raw ML-KEM-1024 key followed by the uncompressed
    P-384 point, base64.
    """
    kem = mlkem.MLKEM1024PrivateKey.generate()
    curve = ec.generate_private_key(ec.SECP384R1())
    raw = kem.public_key().public_bytes_raw() + curve.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint
    )
    return hpke.MLKEM1024P384PrivateKey(kem, curve), _b64(raw)


def parse_recipient(public: str) -> hpke.MLKEM1024P384PublicKey:
    raw = _unb64(public, "public key")
    if len(raw) != MLKEM_BYTES + P384_BYTES:
        raise SealingError("public key has the wrong size")
    try:
        return hpke.MLKEM1024P384PublicKey(
            mlkem.MLKEM1024PublicKey.from_public_bytes(raw[:MLKEM_BYTES]),
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), raw[MLKEM_BYTES:]),
        )
    except ValueError:
        raise SealingError("public key does not hold") from None


def seal(claims: dict[str, Any], recipient: str, reference: str, service: str) -> dict[str, str]:
    """Registry side: the claims sealed to the service's ephemeral key."""
    plain = json.dumps(claims, sort_keys=True).encode()
    sealed = SUITE.encrypt(plain, parse_recipient(recipient), info=_info(reference, service))
    return {"suite": SUITE_NAME, "ciphertext": _b64(sealed)}


def claims_for(
    *,
    account: str,
    person: str,
    service: str,
    client_nonce: str,
    target: dict[str, Any],
    values: dict[str, str],
    now: float | None = None,
) -> dict[str, Any]:
    iat = int(time.time() if now is None else now)
    return {
        "account": account,
        "person": person,
        "service": service,
        "client_nonce": client_nonce,
        "target": target,
        "values": values,
        "iat": iat,
        "exp": iat + LIFETIME_S,
    }


def open_sealed(
    sealed: Any,
    private: hpke.MLKEM1024P384PrivateKey,
    *,
    reference: str,
    service: str,
    account: str,
    person: str,
    client_nonce: str,
) -> dict[str, Any]:
    """Service side: the claims, only with the key of this call and as asked for."""
    if not isinstance(sealed, dict) or sealed.get("suite") != SUITE_NAME:
        raise SealingError("sealed answer of an unknown kind")
    ciphertext = _unb64(sealed.get("ciphertext"), "ciphertext")
    if len(ciphertext) > SEALED_MAX_BYTES:
        raise SealingError("sealed answer too large")
    try:
        claims = json.loads(SUITE.decrypt(ciphertext, private, info=_info(reference, service)))
    except (InvalidTag, ValueError):
        raise SealingError("sealed answer does not open") from None
    if not isinstance(claims, dict):
        raise SealingError("sealed answer holds no claims")
    now = time.time()
    expected = {
        "account": account,
        "person": person,
        "service": service,
        "client_nonce": client_nonce,
    }
    if any(claims.get(k) != v for k, v in expected.items()):
        raise SealingError("sealed answer is for another call")
    exp, iat = claims.get("exp"), claims.get("iat")
    if not isinstance(exp, int) or not isinstance(iat, int) or exp < now or iat > now + SKEW_S:
        raise SealingError("sealed answer expired")
    if not isinstance(claims.get("values"), dict) or not isinstance(claims.get("target"), dict):
        raise SealingError("sealed answer incomplete")
    return claims
