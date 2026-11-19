"""Hand-over of credentials to a service, sealed for one call.

The service creates an ephemeral X25519 key per call and sends its public
half. The registry seals the values to it with HPKE (RFC 9180, base mode,
DHKEM X25519, HKDF-SHA256, AES-256-GCM) as implemented by `cryptography`;
the HPKE `info` binds the seal to the reference of the call and to the
service. Only the holder of the ephemeral private key opens them; a log, a
proxy or a stored answer holds nothing usable.
"""

from __future__ import annotations

import base64
import binascii
import json
import secrets
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CONTEXT = b"papaia-connections/hand-over/v2"
SUITE_NAME = "hpke-x25519-hkdf-sha256-aes-256-gcm"
SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
KEY_BYTES = 32
SEALED_MAX_BYTES = 64 * 1024


class SealingError(ValueError):
    """A key or sealed answer that does not hold."""


def new_reference() -> str:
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


def recipient_key() -> tuple[X25519PrivateKey, str]:
    """Service side: an ephemeral key for one call and its public half to send."""
    private = X25519PrivateKey.generate()
    return private, _b64(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def parse_recipient(public: str) -> X25519PublicKey:
    raw = _unb64(public, "public key")
    if len(raw) != KEY_BYTES:
        raise SealingError("public key must have 32 bytes")
    return X25519PublicKey.from_public_bytes(raw)


def seal(values: Mapping[str, str], recipient: str, reference: str, service: str) -> dict[str, str]:
    """Registry side: the values sealed to the service's ephemeral key."""
    plain = json.dumps(dict(values), sort_keys=True).encode()
    sealed = SUITE.encrypt(plain, parse_recipient(recipient), info=_info(reference, service))
    return {"suite": SUITE_NAME, "ciphertext": _b64(sealed)}


def open_sealed(
    sealed: Any, private: X25519PrivateKey, reference: str, service: str
) -> dict[str, str]:
    """Service side: the values, only with the ephemeral key of this call."""
    if not isinstance(sealed, dict) or sealed.get("suite") != SUITE_NAME:
        raise SealingError("sealed answer of an unknown kind")
    ciphertext = _unb64(sealed.get("ciphertext"), "ciphertext")
    if len(ciphertext) > SEALED_MAX_BYTES:
        raise SealingError("sealed answer too large")
    try:
        plain = SUITE.decrypt(ciphertext, private, info=_info(reference, service))
    except (InvalidTag, ValueError):
        raise SealingError("sealed answer does not open") from None
    values = json.loads(plain)
    if not isinstance(values, dict):
        raise SealingError("sealed answer holds no values")
    return {str(k): str(v) for k, v in values.items()}
