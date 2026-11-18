"""Hand-over of credentials to a service, sealed for one call (after papaia Flow ADR 0053).

The service creates an ephemeral X25519 key per call and sends its public
half. The registry seals the values to it: X25519, HKDF-SHA256 bound to the
reference of the call and the service, AES-256-GCM. Only the holder of the
ephemeral private key opens them; a log, a proxy or a stored answer holds
nothing usable.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import secrets
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CONTEXT = b"papaia-connections/hand-over/v1"
KEY_BYTES = 32
NONCE_BYTES = 12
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


def recipient_key() -> tuple[X25519PrivateKey, str]:
    """Service side: an ephemeral key for one call and its public half to send."""
    private = X25519PrivateKey.generate()
    return private, _b64(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def parse_recipient(public: str) -> bytes:
    raw = _unb64(public, "public key")
    if len(raw) != KEY_BYTES:
        raise SealingError("public key must have 32 bytes")
    return raw


def _aead(
    shared: bytes, ephemeral: bytes, recipient: bytes, reference: str, service: str
) -> tuple[AESGCM, bytes]:
    salt = hashlib.sha256(reference.encode()).digest()
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=CONTEXT + b"\x00seal\x00" + service.encode() + b"\x00" + ephemeral + recipient,
    ).derive(shared)
    return AESGCM(key), CONTEXT + b"\x00aad\x00" + salt + b"\x00" + service.encode()


def seal(values: Mapping[str, str], recipient: str, reference: str, service: str) -> dict[str, str]:
    """Registry side: the values sealed to the service's ephemeral key."""
    raw = parse_recipient(recipient)
    ephemeral = X25519PrivateKey.generate()
    ephemeral_public = ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(raw))
    aead, aad = _aead(shared, ephemeral_public, raw, reference, service)
    nonce = os.urandom(NONCE_BYTES)
    plain = json.dumps(dict(values), sort_keys=True).encode()
    return {
        "enc": _b64(ephemeral_public),
        "nonce": _b64(nonce),
        "ciphertext": _b64(aead.encrypt(nonce, plain, aad)),
    }


def open_sealed(
    sealed: Any, private: X25519PrivateKey, reference: str, service: str
) -> dict[str, str]:
    """Service side: the values, only with the ephemeral key of this call."""
    if not isinstance(sealed, dict):
        raise SealingError("sealed answer must be an object")
    ephemeral = _unb64(sealed.get("enc"), "enc")
    nonce = _unb64(sealed.get("nonce"), "nonce")
    ciphertext = _unb64(sealed.get("ciphertext"), "ciphertext")
    if len(ephemeral) != KEY_BYTES or len(nonce) != NONCE_BYTES:
        raise SealingError("sealed answer malformed")
    if len(ciphertext) > SEALED_MAX_BYTES:
        raise SealingError("sealed answer too large")
    recipient = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    shared = private.exchange(X25519PublicKey.from_public_bytes(ephemeral))
    aead, aad = _aead(shared, ephemeral, recipient, reference, service)
    try:
        plain = aead.decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        raise SealingError("sealed answer does not open") from None
    values = json.loads(plain)
    if not isinstance(values, dict):
        raise SealingError("sealed answer holds no values")
    return {str(k): str(v) for k, v in values.items()}
