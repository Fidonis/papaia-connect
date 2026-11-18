"""Envelope encryption of credentials (after papaia Flow ADR 0051).

Every account has its own data key (AES-256-GCM); its credentials are
encrypted with it, bound to the account. The data key is stored wrapped by a
master key, bound to account and key id. Master keys are files `<kid>.key` of
32 bytes outside the database; several are valid at once, one is active. A
master key is rotated online: every data key is wrapped again, then the old
file can go.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from papaia_connections.model import Envelope, RegistryError

KEY_BYTES = 32
NONCE_BYTES = 12
KID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
ACTIVE = "active"


class MasterKeys:
    def __init__(self, directory: Path) -> None:
        self.directory = directory
        if not (directory / ACTIVE).is_file():
            raise RegistryError("CONNECTIONS-KEYS", "no active master key")

    @classmethod
    def create(cls, directory: Path, *, kid: str) -> MasterKeys:
        directory.mkdir(parents=True, exist_ok=True)
        _write_key(directory, kid)
        (directory / ACTIVE).write_text(kid)
        return cls(directory)

    @classmethod
    def open_or_create(cls, directory: Path) -> MasterKeys:
        """The keys in `directory`; on the very first start, a first key is made."""
        if (directory / ACTIVE).is_file():
            return cls(directory)
        return cls.create(directory, kid="k1")

    @property
    def active(self) -> str:
        return (self.directory / ACTIVE).read_text().strip()

    def add(self, kid: str, *, activate: bool = False) -> None:
        _write_key(self.directory, kid)
        if activate:
            (self.directory / ACTIVE).write_text(kid)

    def retire(self, kid: str) -> None:
        if kid == self.active:
            raise RegistryError("CONNECTIONS-KEYS", "the active key cannot be retired")
        (self.directory / f"{kid}.key").unlink()

    def key(self, kid: str) -> bytes:
        if not KID.fullmatch(kid):
            raise RegistryError("CONNECTIONS-KEYS", "invalid key id")
        path = self.directory / f"{kid}.key"
        if not path.is_file():
            raise RegistryError("CONNECTIONS-KEYS", f"master key {kid} missing")
        if path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise RegistryError("CONNECTIONS-KEYS", f"master key {kid} readable by others")
        raw = path.read_bytes()
        if len(raw) != KEY_BYTES:
            raise RegistryError("CONNECTIONS-KEYS", f"master key {kid} has the wrong size")
        return raw


def _write_key(directory: Path, kid: str) -> None:
    if not KID.fullmatch(kid):
        raise RegistryError("CONNECTIONS-KEYS", "invalid key id")
    path = directory / f"{kid}.key"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(AESGCM.generate_key(bit_length=256))


def _aad(*parts: str) -> bytes:
    return b"papaia-connections/v1\x00" + b"\x00".join(p.encode() for p in parts)


def seal_values(keys: MasterKeys, account_id: str, values: dict[str, str]) -> Envelope:
    data_key = AESGCM.generate_key(bit_length=256)
    kid = keys.active
    wrap_nonce, nonce = os.urandom(NONCE_BYTES), os.urandom(NONCE_BYTES)
    wrapped = wrap_nonce + AESGCM(keys.key(kid)).encrypt(
        wrap_nonce, data_key, _aad("wrap", account_id, kid)
    )
    plain = json.dumps(values, sort_keys=True).encode()
    ciphertext = AESGCM(data_key).encrypt(nonce, plain, _aad("values", account_id))
    return Envelope(account_id, kid, wrapped, nonce, ciphertext)


def _data_key(keys: MasterKeys, env: Envelope) -> bytes:
    nonce, body = env.wrapped_key[:NONCE_BYTES], env.wrapped_key[NONCE_BYTES:]
    try:
        return AESGCM(keys.key(env.kid)).decrypt(nonce, body, _aad("wrap", env.account_id, env.kid))
    except InvalidTag:
        raise RegistryError("CONNECTIONS-KEYS", "data key does not open") from None


def open_values(keys: MasterKeys, env: Envelope) -> dict[str, str]:
    try:
        plain = AESGCM(_data_key(keys, env)).decrypt(
            env.nonce, env.ciphertext, _aad("values", env.account_id)
        )
    except InvalidTag:
        raise RegistryError("CONNECTIONS-KEYS", "credentials do not open") from None
    values = json.loads(plain)
    return {str(k): str(v) for k, v in values.items()}


def rewrap(keys: MasterKeys, env: Envelope) -> Envelope:
    """The same data key, wrapped by the active master key."""
    data_key, kid = _data_key(keys, env), keys.active
    wrap_nonce = os.urandom(NONCE_BYTES)
    wrapped = wrap_nonce + AESGCM(keys.key(kid)).encrypt(
        wrap_nonce, data_key, _aad("wrap", env.account_id, kid)
    )
    return Envelope(env.account_id, kid, wrapped, env.nonce, env.ciphertext)
