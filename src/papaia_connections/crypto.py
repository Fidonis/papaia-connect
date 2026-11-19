"""Credentials at rest: envelope encryption with library primitives.

Every account gets its own random 256-bit data key. Its values are sealed
with AES-256-GCM; the associated data binds account and target, so sealed
values copied to another account or target do not open. The data key is
wrapped by a key provider:

- `MasterKeys`: key-encryption keys in files `<kid>.kek` (32 bytes, mode
  0600) on a volume of their own, wrapping with AES key wrap with padding
  (RFC 5649, NIST SP 800-38F KWP). For development and small installations.
- `OpenBaoTransit`: the Transit engine of OpenBao (or a compatible server)
  wraps the data key; the key-encryption key never leaves it. The account id
  is the derivation context.

- `Pkcs11Keys` (module `hsm`, extra `hsm`): an AES-256 key generated in a
  PKCS#11 token (hardware security module) wraps the data key.

A master key is rotated online by rewrapping the data keys only.
"""

from __future__ import annotations

import base64
import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap_with_padding,
    aes_key_wrap_with_padding,
)

ALG = "aes-256-gcm+kwp"
KEY_BYTES = 32
NONCE_BYTES = 12
KID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
ACTIVE = "active"
SUFFIX = ".kek"
TIMEOUT_S = 3.0


def _error(detail: str) -> Exception:
    from papaia_connections.model import RegistryError  # noqa: PLC0415 - avoid a cycle

    return RegistryError("CONNECTIONS-KEYS", detail)


@dataclass(frozen=True)
class Envelope:
    """Sealed values of one account; `kid` names the key that wrapped the data key."""

    account_id: str
    kid: str
    wrapped: bytes = field(repr=False)
    nonce: bytes = field(repr=False)
    ciphertext: bytes = field(repr=False)
    alg: str = ALG


class KeyProvider(Protocol):
    @property
    def active(self) -> str: ...

    async def wrap(self, account_id: str, dek: bytes) -> tuple[str, bytes]: ...

    async def unwrap(self, account_id: str, kid: str, blob: bytes) -> bytes: ...


class MasterKeys:
    """Key-encryption keys in files of their own volume."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        if not (directory / ACTIVE).is_file():
            raise _error("no active master key")

    @classmethod
    def create(cls, directory: Path, *, kid: str) -> MasterKeys:
        directory.mkdir(parents=True, exist_ok=True)
        _write_key(directory, kid)
        (directory / ACTIVE).write_text(kid)
        return cls(directory)

    @classmethod
    def open_or_create(cls, directory: Path, *, may_create: bool = True) -> MasterKeys:
        """The keys in `directory`; a first key only on a first start that may create one."""
        if (directory / ACTIVE).is_file():
            return cls(directory)
        if not may_create:
            raise _error(f"no master key in {directory}")
        return cls.create(directory, kid="k1")

    @property
    def active(self) -> str:
        return (self.directory / ACTIVE).read_text().strip()

    def kids(self) -> list[str]:
        return sorted(p.name.removesuffix(SUFFIX) for p in self.directory.glob(f"*{SUFFIX}"))

    def add(self, kid: str, *, activate: bool = False) -> None:
        _write_key(self.directory, kid)
        if activate:
            (self.directory / ACTIVE).write_text(kid)

    def retire(self, kid: str) -> None:
        """Remove a key file; the registry checks first that nothing still uses it."""
        if kid == self.active:
            raise _error("the active key cannot be retired")
        (self.directory / f"{kid}{SUFFIX}").unlink()

    def _kek(self, kid: str) -> bytes:
        if not KID.fullmatch(kid):
            raise _error("invalid key id")
        path = self.directory / f"{kid}{SUFFIX}"
        if not path.is_file():
            raise _error(f"master key {kid} missing")
        if path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise _error(f"master key {kid} readable by others")
        raw = path.read_bytes()
        if len(raw) != KEY_BYTES:
            raise _error(f"master key {kid} has the wrong size")
        return raw

    async def wrap(self, account_id: str, dek: bytes) -> tuple[str, bytes]:
        kid = self.active
        return kid, aes_key_wrap_with_padding(self._kek(kid), dek)

    async def unwrap(self, account_id: str, kid: str, blob: bytes) -> bytes:
        try:
            return aes_key_unwrap_with_padding(self._kek(kid), blob)
        except InvalidUnwrap:
            raise _error("data key does not unwrap") from None


def _write_key(directory: Path, kid: str) -> None:
    if not KID.fullmatch(kid):
        raise _error("invalid key id")
    fd = os.open(directory / f"{kid}{SUFFIX}", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(AESGCM.generate_key(bit_length=256))


class OpenBaoTransit:
    """Data keys wrapped by the Transit engine of OpenBao; the master key stays there.

    The Transit key should be of type aes256-gcm96, non-exportable and with
    `derived=true`; the account id is the context.
    """

    def __init__(
        self, http: httpx.AsyncClient, *, token: str, key: str, mount: str = "transit"
    ) -> None:
        self.http, self._token, self.key, self.mount = http, token, key, mount

    @property
    def active(self) -> str:
        return f"openbao:{self.key}"

    async def _call(self, op: str, body: dict[str, str]) -> dict[str, Any]:
        try:
            r = await self.http.post(
                f"/v1/{self.mount}/{op}/{self.key}",
                json=body,
                headers={"X-Vault-Token": self._token},
                timeout=TIMEOUT_S,
            )
            data = r.json().get("data") if r.status_code == 200 else None  # noqa: PLR2004
        except (httpx.HTTPError, ValueError):
            data = None
        if not isinstance(data, dict):
            raise _error(f"key service refused {op}")
        return data

    @staticmethod
    def _context(account_id: str) -> str:
        return base64.b64encode(account_id.encode()).decode()

    async def wrap(self, account_id: str, dek: bytes) -> tuple[str, bytes]:
        data = await self._call(
            "encrypt",
            {"plaintext": base64.b64encode(dek).decode(), "context": self._context(account_id)},
        )
        return self.active, str(data["ciphertext"]).encode()

    async def unwrap(self, account_id: str, kid: str, blob: bytes) -> bytes:
        if kid != self.active:
            raise _error(f"key {kid} is not served here")
        data = await self._call(
            "decrypt", {"ciphertext": blob.decode(), "context": self._context(account_id)}
        )
        return base64.b64decode(str(data["plaintext"]))


def _aad(account_id: str, target_id: str) -> bytes:
    return json.dumps(
        {"v": 1, "alg": ALG, "account": account_id, "target": target_id}, sort_keys=True
    ).encode()


async def seal_values(
    keys: KeyProvider, account_id: str, target_id: str, values: dict[str, str]
) -> Envelope:
    dek = AESGCM.generate_key(bit_length=256)
    kid, wrapped = await keys.wrap(account_id, dek)
    nonce = os.urandom(NONCE_BYTES)
    plain = json.dumps(values, sort_keys=True).encode()
    ct = AESGCM(dek).encrypt(nonce, plain, _aad(account_id, target_id))
    return Envelope(account_id, kid, wrapped, nonce, ct)


async def open_values(keys: KeyProvider, env: Envelope, target_id: str) -> dict[str, str]:
    if env.alg != ALG:
        raise _error(f"unknown algorithm {env.alg}")
    dek = await keys.unwrap(env.account_id, env.kid, env.wrapped)
    try:
        plain = AESGCM(dek).decrypt(env.nonce, env.ciphertext, _aad(env.account_id, target_id))
    except (InvalidTag, ValueError):
        raise _error("credentials do not open") from None
    return {str(k): str(v) for k, v in json.loads(plain).items()}


async def rewrap(keys: KeyProvider, env: Envelope) -> Envelope:
    """The same sealed values, the data key wrapped by the active key."""
    dek = await keys.unwrap(env.account_id, env.kid, env.wrapped)
    kid, wrapped = await keys.wrap(env.account_id, dek)
    return Envelope(env.account_id, kid, wrapped, env.nonce, env.ciphertext, env.alg)
