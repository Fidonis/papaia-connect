"""Credentials at rest, sealed with Fernet of `cryptography`.

The master keys are Fernet keys in files `<kid>.key` outside the database;
several are valid at once, one is active. `MultiFernet` seals with the
active key, opens with any of them and re-seals with the active one
(`rotate`), so a master key is replaced online: rotate every account, then
retire the old file. The account id is sealed with the values and checked
when they are opened, so credentials copied to another account do not open
there.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from papaia_connections.model import Envelope, RegistryError

KID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
ACTIVE = "active"
SUFFIX = ".key"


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
        (self.directory / f"{kid}{SUFFIX}").unlink()

    def _fernet(self, kid: str) -> Fernet:
        if not KID.fullmatch(kid):
            raise RegistryError("CONNECTIONS-KEYS", "invalid key id")
        path = self.directory / f"{kid}{SUFFIX}"
        if not path.is_file():
            raise RegistryError("CONNECTIONS-KEYS", f"master key {kid} missing")
        if path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise RegistryError("CONNECTIONS-KEYS", f"master key {kid} readable by others")
        try:
            return Fernet(path.read_bytes().strip())
        except ValueError:
            raise RegistryError("CONNECTIONS-KEYS", f"master key {kid} is malformed") from None

    def fernet(self) -> MultiFernet:
        """The active key first, then every other key still on file."""
        active = self.active
        others = sorted(
            p.name.removesuffix(SUFFIX)
            for p in self.directory.glob(f"*{SUFFIX}")
            if p.name != f"{active}{SUFFIX}"
        )
        return MultiFernet([self._fernet(kid) for kid in (active, *others)])


def _write_key(directory: Path, kid: str) -> None:
    if not KID.fullmatch(kid):
        raise RegistryError("CONNECTIONS-KEYS", "invalid key id")
    fd = os.open(directory / f"{kid}{SUFFIX}", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(Fernet.generate_key())


def seal_values(keys: MasterKeys, account_id: str, values: dict[str, str]) -> Envelope:
    plain = json.dumps({"account": account_id, "values": values}, sort_keys=True).encode()
    return Envelope(account_id, keys.active, keys.fernet().encrypt(plain))


def open_values(keys: MasterKeys, env: Envelope) -> dict[str, str]:
    try:
        body = json.loads(keys.fernet().decrypt(env.token))
    except InvalidToken:
        raise RegistryError("CONNECTIONS-KEYS", "credentials do not open") from None
    if not isinstance(body, dict) or body.get("account") != env.account_id:
        raise RegistryError("CONNECTIONS-KEYS", "credentials of another account")
    return {str(k): str(v) for k, v in body["values"].items()}


def rewrap(keys: MasterKeys, env: Envelope) -> Envelope:
    """The same credentials, sealed with the active master key."""
    try:
        token = keys.fernet().rotate(env.token)
    except InvalidToken:
        raise RegistryError("CONNECTIONS-KEYS", "credentials do not open") from None
    return Envelope(env.account_id, keys.active, token)
