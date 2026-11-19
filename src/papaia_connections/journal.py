"""Keyed marks on the journal and their check.

The digest chain shows a gap or a changed entry, but someone with write
access to the database could recompute it. Each entry of version 2 therefore
carries an HMAC-SHA384 of its digest under a key the database does not hold:
a file next to the master keys, or the Transit engine of OpenBao. Every
append is also written to the service log (sequence, digest, mark), so a
copy lives outside the database, for a log collector or SIEM; `worm` copies
the entries to write-once storage.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import stat
from collections.abc import Sequence
from pathlib import Path
from typing import Protocol

import httpx

from papaia_connections.model import JournalEntry, RegistryError, chained

KEY_FILE = "journal.hmac"
KEY_BYTES = 32


class Signer(Protocol):
    async def mac(self, digest: str) -> str: ...

    async def check(self, digest: str, mac: str) -> bool: ...


class FileSigner:
    def __init__(self, key: bytes) -> None:
        self._key = key

    @classmethod
    def open_or_create(cls, directory: Path, *, may_create: bool = True) -> FileSigner:
        path = directory / KEY_FILE
        if not path.is_file():
            if not may_create:
                raise RegistryError("CONNECTIONS-KEYS", "journal key missing")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(os.urandom(KEY_BYTES))
        if path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise RegistryError("CONNECTIONS-KEYS", "journal key readable by others")
        return cls(path.read_bytes())

    @classmethod
    def ephemeral(cls) -> FileSigner:
        """For tests and the in-process store only."""
        return cls(os.urandom(KEY_BYTES))

    async def mac(self, digest: str) -> str:
        return hmac.new(self._key, digest.encode(), hashlib.sha384).hexdigest()

    async def check(self, digest: str, mac: str) -> bool:
        return hmac.compare_digest(await self.mac(digest), mac)


class OpenBaoSigner:
    """Marks from the Transit engine of OpenBao; the key never leaves it."""

    def __init__(
        self, http: httpx.AsyncClient, *, token: str, key: str, mount: str = "transit"
    ) -> None:
        self.http, self._token, self.key, self.mount = http, token, key, mount

    async def _post(self, path: str, body: dict[str, str]) -> dict[str, object]:
        try:
            r = await self.http.post(
                f"/v1/{self.mount}/{path}/{self.key}/sha2-384",
                json=body,
                headers={"X-Vault-Token": self._token},
                timeout=3.0,
            )
            data = r.json().get("data") if r.status_code == 200 else None  # noqa: PLR2004
        except (httpx.HTTPError, ValueError):
            data = None
        if not isinstance(data, dict):
            raise RegistryError("CONNECTIONS-KEYS", f"key service refused {path}")
        return data

    async def mac(self, digest: str) -> str:
        data = await self._post("hmac", {"input": base64.b64encode(digest.encode()).decode()})
        return str(data["hmac"])

    async def check(self, digest: str, mac: str) -> bool:
        data = await self._post(
            "verify", {"input": base64.b64encode(digest.encode()).decode(), "hmac": mac}
        )
        return data.get("valid") is True


def verify_structure(
    entries: Sequence[JournalEntry], *, after: tuple[int, str] | None = None
) -> int | None:
    """The sequence number of the first entry that breaks the chain, else None.

    `after` is the sequence number and digest of the entry before the first
    one, for a part of the journal; without it the chain starts at the beginning.
    """
    last: JournalEntry | None = None
    if after is not None and after[0] > 0:
        last = JournalEntry(after[0], "", "", {}, "", after[1])
    for entry in entries:
        at = entry.at if entry.v == 2 else None  # noqa: PLR2004
        expected = chained(last, entry.kind, entry.actor, entry.facts, at=at)
        if (expected.seq, expected.prev, expected.digest) != (entry.seq, entry.prev, entry.digest):
            return entry.seq
        if last is not None and last.v == 2 and entry.v != 2:  # noqa: PLR2004
            return entry.seq  # no step back to unmarked entries
        last = entry
    return None


async def verify_journal(entries: Sequence[JournalEntry], signer: Signer) -> tuple[bool, int]:
    """(True, count) when chain and marks hold; else (False, first bad sequence number)."""
    broken = verify_structure(entries)
    if broken is not None:
        return False, broken
    for entry in entries:
        if entry.v == 2 and not await signer.check(entry.digest, entry.mac):  # noqa: PLR2004
            return False, entry.seq
    return True, len(entries)
