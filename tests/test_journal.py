"""The journal: a hash chain with a keyed mark per entry, append-only."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path
from typing import Any

from catalogs import four_eyes

from papaia_connections.crypto import MasterKeys
from papaia_connections.journal import FileSigner, verify_journal
from papaia_connections.model import Person
from papaia_connections.registry import Registry
from papaia_connections.store import MemoryStore

ADMIN = Person("dora", frozenset({"staff"}), frozenset({"connections-admin"}))
IMAP = {
    "protocol": "imap",
    "host": "mail.example.test",
    "port": 993,
    "max_class": "personal",
    "groups": ["staff"],
}


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def registry(tmp_path: Path) -> tuple[Registry, FileSigner]:
    keys = MasterKeys.create(tmp_path / "keys", kid="k1")
    signer = FileSigner.open_or_create(tmp_path / "keys")
    reg = Registry(
        MemoryStore(), keys, services=["assist"], signer=signer, four_eyes=four_eyes(tmp_path)
    )
    return reg, signer


def test_every_entry_carries_time_and_a_keyed_mark(tmp_path: Path) -> None:
    reg, signer = registry(tmp_path)
    run(reg.propose_target(ADMIN, IMAP))
    entries = run(reg.journal())
    assert all(e.v == 2 and e.at and e.mac for e in entries)
    assert run(verify_journal(entries, signer)) == (True, len(entries))


def test_a_rewritten_chain_without_the_key_is_detected(tmp_path: Path) -> None:
    reg, signer = registry(tmp_path)
    run(reg.propose_target(ADMIN, IMAP))
    entries = run(reg.journal())
    # an attacker with database access recomputes the digests but has no key
    from papaia_connections.model import chained  # noqa: PLC0415

    forged = []
    last = None
    for e in entries:
        f = chained(last, e.kind, "mallory", e.facts, at=e.at)
        forged.append(replace(f, mac=e.mac))
        last = f
    ok, _ = run(verify_journal(forged, signer))
    assert not ok


def test_a_changed_time_breaks_the_chain(tmp_path: Path) -> None:
    reg, signer = registry(tmp_path)
    run(reg.propose_target(ADMIN, IMAP))
    entries = run(reg.journal())
    moved = [replace(entries[0], at="2020-01-01T00:00:00+00:00"), *entries[1:]]
    ok, at = run(verify_journal(moved, signer))
    assert not ok and at == 1


def test_the_key_of_the_marks_is_created_once_and_private(tmp_path: Path) -> None:
    d = tmp_path / "keys"
    d.mkdir()
    a = FileSigner.open_or_create(d)
    assert (d / "journal.hmac").stat().st_mode & 0o077 == 0
    b = FileSigner.open_or_create(d)
    assert run(a.mac("x")) == run(b.mac("x"))
