"""Storage of the registry: a port with an in-process and a database version."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Iterable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol

from papaia_kit.audit.outbox import prepare_row

from papaia_connections.crypto import Envelope
from papaia_connections.model import GENESIS, Account, JournalEntry, RegistryError, Target, chained

if TYPE_CHECKING:
    from papaia_connections.journal import Signer


class Store(Protocol):
    async def put_target(self, target: Target) -> None: ...

    async def target(self, target_id: str) -> Target | None: ...

    async def targets(self) -> list[Target]: ...

    async def put_account(self, account: Account, envelope: Envelope | None) -> None: ...

    async def account(self, account_id: str) -> Account | None: ...

    async def accounts(self) -> list[Account]: ...

    async def accounts_owned(self, owners: Iterable[str]) -> list[Account]:
        """Only the accounts of these owners (`person:<subject>`, `group:<path>`)."""
        ...

    async def delete_account(self, account_id: str) -> None: ...

    async def envelope(self, account_id: str) -> Envelope | None: ...

    async def envelopes(self) -> list[Envelope]: ...

    async def put_envelope(self, envelope: Envelope) -> None: ...

    async def kids_in_use(self) -> set[str]: ...

    async def put_person(self, subject: str, groups: frozenset[str]) -> None: ...

    async def person_groups(self, subject: str) -> frozenset[str] | None: ...

    def atomic(self) -> AbstractAsyncContextManager[None]:
        """Everything inside commits together or not at all, journal included."""
        ...

    async def append(
        self, kind: str, actor: str, facts: dict[str, Any], signer: Signer
    ) -> JournalEntry:
        """Chain a new entry onto the last one, marked by `signer`; serialised across writers."""
        ...

    async def journal(self) -> list[JournalEntry]: ...

    async def audit(self, event: dict[str, Any]) -> None:
        """Put one `papaia.audit/1` row into the outbox, in the open transaction.

        The store numbers the rows without gaps; an event the format refuses
        raises and nothing is written.
        """
        ...

    async def audit_depth(self) -> int:
        """Rows of the outbox the audit service has not acknowledged yet."""
        ...

    async def uses_of(self, person: str, limit: int) -> list[JournalEntry]:
        """The latest `account.used` entries naming this person, newest first."""
        ...

    async def holds(self) -> set[str]: ...

    async def put_mandate(self, account_id: str, service: str, expires: float | None) -> None:
        """A new mandate: the service may use the account without the person until `expires`."""
        ...

    async def end_mandate(self, account_id: str, service: str, at: float) -> None:
        """The person ended the mandate at `at`; it stays ended until a new one is put."""
        ...

    async def drop_mandates(self, account_id: str, keep: Iterable[str]) -> None: ...

    async def mandate(self, account_id: str, service: str) -> tuple[bool, float | None]:
        """(runs, expiry as epoch seconds or None for no limit); an ended one does not run."""
        ...

    async def mandates(self, account_ids: Iterable[str]) -> list[tuple[str, str, float | None]]:
        """Every mandate of these accounts, ended ones included."""
        ...

    async def renew_mandates(self, account_ids: Iterable[str], until: float) -> None:
        """Move limited mandates of these accounts to `until` where they end sooner.

        A mandate the person ended is never renewed.
        """
        ...

    async def put_hold(self, service: str, reason: str) -> None: ...

    async def drop_hold(self, service: str) -> None: ...

    async def ping(self) -> None:
        """Raises when the storage does not answer."""
        ...

    async def journal_after(self, seq: int, limit: int) -> list[JournalEntry]:
        """Up to `limit` entries after `seq`, in order."""
        ...

    async def export_cursor(self, target: str) -> tuple[int, str]:
        """Sequence number and digest of the last entry copied to `target`."""
        ...

    def export_lock(self) -> AbstractAsyncContextManager[bool]:
        """True while this process is the only exporter."""
        ...

    async def advance_export(
        self, target: str, old_seq: int, seq: int, digest: str, name: str
    ) -> None:
        """Move the position of `target` from `old_seq` forward to `seq`; never backward."""
        ...


def now() -> str:
    """Time of a journal entry, as it is hashed: UTC, microseconds, ISO 8601."""
    return datetime.now(UTC).isoformat(timespec="microseconds")


@dataclass
class MemoryStore:
    """For tests; `papaia_connections.db.DbStore` keeps the same in PostgreSQL."""

    _targets: dict[str, Target] = field(default_factory=dict)
    _accounts: dict[str, Account] = field(default_factory=dict)
    _envelopes: dict[str, Envelope] = field(default_factory=dict)
    _journal: list[JournalEntry] = field(default_factory=list)
    _persons: dict[str, frozenset[str]] = field(default_factory=dict)
    _holds: dict[str, str] = field(default_factory=dict)
    _mandates: dict[tuple[str, str], float | None] = field(default_factory=dict)
    _ended: set[tuple[str, str]] = field(default_factory=set)
    _exports: dict[str, tuple[int, str, str]] = field(default_factory=dict)
    _exporting: bool = False
    audit_rows: list[dict[str, Any]] = field(default_factory=list)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    _inside: ContextVar[bool] = field(default_factory=lambda: ContextVar("inside", default=False))

    @asynccontextmanager
    async def atomic(self) -> AsyncIterator[None]:
        if self._inside.get():
            yield
            return
        async with self._lock:
            state = (
                dict(self._targets),
                dict(self._accounts),
                dict(self._envelopes),
                list(self._journal),
                dict(self._mandates),
                set(self._ended),
                list(self.audit_rows),
            )
            token = self._inside.set(True)
            try:
                yield
            except BaseException:
                (
                    self._targets,
                    self._accounts,
                    self._envelopes,
                    self._journal,
                    self._mandates,
                    self._ended,
                    self.audit_rows,
                ) = state
                raise
            finally:
                self._inside.reset(token)

    async def put_target(self, target: Target) -> None:
        self._targets[target.id] = target

    async def target(self, target_id: str) -> Target | None:
        return self._targets.get(target_id)

    async def targets(self) -> list[Target]:
        return list(self._targets.values())

    async def put_account(self, account: Account, envelope: Envelope | None) -> None:
        self._accounts[account.id] = account
        if envelope is not None:
            self._envelopes[account.id] = envelope

    async def account(self, account_id: str) -> Account | None:
        return self._accounts.get(account_id)

    async def accounts_owned(self, owners: Iterable[str]) -> list[Account]:
        wanted = set(owners)
        return sorted(
            (a for a in self._accounts.values() if a.owner in wanted), key=lambda a: a.label
        )

    async def accounts(self) -> list[Account]:
        return list(self._accounts.values())

    async def delete_account(self, account_id: str) -> None:
        self._accounts.pop(account_id, None)
        self._envelopes.pop(account_id, None)
        await self.drop_mandates(account_id, ())

    async def put_mandate(self, account_id: str, service: str, expires: float | None) -> None:
        self._mandates[(account_id, service)] = expires
        self._ended.discard((account_id, service))

    async def end_mandate(self, account_id: str, service: str, at: float) -> None:
        key = (account_id, service)
        if key in self._mandates and key not in self._ended:
            self._mandates[key] = at
            self._ended.add(key)

    async def drop_mandates(self, account_id: str, keep: Iterable[str]) -> None:
        kept = set(keep)
        for key in [k for k in self._mandates if k[0] == account_id and k[1] not in kept]:
            del self._mandates[key]
            self._ended.discard(key)

    async def mandate(self, account_id: str, service: str) -> tuple[bool, float | None]:
        key = (account_id, service)
        if key not in self._mandates or key in self._ended:
            return (False, None)
        return (True, self._mandates[key])

    async def mandates(self, account_ids: Iterable[str]) -> list[tuple[str, str, float | None]]:
        ids = set(account_ids)
        return sorted((a, s, e) for (a, s), e in self._mandates.items() if a in ids)

    async def renew_mandates(self, account_ids: Iterable[str], until: float) -> None:
        ids = set(account_ids)
        for key, expires in self._mandates.items():
            if key[0] in ids and key not in self._ended and expires is not None and expires < until:
                self._mandates[key] = until

    async def envelope(self, account_id: str) -> Envelope | None:
        return self._envelopes.get(account_id)

    async def envelopes(self) -> list[Envelope]:
        return list(self._envelopes.values())

    async def put_envelope(self, envelope: Envelope) -> None:
        self._envelopes[envelope.account_id] = replace(envelope)

    async def append(
        self, kind: str, actor: str, facts: dict[str, Any], signer: Signer
    ) -> JournalEntry:
        entry = chained(self._journal[-1] if self._journal else None, kind, actor, facts, at=now())
        entry = replace(entry, mac=await signer.mac(entry.digest))
        self._journal.append(entry)
        return entry

    async def journal(self) -> list[JournalEntry]:
        return list(self._journal)

    async def audit(self, event: dict[str, Any]) -> None:
        _, body = prepare_row(event, len(self.audit_rows) + 1)
        self.audit_rows.append(json.loads(body))

    async def audit_depth(self) -> int:
        return len(self.audit_rows)

    async def uses_of(self, person: str, limit: int) -> list[JournalEntry]:
        found = [
            e for e in self._journal if e.kind == "account.used" and e.facts.get("person") == person
        ]
        return found[::-1][:limit]

    async def holds(self) -> set[str]:
        return set(self._holds)

    async def put_hold(self, service: str, reason: str) -> None:
        self._holds[service] = reason

    async def drop_hold(self, service: str) -> None:
        self._holds.pop(service, None)

    async def ping(self) -> None:
        return None

    async def journal_after(self, seq: int, limit: int) -> list[JournalEntry]:
        return [e for e in self._journal if e.seq > seq][:limit]

    async def export_cursor(self, target: str) -> tuple[int, str]:
        seq, digest, _ = self._exports.get(target, (0, GENESIS, ""))
        return seq, digest

    @asynccontextmanager
    async def export_lock(self) -> AsyncIterator[bool]:
        if self._exporting:
            yield False
            return
        self._exporting = True
        try:
            yield True
        finally:
            self._exporting = False

    async def advance_export(
        self, target: str, old_seq: int, seq: int, digest: str, name: str
    ) -> None:
        if seq <= old_seq:
            raise RegistryError("CONNECTIONS-JOURNAL", "the export position only moves forward")
        if (await self.export_cursor(target))[0] != old_seq:
            raise RegistryError("CONNECTIONS-JOURNAL", "the export position moved meanwhile")
        self._exports[target] = (seq, digest, name)

    async def kids_in_use(self) -> set[str]:
        return {e.kid for e in self._envelopes.values()}

    async def put_person(self, subject: str, groups: frozenset[str]) -> None:
        self._persons[subject] = frozenset(groups)

    async def person_groups(self, subject: str) -> frozenset[str] | None:
        return self._persons.get(subject)
