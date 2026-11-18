"""Storage of the registry: a port with an in-process and a database version."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Protocol

from papaia_connections.model import Account, Envelope, JournalEntry, Target


class Store(Protocol):
    async def put_target(self, target: Target) -> None: ...

    async def target(self, target_id: str) -> Target | None: ...

    async def targets(self) -> list[Target]: ...

    async def put_account(self, account: Account, envelope: Envelope | None) -> None: ...

    async def account(self, account_id: str) -> Account | None: ...

    async def accounts(self) -> list[Account]: ...

    async def delete_account(self, account_id: str) -> None: ...

    async def envelope(self, account_id: str) -> Envelope | None: ...

    async def envelopes(self) -> list[Envelope]: ...

    async def put_envelope(self, envelope: Envelope) -> None: ...

    async def append(self, entry: JournalEntry) -> None: ...

    async def journal(self) -> list[JournalEntry]: ...


@dataclass
class MemoryStore:
    """For tests; `papaia_connections.db.DbStore` keeps the same in PostgreSQL."""

    _targets: dict[str, Target] = field(default_factory=dict)
    _accounts: dict[str, Account] = field(default_factory=dict)
    _envelopes: dict[str, Envelope] = field(default_factory=dict)
    _journal: list[JournalEntry] = field(default_factory=list)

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

    async def accounts(self) -> list[Account]:
        return list(self._accounts.values())

    async def delete_account(self, account_id: str) -> None:
        self._accounts.pop(account_id, None)
        self._envelopes.pop(account_id, None)

    async def envelope(self, account_id: str) -> Envelope | None:
        return self._envelopes.get(account_id)

    async def envelopes(self) -> list[Envelope]:
        return list(self._envelopes.values())

    async def put_envelope(self, envelope: Envelope) -> None:
        self._envelopes[envelope.account_id] = replace(envelope)

    async def append(self, entry: JournalEntry) -> None:
        self._journal.append(entry)

    async def journal(self) -> list[JournalEntry]:
        return list(self._journal)
