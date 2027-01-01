"""The registry's storage port in memory, for the tests.

`papaia_connect.db.DbStore` keeps the same in PostgreSQL; the product
package carries no in-process store and no throw-away journal key.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import re
import time
from collections.abc import AsyncIterator, Callable, Iterable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from typing import Any

from papaia_kit.audit.outbox import prepare_row

from papaia_connect.crypto import Envelope
from papaia_connect.journal import KEY_BYTES, FileSigner, Signer
from papaia_connect.model import (
    GENESIS,
    Account,
    Application,
    JournalEntry,
    KeyVersion,
    RegistryError,
    Target,
    chained,
)
from papaia_connect.person_model import (
    END_STATES,
    GRANT_STATES,
    PENDING_FIELDS,
    PENDING_KEYS,
    PHASES,
    Grant,
    Pending,
)
from papaia_connect.store import Attempts, now


def ephemeral_signer() -> FileSigner:
    """A journal signer under a random key that lives as long as the test."""
    return FileSigner(os.urandom(KEY_BYTES))


@dataclass
class MemoryStore:
    """The `Store` port in one process."""

    _targets: dict[str, Target] = field(default_factory=dict)
    _accounts: dict[str, Account] = field(default_factory=dict)
    _envelopes: dict[str, Envelope] = field(default_factory=dict)
    _journal: list[JournalEntry] = field(default_factory=list)
    _persons: dict[str, frozenset[str]] = field(default_factory=dict)
    _holds: dict[str, str] = field(default_factory=dict)
    _keys: dict[tuple[str, int], KeyVersion] = field(default_factory=dict)
    _locked: set[str] = field(default_factory=set)
    _applications: dict[str, Application] = field(default_factory=dict)
    _pending: dict[str, Pending] = field(default_factory=dict)
    _grants: dict[str, Grant] = field(default_factory=dict)
    _person_lock: bool = False
    _exchanges: dict[str, list[float]] = field(default_factory=dict)
    _nonces: dict[str, float] = field(default_factory=dict)
    # (application, caller, time) of every counted attempt; they survive a rollback,
    # as a committed transaction of its own does.
    attempts: list[tuple[str, str, float]] = field(default_factory=list)
    attempt_clock: Callable[[], float] = time.time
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
                dict(self._persons),
                dict(self._holds),
                dict(self._keys),
                dict(self._applications),
                dict(self._pending),
                dict(self._grants),
                self._person_lock,
                dict(self._nonces),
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
                    self._persons,
                    self._holds,
                    self._keys,
                    self._applications,
                    self._pending,
                    self._grants,
                    self._person_lock,
                    self._nonces,
                ) = state
                raise
            finally:
                self._inside.reset(token)

    @asynccontextmanager
    async def application_lock(self, application: str) -> AsyncIterator[None]:
        if application in self._locked:
            raise RegistryError(
                "CONNECT-KEYS", "another step of the ceremony runs for this application"
            )
        self._locked.add(application)
        try:
            yield
        finally:
            self._locked.discard(application)

    async def put_assertion_key(self, key: KeyVersion) -> None:
        if (key.application, key.version) in self._keys:
            raise RegistryError("CONNECT-INVALID", "key version exists")
        self._keys[(key.application, key.version)] = key

    async def assertion_keys(self, application: str | None = None) -> list[KeyVersion]:
        return [
            k for (a, _), k in sorted(self._keys.items()) if application is None or a == application
        ]

    async def set_assertion_key_state(self, application: str, version: int, state: str) -> None:
        key = self._keys.get((application, version))
        if key is None:
            raise RegistryError("CONNECT-NOT-FOUND", "key version")
        self._keys[(application, version)] = replace(key, state=state)

    async def put_application(self, application: Application) -> None:
        if (
            any(
                (a.tenant_id, a.client_id) == (application.tenant_id, application.client_id)
                for a in self._applications.values()
            )
            or application.id in self._applications
        ):
            raise RegistryError("CONNECT-STATE", "application exists")
        self._applications[application.id] = application

    async def application(self, application_id: str) -> Application | None:
        return self._applications.get(application_id)

    async def applications(self) -> list[Application]:
        return list(self._applications.values())

    async def set_application_ids(
        self, application_id: str, tenant_id: str, client_id: str
    ) -> None:
        found = self._applications.get(application_id)
        if found is None:
            raise RegistryError("CONNECT-NOT-FOUND", "application")
        if any(
            k.application == application_id and k.state in ("active", "previous", "retired", "lost")
            for k in self._keys.values()
        ):
            raise RegistryError("CONNECT-STATE", "a key of the application was in use")
        if any(
            a.id != application_id and (a.tenant_id, a.client_id) == (tenant_id, client_id)
            for a in self._applications.values()
        ):
            raise RegistryError("CONNECT-STATE", "application exists")
        self._applications[application_id] = replace(
            found, tenant_id=tenant_id, client_id=client_id
        )

    async def set_application_format(self, application_id: str, assertion_format: str) -> None:
        found = self._applications.get(application_id)
        if found is None:
            raise RegistryError("CONNECT-NOT-FOUND", "application")
        self._applications[application_id] = replace(found, assertion_format=assertion_format)

    async def record_attempt(
        self,
        service: str,
        application: str,
        caller: str,
        *,
        rate_s: int,
        ceiling_s: int,
        rate_application: int,
        rate_caller: int,
        refuse_above: tuple[int, int] | None = None,
    ) -> Attempts:
        await asyncio.sleep(0)
        if service in self._holds:
            return Attempts(held=True)
        at = self.attempt_clock()

        def count(index: int, who: str, window: int) -> int:
            return sum(1 for x in self.attempts if x[index] == who and x[2] > at - window)

        if count(0, application, rate_s) + 1 > rate_application or (
            count(1, caller, rate_s) + 1 > rate_caller
        ):
            why = (
                "application_minute"
                if count(0, application, rate_s) + 1 > rate_application
                else "person_minute"
            )
            return Attempts(count(0, application, rate_s) + 1, limited=True, reason=why)
        if refuse_above is not None and (
            count(0, application, ceiling_s) + 1 > refuse_above[0]
            or count(1, caller, ceiling_s) + 1 > refuse_above[1]
        ):
            why = (
                "application_hour"
                if count(0, application, ceiling_s) + 1 > refuse_above[0]
                else "person_hour"
            )
            return Attempts(count(0, application, ceiling_s) + 1, limited=True, reason=why)
        self.attempts.append((application, caller, at))
        return Attempts(
            count(0, application, rate_s),
            count(1, caller, rate_s),
            count(0, application, ceiling_s),
            count(1, caller, ceiling_s),
        )

    async def purge_attempts(self, older_than_s: float, limit: int) -> int:
        at = self.attempt_clock()
        old = sorted((x for x in self.attempts if x[2] < at - older_than_s), key=lambda x: x[2])
        gone = {id(x) for x in old[:limit]}
        self.attempts = [x for x in self.attempts if id(x) not in gone]
        return len(gone)

    async def drop_attempts(self, callers: Iterable[str]) -> None:
        gone = set(callers)
        self.attempts = [x for x in self.attempts if x[1] not in gone]

    async def signatures_of(self, account_ids: Iterable[str], limit: int) -> list[JournalEntry]:
        ids = set(account_ids)
        found = [
            e
            for e in self._journal
            if e.kind == "account.used" and "jti" in e.facts and e.facts.get("account") in ids
        ]
        return list(reversed(found))[:limit]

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

    async def lift_resources(self, account_id: str, old: str, new: str) -> bool:
        account = self._accounts.get(account_id)
        if account is None or account.resources != old:
            return False
        self._accounts[account_id] = replace(account, resources=new)
        return True

    async def delete_account(self, account_id: str) -> None:
        self._accounts.pop(account_id, None)
        self._envelopes.pop(account_id, None)
        self._grants.pop(account_id, None)
        await self.drop_mandates(account_id, ())

    async def unbind_service(self, service: str) -> None:
        for ident, account in list(self._accounts.items()):
            if account.service_owner is None and service in account.services:
                kept = tuple(s for s in account.services if s != service)
                self._accounts[ident] = replace(account, services=kept)
        for key in [k for k in self._mandates if k[1] == service]:
            del self._mandates[key]
            self._ended.discard(key)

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

    async def put_hold(self, service: str, reason: str) -> bool:
        if service in self._holds:
            return False
        self._holds[service] = reason
        return True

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
            raise RegistryError("CONNECT-JOURNAL", "the export position only moves forward")
        if (await self.export_cursor(target))[0] != old_seq:
            raise RegistryError("CONNECT-JOURNAL", "the export position moved meanwhile")
        self._exports[target] = (seq, digest, name)

    async def kids_in_use(self) -> set[str]:
        return {e.kid for e in self._envelopes.values()}

    async def put_person(self, subject: str, groups: frozenset[str]) -> None:
        self._persons[subject] = frozenset(groups)

    async def person_groups(self, subject: str) -> frozenset[str] | None:
        return self._persons.get(subject)

    async def shared_groups(self, subject: str, groups: Iterable[str]) -> set[str]:
        others = (g for who, held in self._persons.items() if who != subject for g in held)
        return set(groups) & set(others)

    async def delete_person(self, subject: str) -> bool:
        return self._persons.pop(subject, None) is not None

    async def removed_person(self, subject: str) -> bool:
        return any(
            e.kind == "person-removed" and e.facts.get("subject") == subject for e in self._journal
        )

    # --- connections of persons to m365 ----------------------------------------

    def _known(self, application: str) -> None:
        """The foreign key of the schema: an application that exists."""
        if application not in self._applications:
            raise RegistryError("CONNECT-INVALID", "application")

    async def put_pending(self, pending: Pending) -> None:
        # The checks of the schema: an identifier, a phase and an application it knows.
        if not re.fullmatch(r"[0-9a-f]{32}", pending.id) or pending.phase not in PHASES:
            raise RegistryError("CONNECT-INVALID", "pending")
        self._known(pending.application)
        for other in [
            i
            for i, p in self._pending.items()
            if (p.person, p.application) == (pending.person, pending.application)
        ]:
            del self._pending[other]
        self._pending[pending.id] = pending

    async def pending(self, pending_id: str) -> Pending | None:
        return self._pending.get(pending_id)

    async def advance_pending(
        self,
        pending_id: str,
        *,
        key: str,
        digest: str,
        phase: str,
        now: float,
        to_phase: str,
        fields: dict[str, Any],
    ) -> Pending | None:
        if key not in PENDING_KEYS or not set(fields) <= PENDING_FIELDS:
            raise ValueError("pending field")
        if to_phase not in PHASES:
            raise RegistryError("CONNECT-INVALID", "phase")
        async with self.atomic():
            p = self._pending.get(pending_id)
            held = getattr(p, key, "") if p else ""
            if p is None or not held or not hmac.compare_digest(held, digest):
                return None
            late = p.expires_at <= now or (phase == "ticket" and p.ticket_expires <= now)
            if p.phase != phase or late:
                del self._pending[pending_id]
                return None
            self._pending[pending_id] = replace(p, phase=to_phase, **fields)
            return self._pending[pending_id]

    async def consume_pending(
        self, pending_id: str, state_digest: str, bind_digest: str, now: float
    ) -> Pending | None:
        async with self.atomic():
            p = self._pending.get(pending_id)
            if p is None or not p.state_hash or not hmac.compare_digest(p.state_hash, state_digest):
                return None
            del self._pending[pending_id]
            fits = (
                p.phase == "microsoft"
                and p.expires_at > now
                and p.bind_hash != ""
                and hmac.compare_digest(p.bind_hash, bind_digest)
            )
            return p if fits else None

    async def drop_pending(self, pending_id: str) -> None:
        self._pending.pop(pending_id, None)

    async def drop_pending_of(self, person: str) -> int:
        self._exchanges.pop(person, None)
        gone = [i for i, p in self._pending.items() if p.person == person]
        for i in gone:
            del self._pending[i]
        return len(gone)

    async def pending_of(self, person: str) -> int:
        return sum(1 for p in self._pending.values() if p.person == person)

    async def pending_count(self) -> int:
        return len(self._pending)

    async def purge_pending(self, now: float) -> int:
        gone = [i for i, p in self._pending.items() if p.expires_at <= now]
        for i in gone:
            del self._pending[i]
        return len(gone)

    async def delete_unconfirmed(self, account_id: str) -> bool:
        grant = self._grants.get(account_id)
        if grant is None or grant.state != "pending-confirm":
            return False
        await self.delete_account(account_id)
        return True

    async def take_exchange(self, person: str, now: float, window: float, limit: int) -> bool:
        seen = [t for t in self._exchanges.get(person, []) if t > now - window]
        if len(seen) >= limit:
            self._exchanges[person] = seen
            return False
        self._exchanges[person] = [*seen, now]
        return True

    async def purge_exchanges(self, before: float) -> int:
        gone = 0
        for person, times in list(self._exchanges.items()):
            kept = [t for t in times if t > before]
            gone += len(times) - len(kept)
            self._exchanges[person] = kept
        return gone

    async def grant(self, account_id: str) -> Grant | None:
        return self._grants.get(account_id)

    async def grants(self) -> list[Grant]:
        return sorted(self._grants.values(), key=lambda g: g.connected_at)

    async def grant_of(self, person: str, application: str) -> Grant | None:
        return next(
            (
                g
                for g in self._grants.values()
                if (g.person, g.application) == (person, application)
            ),
            None,
        )

    async def grant_by_identity(self, tid: str, oid: str) -> Grant | None:
        return next((g for g in self._grants.values() if (g.tid, g.oid) == (tid, oid)), None)

    async def create_grant(self, account: Account, envelope: Envelope, grant: Grant) -> None:
        async with self.atomic():
            if self._person_lock:
                raise RegistryError("CONNECT-STATE", "connections of persons are locked")
            self._check_grant(grant)
            self._known(grant.application)
            if account.target_id not in self._targets:
                raise RegistryError("CONNECT-INVALID", "target")
            if await self.grant_by_identity(grant.tid, grant.oid) or await self.grant_of(
                grant.person, grant.application
            ):
                raise RegistryError("CONNECT-FORBIDDEN", "identity")
            await self.put_account(account, envelope)
            self._grants[grant.account_id] = grant

    @staticmethod
    def _check_grant(grant: Grant) -> None:
        """The checks of the schema on a grant: a known state, a generation from one."""
        if grant.state not in GRANT_STATES or grant.generation < 1:
            raise RegistryError("CONNECT-INVALID", "grant")

    async def renew_grant(self, grant: Grant, envelope: Envelope) -> bool:
        async with self.atomic():
            if self._person_lock:
                raise RegistryError("CONNECT-STATE", "connections of persons are locked")
            self._check_grant(replace(grant, generation=1))
            old = self._grants.get(grant.account_id)
            if old is None:
                return False
            self._grants[grant.account_id] = replace(
                old,
                classes=grant.classes,
                state=grant.state,
                confirmed=grant.confirmed,
                display=grant.display,
                generation=old.generation + 1,
                lease_id="",
                lease_until=0.0,
                connected_at=grant.connected_at,
                last_ok_at=grant.connected_at,
            )
            await self.put_envelope(envelope)
            return True

    async def lease_grant(
        self, account_id: str, lease_id: str, now: float, lease_s: float
    ) -> tuple[Grant, Envelope] | None:
        async with self.atomic():
            g = self._grants.get(account_id)
            envelope = self._envelopes.get(account_id)
            if g is None or envelope is None or g.state != "active":
                return None
            if g.lease_id and g.lease_until > now:
                return None
            g = replace(g, lease_id=lease_id, lease_until=now + lease_s)
            self._grants[account_id] = g
            return g, envelope

    async def store_rotated(
        self, account_id: str, lease_id: str, generation: int, envelope: Envelope, now: float
    ) -> bool:
        async with self.atomic():
            g = self._grants.get(account_id)
            if (
                g is None
                or g.state != "active"
                or g.lease_id != lease_id
                or g.generation != generation
            ):
                return False
            if account_id not in self._envelopes:
                raise RegistryError("CONNECT-STATE", "connection without a token")
            self._grants[account_id] = replace(
                g, generation=g.generation + 1, lease_id="", lease_until=0.0, last_ok_at=now
            )
            self._envelopes[account_id] = replace(envelope)
            return True

    async def touch_grant(
        self, account_id: str, lease_id: str, generation: int, now: float
    ) -> bool:
        g = self._grants.get(account_id)
        if g is None or g.state != "active" or g.lease_id != lease_id or g.generation != generation:
            return False
        self._grants[account_id] = replace(g, lease_id="", lease_until=0.0, last_ok_at=now)
        return True

    async def release_lease(self, account_id: str, lease_id: str) -> None:
        g = self._grants.get(account_id)
        if g is not None and g.lease_id == lease_id:
            self._grants[account_id] = replace(g, lease_id="", lease_until=0.0)

    async def end_grant(
        self, account_id: str, generation: int, lease_id: str | None, state: str
    ) -> bool:
        if state not in END_STATES:
            raise ValueError("end state")
        async with self.atomic():
            g = self._grants.get(account_id)
            if (
                g is None
                or g.state != "active"
                or g.generation != generation
                or (lease_id is not None and g.lease_id != lease_id)
            ):
                return False
            self._grants[account_id] = replace(g, state=state, lease_id="", lease_until=0.0)
            self._envelopes.pop(account_id, None)
            return True

    async def swap_envelope(self, old: Envelope, new: Envelope) -> bool:
        held = self._envelopes.get(old.account_id)
        if held is None or held.ciphertext != old.ciphertext:
            return False
        self._envelopes[old.account_id] = replace(new)
        return True

    async def confirm_grant(self, account_id: str) -> bool:
        g = self._grants.get(account_id)
        if g is None or g.state != "pending-confirm":
            return False
        self._grants[account_id] = replace(g, state="active", confirmed=True, display="")
        return True

    async def lock_persons(self, now: float, operator: str, reason: str) -> tuple[int, int]:
        async with self.atomic():
            self._person_lock = True
            changed = [a for a, g in self._grants.items() if g.state != "locked"]
            for account_id, g in list(self._grants.items()):
                self._grants[account_id] = replace(g, state="locked", lease_id="", lease_until=0.0)
                self._envelopes.pop(account_id, None)
            dropped = len(self._pending)
            self._pending.clear()
            return len(changed), dropped

    async def take_nonce(self, digest: str, now: float, keep: float) -> bool:
        taken = self._nonces.get(digest)
        if taken is not None and taken > now - keep:
            return False
        self._nonces[digest] = now
        return True

    async def purge_nonces(self, before: float) -> int:
        gone = [d for d, at in self._nonces.items() if at <= before]
        for d in gone:
            del self._nonces[d]
        return len(gone)

    async def last_removal(self, service: str) -> int:
        return max(
            (
                e.seq
                for e in self._journal
                if e.kind == "service-removed" and e.facts.get("service") == service
            ),
            default=0,
        )

    async def admit_connection(self, service: str, since: int) -> None:
        if self._person_lock:
            raise RegistryError("CONNECT-STATE", "connections of persons are locked")
        if await self.last_removal(service) > since:
            raise RegistryError("CONNECT-STATE", f"the service {service} was removed")

    async def exclude_connections(self) -> None:
        return None

    async def person_locked(self) -> bool:
        return self._person_lock

    async def set_person_lock(self, locked: bool, operator: str, reason: str, now: float) -> None:
        self._person_lock = locked
