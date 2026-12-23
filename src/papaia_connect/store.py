"""Storage of the registry: the port; `papaia_connect.db.DbStore` implements it."""

from __future__ import annotations

from collections.abc import Iterable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol

from papaia_connect.crypto import Envelope
from papaia_connect.model import Account, Application, JournalEntry, KeyVersion, Target

if TYPE_CHECKING:
    from papaia_connect.journal import Signer


@dataclass(frozen=True)
class Attempts:
    """Signing attempts counted for one application and one caller, this one included.

    `held`: the service was held when the attempt came; nothing was counted.
    `limited`: the rate was used up; the attempt was refused and not counted, so a
    refused call never counts against the ceiling (only calls that reach the key
    service do).
    """

    application_rate: int = 0
    caller_rate: int = 0
    application_ceiling: int = 0
    caller_ceiling: int = 0
    held: bool = False
    limited: bool = False


class Store(Protocol):
    async def put_target(self, target: Target) -> None: ...

    async def target(self, target_id: str) -> Target | None: ...

    async def targets(self) -> list[Target]: ...

    async def put_account(self, account: Account, envelope: Envelope | None) -> None: ...

    async def account(self, account_id: str) -> Account | None: ...

    async def accounts(self) -> list[Account]: ...

    async def accounts_owned(self, owners: Iterable[str]) -> list[Account]:
        """Only the accounts of these owners (`person:<subject>`, `group:<path>`,
        `service:<service account>`)."""
        ...

    async def delete_account(self, account_id: str) -> None: ...

    async def unbind_service(self, service: str) -> None:
        """Take the service from every account of a person or team and drop its mandates.

        The accounts of service accounts keep naming their service.
        """
        ...

    async def envelope(self, account_id: str) -> Envelope | None: ...

    async def envelopes(self) -> list[Envelope]: ...

    async def put_envelope(self, envelope: Envelope) -> None: ...

    async def kids_in_use(self) -> set[str]: ...

    async def put_person(self, subject: str, groups: frozenset[str]) -> None: ...

    async def person_groups(self, subject: str) -> frozenset[str] | None: ...

    async def shared_groups(self, subject: str, groups: Iterable[str]) -> set[str]:
        """Those of `groups` another known person is a member of."""
        ...

    async def delete_person(self, subject: str) -> bool:
        """Remove the entry of the person; True when there was one."""
        ...

    async def removed_person(self, subject: str) -> bool:
        """Whether the journal records the removal of this person (`person-removed`)."""
        ...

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

    async def put_hold(self, service: str, reason: str) -> bool:
        """Hold a service; True when this call made the hold, False when it was held already."""
        ...

    async def drop_hold(self, service: str) -> None: ...

    def application_lock(self, application: str) -> AbstractAsyncContextManager[None]:
        """Held while one ceremony step of `application` runs, key service included.

        A second step on the same application is refused at once (`CONNECT-KEYS`)
        instead of waiting; the lock ends with the step or with the connection.
        """
        ...

    async def put_assertion_key(self, key: KeyVersion) -> None:
        """A new key version of an application; the ceremony only."""
        ...

    async def assertion_keys(self, application: str | None = None) -> list[KeyVersion]:
        """The versions of one application, or of all, ordered by application and version."""
        ...

    async def set_assertion_key_state(self, application: str, version: int, state: str) -> None:
        """Move a version to `state`; the ceremony only. An unknown version raises."""
        ...

    async def put_application(self, application: Application) -> None:
        """A new Microsoft application; tenant and client id are unique together."""
        ...

    async def application(self, application_id: str) -> Application | None: ...

    async def applications(self) -> list[Application]: ...

    async def set_application_format(self, application_id: str, assertion_format: str) -> None: ...

    async def set_application_ids(
        self, application_id: str, tenant_id: str, client_id: str
    ) -> None:
        """Correct tenant and client id while no key version of the application was ever active.

        `CONNECT-STATE` when one was (or is lost), or when another application has the pair.
        """
        ...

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
    ) -> Attempts:
        """Count one attempt to sign, in a transaction of its own, before the key service is asked.

        Serialised across writers, so replicas cannot both pass at the limit. The
        attempt counts whether the call later fails or not. If the service is held at
        that moment nothing is counted and `held` is true. Rows older than twice the
        ceiling window are removed.
        """
        ...

    async def drop_attempts(self, callers: Iterable[str]) -> None:
        """Forget the counted attempts of these callers (a release starts a new window)."""
        ...

    async def signatures_of(self, account_ids: Iterable[str], limit: int) -> list[JournalEntry]:
        """The latest `account.used` entries with a `jti` of these accounts, newest first."""
        ...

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
