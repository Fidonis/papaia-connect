"""Storage of the registry: the port; `papaia_connect.db.DbStore` implements it."""

from __future__ import annotations

from collections.abc import Iterable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol

from papaia_connect.crypto import Envelope
from papaia_connect.model import Account, Application, JournalEntry, KeyVersion, Target
from papaia_connect.person_model import Grant, Pending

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
    # Why `limited`: person_minute, person_hour, application_minute or application_hour.
    reason: str = ""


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

    async def lift_resources(self, account_id: str, old: str, new: str) -> bool:
        """Replace `resources` of an account that still holds `old`; False when it changed."""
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
        refuse_above: tuple[int, int] | None = None,
    ) -> Attempts:
        """Count one attempt to sign, in a transaction of its own, before the key service is asked.

        With `refuse_above` (ceiling of the application, ceiling of the caller) an attempt that
        would pass either is refused as `limited` and not counted: the count of persons holds
        only what was served.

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

    # --- connections of persons to m365 -------------------------------------

    async def put_pending(self, pending: Pending) -> None:
        """A new process of a connection; one of the same person and application is replaced."""
        ...

    async def pending(self, pending_id: str) -> Pending | None: ...

    async def advance_pending(  # noqa: PLR0913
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
        """Atomically: the process `pending_id`, if `key` holds `digest`, it is in `phase` and
        has not expired, moves to `to_phase` with `fields` changed, and is returned. The right
        secret presented again (a second use) or too late deletes the process; a wrong one
        changes nothing."""
        ...

    async def consume_pending(
        self, pending_id: str, state_digest: str, bind_digest: str, now: float
    ) -> Pending | None:
        """Atomically take the process out when `state`, the browser's cookie and the phase
        `microsoft` fit and it has not expired. The right state with anything else wrong
        deletes it."""
        ...

    async def drop_pending(self, pending_id: str) -> None: ...

    async def drop_pending_of(self, person: str) -> int:
        """Delete every process of a person; the number deleted."""
        ...

    async def pending_count(self) -> int: ...

    async def pending_of(self, person: str) -> int:
        """How many processes of a connection a person has that have not ended."""
        ...

    async def purge_pending(self, now: float) -> int:
        """Delete the processes that have expired; the number deleted."""
        ...

    async def delete_unconfirmed(self, account_id: str) -> bool:
        """Delete the account of a connection that is still `pending-confirm`, in one step that
        checks the state; False (nothing deleted) for any other state."""
        ...

    async def take_exchange(self, person: str, now: float, window: float, limit: int) -> bool:
        """Count one exchange of the person unless `limit` happened within `window` seconds."""
        ...

    async def purge_exchanges(self, before: float) -> int:
        """Delete the counted exchanges at or before `before`; the number deleted."""
        ...

    async def grant(self, account_id: str) -> Grant | None: ...

    async def grants(self) -> list[Grant]: ...

    async def grant_of(self, person: str, application: str) -> Grant | None: ...

    async def grant_by_identity(self, tid: str, oid: str) -> Grant | None: ...

    async def create_grant(self, account: Account, envelope: Envelope, grant: Grant) -> None:
        """A new connection: account, sealed refresh token and grant row in one step.

        `CONNECT-STATE` while the operator's lock holds; `CONNECT-FORBIDDEN` when another
        connection has the same Microsoft account.
        """
        ...

    async def renew_grant(self, grant: Grant, envelope: Envelope) -> bool:
        """A new run of the flow for a connection that exists: the new sealed token, generation
        plus one, the lease cleared. False when the connection is gone. `CONNECT-STATE` while
        locked."""
        ...

    async def lease_grant(
        self, account_id: str, lease_id: str, now: float, lease_s: float
    ) -> tuple[Grant, Envelope] | None:
        """Take the lease of an `active` grant that nobody holds (or whose lease ran out) and
        return it with its sealed token; None when it is not active or somebody holds it."""
        ...

    async def store_rotated(
        self, account_id: str, lease_id: str, generation: int, envelope: Envelope, now: float
    ) -> bool:
        """The new sealed token, only while the grant is `active` and this lease and generation
        still stand; then the generation rises by one and the lease ends. False: nothing was
        written (the grant was locked, ended, removed or taken over meanwhile)."""
        ...

    async def touch_grant(
        self, account_id: str, lease_id: str, generation: int, now: float
    ) -> bool:
        """The exchange gave no new token: the old one stays, the lease ends, `last_ok_at` moves."""
        ...

    async def release_lease(self, account_id: str, lease_id: str) -> None: ...

    async def end_grant(
        self, account_id: str, generation: int, lease_id: str | None, state: str
    ) -> bool:
        """Move an `active` grant to `reconnect` or `locked` and delete its token, in one step;
        only while the generation (and, when given, the lease) still stand. Any other state is
        a programming error (`ValueError`), and nothing changes."""
        ...

    async def swap_envelope(self, old: Envelope, new: Envelope) -> bool:
        """Replace an envelope with its re-wrapped or re-sealed form, only while the stored one
        is still `old`; never inserts. False: it changed or is gone, nothing was written."""
        ...

    async def confirm_grant(self, account_id: str) -> bool:
        """`pending-confirm` to `active`, the identity fixed, the display text deleted."""
        ...

    async def lock_persons(self, now: float, operator: str, reason: str) -> tuple[int, int]:
        """The operator's lock, in one step: set the flag, move every connection to `locked`
        and delete its token, delete every process that has not ended. (connections, processes)."""
        ...

    async def last_removal(self, service: str) -> int:
        """The sequence number of the latest `service-removed` entry of the service in the
        journal; 0 when there is none."""
        ...

    async def admit_connection(self, service: str, since: int) -> None:
        """Inside a transaction, before a connection is made or renewed: wait for a step that
        excludes connections (the operator's lock, `remove-service`), then refuse with
        `CONNECT-STATE` while the lock stands or the service was removed after `since` (a
        sequence number from `last_removal`)."""
        ...

    async def exclude_connections(self) -> None:
        """Inside a transaction: wait for the connections being made and hold off the next ones
        until the transaction ends."""
        ...

    async def person_locked(self) -> bool: ...

    async def set_person_lock(
        self, locked: bool, operator: str, reason: str, now: float
    ) -> None: ...

    async def take_nonce(self, digest: str, now: float, keep: float) -> bool:
        """Remember the digest of a client nonce; False when it was taken within `keep`
        seconds before `now` (the nonce was used)."""
        ...

    async def purge_attempts(self, older_than_s: float, limit: int) -> int:
        """Remove at most `limit` counted attempts older than `older_than_s` seconds, which no
        window looks at any more; the number removed. An attempt never cleans up."""
        ...

    async def purge_nonces(self, before: float) -> int:
        """Forget the nonces taken at or before `before`; the number forgotten."""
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
