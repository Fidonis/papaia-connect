"""The registry in PostgreSQL (migrations under `migrations/`).

Every change and its journal entry commit in one transaction; journal appends
are serialised with a transaction-scoped advisory lock, so several replicas
keep one gap-free chain. Sessions carry statement, lock and idle timeouts so a
stuck lock fails a request instead of stalling the service.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import replace
from importlib import resources
from typing import Any

import asyncpg
from papaia_kit.audit.transport import AsyncIngestTransport
from papaia_kit.audit.writer import AsyncAuditWriter

from papaia_connect.crypto import Envelope
from papaia_connect.journal import Signer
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
from papaia_connect.person_model import END_STATES, PENDING_FIELDS, PENDING_KEYS, Grant, Pending
from papaia_connect.store import Attempts, now

MIGRATIONS = "papaia_connect.migrations"
# Keys of the advisory locks (arbitrary, fixed constants of this service).
MIGRATE_LOCK = 0x7061_7061_6961_0001
JOURNAL_LOCK = 0x7061_7061_6961_0002
EXPORT_LOCK = 0x7061_7061_6961_0003
QUOTA_APPLICATION = "m365.quota.application:"
QUOTA_CALLER = "m365.quota.caller:"
# Shared by every step that makes or renews a person's connection, exclusive for the operator's
# lock: whichever comes second waits for the first to commit and then sees its result.
PERSON_LOCK = 0x7061_7061_6961_0005
# First key of the advisory locks of the exchange count of one person (second: its hash).
EXCHANGE_LOCK = 0x7061_7062
# First key of the advisory locks of the ceremony of one application (second: its hash).
CEREMONY_LOCK = 0x7061_7061
SESSION = {
    "statement_timeout": "5000",
    "lock_timeout": "2000",
    "idle_in_transaction_session_timeout": "10000",
}
COMMAND_TIMEOUT_S = 10.0


class MigrationError(RuntimeError):
    """An applied migration was changed afterwards."""


async def grant_service(owner_dsn: str, login: str) -> None:
    """Make the service's login a member of connect_app, as the owner.

    The service gets data rights only (journal: read and append) and the one
    function that sets the four-eyes setting. A login that is the owner, a
    superuser or able to create roles would make that pointless: refused.
    """
    con = await asyncpg.connect(owner_dsn)
    try:
        role = await con.fetchrow(
            "SELECT rolsuper, rolcreaterole, rolname = current_user AS is_owner"
            " FROM pg_roles WHERE rolname = $1",
            login,
        )
        if role is None:
            raise MigrationError("the service's database login does not exist")
        if role["is_owner"] or role["rolsuper"] or role["rolcreaterole"]:
            raise MigrationError("the service's database login has more than data rights")
        ident = await con.fetchval("SELECT quote_ident($1)", login)
        await con.execute(f"GRANT connect_app TO {ident}")
    finally:
        await con.close()


def _migrations() -> list[tuple[int, str, str, str]]:
    """(version, file name, SHA-256, text) of every migration, in order."""
    files = sorted(
        (f for f in resources.files(MIGRATIONS).iterdir() if f.name.endswith(".sql")),
        key=lambda f: f.name,
    )
    out = []
    for f in files:
        text = f.read_text()
        out.append(
            (int(f.name.split("_", 1)[0]), f.name, hashlib.sha256(text.encode()).hexdigest(), text)
        )
    return out


async def migrate(dsn: str) -> list[int]:
    """Apply the migrations not yet applied, each in its own transaction.

    Replicas starting together wait for each other on an advisory lock; an
    applied migration whose file changed afterwards stops the start.
    """
    con = await asyncpg.connect(dsn)
    try:
        await con.execute("SELECT pg_advisory_lock($1)", MIGRATE_LOCK)
        await con.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version integer PRIMARY KEY)"
        )
        await con.execute("ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum text")
        done = {
            r["version"]: r["checksum"]
            for r in await con.fetch("SELECT version, checksum FROM schema_migrations")
        }
        applied = []
        for version, name, checksum, text in _migrations():
            if version in done:
                if done[version] is None:
                    await con.execute(
                        "UPDATE schema_migrations SET checksum = $2 WHERE version = $1",
                        version,
                        checksum,
                    )
                elif done[version] != checksum:
                    raise MigrationError(f"migration {name} changed after it was applied")
                continue
            async with con.transaction():
                await con.execute(f"SET LOCAL lock_timeout = '{SESSION['lock_timeout']}'")
                await con.execute(text)
                await con.execute(
                    "INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)",
                    version,
                    checksum,
                )
            applied.append(version)
        return applied
    finally:
        await con.execute("SELECT pg_advisory_unlock($1)", MIGRATE_LOCK)
        await con.close()


def _target(r: Any) -> Target:
    return Target(
        r["id"],
        r["protocol"],
        r["host"],
        r["port"],
        r["max_class"],
        tuple(r["groups"]),
        r["state"],
        r["proposed_by"],
        r["approved_by"],
        r["tls"],
        r["kind"],
    )


def _account(r: Any) -> Account:
    return Account(
        r["id"],
        r["target_id"],
        r["owner"],
        r["label"],
        r["username"],
        tuple(r["services"]),
        r["created_by"],
        r["path"],
        r["application"] or "",
        r["resources"],
    )


def _envelope(r: Any) -> Envelope:
    return Envelope(
        r["account_id"],
        r["kid"],
        bytes(r["wrapped"]),
        bytes(r["nonce"]),
        bytes(r["ciphertext"]),
        r["alg"],
    )


def _pending(r: Any) -> Pending:
    sealed = None
    if r["kid"] is not None:
        sealed = Envelope(
            f"pending-{r['id']}",
            r["kid"],
            bytes(r["wrapped"]),
            bytes(r["nonce"]),
            bytes(r["ciphertext"]),
            r["alg"],
        )
    return Pending(
        r["id"],
        r["person"],
        r["application"],
        tuple(r["classes"]),
        r["phase"],
        r["ticket_hash"],
        r["ticket_expires"],
        r["expires_at"],
        r["mode"],
        r["bind_hash"],
        r["state2_hash"],
        r["nonce2_hash"],
        r["state_hash"],
        r["nonce_hash"],
        sealed,
    )


def _grant(r: Any) -> Grant:
    return Grant(
        r["account_id"],
        r["application"],
        r["person"],
        r["tid"],
        r["oid"],
        tuple(r["classes"]),
        r["state"],
        r["confirmed"],
        r["connected_at"],
        r["last_ok_at"],
        r["display"],
        r["mode"],
        r["generation"],
        r["lease_id"] or "",
        r["lease_until"] or 0.0,
    )


def numbered(sql: str) -> str:
    """A statement of the kit's outbox (placeholders `%s`) with the numbered
    parameters this driver takes; the text is the kit's, values stay parameters."""
    parts = sql.split("%s")
    return parts[0] + "".join(f"${i}{part}" for i, part in enumerate(parts[1:], 1))


class _Rows:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = [tuple(r) for r in rows]

    async def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return self._rows


class _Outbox:
    """What the kit's audit writer needs of a connection, over this driver.

    Inside `DbStore.atomic` the connection is the open transaction and its end
    commits; a connection of the pool commits each statement on its own.
    """

    def __init__(self, con: Any) -> None:
        self._con = con

    async def execute(self, sql: str, params: Any = (), /) -> _Rows:
        return _Rows(await self._con.fetch(numbered(sql), *params))

    async def commit(self) -> None:
        return None


class _Undelivered:
    """The writer of the store only fills the outbox; delivery has its own writer."""

    async def send(self, body: bytes) -> bytes:
        raise RuntimeError("this writer does not deliver")


class DbStore:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self.pool = pool
        self._tx: ContextVar[Any] = ContextVar("tx", default=None)
        self._audit = self.audit_writer(_Undelivered())

    @asynccontextmanager
    async def _outbox(self) -> AsyncIterator[_Outbox]:
        async with self.pool.acquire() as con:
            yield _Outbox(con)

    def audit_writer(self, transport: AsyncIngestTransport) -> AsyncAuditWriter:
        """The kit's writer over the outbox of this database; run one delivery loop."""
        return AsyncAuditWriter(self._outbox, transport, dialect="postgres")

    async def audit(self, event: dict[str, Any]) -> None:
        async with self.atomic():
            await self._audit.write(_Outbox(self._db()), event)

    async def audit_depth(self) -> int:
        return (await self._audit.status()).depth

    @classmethod
    async def connect(cls, dsn: str, *, max_size: int = 10) -> DbStore:
        pool = await asyncpg.create_pool(
            dsn,
            min_size=1,
            max_size=max_size,
            command_timeout=COMMAND_TIMEOUT_S,
            server_settings=SESSION,
        )
        return cls(pool)

    def _db(self) -> Any:
        """The connection of the open transaction, else the pool."""
        con = self._tx.get()
        return self.pool if con is None else con

    @asynccontextmanager
    async def atomic(self) -> AsyncIterator[None]:
        if self._tx.get() is not None:
            yield
            return
        async with self.pool.acquire() as con, con.transaction():
            token = self._tx.set(con)
            try:
                yield
            finally:
                self._tx.reset(token)

    async def ping(self) -> None:
        await self.pool.fetchval("SELECT 1")

    @asynccontextmanager
    async def application_lock(self, application: str) -> AsyncIterator[None]:
        # A session lock on a connection of its own: the step spans calls to the key
        # service, which no transaction may wait for (idle timeout).
        async with self.pool.acquire() as con:
            got = await con.fetchval(
                "SELECT pg_try_advisory_lock($1::int, hashtext($2))", CEREMONY_LOCK, application
            )
            if not got:
                raise RegistryError(
                    "CONNECT-KEYS", "another step of the ceremony runs for this application"
                )
            try:
                yield
            finally:
                await con.execute(
                    "SELECT pg_advisory_unlock($1::int, hashtext($2))", CEREMONY_LOCK, application
                )

    async def put_assertion_key(self, key: KeyVersion) -> None:
        await self._db().execute(
            "INSERT INTO assertion_keys (application, version, label, provider, state,"
            " certificate, thumbprint_sha256, thumbprint_sha1, not_after, generation, key_version)"
            " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
            key.application,
            key.version,
            key.label,
            key.provider,
            key.state,
            key.certificate,
            key.thumbprint_sha256,
            key.thumbprint_sha1,
            key.not_after,
            key.generation,
            key.inner_version,
        )

    async def assertion_keys(self, application: str | None = None) -> list[KeyVersion]:
        rows = await self._db().fetch(
            "SELECT * FROM assertion_keys WHERE $1::text IS NULL OR application = $1"
            " ORDER BY application, version",
            application,
        )
        return [
            KeyVersion(
                r["application"],
                r["version"],
                r["label"],
                r["provider"],
                r["state"],
                r["certificate"],
                r["thumbprint_sha256"],
                r["thumbprint_sha1"],
                r["not_after"],
                r["generation"],
                r["key_version"],
            )
            for r in rows
        ]

    async def set_assertion_key_state(self, application: str, version: int, state: str) -> None:
        done = await self._db().execute(
            "UPDATE assertion_keys SET state = $3 WHERE application = $1 AND version = $2",
            application,
            version,
            state,
        )
        if done != "UPDATE 1":
            raise RegistryError("CONNECT-NOT-FOUND", "key version")

    async def put_application(self, application: Application) -> None:
        try:
            await self._db().execute(
                "INSERT INTO m365_applications (id, tenant_id, client_id, target_id, cloud,"
                " assertion_format, created_by, kind) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
                application.id,
                application.tenant_id,
                application.client_id,
                application.target_id,
                application.cloud,
                application.assertion_format,
                application.created_by,
                application.kind,
            )
        except asyncpg.UniqueViolationError:
            raise RegistryError("CONNECT-STATE", "application exists") from None

    @staticmethod
    def _application(r: Any) -> Application:
        return Application(
            r["id"],
            r["tenant_id"],
            r["client_id"],
            r["target_id"],
            r["assertion_format"],
            r["created_by"],
            r["cloud"],
            r["kind"],
        )

    async def application(self, application_id: str) -> Application | None:
        r = await self._db().fetchrow(
            "SELECT * FROM m365_applications WHERE id = $1", application_id
        )
        return None if r is None else self._application(r)

    async def applications(self) -> list[Application]:
        rows = await self._db().fetch("SELECT * FROM m365_applications ORDER BY created_at, id")
        return [self._application(r) for r in rows]

    async def set_application_ids(
        self, application_id: str, tenant_id: str, client_id: str
    ) -> None:
        try:
            done = await self._db().execute(
                "UPDATE m365_applications SET tenant_id = $2, client_id = $3 WHERE id = $1"
                " AND NOT EXISTS (SELECT 1 FROM assertion_keys k WHERE k.application = $1"
                "  AND k.state IN ('active', 'previous', 'retired', 'lost'))",
                application_id,
                tenant_id,
                client_id,
            )
        except asyncpg.UniqueViolationError:
            raise RegistryError("CONNECT-STATE", "application exists") from None
        except asyncpg.CheckViolationError:  # the trigger: a key was made active meanwhile
            raise RegistryError("CONNECT-STATE", "a key of the application was in use") from None
        if done != "UPDATE 1":
            if await self.application(application_id) is None:
                raise RegistryError("CONNECT-NOT-FOUND", "application")
            raise RegistryError("CONNECT-STATE", "a key of the application was in use")

    async def set_application_format(self, application_id: str, assertion_format: str) -> None:
        done = await self._db().execute(
            "UPDATE m365_applications SET assertion_format = $2 WHERE id = $1",
            application_id,
            assertion_format,
        )
        if done != "UPDATE 1":
            raise RegistryError("CONNECT-NOT-FOUND", "application")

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
        async with self.atomic():
            db = self._db()
            # One lock for the application and one for the caller, in a fixed order. A count
            # reads the rows of one application and of one caller, and a row is written
            # only under both locks, so each count is exact while attempts of other
            # applications and callers go on. A collision of two names only shares a lock.
            keys = await db.fetchrow(
                "SELECT hashtextextended($1, 0), hashtextextended($2, 0)",
                QUOTA_APPLICATION + application,
                QUOTA_CALLER + caller,
            )
            for key in sorted(set(keys)):
                await db.execute("SELECT pg_advisory_xact_lock($1)", key)
            if await db.fetchval("SELECT 1 FROM service_holds WHERE service = $1", service):
                return Attempts(held=True)
            r = await db.fetchrow(
                "SELECT"
                " (SELECT count(*) FROM m365_signatures WHERE application = $1"
                "   AND at > now() - make_interval(secs => $3)),"
                " (SELECT count(*) FROM m365_signatures WHERE service_account = $2"
                "   AND at > now() - make_interval(secs => $3))",
                application,
                caller,
                float(rate_s),
            )
            if int(r[0]) + 1 > rate_application or int(r[1]) + 1 > rate_caller:
                why = "application_minute" if int(r[0]) + 1 > rate_application else "person_minute"
                return Attempts(int(r[0]) + 1, int(r[1]) + 1, limited=True, reason=why)
            if refuse_above is not None:
                c = await db.fetchrow(
                    "SELECT"
                    " (SELECT count(*) FROM m365_signatures WHERE application = $1"
                    "   AND at > now() - make_interval(secs => $3)),"
                    " (SELECT count(*) FROM m365_signatures WHERE service_account = $2"
                    "   AND at > now() - make_interval(secs => $3))",
                    application,
                    caller,
                    float(ceiling_s),
                )
                if int(c[0]) + 1 > refuse_above[0] or int(c[1]) + 1 > refuse_above[1]:
                    why = "application_hour" if int(c[0]) + 1 > refuse_above[0] else "person_hour"
                    return Attempts(int(c[0]) + 1, int(c[1]) + 1, limited=True, reason=why)
            await db.execute(
                "INSERT INTO m365_signatures (application, service_account) VALUES ($1, $2)",
                application,
                caller,
            )
            r = await db.fetchrow(
                "SELECT"
                " (SELECT count(*) FROM m365_signatures WHERE application = $1"
                "   AND at > now() - make_interval(secs => $3)),"
                " (SELECT count(*) FROM m365_signatures WHERE service_account = $2"
                "   AND at > now() - make_interval(secs => $3)),"
                " (SELECT count(*) FROM m365_signatures WHERE application = $1"
                "   AND at > now() - make_interval(secs => $4)),"
                " (SELECT count(*) FROM m365_signatures WHERE service_account = $2"
                "   AND at > now() - make_interval(secs => $4))",
                application,
                caller,
                float(rate_s),
                float(ceiling_s),
            )
            return Attempts(int(r[0]), int(r[1]), int(r[2]), int(r[3]))

    async def purge_attempts(self, older_than_s: float, limit: int) -> int:
        done = await self._db().execute(
            "DELETE FROM m365_signatures WHERE id IN"
            " (SELECT id FROM m365_signatures WHERE at < now() - make_interval(secs => $1)"
            "  ORDER BY at LIMIT $2)",
            float(older_than_s),
            limit,
        )
        return int(done.rsplit(" ", 1)[-1])

    async def drop_attempts(self, callers: Iterable[str]) -> None:
        await self._db().execute(
            "DELETE FROM m365_signatures WHERE service_account = ANY($1::text[])", list(callers)
        )

    async def signatures_of(self, account_ids: Iterable[str], limit: int) -> list[JournalEntry]:
        rows = await self._db().fetch(
            "SELECT * FROM journal WHERE kind = 'account.used' AND facts ? 'jti'"
            " AND facts->>'account' = ANY($1::text[]) ORDER BY seq DESC LIMIT $2",
            list(account_ids),
            limit,
        )
        return [_entry(r) for r in rows]

    async def can_change_schema(self) -> bool:
        """Whether this login could alter the schema: superuser, CREATE in it, or owner role."""
        return bool(
            await self.pool.fetchval(
                "SELECT r.rolsuper OR r.rolcreaterole"
                " OR has_schema_privilege(current_user, 'public', 'CREATE')"
                " OR coalesce(pg_has_role(current_user, c.relowner, 'MEMBER'), false)"
                " FROM pg_roles AS r"
                " LEFT JOIN pg_class AS c ON c.oid = to_regclass('public.journal')"
                " WHERE r.rolname = current_user"
            )
        )

    async def pending_migrations(self) -> list[str]:
        """Migrations not applied, or changed after they were applied."""
        done: dict[int, str | None] = {}
        if await self.pool.fetchval("SELECT to_regclass('public.schema_migrations') IS NOT NULL"):
            done = {
                r["version"]: r["checksum"]
                for r in await self.pool.fetch("SELECT version, checksum FROM schema_migrations")
            }
        return [
            name
            for version, name, checksum, _ in _migrations()
            if version not in done or done[version] not in (None, checksum)
        ]

    async def set_four_eyes(self, on: bool) -> bool:
        """Set `settings.four_eyes` through the narrow owner function; True when changed.

        The value follows the four-eyes rule of the platform catalog
        (`approvals.SettingsFollower`). With four eyes on, a trigger refuses an
        approval by the proposer, also for a direct write. The service login
        cannot write the table itself.
        """
        if not isinstance(on, bool):
            raise RegistryError("CONNECT-INVALID", "four eyes: on or off")
        return bool(await self.pool.fetchval("SELECT public.set_four_eyes($1)", on))

    async def kids_in_use(self) -> set[str]:
        return {r["kid"] for r in await self._db().fetch("SELECT DISTINCT kid FROM credentials")}

    async def put_person(self, subject: str, groups: frozenset[str]) -> None:
        await self._db().execute(
            "INSERT INTO persons (subject, groups, seen_at) VALUES ($1, $2, now())"
            " ON CONFLICT (subject) DO UPDATE SET groups = excluded.groups, seen_at = now()",
            subject,
            sorted(groups),
        )

    async def person_groups(self, subject: str) -> frozenset[str] | None:
        r = await self._db().fetchval("SELECT groups FROM persons WHERE subject = $1", subject)
        return None if r is None else frozenset(r)

    async def shared_groups(self, subject: str, groups: Iterable[str]) -> set[str]:
        rows = await self._db().fetch(
            "SELECT DISTINCT g FROM persons, unnest(groups) AS g"
            " WHERE subject <> $1 AND g = ANY($2::text[])",
            subject,
            list(groups),
        )
        return {r["g"] for r in rows}

    async def delete_person(self, subject: str) -> bool:
        gone = await self._db().fetchval(
            "DELETE FROM persons WHERE subject = $1 RETURNING subject", subject
        )
        return gone is not None

    async def removed_person(self, subject: str) -> bool:
        return bool(
            await self._db().fetchval(
                "SELECT EXISTS (SELECT 1 FROM journal"
                " WHERE kind = 'person-removed' AND facts->>'subject' = $1)",
                subject,
            )
        )

    async def put_target(self, t: Target) -> None:
        try:
            await self._put_target(t)
        except asyncpg.RaiseError as exc:
            # The trigger of migration 0007: the proposer approved with four eyes on.
            if str(exc).startswith("four eyes:"):
                raise RegistryError("CONNECT-FOUR-EYES") from None
            raise

    async def _put_target(self, t: Target) -> None:
        await self._db().execute(
            "INSERT INTO targets (id, protocol, host, port, max_class, groups, tls, state,"
            " proposed_by, approved_by, kind) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)"
            " ON CONFLICT (id) DO UPDATE SET state = excluded.state,"
            " approved_by = excluded.approved_by",
            t.id,
            t.protocol,
            t.host,
            t.port,
            t.max_class,
            list(t.groups),
            t.tls,
            t.state,
            t.proposed_by,
            t.approved_by,
            t.kind,
        )

    async def target(self, target_id: str) -> Target | None:
        r = await self._db().fetchrow("SELECT * FROM targets WHERE id = $1", target_id)
        return None if r is None else _target(r)

    async def targets(self) -> list[Target]:
        return [_target(r) for r in await self._db().fetch("SELECT * FROM targets ORDER BY host")]

    async def put_account(self, a: Account, envelope: Envelope | None) -> None:
        async with self.atomic():
            await self._db().execute(
                "INSERT INTO accounts (id, target_id, owner, label, username, services,"
                " created_by, path, application, resources)"
                " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)"
                " ON CONFLICT (id) DO UPDATE SET services = excluded.services,"
                " label = excluded.label, resources = excluded.resources",
                a.id,
                a.target_id,
                a.owner,
                a.label,
                a.username,
                list(a.services),
                a.created_by,
                a.path,
                a.application or None,
                a.resources,
            )
            if envelope is not None:
                await self.put_envelope(envelope)

    async def account(self, account_id: str) -> Account | None:
        r = await self._db().fetchrow("SELECT * FROM accounts WHERE id = $1", account_id)
        return None if r is None else _account(r)

    async def accounts_owned(self, owners: Iterable[str]) -> list[Account]:
        rows = await self._db().fetch(
            "SELECT * FROM accounts WHERE owner = ANY($1::text[]) ORDER BY label", list(owners)
        )
        return [_account(r) for r in rows]

    async def accounts(self) -> list[Account]:
        rows = await self._db().fetch("SELECT * FROM accounts ORDER BY label")
        return [_account(r) for r in rows]

    async def lift_resources(self, account_id: str, old: str, new: str) -> bool:
        done = await self._db().execute(
            "UPDATE accounts SET resources = $3 WHERE id = $1 AND resources = $2",
            account_id,
            old,
            new,
        )
        return bool(done == "UPDATE 1")

    async def delete_account(self, account_id: str) -> None:
        await self._db().execute("DELETE FROM accounts WHERE id = $1", account_id)

    async def unbind_service(self, service: str) -> None:
        async with self.atomic():
            await self._db().execute(
                "UPDATE accounts SET services = array_remove(services, $1)"
                " WHERE $1 = ANY(services) AND owner NOT LIKE 'service:%'",
                service,
            )
            await self._db().execute("DELETE FROM mandates WHERE service = $1", service)

    async def envelope(self, account_id: str) -> Envelope | None:
        r = await self._db().fetchrow("SELECT * FROM credentials WHERE account_id = $1", account_id)
        return None if r is None else _envelope(r)

    async def envelopes(self) -> list[Envelope]:
        return [_envelope(r) for r in await self._db().fetch("SELECT * FROM credentials")]

    async def put_envelope(self, e: Envelope) -> None:
        await self._db().execute(
            "INSERT INTO credentials (account_id, kid, wrapped, nonce, ciphertext, alg)"
            " VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (account_id) DO UPDATE SET"
            " kid = excluded.kid, wrapped = excluded.wrapped, nonce = excluded.nonce,"
            " ciphertext = excluded.ciphertext, alg = excluded.alg",
            e.account_id,
            e.kid,
            e.wrapped,
            e.nonce,
            e.ciphertext,
            e.alg,
        )

    # --- connections of persons to m365 ---------------------------------------

    async def put_pending(self, p: Pending) -> None:
        sealed = p.sealed
        async with self.atomic():
            await self._db().execute(
                "DELETE FROM m365_person_pending WHERE person = $1 AND application = $2",
                p.person,
                p.application,
            )
            await self._db().execute(
                "INSERT INTO m365_person_pending (id, person, application, classes, mode, phase,"
                " ticket_hash, ticket_expires, bind_hash, state2_hash, nonce2_hash, state_hash,"
                " nonce_hash, kid, wrapped, nonce, ciphertext, alg, expires_at)"
                " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)",
                p.id,
                p.person,
                p.application,
                list(p.classes),
                p.mode,
                p.phase,
                p.ticket_hash,
                p.ticket_expires,
                p.bind_hash,
                p.state2_hash,
                p.nonce2_hash,
                p.state_hash,
                p.nonce_hash,
                sealed.kid if sealed else None,
                sealed.wrapped if sealed else None,
                sealed.nonce if sealed else None,
                sealed.ciphertext if sealed else None,
                sealed.alg if sealed else None,
                p.expires_at,
            )

    async def pending(self, pending_id: str) -> Pending | None:
        r = await self._db().fetchrow("SELECT * FROM m365_person_pending WHERE id = $1", pending_id)
        return None if r is None else _pending(r)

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
        if key not in PENDING_KEYS or not set(fields) <= PENDING_FIELDS:
            raise ValueError("pending field")  # noqa: TRY003 - a programming error
        async with self.atomic():
            r = await self._db().fetchrow(
                "SELECT * FROM m365_person_pending WHERE id = $1 FOR UPDATE", pending_id
            )
            if r is None or not r[key] or not hmac.compare_digest(r[key], digest):
                return None
            late = r["expires_at"] <= now or (phase == "ticket" and r["ticket_expires"] <= now)
            if r["phase"] != phase or late:
                await self._db().execute(
                    "DELETE FROM m365_person_pending WHERE id = $1", pending_id
                )
                return None
            sealed = fields.get("sealed")
            row = await self._db().fetchrow(
                "UPDATE m365_person_pending SET phase = $2,"
                " bind_hash = COALESCE($3, bind_hash), state2_hash = COALESCE($4, state2_hash),"
                " nonce2_hash = COALESCE($5, nonce2_hash), state_hash = COALESCE($6, state_hash),"
                " nonce_hash = COALESCE($7, nonce_hash), kid = COALESCE($8, kid),"
                " wrapped = COALESCE($9, wrapped), nonce = COALESCE($10, nonce),"
                " ciphertext = COALESCE($11, ciphertext), alg = COALESCE($12, alg)"
                " WHERE id = $1 RETURNING *",
                pending_id,
                to_phase,
                fields.get("bind_hash"),
                fields.get("state2_hash"),
                fields.get("nonce2_hash"),
                fields.get("state_hash"),
                fields.get("nonce_hash"),
                sealed.kid if sealed else None,
                sealed.wrapped if sealed else None,
                sealed.nonce if sealed else None,
                sealed.ciphertext if sealed else None,
                sealed.alg if sealed else None,
            )
            return _pending(row)

    async def consume_pending(
        self, pending_id: str, state_digest: str, bind_digest: str, now: float
    ) -> Pending | None:
        async with self.atomic():
            r = await self._db().fetchrow(
                "SELECT * FROM m365_person_pending WHERE id = $1 FOR UPDATE", pending_id
            )
            if (
                r is None
                or not r["state_hash"]
                or not hmac.compare_digest(r["state_hash"], state_digest)
            ):
                return None
            await self._db().execute("DELETE FROM m365_person_pending WHERE id = $1", pending_id)
            fits = (
                r["phase"] == "microsoft"
                and r["expires_at"] > now
                and r["bind_hash"] != ""
                and hmac.compare_digest(r["bind_hash"], bind_digest)
            )
            return _pending(r) if fits else None

    async def drop_pending(self, pending_id: str) -> None:
        await self._db().execute("DELETE FROM m365_person_pending WHERE id = $1", pending_id)

    async def drop_pending_of(self, person: str) -> int:
        await self._db().execute("DELETE FROM m365_person_exchanges WHERE person = $1", person)
        done = await self._db().execute("DELETE FROM m365_person_pending WHERE person = $1", person)
        return int(done.rsplit(" ", 1)[-1])

    async def pending_of(self, person: str) -> int:
        return int(
            await self._db().fetchval(
                "SELECT count(*) FROM m365_person_pending WHERE person = $1", person
            )
        )

    async def pending_count(self) -> int:
        return int(await self._db().fetchval("SELECT count(*) FROM m365_person_pending"))

    async def purge_pending(self, now: float) -> int:
        done = await self._db().execute(
            "DELETE FROM m365_person_pending WHERE expires_at <= $1", now
        )
        return int(done.rsplit(" ", 1)[-1])

    async def delete_unconfirmed(self, account_id: str) -> bool:
        async with self.atomic():
            # The state is checked by the statement that deletes the grant: a person who
            # confirms meanwhile makes it match nothing.
            done = await self._db().execute(
                "DELETE FROM m365_person_grants"
                " WHERE account_id = $1 AND state = 'pending-confirm'",
                account_id,
            )
            if done != "DELETE 1":
                return False
            await self.delete_account(account_id)
            return True

    async def take_exchange(self, person: str, now: float, window: float, limit: int) -> bool:
        """Count one exchange of the person unless `limit` happened within `window` seconds.

        The count of one person is serialised with an advisory lock, so replicas share it.
        """
        async with self.atomic():
            await self._db().execute(
                "SELECT pg_advisory_xact_lock($1::int, hashtext($2))", EXCHANGE_LOCK, person
            )
            await self._db().execute(
                "DELETE FROM m365_person_exchanges WHERE person = $1 AND at <= $2",
                person,
                now - window,
            )
            seen = await self._db().fetchval(
                "SELECT count(*) FROM m365_person_exchanges WHERE person = $1", person
            )
            if seen >= limit:
                return False
            await self._db().execute(
                "INSERT INTO m365_person_exchanges (person, at) VALUES ($1, $2)", person, now
            )
            return True

    async def purge_exchanges(self, before: float) -> int:
        done = await self._db().execute("DELETE FROM m365_person_exchanges WHERE at <= $1", before)
        return int(done.rsplit(" ", 1)[-1])

    async def grant(self, account_id: str) -> Grant | None:
        r = await self._db().fetchrow(
            "SELECT * FROM m365_person_grants WHERE account_id = $1", account_id
        )
        return None if r is None else _grant(r)

    async def grants(self) -> list[Grant]:
        rows = await self._db().fetch("SELECT * FROM m365_person_grants ORDER BY connected_at")
        return [_grant(r) for r in rows]

    async def grant_of(self, person: str, application: str) -> Grant | None:
        r = await self._db().fetchrow(
            "SELECT * FROM m365_person_grants WHERE person = $1 AND application = $2",
            person,
            application,
        )
        return None if r is None else _grant(r)

    async def grant_by_identity(self, tid: str, oid: str) -> Grant | None:
        r = await self._db().fetchrow(
            "SELECT * FROM m365_person_grants WHERE tid = $1 AND oid = $2", tid, oid
        )
        return None if r is None else _grant(r)

    async def _unlocked(self) -> None:
        """Read the lock under a shared advisory lock: the operator's lock waits for this step,
        and a step that starts after it sees the lock. (A row lock would need the right to
        update the row, which only the owner's login has.)"""
        await self._db().execute("SELECT pg_advisory_xact_lock_shared($1)", PERSON_LOCK)
        locked = await self._db().fetchval("SELECT locked FROM m365_person_lock WHERE id")
        if locked:
            raise RegistryError("CONNECT-STATE", "connections of persons are locked")

    async def create_grant(self, account: Account, envelope: Envelope, g: Grant) -> None:
        async with self.atomic():
            await self._unlocked()
            await self.put_account(account, envelope)
            try:
                async with self._db().transaction():
                    await self._db().execute(
                        "INSERT INTO m365_person_grants (account_id, application, person, tid, oid,"
                        " classes, state, confirmed, display, mode, generation, connected_at,"
                        " last_ok_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
                        g.account_id,
                        g.application,
                        g.person,
                        g.tid,
                        g.oid,
                        list(g.classes),
                        g.state,
                        g.confirmed,
                        g.display,
                        g.mode,
                        g.generation,
                        g.connected_at,
                        g.last_ok_at,
                    )
            except asyncpg.UniqueViolationError:
                raise RegistryError("CONNECT-FORBIDDEN", "identity") from None

    async def renew_grant(self, g: Grant, envelope: Envelope) -> bool:
        async with self.atomic():
            await self._unlocked()
            done = await self._db().execute(
                "UPDATE m365_person_grants SET classes = $2, state = $3, confirmed = $4,"
                " display = $5, generation = generation + 1, lease_id = NULL, lease_until = NULL,"
                " connected_at = $6, last_ok_at = $6 WHERE account_id = $1",
                g.account_id,
                list(g.classes),
                g.state,
                g.confirmed,
                g.display,
                g.connected_at,
            )
            if done != "UPDATE 1":
                return False
            await self.put_envelope(envelope)
            return True

    async def lease_grant(
        self, account_id: str, lease_id: str, now: float, lease_s: float
    ) -> tuple[Grant, Envelope] | None:
        async with self.atomic():
            r = await self._db().fetchrow(
                "UPDATE m365_person_grants SET lease_id = $2, lease_until = $3 + $4"
                " WHERE account_id = $1 AND state = 'active'"
                " AND (lease_id IS NULL OR lease_until <= $3) RETURNING *",
                account_id,
                lease_id,
                now,
                lease_s,
            )
            envelope = None if r is None else await self.envelope(account_id)
            if r is None or envelope is None:
                return None
            return _grant(r), envelope

    async def store_rotated(
        self, account_id: str, lease_id: str, generation: int, envelope: Envelope, now: float
    ) -> bool:
        async with self.atomic():
            done = await self._db().execute(
                "UPDATE m365_person_grants SET generation = generation + 1, lease_id = NULL,"
                " lease_until = NULL, last_ok_at = $4 WHERE account_id = $1 AND state = 'active'"
                " AND lease_id = $2 AND generation = $3",
                account_id,
                lease_id,
                generation,
                now,
            )
            if done != "UPDATE 1":
                return False
            written = await self._db().execute(
                "UPDATE credentials SET kid = $2, wrapped = $3, nonce = $4, ciphertext = $5,"
                " alg = $6 WHERE account_id = $1",
                account_id,
                envelope.kid,
                envelope.wrapped,
                envelope.nonce,
                envelope.ciphertext,
                envelope.alg,
            )
            if written != "UPDATE 1":
                raise RegistryError("CONNECT-STATE", "connection without a token")
            return True

    async def touch_grant(
        self, account_id: str, lease_id: str, generation: int, now: float
    ) -> bool:
        done = await self._db().execute(
            "UPDATE m365_person_grants SET lease_id = NULL, lease_until = NULL, last_ok_at = $4"
            " WHERE account_id = $1 AND state = 'active' AND lease_id = $2 AND generation = $3",
            account_id,
            lease_id,
            generation,
            now,
        )
        return bool(done == "UPDATE 1")

    async def release_lease(self, account_id: str, lease_id: str) -> None:
        await self._db().execute(
            "UPDATE m365_person_grants SET lease_id = NULL, lease_until = NULL"
            " WHERE account_id = $1 AND lease_id = $2",
            account_id,
            lease_id,
        )

    async def end_grant(
        self, account_id: str, generation: int, lease_id: str | None, state: str
    ) -> bool:
        if state not in END_STATES:
            raise ValueError("end state")  # noqa: TRY003 - a programming error
        async with self.atomic():
            done = await self._db().execute(
                "UPDATE m365_person_grants SET state = $4, lease_id = NULL, lease_until = NULL"
                " WHERE account_id = $1 AND state = 'active' AND generation = $2"
                " AND ($3::text IS NULL OR lease_id = $3)",
                account_id,
                generation,
                lease_id,
                state,
            )
            if done != "UPDATE 1":
                return False
            await self._db().execute("DELETE FROM credentials WHERE account_id = $1", account_id)
            return True

    async def swap_envelope(self, old: Envelope, new: Envelope) -> bool:
        done = await self._db().execute(
            "UPDATE credentials SET kid = $3, wrapped = $4, nonce = $5, ciphertext = $6, alg = $7"
            " WHERE account_id = $1 AND ciphertext = $2",
            old.account_id,
            old.ciphertext,
            new.kid,
            new.wrapped,
            new.nonce,
            new.ciphertext,
            new.alg,
        )
        return bool(done == "UPDATE 1")

    async def confirm_grant(self, account_id: str) -> bool:
        done = await self._db().execute(
            "UPDATE m365_person_grants SET state = 'active', confirmed = true, display = ''"
            " WHERE account_id = $1 AND state = 'pending-confirm'",
            account_id,
        )
        return bool(done == "UPDATE 1")

    async def lock_persons(self, now: float, operator: str, reason: str) -> tuple[int, int]:
        async with self.atomic():
            # The exclusive lock first: it waits for a connection being made and holds off the
            # next one until this step has committed.
            await self._db().execute("SELECT pg_advisory_xact_lock($1)", PERSON_LOCK)
            await self.set_person_lock(True, operator, reason, now)
            rows = await self._db().fetch(
                "UPDATE m365_person_grants SET state = 'locked', lease_id = NULL,"
                " lease_until = NULL WHERE state <> 'locked' RETURNING account_id"
            )
            await self._db().execute(
                "DELETE FROM credentials WHERE account_id IN"
                " (SELECT account_id FROM m365_person_grants)"
            )
            done = await self._db().execute("DELETE FROM m365_person_pending")
            return len(rows), int(done.rsplit(" ", 1)[-1])

    async def take_nonce(self, digest: str, now: float, keep: float) -> bool:
        # One statement: a new digest is stored, one that is older than `keep` is taken over,
        # one that is younger changes nothing and returns no row.
        taken = await self._db().fetchval(
            "INSERT INTO hand_over_nonces (digest, at) VALUES ($1, $2)"
            " ON CONFLICT (digest) DO UPDATE SET at = excluded.at"
            " WHERE hand_over_nonces.at <= $2 - $3 RETURNING 1",
            digest,
            now,
            keep,
        )
        return taken is not None

    async def purge_nonces(self, before: float) -> int:
        done = await self._db().execute("DELETE FROM hand_over_nonces WHERE at <= $1", before)
        return int(done.rsplit(" ", 1)[-1])

    async def last_removal(self, service: str) -> int:
        found = await self._db().fetchval(
            "SELECT max(seq) FROM journal"
            " WHERE kind = 'service-removed' AND facts->>'service' = $1",
            service,
        )
        return int(found or 0)

    async def admit_connection(self, service: str, since: int) -> None:
        async with self.atomic():
            # The shared lock first: `remove-service` holds the exclusive one until its entry is
            # committed, so what is read next includes every removal that went before.
            await self._unlocked()
            if await self.last_removal(service) > since:
                raise RegistryError("CONNECT-STATE", f"the service {service} was removed")

    async def exclude_connections(self) -> None:
        async with self.atomic():
            await self._db().execute("SELECT pg_advisory_xact_lock($1)", PERSON_LOCK)

    async def person_locked(self) -> bool:
        return bool(await self._db().fetchval("SELECT locked FROM m365_person_lock WHERE id"))

    async def set_person_lock(self, locked: bool, operator: str, reason: str, now: float) -> None:
        await self._db().execute(
            "UPDATE m365_person_lock SET locked = $1, at = $4, operator = $2, reason = $3 WHERE id",
            locked,
            operator,
            reason,
            now,
        )

    async def append(
        self, kind: str, actor: str, facts: dict[str, Any], signer: Signer
    ) -> JournalEntry:
        async with self.atomic():
            db = self._db()
            await db.execute("SELECT pg_advisory_xact_lock($1)", JOURNAL_LOCK)
            r = await db.fetchrow("SELECT * FROM journal ORDER BY seq DESC LIMIT 1")
            e = chained(None if r is None else _entry(r), kind, actor, facts, at=now())
            e = replace(e, mac=await signer.mac(e.digest))
            await db.execute(
                "INSERT INTO journal (seq, kind, actor, facts, prev, digest, at, at_text, mac, v)"
                " VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7::text::timestamptz,$7,$8,$9)",
                e.seq,
                e.kind,
                e.actor,
                json.dumps(e.facts),
                e.prev,
                e.digest,
                e.at,
                e.mac,
                e.v,
            )
            return e

    async def uses_of(self, person: str, limit: int) -> list[JournalEntry]:
        rows = await self._db().fetch(
            "SELECT * FROM journal WHERE kind = 'account.used' AND facts->>'person' = $1"
            " ORDER BY seq DESC LIMIT $2",
            person,
            limit,
        )
        return [_entry(r) for r in rows]

    async def put_mandate(self, account_id: str, service: str, expires: float | None) -> None:
        await self._db().execute(
            "INSERT INTO mandates (account_id, service, expires_at)"
            " VALUES ($1, $2, to_timestamp($3))"
            " ON CONFLICT (account_id, service)"
            " DO UPDATE SET expires_at = excluded.expires_at, ended_at = NULL",
            account_id,
            service,
            expires,
        )

    async def end_mandate(self, account_id: str, service: str, at: float) -> None:
        await self._db().execute(
            "UPDATE mandates SET expires_at = to_timestamp($3), ended_at = to_timestamp($3)"
            " WHERE account_id = $1 AND service = $2 AND ended_at IS NULL",
            account_id,
            service,
            at,
        )

    async def drop_mandates(self, account_id: str, keep: Iterable[str]) -> None:
        await self._db().execute(
            "DELETE FROM mandates WHERE account_id = $1 AND NOT service = ANY($2::text[])",
            account_id,
            list(keep),
        )

    async def mandate(self, account_id: str, service: str) -> tuple[bool, float | None]:
        r = await self._db().fetchrow(
            # An ended mandate does not run, whatever its expiry says.
            "SELECT extract(epoch FROM expires_at)::float8 AS e FROM mandates"
            " WHERE account_id = $1 AND service = $2 AND ended_at IS NULL",
            account_id,
            service,
        )
        return (False, None) if r is None else (True, r["e"])

    async def mandates(self, account_ids: Iterable[str]) -> list[tuple[str, str, float | None]]:
        rows = await self._db().fetch(
            "SELECT account_id, service,"
            " extract(epoch FROM coalesce(ended_at, expires_at))::float8 AS e"
            " FROM mandates WHERE account_id = ANY($1::text[]) ORDER BY account_id, service",
            list(account_ids),
        )
        return [(r["account_id"], r["service"], r["e"]) for r in rows]

    async def renew_mandates(self, account_ids: Iterable[str], until: float) -> None:
        # Only rows that end sooner: a person's every request does not rewrite them.
        await self._db().execute(
            "UPDATE mandates SET expires_at = to_timestamp($2)"
            " WHERE account_id = ANY($1::text[]) AND ended_at IS NULL"
            " AND expires_at < to_timestamp($2) - interval '1 day'",
            list(account_ids),
            until,
        )

    async def holds(self) -> set[str]:
        return {r["service"] for r in await self._db().fetch("SELECT service FROM service_holds")}

    async def put_hold(self, service: str, reason: str) -> bool:
        made = await self._db().fetchval(
            "INSERT INTO service_holds (service, reason) VALUES ($1, $2)"
            " ON CONFLICT (service) DO NOTHING RETURNING true",
            service,
            reason,
        )
        return bool(made)

    async def drop_hold(self, service: str) -> None:
        await self._db().execute("DELETE FROM service_holds WHERE service = $1", service)

    async def journal(self) -> list[JournalEntry]:
        return [_entry(r) for r in await self._db().fetch("SELECT * FROM journal ORDER BY seq")]

    async def journal_after(self, seq: int, limit: int) -> list[JournalEntry]:
        rows = await self._db().fetch(
            "SELECT * FROM journal WHERE seq > $1 ORDER BY seq LIMIT $2", seq, limit
        )
        return [_entry(r) for r in rows]

    @asynccontextmanager
    async def export_lock(self) -> AsyncIterator[bool]:
        """True while this process may export; one exporter across all replicas.

        A session lock on a connection of its own: it ends with the
        connection, so an exporter that dies never blocks the next one.
        """
        async with self.pool.acquire() as con:
            got = bool(await con.fetchval("SELECT pg_try_advisory_lock($1)", EXPORT_LOCK))
            try:
                yield got
            finally:
                if got:
                    await con.execute("SELECT pg_advisory_unlock($1)", EXPORT_LOCK)

    async def export_cursor(self, target: str) -> tuple[int, str]:
        r = await self._db().fetchrow(
            "SELECT seq, digest FROM journal_exports WHERE target = $1", target
        )
        return (0, GENESIS) if r is None else (r["seq"], r["digest"])

    async def advance_export(
        self, target: str, old_seq: int, seq: int, digest: str, name: str
    ) -> None:
        if seq <= old_seq:
            raise RegistryError("CONNECT-JOURNAL", "the export position only moves forward")
        # Conditional on the old position, so two exporters cannot both move it.
        if old_seq == 0:
            moved = await self._db().fetchval(
                "INSERT INTO journal_exports (target, seq, digest, name) VALUES ($1,$2,$3,$4)"
                " ON CONFLICT (target) DO NOTHING RETURNING seq",
                target,
                seq,
                digest,
                name,
            )
        else:
            moved = await self._db().fetchval(
                "UPDATE journal_exports SET seq = $3, digest = $4, name = $5, at = now()"
                " WHERE target = $1 AND seq = $2 RETURNING seq",
                target,
                old_seq,
                seq,
                digest,
                name,
            )
        if moved is None:
            raise RegistryError("CONNECT-JOURNAL", "the export position moved meanwhile")


def _entry(r: Any) -> JournalEntry:
    return JournalEntry(
        r["seq"],
        r["kind"],
        r["actor"],
        json.loads(r["facts"]),
        r["prev"],
        r["digest"],
        at=r["at_text"],
        mac=r["mac"],
        v=r["v"],
    )
