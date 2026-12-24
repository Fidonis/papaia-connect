"""The registry in PostgreSQL (migrations under `migrations/`).

Every change and its journal entry commit in one transaction; journal appends
are serialised with a transaction-scoped advisory lock, so several replicas
keep one gap-free chain. Sessions carry statement, lock and idle timeouts so a
stuck lock fails a request instead of stalling the service.
"""

from __future__ import annotations

import hashlib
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
from papaia_connect.store import Attempts, now

MIGRATIONS = "papaia_connect.migrations"
# Keys of the advisory locks (arbitrary, fixed constants of this service).
MIGRATE_LOCK = 0x7061_7061_6961_0001
JOURNAL_LOCK = 0x7061_7061_6961_0002
EXPORT_LOCK = 0x7061_7061_6961_0003
QUOTA_LOCK = 0x7061_7061_6961_0004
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
    ) -> Attempts:
        async with self.atomic():
            db = self._db()
            await db.execute("SELECT pg_advisory_xact_lock($1)", QUOTA_LOCK)
            if await db.fetchval("SELECT 1 FROM service_holds WHERE service = $1", service):
                return Attempts(held=True)
            await db.execute(
                "DELETE FROM m365_signatures WHERE at < now() - make_interval(secs => $1)",
                float(2 * ceiling_s),
            )
            r = await db.fetchrow(
                "SELECT"
                " count(*) FILTER (WHERE application = $1"
                "   AND at > now() - make_interval(secs => $3)),"
                " count(*) FILTER (WHERE service_account = $2"
                "   AND at > now() - make_interval(secs => $3))"
                " FROM m365_signatures WHERE at > now() - make_interval(secs => $3)",
                application,
                caller,
                float(rate_s),
            )
            if int(r[0]) + 1 > rate_application or int(r[1]) + 1 > rate_caller:
                return Attempts(int(r[0]) + 1, int(r[1]) + 1, limited=True)
            await db.execute(
                "INSERT INTO m365_signatures (application, service_account) VALUES ($1, $2)",
                application,
                caller,
            )
            r = await db.fetchrow(
                "SELECT"
                " count(*) FILTER (WHERE application = $1"
                "   AND at > now() - make_interval(secs => $3)),"
                " count(*) FILTER (WHERE service_account = $2"
                "   AND at > now() - make_interval(secs => $3)),"
                " count(*) FILTER (WHERE application = $1),"
                " count(*) FILTER (WHERE service_account = $2)"
                " FROM m365_signatures WHERE at > now() - make_interval(secs => $4)",
                application,
                caller,
                float(rate_s),
                float(ceiling_s),
            )
            return Attempts(int(r[0]), int(r[1]), int(r[2]), int(r[3]))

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
