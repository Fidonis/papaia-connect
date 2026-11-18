"""The registry in PostgreSQL (migrations under `migrations/`)."""

from __future__ import annotations

import json
from importlib import resources
from typing import Any

import asyncpg

from papaia_connections.model import Account, Envelope, JournalEntry, Target

MIGRATIONS = "papaia_connections.migrations"


async def migrate(dsn: str) -> list[int]:
    """Apply the migrations not yet applied, each in its own transaction."""
    con = await asyncpg.connect(dsn)
    try:
        await con.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version integer PRIMARY KEY)"
        )
        done = {r["version"] for r in await con.fetch("SELECT version FROM schema_migrations")}
        applied = []
        files = sorted(
            (f for f in resources.files(MIGRATIONS).iterdir() if f.name.endswith(".sql")),
            key=lambda f: f.name,
        )
        for f in files:
            version = int(f.name.split("_", 1)[0])
            if version in done:
                continue
            async with con.transaction():
                await con.execute(f.read_text())
                await con.execute("INSERT INTO schema_migrations VALUES ($1)", version)
            applied.append(version)
        return applied
    finally:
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
    )


def _envelope(r: Any) -> Envelope:
    return Envelope(
        r["account_id"],
        r["kid"],
        bytes(r["wrapped_key"]),
        bytes(r["nonce"]),
        bytes(r["ciphertext"]),
    )


class DbStore:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self.pool = pool

    @classmethod
    async def connect(cls, dsn: str) -> DbStore:
        return cls(await asyncpg.create_pool(dsn, min_size=1, max_size=5))

    async def put_target(self, t: Target) -> None:
        await self.pool.execute(
            "INSERT INTO targets (id, protocol, host, port, max_class, groups, tls, state,"
            " proposed_by, approved_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)"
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
        )

    async def target(self, target_id: str) -> Target | None:
        r = await self.pool.fetchrow("SELECT * FROM targets WHERE id = $1", target_id)
        return None if r is None else _target(r)

    async def targets(self) -> list[Target]:
        return [_target(r) for r in await self.pool.fetch("SELECT * FROM targets ORDER BY host")]

    async def put_account(self, a: Account, envelope: Envelope | None) -> None:
        async with self.pool.acquire() as con, con.transaction():
            await con.execute(
                "INSERT INTO accounts (id, target_id, owner, label, username, services,"
                " created_by, path) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)"
                " ON CONFLICT (id) DO UPDATE SET services = excluded.services,"
                " label = excluded.label",
                a.id,
                a.target_id,
                a.owner,
                a.label,
                a.username,
                list(a.services),
                a.created_by,
                a.path,
            )
            if envelope is not None:
                await self._put_envelope(con, envelope)

    async def account(self, account_id: str) -> Account | None:
        r = await self.pool.fetchrow("SELECT * FROM accounts WHERE id = $1", account_id)
        return None if r is None else _account(r)

    async def accounts(self) -> list[Account]:
        return [_account(r) for r in await self.pool.fetch("SELECT * FROM accounts ORDER BY label")]

    async def delete_account(self, account_id: str) -> None:
        await self.pool.execute("DELETE FROM accounts WHERE id = $1", account_id)

    async def envelope(self, account_id: str) -> Envelope | None:
        r = await self.pool.fetchrow("SELECT * FROM envelopes WHERE account_id = $1", account_id)
        return None if r is None else _envelope(r)

    async def envelopes(self) -> list[Envelope]:
        return [_envelope(r) for r in await self.pool.fetch("SELECT * FROM envelopes")]

    async def put_envelope(self, envelope: Envelope) -> None:
        async with self.pool.acquire() as con:
            await self._put_envelope(con, envelope)

    @staticmethod
    async def _put_envelope(con: Any, e: Envelope) -> None:
        await con.execute(
            "INSERT INTO envelopes (account_id, kid, wrapped_key, nonce, ciphertext)"
            " VALUES ($1,$2,$3,$4,$5) ON CONFLICT (account_id) DO UPDATE SET kid = excluded.kid,"
            " wrapped_key = excluded.wrapped_key, nonce = excluded.nonce,"
            " ciphertext = excluded.ciphertext",
            e.account_id,
            e.kid,
            e.wrapped_key,
            e.nonce,
            e.ciphertext,
        )

    async def append(self, e: JournalEntry) -> None:
        await self.pool.execute(
            "INSERT INTO journal (seq, kind, actor, facts, prev, digest)"
            " VALUES ($1,$2,$3,$4::jsonb,$5,$6)",
            e.seq,
            e.kind,
            e.actor,
            json.dumps(e.facts),
            e.prev,
            e.digest,
        )

    async def journal(self) -> list[JournalEntry]:
        rows = await self.pool.fetch("SELECT * FROM journal ORDER BY seq")
        return [
            JournalEntry(
                r["seq"], r["kind"], r["actor"], json.loads(r["facts"]), r["prev"], r["digest"]
            )
            for r in rows
        ]
