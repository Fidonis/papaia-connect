"""Journal export against the development database (deploy/dev/compose.yaml).

Each run uses a database of its own, dropped afterwards: the shared test
database holds entries marked with keys of earlier runs.
"""

from __future__ import annotations

import asyncio
import stat
import uuid
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import pytest

from papaia_connections.db import DbStore, migrate
from papaia_connections.journal import FileSigner
from papaia_connections.main import export_command, verify_export_command
from papaia_connections.model import RegistryError

pytestmark = pytest.mark.live

SERVER = "postgresql://connections:dev-only-db@127.0.0.1:56732"


@pytest.fixture
def dsn() -> Iterator[str]:
    name = f"connections_worm_{uuid.uuid4().hex[:8]}"

    async def admin(sql: str) -> None:
        con = await asyncpg.connect(f"{SERVER}/connections_test")
        try:
            await con.execute(sql)
        finally:
            await con.close()

    asyncio.run(admin(f"CREATE DATABASE {name}"))
    try:
        yield f"{SERVER}/{name}"
    finally:
        asyncio.run(admin(f"DROP DATABASE {name} WITH (FORCE)"))


def test_export_and_verify_through_the_commands(
    dsn: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    worm = tmp_path / "worm"
    env = {
        "CONNECTIONS_DB_URL": dsn,
        "CONNECTIONS_KEY_DIR": str(tmp_path / "keys"),
        "CONNECTIONS_WORM_DIR": str(worm),
    }
    (tmp_path / "keys").mkdir(mode=0o700)

    async def append(n: int) -> None:
        store = await DbStore.connect(dsn, max_size=2)
        signer = FileSigner.open_or_create(tmp_path / "keys")
        for i in range(n):
            await store.append("account.used", "svc", {"i": i, "person": "anna"}, signer)
        await store.pool.close()

    asyncio.run(migrate(dsn))
    asyncio.run(append(3))
    assert asyncio.run(export_command(env)) == 0
    asyncio.run(append(2))
    assert asyncio.run(export_command(env)) == 0
    assert asyncio.run(export_command(env)) == 0  # nothing new
    out = capsys.readouterr().out
    assert "dir: 1 batches written, copied up to entry 3" in out
    assert "dir: 1 batches written, copied up to entry 5" in out
    assert "dir: 0 batches written, copied up to entry 5" in out
    files = sorted(worm.iterdir())
    assert [f.name[:34] for f in files] == [
        "journal-000000000001-000000000003-",
        "journal-000000000004-000000000005-",
    ]
    assert all(stat.S_IMODE(f.stat().st_mode) == 0o444 for f in files)
    assert asyncio.run(verify_export_command(env)) == 0
    assert "dir: export ok, 5 entries in 2 batches" in capsys.readouterr().out
    # a batch gone from the storage is found
    files[0].chmod(0o644)
    files[0].unlink()
    assert asyncio.run(verify_export_command(env)) == 1
    assert "dir: export broken at entry 1: missing from the export" in capsys.readouterr().out


def test_the_database_keeps_the_cursor_moving_forward_only(dsn: str) -> None:
    async def run() -> None:
        await migrate(dsn)
        store = await DbStore.connect(dsn, max_size=2)
        try:
            assert await store.export_cursor("dir") == (0, "0" * 64)
            await store.advance_export("dir", 0, 5, "d5", "n5")
            with pytest.raises(RegistryError):  # another exporter moved it meanwhile
                await store.advance_export("dir", 0, 7, "d7", "n7")
            await store.advance_export("dir", 5, 9, "d9", "n9")
            assert await store.export_cursor("dir") == (9, "d9")
            # also a direct write cannot move it back or remove it
            for sql in (
                "UPDATE journal_exports SET seq = 3",
                "DELETE FROM journal_exports",
                "TRUNCATE journal_exports",
            ):
                with pytest.raises(asyncpg.RaiseError):
                    await store.pool.execute(sql)
            assert await store.export_cursor("dir") == (9, "d9")
            granted = await store.pool.fetchval(
                "SELECT string_agg(privilege_type, ',' ORDER BY privilege_type)"
                " FROM information_schema.role_table_grants"
                " WHERE table_name = 'journal_exports' AND grantee = 'connections_app'"
            )
            assert granted == "INSERT,SELECT,UPDATE"
        finally:
            await store.pool.close()

    asyncio.run(run())
