"""Journal export against a live database (`make test-live`).

Each run uses a database of its own, dropped afterwards: the shared test
database holds entries marked with keys of earlier runs.
"""

from __future__ import annotations

import asyncio
import os
import stat
import uuid
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest

from papaia_connections.db import DbStore, migrate
from papaia_connections.journal import FileSigner
from papaia_connections.main import export_command, verify_export_command
from papaia_connections.model import RegistryError

pytestmark = pytest.mark.live

# The database of the run (as in test_db_live); each test makes its own next to it.
TEST_DB = os.environ.get(
    "CONNECTIONS_TEST_DB_URL",
    "postgresql://connections:dev-only-db@127.0.0.1:56732/connections_test",
)
SERVER = urlunsplit(urlsplit(TEST_DB)._replace(path=""))


@pytest.fixture
def dsn() -> Iterator[str]:
    name = f"connections_worm_{uuid.uuid4().hex[:8]}"

    async def admin(sql: str) -> None:
        con = await asyncpg.connect(TEST_DB)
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


def _setup(dsn: str, tmp_path: Path) -> dict[str, str]:
    (tmp_path / "keys").mkdir(mode=0o700, exist_ok=True)
    asyncio.run(migrate(dsn))
    return {
        "CONNECTIONS_DB_URL": dsn,
        "CONNECTIONS_KEY_DIR": str(tmp_path / "keys"),
        "CONNECTIONS_WORM_DIR": str(tmp_path / "worm"),
    }


async def _append(dsn: str, keys: Path, n: int) -> None:
    store = await DbStore.connect(dsn, max_size=2)
    signer = FileSigner.open_or_create(keys)
    for i in range(n):
        await store.append("account.used", "svc", {"i": i, "person": "anna"}, signer)
    await store.pool.close()


def test_only_one_instance_exports_at_a_time(
    dsn: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from papaia_connections.db import EXPORT_LOCK  # noqa: PLC0415

    env = _setup(dsn, tmp_path)
    asyncio.run(_append(dsn, tmp_path / "keys", 2))

    async def while_held() -> int:
        other = await asyncpg.connect(dsn)
        try:
            assert await other.fetchval("SELECT pg_try_advisory_lock($1)", EXPORT_LOCK)
            return await export_command(env)
        finally:
            await other.close()

    assert asyncio.run(while_held()) == 0
    assert "another export runs, skipped" in capsys.readouterr().out
    assert not (tmp_path / "worm").exists() or not any((tmp_path / "worm").iterdir())
    assert asyncio.run(export_command(env)) == 0  # the lock went with the connection
    assert len(list((tmp_path / "worm").iterdir())) == 1


def test_the_export_runs_every_interval_until_stopped(dsn: str, tmp_path: Path) -> None:
    env = _setup(dsn, tmp_path)
    worm = tmp_path / "worm"

    def exported() -> list[tuple[int, int]]:
        # journal-<first>-<last>-...: the sequences each batch holds
        if not worm.exists():
            return []
        return sorted((int(f.name[8:20]), int(f.name[21:33])) for f in worm.iterdir())

    async def wait_for_sequence(last: int) -> None:
        for _ in range(50):
            await asyncio.sleep(0.1)
            if exported() and exported()[-1][1] == last:
                return

    async def go() -> int:
        # the first batch is in the journal before the exporter starts, so
        # its first run cannot fall between two appends of that batch
        await _append(dsn, tmp_path / "keys", 2)
        stop = asyncio.Event()
        task = asyncio.create_task(export_command(env, every=0.2, stop=stop))
        await wait_for_sequence(2)
        # a later batch may be exported in more than one run
        await _append(dsn, tmp_path / "keys", 3)
        await wait_for_sequence(5)
        stop.set()
        return await asyncio.wait_for(task, 5)

    assert asyncio.run(go()) == 0
    batches = exported()
    assert len(batches) >= 2  # noqa: PLR2004 - one run per interval, not one at the end
    # every sequence from 1 to 5 exactly once, without a gap
    covered = [seq for first, last in batches for seq in range(first, last + 1)]
    assert covered == [1, 2, 3, 4, 5]
    assert batches[0] == (1, 2)


def test_the_export_service_stops_cleanly_on_sigterm(dsn: str, tmp_path: Path) -> None:
    import os  # noqa: PLC0415
    import signal  # noqa: PLC0415
    import subprocess  # noqa: PLC0415
    import sys  # noqa: PLC0415
    import time  # noqa: PLC0415

    env = _setup(dsn, tmp_path)
    asyncio.run(_append(dsn, tmp_path / "keys", 2))
    proc = subprocess.Popen(  # noqa: S603 - the same interpreter and module
        [sys.executable, "-m", "papaia_connections.main", "export-journal", "--every", "1"],
        env={**os.environ, **env},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        deadline = time.monotonic() + 20
        worm = tmp_path / "worm"
        while time.monotonic() < deadline and not (worm.exists() and any(worm.iterdir())):
            time.sleep(0.1)
        assert worm.exists() and any(worm.iterdir()), "no batch within 20 s"
        proc.send_signal(signal.SIGTERM)
        out, _ = proc.communicate(timeout=10)
    finally:
        proc.kill()
    assert proc.returncode == 0, out
    assert "journal export ok target=dir" in out and "journal export stopped" in out
