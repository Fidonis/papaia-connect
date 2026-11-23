"""Journal export against a live S3 server with object lock (SeaweedFS, `make test-s3`)."""

from __future__ import annotations

import asyncio
import hashlib
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from papaia_connections.journal import FileSigner
from papaia_connections.model import RegistryError
from papaia_connections.store import MemoryStore
from papaia_connections.worm import S3Target, decode, export_journal, sign_v4, verify_export

pytestmark = pytest.mark.s3

# Server and credentials of the run, made by `make test-s3`.
ENDPOINT = os.environ.get("CONNECTIONS_TEST_S3_URL", "")
ACCESS = os.environ.get("CONNECTIONS_TEST_S3_ACCESS_KEY", "")
SECRET = os.environ.get("CONNECTIONS_TEST_S3_SECRET_KEY", "")


async def _bucket(http: httpx.AsyncClient, *, lock: bool) -> str:
    if not (ENDPOINT and ACCESS and SECRET):
        pytest.fail("no S3 server of the run; run `make test-s3`")
    name = f"journal-{uuid.uuid4().hex[:8]}"
    headers = {"x-amz-bucket-object-lock-enabled": "true"} if lock else {}
    url = f"{ENDPOINT}/{name}"
    signed = sign_v4(
        "PUT",
        url,
        headers,
        hashlib.sha256(b"").hexdigest(),
        access_key=ACCESS,
        secret_key=SECRET,
        region="us-east-1",
        now=datetime.now(UTC),
    )
    try:
        r = await http.put(url, headers=signed)
    except httpx.HTTPError:
        pytest.fail(f"no S3 server on {ENDPOINT}; run `make test-s3`")
    assert r.status_code == 200, r.text
    return name


def _target(http: httpx.AsyncClient, bucket: str) -> S3Target:
    return S3Target(
        http,
        endpoint=ENDPOINT,
        bucket=bucket,
        region="us-east-1",
        access_key=ACCESS,
        secret_key=SECRET,
        retention_days=1,
    )


def test_export_to_a_locked_bucket_and_read_it_back() -> None:
    async def run() -> None:
        async with httpx.AsyncClient() as http:
            target = _target(http, await _bucket(http, lock=True))
            signer, store = FileSigner.ephemeral(), MemoryStore()
            for i in range(5):
                await store.append("account.used", "svc", {"i": i}, signer)
            names = await export_journal(store, target, signer, batch=3)
            assert len(names) == 2 and await target.names() == sorted(names)
            assert decode(await target.get(names[0])) == (await store.journal())[:3]
            result = await verify_export(target, signer, await store.journal())
            assert result.ok and result.entries == 5 and result.batches == 2
            # the server keeps the batch: no other content under its name ...
            with pytest.raises(RegistryError):
                await target.put(names[0], b"other\n")
            # ... and no deletion of the locked version, not even by the owner
            key = target.prefix + names[0]
            head = await target._send("HEAD", target._url(key))
            version = head.headers["x-amz-version-id"]
            gone = await target._send("DELETE", target._url(key, {"versionId": version}))
            assert gone.status_code == 403
            assert decode(await target.get(names[0])) == (await store.journal())[:3]

    asyncio.run(run())


def test_a_bucket_without_object_lock_is_refused() -> None:
    async def run() -> None:
        async with httpx.AsyncClient() as http:
            target = _target(http, await _bucket(http, lock=False))
            signer, store = FileSigner.ephemeral(), MemoryStore()
            await store.append("x", "a", {}, signer)
            with pytest.raises(RegistryError) as exc:
                await export_journal(store, target, signer)
            assert "object lock" in str(exc.value)
            assert await target.names() == []

    asyncio.run(run())


def test_the_scheduled_export_writes_to_a_locked_bucket(tmp_path: Path) -> None:
    from papaia_connections.worm import export_loop  # noqa: PLC0415

    async def run() -> None:
        async with httpx.AsyncClient() as http:
            bucket = await _bucket(http, lock=True)
            target = _target(http, bucket)
            signer = FileSigner.open_or_create(tmp_path)
            store = MemoryStore()
            stop = asyncio.Event()
            written: list[str] = []

            async def once() -> bool:
                written.extend(await export_journal(store, target, signer))
                return True

            task = asyncio.create_task(export_loop(once, every=0.2, stop=stop))
            for i in range(3):
                await store.append("x", "svc", {"i": i}, signer)
                await asyncio.sleep(0.5)
            stop.set()
            stats = await asyncio.wait_for(task, 10)
            assert stats.failures == 0 and len(written) >= 2  # noqa: PLR2004
            check = await verify_export(target, signer, await store.journal())
            assert check.ok and check.entries == 3, check  # noqa: PLR2004

    asyncio.run(run())
