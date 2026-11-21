"""Copies of the journal on write-once storage: directory target for real, S3 via a stand-in."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import stat
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest

from papaia_connections.journal import FileSigner
from papaia_connections.model import RegistryError
from papaia_connections.store import MemoryStore
from papaia_connections.worm import (
    DirTarget,
    S3Target,
    batch_name,
    decode,
    export_journal,
    sign_v4,
    verify_export,
)


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def journal(n: int, signer: FileSigner, store: MemoryStore | None = None) -> MemoryStore:
    store = store or MemoryStore()
    for i in range(n):
        run(store.append("account.used", "svc", {"i": i, "person": "anna"}, signer))
    return store


# --- directory target -------------------------------------------------------


def test_export_writes_read_only_batches_named_by_range_and_digest(tmp_path: Path) -> None:
    signer = FileSigner.ephemeral()
    store = journal(5, signer)
    target = DirTarget(tmp_path / "worm")
    names = run(export_journal(store, target, signer))
    entries = run(store.journal())
    assert names == [f"journal-000000000001-000000000005-{entries[-1].digest}.ndjson"]
    path = tmp_path / "worm" / names[0]
    assert stat.S_IMODE(path.stat().st_mode) == 0o444
    assert decode(path.read_bytes()) == entries
    assert run(store.export_cursor("dir")) == (5, entries[-1].digest)
    # nothing new, nothing written
    assert run(export_journal(store, target, signer)) == []
    journal(2, signer, store)
    more = run(export_journal(store, target, signer))
    assert len(more) == 1 and more[0].startswith("journal-000000000006-000000000007-")
    assert sorted(p.name for p in (tmp_path / "worm").iterdir()) == sorted(names + more)


def test_export_splits_into_batches(tmp_path: Path) -> None:
    signer = FileSigner.ephemeral()
    store = journal(7, signer)
    names = run(export_journal(store, DirTarget(tmp_path), signer, batch=3))
    assert [n.split("-")[1:3] for n in names] == [
        ["000000000001", "000000000003"],
        ["000000000004", "000000000006"],
        ["000000000007", "000000000007"],
    ]


def test_an_existing_batch_is_never_overwritten(tmp_path: Path) -> None:
    target = DirTarget(tmp_path)
    assert run(target.put("journal-x.ndjson", b"one\n")) is True
    assert run(target.put("journal-x.ndjson", b"one\n")) is False  # same bytes: already there
    with pytest.raises(RegistryError):
        run(target.put("journal-x.ndjson", b"two\n"))
    assert (tmp_path / "journal-x.ndjson").read_bytes() == b"one\n"
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".")]


def test_an_export_interrupted_before_the_cursor_moved_completes(tmp_path: Path) -> None:
    signer = FileSigner.ephemeral()
    store = journal(3, signer)
    entries = run(store.journal())
    target = DirTarget(tmp_path)
    from papaia_connections.worm import encode  # noqa: PLC0415

    # the batch reached the storage, the position did not move
    run(target.put(batch_name(entries), encode(entries)))
    assert run(export_journal(store, target, signer)) == [batch_name(entries)]
    assert run(store.export_cursor("dir"))[0] == 3


def test_the_cursor_never_moves_backward() -> None:
    store = MemoryStore()
    run(store.advance_export("dir", 0, 5, "d5", "n5"))
    with pytest.raises(RegistryError):
        run(store.advance_export("dir", 5, 3, "d3", "n3"))
    with pytest.raises(RegistryError):  # another exporter moved it meanwhile
        run(store.advance_export("dir", 0, 7, "d7", "n7"))
    assert run(store.export_cursor("dir")) == (5, "d5")


def test_a_broken_journal_is_not_exported(tmp_path: Path) -> None:
    signer = FileSigner.ephemeral()
    store = journal(3, signer)
    store._journal[1] = replace(store._journal[1], facts={"i": 99})
    with pytest.raises(RegistryError) as exc:
        run(export_journal(store, DirTarget(tmp_path), signer))
    assert "entry 2" in str(exc.value)
    assert list(tmp_path.iterdir()) == []
    # a forged mark as well
    store = journal(2, signer)
    store._journal[0] = replace(store._journal[0], mac="0" * 96)
    with pytest.raises(RegistryError):
        run(export_journal(store, DirTarget(tmp_path / "b"), signer))


def test_verify_export_reads_the_batches_back(tmp_path: Path) -> None:
    signer = FileSigner.ephemeral()
    store = journal(7, signer)
    target = DirTarget(tmp_path)
    run(export_journal(store, target, signer, batch=3))
    result = run(verify_export(target, signer, run(store.journal())))
    assert result.ok and result.entries == 7 and result.batches == 3
    # another key does not confirm the marks
    assert not run(verify_export(target, FileSigner.ephemeral(), None)).ok
    # the database rewritten after the export
    rewritten = [replace(e, digest="f" * 64) if e.seq == 4 else e for e in run(store.journal())]
    bad = run(verify_export(target, signer, rewritten))
    assert not bad.ok and bad.at == 4


def test_verify_export_finds_a_missing_batch(tmp_path: Path) -> None:
    signer = FileSigner.ephemeral()
    store = journal(7, signer)
    run(export_journal(store, DirTarget(tmp_path), signer, batch=3))
    middle = sorted(tmp_path.iterdir())[1]
    middle.chmod(0o644)
    middle.unlink()
    result = run(verify_export(DirTarget(tmp_path), signer, None))
    assert not result.ok and result.at == 4


def test_verify_export_finds_a_changed_batch(tmp_path: Path) -> None:
    signer = FileSigner.ephemeral()
    store = journal(3, signer)
    run(export_journal(store, DirTarget(tmp_path), signer))
    (path,) = tmp_path.iterdir()
    lines = path.read_bytes().splitlines()
    first = json.loads(lines[0])
    first["facts"]["i"] = 42
    path.chmod(0o644)
    path.write_bytes(b"\n".join([json.dumps(first).encode(), *lines[1:]]) + b"\n")
    result = run(verify_export(DirTarget(tmp_path), signer, None))
    assert not result.ok  # writable again, and the chain breaks
    path.chmod(0o444)
    result = run(verify_export(DirTarget(tmp_path), signer, None))
    assert not result.ok and result.at == 1


def test_verify_export_refuses_a_batch_whose_name_does_not_match(tmp_path: Path) -> None:
    signer = FileSigner.ephemeral()
    store = journal(2, signer)
    target = DirTarget(tmp_path)
    (name,) = run(export_journal(store, target, signer))
    (tmp_path / name).rename(tmp_path / name.replace("000000000002", "000000000009", 1))
    assert not run(verify_export(target, signer, None)).ok


# --- S3 signature -----------------------------------------------------------

# Published example of Signature Version 4 for S3 (GET object, example keys).
EXAMPLE = {
    "access_key": "AKIAIOSFODNN7EXAMPLE",
    "secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "region": "us-east-1",
}
EMPTY = hashlib.sha256(b"").hexdigest()


def test_signature_v4_matches_the_published_example() -> None:
    headers = sign_v4(
        "GET",
        "https://examplebucket.s3.amazonaws.com/test.txt",
        {"Range": "bytes=0-9"},
        EMPTY,
        now=datetime(2013, 5, 24, tzinfo=UTC),
        **EXAMPLE,
    )
    assert headers["Authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,"
        " SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,"
        " Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    )


def test_signature_v4_of_a_query_matches_the_published_example() -> None:
    headers = sign_v4(
        "GET",
        "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J",
        {},
        EMPTY,
        now=datetime(2013, 5, 24, tzinfo=UTC),
        **EXAMPLE,
    )
    assert headers["Authorization"].endswith(
        "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
    )


# --- S3 target against a stand-in --------------------------------------------


class S3StandIn:
    """Just enough of an S3 bucket with object lock to exercise the client."""

    def __init__(self, *, lock: bool = True, honour_lock: bool = True) -> None:
        self.objects: dict[str, tuple[bytes, str, str]] = {}
        self.lock, self.honour_lock = lock, honour_lock
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:  # noqa: PLR0911
        self.requests.append(request)
        auth = request.headers.get("authorization", "")
        if not re.match(r"AWS4-HMAC-SHA256 Credential=ak/\d{8}/eu-1/s3/aws4_request,", auth):
            return httpx.Response(403)
        expected = sign_v4(
            request.method,
            str(request.url),
            {
                k: v
                for k, v in request.headers.items()
                if k not in {"authorization", "host"}
                and not k.startswith("x-amz-date")
                and k != "x-amz-content-sha256"
                and k
                not in {"accept", "accept-encoding", "connection", "user-agent", "content-length"}
            },
            request.headers["x-amz-content-sha256"],
            access_key="ak",
            secret_key="sk",
            region="eu-1",
            now=datetime.strptime(request.headers["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(
                tzinfo=UTC
            ),
        )
        if expected["Authorization"] != auth:
            return httpx.Response(403)
        url = urlsplit(str(request.url))
        query = parse_qs(url.query, keep_blank_values=True)
        bucket, _, key = unquote(url.path).lstrip("/").partition("/")
        if bucket != "worm":
            return httpx.Response(404)
        if not key and "object-lock" in query:
            if not self.lock:
                return httpx.Response(
                    404, text="<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>"
                )
            return httpx.Response(
                200,
                text="<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>"
                "</ObjectLockConfiguration>",
            )
        if not key and query.get("list-type") == ["2"]:
            prefix = query.get("prefix", [""])[0]
            keys = "".join(
                f"<Contents><Key>{k}</Key></Contents>"
                for k in sorted(self.objects)
                if k.startswith(prefix)
            )
            return httpx.Response(
                200,
                text=f"<ListBucketResult><IsTruncated>false</IsTruncated>{keys}</ListBucketResult>",
            )
        if request.method == "HEAD":
            return httpx.Response(200 if key in self.objects else 404)
        if request.method == "GET" and "retention" in query:
            if key not in self.objects:
                return httpx.Response(404)
            _, mode, until = self.objects[key]
            return httpx.Response(
                200,
                text=f"<Retention><Mode>{mode}</Mode><RetainUntilDate>{until}</RetainUntilDate></Retention>",
            )
        if request.method == "GET":
            return (
                httpx.Response(200, content=self.objects[key][0])
                if key in self.objects
                else httpx.Response(404)
            )
        if request.method == "PUT":
            body = request.content
            if request.headers.get("if-none-match") == "*" and key in self.objects:
                return httpx.Response(412)
            md5 = base64.b64encode(hashlib.md5(body).digest()).decode()  # noqa: S324 - S3 integrity header
            if request.headers.get("content-md5") != md5:
                return httpx.Response(400)
            if hashlib.sha256(body).hexdigest() != request.headers["x-amz-content-sha256"]:
                return httpx.Response(400)
            mode = request.headers.get("x-amz-object-lock-mode", "") if self.honour_lock else ""
            until = request.headers.get("x-amz-object-lock-retain-until-date", "")
            self.objects[key] = (body, mode, until)
            return httpx.Response(200)
        return httpx.Response(405)


def s3_target(standin: S3StandIn, **kw: Any) -> S3Target:
    http = httpx.AsyncClient(transport=httpx.MockTransport(standin.handler))
    return S3Target(
        http,
        endpoint="https://s3.example.test",
        bucket="worm",
        region="eu-1",
        access_key="ak",
        secret_key="sk",
        **kw,
    )


def test_s3_export_puts_locked_objects_and_reads_them_back() -> None:
    """Checked against a stand-in, not on a live system."""
    signer = FileSigner.ephemeral()
    store = journal(4, signer)
    standin = S3StandIn()
    target = s3_target(standin, retention_days=10)
    names = run(export_journal(store, target, signer, batch=3))
    assert sorted(standin.objects) == [f"journal/{n}" for n in names]
    body, mode, until = standin.objects[f"journal/{names[0]}"]
    assert mode == "COMPLIANCE" and decode(body) == run(store.journal())[:3]
    retain = datetime.fromisoformat(until.replace("Z", "+00:00"))
    assert timedelta(days=9) < retain - datetime.now(UTC) <= timedelta(days=10)
    puts = [r for r in standin.requests if r.method == "PUT"]
    assert all(r.headers["if-none-match"] == "*" for r in puts)
    assert run(store.export_cursor("s3"))[0] == 4
    result = run(verify_export(target, signer, run(store.journal())))
    assert result.ok and result.entries == 4 and result.batches == 2


def test_s3_refuses_a_bucket_without_object_lock() -> None:
    signer = FileSigner.ephemeral()
    store = journal(1, signer)
    standin = S3StandIn(lock=False)
    with pytest.raises(RegistryError) as exc:
        run(export_journal(store, s3_target(standin), signer))
    assert "object lock" in str(exc.value) and standin.objects == {}


def test_s3_refuses_storage_that_drops_the_retention() -> None:
    signer = FileSigner.ephemeral()
    store = journal(1, signer)
    with pytest.raises(RegistryError) as exc:
        run(export_journal(store, s3_target(S3StandIn(honour_lock=False)), signer))
    assert "retention" in str(exc.value)
    assert run(store.export_cursor("s3")) == (0, "0" * 64)


def test_s3_never_overwrites_an_object_with_other_content() -> None:
    standin = S3StandIn()
    target = s3_target(standin)
    assert run(target.put("journal-x.ndjson", b"one\n")) is True
    assert run(target.put("journal-x.ndjson", b"one\n")) is False
    with pytest.raises(RegistryError):
        run(target.put("journal-x.ndjson", b"two\n"))
    assert standin.objects["journal/journal-x.ndjson"][0] == b"one\n"


def test_s3_wrong_credentials_fail_closed() -> None:
    standin = S3StandIn()
    target = s3_target(standin)
    target.secret_key = "wrong"  # noqa: S105
    with pytest.raises(RegistryError):
        run(target.ready())


# --- configuration ------------------------------------------------------------


def test_targets_from_the_environment(tmp_path: Path) -> None:
    from papaia_connections.main import worm_targets_from_env  # noqa: PLC0415

    ak, sk = tmp_path / "ak", tmp_path / "sk"
    for f in (ak, sk):
        f.write_text("x\n")
        f.chmod(0o600)
    s3 = {
        "CONNECTIONS_WORM_S3_URL": "https://s3.example.test",
        "CONNECTIONS_WORM_S3_BUCKET": "worm",
        "CONNECTIONS_WORM_S3_ACCESS_KEY_FILE": str(ak),
        "CONNECTIONS_WORM_S3_SECRET_KEY_FILE": str(sk),
    }
    http = httpx.AsyncClient()
    targets = worm_targets_from_env({"CONNECTIONS_WORM_DIR": str(tmp_path / "w"), **s3}, http)
    assert [t.name for t in targets] == ["dir", "s3"]
    (s3t,) = [t for t in targets if isinstance(t, S3Target)]
    assert s3t.retention_days == 3650
    assert worm_targets_from_env({}, http) == []
    with pytest.raises(RegistryError):
        worm_targets_from_env(
            {
                **s3,
                "CONNECTIONS_WORM_S3_URL": "http://s3.example.test",
                "CONNECTIONS_PROFILE": "kritis",
            },
            http,
        )
    with pytest.raises(RegistryError):
        worm_targets_from_env({**s3, "CONNECTIONS_WORM_RETENTION_DAYS": "0"}, http)


def test_the_export_loop_keeps_running_after_a_failure_and_stops_on_request() -> None:
    from papaia_connections.worm import ExportStats, export_loop  # noqa: PLC0415

    async def go() -> ExportStats:
        stop = asyncio.Event()
        results: Iterator[Exception | bool] = iter(
            [RuntimeError("storage down"), False, True, True]
        )
        calls = 0

        async def once() -> bool:
            nonlocal calls
            calls += 1
            r = next(results)
            if isinstance(r, Exception):
                raise r
            if calls == 4:  # noqa: PLR2004
                stop.set()
            return r

        stats = await asyncio.wait_for(export_loop(once, every=0.01, stop=stop), 5)
        assert calls == 4  # noqa: PLR2004
        return stats

    stats = run(go())
    assert (stats.runs, stats.failures, stats.consecutive) == (4, 2, 0)
    assert stats.last_ok is not None


def test_the_export_loop_ends_after_too_many_failures_in_a_row() -> None:
    from papaia_connections.worm import export_loop  # noqa: PLC0415

    async def once() -> bool:
        return False

    stats = run(
        asyncio.wait_for(export_loop(once, every=0.01, stop=asyncio.Event(), max_failures=3), 5)
    )
    assert (stats.runs, stats.consecutive) == (3, 3)


def test_a_stop_during_the_wait_ends_the_loop_at_once() -> None:
    from papaia_connections.worm import export_loop  # noqa: PLC0415

    async def go() -> float:
        stop = asyncio.Event()

        async def once() -> bool:
            return True

        loop = asyncio.get_running_loop()
        start = loop.time()
        task = asyncio.create_task(export_loop(once, every=3600, stop=stop))
        await asyncio.sleep(0.05)
        stop.set()
        await asyncio.wait_for(task, 2)
        return loop.time() - start

    assert run(go()) < 1


def test_the_wait_between_runs_varies_within_the_jitter() -> None:
    from papaia_connections.worm import next_wait  # noqa: PLC0415

    assert next_wait(100, 0.1, lambda: 0.0) == pytest.approx(90)
    assert next_wait(100, 0.1, lambda: 1.0) == pytest.approx(110)
    assert next_wait(100, 0.1, lambda: 0.5) == pytest.approx(100)
