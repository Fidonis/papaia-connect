"""Copies of the journal on write-once storage outside the host.

The journal in the database is append-only and marked, but whoever controls
the host controls the database as well. `export_journal` therefore copies
the entries after the last exported one as a batch (one JSON object per
line) to storage that refuses to change or delete them:

- `S3Target`: an S3-compatible bucket with object lock; every object carries
  the retention mode COMPLIANCE, which nobody can shorten, not even the
  bucket owner. Requests are signed with Signature Version 4.
- `DirTarget`: a directory, for tests and installations without a network;
  files are made read-only and never replaced. Write-once only if the
  directory itself lives on such a medium.

A batch is named after its first and last sequence number and the digest of
its last entry. The position per target lives in the database and only moves
forward. `verify_export` reads every batch back and checks names, chain,
marks and, if given, that the database still holds the same entries.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import logging
import os
import random
import re
import stat
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol
from urllib.parse import parse_qsl, quote, urlencode, urlsplit
from xml.etree import ElementTree

import httpx

from papaia_connections.journal import Signer, verify_journal, verify_structure
from papaia_connections.model import JournalEntry, RegistryError
from papaia_connections.store import Store

BATCH = 1000
NAME = re.compile(r"^journal-(\d{12})-(\d{12})-([0-9a-f]{64})\.ndjson$")
RETENTION_DAYS = 3650
TIMEOUT_S = 10.0
S3_NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"


def _error(detail: str) -> RegistryError:
    return RegistryError("CONNECTIONS-JOURNAL", detail)


def batch_name(entries: Sequence[JournalEntry]) -> str:
    return f"journal-{entries[0].seq:012d}-{entries[-1].seq:012d}-{entries[-1].digest}.ndjson"


def encode(entries: Sequence[JournalEntry]) -> bytes:
    return b"".join(json.dumps(asdict(e), sort_keys=True).encode() + b"\n" for e in entries)


def decode(data: bytes) -> list[JournalEntry]:
    try:
        return [JournalEntry(**json.loads(line)) for line in data.splitlines() if line]
    except (ValueError, TypeError):
        raise _error("a batch is not readable") from None


class WormTarget(Protocol):
    name: str

    async def ready(self) -> None:
        """Raises unless the storage keeps what it is given."""
        ...

    async def put(self, name: str, data: bytes) -> bool:
        """Store a new batch: True; the same bytes already there: False; else raises."""
        ...

    async def names(self) -> list[str]: ...

    async def get(self, name: str) -> bytes: ...


@dataclass
class DirTarget:
    directory: Path
    name: str = "dir"

    async def ready(self) -> None:
        await asyncio.to_thread(self.directory.mkdir, mode=0o700, parents=True, exist_ok=True)

    async def put(self, name: str, data: bytes) -> bool:
        return await asyncio.to_thread(self._put, name, data)

    def _put(self, name: str, data: bytes) -> bool:
        final = self.directory / name
        part = self.directory / f".{name}.{os.getpid()}.part"
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            try:
                # A hard link fails if the name exists: an atomic create-only rename.
                os.link(part, final)
            except FileExistsError:
                if final.read_bytes() != data:
                    raise _error(f"{name} exists with other content") from None
                return False
        finally:
            part.unlink(missing_ok=True)
        dir_fd = os.open(self.directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return True

    async def names(self) -> list[str]:
        return await asyncio.to_thread(
            lambda: sorted(p.name for p in self.directory.glob("journal-*"))
        )

    async def get(self, name: str) -> bytes:
        return await asyncio.to_thread(self._get, name)

    def _get(self, name: str) -> bytes:
        path = self.directory / name
        if path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
            raise _error(f"{name} is writable")
        return path.read_bytes()


def sign_v4(
    method: str,
    url: str,
    headers: Mapping[str, str],
    payload_hash: str,
    *,
    access_key: str,
    secret_key: str,
    region: str,
    now: datetime,
    service: str = "s3",
) -> dict[str, str]:
    """`headers` plus the date, payload hash and authorization of Signature Version 4.

    The path of `url` must already be percent-encoded, as S3 signs it unchanged.
    """
    parts = urlsplit(url)
    amz_date = now.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = {**headers, "x-amz-date": amz_date, "x-amz-content-sha256": payload_hash}
    signed = {k.lower(): " ".join(v.split()) for k, v in out.items()}
    signed["host"] = parts.netloc
    names = sorted(signed)
    query = "&".join(
        f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}"
        for k, v in sorted(parse_qsl(parts.query, keep_blank_values=True))
    )
    canonical = "\n".join(
        [
            method,
            parts.path or "/",
            query,
            "".join(f"{k}:{signed[k]}\n" for k in names),
            ";".join(names),
            payload_hash,
        ]
    )
    scope = f"{amz_date[:8]}/{region}/{service}/aws4_request"
    to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()]
    )
    key = f"AWS4{secret_key}".encode()
    for part in (amz_date[:8], region, service, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    out["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope},"
        f" SignedHeaders={';'.join(names)}, Signature={signature}"
    )
    return out


def _xml(text: str) -> ElementTree.Element:
    # Answers of the configured storage endpoint only, never of third parties.
    try:
        return ElementTree.fromstring(text)  # noqa: S314
    except ElementTree.ParseError:
        raise _error("the storage answered with unreadable XML") from None


def _find(root: ElementTree.Element, tag: str) -> list[ElementTree.Element]:
    """Elements named `tag`, with or without the S3 namespace."""
    return [e for e in root.iter() if e.tag in (tag, f"{S3_NS}{tag}")]


@dataclass
class S3Target:
    http: httpx.AsyncClient
    endpoint: str
    bucket: str
    region: str
    access_key: str = field(repr=False)
    secret_key: str = field(repr=False)
    prefix: str = "journal/"
    retention_days: int = RETENTION_DAYS
    name: str = "s3"

    def _url(self, key: str = "", query: Mapping[str, str] | None = None) -> str:
        path = (
            f"/{quote(self.bucket, safe='')}/{quote(key, safe='/-_.~')}"
            if key
            else (f"/{quote(self.bucket, safe='')}")
        )
        q = f"?{urlencode(query, quote_via=quote)}" if query is not None else ""
        return f"{self.endpoint.rstrip('/')}{path}{q}"

    async def _send(
        self, method: str, url: str, body: bytes = b"", headers: Mapping[str, str] | None = None
    ) -> httpx.Response:
        signed = sign_v4(
            method,
            url,
            headers or {},
            hashlib.sha256(body).hexdigest(),
            access_key=self.access_key,
            secret_key=self.secret_key,
            region=self.region,
            now=datetime.now(UTC),
        )
        try:
            return await self.http.request(
                method, url, content=body, headers=signed, timeout=TIMEOUT_S
            )
        except httpx.HTTPError as exc:
            raise _error(f"storage not reachable ({type(exc).__name__})") from None

    async def ready(self) -> None:
        r = await self._send("GET", self._url(query={"object-lock": ""}))
        enabled = r.status_code == 200 and any(  # noqa: PLR2004
            (e.text or "").strip() == "Enabled" for e in _find(_xml(r.text), "ObjectLockEnabled")
        )
        if not enabled:
            raise _error(f"bucket {self.bucket} has no object lock (HTTP {r.status_code})")

    async def put(self, name: str, data: bytes) -> bool:
        key = self.prefix + name
        head = await self._send("HEAD", self._url(key))
        if head.status_code == 200:  # noqa: PLR2004
            return await self._same(name, data)
        until = datetime.now(UTC) + timedelta(days=self.retention_days)
        r = await self._send(
            "PUT",
            self._url(key),
            data,
            {
                "Content-Type": "application/x-ndjson",
                # Object lock demands an integrity header on every write.
                "Content-MD5": base64.b64encode(
                    hashlib.md5(data, usedforsecurity=False).digest()
                ).decode(),
                "If-None-Match": "*",
                "x-amz-object-lock-mode": "COMPLIANCE",
                "x-amz-object-lock-retain-until-date": until.strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
        )
        if r.status_code in (409, 412):  # someone wrote the same name meanwhile
            return await self._same(name, data)
        if r.status_code != 200:  # noqa: PLR2004
            raise _error(f"storage refused {name} (HTTP {r.status_code})")
        # Storage that accepts the headers but does not keep the retention is
        # not write-once; the position must not move past such a copy.
        ret = await self._send("GET", self._url(key, {"retention": ""}))
        modes = _find(_xml(ret.text), "Mode") if ret.status_code == 200 else []  # noqa: PLR2004
        if [(m.text or "").strip() for m in modes] != ["COMPLIANCE"]:
            raise _error(f"storage did not keep the retention of {name}")
        return True

    async def _same(self, name: str, data: bytes) -> bool:
        if await self.get(name) != data:
            raise _error(f"{name} exists with other content")
        return False

    async def names(self) -> list[str]:
        out: list[str] = []
        token: str | None = None
        while True:
            query = {"list-type": "2", "prefix": self.prefix}
            if token:
                query["continuation-token"] = token
            r = await self._send("GET", self._url(query=query))
            if r.status_code != 200:  # noqa: PLR2004
                raise _error(f"storage refused the listing (HTTP {r.status_code})")
            root = _xml(r.text)
            out += [(k.text or "").removeprefix(self.prefix) for k in _find(root, "Key")]
            more = [(t.text or "") for t in _find(root, "NextContinuationToken")]
            truncated = [(t.text or "") for t in _find(root, "IsTruncated")] == ["true"]
            if not (truncated and more):
                return sorted(out)
            token = more[0]

    async def get(self, name: str) -> bytes:
        r = await self._send("GET", self._url(self.prefix + name))
        if r.status_code != 200:  # noqa: PLR2004
            raise _error(f"storage refused {name} (HTTP {r.status_code})")
        return r.content


async def _check_marks(entries: Sequence[JournalEntry], signer: Signer) -> int | None:
    for e in entries:
        if e.v == 2 and not await signer.check(e.digest, e.mac):  # noqa: PLR2004
            return e.seq
    return None


async def export_journal(
    store: Store, target: WormTarget, signer: Signer, *, batch: int = BATCH
) -> list[str]:
    """Copy the entries after the position of `target`; the names of the new batches.

    Only entries whose chain and marks hold are copied: a broken journal
    stops the export and leaves the position where it was.
    """
    await target.ready()
    names: list[str] = []
    while True:
        seq, digest = await store.export_cursor(target.name)
        entries = await store.journal_after(seq, batch)
        if not entries:
            return names
        broken = verify_structure(entries, after=(seq, digest))
        if broken is None:
            broken = await _check_marks(entries, signer)
        if broken is not None:
            raise _error(f"journal broken at entry {broken}, not exported")
        name = batch_name(entries)
        await target.put(name, encode(entries))
        await store.advance_export(target.name, seq, entries[-1].seq, entries[-1].digest, name)
        names.append(name)


@dataclass(frozen=True)
class ExportCheck:
    ok: bool
    entries: int = 0
    batches: int = 0
    at: int | None = None
    reason: str = ""

    def __str__(self) -> str:
        if self.ok:
            return f"export ok, {self.entries} entries in {self.batches} batches"
        where = f" at entry {self.at}" if self.at is not None else ""
        return f"export broken{where}: {self.reason}"


async def verify_export(
    target: WormTarget, signer: Signer, journal: Sequence[JournalEntry] | None
) -> ExportCheck:
    """Read every batch back: names, gap-free chain from the start, marks, database."""
    by_seq: dict[int, JournalEntry] = {}
    try:
        names = await target.names()
        for name in names:
            m = NAME.fullmatch(name)
            if m is None:
                return ExportCheck(False, reason=f"unexpected object {name}")
            entries = decode(await target.get(name))
            if not entries or (entries[0].seq, entries[-1].seq, entries[-1].digest) != (
                int(m[1]),
                int(m[2]),
                m[3],
            ):
                return ExportCheck(False, reason=f"{name} does not hold what its name says")
            for e in entries:
                if by_seq.setdefault(e.seq, e) != e:
                    return ExportCheck(False, at=e.seq, reason="two batches disagree")
    except RegistryError as exc:
        return ExportCheck(False, reason=str(exc))
    ordered = [by_seq[s] for s in sorted(by_seq)]
    for expected, e in enumerate(ordered, start=1):
        if e.seq != expected:
            return ExportCheck(False, at=expected, reason="missing from the export")
    ok, at = await verify_journal(ordered, signer)
    if not ok:
        return ExportCheck(False, at=at, reason="chain or mark does not hold")
    if journal is not None:
        held = {e.seq: e.digest for e in journal}
        for e in ordered:
            if held.get(e.seq) != e.digest:
                return ExportCheck(False, at=e.seq, reason="the database differs from the export")
    return ExportCheck(True, len(ordered), len(names))


log = logging.getLogger("papaia_connections.export")
JITTER = 0.1


def next_wait(
    every: float, jitter: float = JITTER, rand: Callable[[], float] = random.random
) -> float:
    """`every` seconds, varied by up to `jitter` either way: replicas do not run in step."""
    return every * (1 - jitter + 2 * jitter * rand())


@dataclass
class ExportStats:
    runs: int = 0
    failures: int = 0
    consecutive: int = 0
    last_ok: float | None = None
    gave_up: bool = False


async def export_loop(
    run_once: Callable[[], Awaitable[bool]],
    *,
    every: float,
    stop: asyncio.Event,
    max_failures: int = 0,
    clock: Callable[[], float] = time.time,
) -> ExportStats:
    """Run the export now and then every `every` seconds until `stop` is set.

    A failed run (False or an exception) is logged and counted; the loop goes
    on, because the next run copies what this one missed. With
    `max_failures` > 0 the loop ends after that many failed runs in a row, so
    the service manager restarts it and the failure becomes visible.
    """
    stats = ExportStats()
    while not stop.is_set():
        stats.runs += 1
        try:
            ok = await run_once()
        except Exception as exc:  # noqa: BLE001 - any failure of one run is retried
            log.error("journal export failed reason=%s", type(exc).__name__)
            ok = False
        if ok:
            stats.consecutive, stats.last_ok = 0, clock()
        else:
            stats.failures += 1
            stats.consecutive += 1
            if max_failures and stats.consecutive >= max_failures:
                log.error("journal export gives up after %d failed runs", stats.consecutive)
                stats.gave_up = True
                return stats
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), next_wait(every))
    return stats
