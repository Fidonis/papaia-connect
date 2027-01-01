"""The registry against a live database (`make test-live`).

`CONNECT_TEST_DB_URL` names the database of the run; without it the
development database of deploy/dev/compose.yaml.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest
from catalogs import four_eyes as rule
from memory_store import ephemeral_signer

from papaia_connect.crypto import MasterKeys
from papaia_connect.db import DbStore, migrate
from papaia_connect.model import Person, RegistryError
from papaia_connect.registry import Registry, verify_chain
from papaia_connect.sealing import open_sealed, recipient_key

pytestmark = pytest.mark.live

DSN = os.environ.get(
    "CONNECT_TEST_DB_URL",
    "postgresql://connect:dev-only-db@127.0.0.1:56732/connect_test",
)
ADMIN = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))
ADMIN2 = Person("erik", frozenset({"staff"}), frozenset({"connect-admin"}))
# Registered service account of Flow (naming register of the kit).
FLOW = "flow-control"
ANNA = Person("anna", frozenset({"staff"}))


def test_the_whole_way_through_the_database(tmp_path: Path) -> None:
    async def run() -> None:
        await migrate(DSN)
        assert await migrate(DSN) == []  # idempotent
        store = await DbStore.connect(DSN)
        reg = Registry(
            store,
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=ephemeral_signer(),
            services=["flow"],
            four_eyes=rule(tmp_path, "on"),
        )
        t = await reg.propose_target(
            ADMIN,
            {
                "protocol": "imap",
                "host": "mail.example.test",
                "port": 993,
                "max_class": "personal",
                "groups": ["staff"],
            },
        )
        await reg.approve_target(ADMIN2, t.id)
        a = await reg.add_account(
            ANNA, t.id, label="Post", username="anna", secret={"password": "pw-db"}
        )
        private, public = recipient_key()
        nonce = uuid.uuid4().hex
        handed = await reg.use("flow", "anna", a.id, public, nonce, actor="flow-control")
        assert (
            open_sealed(
                handed.sealed,
                private,
                reference=handed.reference,
                service="flow",
                account=a.id,
                person="anna",
                client_nonce=nonce,
            )["values"]["password"]
            == "pw-db"
        )
        raw = await store.pool.fetchval(
            "SELECT ciphertext FROM credentials WHERE account_id = $1", a.id
        )
        assert b"pw-db" not in bytes(raw)  # sealed at rest
        await reg.delete_account(ANNA, a.id)
        with pytest.raises(RegistryError):
            await reg.use("flow", "anna", a.id, public, uuid.uuid4().hex, actor="flow-control")
        before = len(await reg.journal())
        with pytest.raises(asyncpg.RaiseError):
            await store.pool.execute("DELETE FROM journal")  # refused by the trigger
        assert len(await reg.journal()) == before
        await store.pool.close()

    asyncio.run(run())


def test_the_database_refuses_an_approval_without_an_approver() -> None:
    async def run() -> None:
        await migrate(DSN)
        con = await asyncpg.connect(DSN)
        try:
            with pytest.raises(asyncpg.CheckViolationError):
                await con.execute(
                    "INSERT INTO targets (id, protocol, host, port, max_class, groups, state,"
                    " proposed_by, approved_by) VALUES ('x1', 'imap', 'h', 993, 'internal',"
                    " '{staff}', 'approved', 'dora', '')"
                )
        finally:
            await con.close()

    asyncio.run(run())


def test_concurrent_writers_keep_one_chain_in_the_database(tmp_path: Path) -> None:
    async def run() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        reg = Registry(
            store,
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=ephemeral_signer(),
            services=["assist"],
            four_eyes=rule(tmp_path),
        )
        t = await reg.propose_target(
            ADMIN,
            {
                "protocol": "imap",
                "host": "chain.example.test",
                "port": 993,
                "max_class": "personal",
                "groups": ["staff"],
            },
        )
        await asyncio.gather(
            *(
                reg.add_account(ANNA, t.id, label=f"C{i}", username="a", secret={"password": "p"})
                for i in range(40)
            )
        )
        entries = await reg.journal()
        assert [e.seq for e in entries] == list(range(1, len(entries) + 1))
        assert verify_chain(entries)
        for a in await reg.accounts_of(ANNA):
            await reg.delete_account(ANNA, a.id)
        await store.pool.close()

    asyncio.run(run())


def test_replicas_migrate_at_the_same_time() -> None:
    async def run() -> None:
        results = await asyncio.gather(migrate(DSN), migrate(DSN), migrate(DSN))
        assert all(r == [] for r in results)  # all applied already, no error

    asyncio.run(run())


def test_the_database_refuses_to_change_or_empty_the_journal() -> None:
    async def run() -> None:
        await migrate(DSN)
        con = await asyncpg.connect(DSN)
        try:
            for sql in (
                "UPDATE journal SET actor = 'x'",
                "DELETE FROM journal",
                "TRUNCATE journal",
            ):
                with pytest.raises(asyncpg.RaiseError):
                    await con.execute(sql)
            role = await con.fetchval("SELECT 1 FROM pg_roles WHERE rolname = 'connect_app'")
            assert role == 1
            grants = {
                r["privilege_type"]
                for r in await con.fetch(
                    "SELECT privilege_type FROM information_schema.role_table_grants"
                    " WHERE grantee = 'connect_app' AND table_name = 'journal'"
                )
            }
            assert grants == {"SELECT", "INSERT"}
        finally:
            await con.close()

    asyncio.run(run())


def test_verify_journal_checks_the_database(tmp_path: Path) -> None:
    from papaia_connect.main import verify_command  # noqa: PLC0415

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    env = {"CONNECT_DB_URL": DSN, "CONNECT_KEY_DIR": str(key_dir)}
    # a key the existing marks were not made with: entries of version 2 fail
    (key_dir / "journal.hmac").write_bytes(b"x" * 32)
    (key_dir / "journal.hmac").chmod(0o600)
    code = asyncio.run(verify_command(env))
    con_marked = asyncio.run(_count_marked())
    assert code == (1 if con_marked else 0)


async def _count_marked() -> int:
    con = await asyncpg.connect(DSN)
    try:
        return int(await con.fetchval("SELECT count(*) FROM journal WHERE v = 2"))
    finally:
        await con.close()


# a password made for this run; hex only, so it needs no quoting in SQL or the URL
_SERVICE_PASSWORD = secrets.token_hex(16)
_PARTS = urlsplit(DSN)
SERVICE_DSN = urlunsplit(
    _PARTS._replace(
        netloc=f"connect_service:{_SERVICE_PASSWORD}@{_PARTS.netloc.rpartition('@')[2]}"
    )
)


async def _service_login() -> str:
    """The service's own login, migrated and granted as the init container does it."""
    from papaia_connect.db import grant_service  # noqa: PLC0415

    owner = await asyncpg.connect(DSN)
    try:
        exists = await owner.fetchval("SELECT 1 FROM pg_roles WHERE rolname = 'connect_service'")
        verb = "ALTER" if exists else "CREATE"
        await owner.execute(f"{verb} ROLE connect_service LOGIN PASSWORD '{_SERVICE_PASSWORD}'")
    finally:
        await owner.close()
    await migrate(DSN)
    await grant_service(DSN, "connect_service")
    await grant_service(DSN, "connect_service")  # idempotent
    return SERVICE_DSN


def test_the_service_login_gets_data_rights_only() -> None:
    async def run() -> None:
        svc = await asyncpg.connect(await _service_login())
        try:
            assert await svc.fetchval("SELECT count(*) FROM journal") >= 0
            for sql in (
                "DROP TRIGGER journal_no_change ON journal",
                "ALTER TABLE journal DISABLE TRIGGER ALL",
                "ALTER TABLE targets ADD COLUMN intruder int",
                "DROP TABLE journal",
                "CREATE TABLE intruder (x int)",
                "CREATE FUNCTION intruder() RETURNS int LANGUAGE sql AS 'SELECT 1'",
                "DROP FUNCTION set_four_eyes(boolean)",
                "UPDATE settings SET four_eyes = NOT four_eyes",
            ):
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    await svc.execute(sql)
        finally:
            await svc.close()

    asyncio.run(run())


def test_the_serving_login_follows_four_eyes_through_the_function_only(tmp_path: Path) -> None:
    """No owner login in the service: the follower sets the database setting all the same."""
    from papaia_connect.approvals import SettingsFollower  # noqa: PLC0415
    from papaia_connect.main import check_service_login  # noqa: PLC0415

    async def run() -> None:
        store = await DbStore.connect(await _service_login())
        owner = await DbStore.connect(DSN)
        try:
            assert await store.can_change_schema() is False
            assert await owner.can_change_schema() is True
            assert await store.pending_migrations() == []
            assert await check_service_login({"CONNECT_DB_URL": SERVICE_DSN}, store) is False
            with pytest.raises(RegistryError):
                await check_service_login({"CONNECT_DB_URL": DSN}, owner)
            for wanted in (True, False):
                follower = SettingsFollower(
                    rule(tmp_path / str(wanted), "on" if wanted else "off"),
                    store.set_four_eyes,
                    store,
                )
                await follower.tick()
                assert await store.pool.fetchval("SELECT four_eyes FROM settings") is wanted
            assert await store.set_four_eyes(False) is False  # unchanged
            with pytest.raises(asyncpg.PostgresError):
                await store.pool.fetchval("SELECT set_four_eyes(NULL)")
        finally:
            await store.pool.close()
            await owner.pool.close()

    asyncio.run(run())


def test_the_owner_is_never_granted_as_service() -> None:
    from papaia_connect.db import MigrationError, grant_service  # noqa: PLC0415

    async def run() -> None:
        await migrate(DSN)
        with pytest.raises(MigrationError):
            await grant_service(DSN, "connect")
        with pytest.raises(MigrationError):
            await grant_service(DSN, "no_such_login")

    asyncio.run(run())


def test_the_database_holds_four_eyes_when_the_setting_says_so() -> None:
    async def run() -> None:
        await migrate(DSN)
        con = await asyncpg.connect(DSN)
        store = await DbStore.connect(await _service_login())
        try:
            await con.execute("DELETE FROM accounts WHERE target_id = 'fe-1'")
            await con.execute("DELETE FROM targets WHERE id = 'fe-1'")
            await con.execute(
                "INSERT INTO targets (id, protocol, host, port, max_class, groups, state,"
                " proposed_by) VALUES ('fe-1','imap','h',993,'personal','{}','proposed','dora')"
            )
            await store.set_four_eyes(True)
            with pytest.raises(asyncpg.RaiseError):
                await con.execute(
                    "UPDATE targets SET state='approved', approved_by='dora' WHERE id='fe-1'"
                )
            await con.execute(
                "UPDATE targets SET state='approved', approved_by='erik' WHERE id='fe-1'"
            )
            await store.set_four_eyes(False)
            await con.execute("UPDATE targets SET state='proposed', approved_by='' WHERE id='fe-1'")
            await con.execute(
                "UPDATE targets SET state='approved', approved_by='dora' WHERE id='fe-1'"
            )
            await con.execute("DELETE FROM targets WHERE id = 'fe-1'")
        finally:
            await con.close()
            await store.pool.close()

    asyncio.run(run())


def test_holds_and_uses_in_the_database() -> None:

    async def run() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        try:
            await store.drop_hold("probe-service")
            assert await store.put_hold("probe-service", "test") is True
            assert await store.put_hold("probe-service", "again") is False  # stays one hold
            assert "probe-service" in await store.holds()
            await store.drop_hold("probe-service")
            assert "probe-service" not in await store.holds()
            who = f"probe-{uuid.uuid4().hex[:8]}"
            signer = ephemeral_signer()
            await store.append(
                "account.used",
                "assist",
                {"person": who, "account": "a1", "service": "assist"},
                signer,
            )
            await store.append(
                "account.used", "flow", {"person": who, "account": "a1", "service": "flow"}, signer
            )
            uses = await store.uses_of(who, 10)
            assert [u.facts["service"] for u in uses] == ["flow", "assist"]
        finally:
            await store.pool.close()

    asyncio.run(run())


def test_mandates_in_the_database(tmp_path: Path) -> None:
    from papaia_connect.crypto import MasterKeys  # noqa: PLC0415
    from papaia_connect.model import Person  # noqa: PLC0415
    from papaia_connect.registry import Registry  # noqa: PLC0415

    admin = Person("dora", frozenset({"staff"}), frozenset({"connect-admin"}))
    anna = Person(f"anna-{uuid.uuid4().hex[:6]}", frozenset({"staff"}))

    async def run() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        try:
            reg = Registry(
                store,
                MasterKeys.create(tmp_path / "k", kid="k1"),
                signer=ephemeral_signer(),
                services=["probe"],
                four_eyes=rule(tmp_path),
            )
            target = await reg.propose_target(
                admin,
                {
                    "protocol": "imap",
                    "host": "m.example.test",
                    "port": 993,
                    "max_class": "personal",
                    "groups": ["staff"],
                },
            )
            await reg.seen(anna)
            account = await reg.add_account(
                anna, target.id, label="P", username="a", secret={"password": "p"}
            )
            aid = account.id
            assert await store.mandate(aid, "probe") == (True, None)
            await store.put_mandate(aid, "probe", 1000.0)
            assert await store.mandate(aid, "probe") == (True, 1000.0)
            await store.renew_mandates([aid], 2_000_000.0)
            assert await store.mandate(aid, "probe") == (True, 2_000_000.0)
            await store.renew_mandates([aid], 2_000_000.0 + 3600)  # within a day: unchanged
            assert await store.mandate(aid, "probe") == (True, 2_000_000.0)
            await store.drop_mandates(aid, ())
            assert await store.mandate(aid, "probe") == (False, None)
            await reg.delete_account(anna, aid)
        finally:
            await store.pool.close()

    asyncio.run(run())


def test_audit_rows_commit_with_the_change_and_leave_once_acknowledged(tmp_path: Path) -> None:
    class Acknowledging:
        def __init__(self) -> None:
            self.lines: list[dict[str, object]] = []

        async def send(self, body: bytes) -> bytes:
            rows = [json.loads(line) for line in body.decode().splitlines()]
            self.lines += rows
            acks = [{"source_seq": r["source_seq"], "seq": r["source_seq"]} for r in rows]
            return json.dumps({"acknowledged": acks}).encode()

    async def run() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        reg = Registry(
            store,
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=ephemeral_signer(),
            services=["flow"],
            four_eyes=rule(tmp_path),
        )
        t = await reg.propose_target(
            ADMIN,
            {
                "protocol": "imap",
                "host": f"{uuid.uuid4().hex}.example.test",
                "port": 993,
                "max_class": "personal",
                "groups": ["staff"],
            },
        )
        a = await reg.add_account(
            ANNA, t.id, label="Post", username="anna", secret={"password": "pw-db"}
        )
        before = await store.audit_depth()
        count, retired = await reg.rotate_keys()
        assert count >= 1 and retired == ["k1"]
        assert await store.audit_depth() == before + 1
        _, public = recipient_key()
        assert (
            await reg.use("flow", "anna", a.id, public, uuid.uuid4().hex, actor="flow-control")
        ).reference

        # A row written in a transaction that fails is gone with it, and its number too.
        last = await store.pool.fetchval("SELECT last_source_seq FROM audit_outbox_state")
        event = {
            **json.loads(
                await store.pool.fetchval(
                    "SELECT body FROM audit_outbox ORDER BY source_seq DESC LIMIT 1"
                )
            )
        }
        del event["source_seq"]
        with pytest.raises(RuntimeError):
            async with store.atomic():
                await store.audit(event)
                raise RuntimeError("undo")
        assert await store.pool.fetchval("SELECT last_source_seq FROM audit_outbox_state") == last
        with pytest.raises(asyncpg.PostgresError):
            await store.pool.execute("UPDATE audit_outbox_state SET last_source_seq = 0")

        transport = Acknowledging()
        result = await store.audit_writer(transport).deliver_once()
        assert result.ok and result.acknowledged == result.sent >= 1
        assert await store.audit_depth() == 0
        assert transport.lines[-1]["event"] == "config_changed"
        assert "pw-db" not in json.dumps(transport.lines)
        await reg.delete_account(ANNA, a.id)
        await store.pool.close()

    asyncio.run(run())


def test_the_database_setting_follows_the_catalog(tmp_path: Path) -> None:
    """Catalog on: the trigger refuses the proposer, also for the registry's own write."""
    from papaia_connect.approvals import SettingsFollower  # noqa: PLC0415

    async def run() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        try:
            await store.set_four_eyes(False)
            assert await store.set_four_eyes(False) is False  # unchanged
            reg = Registry(
                store,
                MasterKeys.create(tmp_path / "k", kid="k1"),
                signer=ephemeral_signer(),
                services=["assist"],
                four_eyes=rule(tmp_path, "on"),
            )
            follower = SettingsFollower(reg.approvals, store.set_four_eyes, store)
            assert await follower.tick() is True
            assert await store.pool.fetchval("SELECT four_eyes FROM settings") is True
            target = await reg.propose_target(
                ADMIN,
                {
                    "protocol": "imap",
                    "host": f"{uuid.uuid4().hex}.example.test",
                    "port": 993,
                    "max_class": "personal",
                    "groups": ["staff"],
                },
            )
            # The registry's own check is bypassed: the database still refuses.
            reg.approvals = rule(tmp_path / "off", "off")
            with pytest.raises(RegistryError) as refused:
                await reg.approve_target(ADMIN, target.id)
            assert refused.value.code == "CONNECT-FOUR-EYES"
            assert (await store.target(target.id)).state == "proposed"  # type: ignore[union-attr]
            # off again: the follower switches the database off
            follower = SettingsFollower(rule(tmp_path, "off"), store.set_four_eyes, store)
            assert await follower.tick() is True
            assert await store.pool.fetchval("SELECT four_eyes FROM settings") is False
        finally:
            await store.pool.close()

    asyncio.run(run())


def test_an_ended_mandate_stays_ended_in_the_database(tmp_path: Path) -> None:
    anna = Person(f"anna-{uuid.uuid4().hex[:6]}", frozenset({"staff"}))
    _, public = recipient_key()

    async def run() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        try:
            reg = Registry(
                store,
                MasterKeys.create(tmp_path / "k", kid="k1"),
                signer=ephemeral_signer(),
                services=["flow", "studio"],
                four_eyes=rule(tmp_path),
                mandate_days=30,
            )
            target = await reg.propose_target(
                ADMIN,
                {
                    "protocol": "imap",
                    "host": f"{uuid.uuid4().hex}.example.test",
                    "port": 993,
                    "max_class": "personal",
                    "groups": ["staff"],
                },
            )
            await reg.seen(anna)
            account = await reg.add_account(
                anna, target.id, label="P", username="a", secret={"password": "p"}
            )
            await reg.end_mandate(anna, account.id, "flow")
            await reg.seen(anna)  # the person's next request
            with pytest.raises(RegistryError) as seen:
                await reg.use(
                    "flow", anna.subject, account.id, public, uuid.uuid4().hex, actor=FLOW
                )
            assert seen.value.code == "CONNECT-CONSENT-MISSING"
            await reg.use(
                "flow", anna.subject, account.id, public, uuid.uuid4().hex, by_person=True
            )
            with pytest.raises(RegistryError) as used:
                await reg.use(
                    "flow", anna.subject, account.id, public, uuid.uuid4().hex, actor=FLOW
                )
            assert used.value.code == "CONNECT-CONSENT-MISSING"
            assert await reg.use(
                "studio",
                anna.subject,
                account.id,
                public,
                uuid.uuid4().hex,
                actor="svc-studio-notify",
            )
            # the same choice again keeps it ended; choosing the service anew gives one
            await reg.set_services(anna, account.id, ["studio", "flow"])
            with pytest.raises(RegistryError):
                await reg.use(
                    "flow", anna.subject, account.id, public, uuid.uuid4().hex, actor=FLOW
                )
            await reg.set_services(anna, account.id, ["studio"])
            await reg.set_services(anna, account.id, ["studio", "flow"])
            assert await reg.use(
                "flow", anna.subject, account.id, public, uuid.uuid4().hex, actor=FLOW
            )
            # fail closed: an ended row counts as ended whatever its end time says
            await reg.end_mandate(anna, account.id, "flow")
            await store.pool.execute(
                "UPDATE mandates SET expires_at = NULL WHERE account_id = $1", account.id
            )
            assert await store.mandate(account.id, "flow") == (False, None)
            with pytest.raises(RegistryError):
                await reg.use(
                    "flow", anna.subject, account.id, public, uuid.uuid4().hex, actor=FLOW
                )
            await reg.delete_account(anna, account.id)
        finally:
            await store.pool.close()

    asyncio.run(run())


async def _journal_entry(
    con: asyncpg.Connection, seq: int, kind: str, facts: dict[str, str]
) -> None:
    await con.execute(
        "INSERT INTO journal (seq, kind, actor, facts, prev, digest, at)"
        " VALUES ($1, $2, 'anna', $3::jsonb, '', $4, now() - make_interval(secs => $5))",
        seq,
        kind,
        json.dumps(facts),
        uuid.uuid4().hex,
        100.0 - seq,
    )


async def _populated_before_ended_mandates(dsn: str) -> None:
    """Migrations up to 0011 and mandates as the person left them before 0012."""
    from importlib import resources  # noqa: PLC0415

    con = await asyncpg.connect(dsn)
    try:
        await con.execute("CREATE TABLE schema_migrations (version integer PRIMARY KEY)")
        for f in sorted(
            (
                f
                for f in resources.files("papaia_connect.migrations").iterdir()
                if f.name.endswith(".sql") and int(f.name.split("_", 1)[0]) < 12  # noqa: PLR2004
            ),
            key=lambda f: f.name,
        ):
            await con.execute(f.read_text())
            await con.execute(
                "INSERT INTO schema_migrations VALUES ($1)", int(f.name.split("_", 1)[0])
            )
        await con.execute(
            "INSERT INTO targets (id, protocol, host, port, max_class, groups, state,"
            " proposed_by, approved_by) VALUES ('t', 'imap', 'm.example.test', 993,"
            " 'personal', '{staff}', 'approved', 'dora', 'erik')"
        )
        await con.execute(
            "INSERT INTO accounts (id, target_id, owner, label, username, services,"
            " created_by) VALUES ('a', 't', 'person:anna', 'P', 'a',"
            " '{ended,revived,again,running,lapsed}', 'anna')"
        )
        await con.execute(
            "INSERT INTO mandates (account_id, service, expires_at) VALUES"
            " ('a', 'ended', now() - interval '1 hour'),"
            " ('a', 'revived', now() + interval '30 days'),"
            " ('a', 'again', now() + interval '30 days'),"
            " ('a', 'running', now() + interval '30 days'),"
            " ('a', 'lapsed', now() - interval '1 hour')"
        )
        await _journal_entry(con, 1, "mandate.ended", {"account": "a", "service": "ended"})
        # ended, then renewed by the person's next request before 0012
        await _journal_entry(con, 2, "mandate.ended", {"account": "a", "service": "revived"})
        await _journal_entry(
            con, 3, "account.services", {"account": "a", "services": "ended,revived"}
        )
        # ended, then removed and chosen again: a new mandate
        await _journal_entry(con, 4, "mandate.ended", {"account": "a", "service": "again"})
        await _journal_entry(
            con, 5, "account.services", {"account": "a", "services": "ended,revived"}
        )
        await _journal_entry(
            con, 6, "account.services", {"account": "a", "services": "again,ended,revived"}
        )
    finally:
        await con.close()


def test_the_migration_keeps_ended_mandates_ended() -> None:
    """Applied to a populated database, mandates the person ended stay ended."""
    name = f"itk_mandates_{uuid.uuid4().hex[:8]}"
    dsn = DSN.rsplit("/", 1)[0] + "/" + name

    async def run() -> None:
        admin = await asyncpg.connect(DSN)
        await admin.execute(f'CREATE DATABASE "{name}"')
        try:
            await _populated_before_ended_mandates(dsn)
            assert 12 in await migrate(dsn)  # noqa: PLR2004
            store = await DbStore.connect(dsn)
            try:
                assert (await store.mandate("a", "ended"))[0] is False
                assert (await store.mandate("a", "revived"))[0] is False
                assert (await store.mandate("a", "again"))[0] is True
                assert (await store.mandate("a", "running"))[0] is True
                assert (await store.mandate("a", "lapsed"))[0] is True
                listed = {s: e or 0.0 for _, s, e in await store.mandates(["a"])}
                assert set(listed) == {"ended", "revived", "again", "running", "lapsed"}
                # the revived one ends at the time the person ended it
                assert 0 < listed["revived"] < listed["running"] - 29 * 86400
                renewed = listed["running"] + 90 * 86400
                await store.renew_mandates(["a"], renewed)
                assert (await store.mandate("a", "ended"))[0] is False
                assert (await store.mandate("a", "revived"))[0] is False
                assert (await store.mandate("a", "lapsed"))[1] == pytest.approx(renewed)
            finally:
                await store.pool.close()
        finally:
            await admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
            await admin.close()

    asyncio.run(run())


def test_remove_person_in_the_database(tmp_path: Path) -> None:
    """`remove-person` against PostgreSQL: rows, cascades, journal and audit in one go."""
    from papaia_connect.removal import plan_removal, remove  # noqa: PLC0415

    run_id = uuid.uuid4().hex[:8]
    team, solo = f"team-{run_id}", f"solo-{run_id}"
    anna = Person(f"anna-{run_id}", frozenset({"staff", team, solo}))
    cem = Person(f"cem-{run_id}", frozenset({"staff", team}))

    async def run() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        signer = ephemeral_signer()
        reg = Registry(
            store,
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=signer,
            services=["flow"],
            four_eyes=rule(tmp_path),
        )
        try:
            own, alone, shared, cems = await _accounts_of_anna_and_cem(reg, anna, cem, run_id)
            planned = await plan_removal(store, anna.subject)
            assert set(planned.accounts) == {own.id, alone.id}
            assert planned.kept == (shared.id,)
            depth = await store.audit_depth()
            removal = await remove(store, signer, anna.subject, operator="dora", reason="left")
            assert (removal.credentials, removal.mandates, removal.person) == (2, 2, True)
            ids = [own.id, alone.id, shared.id, cems.id]
            rows = await store.pool.fetch("SELECT id FROM accounts WHERE id = ANY($1)", ids)
            assert {r["id"] for r in rows} == {shared.id, cems.id}
            assert await store.envelope(own.id) is None and await store.envelope(alone.id) is None
            assert await store.mandates([own.id, alone.id]) == []
            assert await store.person_groups(anna.subject) is None
            assert await store.person_groups(cem.subject) == cem.groups
            assert await store.removed_person(anna.subject)
            assert not await store.removed_person(cem.subject)
            assert await store.audit_depth() == depth + 1

            _, public = recipient_key()
            with pytest.raises(RegistryError) as refused:
                await reg.use(
                    "flow", anna.subject, shared.id, public, uuid.uuid4().hex, actor="flow-control"
                )
            assert refused.value.code == "CONNECT-FORBIDDEN"
            assert (
                await reg.use(
                    "flow", cem.subject, shared.id, public, uuid.uuid4().hex, actor="flow-control"
                )
            ).reference

            journal = await store.journal()
            mine = [e for e in journal if e.kind == "person-removed"]
            assert [e.facts["subject"] for e in mine].count(anna.subject) == 1
            assert f"pw-{run_id}" not in json.dumps([e.facts for e in mine])
            # The shared test database holds entries of earlier runs under other
            # keys: the chain is checked whole, the mark of this entry by its key.
            assert verify_chain(journal)
            [entry] = [e for e in mine if e.facts["subject"] == anna.subject]
            assert await signer.check(entry.digest, entry.mac)
            again = await remove(store, signer, anna.subject, operator="dora", reason="left")
            assert again.empty and len(await store.journal()) == len(journal)
        finally:
            await store.pool.close()

    asyncio.run(run())


async def _accounts_of_anna_and_cem(
    reg: Registry, anna: Person, cem: Person, run_id: str
) -> tuple[Any, Any, Any, Any]:
    """Anna's own account, her team account alone, the one shared with Cem, Cem's own."""
    t = await reg.propose_target(
        ADMIN,
        {
            "protocol": "imap",
            "host": f"{run_id}.example.test",
            "port": 993,
            "max_class": "personal",
            "groups": sorted(anna.groups),
        },
    )
    if t.state != "approved":
        t = await reg.approve_target(ADMIN2, t.id)
    await reg.seen(anna)
    await reg.seen(cem)
    secret = {"password": f"pw-{run_id}"}
    solo, team = sorted(anna.groups - cem.groups)[0], sorted(cem.groups - {"staff"})[0]
    return (
        await reg.add_account(anna, t.id, label="o", username="o", secret=secret),
        await reg.add_account(anna, t.id, label="s", username="s", secret=secret, team=solo),
        await reg.add_account(anna, t.id, label="t", username="t", secret=secret, team=team),
        await reg.add_account(cem, t.id, label="c", username="c", secret=secret),
    )


def test_accounts_of_services_and_server_kinds_in_the_database(tmp_path: Path) -> None:
    async def run() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        try:
            reg = Registry(
                store,
                MasterKeys.create(tmp_path / "k", kid="k1"),
                signer=ephemeral_signer(),
                services=["flow"],
                four_eyes=rule(tmp_path, "on"),
                service_accounts={"svc-flow-events": "flow"},
            )
            t = await reg.propose_target(
                ADMIN,
                {
                    "protocol": "webdav",
                    "kind": "sharepoint",
                    "host": "sp.example.test",
                    "port": 443,
                    "max_class": "confidential",
                    "groups": ["staff"],
                },
            )
            t = await reg.approve_target(ADMIN2, t.id)
            assert (await store.target(t.id)) == t and t.kind == "sharepoint"
            a = await reg.add_service_account(
                ADMIN,
                t.id,
                service_account="svc-flow-events",
                label="Library",
                username="ingest",
                secret={"password": "pw-src"},
                path="/sites/docs",
            )
            assert (await store.account(a.id)) == a and a.owner == "service:svc-flow-events"
            private, public = recipient_key()
            nonce = uuid.uuid4().hex
            handed = await reg.use_own("flow", "svc-flow-events", a.id, public, nonce)
            claims = open_sealed(
                handed.sealed,
                private,
                reference=handed.reference,
                service="flow",
                account=a.id,
                person=a.owner,
                client_nonce=nonce,
            )
            assert claims["values"]["password"] == "pw-src"
            assert claims["target"]["kind"] == "sharepoint"
            # The database itself refuses a server kind outside WebDAV and an unknown owner.
            with pytest.raises(asyncpg.CheckViolationError):
                await store.pool.execute(
                    "UPDATE targets SET kind = 'nextcloud', protocol = 'sftp' WHERE id = $1", t.id
                )
            with pytest.raises(asyncpg.CheckViolationError):
                await store.pool.execute(
                    "UPDATE accounts SET owner = 'robot:x' WHERE id = $1", a.id
                )
            await reg.delete_service_account(ADMIN, a.id)
            assert await store.account(a.id) is None
        finally:
            await store.pool.close()

    asyncio.run(run())


def test_remove_service_in_the_database(tmp_path: Path) -> None:
    """`remove-service` against PostgreSQL: keys, bindings, mandates and hold of one
    service, journal and audit in one go; a neighbour keeps everything."""
    from installed_names import register, row  # noqa: PLC0415

    from papaia_connect.removal import remove_service  # noqa: PLC0415
    from papaia_connect.service_accounts import ServiceAccounts  # noqa: PLC0415

    run_id = uuid.uuid4().hex[:8]
    gone, kept = f"g{run_id}", f"k{run_id}"
    sync, other = f"svc-{gone}-sync", f"svc-{kept}-sync"
    known = ServiceAccounts(register(row(sync, gone), row(other, kept)))
    person = Person(f"anna-{run_id}", frozenset({"staff"}))

    async def run() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        signer = ephemeral_signer()
        reg = Registry(
            store,
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=signer,
            services=[gone, kept],
            four_eyes=rule(tmp_path),
            service_accounts={sync: gone, other: kept},
            known_accounts=known,
        )
        try:
            t = await reg.propose_target(
                ADMIN,
                {
                    "protocol": "imap",
                    "host": f"{run_id}.example.test",
                    "port": 993,
                    "max_class": "personal",
                    "groups": ["staff"],
                },
            )
            if t.state != "approved":
                t = await reg.approve_target(ADMIN2, t.id)
            await reg.seen(person)
            secret = {"password": f"pw-{run_id}"}
            mine = await reg.add_account(
                person, t.id, label="m", username="m", secret=secret, services=[gone, kept]
            )
            theirs, ours = [
                await reg.add_service_account(
                    ADMIN,
                    t.id,
                    service_account=account,
                    label=account,
                    username=account,
                    secret=secret,
                )
                for account in (other, sync)
            ]
            await store.put_hold(gone, "brake")
            await store.put_hold(kept, "brake")
            depth = await store.audit_depth()

            removal = await remove_service(store, signer, gone, operator="dora", reason="gone")
            assert removal.accounts == (ours.id,) and removal.unbound == (mine.id,)
            assert (removal.credentials, removal.mandates, removal.held) == (1, 1, True)
            assert await store.account(ours.id) is None and await store.envelope(ours.id) is None
            assert await store.envelope(theirs.id) is not None
            still = {a.id: a.services for a in await store.accounts()}
            assert still[theirs.id] == (kept,) and still[mine.id] == (kept,)
            assert [s for _, s, _ in await store.mandates([mine.id])] == [kept]
            held = await store.holds()
            assert gone not in held and kept in held
            assert await store.audit_depth() == depth + 1
            journal = await store.journal()
            assert verify_chain(journal)
            [entry] = [
                e for e in journal if e.facts.get("service") == gone and e.kind == "service-removed"
            ]
            assert entry.facts["account_ids"] == ours.id
            assert f"pw-{run_id}" not in json.dumps(entry.facts)
            again = await remove_service(store, signer, gone, operator="dora", reason="gone")
            assert again.empty and len(await store.journal()) == len(journal)
        finally:
            await store.drop_hold(kept)
            await store.pool.close()

    asyncio.run(run())
