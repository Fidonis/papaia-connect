"""Entry point: `python -m papaia_connect.main` (the container runs it)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import sys
import time
from collections.abc import Awaitable, Callable, Coroutine, Iterable, Mapping
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, TextIO
from urllib.parse import urlparse

import asyncpg
import httpx
import uvicorn
from papaia_kit.audit.transport import ThreadedIngestTransport
from papaia_kit.halt import HaltGuard

from papaia_connect import person_lock
from papaia_connect.api import create_app, hold_accounts, parse_hold_callers
from papaia_connect.approvals import CATALOG_PATH, FourEyes, SettingsFollower
from papaia_connect.assertion_keys import CeremonyKeys, OpenBaoRsa
from papaia_connect.audit import transport_from_env
from papaia_connect.auth import TokenVerifier
from papaia_connect.crypto import KeyProvider, MasterKeys, OpenBaoTransit
from papaia_connect.db import DbStore, MigrationError, grant_service, migrate
from papaia_connect.installation import NAMES_FILE, read_installed
from papaia_connect.journal import FileSigner, OpenBaoSigner, Signer, verify_journal
from papaia_connect.keyceremony import (
    APPLICATION,
    Ceremony,
    Step,
    certificate_of,
)
from papaia_connect.logfilter import QueryRedactor
from papaia_connect.m365 import SERVICE as M365_SERVICE
from papaia_connect.m365 import Signing, quota_from_env, upkeep
from papaia_connect.m365_resources import CURRENT
from papaia_connect.model import RegistryError
from papaia_connect.person_config import ConfigError, PersonsConfig, persons_config
from papaia_connect.person_connections import PersonConnections
from papaia_connect.platform_session import OidcPlatformSession
from papaia_connect.redeemer import DirectRedeemer
from papaia_connect.registry import Registry
from papaia_connect.removal import (
    end_connections,
    plan_end_connections,
    plan_removal,
    plan_service_removal,
    remove,
    valid_operator,
    valid_reason,
    valid_service,
    valid_subject,
)
from papaia_connect.removal import remove_service as remove_held_by_service
from papaia_connect.resources_check import counts
from papaia_connect.resources_check import lift as lift_resources
from papaia_connect.resources_check import scan as scan_resources
from papaia_connect.service_accounts import PLATFORM_ACCOUNTS, ServiceAccounts, check_gates
from papaia_connect.store import Store
from papaia_connect.tls import openssl_conf_for, server_context
from papaia_connect.worm import (
    RETENTION_DAYS,
    DirTarget,
    S3Target,
    WormTarget,
    export_journal,
    export_loop,
    verify_export,
)

export_log = logging.getLogger("papaia_connect.export")
start_log = logging.getLogger("papaia_connect.start")

if TYPE_CHECKING:
    from papaia_connect.hsm import Pkcs11Token

# Requests in flight may finish after SIGTERM before the process ends.
GRACE_S = 20


def _pairs(text: str) -> dict[str, str]:
    """`client=service,client=service` from the environment."""
    out = {}
    for item in filter(None, (p.strip() for p in text.split(","))):
        client, _, service = item.partition("=")
        out[client] = service or client
    return out


def _secret_file(path: str) -> str:
    p = Path(path)
    if p.stat().st_mode & 0o077:
        raise RegistryError("CONNECT-KEYS", f"{path} readable by others")
    return p.read_text().strip()


PROFILES = ("standard", "kritis")


def profile_of(env: Mapping[str, str]) -> str:
    """The registry's profile: the platform-wide one unless the registry is stricter."""
    platform = env.get("PAPAIA_SECURITY_PROFILE", "standard") or "standard"
    own = env.get("CONNECT_PROFILE", "") or platform
    if platform not in PROFILES or own not in PROFILES:
        raise RegistryError("CONNECT-INVALID", "unknown security profile")
    if platform == "kritis" and own != "kritis":
        raise RegistryError("CONNECT-INVALID", "the platform runs kritis, the registry too")
    return own


# The development flag that lets the service run as the owner of the schema.
DEV_OWNER_LOGIN = "CONNECT_DEV_OWNER_LOGIN"
OWNER_URL = "CONNECT_MIGRATE_DB_URL"


def owner_login_allowed(env: Mapping[str, str]) -> bool:
    """Whether the development flag is set; refused under kritis and for other values."""
    raw = env.get(DEV_OWNER_LOGIN, "")
    if raw not in ("", "true"):
        raise RegistryError("CONNECT-INVALID", f"{DEV_OWNER_LOGIN} is true or empty")
    if raw and profile_of(env) == "kritis":
        raise RegistryError(
            "CONNECT-INVALID",
            f"kritis: the service never runs as the owner of the schema; unset {DEV_OWNER_LOGIN}",
        )
    return raw == "true"


def _refuse_owner_login(env: Mapping[str, str]) -> None:
    """Refuse the owner as the service's login, unless in development (with a warning)."""
    if profile_of(env) == "kritis":
        raise RegistryError(
            "CONNECT-INVALID", "kritis: the service login is the owner of the schema"
        )
    if not owner_login_allowed(env):
        raise RegistryError(
            "CONNECT-INVALID",
            "the service login is the owner of the schema; give the service its own login"
            f" (README, Installation) or, in development only, set {DEV_OWNER_LOGIN}=true",
        )
    start_log.warning(
        "the service runs as the owner of the schema (%s, development only):"
        " it could change its own journal triggers",
        DEV_OWNER_LOGIN,
    )


def _login(env: Mapping[str, str], name: str) -> str:
    """The login named by a database URL; never the URL itself in a message."""
    try:
        login = urlparse(env[name]).username
    except KeyError:
        raise RegistryError("CONNECT-INVALID", f"{name} is not set") from None
    except ValueError:
        login = None
    if not login:
        raise RegistryError("CONNECT-INVALID", f"{name} names no login")
    return login


async def migrate_command(env: Mapping[str, str]) -> int:
    """`migrate`: the init container. Migrations as the owner, then the service's grant.

    `CONNECT_MIGRATE_DB_URL` is the owner's login; of `CONNECT_DB_URL`
    only the login name is used. Equal logins are refused unless the
    development flag is set; never under kritis. Prints no URL.
    """
    try:
        owner_login_allowed(env)
        owner, service = _login(env, OWNER_URL), _login(env, "CONNECT_DB_URL")
        same = owner == service
        if same:
            _refuse_owner_login(env)
        applied = await migrate(env[OWNER_URL])
        if not same:
            await grant_service(env[OWNER_URL], service)
    except (RegistryError, MigrationError) as exc:
        print(f"not migrated: {exc}")  # noqa: T201
        return 1
    granted = "" if same else ", the service login holds data rights only"
    print(f"{len(applied)} migrations applied{granted}")  # noqa: T201
    return 0


def _no_owner_url(env: Mapping[str, str]) -> None:
    if env.get(OWNER_URL):
        raise RegistryError(
            "CONNECT-INVALID",
            f"{OWNER_URL} belongs to the init container connect-migrate;"
            " remove it from the service",
        )


class SchemaProbe(Protocol):
    async def can_change_schema(self) -> bool: ...

    async def pending_migrations(self) -> list[str]: ...


async def check_service_login(env: Mapping[str, str], probe: SchemaProbe) -> bool:
    """Before the service serves: its own login, a migrated schema. True: owner (development).

    The owner's URL belongs to the init container `connect-migrate` only;
    a serving process that holds it, or whose login could alter the schema,
    does not start (development flag aside, never under kritis).
    """
    _no_owner_url(env)
    owner_login_allowed(env)
    owner = await probe.can_change_schema()
    if owner:
        _refuse_owner_login(env)
        return True
    if await probe.pending_migrations():
        raise RegistryError(
            "CONNECT-INVALID", "the schema is not migrated; run connect-migrate first"
        )
    return False


async def keys_from_env(
    env: Mapping[str, str], store: Store, http: httpx.AsyncClient
) -> KeyProvider:
    """The key provider of this installation; refuses a start that would lose data.

    - Key files are created only on a first start, never when credentials are
      stored already (a lost key volume must not pass unnoticed), and never in
      the profile for critical infrastructure.
    - Every key id stored credentials need must be available.
    """
    kritis = env.get("CONNECT_PROFILE", "standard") == "kritis"
    in_use = await store.kids_in_use()
    kind = env.get("CONNECT_KEY_PROVIDER", "file")
    keys: KeyProvider
    if kind == "file":
        if kritis:
            raise RegistryError("CONNECT-KEYS", "critical infrastructure needs a key service")
        files = MasterKeys.open_or_create(
            Path(env.get("CONNECT_KEY_DIR", "/var/lib/connect/keys")),
            may_create=not in_use,
        )
        keys, missing = files, in_use - set(files.kids())
    elif kind == "openbao":
        url = env.get("CONNECT_OPENBAO_URL", "")
        if kritis and not url.startswith("https://"):
            raise RegistryError("CONNECT-KEYS", "the key service needs https")
        bao = OpenBaoTransit(
            httpx.AsyncClient(base_url=url),
            token=_secret_file(env["CONNECT_OPENBAO_TOKEN_FILE"]),
            key=env.get("CONNECT_OPENBAO_KEY", "papaia-connect"),
        )
        keys, missing = bao, in_use - {bao.active}
    elif kind == "pkcs11":
        keys, missing = await _pkcs11_keys(env, in_use, kritis=kritis)
    else:
        raise RegistryError("CONNECT-KEYS", f"unknown key provider {kind}")
    if missing:
        raise RegistryError("CONNECT-KEYS", f"keys missing: {', '.join(sorted(missing))}")
    return keys


async def signer_from_env(env: Mapping[str, str], store: Store) -> Signer:
    """The key of the journal marks, kept where the master keys are kept."""
    if env.get("CONNECT_KEY_PROVIDER", "file") == "pkcs11":
        return await _pkcs11_signer(env, store)
    if env.get("CONNECT_KEY_PROVIDER", "file") == "openbao":
        return OpenBaoSigner(
            httpx.AsyncClient(base_url=env.get("CONNECT_OPENBAO_URL", "")),
            token=_secret_file(env["CONNECT_OPENBAO_TOKEN_FILE"]),
            key=env.get("CONNECT_OPENBAO_JOURNAL_KEY", "papaia-connect-journal"),
        )
    return FileSigner.open_or_create(
        Path(env.get("CONNECT_KEY_DIR", "/var/lib/connect/keys")),
        # Entries written before marks existed need no key; once one entry is
        # marked, a lost key must stop the start.
        may_create=not any(e.v == 2 for e in await store.journal()),  # noqa: PLR2004
    )


KRITIS_MANDATE_DAYS = 30


def person_rules(env: Mapping[str, str]) -> tuple[int, frozenset[str], dict[str, str]]:
    """Mandate days, services that always need the person's token, and gates.

    Under kritis a mandate ends after 30 days at most, and a service whose
    gate can bring the person's token never works without it.
    """
    gates = _pairs(env.get("CONNECT_DELEGATE_CLIENTS", ""))
    named = frozenset(filter(None, env.get("CONNECT_PERSON_TOKEN_SERVICES", "").split(",")))
    kritis = env.get("CONNECT_PROFILE") == "kritis"
    raw = env.get("CONNECT_MANDATE_DAYS", "")
    try:
        days = int(raw) if raw else (KRITIS_MANDATE_DAYS if kritis else 0)
    except ValueError:
        raise RegistryError("CONNECT-INVALID", "mandate days") from None
    if days < 0 or (kritis and not 0 < days <= KRITIS_MANDATE_DAYS):
        raise RegistryError("CONNECT-INVALID", "kritis: mandates end within 30 days")
    if kritis:
        named |= frozenset(gates.values())
    return days, named, gates


def _pkcs11_token(env: Mapping[str, str]) -> Pkcs11Token:
    """The logged-in token of `CONNECT_PKCS11_*`; the PIN only from a file."""
    try:
        from papaia_connect.hsm import Pkcs11Token  # noqa: PLC0415 - optional extra
    except ImportError:
        raise RegistryError(
            "CONNECT-KEYS", "the key provider pkcs11 needs the extra papaia-connect[hsm]"
        ) from None
    try:
        module = env["CONNECT_PKCS11_MODULE"]
        label = env["CONNECT_PKCS11_TOKEN_LABEL"]
        pin_file = env["CONNECT_PKCS11_PIN_FILE"]
    except KeyError as missing:
        raise RegistryError("CONNECT-KEYS", f"{missing.args[0]} is not set") from None
    return Pkcs11Token.open(module, label, _secret_file(pin_file))


async def _pkcs11_keys(
    env: Mapping[str, str], in_use: set[str], *, kritis: bool
) -> tuple[KeyProvider, set[str]]:
    from papaia_connect.hsm import Pkcs11Keys  # noqa: PLC0415 - optional extra

    keys = await Pkcs11Keys.open(
        _pkcs11_token(env),
        env.get("CONNECT_PKCS11_KEY_LABEL", "papaia-connect"),
        # Generated in the token on a first start only; never in the profile
        # kritis, where the key is made by the key custodians beforehand.
        may_create=not in_use and not kritis,
    )
    return keys, {kid for kid in in_use if not await keys.has(kid)}


async def _pkcs11_signer(env: Mapping[str, str], store: Store) -> Signer:
    from papaia_connect.hsm import Pkcs11Signer  # noqa: PLC0415 - optional extra

    kritis = env.get("CONNECT_PROFILE", "standard") == "kritis"
    marked = any(e.v == 2 for e in await store.journal())  # noqa: PLR2004
    return await Pkcs11Signer.open(
        _pkcs11_token(env),
        env.get("CONNECT_PKCS11_JOURNAL_KEY_LABEL", "papaia-connect-journal"),
        may_create=not marked and not kritis,
    )


async def verify_command(env: Mapping[str, str]) -> int:
    """`verify-journal`: 0 when chain and marks hold, 1 with the first bad entry."""
    store = await DbStore.connect(env["CONNECT_DB_URL"], max_size=2)
    try:
        ok, at = await verify_journal(await store.journal(), await signer_from_env(env, store))
    finally:
        await store.pool.close()
    print(f"journal ok, {at} entries" if ok else f"journal broken at entry {at}")  # noqa: T201
    return 0 if ok else 1


def worm_targets_from_env(env: Mapping[str, str], http: httpx.AsyncClient) -> list[WormTarget]:
    """The write-once targets of the journal copy: a directory, a bucket, or both."""
    targets: list[WormTarget] = []
    if env.get("CONNECT_WORM_DIR"):
        targets.append(DirTarget(Path(env["CONNECT_WORM_DIR"])))
    if env.get("CONNECT_WORM_S3_URL"):
        url = env["CONNECT_WORM_S3_URL"]
        if env.get("CONNECT_PROFILE", "standard") == "kritis" and not url.startswith("https://"):
            raise RegistryError("CONNECT-INVALID", "the journal storage needs https")
        try:
            days = int(env.get("CONNECT_WORM_RETENTION_DAYS", str(RETENTION_DAYS)))
            bucket = env["CONNECT_WORM_S3_BUCKET"]
            access = _secret_file(env["CONNECT_WORM_S3_ACCESS_KEY_FILE"])
            secret = _secret_file(env["CONNECT_WORM_S3_SECRET_KEY_FILE"])
        except KeyError as missing:
            raise RegistryError("CONNECT-INVALID", f"{missing.args[0]} is not set") from None
        except ValueError:
            days = 0
        if days < 1:
            raise RegistryError("CONNECT-INVALID", "retention of the journal copy in days")
        targets.append(
            S3Target(
                http,
                endpoint=url,
                bucket=bucket,
                region=env.get("CONNECT_WORM_S3_REGION", "us-east-1"),
                access_key=access,
                secret_key=secret,
                prefix=env.get("CONNECT_WORM_S3_PREFIX", "journal/"),
                retention_days=days,
            )
        )
    return targets


def export_every(args: list[str], env: Mapping[str, str]) -> float | None:
    """Seconds between exports: `--every N` or `CONNECT_WORM_EVERY_S`; None runs once."""
    raw = env.get("CONNECT_WORM_EVERY_S", "") or None
    if args:
        if len(args) != 2 or args[0] != "--every":  # noqa: PLR2004
            raise RegistryError("CONNECT-INVALID", "usage: export-journal [--every SECONDS]")
        raw = args[1]
    if raw is None:
        return None
    try:
        every = float(raw)
    except ValueError:
        every = 0.0
    if every <= 0:
        raise RegistryError("CONNECT-INVALID", "the export interval must be above 0 s")
    return every


async def _export_once(store: DbStore, targets: list[WormTarget], signer: Signer) -> list[str]:
    """One export to every target; the lines of its outcome, failures start with `!`."""
    lines: list[str] = []
    async with store.export_lock() as mine:
        if not mine:
            return ["another export runs, skipped"]
        for target in targets:
            try:
                names = await export_journal(store, target, signer)
            except (RegistryError, OSError, httpx.HTTPError) as exc:
                lines.append(f"!{target.name}: {exc}")
                continue
            seq, _ = await store.export_cursor(target.name)
            lines.append(f"{target.name}: {len(names)} batches written, copied up to entry {seq}")
    return lines


async def export_command(
    env: Mapping[str, str], *, every: float | None = None, stop: asyncio.Event | None = None
) -> int:
    """`export-journal [--every N]`: copy new entries to every write-once target.

    Once: prints one line per target, exit 1 on any failure. With an
    interval it runs until SIGTERM (or `stop`) and logs one line per target
    and run (`journal export ok target=...` or `journal export failed
    target=...`); `CONNECT_WORM_MAX_FAILURES` failed runs in a row end it
    with exit 1. Only one process exports at a time (advisory lock).
    """
    async with httpx.AsyncClient() as probe:
        configured = bool(worm_targets_from_env(env, probe))
    if not configured:
        print("no journal storage configured (CONNECT_WORM_*)")  # noqa: T201
        # As a service without a storage the copy is switched off and stops;
        # kritis needs the copy, and a single run was asked for one.
        return 0 if every is not None and profile_of(env) != "kritis" else 1
    store = await DbStore.connect(env["CONNECT_DB_URL"], max_size=3)
    try:
        async with httpx.AsyncClient() as http:
            targets = worm_targets_from_env(env, http)
            signer = await signer_from_env(env, store)
            if every is None:
                lines = await _export_once(store, targets, signer)
                for line in lines:
                    print(line.removeprefix("!"))  # noqa: T201
                return 1 if any(x.startswith("!") for x in lines) else 0

            async def once() -> bool:
                lines = await _export_once(store, targets, signer)
                for line in lines:
                    name, _, rest = line.removeprefix("!").partition(": ")
                    if line.startswith("!"):
                        export_log.error("journal export failed target=%s reason=%s", name, rest)
                    elif rest:
                        export_log.info("journal export ok target=%s %s", name, rest)
                    else:
                        export_log.info("journal export %s", name)
                return not any(x.startswith("!") for x in lines)

            stats = await export_loop(
                once,
                every=every,
                stop=stop or asyncio.Event(),
                max_failures=int(env.get("CONNECT_WORM_MAX_FAILURES", "0") or "0"),
            )
            export_log.info(
                "journal export stopped runs=%d failures=%d", stats.runs, stats.failures
            )
            return 1 if stats.gave_up else 0
    finally:
        await store.pool.close()


async def export_service(env: Mapping[str, str], every: float) -> int:
    """The export as a long-running process: SIGTERM and SIGINT end it after the current run."""
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    return await export_command(env, every=every, stop=stop)


async def init_keys_command(env: Mapping[str, str]) -> int:
    """`init-pkcs11-keys`: one step of the key ceremony; makes both keys in the token.

    Prints key labels and ids only. Refuses when either key exists already.
    """
    key = env.get("CONNECT_PKCS11_KEY_LABEL", "papaia-connect")
    journal = env.get("CONNECT_PKCS11_JOURNAL_KEY_LABEL", "papaia-connect-journal")
    if key == journal:
        print("no keys created: the master key and the journal key must differ in their labels")  # noqa: T201
        return 1
    try:
        from papaia_connect.hsm import create_keys  # noqa: PLC0415 - optional extra

        kids = await create_keys(_pkcs11_token(env), key, journal)
    except (RegistryError, ImportError) as exc:
        print(f"no keys created: {exc}")  # noqa: T201
        return 1
    for kid in kids:
        print(f"created in the token: {kid}")  # noqa: T201
    return 0


async def verify_export_command(env: Mapping[str, str]) -> int:
    """`verify-export`: read every copy back and compare it with the database."""
    store = await DbStore.connect(env["CONNECT_DB_URL"], max_size=2)
    failed = False
    try:
        async with httpx.AsyncClient() as http:
            targets = worm_targets_from_env(env, http)
            signer = await signer_from_env(env, store)
            journal = await store.journal()
            for target in targets:
                result = await verify_export(target, signer, journal)
                print(f"{target.name}: {result}")  # noqa: T201
                failed = failed or not result.ok
    finally:
        await store.pool.close()
    return 1 if failed or not targets else 0


async def rotate_keys(registry: Registry) -> int:
    """The key change with its outcome on one line: counts and key ids, never a value."""
    try:
        count, retired = await registry.rotate_keys()
    except RegistryError as exc:
        print(f"keys not changed: {exc}")  # noqa: T201
        return 1
    gone = f", retired: {', '.join(retired)}" if retired else ""
    print(f"{count} credentials re-encrypted under {registry.keys.active}{gone}")  # noqa: T201
    return 0


async def rotate_keys_command(env: Mapping[str, str]) -> int:
    """`rotate-keys`: new master key, every credential sealed again, old keys removed."""
    store = await DbStore.connect(env["CONNECT_DB_URL"], max_size=2)
    try:
        async with httpx.AsyncClient() as http:
            keys = await keys_from_env(env, store, http)
            signer = await signer_from_env(env, store)
            return await rotate_keys(Registry(store, keys, services=(), signer=signer))
    finally:
        await store.pool.close()


EXPORT_FORMAT = "papaia.connect-export/1"


async def export_exit(store: Store) -> dict[str, Any]:
    """Targets, accounts, Microsoft applications and mandates: `schemas/connect-export-1.json`.

    Credentials are not part of it, neither clear nor sealed: there is no way
    to take them out of the registry.
    """
    accounts = await store.accounts()
    return {
        "format": EXPORT_FORMAT,
        "exported_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "targets": [
            {
                "id": t.id,
                "protocol": t.protocol,
                "host": t.host,
                "port": t.port,
                "tls": t.tls,
                "kind": t.kind,
                "max_class": t.max_class,
                "groups": list(t.groups),
                "state": t.state,
                "proposed_by": t.proposed_by,
                "approved_by": t.approved_by,
            }
            for t in await store.targets()
        ],
        "accounts": [
            {
                "id": a.id,
                "target": a.target_id,
                "owner": a.owner,
                "label": a.label,
                "username": a.username,
                "path": a.path,
                "services": list(a.services),
                "created_by": a.created_by,
                **(
                    {"application": a.application, "resources": a.resources}
                    if a.application
                    else {}
                ),
            }
            for a in accounts
        ],
        "applications": [
            {
                "id": app.id,
                "tenant_id": app.tenant_id,
                "client_id": app.client_id,
                "target": app.target_id,
                "cloud": app.cloud,
                "assertion_format": app.assertion_format,
                "kind": app.kind,
                "created_by": app.created_by,
            }
            for app in await store.applications()
        ],
        "connections": [
            {
                "account": g.account_id,
                "application": g.application,
                "person": g.person,
                "state": g.state,
                "mode": g.mode,
                "classes": list(g.classes),
                "identity_fixed": g.confirmed,
                "connected_at": datetime.fromtimestamp(g.connected_at, UTC).isoformat(
                    timespec="seconds"
                ),
                "last_ok_at": datetime.fromtimestamp(g.last_ok_at, UTC).isoformat(
                    timespec="seconds"
                ),
            }
            for g in await store.grants()
        ],
        "mandates": [
            {
                "account": account,
                "service": service,
                "expires_at": None
                if expires is None
                else datetime.fromtimestamp(expires, UTC).isoformat(timespec="seconds"),
            }
            for account, service, expires in await store.mandates([a.id for a in accounts])
        ],
    }


async def export_exit_command(env: Mapping[str, str], args: list[str]) -> int:
    """`export-exit --out FILE`: write the export to a new file only its owner reads."""
    if len(args) != 2 or args[0] != "--out":  # noqa: PLR2004
        print("usage: export-exit --out FILE")  # noqa: T201
        return 2
    store = await DbStore.connect(env["CONNECT_DB_URL"], max_size=2)
    try:
        exported = await export_exit(store)
    finally:
        await store.pool.close()
    try:
        fd = os.open(args[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        print(f"not exported: {type(exc).__name__}")  # noqa: T201
        return 1
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(exported, f, ensure_ascii=False, indent=1)
    print(f"{len(exported['accounts'])} accounts, {len(exported['targets'])} targets exported")  # noqa: T201
    return 0


REMOVE_USAGE = (
    "usage: remove-person SUBJECT [--dry-run]\n"
    "       remove-person SUBJECT --confirm --operator NAME --reason TEXT"
)
REMOVE_FLAGS = {"--dry-run": False, "--confirm": False, "--operator": True, "--reason": True}


def _removal_args(
    args: list[str], valid_name: Callable[[str], str]
) -> tuple[str, dict[str, str]] | None:
    """(name, options) of a removal command, or None when they do not fit.

    Every option once; `--confirm` needs operator and reason and excludes
    `--dry-run`; name, operator and reason are checked as the removal checks them.
    """
    if not args:
        return None
    name, rest, options = args[0], args[1:], {}
    while rest:
        flag = rest.pop(0)
        if flag not in REMOVE_FLAGS or flag in options:
            return None
        if REMOVE_FLAGS[flag]:
            if not rest:
                return None
            options[flag] = rest.pop(0)
        else:
            options[flag] = ""
    if "--confirm" in options and (
        "--dry-run" in options or not {"--operator", "--reason"} <= set(options)
    ):
        return None
    try:
        valid_name(name)
        if "--operator" in options:
            valid_operator(options["--operator"])
        if "--reason" in options:
            valid_reason(options["--reason"])
    except RegistryError:
        return None
    return name, options


def remove_person_args(args: list[str]) -> tuple[str, dict[str, str]] | None:
    """(subject, options) of `remove-person`, or None when they do not fit."""
    return _removal_args(args, valid_subject)


async def remove_person(store: Store, signer: Signer, args: list[str]) -> int:
    """`remove-person`: a dry run unless confirmed; prints counts and ids, never a value."""
    parsed = remove_person_args(args)
    if parsed is None:
        print(REMOVE_USAGE)  # noqa: T201
        return 2
    subject, options = parsed
    if "--confirm" not in options:
        planned = await plan_removal(store, subject)
        if planned.empty:
            print(f"nothing to remove for {subject}")  # noqa: T201
            return 0
        print(f"dry run, nothing removed: {planned.counts()}")  # noqa: T201
        for account_id in planned.accounts:
            print(f"  remove account {account_id}")  # noqa: T201
        for account_id in planned.kept:
            print(f"  kept team account {account_id} (shared or added by another person)")  # noqa: T201
        print("to remove: add --confirm --operator NAME --reason TEXT")  # noqa: T201
        return 0
    try:
        removal = await remove(
            store, signer, subject, operator=options["--operator"], reason=options["--reason"]
        )
    except RegistryError as exc:
        print(f"not removed: {exc}")  # noqa: T201
        return 1
    if removal.empty:
        print(f"nothing to remove for {subject}")  # noqa: T201
        return 0
    print(f"removed: {removal.counts()}; kept team accounts: {len(removal.kept)}")  # noqa: T201
    return 0


async def _with_owner_login(
    env: Mapping[str, str],
    command_name: str,
    run: Callable[[Store, Signer], Coroutine[Any, Any, int]],
) -> int:
    """A removal with the owner's login, as `migrate`; the signer of the journal marks."""
    if not env.get(OWNER_URL):
        print(f"not removed: {command_name} runs with the owner's login; set {OWNER_URL}")  # noqa: T201
        return 1
    try:
        store = await DbStore.connect(env[OWNER_URL], max_size=2)
    except (OSError, asyncpg.PostgresError) as exc:
        print(f"not removed: database not reachable ({type(exc).__name__})")  # noqa: T201
        return 1
    try:
        signer = await signer_from_env(env, store)
        return await run(store, signer)
    except RegistryError as exc:
        print(f"not removed: {exc}")  # noqa: T201
        return 1
    finally:
        await store.pool.close()


async def remove_person_command(env: Mapping[str, str], args: list[str]) -> int:
    """`remove-person` with the owner's login; arguments are checked first."""
    if remove_person_args(args) is None:
        print(REMOVE_USAGE)  # noqa: T201
        return 2
    return await _with_owner_login(
        env, "remove-person", lambda store, signer: remove_person(store, signer, args)
    )


REMOVE_SERVICE_USAGE = (
    "usage: remove-service SERVICE [--dry-run]\n"
    "       remove-service SERVICE --confirm --operator NAME --reason TEXT\n"
    "SERVICE is the name in CONNECT_SERVICE_CLIENTS (flow), not the module (papaia-flow)."
)


def persons_have_their_service(persons: PersonsConfig, services: Iterable[str]) -> bool:
    """False, with a warning, when connections of persons are on and the service `m365-connect`
    is not configured: every start of a connection is then refused."""
    if not persons.on or M365_SERVICE in set(services):
        return True
    start_log.warning(
        "CONNECT_M365_PERSONS is on, but the service m365-connect is not configured "
        "(CONNECT_SERVICE_CLIENTS or CONNECT_DELEGATE_CLIENTS): no connection can be made"
    )
    return False


def configured_services(env: Mapping[str, str]) -> frozenset[str]:
    """The services the installation still maps a client or a gate to."""
    return frozenset(
        service
        for name in ("CONNECT_SERVICE_CLIENTS", "CONNECT_DELEGATE_CLIENTS")
        for service in _pairs(env.get(name, "")).values()
    )


async def remove_service(
    store: Store, signer: Signer, args: list[str], *, configured: frozenset[str]
) -> int:
    """`remove-service`: a dry run unless confirmed; prints counts and ids, never a value.

    A service the installation still maps a client to is not removed: persons
    and administrators could give it accounts again.
    """
    parsed = _removal_args(args, valid_service)
    if parsed is None:
        print(REMOVE_SERVICE_USAGE)  # noqa: T201
        return 2
    service, options = parsed
    still = (
        f"{service} is still configured (CONNECT_SERVICE_CLIENTS or CONNECT_DELEGATE_CLIENTS);"
        " take it out and restart the registry first"
    )
    if "--confirm" not in options:
        planned = await plan_service_removal(store, service)
        if planned.empty:
            print(f"nothing to remove for service {service}")  # noqa: T201
            return 0
        print(f"dry run, nothing removed: {planned.counts()}")  # noqa: T201
        for account_id in planned.accounts:
            print(f"  remove account {account_id}")  # noqa: T201
        for account_id in planned.unbound:
            print(f"  take the service from account {account_id}")  # noqa: T201
        if service in configured:
            print(f"a confirmed run is refused: {still}")  # noqa: T201
        if planned.refusal():
            print(f"a confirmed run is refused: {planned.refusal()}")  # noqa: T201
        print("to remove: add --confirm --operator NAME --reason TEXT")  # noqa: T201
        return 0
    if service in configured:
        print(f"not removed: {still}")  # noqa: T201
        return 1
    try:
        removal = await remove_held_by_service(
            store, signer, service, operator=options["--operator"], reason=options["--reason"]
        )
    except RegistryError as exc:
        print(f"not removed: {exc}")  # noqa: T201
        return 1
    if removal.empty:
        print(f"nothing to remove for service {service}")  # noqa: T201
        return 0
    print(f"removed: {removal.counts()}")  # noqa: T201
    return 0


END_CONNECTIONS_USAGE = (
    "usage: end-connections SERVICE [--dry-run]\n"
    "       end-connections SERVICE --confirm --operator NAME --reason TEXT\n"
    "Ends every connection of persons to Microsoft 365 that hangs on SERVICE (m365-connect)."
)


async def end_service_connections(store: Store, signer: Signer, args: list[str]) -> int:
    """`end-connections`: a dry run unless confirmed; prints counts and ids, never a value."""
    parsed = _removal_args(args, valid_service)
    if parsed is None:
        print(END_CONNECTIONS_USAGE)  # noqa: T201
        return 2
    service, options = parsed
    if "--confirm" not in options:
        planned = await plan_end_connections(store, service)
        if not planned:
            print(f"no connections to end for service {service}")  # noqa: T201
            return 0
        print(f"dry run, nothing ended: {len(planned)} connections")  # noqa: T201
        for account_id in planned:
            print(f"  end connection {account_id}")  # noqa: T201
        print("to end: add --confirm --operator NAME --reason TEXT")  # noqa: T201
        return 0
    try:
        ended = await end_connections(
            store, signer, service, operator=options["--operator"], reason=options["--reason"]
        )
    except RegistryError as exc:
        print(f"not ended: {exc}")  # noqa: T201
        return 1
    print(f"ended: {len(ended)} connections" if ended else f"no connections to end for {service}")  # noqa: T201
    return 0


async def end_connections_command(env: Mapping[str, str], args: list[str]) -> int:
    """`end-connections` with the owner's login; arguments are checked first."""
    if _removal_args(args, valid_service) is None:
        print(END_CONNECTIONS_USAGE)  # noqa: T201
        return 2
    return await _with_owner_login(
        env,
        "end-connections",
        lambda store, signer: end_service_connections(store, signer, args),
    )


async def remove_service_command(env: Mapping[str, str], args: list[str]) -> int:
    """`remove-service` with the owner's login; arguments are checked first."""
    if _removal_args(args, valid_service) is None:
        print(REMOVE_SERVICE_USAGE)  # noqa: T201
        return 2
    configured = configured_services(env)
    return await _with_owner_login(
        env,
        "remove-service",
        lambda store, signer: remove_service(store, signer, args, configured=configured),
    )


RESOURCES_USAGE = (
    "usage: m365-resources check\n"
    "       m365-resources lift [--confirm --operator NAME --reason TEXT]"
)


async def resources_command(env: Mapping[str, str], args: list[str]) -> int:
    """`m365-resources`: find the stored `resources` of the older form, lift what is safe."""
    confirmed = (
        len(args) == LIFT_ARGS
        and args[:3:2] == ["lift", "--operator"]
        and args[1] == "--confirm"
        and args[4] == "--reason"
    )
    if args not in (["check"], ["lift"]) and not (args[:1] == ["lift"] and confirmed):
        print(RESOURCES_USAGE)  # noqa: T201
        return 2
    if not env.get(OWNER_URL):
        print(f"not done: m365-resources runs with the owner's login; set {OWNER_URL}")  # noqa: T201
        return 1
    try:
        store = await DbStore.connect(env[OWNER_URL], max_size=2)
    except (OSError, asyncpg.PostgresError) as exc:
        print(f"not done: database not reachable ({type(exc).__name__})")  # noqa: T201
        return 1
    try:
        findings = await scan_resources(store)
        for f in findings:
            if f.kind != CURRENT:
                print(f"{f.account} {f.kind}")  # noqa: T201
        print(" ".join(f"{k}={n}" for k, n in counts(findings).items()))  # noqa: T201
        if args[0] == "lift" and confirmed:
            done = await lift_resources(
                store,
                await signer_from_env(env, store),
                operator=args[3],
                reason=args[5],
            )
            print(f"lifted to version 1: {len(done)} accounts")  # noqa: T201
        elif args[0] == "lift":
            print("dry run, nothing done: add --confirm --operator NAME --reason TEXT")  # noqa: T201
        return 0
    except RegistryError as exc:
        print(f"not done: {exc}")  # noqa: T201
        return 1
    finally:
        await store.pool.close()


LIFT_ARGS = 6

PERSONS_USAGE = (
    "usage: m365-persons status\n"
    "       m365-persons lock [--confirm --operator NAME --reason TEXT]\n"
    "       m365-persons resume --operator NAME --reason TEXT"
)


def persons_args(args: list[str]) -> tuple[str, dict[str, str]] | None:
    """(action, options) of `m365-persons`, or None when they do not fit."""
    if not args or args[0] not in ("status", "lock", "resume"):
        return None
    action, rest, options = args[0], args[1:], {}
    while rest:
        flag = rest.pop(0)
        if flag not in ("--confirm", "--operator", "--reason") or flag in options:
            return None
        if flag == "--confirm":
            options[flag] = ""
        elif rest:
            options[flag] = rest.pop(0)
        else:
            return None
    named = {"--operator", "--reason"} <= set(options)
    if (
        (action == "status" and options)
        or (action == "resume" and (not named or "--confirm" in options))
        or (action == "lock" and options and ("--confirm" not in options or not named))
    ):
        return None
    try:
        if "--operator" in options:
            valid_operator(options["--operator"])
        if "--reason" in options:
            valid_reason(options["--reason"])
    except RegistryError:
        return None
    return action, options


async def persons_command(env: Mapping[str, str], args: list[str]) -> int:
    """`m365-persons`: the lock on the connections of persons, with the owner's login."""
    parsed = persons_args(args)
    if parsed is None:
        print(PERSONS_USAGE)  # noqa: T201
        return 2
    if not env.get(OWNER_URL):
        print(f"not done: m365-persons runs with the owner's login; set {OWNER_URL}")  # noqa: T201
        return 1
    action, options = parsed
    try:
        store = await DbStore.connect(env[OWNER_URL], max_size=2)
    except (OSError, asyncpg.PostgresError) as exc:
        print(f"not done: database not reachable ({type(exc).__name__})")  # noqa: T201
        return 1
    try:
        locked, connections, processes = await person_lock.status(store)
        if action == "status":
            state = "locked" if locked else "not locked"
            print(f"{state}: {connections} connections, {processes} processes not finished")  # noqa: T201
            return 0
        if action == "lock" and "--confirm" not in options:
            print(  # noqa: T201
                f"dry run, nothing done: lock deletes the token of {connections} connections"
                f" and {processes} processes\nto lock: add --confirm --operator NAME --reason TEXT"
            )
            return 0
        signer = await signer_from_env(env, store)
        now = time.time()
        if action == "lock":
            done = await person_lock.lock(
                store, signer, operator=options["--operator"], reason=options["--reason"], now=now
            )
            print(f"locked: {done[0]} connections, {done[1]} processes")  # noqa: T201
        else:
            await person_lock.resume(
                store, signer, operator=options["--operator"], reason=options["--reason"], now=now
            )
            print("resumed: every person connects again; the hold of the service is separate")  # noqa: T201
        return 0
    except RegistryError as exc:
        print(f"not done: {exc}")  # noqa: T201
        return 1
    finally:
        await store.pool.close()


# --- signing keys of the target m365 -----------------------------------------

SIGN_ENV = "CONNECT_M365_SIGN_TOKEN_FILE"
MANAGER_ENV = "CONNECT_M365_MANAGER_TOKEN_FILE"
MANAGER_PKCS11_ENV = "CONNECT_M365_MANAGER_PKCS11_PIN_FILE"


class SigningUnavailableError(RegistryError):
    """The configured key provider cannot hold signing keys (a state of the installation,
    not a fault of a secret or a token: the rest of the registry is unaffected)."""


def check_signing_provider(env: Mapping[str, str]) -> str:
    """The key provider that holds signing keys, or `SigningUnavailableError`.

    The provider `file` cannot hold such a key (a file can be read) and is refused; the
    profile `kritis` takes `pkcs11` only. The creation of an application asks this too, so
    that no application exists that could not be signed for.
    """
    kind = env.get("CONNECT_KEY_PROVIDER", "file")
    if kind == "file":
        raise SigningUnavailableError(
            "CONNECT-KEYS",
            "the key provider file cannot hold signing keys for m365; use openbao or pkcs11",
        )
    if kind == "openbao" and profile_of(env) == "kritis":
        raise SigningUnavailableError(
            "CONNECT-KEYS", "critical infrastructure signs in a hardware module"
        )
    return kind


async def assertion_keys_from_env(
    env: Mapping[str, str], *, manager: bool = False
) -> tuple[CeremonyKeys, str]:
    """The key service of the signing keys and its name (`openbao` or `pkcs11`).

    The provider is checked by `check_signing_provider`. The running service
    takes its own credentials (`CONNECT_M365_SIGN_TOKEN_FILE`), never those of
    the AES and HMAC path; the manager's credentials belong to the ceremony
    command and a service that holds them does not start.
    """
    kind = check_signing_provider(env)
    if not manager and (env.get(MANAGER_ENV) or env.get(MANAGER_PKCS11_ENV)):
        raise RegistryError(
            "CONNECT-INVALID",
            f"{MANAGER_ENV} and {MANAGER_PKCS11_ENV} belong to the ceremony command;"
            " remove them from the service",
        )
    if kind == "openbao":
        name = MANAGER_ENV if manager else SIGN_ENV
        if not env.get(name):
            raise RegistryError("CONNECT-KEYS", f"{name} is not set")
        return (
            OpenBaoRsa(
                httpx.AsyncClient(base_url=env.get("CONNECT_OPENBAO_URL", "")),
                token=_secret_file(env[name]),
            ),
            kind,
        )
    if kind == "pkcs11":
        from papaia_connect.hsm import Pkcs11Rsa  # noqa: PLC0415 - optional extra

        own = (
            {**env, "CONNECT_PKCS11_PIN_FILE": env[MANAGER_PKCS11_ENV]}
            if (manager and env.get(MANAGER_PKCS11_ENV))
            else env
        )
        # Under `kritis` a key the module does not limit to the two mechanisms is refused.
        strict = profile_of(env) == "kritis"
        return await Pkcs11Rsa.open(_pkcs11_token(own), ceremony=manager, strict=strict), kind
    raise RegistryError("CONNECT-KEYS", f"unknown key provider {kind}")


def signing_factory(env: Mapping[str, str]) -> Callable[[], Awaitable[Signing]]:
    """How the running service gets the signing of the target m365.

    Called at the start when an application exists, and on the first use otherwise
    (nothing of it runs in an installation without the target). It builds the service
    part of the key provider, which refuses a service that holds the manager's
    credentials, and takes the quota and the platform halt from the environment.
    """

    async def build() -> Signing:
        keys, provider = await assertion_keys_from_env(env, manager=False)
        quota = quota_from_env(env, profile_of(env))
        try:
            halt = HaltGuard.from_env(env)
        except ValueError:
            raise RegistryError("CONNECT-INVALID", "PAPAIA_HALT_DIR") from None
        return Signing(keys, provider, quota, halt=halt)

    return build


async def start_signing(
    registry: Registry, store: Store, build: Callable[[], Awaitable[Signing]]
) -> None:
    """Set the signing up at the start when a Microsoft application exists; else leave it.

    The manager's credentials are refused here (the service does not start). A provider
    that cannot hold signing keys (`file`, the default; `openbao` under the profile
    `kritis`) does not stop the start either: the rest of the registry runs, every hand-over
    for m365 is refused with `CONNECT-KEYS` and the signing is reported as not configured
    (the promise that `kritis` takes `pkcs11` only holds because nothing is signed and
    nothing can be created, and a change of profile must not take the other accounts of the
    registry down). A key that fails its check does not stop
    the start: it is refused at every use, counted, and checked again.
    """
    if not await store.applications():
        return
    try:
        registry.signing = await build()
    except SigningUnavailableError as exc:
        start_log.error(
            "m365 is not served: %s; applications exist, so every hand-over for m365 is refused"
            " until the key provider is changed and the service restarted",
            exc,
        )
        return
    except RegistryError as exc:
        start_log.error("not started: %s", exc)
        raise SystemExit(1) from None
    except (OSError, ValueError) as exc:  # a token file that is missing or unreadable
        start_log.error(
            "not started: the signing keys of m365 cannot be set up: %s", type(exc).__name__
        )
        raise SystemExit(1) from None
    failed = await registry.signing.verify_all(await store.assertion_keys())
    if failed:
        start_log.error("%d signing key(s) failed their check at the start", failed)


KEY_USAGE = (
    "usage: m365-key list [APPLICATION]\n"
    "       m365-key certificate APPLICATION VERSION\n"
    "       m365-key create APPLICATION\n"
    "       m365-key activate APPLICATION VERSION\n"
    "       m365-key retire APPLICATION VERSION\n"
    "       m365-key csr APPLICATION VERSION\n"
    "       m365-key resume APPLICATION adopt|retire\n"
    "       m365-key lost APPLICATION\n"
    "  lost marks the versions as lost when the key service no longer holds them; the next\n"
    "  create then makes a new key (a new generation)\n"
    "  retire takes --db-only for a version the key service cannot retire (remove its\n"
    "  certificate at Microsoft first). create, activate, retire, csr and resume are a\n"
    "  dry run; to carry one out add\n"
    "  --confirm --operator NAME --reason TEXT"
)
# Positional arguments of each subcommand (the last of `list` is optional).
KEY_COMMANDS = {
    "list": (0, 1),
    "certificate": (2, 2),
    "create": (1, 1),
    "resume": (2, 2),
    "lost": (1, 1),
} | {name: (2, 2) for name in ("activate", "retire", "csr")}
KEY_STEPS = ("create", "activate", "retire", "csr", "resume", "lost")


def key_args(args: list[str]) -> tuple[str, list[str], dict[str, str]] | None:
    """(subcommand, positional arguments, options) of `m365-key`, or None when they do not fit.

    Options only for the four steps, each once; `--confirm` needs operator and
    reason and excludes `--dry-run`. Application, version, operator and reason
    are checked as the ceremony checks them.
    """
    if not args or args[0] not in KEY_COMMANDS:
        return None
    sub, rest = args[0], list(args[1:])
    positional: list[str] = []
    options: dict[str, str] = {}
    while rest:
        item = rest.pop(0)
        if not item.startswith("--"):
            positional.append(item)
        elif sub == "retire" and item == "--db-only" and item not in options:
            options[item] = ""
        elif sub in KEY_STEPS and item in REMOVE_FLAGS and item not in options:
            if REMOVE_FLAGS[item]:
                if not rest:
                    return None
                options[item] = rest.pop(0)
            else:
                options[item] = ""
        else:
            return None
    low, high = KEY_COMMANDS[sub]
    if not low <= len(positional) <= high:
        return None
    if "--confirm" in options and (
        "--dry-run" in options or not {"--operator", "--reason"} <= set(options)
    ):
        return None
    try:
        if positional and not APPLICATION.fullmatch(positional[0]):
            return None
        if sub == "resume":
            if len(positional) == 2 and positional[1] not in ("adopt", "retire"):  # noqa: PLR2004
                return None
        elif len(positional) == 2 and not (positional[1].isdecimal() and int(positional[1]) > 0):  # noqa: PLR2004
            return None
        if "--operator" in options:
            valid_operator(options["--operator"])
        if "--reason" in options:
            valid_reason(options["--reason"])
    except RegistryError:
        return None
    return sub, positional, options


def _print_step(step: Step, *, done: bool, file: TextIO | None = None) -> None:
    for line in step.lines:
        print(line.replace("would ", "") if done else line, file=file)  # noqa: T201
    if not done:
        print("to carry it out: add --confirm --operator NAME --reason TEXT", file=file)  # noqa: T201


def _print_certificate(key: Any, cert: Any) -> None:
    """The certificate for the portal: only the PEM block on the standard output, so that it
    can be redirected into a file as it is; everything else is on the error output."""
    _print_thumbprints(
        cert, f"application {key.application}, version {key.version}, state {key.state}"
    )
    print(cert.pem, end="")  # noqa: T201


def _print_thumbprints(cert: Any, head: str) -> None:
    """The public fingerprints an operator compares in the portal and in the setup."""
    note = sys.stderr
    print(head, file=note)  # noqa: T201
    print(f"valid until {cert.not_after:%Y-%m-%d}", file=note)  # noqa: T201
    print(f"thumbprint SHA-1 (hex, as the portal shows it): {cert.sha1_hex}", file=note)  # noqa: T201
    print(f"thumbprint SHA-256 (hex): {cert.sha256_hex}", file=note)  # noqa: T201
    print(f"x5t: {cert.sha1}", file=note)  # noqa: T201
    print(f"x5t#S256: {cert.sha256}", file=note)  # noqa: T201


async def m365_key(
    store: Store, signer: Signer | None, keys: CeremonyKeys | None, provider: str, parsed: Any
) -> int:
    """One `m365-key` subcommand over an open store; refuses with a message, never a value."""
    sub, positional, options = parsed
    if sub == "list":
        for key in await store.assertion_keys(positional[0] if positional else None):
            print(  # noqa: T201
                f"{key.application} v{key.version} {key.state} {key.provider} {key.label}"
                f" (key version {key.inner_version}, generation {key.generation})"
                f" until {key.not_after:%Y-%m-%d} x5t#S256 {key.thumbprint_sha256}"
            )
        return 0
    if sub == "certificate":
        print_args = await certificate_of(store, positional[0], int(positional[1]))
        _print_certificate(*print_args)
        return 0
    if keys is None:
        raise RegistryError("CONNECT-KEYS", "no key service")
    ceremony = Ceremony(store, keys, provider, signer)
    who = {
        "operator": options.get("--operator", ""),
        "reason": options.get("--reason", ""),
        "confirm": "--confirm" in options,
    }
    done = who["confirm"]
    if sub == "create":
        step, cert = await ceremony.create_version(positional[0], **who)
        _print_step(step, done=bool(done), file=sys.stderr)  # the PEM alone is on stdout
        if cert is not None:
            _print_thumbprints(cert, f"application {positional[0]}, new version {step.version}")
            print(cert.pem, end="")  # noqa: T201
        return 0
    if sub == "lost":
        step, _ = await ceremony.lost(positional[0], **who)
        _print_step(step, done=bool(done))
        return 0
    if sub == "resume":
        _print_step(
            await ceremony.resume(positional[0], action=positional[1], **who), done=bool(done)
        )
        return 0
    version = int(positional[1])
    if sub == "csr":
        step, pem = await ceremony.request(positional[0], version, **who)
        _print_step(step, done=bool(done), file=sys.stderr)
        if pem is not None:
            print(pem, end="")  # noqa: T201
        return 0
    if sub == "retire":
        step = await ceremony.retire(positional[0], version, **who, db_only="--db-only" in options)
    else:
        step = await ceremony.activate(positional[0], version, **who)
    _print_step(step, done=bool(done))
    return 0


async def m365_key_command(env: Mapping[str, str], args: list[str]) -> int:
    """`m365-key` with the owner's login and the manager's credentials of the key service.

    The step is a dry run unless confirmed. Arguments are checked first; no
    URL, token or PIN is ever printed.
    """
    parsed = key_args(args)
    if parsed is None:
        print(KEY_USAGE)  # noqa: T201
        return 2
    if not env.get(OWNER_URL):
        print(f"not done: m365-key runs with the owner's login; set {OWNER_URL}")  # noqa: T201
        return 1
    try:
        store = await DbStore.connect(env[OWNER_URL], max_size=2)
    except (OSError, asyncpg.PostgresError) as exc:
        print(f"not done: database not reachable ({type(exc).__name__})")  # noqa: T201
        return 1
    try:
        keys: CeremonyKeys | None = None
        provider = ""
        if parsed[0] in KEY_STEPS:
            keys, provider = await assertion_keys_from_env(env, manager=True)
        signer = await signer_from_env(env, store) if "--confirm" in parsed[2] else None
        return await m365_key(store, signer, keys, provider, parsed)
    except RegistryError as exc:
        print(f"not done: {exc}")  # noqa: T201
        return 1
    except (OSError, KeyError) as exc:  # a token or PIN file that is missing or unreadable
        print(f"not done: a credential of the key service cannot be read ({type(exc).__name__})")  # noqa: T201
        return 1
    finally:
        await store.pool.close()


def command(args: list[str], env: Mapping[str, str]) -> int | None:
    """The exit code of a command of the operator; None when the service is to start."""
    if args == ["init-pkcs11-keys"]:
        return asyncio.run(init_keys_command(env))
    if args == ["verify-journal"]:
        return asyncio.run(verify_command(env))
    if args[:1] == ["export-journal"]:
        every = export_every(args[1:], env)
        if every is None:
            return asyncio.run(export_command(env))
        return asyncio.run(export_service(env, every))
    if args == ["verify-export"]:
        return asyncio.run(verify_export_command(env))
    if args == ["rotate-keys"]:
        return asyncio.run(rotate_keys_command(env))
    if args[:1] == ["export-exit"]:
        return asyncio.run(export_exit_command(env, args[1:]))
    if args == ["migrate"]:
        return asyncio.run(migrate_command(env))
    if args[:1] == ["remove-person"]:
        return asyncio.run(remove_person_command(env, args[1:]))
    if args[:1] == ["end-connections"]:
        return asyncio.run(end_connections_command(env, args[1:]))
    if args[:1] == ["remove-service"]:
        return asyncio.run(remove_service_command(env, args[1:]))
    if args[:1] == ["m365-resources"]:
        return asyncio.run(resources_command(env, args[1:]))
    if args[:1] == ["m365-persons"]:
        return asyncio.run(persons_command(env, args[1:]))
    if args[:1] == ["m365-key"]:
        return asyncio.run(m365_key_command(env, args[1:]))
    return None


async def service_store(env: Mapping[str, str], dsn: str) -> DbStore:
    """The serving process's database, after the checks of its login; exit 1 on refusal."""
    try:
        _no_owner_url(env)
    except RegistryError as exc:
        start_log.error("not started: %s", exc)
        raise SystemExit(1) from None
    store = await DbStore.connect(dsn)
    try:
        if await check_service_login(env, store):
            # Development with one login: the service is the owner anyway.
            await migrate(dsn)
    except (RegistryError, MigrationError) as exc:
        await store.pool.close()
        start_log.error("not started: %s", exc)
        raise SystemExit(1) from None
    return store


def installed_accounts(env: Mapping[str, str], *, path: str | Path = NAMES_FILE) -> ServiceAccounts:
    """The service accounts of the platform and of installed add-ons; exit 1 when the
    installation register of the core is not accepted."""
    catalog = Path(env.get("CONNECT_PLATFORM_CATALOG", "") or CATALOG_PATH)
    try:
        return ServiceAccounts(read_installed(path, also=catalog))
    except RegistryError as exc:
        start_log.error("not started: %s", exc)
        raise SystemExit(1) from None


def checked_hold_callers(
    env: Mapping[str, str],
    services: Mapping[str, str],
    gates: Mapping[str, str],
    known_accounts: ServiceAccounts = PLATFORM_ACCOUNTS,
) -> frozenset[str]:
    """`CONNECT_HOLD_CALLERS` as a set; exit 1 with a clear message on an entry that names a
    service account no register lists, a service this registry does not have, or a service
    the account does not belong to."""
    try:
        return parse_hold_callers(
            env.get("CONNECT_HOLD_CALLERS", ""),
            services=set(services.values()) | set(gates.values()),
            is_account=lambda name: known_accounts.account(name) is not None,
            belongs=known_accounts.belongs_to,
        )
    except RegistryError as exc:
        start_log.error("not started: %s", exc)
        raise SystemExit(1) from None


def registered_callers(
    services: Mapping[str, str],
    gates: Mapping[str, str],
    known_accounts: ServiceAccounts = PLATFORM_ACCOUNTS,
) -> None:
    """Stop the start unless the registers list every caller.

    Service clients must be service accounts of the kit's register or of an
    installed add-on, gates clients with token exchange of the kit's register,
    each of the module of its service; exit 1 otherwise.
    """
    try:
        known_accounts.check_service_clients(services)
        check_gates(gates)
    except RegistryError as exc:
        start_log.error("not started: %s", exc)
        raise SystemExit(1) from None


def main() -> None:  # noqa: PLR0915
    env = {**os.environ}
    env["CONNECT_PROFILE"] = profile_of(env)
    strict = openssl_conf_for(env)
    if strict is not None:
        # OpenSSL reads its configuration once at start; only hybrid
        # post-quantum groups in the profile kritis.
        os.execve(  # noqa: S606 - the same interpreter and module
            sys.executable,
            [sys.executable, "-m", "papaia_connect.main", *sys.argv[1:]],
            {**os.environ, "OPENSSL_CONF": strict},
        )
    # The journal lines go to the service log for a collector outside the host.
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    code = command(sys.argv[1:], env)
    if code is not None:
        sys.exit(code)
    try:
        persons = persons_config(env)
    except ConfigError as exc:
        print(f"not started: {exc} is wrong")  # noqa: T201
        sys.exit(2)
    if persons.on:
        logging.getLogger(__name__).info("connections of persons to m365: %s", persons.mode)
    dsn = env["CONNECT_DB_URL"]
    # Migrations run as the owner of the schema in the init container
    # (`migrate`); the service itself as a member of connect_app, which
    # cannot change the journal's triggers and never sees the owner's login.
    # The four-eyes rule of the platform catalog (approvals.four_eyes).
    four_eyes = FourEyes.from_env(env)
    services = _pairs(env.get("CONNECT_SERVICE_CLIENTS", ""))
    mandate_days, person_token_services, gates = person_rules(env)
    persons_have_their_service(persons, {*services.values(), *gates.values()})
    known_accounts = installed_accounts(env)
    registered_callers(services, gates, known_accounts)
    hold_callers = checked_hold_callers(env, services, gates, known_accounts)
    profile = env["CONNECT_PROFILE"]
    tls = server_context(env)
    audience = env.get("CONNECT_AUDIENCE", "papaia-connect")
    audit_transport = transport_from_env(env)
    build_signing = signing_factory(env)

    async def serve() -> None:
        # The login is checked first: a refused start touches nothing else.
        store = await service_store(env, dsn)
        http = httpx.AsyncClient()
        verifier = TokenVerifier.from_issuer(
            env["CONNECT_OIDC_ISSUER"],
            http,
            audience=audience,
            person_clients=set(filter(None, env.get("CONNECT_PERSON_CLIENTS", "").split(","))),
            service_clients=services,
            delegate_clients=gates,
            known_accounts=known_accounts,
            exact_audience_clients=hold_accounts(hold_callers),
        )
        keys = await keys_from_env(env, store, http)
        signer = await signer_from_env(env, store)
        registry = Registry(
            store,
            keys,
            services=sorted(set(services.values()) | set(gates.values())),
            four_eyes=four_eyes,
            profile=profile,
            signer=signer,
            persons_per_hour=int(env.get("CONNECT_USE_PERSONS_PER_HOUR", "500")),
            mandate_days=mandate_days,
            person_token_services=person_token_services,
            # A service client is the service account it is named after.
            service_accounts=services,
            known_accounts=known_accounts,
            signing_factory=build_signing,
            application_check=lambda: check_signing_provider(env),
        )
        if persons.on:
            registry.persons = PersonConnections(
                registry,
                persons,
                DirectRedeemer(),
                OidcPlatformSession(
                    persons.issuer,
                    persons.session_client,
                    httpx.AsyncClient(follow_redirects=False, trust_env=False),
                ),
            )
            await registry.persons.remember_removal()
        await start_signing(registry, store, build_signing)
        config = uvicorn.Config(
            create_app(
                registry,
                verifier,
                audience=audience,
                hold_callers=hold_callers,
            ),
            host="0.0.0.0",  # noqa: S104 - inside its container network
            port=int(env.get("CONNECT_PORT", "8080")),
            log_level="info",
            timeout_graceful_shutdown=GRACE_S,
        )
        config.load()
        # Ticket, state and code of a connection travel in the query of the browser's routes.
        logging.getLogger("uvicorn.access").addFilter(QueryRedactor())
        # uvicorn's own TLS settings cannot demand TLS 1.3; the server uses
        # the context of the loaded configuration, so it is replaced here.
        config.ssl = tls
        # The database setting follows the catalog: now, before the first
        # request, and then within 60 s of every change.
        follower = SettingsFollower(four_eyes, store.set_four_eyes, store)
        await follower.tick()
        stop = asyncio.Event()

        async def tick() -> None:
            await registry.periodic()

        following = asyncio.create_task(follower.run(stop))
        upkeeping = asyncio.create_task(
            upkeep(
                lambda: registry.signing,
                store.assertion_keys,
                stop,
                on_tick=tick,
            )
        )
        # One delivery loop for the audit outbox; without a client certificate
        # the rows wait in the outbox and its depth shows under /metrics.
        delivery = None
        if audit_transport is None:
            logging.getLogger("papaia_connect.audit").warning(
                "audit delivery is off (CONNECT_AUDIT_*): rows stay in the outbox"
            )
        else:
            writer = store.audit_writer(ThreadedIngestTransport(audit_transport))
            delivery = asyncio.create_task(writer.run(stop))
        try:
            await uvicorn.Server(config).serve()
        finally:
            stop.set()
            await following
            await upkeeping
            with suppress(
                Exception
            ):  # the left-out refusals of open windows, if the store is there
                await registry.flush_refusals(force=True)
            if delivery is not None:
                with suppress(asyncio.CancelledError):
                    await delivery

    asyncio.run(serve())


if __name__ == "__main__":
    main()
