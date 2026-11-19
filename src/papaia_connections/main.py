"""Entry point: `python -m papaia_connections.main` (the container runs it)."""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
import uvicorn

from papaia_connections.api import create_app
from papaia_connections.auth import TokenVerifier
from papaia_connections.crypto import KeyProvider, MasterKeys, OpenBaoTransit
from papaia_connections.db import DbStore, apply_settings, grant_service, migrate
from papaia_connections.journal import FileSigner, OpenBaoSigner, Signer, verify_journal
from papaia_connections.model import RegistryError
from papaia_connections.registry import Registry
from papaia_connections.store import Store
from papaia_connections.tls import openssl_conf_for, server_context
from papaia_connections.worm import (
    RETENTION_DAYS,
    DirTarget,
    S3Target,
    WormTarget,
    export_journal,
    export_loop,
    verify_export,
)

export_log = logging.getLogger("papaia_connections.export")

if TYPE_CHECKING:
    from papaia_connections.hsm import Pkcs11Token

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
        raise RegistryError("CONNECTIONS-KEYS", f"{path} readable by others")
    return p.read_text().strip()


PROFILES = ("standard", "kritis")


def profile_of(env: Mapping[str, str]) -> str:
    """The registry's profile: the platform-wide one unless the registry is stricter."""
    platform = env.get("PAPAIA_SECURITY_PROFILE", "standard") or "standard"
    own = env.get("CONNECTIONS_PROFILE", "") or platform
    if platform not in PROFILES or own not in PROFILES:
        raise RegistryError("CONNECTIONS-INVALID", "unknown security profile")
    if platform == "kritis" and own != "kritis":
        raise RegistryError("CONNECTIONS-INVALID", "the platform runs kritis, the registry too")
    return own


async def keys_from_env(
    env: Mapping[str, str], store: Store, http: httpx.AsyncClient
) -> KeyProvider:
    """The key provider of this installation; refuses a start that would lose data.

    - Key files are created only on a first start, never when credentials are
      stored already (a lost key volume must not pass unnoticed), and never in
      the profile for critical infrastructure.
    - Every key id stored credentials need must be available.
    """
    kritis = env.get("CONNECTIONS_PROFILE", "standard") == "kritis"
    in_use = await store.kids_in_use()
    kind = env.get("CONNECTIONS_KEY_PROVIDER", "file")
    keys: KeyProvider
    if kind == "file":
        if kritis:
            raise RegistryError("CONNECTIONS-KEYS", "critical infrastructure needs a key service")
        files = MasterKeys.open_or_create(
            Path(env.get("CONNECTIONS_KEY_DIR", "/var/lib/connections/keys")),
            may_create=not in_use,
        )
        keys, missing = files, in_use - set(files.kids())
    elif kind == "openbao":
        url = env.get("CONNECTIONS_OPENBAO_URL", "")
        if kritis and not url.startswith("https://"):
            raise RegistryError("CONNECTIONS-KEYS", "the key service needs https")
        bao = OpenBaoTransit(
            httpx.AsyncClient(base_url=url),
            token=_secret_file(env["CONNECTIONS_OPENBAO_TOKEN_FILE"]),
            key=env.get("CONNECTIONS_OPENBAO_KEY", "papaia-connections"),
        )
        keys, missing = bao, in_use - {bao.active}
    elif kind == "pkcs11":
        keys, missing = await _pkcs11_keys(env, in_use, kritis=kritis)
    else:
        raise RegistryError("CONNECTIONS-KEYS", f"unknown key provider {kind}")
    if missing:
        raise RegistryError("CONNECTIONS-KEYS", f"keys missing: {', '.join(sorted(missing))}")
    return keys


async def signer_from_env(env: Mapping[str, str], store: Store) -> Signer:
    """The key of the journal marks, kept where the master keys are kept."""
    if env.get("CONNECTIONS_KEY_PROVIDER", "file") == "pkcs11":
        return await _pkcs11_signer(env, store)
    if env.get("CONNECTIONS_KEY_PROVIDER", "file") == "openbao":
        return OpenBaoSigner(
            httpx.AsyncClient(base_url=env.get("CONNECTIONS_OPENBAO_URL", "")),
            token=_secret_file(env["CONNECTIONS_OPENBAO_TOKEN_FILE"]),
            key=env.get("CONNECTIONS_OPENBAO_JOURNAL_KEY", "papaia-connections-journal"),
        )
    return FileSigner.open_or_create(
        Path(env.get("CONNECTIONS_KEY_DIR", "/var/lib/connections/keys")),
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
    gates = _pairs(env.get("CONNECTIONS_DELEGATE_CLIENTS", ""))
    named = frozenset(filter(None, env.get("CONNECTIONS_PERSON_TOKEN_SERVICES", "").split(",")))
    kritis = env.get("CONNECTIONS_PROFILE") == "kritis"
    raw = env.get("CONNECTIONS_MANDATE_DAYS", "")
    try:
        days = int(raw) if raw else (KRITIS_MANDATE_DAYS if kritis else 0)
    except ValueError:
        raise RegistryError("CONNECTIONS-INVALID", "mandate days") from None
    if days < 0 or (kritis and not 0 < days <= KRITIS_MANDATE_DAYS):
        raise RegistryError("CONNECTIONS-INVALID", "kritis: mandates end within 30 days")
    if kritis:
        named |= frozenset(gates.values())
    return days, named, gates


def _pkcs11_token(env: Mapping[str, str]) -> Pkcs11Token:
    """The logged-in token of `CONNECTIONS_PKCS11_*`; the PIN only from a file."""
    try:
        from papaia_connections.hsm import Pkcs11Token  # noqa: PLC0415 - optional extra
    except ImportError:
        raise RegistryError(
            "CONNECTIONS-KEYS", "the key provider pkcs11 needs the extra papaia-connections[hsm]"
        ) from None
    try:
        module = env["CONNECTIONS_PKCS11_MODULE"]
        label = env["CONNECTIONS_PKCS11_TOKEN_LABEL"]
        pin_file = env["CONNECTIONS_PKCS11_PIN_FILE"]
    except KeyError as missing:
        raise RegistryError("CONNECTIONS-KEYS", f"{missing.args[0]} is not set") from None
    return Pkcs11Token.open(module, label, _secret_file(pin_file))


async def _pkcs11_keys(
    env: Mapping[str, str], in_use: set[str], *, kritis: bool
) -> tuple[KeyProvider, set[str]]:
    from papaia_connections.hsm import Pkcs11Keys  # noqa: PLC0415 - optional extra

    keys = await Pkcs11Keys.open(
        _pkcs11_token(env),
        env.get("CONNECTIONS_PKCS11_KEY_LABEL", "papaia-connections"),
        # Generated in the token on a first start only; never in the profile
        # kritis, where the key is made by the key custodians beforehand.
        may_create=not in_use and not kritis,
    )
    return keys, {kid for kid in in_use if not await keys.has(kid)}


async def _pkcs11_signer(env: Mapping[str, str], store: Store) -> Signer:
    from papaia_connections.hsm import Pkcs11Signer  # noqa: PLC0415 - optional extra

    kritis = env.get("CONNECTIONS_PROFILE", "standard") == "kritis"
    marked = any(e.v == 2 for e in await store.journal())  # noqa: PLR2004
    return await Pkcs11Signer.open(
        _pkcs11_token(env),
        env.get("CONNECTIONS_PKCS11_JOURNAL_KEY_LABEL", "papaia-connections-journal"),
        may_create=not marked and not kritis,
    )


async def verify_command(env: Mapping[str, str]) -> int:
    """`verify-journal`: 0 when chain and marks hold, 1 with the first bad entry."""
    store = await DbStore.connect(env["CONNECTIONS_DB_URL"], max_size=2)
    try:
        ok, at = await verify_journal(await store.journal(), await signer_from_env(env, store))
    finally:
        await store.pool.close()
    print(f"journal ok, {at} entries" if ok else f"journal broken at entry {at}")  # noqa: T201
    return 0 if ok else 1


def worm_targets_from_env(env: Mapping[str, str], http: httpx.AsyncClient) -> list[WormTarget]:
    """The write-once targets of the journal copy: a directory, a bucket, or both."""
    targets: list[WormTarget] = []
    if env.get("CONNECTIONS_WORM_DIR"):
        targets.append(DirTarget(Path(env["CONNECTIONS_WORM_DIR"])))
    if env.get("CONNECTIONS_WORM_S3_URL"):
        url = env["CONNECTIONS_WORM_S3_URL"]
        if env.get("CONNECTIONS_PROFILE", "standard") == "kritis" and not url.startswith(
            "https://"
        ):
            raise RegistryError("CONNECTIONS-INVALID", "the journal storage needs https")
        try:
            days = int(env.get("CONNECTIONS_WORM_RETENTION_DAYS", str(RETENTION_DAYS)))
            bucket = env["CONNECTIONS_WORM_S3_BUCKET"]
            access = _secret_file(env["CONNECTIONS_WORM_S3_ACCESS_KEY_FILE"])
            secret = _secret_file(env["CONNECTIONS_WORM_S3_SECRET_KEY_FILE"])
        except KeyError as missing:
            raise RegistryError("CONNECTIONS-INVALID", f"{missing.args[0]} is not set") from None
        except ValueError:
            days = 0
        if days < 1:
            raise RegistryError("CONNECTIONS-INVALID", "retention of the journal copy in days")
        targets.append(
            S3Target(
                http,
                endpoint=url,
                bucket=bucket,
                region=env.get("CONNECTIONS_WORM_S3_REGION", "us-east-1"),
                access_key=access,
                secret_key=secret,
                prefix=env.get("CONNECTIONS_WORM_S3_PREFIX", "journal/"),
                retention_days=days,
            )
        )
    return targets


def export_every(args: list[str], env: Mapping[str, str]) -> float | None:
    """Seconds between exports: `--every N` or `CONNECTIONS_WORM_EVERY_S`; None runs once."""
    raw = env.get("CONNECTIONS_WORM_EVERY_S", "") or None
    if args:
        if len(args) != 2 or args[0] != "--every":  # noqa: PLR2004
            raise RegistryError("CONNECTIONS-INVALID", "usage: export-journal [--every SECONDS]")
        raw = args[1]
    if raw is None:
        return None
    try:
        every = float(raw)
    except ValueError:
        every = 0.0
    if every <= 0:
        raise RegistryError("CONNECTIONS-INVALID", "the export interval must be above 0 s")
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
    target=...`); `CONNECTIONS_WORM_MAX_FAILURES` failed runs in a row end it
    with exit 1. Only one process exports at a time (advisory lock).
    """
    async with httpx.AsyncClient() as probe:
        configured = bool(worm_targets_from_env(env, probe))
    if not configured:
        print("no journal storage configured (CONNECTIONS_WORM_*)")  # noqa: T201
        # As a service without a storage the copy is switched off and stops;
        # kritis needs the copy, and a single run was asked for one.
        return 0 if every is not None and profile_of(env) != "kritis" else 1
    store = await DbStore.connect(env["CONNECTIONS_DB_URL"], max_size=3)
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
                max_failures=int(env.get("CONNECTIONS_WORM_MAX_FAILURES", "0") or "0"),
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
    key = env.get("CONNECTIONS_PKCS11_KEY_LABEL", "papaia-connections")
    journal = env.get("CONNECTIONS_PKCS11_JOURNAL_KEY_LABEL", "papaia-connections-journal")
    if key == journal:
        print("no keys created: the master key and the journal key must differ in their labels")  # noqa: T201
        return 1
    try:
        from papaia_connections.hsm import create_keys  # noqa: PLC0415 - optional extra

        kids = await create_keys(_pkcs11_token(env), key, journal)
    except (RegistryError, ImportError) as exc:
        print(f"no keys created: {exc}")  # noqa: T201
        return 1
    for kid in kids:
        print(f"created in the token: {kid}")  # noqa: T201
    return 0


async def verify_export_command(env: Mapping[str, str]) -> int:
    """`verify-export`: read every copy back and compare it with the database."""
    store = await DbStore.connect(env["CONNECTIONS_DB_URL"], max_size=2)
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


def main() -> None:
    env = {**os.environ}
    env["CONNECTIONS_PROFILE"] = profile_of(env)
    strict = openssl_conf_for(env)
    if strict is not None:
        # OpenSSL reads its configuration once at start; only hybrid
        # post-quantum groups in the profile kritis.
        os.execve(  # noqa: S606 - the same interpreter and module
            sys.executable,
            [sys.executable, "-m", "papaia_connections.main", *sys.argv[1:]],
            {**os.environ, "OPENSSL_CONF": strict},
        )
    # The journal lines go to the service log for a collector outside the host.
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    if sys.argv[1:] == ["init-pkcs11-keys"]:
        sys.exit(asyncio.run(init_keys_command(env)))
    dsn = env["CONNECTIONS_DB_URL"]
    if sys.argv[1:] == ["verify-journal"]:
        sys.exit(asyncio.run(verify_command(env)))
    if sys.argv[1:2] == ["export-journal"]:
        every = export_every(sys.argv[2:], env)
        if every is None:
            sys.exit(asyncio.run(export_command(env)))
        sys.exit(asyncio.run(export_service(env, every)))
    if sys.argv[1:] == ["verify-export"]:
        sys.exit(asyncio.run(verify_export_command(env)))
    # Migrations run as the owner of the schema; the service itself as a
    # member of connections_app, which cannot change the journal's triggers.
    owner = env.get("CONNECTIONS_MIGRATE_DB_URL", dsn)
    asyncio.run(migrate(owner))
    asyncio.run(grant_service(owner, dsn))
    four_eyes = env["CONNECTIONS_PROFILE"] == "kritis" or (
        env.get("CONNECTIONS_FOUR_EYES", "false").lower() == "true"
    )
    asyncio.run(apply_settings(owner, four_eyes=four_eyes))
    services = _pairs(env.get("CONNECTIONS_SERVICE_CLIENTS", ""))
    mandate_days, person_token_services, gates = person_rules(env)
    profile = env["CONNECTIONS_PROFILE"]
    tls = server_context(env)

    async def serve() -> None:
        http = httpx.AsyncClient()
        verifier = TokenVerifier.from_issuer(
            env["CONNECTIONS_OIDC_ISSUER"],
            http,
            audience=env.get("CONNECTIONS_AUDIENCE", "papaia-connections"),
            person_clients=set(filter(None, env.get("CONNECTIONS_PERSON_CLIENTS", "").split(","))),
            service_clients=services,
            delegate_clients=gates,
        )
        store = await DbStore.connect(dsn)
        keys = await keys_from_env(env, store, http)
        signer = await signer_from_env(env, store)
        registry = Registry(
            store,
            keys,
            services=sorted(set(services.values()) | set(gates.values())),
            four_eyes=env.get("CONNECTIONS_FOUR_EYES", "false").lower() == "true",
            profile=profile,
            signer=signer,
            persons_per_hour=int(env.get("CONNECTIONS_USE_PERSONS_PER_HOUR", "500")),
            mandate_days=mandate_days,
            person_token_services=person_token_services,
        )
        config = uvicorn.Config(
            create_app(registry, verifier),
            host="0.0.0.0",  # noqa: S104 - inside its container network
            port=int(env.get("CONNECTIONS_PORT", "8080")),
            log_level="info",
            timeout_graceful_shutdown=GRACE_S,
        )
        config.load()
        # uvicorn's own TLS settings cannot demand TLS 1.3; the server uses
        # the context of the loaded configuration, so it is replaced here.
        config.ssl = tls
        await uvicorn.Server(config).serve()

    asyncio.run(serve())


if __name__ == "__main__":
    main()
