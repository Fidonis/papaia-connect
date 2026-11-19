"""Entry point: `python -m papaia_connections.main` (the container runs it)."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import httpx
import uvicorn

from papaia_connections.api import create_app
from papaia_connections.auth import TokenVerifier
from papaia_connections.crypto import MasterKeys
from papaia_connections.db import DbStore, migrate
from papaia_connections.registry import Registry

# Requests in flight may finish after SIGTERM before the process ends.
GRACE_S = 20


def _pairs(text: str) -> dict[str, str]:
    """`client=service,client=service` from the environment."""
    out = {}
    for item in filter(None, (p.strip() for p in text.split(","))):
        client, _, service = item.partition("=")
        out[client] = service or client
    return out


def main() -> None:
    env = os.environ
    dsn = env["CONNECTIONS_DB_URL"]
    asyncio.run(migrate(dsn))
    services = _pairs(env.get("CONNECTIONS_SERVICE_CLIENTS", ""))
    keys = MasterKeys.open_or_create(
        Path(env.get("CONNECTIONS_KEY_DIR", "/var/lib/connections/keys"))
    )

    async def serve() -> None:
        http = httpx.AsyncClient()
        verifier = TokenVerifier.from_issuer(
            env["CONNECTIONS_OIDC_ISSUER"],
            http,
            audience=env.get("CONNECTIONS_AUDIENCE", "papaia-connections"),
            person_clients=set(filter(None, env.get("CONNECTIONS_PERSON_CLIENTS", "").split(","))),
            service_clients=services,
        )
        store = await DbStore.connect(dsn)
        registry = Registry(
            store,
            keys,
            services=sorted(set(services.values())),
            four_eyes=env.get("CONNECTIONS_FOUR_EYES", "false").lower() == "true",
        )
        config = uvicorn.Config(
            create_app(registry, verifier),
            host="0.0.0.0",  # noqa: S104 - inside its container network
            port=int(env.get("CONNECTIONS_PORT", "8080")),
            log_level="info",
            timeout_graceful_shutdown=GRACE_S,
        )
        await uvicorn.Server(config).serve()

    asyncio.run(serve())


if __name__ == "__main__":
    main()
