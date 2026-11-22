"""Audit rows of the registry in the format `papaia.audit/1`.

Every use of an account, every write and delete, every refused call and every
call of a service leaves one row. A row is written to the outbox of the store
inside the transaction of what it records, so neither exists without the
other; the delivery loop of the platform kit sends the outbox to the audit
service over mutual TLS. A row names who did which operation on which object
and how it ended. It never holds a value, a token or a text of the request.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from papaia_kit.audit.transport import INGEST_URL, HttpsIngestTransport

from papaia_connections.model import RegistryError

FORMAT = "papaia.audit/1"
SOURCE = "papaia-connections"
CATALOG_ID = "connections"
EFFECTS = ("read", "write", "send", "delete", "check")
# Failures of the registry itself; every other refusal is the caller's.
ERRORS = frozenset({"CONNECTIONS-KEYS", "CONNECTIONS-TLS"})
# Ids the registry issued itself; anything else a caller typed is left out of the row.
OWN_ID = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True)
class Operation:
    """One operation of the catalog entry, as the route serves it."""

    name: str
    method: str
    path: str
    effect: str
    # Recorded even when a person reads: the hand-over of credentials.
    always: bool = False


@dataclass
class Pending:
    """The row of the running request, until it is written."""

    event: dict[str, Any]
    on_success: bool
    written: bool = field(default=False)


# Set by the interface for one request; the registry writes the row inside the
# transaction of the change it records.
PENDING: ContextVar[Pending | None] = ContextVar("audit_pending", default=None)


def timestamp() -> str:
    """UTC with milliseconds, as the format wants it."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def operation_event(
    op: Operation,
    *,
    sub: str,
    service_account: str | None,
    azp: str,
    aud: str,
    correlation_id: str,
) -> dict[str, Any]:
    """The row of one call, still without its outcome."""
    return {
        "format": FORMAT,
        "event": "operation",
        "role": "server",
        "writer": SOURCE,
        "correlation_id": correlation_id,
        "sub": sub,
        "identity_kind": "person" if service_account is None else "service",
        "service_account": service_account,
        "azp": azp,
        "aud": aud,
        "catalog_id": CATALOG_ID,
        "operation": op.name,
        "effect": op.effect,
    }


def refer(kind: str, ident: str) -> None:
    """Name the object of the running request in its row, if the registry issued the id."""
    pending = PENDING.get()
    if pending is not None and OWN_ID.fullmatch(ident):
        pending.event["object_ref"] = {"type": kind, "id": ident}


def flag(name: str) -> None:
    """Mark the row of the running request (`selbstfreigabe`: the proposer approved)."""
    pending = PENDING.get()
    if pending is not None:
        pending.event["detail"] = {**pending.event.get("detail", {}), name: True}


def finished(event: Mapping[str, Any], code: str | None = None) -> dict[str, Any]:
    """The row with its time and outcome: allowed, or refused with the registry's code.

    A refused row carries no flag: what it would mark did not happen.
    """
    out = {**event, "time": timestamp(), "result": "allowed"}
    if code is not None:
        out |= {"result": "error" if code in ERRORS else "denied", "error_code": code}
        out.pop("detail", None)
    return out


def config_event(component: str, correlation_id: str, count: int) -> dict[str, Any]:
    """A change made by a command of the operator, not by a signed-in caller."""
    return {
        "format": FORMAT,
        "event": "config_changed",
        "writer": f"{SOURCE}/{component}",
        "correlation_id": correlation_id,
        "time": timestamp(),
        "result": "allowed",
        "detail": {"count": count},
    }


def transport_from_env(env: Mapping[str, str]) -> HttpsIngestTransport | None:
    """The way to the audit service, or None while no client certificate is set.

    Without it the rows stay in the outbox and are sent once it is set. The
    profile for critical infrastructure does not start without it.
    """
    names = ("CONNECTIONS_AUDIT_CERT", "CONNECTIONS_AUDIT_KEY", "CONNECTIONS_AUDIT_CA")
    files = [env.get(name, "") for name in names]
    if not any(files):
        if env.get("CONNECTIONS_PROFILE") == "kritis":
            raise RegistryError("CONNECTIONS-TLS", "critical infrastructure delivers its audit")
        return None
    if not all(files):
        raise RegistryError("CONNECTIONS-TLS", f"{', '.join(names)} belong together")
    try:
        return HttpsIngestTransport(
            cert_file=files[0],
            key_file=files[1],
            ca_file=files[2],
            url=env.get("CONNECTIONS_AUDIT_URL", "") or INGEST_URL,
        )
    except ValueError as exc:
        raise RegistryError("CONNECTIONS-TLS", f"audit delivery: {exc}") from None
