"""Objects of the registry: approved targets, accounts, journal entries."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

PROTOCOLS = ("imap", "caldav", "carddav", "smtp", "sql", "rest", "mcp")
# The data classes of the platform, lowest first (same names as papaia Flow).
DATA_CLASSES = (
    "public",
    "internal",
    "partner_contact",
    "personal",
    "employee",
    "confidential",
    "special",
    "professional_secret",
)
ADMIN_ROLE = "connections-admin"
HOST = re.compile(
    r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)
GROUP = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
LABEL_MAX = 80
# Path of a collection on the target (a CalDAV calendar, a mail folder), no query.
PATH = re.compile(r"^(/[A-Za-z0-9._~%@+-]+)*/?$")
PATH_MAX = 512


class RegistryError(Exception):
    """A refused request. The text names no secret value."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass(frozen=True)
class Person:
    """A signed-in person: subject of the identity provider and its memberships.

    `groups` are the realm roles and the full group paths a target or a team
    account is matched against; `roles` are the realm roles alone, the only
    source of the administrator right.
    """

    subject: str
    groups: frozenset[str]
    roles: frozenset[str] = frozenset()

    @property
    def admin(self) -> bool:
        return ADMIN_ROLE in self.roles


@dataclass(frozen=True)
class Target:
    id: str
    protocol: str
    host: str
    port: int
    max_class: str
    groups: tuple[str, ...]
    state: str  # proposed | approved | rejected | withdrawn
    proposed_by: str
    approved_by: str = ""
    tls: bool = True


@dataclass(frozen=True)
class Account:
    """An account on an approved target. Its credentials are never part of it."""

    id: str
    target_id: str
    owner: str  # person:<subject> | group:<group>
    label: str
    username: str
    services: tuple[str, ...]
    created_by: str
    path: str = ""


@dataclass(frozen=True)
class Envelope:
    """Credentials of one account as a Fernet token; `kid` names the sealing master key."""

    account_id: str
    kid: str
    token: bytes = field(repr=False)


@dataclass(frozen=True)
class JournalEntry:
    seq: int
    kind: str
    actor: str
    facts: dict[str, Any]
    prev: str
    digest: str


GENESIS = "0" * 64


def chained(
    last: JournalEntry | None, kind: str, actor: str, facts: dict[str, Any]
) -> JournalEntry:
    """The entry that follows `last`: its digest covers the digest before it."""
    seq, prev = (1, GENESIS) if last is None else (last.seq + 1, last.digest)
    body = json.dumps(
        {"seq": seq, "kind": kind, "actor": actor, "facts": facts, "prev": prev}, sort_keys=True
    )
    return JournalEntry(seq, kind, actor, facts, prev, hashlib.sha256(body.encode()).hexdigest())
