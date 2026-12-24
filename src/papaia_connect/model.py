"""Objects of the registry: approved targets, accounts, journal entries."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

PROTOCOLS = (
    "imap",
    "caldav",
    "carddav",
    "smtp",
    "sql",
    "rest",
    "mcp",
    "webdav",
    "smb",
    "s3",
    "sftp",
    "m365",
)
# Document sources: a WebDAV target names the kind of server behind it, so a
# service knows the dialect (paths, versions, sharing) without guessing.
SERVER_KINDS = {"webdav": ("nextcloud", "owncloud", "sharepoint")}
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
ADMIN_ROLE = "connect-admin"
# Platform role "Bestätigung": the second person of an approval while four eyes are on.
CONFIRM_ROLE = "papaia-confirm"
HOST = re.compile(
    r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)
GROUP = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
LABEL_MAX = 80
# Path of a collection on the target (a CalDAV calendar, a mail folder), no query.
PATH = re.compile(r"^(/[A-Za-z0-9._~%@+-]+)*/?$")
PATH_MAX = 512
SUBJECT_MAX = 255
# Subject of a person as an operator types it: no space, no separator of a list.
SUBJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:-]{0,254}$")
# Owner of an account that belongs to a service of the platform, not to a
# person or a team: `service:<service account>`. Only that service account
# gets its credentials.
SERVICE_OWNER = "service:"
# The person lets the service use the account, but only while it is there: no
# running mandate and no token of the person. The only refusal of a use that
# says more than "not allowed", so a service can tell the person what to do.
CONSENT_MISSING = "CONNECT-CONSENT-MISSING"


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

    @property
    def confirms(self) -> bool:
        return CONFIRM_ROLE in self.roles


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
    kind: str = ""  # server kind of a WebDAV target (SERVER_KINDS), else empty


@dataclass(frozen=True)
class Account:
    """An account on an approved target. Its credentials are never part of it."""

    id: str
    target_id: str
    owner: str  # person:<subject> | group:<group> | service:<service account>
    label: str
    username: str
    services: tuple[str, ...]
    created_by: str
    path: str = ""
    # Target m365 only: the Microsoft application and the mailboxes released
    # (JSON text); no credentials, the account has no envelope.
    application: str = ""
    resources: str = ""

    @property
    def service_owner(self) -> str | None:
        """The service account owning the account, or None for a person's or team's."""
        kind, _, who = self.owner.partition(":")
        return who if kind == "service" else None


KEY_STATES = ("successor", "active", "previous", "retired", "lost")
# The states in which a key version signs.
SIGNABLE = frozenset({"successor", "active", "previous"})


@dataclass(frozen=True)
class KeyVersion:
    """One version of the signing key of an application: public data only."""

    application: str
    version: int
    label: str
    provider: str
    state: str
    certificate: str  # PEM, public
    thumbprint_sha256: str
    thumbprint_sha1: str
    not_after: datetime
    # `version` is the number of the application and never reused; the key service
    # knows the key under `label` as `key_version` (0: the same as `version`).
    generation: int = 1
    key_version: int = 0

    @property
    def inner_version(self) -> int:
        return self.key_version or self.version


ASSERTION_FORMATS = ("PS256", "RS256")


@dataclass(frozen=True)
class Application:
    """A Microsoft application of the target m365: public data, no key."""

    id: str
    tenant_id: str
    client_id: str
    target_id: str
    assertion_format: str
    created_by: str
    cloud: str = "worldwide"
    # `team`: the application of the accounts of services (app-only, an assertion is handed
    # to the owning service). `person`: delegated permissions only, used for the sign-in of
    # persons; its assertion is never handed to anybody.
    kind: str = "team"


APPLICATION_KINDS = ("team", "person")


@dataclass(frozen=True)
class JournalEntry:
    """One entry of the chain; version 2 covers the time and carries a keyed mark."""

    seq: int
    kind: str
    actor: str
    facts: dict[str, Any]
    prev: str
    digest: str
    at: str = ""
    mac: str = ""
    v: int = 1


GENESIS = "0" * 64


def chained(
    last: JournalEntry | None,
    kind: str,
    actor: str,
    facts: dict[str, Any],
    *,
    at: str | None = None,
) -> JournalEntry:
    """The entry that follows `last`: its digest covers the digest before it.

    With `at` (version 2) the digest also covers the time; without it the
    entry is of version 1, as written before marks existed.
    """
    seq, prev = (1, GENESIS) if last is None else (last.seq + 1, last.digest)
    fields: dict[str, Any] = {"seq": seq, "kind": kind, "actor": actor, "facts": facts}
    fields["prev"] = prev
    if at is not None:
        fields |= {"v": 2, "at": at}
    digest = hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()
    if at is None:
        return JournalEntry(seq, kind, actor, facts, prev, digest)
    return JournalEntry(seq, kind, actor, facts, prev, digest, at=at, v=2)
