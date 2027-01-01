"""Data of the connections of persons to Microsoft 365."""

from __future__ import annotations

from dataclasses import dataclass, field

from papaia_connect.crypto import Envelope

PHASES = ("ticket", "session", "checking", "microsoft")
GRANT_STATES = ("pending-confirm", "active", "reconnect", "locked")
# The states an `active` connection is ended into; its token goes with it.
END_STATES = ("reconnect", "locked")


@dataclass(frozen=True)
class Pending:
    """A connection that has not ended. Only hashes of what a browser presents are kept."""

    id: str
    person: str
    application: str
    classes: tuple[str, ...]
    phase: str
    ticket_hash: str = field(repr=False)
    ticket_expires: float
    expires_at: float
    mode: str = "person"
    bind_hash: str = field(default="", repr=False)
    state2_hash: str = field(default="", repr=False)
    nonce2_hash: str = field(default="", repr=False)
    state_hash: str = field(default="", repr=False)
    nonce_hash: str = field(default="", repr=False)
    # The sealed code verifiers (platform and Microsoft), like a credential.
    sealed: Envelope | None = None


@dataclass(frozen=True)
class Grant:
    """A person's connection; the refresh token is the envelope of the account."""

    account_id: str
    application: str
    person: str
    tid: str = field(repr=False)
    oid: str = field(repr=False)
    classes: tuple[str, ...]
    state: str
    confirmed: bool
    connected_at: float
    last_ok_at: float
    display: str = field(default="", repr=False)
    mode: str = "person"
    generation: int = 1
    lease_id: str = ""
    lease_until: float = 0.0


# What `advance_pending` may change; any other name is a programming error.
PENDING_FIELDS = frozenset(
    {"bind_hash", "state2_hash", "nonce2_hash", "state_hash", "nonce_hash", "sealed"}
)
PENDING_KEYS = frozenset({"ticket_hash", "state2_hash", "bind_hash"})
