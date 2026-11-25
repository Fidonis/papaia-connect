"""Removal of a person who left the organisation, by the operator.

A person deletes her own accounts herself; once she has left she cannot.
`remove-person <subject>` (see `main.py`) removes for her:

- every account she owns (`person:<subject>`), with its credentials (the
  encrypted record and its wrapped data key) and its mandates;
- every team account she added in a group no other known person is a member
  of (a member is known once the registry has seen a token of hers);
- her entry in `persons`.

Team accounts of her groups that another known person shares stay, also
when she added them, and so does every team account someone else added:
the removal of one person never takes an account other persons own. The
plan names the accounts that stay.

The removal, its journal entry `person-removed` and its audit row commit in
one transaction. The entry names the subject, the counts, the removed
account ids, the operator and the reason; never a credential, a label or a
user name. Afterwards a service asking for the person is refused
(`CONNECTIONS-FORBIDDEN`) while the journal holds the entry, unless she
signs in again.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from papaia_kit.correlation import new_correlation_id

from papaia_connections.audit import config_event
from papaia_connections.journal import Signer
from papaia_connections.model import SUBJECT, Account, RegistryError
from papaia_connections.store import Store

log = logging.getLogger("papaia_connections.journal")
REMOVED = "person-removed"
REASON_MAX = 200
OPERATOR_MAX = 64


@dataclass(frozen=True)
class Removal:
    """What the removal of one person takes, and the team accounts it leaves."""

    subject: str
    accounts: tuple[str, ...]
    kept: tuple[str, ...]
    credentials: int
    mandates: int
    person: bool

    @property
    def empty(self) -> bool:
        return not self.accounts and not self.person

    def counts(self) -> str:
        entry = "1 person entry" if self.person else "0 person entries"
        return (
            f"{len(self.accounts)} accounts, {self.credentials} credentials,"
            f" {self.mandates} mandates, {entry}"
        )


def valid_subject(subject: str) -> str:
    if not isinstance(subject, str) or not SUBJECT.fullmatch(subject):
        raise RegistryError("CONNECTIONS-INVALID", "subject")
    return subject


def valid_operator(operator: str) -> str:
    if len(operator) > OPERATOR_MAX or not SUBJECT.fullmatch(operator):
        raise RegistryError("CONNECTIONS-INVALID", "operator")
    return operator


def valid_reason(reason: str) -> str:
    text = reason.strip()
    if not text or len(reason) > REASON_MAX or not reason.isprintable():
        raise RegistryError("CONNECTIONS-INVALID", "reason")
    return text


def _team_rule(account: Account, subject: str, shared: set[str]) -> bool:
    """True when a team account of the person's groups goes with her."""
    group = account.owner.partition(":")[2]
    return account.created_by == subject and group not in shared


async def plan_removal(store: Store, subject: str) -> Removal:
    """What `remove` would take now; changes nothing."""
    subject = valid_subject(subject)
    groups = await store.person_groups(subject)
    teams = sorted(groups or ())
    owned = await store.accounts_owned([f"person:{subject}", *(f"group:{g}" for g in teams)])
    shared = await store.shared_groups(subject, teams) if teams else set()
    gone: list[str] = []
    kept: list[str] = []
    for account in owned:
        own = account.owner == f"person:{subject}"
        (gone if own or _team_rule(account, subject, shared) else kept).append(account.id)
    credentials = sum([await store.envelope(i) is not None for i in gone])
    mandates = len(await store.mandates(gone)) if gone else 0
    return Removal(
        subject,
        tuple(sorted(gone)),
        tuple(sorted(kept)),
        credentials,
        mandates,
        groups is not None,
    )


async def remove(
    store: Store, signer: Signer, subject: str, *, operator: str, reason: str
) -> Removal:
    """Remove the person as planned, in one transaction with journal entry and audit row.

    Nothing to remove: nothing is written (a second run changes nothing).
    """
    subject = valid_subject(subject)
    operator, reason = valid_operator(operator), valid_reason(reason)
    async with store.atomic():
        removal = await plan_removal(store, subject)
        if removal.empty:
            return removal
        for account_id in removal.accounts:
            # Credentials and mandates go with the account (ON DELETE CASCADE).
            await store.delete_account(account_id)
        await store.delete_person(subject)
        entry = await store.append(
            REMOVED,
            "registry",
            {
                "subject": subject,
                "accounts": len(removal.accounts),
                "account_ids": ",".join(removal.accounts),
                "credentials": removal.credentials,
                "mandates": removal.mandates,
                "kept": len(removal.kept),
                "person": removal.person,
                "operator": operator,
                "reason": reason,
            },
            signer,
        )
        await store.audit(
            config_event("remove-person", new_correlation_id(), len(removal.accounts))
        )
    log.info("journal seq=%d kind=%s digest=%s mac=%s", entry.seq, REMOVED, entry.digest, entry.mac)
    return removal
