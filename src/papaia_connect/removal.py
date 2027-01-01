"""Removals by the operator: a person who left, and a service that was uninstalled.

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
(`CONNECT-FORBIDDEN`) while the journal holds the entry, unless she
signs in again.

`remove-service <service>` removes what the registry holds for a service that
is uninstalled for good, so that a service of the same name installed later
starts without it:

- the accounts of its service accounts, with their credentials (every account
  of a service account names its service, and only that one);
- the service from the accounts of persons and teams; the accounts stay;
- its mandates, ended ones included, and a hold on it.

Targets, persons, master keys and the journal stay. The journal entry
`service-removed` names the service, the counts, the removed account ids, the
operator and the reason.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from papaia_kit.correlation import new_correlation_id

from papaia_connect.audit import config_event
from papaia_connect.journal import Signer
from papaia_connect.model import SUBJECT, Account, RegistryError
from papaia_connect.store import Store

log = logging.getLogger("papaia_connect.journal")
REMOVED = "person-removed"
REASON_MAX = 200
OPERATOR_MAX = 64
SERVICE_REMOVED = "service-removed"
# The name of a service as `CONNECT_SERVICE_CLIENTS` uses it, not of its module.
SERVICE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
SERVICE_MAX = 64


@dataclass(frozen=True)
class Removal:
    """What the removal of one person takes, and the team accounts it leaves."""

    subject: str
    accounts: tuple[str, ...]
    kept: tuple[str, ...]
    credentials: int
    mandates: int
    person: bool
    # Connections to Microsoft 365 among the accounts (they go with them), and the processes
    # of a connection that has not ended.
    connections: tuple[str, ...] = ()
    pending: int = 0

    @property
    def empty(self) -> bool:
        return not self.accounts and not self.person and not self.pending

    def counts(self) -> str:
        entry = "1 person entry" if self.person else "0 person entries"
        text = (
            f"{len(self.accounts)} accounts, {self.credentials} credentials,"
            f" {self.mandates} mandates, {entry}"
        )
        if self.connections or self.pending:
            text += f", {len(self.connections)} connections, {self.pending} open processes"
        return text


def valid_subject(subject: str) -> str:
    if not isinstance(subject, str) or not SUBJECT.fullmatch(subject):
        raise RegistryError("CONNECT-INVALID", "subject")
    return subject


def valid_operator(operator: str) -> str:
    if len(operator) > OPERATOR_MAX or not SUBJECT.fullmatch(operator):
        raise RegistryError("CONNECT-INVALID", "operator")
    return operator


def valid_reason(reason: str) -> str:
    text = reason.strip()
    if not text or len(reason) > REASON_MAX or not reason.isprintable():
        raise RegistryError("CONNECT-INVALID", "reason")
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
    connected = {g.account_id for g in await store.grants() if g.account_id in set(gone)}
    return Removal(
        subject,
        tuple(sorted(gone)),
        tuple(sorted(kept)),
        credentials,
        mandates,
        groups is not None,
        tuple(sorted(connected)),
        await store.pending_of(subject),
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
        await store.drop_pending_of(subject)
        await store.delete_person(subject)
        extra: dict[str, object] = {}
        if removal.connections or removal.pending:
            # Counts and registry ids only: nothing that names the Microsoft account.
            extra = {
                "connections": len(removal.connections),
                "connection_ids": ",".join(removal.connections),
                "open_processes": removal.pending,
            }
        entry = await store.append(
            REMOVED,
            "registry",
            {
                **extra,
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


@dataclass(frozen=True)
class ServiceRemoval:
    """What the removal of one service takes; the accounts it unbinds stay."""

    service: str
    accounts: tuple[str, ...]
    unbound: tuple[str, ...]
    credentials: int
    mandates: int
    held: bool
    # Accounts of the service that are connections of persons (a grant with a sealed token).
    connections: tuple[str, ...] = ()

    @property
    def empty(self) -> bool:
        return not (self.accounts or self.unbound or self.mandates or self.held)

    def counts(self) -> str:
        return (
            f"{len(self.accounts)} accounts, {self.credentials} credentials,"
            f" {self.mandates} mandates, {len(self.unbound)} accounts unbound,"
            f" {'1 hold' if self.held else '0 holds'}, {len(self.connections)} connections"
        )

    def refusal(self) -> str:
        """Why a confirmed run is refused, and the way out; empty when it is not."""
        if not self.connections:
            return ""
        return (
            f"{len(self.connections)} connections of persons to Microsoft 365 hold the service"
            f" {self.service} and their refresh tokens: end them first (a person or an"
            " the operator command end-connections does it for all of them, first as a dry run),"
            " then run remove-service again"
        )


def valid_service(service: str) -> str:
    """A service name; a module name (`papaia-<service>`) is refused."""
    if (
        not isinstance(service, str)
        or len(service) > SERVICE_MAX
        or not SERVICE.fullmatch(service)
        or service.startswith("papaia-")
    ):
        raise RegistryError("CONNECT-INVALID", "service")
    return service


async def plan_service_removal(store: Store, service: str) -> ServiceRemoval:
    """What `remove_service` would take now; changes nothing."""
    service = valid_service(service)
    accounts = await store.accounts()
    of_service = [a for a in accounts if service in a.services]
    owned = [a.id for a in of_service if a.service_owner is not None]
    credentials = sum([await store.envelope(i) is not None for i in owned])
    mandates = await store.mandates([a.id for a in accounts])
    granted = {g.account_id for g in await store.grants()}
    return ServiceRemoval(
        service,
        tuple(sorted(owned)),
        tuple(sorted(a.id for a in of_service if a.service_owner is None)),
        credentials,
        sum(1 for _, of, _ in mandates if of == service),
        service in await store.holds(),
        tuple(sorted(a.id for a in of_service if a.id in granted)),
    )


async def plan_end_connections(store: Store, service: str) -> tuple[str, ...]:
    """The accounts of the service that are connections of persons; changes nothing."""
    service = valid_service(service)
    granted = {g.account_id for g in await store.grants()}
    return tuple(
        sorted(a.id for a in await store.accounts() if service in a.services and a.id in granted)
    )


async def end_connections(
    store: Store, signer: Signer, service: str, *, operator: str, reason: str
) -> tuple[str, ...]:
    """End every connection of persons that hangs on the service: the account with its sealed
    token and its grant go, one journal entry and one audit row for each connection.

    Runs with the owner's login whatever the switch for connections says; a connection being
    made waits, and one that starts later finds this step committed. Nothing to end: nothing
    is written. The registry cannot revoke at Microsoft; the entries name the operator and the
    connection, never the Microsoft account.
    """
    service = valid_service(service)
    operator, reason = valid_operator(operator), valid_reason(reason)
    async with store.atomic():
        await store.exclude_connections()
        ended = await plan_end_connections(store, service)
        for account_id in ended:
            grant = await store.grant(account_id)
            await store.delete_account(account_id)
            entry = await store.append(
                "m365.grant.revoked",
                "registry",
                {
                    "account": account_id,
                    "application": grant.application if grant else "",
                    "by": "operator",
                    "operator": operator,
                    "reason": reason,
                },
                signer,
            )
            await store.audit(config_event("end-connections", new_correlation_id(), 1))
            log.info(
                "journal seq=%d kind=m365.grant.revoked digest=%s mac=%s",
                entry.seq,
                entry.digest,
                entry.mac,
            )
    return ended


async def remove_service(
    store: Store, signer: Signer, service: str, *, operator: str, reason: str
) -> ServiceRemoval:
    """Remove what the registry holds for the service, in one transaction with journal
    entry and audit row.

    Nothing to remove: nothing is written (a second run changes nothing).
    """
    service = valid_service(service)
    operator, reason = valid_operator(operator), valid_reason(reason)
    async with store.atomic():
        # A connection being made finishes first, and the next one waits for this step: the plan
        # below is what the unbinding then acts on.
        await store.exclude_connections()
        removal = await plan_service_removal(store, service)
        if removal.refusal():
            raise RegistryError("CONNECT-STATE", removal.refusal())
        if removal.empty:
            return removal
        for account_id in removal.accounts:
            # Credentials and mandates go with the account (ON DELETE CASCADE).
            await store.delete_account(account_id)
        await store.unbind_service(service)
        await store.drop_hold(service)
        entry = await store.append(
            SERVICE_REMOVED,
            "registry",
            {
                "service": service,
                "accounts": len(removal.accounts),
                "account_ids": ",".join(removal.accounts),
                "credentials": removal.credentials,
                "unbound": len(removal.unbound),
                "mandates": removal.mandates,
                "held": removal.held,
                "operator": operator,
                "reason": reason,
            },
            signer,
        )
        await store.audit(
            config_event("remove-service", new_correlation_id(), len(removal.accounts))
        )
    log.info(
        "journal seq=%d kind=%s digest=%s mac=%s",
        entry.seq,
        SERVICE_REMOVED,
        entry.digest,
        entry.mac,
    )
    return removal
