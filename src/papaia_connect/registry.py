"""Rules of the registry.

- A target is set up by an administrator. The platform setting
  `approvals.four_eyes` decides whether a second person approves it: another
  administrator or a holder of `papaia-confirm`, never the proposer. With
  four eyes off the proposer's approval is marked `selbstfreigabe` in its
  audit row. The profile `kritis` always needs four eyes.
- A person adds an own account on an approved target of one of its groups,
  with no further approval. A team account belongs to a group the person is
  a member of; every member may let it be used.
- The owner decides which services of the platform may use an account; by
  default all of them.
- A service gets credentials only for a person it acts for, sealed for one
  call, and only while the target is approved. Every hand-over is journalled
  without its value.
- Without the person's token a service needs a running mandate of the person.
  Where only that is missing the refusal says so (`CONNECT-CONSENT-MISSING`);
  an account of someone else and one that does not exist look alike.
- A change, its journal entry and its audit row (`papaia.audit/1`) commit
  together: what cannot be recorded does not happen.
- An administrator adds a company account that belongs to a service account
  of the platform (`service:<service account>`), for example the source of
  a document ingester. Only that service account gets its credentials, with
  its own token, and every hand-over is journalled and audited; no person,
  gate or other service gets them, and no mandate is involved.
- The operator removes a person who left (`papaia_connect.removal`);
  afterwards a service asking for her is refused (`CONNECT-FORBIDDEN`)
  until she signs in again.
- A key change re-encrypts every stored credential under a new data key and
  removes the keys nothing needs any more.
"""

from __future__ import annotations

import functools
import hashlib
import logging
import time
import unicodedata
import uuid
from collections.abc import Awaitable, Callable, Coroutine, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any, Concatenate
from urllib.parse import unquote

from papaia_kit.catalog import SELF_APPROVAL_FLAG
from papaia_kit.correlation import new_correlation_id

from papaia_connect.approvals import FourEyes
from papaia_connect.assertion import build_assertion
from papaia_connect.audit import PENDING, config_event, finished, flag, refer
from papaia_connect.certificate import load_certificate
from papaia_connect.crypto import KeyProvider, MasterKeys, open_values, rewrap, seal_values
from papaia_connect.journal import Signer, verify_structure
from papaia_connect.keyceremony import key_in_use, ref_of
from papaia_connect.m365 import (
    HALT_CODE,
    TOKEN_HOST,
    TOKEN_PORT,
    Quota,
    Signing,
    valid_guid,
    valid_resources,
)
from papaia_connect.m365 import (
    SERVICE as M365_SERVICE,
)
from papaia_connect.m365_resources import (
    assess,
    handover_resources,
    read_resources,
    resource_counts,
    warn_once,
)
from papaia_connect.model import (
    APPLICATION_KINDS,
    ASSERTION_FORMATS,
    CONSENT_MISSING,
    DATA_CLASSES,
    GROUP,
    HOST,
    LABEL_MAX,
    PATH,
    PATH_MAX,
    PROTOCOLS,
    SERVER_KINDS,
    SERVICE_OWNER,
    Account,
    Application,
    JournalEntry,
    KeyVersion,
    Person,
    RegistryError,
    Target,
)
from papaia_connect.person_connections import PersonConnections
from papaia_connect.resources_check import counts, scan
from papaia_connect.sealing import SealingError, claims_for, new_reference, seal
from papaia_connect.service_accounts import PLATFORM_ACCOUNTS, ServiceAccounts
from papaia_connect.store import Store

# A refusal of the hand-over of m365 is written to the journal once for an account, a caller and
# a reason within this window; the ones left out are counted in the next entry (decision 16).
REFUSAL_WINDOW_S = 60.0
# A refusal that names a lasting cause of the account (its stored text cannot be released) is
# written once an hour for each cause; a caller polling every few minutes would otherwise
# write one entry for each call. A new cause is a new key, so it is written at once.
CAUSE_WINDOW_S = 3600.0
REFUSALS_KEPT = 4096

log = logging.getLogger("papaia_connect.journal")
NONCE_MAX = 128
# How long the registry remembers a client nonce: far longer than the token that asked.
ATTEMPT_PURGE_BATCH = 5000
ATTEMPT_PURGE_STEPS = 100
NONCE_KEEP_S = 86400.0
HOUR_S = 3600.0
# The service whose quota and hold the signatures of persons share with those of the teams.
PERSON_SERVICE = M365_SERVICE
PERSON_REFUSAL_REASONS = ("person_minute", "person_hour", "application_minute", "application_hour")
PERSON_REFUSAL_LOG_S = 60.0
# The quota of the signatures of persons, apart from the one of the teams. Per person: 30 a
# minute (a burst of parallel refreshes passes) and 300 an hour, which holds the exchanges and
# the redemptions (60 an hour each by default) with a retry each. The application as a whole:
# 40 times the rate and 80 times the ceiling of one person, so that no single person can use
# it up, and nobody is refused for what another did unless some dozens of persons ask at once.
PERSON_QUOTA = Quota(
    rate_s=60,
    rate_application=1200,
    rate_caller=30,
    ceiling_s=3600,
    ceiling_application=24000,
    ceiling_caller=300,
)
DAY_S = 86400.0
PROFILES = ("standard", "kritis")
# Fields of a credential: SFTP takes a private key (with its passphrase), S3
# the secret access key (the access key id is the user name).
SECRET_FIELDS = (
    "password",
    "token",
    "client_secret",
    "api_key",
    "private_key",
    "passphrase",
    "secret_access_key",
)
USERNAME_MAX = 254


@dataclass(frozen=True)
class Handed:
    """Credentials of one account for one call, sealed to the caller's key."""

    reference: str
    target: Target
    account: Account
    sealed: dict[str, str] = field(repr=False)


@dataclass
class _Call:
    """A hand-over of the target m365 and what is known of it so far (for the refusal entry)."""

    service: str
    caller: str
    account: Account
    target: Target
    recipient: str = field(repr=False)
    nonce: str = field(repr=False)
    jti: str = ""
    alg: str = ""
    key: str = ""
    key_version: int = 0
    cause: str = ""
    values: dict[str, str] = field(default_factory=dict, repr=False)


def _window_of(key: tuple[str, str, str, str]) -> float:
    return CAUSE_WINDOW_S if key[3] else REFUSAL_WINDOW_S


def check_recipient(recipient: str, service: str) -> None:
    """Refuse a key that cannot be sealed to before anything is signed or counted."""
    try:
        seal({}, recipient, new_reference(), service)
    except SealingError:
        raise RegistryError("CONNECT-INVALID", "recipient key") from None


def verify_chain(entries: Sequence[JournalEntry]) -> bool:
    """True when every entry follows the one before it and its digest holds."""
    return verify_structure(entries) is None


def _atomic[**P, R](
    fn: Callable[Concatenate[Registry, P], Awaitable[R]],
) -> Callable[Concatenate[Registry, P], Coroutine[Any, Any, R]]:
    """The change, its journal entry and the audit row of the running request
    commit together (one transaction)."""

    async def wrapper(registry: Registry, /, *args: P.args, **kwargs: P.kwargs) -> R:
        async with registry.store.atomic():
            out = await fn(registry, *args, **kwargs)
            pending = PENDING.get()
            if pending is not None and pending.on_success and not pending.written:
                await registry.store.audit(finished(pending.event))
                pending.written = True
            return out

    functools.update_wrapper(wrapper, fn)

    return wrapper


def _valid_target(spec: dict[str, Any]) -> dict[str, Any]:
    try:
        protocol, host = str(spec["protocol"]), str(spec["host"]).lower()
        port, max_class = int(spec["port"]), str(spec["max_class"])
        groups = tuple(sorted({str(g) for g in spec["groups"]}))
        kind = str(spec.get("kind") or "")
    except (KeyError, TypeError, ValueError):
        raise RegistryError("CONNECT-INVALID", "target fields") from None
    if (
        protocol not in PROTOCOLS
        or not HOST.fullmatch(host)
        or not 0 < port < 65536  # noqa: PLR2004
        or max_class not in DATA_CLASSES
        or not groups
        or not all(GROUP.fullmatch(g) for g in groups)
        or kind not in SERVER_KINDS.get(protocol, ("",))
    ):
        raise RegistryError("CONNECT-INVALID", "target fields")
    tls = bool(spec.get("tls", True))
    if protocol == "m365" and (host != TOKEN_HOST or port != TOKEN_PORT or not tls):
        # The target names the token endpoint and nothing else; no request names a host.
        raise RegistryError("CONNECT-INVALID", "target fields")
    return {
        "protocol": protocol,
        "host": host,
        "port": port,
        "max_class": max_class,
        "groups": groups,
        "tls": tls,
        "kind": kind,
    }


def _valid_path(path: str) -> bool:
    """An absolute path without `..` segments, also behind percent escapes.

    A client may decode the escapes, so neither a `..` segment, a backslash
    nor a control character may hide behind them.
    """
    if len(path) > PATH_MAX or not PATH.fullmatch(path):
        return False
    decoded = unquote(path)
    if "\\" in decoded or any(unicodedata.category(c) == "Cc" for c in decoded):
        return False
    return ".." not in decoded.split("/")


def _account_fields(label: str, username: str, path: str, secret: dict[str, str]) -> str:
    """The label as stored; refuses fields outside their limits."""
    label = " ".join(label.split())
    if not label or len(label) > LABEL_MAX or not username or len(username) > USERNAME_MAX:
        raise RegistryError("CONNECT-INVALID", "label or user name")
    if path and not _valid_path(path):
        raise RegistryError("CONNECT-INVALID", "path")
    if not secret or not set(secret) <= set(SECRET_FIELDS):
        raise RegistryError("CONNECT-INVALID", "credential fields")
    return label


class Registry:
    def __init__(
        self,
        store: Store,
        keys: KeyProvider,
        *,
        services: Iterable[str],
        signer: Signer,
        four_eyes: FourEyes | None = None,
        profile: str = "standard",
        persons_per_hour: int = 0,
        clock: Callable[[], float] = time.monotonic,
        mandate_days: int = 0,
        person_token_services: frozenset[str] = frozenset(),
        wall: Callable[[], float] = time.time,
        service_accounts: Mapping[str, str] | None = None,
        known_accounts: ServiceAccounts = PLATFORM_ACCOUNTS,
        signing: Signing | None = None,
        signing_factory: Callable[[], Awaitable[Signing]] | None = None,
        application_check: Callable[[], object] | None = None,
    ) -> None:
        if profile not in PROFILES:
            raise RegistryError("CONNECT-INVALID", f"profile {profile}")
        self.store, self.keys, self.profile = store, keys, profile
        # The target m365: the key service of the signing keys, the quota and the halt.
        # None while the installation has not set it up; every hand-over then fails closed.
        self.signing = signing
        self._signing_factory = signing_factory
        # Asked before an application is made: raises while the installation cannot sign.
        self._application_check = application_check
        self._refusals: dict[tuple[str, str, str, str], tuple[float, int]] = {}
        # The connections of persons to m365: set by the service when the function is on.
        self.persons: PersonConnections | None = None
        self.person_refusals: dict[str, int] = {}
        # Refusals of the hand-over while no signing exists (counted by code, as `Signing` does).
        self.unsigned_refusals: dict[str, int] = {}
        self._person_refusal_log: dict[str, tuple[float, int]] = {}
        self.resource_findings: dict[str, int] = {}
        self._periodic_runs = 0
        # The journal marks need the installation's key; there is no fallback
        # key, so a registry without one cannot mark its journal at random.
        self.signer: Signer = signer
        # Brake against mass retrieval: a service asking for more distinct
        # persons within an hour is held (0: off). Counted per process.
        self.persons_per_hour, self.clock = persons_per_hour, clock
        self._recent: dict[str, dict[str, float]] = {}
        # Whether a second person approves a target: the platform setting,
        # read from the catalog; without one, four eyes are on. Critical
        # infrastructure always needs them and never sends credentials
        # without TLS.
        self.approvals = four_eyes or FourEyes(lambda: None, profile=profile)
        # The services of this installation that may ask for credentials.
        self.services = tuple(services)
        # Use without the person's token needs a running mandate; 0 days: no
        # end. Services named here never use an account without the person.
        self.mandate_days, self.wall = mandate_days, wall
        self.person_token_services = frozenset(person_token_services)
        # Service accounts of the callers and their service: only these may
        # own accounts (`service:<service account>`) and fetch them.
        self.known_accounts = known_accounts
        self.service_accounts = {
            account: service
            for account, service in (service_accounts or {}).items()
            if service in self.services and known_accounts.belongs_to(account, service)
        }

    @property
    def four_eyes(self) -> bool:
        return self.profile == "kritis" or self.approvals.required()

    # --- journal -----------------------------------------------------------

    async def _log(self, kind: str, actor: str, facts: dict[str, Any]) -> None:
        entry = await self.store.append(kind, actor, facts, self.signer)
        log.info(
            "journal seq=%d kind=%s digest=%s mac=%s", entry.seq, kind, entry.digest, entry.mac
        )

    async def journal(self) -> list[JournalEntry]:
        return await self.store.journal()

    # --- targets -----------------------------------------------------------

    @_atomic
    async def propose_target(self, by: Person, spec: dict[str, Any]) -> Target:
        if not by.admin:
            raise RegistryError("CONNECT-FORBIDDEN")
        fields = _valid_target(spec)
        if self.profile == "kritis" and not fields["tls"]:
            raise RegistryError("CONNECT-INVALID", "a target without TLS")
        target = Target(uuid.uuid4().hex, **fields, state="proposed", proposed_by=by.subject)
        refer("target", target.id)
        await self.store.put_target(target)
        await self._log(
            "target.proposed",
            by.subject,
            {"target": target.id, "protocol": target.protocol, "host": target.host},
        )
        if self.four_eyes:
            return target
        flag(SELF_APPROVAL_FLAG)
        return await self._approve(by, target)

    async def _target(self, target_id: str) -> Target:
        target = await self.store.target(target_id)
        if target is None:
            raise RegistryError("CONNECT-NOT-FOUND")
        return target

    @_atomic
    async def approve_target(self, by: Person, target_id: str) -> Target:
        four_eyes = self.four_eyes  # one reading for the whole decision
        if not (by.admin or (four_eyes and by.confirms)):
            raise RegistryError("CONNECT-FORBIDDEN")
        target = await self._target(target_id)
        if target.state != "proposed":
            raise RegistryError("CONNECT-STATE")
        if target.proposed_by == by.subject:
            if four_eyes:
                raise RegistryError("CONNECT-FOUR-EYES")
            flag(SELF_APPROVAL_FLAG)
        return await self._approve(by, target)

    async def _approve(self, by: Person, target: Target) -> Target:
        target = replace(target, state="approved", approved_by=by.subject)
        await self.store.put_target(target)
        await self._log("target.approved", by.subject, {"target": target.id})
        return target

    @_atomic
    async def withdraw_target(self, by: Person, target_id: str) -> Target:
        """Withdrawing needs one administrator: it only takes rights away."""
        if not by.admin:
            raise RegistryError("CONNECT-FORBIDDEN")
        target = replace(await self._target(target_id), state="withdrawn")
        await self.store.put_target(target)
        await self._log("target.withdrawn", by.subject, {"target": target.id})
        return target

    async def targets_for(self, person: Person) -> list[Target]:
        """Approved targets a person may add an account on; all for an administrator.

        While four eyes are on, a holder of `papaia-confirm` also sees the
        targets waiting for a second person.
        """
        out = await self.store.targets()
        if person.admin:
            return out
        # The second person sees the targets waiting for an approval.
        waiting = person.confirms and self.four_eyes
        return [
            t
            for t in out
            if (t.state == "approved" and set(t.groups) & person.groups)
            or (waiting and t.state == "proposed")
        ]

    # --- accounts ----------------------------------------------------------

    @_atomic
    async def add_account(
        self,
        by: Person,
        target_id: str,
        *,
        label: str,
        username: str,
        secret: dict[str, str],
        team: str | None = None,
        services: Sequence[str] | None = None,
        path: str = "",
    ) -> Account:
        target = await self._target(target_id)
        if target.state != "approved" or not set(target.groups) & by.groups:
            raise RegistryError("CONNECT-TARGET-NOT-APPROVED")
        if target.protocol == "m365":
            # Only the service of the add-on owns such an account, and it has no secret.
            raise RegistryError("CONNECT-INVALID", "target")
        if team is not None and team not in by.groups:
            raise RegistryError("CONNECT-FORBIDDEN")
        label = _account_fields(label, username, path, secret)
        chosen = self._services(services)
        owner = f"group:{team}" if team else f"person:{by.subject}"
        account = Account(
            uuid.uuid4().hex, target.id, owner, label, username, chosen, by.subject, path
        )
        refer("account", account.id)
        values = {**{k: str(v) for k, v in secret.items()}, "username": username}
        await self.store.put_account(
            account, await seal_values(self.keys, account.id, target.id, values)
        )
        await self._mandate(account, chosen)
        await self._log(
            "account.added",
            by.subject,
            {"account": account.id, "target": target.id, "owner": owner},
        )
        return account

    def _services(self, services: Sequence[str] | None) -> tuple[str, ...]:
        if services is None:
            # Choosing a service gives it a mandate: an add-on from a catalog
            # gets one only when the person names it.
            return tuple(s for s in self.services if not self.known_accounts.of_add_on(s))
        chosen = tuple(sorted(set(services)))
        if not set(chosen) <= set(self.services):
            raise RegistryError("CONNECT-INVALID", "unknown service")
        return chosen

    def _owns(self, person: Person, account: Account) -> bool:
        kind, _, who = account.owner.partition(":")
        return (kind == "person" and who == person.subject) or (
            kind == "group" and who in person.groups
        )

    async def _own_account(self, by: Person, account_id: str) -> Account:
        account = await self.store.account(account_id)
        if account is None or not self._owns(by, account):
            raise RegistryError("CONNECT-NOT-FOUND")
        return account

    async def note_foreign(
        self,
        actor: str,
        account_id: str,
        action: str,
        *,
        for_person: str | None = None,
        service: str = "",
    ) -> None:
        """Journal an attempt on the connection of another person.

        `actor` is who did it: the person, or the service account that asked for a person
        (`for_person`). Only a connection that exists and belongs to somebody else counts; an
        id that is nobody's is no attempt on anything and is not written. The entry names the
        actor, the connection and the kind of attempt, never its owner. It has a transaction of
        its own, written after the refusal rolled back the step that was refused; a failure to
        write it never changes the refusal.
        """
        try:
            account = await self.store.account(account_id)
            if (
                account is None
                or not account.application
                or not account.owner.startswith("person:")
                or account.owner == f"person:{for_person or actor}"
            ):
                return
            facts = {
                "account": account_id,
                "action": action,
                **({"service": service} if service else {}),
            }
            async with self.store.atomic():
                await self._log("m365.grant.foreign", actor, facts)
        except Exception as failed:  # noqa: BLE001 - the refusal stands whether it was recorded
            log.error("attempt on a connection not journalled: %s", type(failed).__name__)

    @staticmethod
    def _owners(person: Person) -> list[str]:
        return [f"person:{person.subject}", *(f"group:{g}" for g in sorted(person.groups))]

    async def accounts_of(self, person: Person) -> list[Account]:
        return await self.store.accounts_owned(self._owners(person))

    async def set_services(self, by: Person, account_id: str, services: Sequence[str]) -> Account:
        try:
            return await self._set_services(by, account_id, services)
        except RegistryError as exc:
            if exc.code == "CONNECT-NOT-FOUND":
                await self.note_foreign(by.subject, account_id, "services")
            raise

    @_atomic
    async def _set_services(self, by: Person, account_id: str, services: Sequence[str]) -> Account:
        account = await self._own_account(by, account_id)
        if account.application:
            # An account of m365 names no service the person chooses.
            raise RegistryError("CONNECT-INVALID", "account")
        account = replace(account, services=self._services(services))
        await self.store.put_account(account, None)
        await self.store.drop_mandates(account.id, account.services)
        known = {service for _, service, _ in await self.store.mandates([account.id])}
        await self._mandate(account, [x for x in account.services if x not in known])
        await self._log(
            "account.services",
            by.subject,
            {"account": account.id, "services": ",".join(account.services)},
        )
        return account

    def _until(self) -> float | None:
        return self.wall() + self.mandate_days * DAY_S if self.mandate_days else None

    async def _mandate(self, account: Account, services: Iterable[str]) -> None:
        for service in services:
            await self.store.put_mandate(account.id, service, self._until())

    async def mandates_of(self, person: Person) -> list[dict[str, str]]:
        """The mandates on the person's accounts; `expires_at` empty: no end."""
        ids = [a.id for a in await self.accounts_of(person)]
        return [
            {
                "account": account,
                "service": service,
                "expires_at": "" if expires is None else _iso(expires),
            }
            for account, service, expires in await self.store.mandates(ids)
        ]

    async def end_mandate(self, by: Person, account_id: str, service: str) -> None:
        """Without a mandate the service uses the account only with the person's token.

        The mandate stays ended: neither the person's activity nor the same
        choice of services renews it. Only removing the service and choosing
        it again gives a new one.
        """
        try:
            await self._end_mandate(by, account_id, service)
        except RegistryError as exc:
            if exc.code == "CONNECT-NOT-FOUND":
                await self.note_foreign(by.subject, account_id, "mandate")
            raise

    @_atomic
    async def _end_mandate(self, by: Person, account_id: str, service: str) -> None:
        account = await self._own_account(by, account_id)
        await self.store.end_mandate(account.id, service, self.wall())
        await self._log("mandate.ended", by.subject, {"account": account.id, "service": service})

    async def delete_account(self, by: Person, account_id: str) -> None:
        try:
            await self._delete_account(by, account_id)
        except RegistryError as exc:
            if exc.code == "CONNECT-NOT-FOUND":
                await self.note_foreign(by.subject, account_id, "delete")
            raise

    @_atomic
    async def _delete_account(self, by: Person, account_id: str) -> None:
        account = await self._own_account(by, account_id)
        if account.application:
            # A person's connection: the same step as the person's own revocation.
            await self.revoke_connection(account.id, by.subject, "person")
            return
        await self.store.delete_account(account.id)
        await self._log("account.deleted", by.subject, {"account": account.id})

    @_atomic
    async def revoke_connection(
        self, account_id: str, actor: str, by: str, *, unconfirmed_only: bool = False
    ) -> bool:
        """End a person's connection: the account, its token and its grant go in one step.

        The registry cannot revoke at Microsoft; the journal entry names the connection and who
        ended it, never the Microsoft account.
        """
        grant = await self.store.grant(account_id)
        if grant is None:
            return False
        if unconfirmed_only:
            # The state is checked again by the deletion itself: a connection confirmed since
            # it was read stays.
            if not await self.store.delete_unconfirmed(account_id):
                return False
        else:
            await self.store.delete_account(account_id)
        await self._log(
            "m365.grant.revoked",
            actor,
            {"account": account_id, "application": grant.application, "by": by},
        )
        return True

    # --- use by services ---------------------------------------------------

    async def seen(self, person: Person) -> None:
        """Remember the memberships of a person from its last verified token.

        A service never names the groups of a person; team accounts are
        matched against what the person's own token said.
        """
        if await self.store.person_groups(person.subject) != person.groups:
            await self.store.put_person(person.subject, person.groups)
        until = self._until()
        if until is not None:
            # An active person keeps the running mandates on their accounts
            # running; one the person ended stays ended.
            ids = [a.id for a in await self.accounts_of(person)]
            await self.store.renew_mandates(ids, until)

    async def _refusal(
        self, service: str, person: str, account: Account | None, *, by_person: bool = False
    ) -> str | None:
        """Why the service does not get the account for this person, if so.

        The consent is named only once the person owns the account and chose
        the service; before that nothing tells whose account it is.
        """
        if account is None or service not in self.services or service not in account.services:
            return "CONNECT-NOT-ALLOWED"
        groups = await self.store.person_groups(person) or frozenset()
        if not self._owns(Person(person, groups), account):
            return "CONNECT-NOT-ALLOWED"
        if by_person or await self._mandated(service, account):
            return None
        return CONSENT_MISSING

    async def _removed(self, person: str) -> bool:
        """The operator removed the person (`remove-person`) and she has not signed in since."""
        return await self.store.person_groups(person) is None and await self.store.removed_person(
            person
        )

    async def _mandated(self, service: str, account: Account) -> bool:
        if service in self.person_token_services:
            return False
        exists, expires = await self.store.mandate(account.id, service)
        return exists and (expires is None or expires > self.wall())

    async def usable(
        self,
        service: str,
        person: str,
        *,
        protocol: str | None = None,
        by_person: bool = False,
    ) -> list[Account]:
        """The accounts a person lets this service use, on approved targets."""
        if service not in self.services:
            return []
        groups = await self.store.person_groups(person) or frozenset()
        out = []
        for account in await self.store.accounts_owned(self._owners(Person(person, groups))):
            if service not in account.services or account.application:
                continue
            if not by_person and not await self._mandated(service, account):
                continue
            target = await self.store.target(account.target_id)
            if target is None or target.state != "approved":
                continue
            if protocol is None or target.protocol == protocol:
                out.append(account)
        return out

    async def _brake(self, service: str, person: str, actor: str) -> None:
        if service in await self.store.holds():
            raise RegistryError("CONNECT-SERVICE-HELD")
        if not self.persons_per_hour:
            return
        now = self.clock()
        seen = self._recent.setdefault(service, {})
        for who in [w for w, at in seen.items() if at <= now - HOUR_S]:
            del seen[who]
        seen[person] = now
        if len(seen) > self.persons_per_hour:
            reason = f"more than {self.persons_per_hour} persons within an hour"
            await self.store.put_hold(service, reason)
            await self._log("service.held", actor, {"service": service, "reason": reason})
            log.warning("service %s held: %s", service, reason)
            raise RegistryError("CONNECT-SERVICE-HELD")

    @_atomic
    async def release_service(self, by: Person, service: str) -> None:
        """An administrator lets a held service fetch credentials again."""
        if not by.admin:
            raise RegistryError("CONNECT-FORBIDDEN")
        await self.store.drop_hold(service)
        self._recent.pop(service, None)
        # A new window starts: without it the next call would hit the ceiling again.
        callers = sorted(a for a, s in self.service_accounts.items() if s == service)
        await self.store.drop_attempts(callers)
        await self._log(
            "service.released", by.subject, {"service": service, "quota_reset": bool(callers)}
        )

    @_atomic
    async def hold_service(self, actor: str, service: str) -> None:
        """Stop a service by hand: it gets nothing until a person releases it.

        `actor` is the name the journal records (a person's subject or a service
        account). Whether the caller may hold is decided by the route from the list
        of permitted callers (`CONNECT_HOLD_CALLERS`), not here; the release stays a
        person's act (`release_service`). The hold lives in the database and every
        replica refuses.
        """
        if service not in self.services:
            raise RegistryError("CONNECT-INVALID", "service")
        await self.store.put_hold(service, "operator")
        await self._log("service.held", actor, {"service": service, "reason": "operator"})

    async def uses_of(self, person: Person, limit: int = 100) -> list[dict[str, str]]:
        """When which service used which of the person's accounts, newest first."""
        return [
            {
                "service": str(e.facts.get("service", "")),
                "account": str(e.facts.get("account", "")),
                "at": e.at,
            }
            for e in await self.store.uses_of(person.subject, limit)
        ]

    async def _once(self, client_nonce: str) -> None:
        """On the path of the target m365 the client names a nonce for each call: a second use
        of it is refused, in every replica, so a recorded request cannot make the registry sign
        again (a repeat costs quota and a signature)."""
        digest = hashlib.sha256(client_nonce.encode()).hexdigest()
        if not await self.store.take_nonce(digest, self.wall(), NONCE_KEEP_S):
            raise RegistryError("CONNECT-INVALID", "client nonce")

    async def use(
        self,
        service: str,
        person: str,
        account_id: str,
        recipient: str,
        client_nonce: str,
        *,
        by_person: bool = False,
        actor: str | None = None,
    ) -> Handed:
        """Credentials sealed for one call, unless the service is held.

        The journal names who acted: the person for a use with the person's
        token, else `actor`, the service account of the calling service,
        which the kit's naming register or the installation register must list
        for the service's module.
        The brake runs outside the transaction of the hand-over, so a hold it
        sets stays when the call is refused.
        """
        if by_person:
            actor = person
        elif actor is None or not self.known_accounts.belongs_to(actor, service):
            raise RegistryError("CONNECT-FORBIDDEN")
        await self._brake(service, person, actor)
        try:
            return await self._use(
                service,
                person,
                account_id,
                recipient,
                client_nonce,
                actor=actor,
                by_person=by_person,
            )
        except RegistryError as exc:
            if exc.code == "CONNECT-NOT-ALLOWED":
                # The actor is who asked: the person with their own token, else the service
                # account that named the person.
                await self.note_foreign(
                    actor, account_id, "use", for_person=person, service=service
                )
            raise

    @_atomic
    async def _use(
        self,
        service: str,
        person: str,
        account_id: str,
        recipient: str,
        client_nonce: str,
        *,
        actor: str,
        by_person: bool = False,
    ) -> Handed:
        """Credentials sealed for one call; a missing and a foreign account look alike."""
        if not client_nonce or len(client_nonce) > NONCE_MAX:
            raise RegistryError("CONNECT-INVALID", "client nonce")
        if await self._removed(person):
            raise RegistryError("CONNECT-FORBIDDEN")
        account = await self.store.account(account_id)
        refusal = await self._refusal(service, person, account, by_person=by_person)
        if account is None or refusal is not None:
            raise RegistryError(refusal or "CONNECT-NOT-ALLOWED")
        target = await self._target(account.target_id)
        if target.state != "approved":
            raise RegistryError("CONNECT-TARGET-NOT-APPROVED")
        if target.protocol == "m365":
            # An account of m365 is handed over by `use_own` only; a person's connection keeps
            # its refresh token here and never lets it out through the generic path.
            raise RegistryError("CONNECT-NOT-ALLOWED")
        handed = await self._sealed(
            service, person, account, target, recipient=recipient, client_nonce=client_nonce
        )
        if by_person and self.mandate_days:
            # Working with the person renews the mandate for work without them.
            await self.store.renew_mandates([account.id], self._until() or 0.0)
        await self._log(
            "account.used",
            actor,
            {
                "account": account.id,
                "service": service,
                "person": person,
                "by": "person-token" if by_person else "service",
            },
        )
        return handed

    async def _sealed(
        self,
        service: str,
        person: str,
        account: Account,
        target: Target,
        *,
        recipient: str,
        client_nonce: str,
        values: dict[str, str] | None = None,
    ) -> Handed:
        """The credentials of the account sealed to the caller's key of this call.

        `values` are the values of an account that has no envelope (the target m365).
        """
        envelope = None if values is not None else await self.store.envelope(account.id)
        if envelope is None and values is None:
            raise RegistryError("CONNECT-NOT-ALLOWED")
        reference = new_reference()
        claims = claims_for(
            account=account.id,
            person=person,
            service=service,
            client_nonce=client_nonce,
            target={
                "protocol": target.protocol,
                "host": target.host,
                "port": target.port,
                "tls": target.tls,
                "path": account.path,
                "kind": target.kind,
            },
            values=values
            if values is not None
            else await open_values(self.keys, envelope, target.id),  # type: ignore[arg-type]
        )
        try:
            sealed = seal(claims, recipient, reference, service)
        except SealingError:
            raise RegistryError("CONNECT-INVALID", "recipient key") from None
        return Handed(reference, target, account, sealed)

    # --- accounts of services ----------------------------------------------

    def _service_of(self, service_account: str) -> str:
        """The service of a service account that may own accounts."""
        service = self.service_accounts.get(service_account)
        if service is None:
            raise RegistryError("CONNECT-INVALID", "service account")
        return service

    @_atomic
    async def add_service_account(
        self,
        by: Person,
        target_id: str,
        *,
        service_account: str,
        label: str,
        username: str = "",
        secret: dict[str, str] | None = None,
        path: str = "",
        application: str = "",
        resources: str = "",
    ) -> Account:
        """A company account owned by a service account; only that one fetches it.

        On a target `m365` the account has no credentials: it names a Microsoft
        application and the mailboxes released; a secret is refused.
        """
        if not by.admin:
            raise RegistryError("CONNECT-FORBIDDEN")
        service = self._service_of(service_account)
        target = await self._target(target_id)
        if target.state != "approved":
            raise RegistryError("CONNECT-TARGET-NOT-APPROVED")
        owner = f"{SERVICE_OWNER}{service_account}"
        if target.protocol == "m365":
            return await self._add_m365_account(
                by,
                target,
                service,
                owner,
                label=label,
                has_credentials=bool(secret or username or path),
                application=application,
                resources=resources,
            )
        if application or resources:
            raise RegistryError("CONNECT-INVALID", "application")
        label = _account_fields(label, username, path, secret or {})
        assert secret is not None  # noqa: S101 - _account_fields refused an empty one
        account = Account(
            uuid.uuid4().hex, target.id, owner, label, username, (service,), by.subject, path
        )
        refer("account", account.id)
        values = {**{k: str(v) for k, v in secret.items()}, "username": username}
        await self.store.put_account(
            account, await seal_values(self.keys, account.id, target.id, values)
        )
        await self._log(
            "account.added",
            by.subject,
            {"account": account.id, "target": target.id, "owner": owner},
        )
        return account

    async def _add_m365_account(  # noqa: PLR0913
        self,
        by: Person,
        target: Target,
        service: str,
        owner: str,
        *,
        label: str,
        has_credentials: bool,
        application: str,
        resources: str,
    ) -> Account:
        if has_credentials or service != M365_SERVICE:
            raise RegistryError("CONNECT-INVALID", "credential fields")
        label = " ".join(label.split())
        if not label or len(label) > LABEL_MAX:
            raise RegistryError("CONNECT-INVALID", "label")
        found = await self.store.application(application) if application else None
        if found is None or found.target_id != target.id or found.kind != "team":
            raise RegistryError("CONNECT-INVALID", "application")
        account = Account(
            uuid.uuid4().hex,
            target.id,
            owner,
            label,
            "",
            (service,),
            by.subject,
            "",
            found.id,
            valid_resources(resources, found.cloud),
        )
        refer("account", account.id)
        await self.store.put_account(account, None)
        # Counts, never the identifiers of mailboxes, sites or libraries.
        await self._log(
            "account.added",
            by.subject,
            {
                "account": account.id,
                "target": target.id,
                "owner": owner,
                "application": found.id,
                **resource_counts(account.resources),
            },
        )
        return account

    @_atomic
    async def change_service_account(
        self,
        by: Person,
        account_id: str,
        *,
        label: str | None = None,
        resources: str | None = None,
    ) -> Account:
        """Change label and resources of an `m365` account in place; the key stays."""
        if not by.admin:
            raise RegistryError("CONNECT-FORBIDDEN")
        account = await self.store.account(account_id)
        if account is None or account.service_owner is None:
            raise RegistryError("CONNECT-NOT-FOUND")
        if not account.application or (label is None and resources is None):
            raise RegistryError("CONNECT-INVALID", "account")
        changed = []
        if label is not None:
            label = " ".join(label.split())
            if not label or len(label) > LABEL_MAX:
                raise RegistryError("CONNECT-INVALID", "label")
            account = replace(account, label=label)
            changed.append("label")
        if resources is not None:
            application = await self.store.application(account.application)
            if application is None:
                raise RegistryError("CONNECT-INVALID", "application")
            account = replace(account, resources=valid_resources(resources, application.cloud))
            changed.append("resources")
        refer("account", account.id)
        await self.store.put_account(account, None)
        facts: dict[str, Any] = {"account": account.id, "changed": ",".join(changed)}
        if resources is not None:
            facts |= resource_counts(account.resources)
        await self._log("account.changed", by.subject, facts)
        return account

    # --- applications of the target m365 -----------------------------------

    @_atomic
    async def add_application(self, by: Person, spec: dict[str, Any]) -> Application:
        """A Microsoft application: tenant, client, target and assertion format; no key yet."""
        if not by.admin:
            raise RegistryError("CONNECT-FORBIDDEN")
        if self._application_check is not None:
            self._application_check()
        target = await self._target(str(spec.get("target", "")))
        if target.state != "approved" or target.protocol != "m365":
            raise RegistryError("CONNECT-INVALID", "target")
        fmt = spec.get("assertion_format") or "PS256"
        if fmt not in ASSERTION_FORMATS:
            raise RegistryError("CONNECT-INVALID", "assertion format")
        kind = spec.get("kind") or "team"
        if kind not in APPLICATION_KINDS:
            raise RegistryError("CONNECT-INVALID", "application kind")
        application = Application(
            uuid.uuid4().hex,
            valid_guid(spec.get("tenant_id"), "tenant id"),
            valid_guid(spec.get("client_id"), "client id"),
            target.id,
            fmt,
            by.subject,
            kind=kind,
        )
        refer("application", application.id)
        await self.store.put_application(application)
        # Registry ids only: neither tenant nor client id enter the journal.
        await self._log(
            "m365.application.created",
            by.subject,
            {
                "application": application.id,
                "target": target.id,
                "assertion_format": fmt,
                "kind": kind,
            },
        )
        return application

    @_atomic
    async def change_application(
        self,
        by: Person,
        application_id: str,
        assertion_format: str | None = None,
        *,
        tenant_id: str | None = None,
        client_id: str | None = None,
    ) -> Application:
        """The format belongs to the application, with the certificate its header names.

        Tenant and client id may be corrected only until a key version of the application
        was ever active (then an assertion may have been signed): the customer knows the
        client id only after the application exists in the tenant with the certificate of
        the ceremony, whose subject names the registry's application, not the client id.
        The journal names the fields, never their values.
        """
        if not by.admin:
            raise RegistryError("CONNECT-FORBIDDEN")
        found = await self.store.application(application_id)
        if found is None:
            raise RegistryError("CONNECT-NOT-FOUND")
        if assertion_format is None and tenant_id is None and client_id is None:
            raise RegistryError("CONNECT-INVALID", "nothing to change")
        if assertion_format is not None and assertion_format not in ASSERTION_FORMATS:
            raise RegistryError("CONNECT-INVALID", "assertion format")
        new_tenant = found.tenant_id if tenant_id is None else valid_guid(tenant_id, "tenant id")
        new_client = found.client_id if client_id is None else valid_guid(client_id, "client id")
        refer("application", found.id)
        changed: list[str] = []
        if (new_tenant, new_client) != (found.tenant_id, found.client_id):
            await self.store.set_application_ids(found.id, new_tenant, new_client)
            changed += [
                n
                for n, a, b in (
                    ("tenant_id", new_tenant, found.tenant_id),
                    ("client_id", new_client, found.client_id),
                )
                if a != b
            ]
        fmt = found.assertion_format if assertion_format is None else assertion_format
        if fmt != found.assertion_format:
            await self.store.set_application_format(found.id, fmt)
            changed.append("assertion_format")
        facts: dict[str, Any] = {"application": found.id, "fields": changed}
        if "assertion_format" in changed:
            facts["assertion_format"] = fmt
        await self._log("m365.application.changed", by.subject, facts)
        return replace(found, tenant_id=new_tenant, client_id=new_client, assertion_format=fmt)

    async def applications(self, by: Person) -> list[tuple[Application, list[KeyVersion]]]:
        """Applications with their key versions: public data only, for administrators."""
        if not by.admin:
            raise RegistryError("CONNECT-FORBIDDEN")
        keys = await self.store.assertion_keys()
        return [
            (a, [k for k in keys if k.application == a.id]) for a in await self.store.applications()
        ]

    async def service_owned(self, by: Person, service_account: str | None = None) -> list[Account]:
        """The accounts owned by service accounts, for administrators; never a credential."""
        if not by.admin:
            raise RegistryError("CONNECT-FORBIDDEN")
        return [
            a
            for a in await self.store.accounts()
            if a.service_owner is not None
            and (service_account is None or a.service_owner == service_account)
        ]

    @_atomic
    async def delete_service_account(self, by: Person, account_id: str) -> None:
        if not by.admin:
            raise RegistryError("CONNECT-FORBIDDEN")
        account = await self.store.account(account_id)
        if account is None or account.service_owner is None:
            raise RegistryError("CONNECT-NOT-FOUND")
        await self.store.delete_account(account.id)
        await self._log("account.deleted", by.subject, {"account": account.id})

    def _owned_by(self, service: str, service_account: str, account: Account | None) -> bool:
        # The account names the service it was added for: a service account that
        # passes to another add-on does not take the stored credentials along.
        return (
            account is not None
            and account.service_owner == service_account
            and service in account.services
            and self.service_accounts.get(service_account) == service
        )

    async def own_accounts(
        self, service: str, service_account: str, *, protocol: str | None = None
    ) -> list[Account]:
        """The accounts the calling service account owns, on approved targets."""
        if self.service_accounts.get(service_account) != service:
            return []
        out = []
        for account in await self.store.accounts_owned([f"{SERVICE_OWNER}{service_account}"]):
            if service not in account.services:
                continue
            target = await self.store.target(account.target_id)
            if target is None or target.state != "approved":
                continue
            if protocol is None or target.protocol == protocol:
                out.append(account)
        return out

    async def periodic(self) -> None:
        """The steps of the periodic tick. Each stands alone: one that fails is logged and
        the others still run (the scan reads every account, so it comes last)."""
        steps: list[tuple[str, Callable[[], Awaitable[None]]]] = [
            ("flush_refusals", self.flush_refusals),
            ("purge_nonces", self.purge_nonces),
            ("purge_attempts", self.purge_attempts),
        ]
        if self.persons is not None:
            steps.append(("housekeeping", self.persons.housekeeping))
        steps.append(("scan_resources", self.scan_resources))
        self._periodic_runs += 1
        run = self._periodic_runs
        for name, step in steps:
            try:
                await step()
            except Exception as exc:  # noqa: BLE001 - the next tick tries again
                # The name of the step and the type of the failure, never its text.
                log.error(
                    "periodic run=%d step=%s result=error type=%s", run, name, type(exc).__name__
                )
            else:
                log.debug("periodic run=%d step=%s result=ok", run, name)

    async def purge_nonces(self) -> None:
        """Forget the nonces that are past their day."""
        await self.store.purge_nonces(self.wall() - NONCE_KEEP_S)

    async def purge_attempts(self) -> None:
        """Remove the counted attempts that no window looks at any more, in bounded steps."""
        window = 2 * max(
            self.signing.quota.ceiling_s if self.signing else 0, PERSON_QUOTA.ceiling_s
        )
        for _ in range(ATTEMPT_PURGE_STEPS):
            if await self.store.purge_attempts(window, ATTEMPT_PURGE_BATCH) < ATTEMPT_PURGE_BATCH:
                return

    async def scan_resources(self) -> None:
        """Count the accounts by the state of their stored `resources` (for the gauge)."""
        self.resource_findings = counts(await scan(self.store))

    def _findings_text(self) -> str:
        if not self.resource_findings:
            return ""
        lines = ["# TYPE connect_m365_resources_accounts gauge"]
        lines += [
            f'connect_m365_resources_accounts{{kind="{kind}"}} {n}'
            for kind, n in sorted(self.resource_findings.items())
        ]
        return "\n".join(lines) + "\n"

    async def m365_metrics(self) -> str:
        """Counters and gauges of the target m365; empty while the signing keys are not set up."""
        persons = "" if self.persons is None else await self.persons.render()
        persons += self._findings_text() + self._person_refusal_text()
        # A count only: it tells "applications exist but nothing can sign" from "nothing to sign".
        applications = (
            "# TYPE connect_m365_applications gauge\n"
            f"connect_m365_applications {len(await self.store.applications())}\n"
        )
        if self.signing is None:
            refused = "# TYPE connect_m365_refusals_total counter\n" + "".join(
                f'connect_m365_refusals_total{{code="{code}"}} {n}\n'
                for code, n in sorted(self.unsigned_refusals.items())
            )
            return (
                "# TYPE connect_m365_signing_configured gauge\nconnect_m365_signing_configured 0\n"
                + applications
                + refused
                + persons
            )
        keys = await self.store.assertion_keys()
        return (
            self.signing.render(keys, datetime.fromtimestamp(self.wall(), UTC))
            + applications
            + persons
        )

    async def person_assertion(
        self, application: Application, person: str, account_id: str | None = None
    ) -> str:
        """The client assertion of a person application for one request to the token endpoint.

        Made here, with the key of the application, and passed to whoever redeems; it is never
        stored and never handed to a caller of the registry. Each one is journalled with its
        `jti`, as the signature of a team account is: the id, the key, the person, and the
        account where there is one (not yet, for the first exchange of a connection).
        """
        if application.kind != "person":
            raise RegistryError("CONNECT-INVALID", "application")
        signing = await self._signing()
        if signing is None:
            raise RegistryError("CONNECT-KEYS", "the signing keys of m365 are not set up")
        if signing.halted():
            raise RegistryError(HALT_CODE)
        target = await self._target(application.target_id)
        key = self._key_in_use(await self.store.assertion_keys(application.id), signing)
        await signing.verify(ref_of(key))
        await self._admit_person(person, application.id, signing.quota)
        built = await build_assertion(
            signing.keys,
            ref_of(key),
            load_certificate(key.certificate).der,
            tenant_id=application.tenant_id,
            client_id=application.client_id,
            host=target.host,
            fmt=application.assertion_format,
        )
        if signing.halted():
            raise RegistryError(HALT_CODE)  # a halt that came during the signature: not passed on
        facts = {
            "application": application.id,
            "jti": built.jti,
            "key": key.label,
            "key_version": key.inner_version,
            "alg": built.alg,
        }
        if account_id:
            facts["account"] = account_id
        async with self.store.atomic():
            await self._log("m365.assertion.signed", person, facts)
        return built.token

    async def own_signatures(
        self,
        service: str,
        service_account: str,
        account_id: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, str]]:
        """Id and time of the signatures made for the accounts the service account owns.

        Nothing else leaves: the add-on compares the `jti` with its own audit of bindings.
        """
        if self.service_accounts.get(service_account) != service:
            return []
        ids = {a.id for a in await self.store.accounts_owned([f"{SERVICE_OWNER}{service_account}"])}
        if account_id is not None:
            if account_id not in ids:
                raise RegistryError("CONNECT-NOT-ALLOWED")
            ids = {account_id}
        return [
            {"account": str(e.facts["account"]), "jti": str(e.facts["jti"]), "at": e.at}
            for e in await self.store.signatures_of(ids, limit)
        ]

    async def use_own(
        self,
        service: str,
        service_account: str,
        account_id: str,
        recipient: str,
        client_nonce: str,
    ) -> Handed:
        """Credentials of an account the calling service account owns, sealed for one call.

        No person is involved, so neither a mandate nor the brake per person
        applies; a held service gets nothing all the same. An account of the target
        m365 is handed over as a signed assertion (`_own_m365`).
        """
        try:
            account = await self.store.account(account_id)
            target = None if account is None else await self.store.target(account.target_id)
        except RegistryError:
            raise
        except Exception as exc:
            # The registry cannot read its storage: nothing is signed, nothing is handed
            # over, and the caller may try again (503), never an unexplained 500.
            log.error("storage not readable on use_own: %s", type(exc).__name__)
            raise RegistryError("CONNECT-KEYS", "storage") from None
        if account is not None and target is not None and target.protocol == "m365":
            return await self._own_m365(
                _Call(service, service_account, account, target, recipient, client_nonce)
            )
        if account is None or not self._owned_by(service, service_account, account):
            # An unknown and a foreign account answer alike, whatever the state of the caller.
            raise RegistryError("CONNECT-NOT-ALLOWED")
        if service in await self.store.holds():
            raise RegistryError("CONNECT-SERVICE-HELD")
        return await self._use_own(service, service_account, account_id, recipient, client_nonce)

    @_atomic
    async def _use_own(
        self,
        service: str,
        service_account: str,
        account_id: str,
        recipient: str,
        client_nonce: str,
    ) -> Handed:
        if not client_nonce or len(client_nonce) > NONCE_MAX:
            raise RegistryError("CONNECT-INVALID", "client nonce")
        account = await self.store.account(account_id)
        if account is None or not self._owned_by(service, service_account, account):
            raise RegistryError("CONNECT-NOT-ALLOWED")
        target = await self._target(account.target_id)
        if target.state != "approved":
            raise RegistryError("CONNECT-TARGET-NOT-APPROVED")
        handed = await self._sealed(
            service, account.owner, account, target, recipient=recipient, client_nonce=client_nonce
        )
        await self._log(
            "account.used",
            service_account,
            {"account": account.id, "service": service, "owner": account.owner, "by": "owner"},
        )
        return handed

    # --- the target m365: a signed assertion instead of credentials ---------

    async def _signing(self) -> Signing | None:
        """The signing of the target m365; built on the first use when the installation
        had no application at start (an administrator may make the first one at run time)."""
        if self.signing is None and self._signing_factory is not None:
            try:
                self.signing = await self._signing_factory()
            except RegistryError as exc:
                log.error("signing keys of m365 not set up: %s", exc)
            except Exception as exc:  # noqa: BLE001 - a missing file or a bad value: refused, not a 500
                log.error("signing keys of m365 not set up: %s", type(exc).__name__)
        return self.signing

    async def _own_m365(self, call: _Call) -> Handed:
        """Every refusal of this path is journalled, in a transaction of its own, then raised."""
        try:
            return await self._own_m365_steps(call)
        except RegistryError as exc:
            code, failure = exc.code, exc
        except Exception as exc:  # noqa: BLE001 - every failure on this path is a refusal
            # An unreachable database, a certificate that does not parse, a key service
            # answer of an unexpected shape: nothing was handed over, the caller may
            # retry (503). The text of the failure is not shown, only its type is logged.
            log.error("hand-over of m365 failed: %s", type(exc).__name__)
            code, failure = "CONNECT-KEYS", RegistryError("CONNECT-KEYS", "hand-over")
        if self.signing is not None:
            self.signing.count_refusal(code)
        else:
            self.unsigned_refusals[code] = self.unsigned_refusals.get(code, 0) + 1
        await self._refused(call, code)
        raise failure

    def _refusal_window(self, call: _Call, code: str) -> int | None:
        """Whether a refusal goes into the journal: once for an account, a caller and a
        reason in each window, with the count of those left out since the last entry.

        None: left out, only the metric counts it. A number: write the entry, which names
        that many refusals it stands in for. Kept in the memory of the process, so every
        replica writes at most one entry in each window. A restart starts the windows anew.
        """
        now = self.wall()
        key = (call.account.id, call.caller, code, call.cause)
        last, left = self._refusals.get(key, (None, 0))
        if last is not None and now - last < _window_of(key):
            self._refusals[key] = (last, left + 1)
            return None
        if len(self._refusals) >= REFUSALS_KEPT:
            self._refusals = {k: v for k, v in self._refusals.items() if now - v[0] < _window_of(k)}
        self._refusals[key] = (now, 0)
        return left

    async def flush_refusals(self, *, force: bool = False) -> None:
        """Write the left-out refusals of windows that have closed (all of them when `force`,
        at an orderly end), so their number reaches the journal without a later refusal."""
        now = self.wall()
        for key, (last, left) in list(self._refusals.items()):
            if left and (force or now - last >= _window_of(key)):
                account, caller, code, cause = key
                self._refusals[key] = (last, 0)
                try:
                    async with self.store.atomic():
                        await self._log(
                            "m365.assertion.refused",
                            caller,
                            {
                                "code": code,
                                "account": account,
                                "service_account": caller,
                                "suppressed": left,
                                **({"cause": cause} if cause else {}),
                            },
                        )
                except Exception as failed:  # noqa: BLE001 - the refusals stand either way
                    log.error("refusal count not journalled: %s", type(failed).__name__)

    async def _refused(self, call: _Call, code: str) -> None:
        """The journal entry of a refusal: a code and registry ids, no free text."""
        facts: dict[str, Any] = {
            "code": code,
            "account": call.account.id,
            "service_account": call.caller,
        }
        if call.cause:
            facts["cause"] = call.cause
        if not call.jti:  # a refusal after a signature always stays: it names the jti
            suppressed = self._refusal_window(call, code)
            if suppressed is None:
                return
            if suppressed:
                facts["suppressed"] = suppressed
        for name, value in (
            ("application", call.account.application),
            ("jti", call.jti),
            ("key", call.key),
        ):
            if value:
                facts[name] = value
        if call.key_version:
            facts["key_version"] = call.key_version
        try:
            async with self.store.atomic():
                await self._log("m365.assertion.refused", call.caller, facts)
        except Exception as failed:  # noqa: BLE001 - the refusal stands whether it was recorded
            log.error("refusal not journalled: %s", type(failed).__name__)

    async def _own_m365_steps(self, call: _Call) -> Handed:
        if not self._owned_by(call.service, call.caller, call.account):
            raise RegistryError("CONNECT-NOT-ALLOWED")
        if call.service in await self.store.holds():
            raise RegistryError("CONNECT-SERVICE-HELD")
        if not call.nonce or len(call.nonce) > NONCE_MAX:
            raise RegistryError("CONNECT-INVALID", "client nonce")
        if call.target.state != "approved":
            raise RegistryError("CONNECT-TARGET-NOT-APPROVED")
        if read_resources(call.account.resources, call.account.id) is None:
            call.cause = assess(call.account.resources)[0]
            # Nothing is signed for an account whose released resources cannot be read: an
            # empty answer would look like a working account that may reach nothing. The
            # operator changes `resources` (docs/betrieb/microsoft-365-anwendungen.md).
            if self.signing is not None:
                self.signing.unreadable += 1
            warn_once(call.account.id, "resources cannot be read: the hand-over is refused")
            raise RegistryError("CONNECT-STATE", "resources")
        signing = await self._signing()
        if signing is None:
            raise RegistryError("CONNECT-KEYS", "the signing keys of m365 are not set up")
        if signing.halted():
            # A signature starts every access, read or write; the platform halt stops it.
            raise RegistryError(HALT_CODE)
        application = await self.store.application(call.account.application)
        if (
            application is None
            or application.target_id != call.target.id
            # The assertion of a person application is never handed to a caller.
            or application.kind != "team"
        ):
            raise RegistryError("CONNECT-NOT-ALLOWED")
        key = self._key_in_use(await self.store.assertion_keys(application.id), signing)
        call.key, call.key_version = key.label, key.inner_version
        check_recipient(call.recipient, call.service)
        await signing.verify(ref_of(key))
        await self._admit(call, application.id, signing.quota)
        # A call the quota refused did nothing, so it takes no nonce and may be sent again. From
        # here on a key may be used: the nonce is taken once, before anything is signed, and
        # stays used whatever the later steps say. Two equal calls at once are both counted and
        # one of them is refused here.
        await self._once(call.nonce)
        return await self._hand_over_m365(call, application)

    def _key_in_use(self, versions: Sequence[KeyVersion], signing: Signing) -> KeyVersion:
        """The version the database says is in use, nothing else: never `previous`, never a
        version retired only in the database, never "latest"."""
        key = key_in_use(versions)
        if key.provider != signing.provider:
            raise RegistryError("CONNECT-KEYS", "the key belongs to another key provider")
        if key.not_after <= datetime.fromtimestamp(self.wall(), UTC):
            raise RegistryError("CONNECT-KEYS", "the certificate of the key has expired")
        return key

    async def _admit(self, call: _Call, application: str, quota: Quota) -> None:
        """Count this attempt, then let it through or refuse it (ADR 0004, decision 8).

        The count is committed before the key service is asked, in a transaction of
        its own: an attempt that fails later still counts. Past the ceiling the
        service is held by itself, also in a transaction of its own.
        """
        attempts = await self.store.record_attempt(
            call.service,
            application,
            call.caller,
            rate_s=quota.rate_s,
            ceiling_s=quota.ceiling_s,
            rate_application=quota.rate_application,
            rate_caller=quota.rate_caller,
        )
        if attempts.held:
            raise RegistryError("CONNECT-SERVICE-HELD")
        if attempts.limited:
            # Refused by the rate before it was counted: it never reached the key service,
            # so it does not count against the ceiling that holds the service.
            raise RegistryError("CONNECT-RATE")
        if (
            attempts.application_ceiling > quota.ceiling_application
            or attempts.caller_ceiling > quota.ceiling_caller
        ):
            reason = f"more than {quota.ceiling_application} signatures for an application or"
            reason += f" {quota.ceiling_caller} for a caller within {quota.ceiling_s} s"
            async with self.store.atomic():
                if await self.store.put_hold(call.service, reason):  # one hold, one entry
                    await self._log(
                        "service.held", call.caller, {"service": call.service, "reason": reason}
                    )
            log.warning("service %s held: signing ceiling exceeded", call.service)
            raise RegistryError("CONNECT-SERVICE-HELD")

    def _person_refused(self, reason: str) -> None:
        """Count a refused signature of a person by reason and leave a line now and then.

        No person is named: not in the count, not in the line. A burst makes one line a
        minute for each reason, with the number refused since the last one.
        """
        self.person_refusals[reason] = self.person_refusals.get(reason, 0) + 1
        now = time.monotonic()
        last, dropped = self._person_refusal_log.get(reason, (-PERSON_REFUSAL_LOG_S, 0))
        if now - last < PERSON_REFUSAL_LOG_S:
            self._person_refusal_log[reason] = (last, dropped + 1)
            return
        log.warning(
            "signatures of persons refused (%s): %d since the last line",
            reason,
            dropped + 1,
        )
        self._person_refusal_log[reason] = (now, 0)

    def _person_refusal_text(self) -> str:
        out = ["# TYPE connect_m365_person_signatures_refused_total counter"]
        for reason in PERSON_REFUSAL_REASONS:
            n = self.person_refusals.get(reason, 0)
            out.append(f'connect_m365_person_signatures_refused_total{{reason="{reason}"}} {n}')
        return "\n".join(out) + "\n"

    async def _admit_person(self, person: str, application: str, team: Quota) -> None:
        """Count the signature of a person, apart from those of the teams.

        The count is the one of the teams (`m365_signatures`), under the name `person:<id>`,
        with a quota of its own (`PERSON_QUOTA`). Past a rate or a ceiling it is that person who
        is refused (`CONNECT-RATE`); nothing a person does holds the service, which would stop
        the hand-over of the teams too, and one person cannot use up what another is given.
        """
        quota = replace(PERSON_QUOTA, ceiling_s=max(PERSON_QUOTA.ceiling_s, team.ceiling_s))
        attempts = await self.store.record_attempt(
            PERSON_SERVICE,
            application,
            f"person:{person}",
            rate_s=quota.rate_s,
            ceiling_s=quota.ceiling_s,
            rate_application=quota.rate_application,
            rate_caller=quota.rate_caller,
            refuse_above=(quota.ceiling_application, quota.ceiling_caller),
        )
        if attempts.held:
            raise RegistryError("CONNECT-SERVICE-HELD")  # the hold of an administrator
        if attempts.limited:
            self._person_refused(attempts.reason or "person_minute")
            raise RegistryError("CONNECT-RATE")  # not counted: only what was served counts

    async def _hand_over_m365(self, call: _Call, application: Application) -> Handed:
        """Sign with the version the database names now, outside any transaction (the key
        service may be slow), then seal and journal the signature in one."""
        signing = self.signing
        assert signing is not None  # noqa: S101 - the steps before checked it
        # The state is read again: a step of the ceremony may have run since the check.
        key = self._key_in_use(await self.store.assertion_keys(application.id), signing)
        # The ids are read after the key state: once a key was active the database refuses a
        # change of them, so this pair is never old ids with an active key.
        application = await self.store.application(application.id) or application
        call.key, call.key_version = key.label, key.inner_version
        if call.service in await self.store.holds():
            # Held since the count: nothing is signed that would be thrown away (a hold set
            # during the signature itself is caught after it, with the jti in the journal).
            raise RegistryError("CONNECT-SERVICE-HELD")
        assertion = await build_assertion(
            signing.keys,
            ref_of(key),
            load_certificate(key.certificate).der,
            tenant_id=application.tenant_id,
            client_id=application.client_id,
            host=call.target.host,
            fmt=application.assertion_format,
        )
        call.jti, call.alg = assertion.jti, assertion.alg
        call.values = {
            "client_assertion": assertion.token,
            "client_id": application.client_id,
            "tenant_id": application.tenant_id,
            "cloud": application.cloud,
            "resources": handover_resources(call.account.resources, call.account.id),
        }
        handed = await self._finish_m365(call)
        signing.handed += 1
        return handed

    @_atomic
    async def _finish_m365(self, call: _Call) -> Handed:
        if call.service in await self.store.holds():
            raise RegistryError("CONNECT-SERVICE-HELD")  # held while it signed: never handed over
        if self.signing is not None and self.signing.halted():
            raise RegistryError(HALT_CODE)  # halted while it signed: never handed over
        handed = await self._sealed(
            call.service,
            call.account.owner,
            call.account,
            call.target,
            recipient=call.recipient,
            client_nonce=call.nonce,
            values=call.values,
        )
        await self._log(
            "account.used",
            call.caller,
            {
                "account": call.account.id,
                "service": call.service,
                "owner": call.account.owner,
                "by": "owner",
                "application": call.account.application,
                "jti": call.jti,
                "key": call.key,
                "key_version": call.key_version,
                "alg": call.alg,
            },
        )
        return handed

    @_atomic
    async def rotate_master(self) -> int:
        """Wrap every data key with the active master key; returns how many changed."""
        changed = 0
        for env in await self.store.envelopes():
            # Only while the stored envelope is still this one: a refresh token rotated
            # meanwhile is never overwritten with its predecessor.
            if env.kid != self.keys.active and await self.store.swap_envelope(
                env, await rewrap(self.keys, env)
            ):
                changed += 1
        if changed:
            await self._log("keys.rotated", "registry", {"kid": self.keys.active, "count": changed})
        return changed

    async def rotate_keys(self) -> tuple[int, list[str]]:
        """The key change of this store in one step: (credentials re-encrypted, keys retired).

        With key files a new master key is made and becomes the active one.
        Every stored credential is then sealed again: new data key, new nonce,
        wrapped by the active master key. Key files nothing needs any more are
        removed, so a kept copy of an old key opens nothing that is stored.
        With a key service or a hardware module the new key version is made
        there before this step and the old one is switched off there after it.
        """
        if isinstance(self.keys, MasterKeys):
            taken, n = set(self.keys.kids()), len(self.keys.kids()) + 1
            while f"k{n}" in taken:
                n += 1
            self.keys.add(f"k{n}", activate=True)
        count = await self._reseal()
        retired = []
        if isinstance(self.keys, MasterKeys):
            # An account added while the change ran may still sit on an old key.
            needed = await self.store.kids_in_use() | {self.keys.active}
            for kid in sorted(set(self.keys.kids()) - needed):
                await self.retire_master(kid)
                retired.append(kid)
        return count, retired

    @_atomic
    async def _reseal(self) -> int:
        count = 0
        for env in await self.store.envelopes():
            account = await self.store.account(env.account_id)
            if account is None:
                continue
            values = await open_values(self.keys, env, account.target_id)
            sealed = await seal_values(self.keys, account.id, account.target_id, values)
            # Only while the stored envelope is still the one read: a refresh token rotated or
            # deleted meanwhile is neither overwritten with its predecessor nor brought back.
            if await self.store.swap_envelope(env, sealed):
                count += 1
        await self._log("keys.rotated", "registry", {"kid": self.keys.active, "count": count})
        await self.store.audit(config_event("rotate-keys", new_correlation_id(), count))
        return count

    async def retire_master(self, kid: str) -> None:
        """Remove a master key file only when no stored credential still needs it."""
        if not isinstance(self.keys, MasterKeys):
            raise RegistryError("CONNECT-KEYS", "keys of this provider are retired there")
        if kid in await self.store.kids_in_use():
            raise RegistryError("CONNECT-KEYS", f"master key {kid} is still in use")
        self.keys.retire(kid)
        await self._log("keys.retired", "registry", {"kid": kid})


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).isoformat(timespec="seconds")
