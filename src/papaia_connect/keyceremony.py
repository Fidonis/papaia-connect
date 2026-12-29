"""The key ceremony of the signing keys of an application, by the operator.

`python -m papaia_connect.main m365-key ...` makes, switches and retires the
RSA key versions of an application of the target `m365`. It is a command on a
host, not a route: the running service never holds the right to make or
remove a key. Every step is a dry run unless `--confirm` comes with
`--operator` and `--reason`; each confirmed step writes one journal entry and
one audit row in one transaction with the change of state. The entries hold
the application id, the key label, the version and the public thumbprint of
the certificate; never key material, never a private value.

Versions of an application: `successor` (made, signs, not in use),
`active` (the one in use), `previous` (replaced, still signs, so a switch can
be undone) and `retired`. At most one `active`, one `successor`, and at most
two versions that sign: the overlap while the customer exchanges the
certificate. Switching changes which version the service takes; both sign
the whole time, so there is no outage.
"""

from __future__ import annotations

import datetime as dt
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass, replace

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import load_pem_x509_certificate
from papaia_kit.correlation import new_correlation_id

from papaia_connect.assertion_keys import CeremonyKeys, KeyRef, key_error
from papaia_connect.audit import config_event
from papaia_connect.certificate import (
    IssuedCertificate,
    certificate_request,
    load_certificate,
    self_signed_certificate,
)
from papaia_connect.journal import Signer
from papaia_connect.model import SIGNABLE, KeyVersion, RegistryError
from papaia_connect.removal import valid_operator, valid_reason
from papaia_connect.store import Store

log = logging.getLogger("papaia_connect.journal")
APPLICATION = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
MAX_SIGNING_VERSIONS = 2
CREATED, ACTIVATED, RETIRED, CSR, ADOPTED, LOST = (
    "m365.key.created",
    "m365.key.activated",
    "m365.key.retired",
    "m365.csr.issued",
    "m365.key.adopted",
    "m365.key.lost",
)


def valid_application(application: str) -> str:
    if not isinstance(application, str) or not APPLICATION.fullmatch(application):
        raise RegistryError("CONNECT-INVALID", "application")
    return application


def label_of(application: str, generation: int = 1) -> str:
    """The label of the key of an application in the key service (one key, many versions).

    A key service that lost its key needs a new key; it gets the next generation,
    whose label cannot collide with the version numbers of the old one.
    """
    base = f"m365-{valid_application(application)}"
    return base if generation == 1 else f"{base}-g{generation}"


def common_name(application: str) -> str:
    return f"m365-connect-{application}"


def ref_of(key: KeyVersion) -> KeyRef:
    return KeyRef(key.label, key.inner_version)


@dataclass(frozen=True)
class Next:
    """The next version of an application: its number, and where it lives in the key service."""

    version: int
    generation: int
    key_version: int
    label: str


def next_key(application: str, versions: Sequence[KeyVersion]) -> Next:
    """A new version continues the generation in force; after a loss it starts the next one."""
    generation = max((k.generation for k in versions), default=1)
    current = [k for k in versions if k.generation == generation]
    if any(k.state == "lost" for k in current):
        generation, current = generation + 1, []
    return Next(
        max((k.version for k in versions), default=0) + 1,
        generation,
        max((k.inner_version for k in current), default=0) + 1,
        label_of(application, generation),
    )


def signing_versions(versions: Sequence[KeyVersion]) -> list[KeyVersion]:
    """The versions that sign now, oldest first."""
    return [k for k in versions if k.state in SIGNABLE]


def key_in_use(versions: Sequence[KeyVersion]) -> KeyVersion:
    """The version the service signs with: the active one, never "latest"."""
    active = [k for k in versions if k.state == "active"]
    if len(active) != 1:
        raise key_error("no active key version")
    return active[0]


@dataclass(frozen=True)
class Step:
    """What a ceremony step does, for the dry run and for the output."""

    kind: str
    application: str
    version: int
    lines: tuple[str, ...]


def _find(versions: Sequence[KeyVersion], version: int) -> KeyVersion:
    for key in versions:
        if key.version == version:
            return key
    raise RegistryError("CONNECT-NOT-FOUND", "key version")


def _facts(key: KeyVersion) -> dict[str, object]:
    return {
        "application": key.application,
        "label": key.label,
        "version": key.version,
        "generation": key.generation,
        "key_version": key.inner_version,
        "thumbprint_sha256": key.thumbprint_sha256,
    }


@dataclass(frozen=True)
class Ceremony:
    """The steps of the ceremony over a store, the key service and the key of the journal marks.

    `signer` may be missing for a dry run; a confirmed step needs it.
    """

    store: Store
    keys: CeremonyKeys
    provider: str
    signer: Signer | None = None

    async def _versions(self, application: str) -> list[KeyVersion]:
        versions = await self.store.assertion_keys(valid_application(application))
        if any(k.provider != self.provider for k in versions):
            raise key_error(f"keys of {application} belong to another key provider")
        return versions

    def _confirmed(self, operator: str, reason: str) -> tuple[str, str, Signer]:
        if self.signer is None:
            raise key_error("a confirmed step needs the key of the journal marks")
        return valid_operator(operator), valid_reason(reason), self.signer

    async def _record(
        self, signer: Signer, kind: str, who: tuple[str, str], facts: dict[str, object]
    ) -> None:
        operator, reason = who
        entry = await self.store.append(kind, operator, {**facts, "reason": reason}, signer)
        await self.store.audit(config_event("m365-key", new_correlation_id(), 1))
        log.info(
            "journal seq=%d kind=%s digest=%s mac=%s", entry.seq, kind, entry.digest, entry.mac
        )

    async def create_version(
        self,
        application: str,
        *,
        operator: str = "",
        reason: str = "",
        confirm: bool = False,
    ) -> tuple[Step, IssuedCertificate | None]:
        """Make the next version with its certificate, as `successor`. A dry run changes nothing."""
        step = self._plan_create(application, await self._versions(application))
        if not confirm:
            return step, None
        operator, reason, signer = self._confirmed(operator, reason)
        async with self.store.application_lock(application):
            # State is read again under the lock: another step may have run until now.
            versions = await self._versions(application)
            step = self._plan_create(application, versions)
            nxt = next_key(application, versions)
            label = nxt.label
            held = await self.keys.latest(label)
            if held > nxt.key_version - 1:
                raise key_error(
                    f"the key service holds a version of {label} that the database does not"
                    " know: run `m365-key resume` (adopt or retire it) first"
                )
            if held < nxt.key_version - 1:
                raise key_error(
                    f"the key service holds fewer versions of {label} than the database: the key"
                    " may be lost; check it with `m365-key lost` (a dry run says what it finds)"
                )
            # A write to the key service is never repeated; if its answer is lost the
            # version may exist, and `resume` finds it.
            ref = await self.keys.create_version(label, nxt.key_version)
            try:
                cert = await self_signed_certificate(self.keys, ref, common_name(application))
                await self._store_new(
                    application,
                    nxt,
                    ref,
                    cert,
                    state="successor",
                    signer=signer,
                    who=(operator, reason),
                    kind=CREATED,
                )
            except Exception as exc:
                raise key_error(
                    f"key {label} version {step.version} exists in the key service but was not"
                    f" recorded ({type(exc).__name__}); run `m365-key resume` for it"
                ) from None
        return step, cert

    def _plan_create(self, application: str, versions: list[KeyVersion]) -> Step:
        nxt = next_key(application, versions)
        version, label = nxt.version, nxt.label
        if len(signing_versions(versions)) >= MAX_SIGNING_VERSIONS:
            raise key_error("two versions sign already: retire one before a new one is made")
        if any(k.state == "successor" for k in versions):
            raise key_error("a successor exists: activate or retire it first")
        return Step(
            CREATED,
            application,
            version,
            (
                f"would make version {version} of key {label} in the key service"
                f" ({self.provider}),",
                "a self-signed certificate for it (12 months) and record it as successor",
            ),
        )

    async def _store_new(
        self,
        application: str,
        nxt: Next,
        ref: KeyRef,
        cert: IssuedCertificate,
        *,
        state: str,
        signer: Signer,
        who: tuple[str, str],
        kind: str,
        extra: dict[str, object] | None = None,
    ) -> None:
        key = KeyVersion(
            application,
            nxt.version,
            ref.label,
            self.provider,
            state,
            cert.pem,
            cert.sha256,
            cert.sha1,
            cert.not_after,
            nxt.generation,
            ref.version,
        )
        async with self.store.atomic():
            await self.store.put_assertion_key(key)
            await self._record(
                signer,
                kind,
                who,
                {
                    **_facts(key),
                    "provider": self.provider,
                    "not_after": cert.not_after.date().isoformat(),
                    **(extra or {}),
                },
            )

    async def resume(
        self,
        application: str,
        *,
        action: str,
        operator: str = "",
        reason: str = "",
        confirm: bool = False,
    ) -> Step:
        """Take up a version the key service holds and the database does not know.

        It arises when a step stopped after the key service made the version (the
        database refused, the answer was lost, the command was killed). `adopt`
        records it as successor; `retire` records it as retired, and makes it
        unusable where the key service can (a token); Transit cannot retire the
        highest version, which then only the database retires: no certificate
        of it was ever handed out, so nothing at Microsoft accepts it.
        """
        if action not in ("adopt", "retire"):
            raise key_error("resume takes adopt or retire")
        versions = await self._versions(application)
        step = await self._plan_resume(application, action, versions)
        if not confirm:
            return step
        operator, reason, signer = self._confirmed(operator, reason)
        async with self.store.application_lock(application):
            versions = await self._versions(application)
            step = await self._plan_resume(application, action, versions)
            nxt = next_key(application, versions)
            label = nxt.label
            ref = KeyRef(label, nxt.key_version)
            await self.keys.check(ref)
            cert = await self_signed_certificate(self.keys, ref, common_name(application))
            who = (operator, reason)
            if action == "adopt":
                await self._store_new(
                    application,
                    nxt,
                    ref,
                    cert,
                    state="successor",
                    signer=signer,
                    who=who,
                    kind=ADOPTED,
                )
                return step
            removed = False
            if self.keys.can_retire(ref, keep_from=None):
                removed = await self.keys.retire(ref, keep_from=None)
            await self._store_new(
                application,
                nxt,
                ref,
                cert,
                state="retired",
                signer=signer,
                who=who,
                kind=RETIRED,
                extra={"removed": removed, "db_only": not removed},
            )
            log.info("orphan version %d of %s retired removed=%s", ref.version, label, removed)
        return step

    async def _plan_resume(self, application: str, action: str, versions: list[KeyVersion]) -> Step:
        nxt = next_key(application, versions)
        label, version = nxt.label, nxt.version
        if await self.keys.latest(label) < nxt.key_version:
            raise key_error("nothing to resume: the key service holds no version unknown here")
        if action == "adopt":
            if len(signing_versions(versions)) >= MAX_SIGNING_VERSIONS:
                raise key_error("two versions sign already: retire one before one is adopted")
            if any(k.state == "successor" for k in versions):
                raise key_error("a successor exists: activate or retire it first")
        line = (
            f"would adopt version {version} of key {label} as successor"
            if action == "adopt"
            else f"would retire version {version} of key {label} (never in use)"
        )
        return Step(ADOPTED if action == "adopt" else RETIRED, application, version, (line,))

    async def activate(
        self,
        application: str,
        version: int,
        *,
        operator: str = "",
        reason: str = "",
        confirm: bool = False,
    ) -> Step:
        """Make `version` the one in use; the one in use until now keeps signing as `previous`."""
        step = self._plan_activate(application, version, await self._versions(application))
        if not confirm:
            return step
        operator, reason, signer = self._confirmed(operator, reason)
        async with self.store.application_lock(application):
            versions = await self._versions(application)  # again, under the lock
            step = self._plan_activate(application, version, versions)
            target = _find(versions, version)
            await self.keys.check(ref_of(target))  # it still exists, held in the key service
            async with self.store.atomic():
                previous = [k.version for k in versions if k.state == "active"]
                for number in previous:
                    await self.store.set_assertion_key_state(application, number, "previous")
                await self.store.set_assertion_key_state(application, version, "active")
                await self._record(
                    signer,
                    ACTIVATED,
                    (operator, reason),
                    {**_facts(target), "previous_version": previous[0] if previous else 0},
                )
        return step

    @staticmethod
    def _plan_activate(application: str, version: int, versions: list[KeyVersion]) -> Step:
        target = _find(versions, version)
        if target.state not in ("successor", "previous"):
            raise key_error(f"version {version} is {target.state}, it cannot be activated")
        if target.not_after <= dt.datetime.now(dt.UTC):
            raise key_error(f"the certificate of version {version} has expired")
        old = [k for k in versions if k.state == "active"]
        return Step(
            ACTIVATED,
            application,
            version,
            (
                f"would make version {version} the active one"
                + (f"; version {old[0].version} keeps signing as previous" if old else ""),
            ),
        )

    async def retire(  # noqa: PLR0913
        self,
        application: str,
        version: int,
        *,
        operator: str = "",
        reason: str = "",
        confirm: bool = False,
        db_only: bool = False,
    ) -> Step:
        """Make a version unusable in the key service and record it as retired (not the active one).

        The key service decides how: Transit blocks the lowest version (and tries
        to trim it away), a token destroys the pair. For a version Transit cannot
        block, `db_only` records it as retired in the database alone: the key stays
        usable for signing in the key service, the service never uses it again,
        and only the removal of its certificate at Microsoft invalidates it.
        """
        step = self._plan_retire(application, version, await self._versions(application), db_only)
        if not confirm:
            return step
        operator, reason, signer = self._confirmed(operator, reason)
        async with self.store.application_lock(application):
            versions = await self._versions(application)  # again, under the lock
            step = self._plan_retire(application, version, versions, db_only)
            target = _find(versions, version)
            higher = [
                k.inner_version
                for k in signing_versions(versions)
                if k.version > version and k.label == target.label
            ]
            keep_from = min(higher, default=None)
            removed = False
            if not db_only:
                if not self.keys.can_retire(ref_of(target), keep_from=keep_from):
                    raise key_error(
                        f"the key service cannot retire version {version} (Transit: only the"
                        " lowest); remove its certificate at Microsoft, then retire it with"
                        " --db-only"
                    )
                removed = await self.keys.retire(ref_of(target), keep_from=keep_from)
            async with self.store.atomic():
                # `_plan_retire` ran on the state read under the lock: the active version
                # is never retired, so a state without one cannot arise here.
                await self.store.set_assertion_key_state(application, version, "retired")
                await self._record(
                    signer,
                    RETIRED,
                    (operator, reason),
                    {**_facts(target), "removed": removed, "db_only": db_only},
                )
        return step

    @staticmethod
    def _plan_retire(
        application: str, version: int, versions: list[KeyVersion], db_only: bool
    ) -> Step:
        target = _find(versions, version)
        if target.state not in ("successor", "previous"):
            raise key_error(f"version {version} is {target.state}, it cannot be retired")
        text = (
            (
                f"would retire version {version} in the database only: it stays usable in the key"
                " service until its certificate is removed at Microsoft",
                "the service never uses it again",
            )
            if db_only
            else (
                f"would retire version {version}: it signs no more and cannot be activated again",
            )
        )
        return Step(RETIRED, application, version, text)

    async def _gone(self, key: KeyVersion) -> bool:
        """Whether the key service says it no longer holds this version, or holds another key.

        Only an answer of the key service counts: an outage or a refusal raises, it never
        reads as a loss. Another key under the same name (the key was made again) shows
        in its public half, which no longer belongs to the stored certificate.
        """
        ref = ref_of(key)
        if await self.keys.latest(key.label) < ref.version:
            return True
        try:
            public = await self.keys.public(ref)
        except RegistryError:
            raise key_error(
                f"cannot tell whether version {key.version} is lost: the key service did not"
                " show its public key"
            ) from None
        held = load_pem_x509_certificate(key.certificate.encode()).public_key()
        return not isinstance(held, rsa.RSAPublicKey) or (
            held.public_numbers() != public.public_numbers()
        )

    async def _plan_lost(
        self, application: str, versions: list[KeyVersion]
    ) -> tuple[Step, list[int]]:
        signing = signing_versions(versions)
        if not signing:
            raise key_error("no version signs: there is nothing to mark as lost")
        gone = [k for k in signing if await self._gone(k)]
        active = [k for k in signing if k.state == "active"]
        if any(k not in gone for k in active) or not gone:
            raise key_error(
                "the key service still holds the version in use: this is no loss"
                " (to give a version up use `m365-key retire`)"
            )
        numbers = [k.version for k in gone]
        nxt = next_key(
            application, [replace(k, state="lost") if k in gone else k for k in versions]
        )
        return Step(
            LOST,
            application,
            numbers[0],
            (
                f"would mark versions {', '.join(map(str, numbers))} as lost: the key service"
                " does not hold them any more; they never sign again",
                f"the next version starts a new key {nxt.label} (generation {nxt.generation}); a"
                " new certificate must be uploaded at Microsoft and the old ones removed there",
            ),
        ), numbers

    async def lost(
        self, application: str, *, operator: str = "", reason: str = "", confirm: bool = False
    ) -> tuple[Step, list[int]]:
        """The key service lost the key (new or reset instance): mark its versions as lost.

        Allowed only when the key service itself says the versions are gone. The
        versions stay in the database as `lost` (never reused, never signing), and
        the next `create` makes a key under a new label, generation + 1. Nothing is
        written to the key service.
        """
        step, numbers = await self._plan_lost(application, await self._versions(application))
        if not confirm:
            return step, numbers
        operator, reason, signer = self._confirmed(operator, reason)
        async with self.store.application_lock(application):
            versions = await self._versions(application)  # again, under the lock
            step, numbers = await self._plan_lost(application, versions)
            async with self.store.atomic():
                for key in versions:
                    if key.version in numbers:
                        await self.store.set_assertion_key_state(application, key.version, "lost")
                        await self._record(signer, LOST, (operator, reason), _facts(key))
        return step, numbers

    async def request(
        self,
        application: str,
        version: int,
        *,
        operator: str = "",
        reason: str = "",
        confirm: bool = False,
    ) -> tuple[Step, str | None]:
        """A certificate request for a version that signs, for a CA of the customer."""
        target = _find(await self._versions(application), version)
        if target.state not in SIGNABLE:
            raise key_error(f"version {version} is {target.state}")
        step = Step(
            CSR, application, version, (f"would make a certificate request for version {version}",)
        )
        if not confirm:
            return step, None
        operator, reason, signer = self._confirmed(operator, reason)
        pem = await certificate_request(self.keys, ref_of(target), common_name(application))
        async with self.store.atomic():
            await self._record(signer, CSR, (operator, reason), _facts(target))
        return step, pem


async def certificate_of(
    store: Store, application: str, version: int
) -> tuple[KeyVersion, IssuedCertificate]:
    """The stored certificate of a version: public; nothing is signed, nothing is written."""
    key = _find(await store.assertion_keys(valid_application(application)), version)
    return key, load_certificate(key.certificate)
