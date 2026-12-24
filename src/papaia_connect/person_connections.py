"""A person connects Microsoft 365 to the platform: the flow, in four steps.

1. `start` (a call with the person's own token) stores a process and returns a start URL with
   a ticket that lives sixty seconds.
2. `begin_session` (the browser follows the start URL) redeems the ticket once, sets the
   browser's binding cookie and sends the browser to the platform's identity provider with
   `prompt=none`.
3. `session_callback` redeems the code of the identity provider, requires that the person
   signed in there is the person who started, replaces the cookie value and sends the browser
   to Microsoft (authorization code flow, PKCE, `state`, `nonce`).
4. `callback` consumes the process, checks the binding cookie, redeems the code through the
   `Redeemer`, validates the id token and stores the connection.

A process that fails a check is deleted, and nothing more goes to Microsoft. The browser always
returns to the interface with a fixed result word and nothing else in the address. Nothing
here keeps a code, a state, a verifier or a token outside the sealed record or the log.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
import uuid
from collections import Counter
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

from papaia_connect.assertion import LOGIN_HOST, b64url
from papaia_connect.crypto import open_values, seal_values
from papaia_connect.idtoken import IdTokenError, validate_microsoft
from papaia_connect.model import Account, Application, Person, RegistryError
from papaia_connect.person_config import PersonsConfig
from papaia_connect.person_model import Grant, Pending
from papaia_connect.platform_session import PlatformSession, SessionError
from papaia_connect.redeemer import CodeRequest, Redeemer, RedeemError

if TYPE_CHECKING:
    from papaia_connect.registry import Registry

log = logging.getLogger("papaia_connect.persons")

COOKIE = "__Host-m365-bind"
SERVICE = "m365"
LABEL = "Microsoft 365"
REFRESH_MAX = 8192
CODE_MAX = 4096
CLASS_SCOPES: dict[str, tuple[str, ...]] = {
    "base": ("openid", "profile", "offline_access", "User.Read"),
    "mail.read": ("Mail.Read",),
    "mail.shared.read": ("Mail.Read.Shared",),
    "mail.write": ("Mail.ReadWrite",),
    "calendar.read": ("Calendars.Read",),
    "calendar.write": ("Calendars.ReadWrite",),
    "files.read": ("Files.Read.All",),
}
WORDS = frozenset(
    {
        "connected",
        "confirm",
        "denied",
        "session",
        "invalid",
        "forbidden",
        "guest",
        "locked",
        "failed",
        "unavailable",
    }
)
ERROR_WORD = re.compile(r"^[a-z][a-z_]{0,39}$")
SECRET = re.compile(r"^[0-9a-f]{32}\.[A-Za-z0-9_-]{20,128}$")

# The identity expected for a person, from a link of the identity provider where one exists.
ExpectedOid = Callable[[str], Awaitable[str | None]]


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def challenge_of(verifier: str) -> str:
    return b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def valid_classes(raw: object) -> tuple[str, ...]:
    """The closed list; `base` always. Anything else, a duplicate or a non-list is refused."""
    if not isinstance(raw, list) or len(raw) > len(CLASS_SCOPES):
        raise RegistryError("CONNECT-INVALID", "scope classes")
    if any(not isinstance(c, str) or c not in CLASS_SCOPES for c in raw) or len(set(raw)) != len(
        raw
    ):
        raise RegistryError("CONNECT-INVALID", "scope classes")
    return tuple(sorted({"base", *raw}))


def scope_of(classes: Sequence[str]) -> str:
    return " ".join(dict.fromkeys(s for c in classes for s in CLASS_SCOPES[c]))


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).isoformat(timespec="seconds")


def _new_secret(pending_id: str) -> str:
    return f"{pending_id}.{secrets.token_urlsafe(32)}"


def pending_id_of(value: str) -> str | None:
    """The process a ticket or a state names; None for anything that is not one of ours."""
    return value[:32] if SECRET.fullmatch(value or "") else None


@dataclass(frozen=True)
class Step:
    """What the browser does next: a redirect, and the binding cookie to set or delete."""

    location: str
    cookie: str | None = None  # a value to set; None: delete the cookie
    word: str = ""


class PersonConnections:
    def __init__(  # noqa: PLR0913
        self,
        registry: Registry,
        config: PersonsConfig,
        redeemer: Redeemer,
        platform: PlatformSession,
        *,
        expected_oid: ExpectedOid | None = None,
    ) -> None:
        self.registry, self.config = registry, config
        self.redeemer, self.platform, self.expected_oid = redeemer, platform, expected_oid
        self.outcomes: Counter[str] = Counter()
        self.errors: Counter[str] = Counter()

    # --- plumbing -----------------------------------------------------------

    @property
    def store(self) -> Any:
        return self.registry.store

    def _now(self) -> float:
        return self.registry.wall()

    def back(self, word: str) -> str:
        """The address the browser returns to: the interface, a fixed word, nothing else."""
        assert word in WORDS  # noqa: S101 - a programming error, never a request
        self.outcomes[word] += 1
        return f"{self.config.public_url}{self.config.return_path}?m365={word}"

    async def render(self) -> str:
        out = ["# TYPE connect_m365_person_connect_total counter"]
        for word, n in sorted(self.outcomes.items()):
            out.append(f'connect_m365_person_connect_total{{result="{word}"}} {n}')
        out.append("# TYPE connect_m365_person_connect_errors_total counter")
        for error, n in sorted(self.errors.items()):
            out.append(f'connect_m365_person_connect_errors_total{{error="{error}"}} {n}')
        out += [
            "# TYPE connect_m365_person_pending gauge",
            f"connect_m365_person_pending {await self.store.pending_count()}",
        ]
        return "\n".join(out) + "\n"

    def _require_on(self) -> None:
        if not self.config.on:
            raise RegistryError("CONNECT-NOT-FOUND")

    async def _application(self, application_id: str) -> Application:
        found: Application | None = await self.store.application(application_id)
        if found is None or found.kind != "person":
            raise RegistryError("CONNECT-INVALID", "application")
        target = await self.store.target(found.target_id)
        if target is None or target.state != "approved" or target.protocol != "m365":
            raise RegistryError("CONNECT-TARGET-NOT-APPROVED")
        return found

    async def _allowed(self, person: str) -> None:
        """No new connection while the operator's lock or a hold of the service stands."""
        if await self.store.person_locked():
            raise RegistryError("CONNECT-STATE", "connections of persons are locked")
        if SERVICE in await self.store.holds():
            raise RegistryError("CONNECT-SERVICE-HELD")
        if await self.registry._removed(person):  # noqa: SLF001
            raise RegistryError("CONNECT-FORBIDDEN")

    # --- step 1: start ------------------------------------------------------

    async def start(self, person: Person, application_id: str, classes: object) -> dict[str, Any]:
        self._require_on()
        chosen = valid_classes(classes)
        found = await self._application(application_id)
        await self._allowed(person.subject)
        pending_id = uuid.uuid4().hex
        ticket = _new_secret(pending_id)
        now = self._now()
        async with self.store.atomic():
            await self.store.put_pending(
                Pending(
                    pending_id,
                    person.subject,
                    found.id,
                    chosen,
                    "ticket",
                    digest(ticket),
                    now + self.config.ticket_s,
                    now + self.config.pending_s,
                )
            )
            await self.registry._log(  # noqa: SLF001
                "m365.connect.started",
                person.subject,
                {
                    "application": found.id,
                    "mode": "person",
                    "redirect_uri": self.config.redirect_uri,
                },
            )
        return {
            "start_url": f"{self.config.start_url}?{urlencode({'ticket': ticket})}",
            "expires_in": int(self.config.ticket_s),
        }

    # --- step 2: the browser follows the start URL --------------------------

    async def begin_session(self, ticket: str) -> Step:
        try:
            return await self._begin_session(ticket)
        except Exception as exc:  # noqa: BLE001 - the browser gets a fixed word
            log.error("start failed: %s", type(exc).__name__)
            return Step(self.back("failed"))

    async def _begin_session(self, ticket: str) -> Step:
        pending_id = pending_id_of(ticket)
        pending = None if pending_id is None else await self.store.pending(pending_id)
        if pending_id is None or pending is None:
            return Step(self.back("invalid"))
        application = await self.store.application(pending.application)
        target = None if application is None else await self.store.target(application.target_id)
        if application is None or target is None:
            await self.store.drop_pending(pending_id)
            return Step(self.back("invalid"))
        cookie, state2, nonce2 = (secrets.token_urlsafe(32) for _ in range(3))
        state2 = f"{pending_id}.{state2}"
        verifier2 = secrets.token_urlsafe(48)
        sealed = await seal_values(
            self.registry.keys, f"pending-{pending_id}", target.id, {"verifier2": verifier2}
        )
        moved = await self.store.advance_pending(
            pending_id,
            key="ticket_hash",
            digest=digest(ticket),
            phase="ticket",
            now=self._now(),
            to_phase="session",
            fields={
                "bind_hash": digest(cookie),
                "state2_hash": digest(state2),
                "nonce2_hash": digest(nonce2),
                "sealed": sealed,
            },
        )
        if moved is None:
            return Step(self.back("invalid"))
        url = self.platform.authorize_url(
            state=state2,
            nonce=nonce2,
            challenge=challenge_of(verifier2),
            redirect_uri=self.config.session_uri,
        )
        return Step(url, cookie)

    # --- step 3: the platform session ---------------------------------------

    async def session_callback(
        self, *, code: str | None, state: str | None, error: str | None, cookie: str | None
    ) -> Step:
        pending_id = pending_id_of(state or "")
        try:
            step = await self._session_callback(pending_id, code, state or "", error, cookie or "")
        except Exception as exc:  # noqa: BLE001 - the browser gets a fixed word
            log.error("session check failed: %s", type(exc).__name__)
            step = None
        if step is not None:
            return step
        if pending_id is not None:
            await self.store.drop_pending(pending_id)
        return Step(self.back("session"))

    async def _session_callback(
        self, pending_id: str | None, code: str | None, state: str, error: str | None, cookie: str
    ) -> Step | None:
        if pending_id is None:
            return None
        pending = await self.store.advance_pending(
            pending_id,
            key="state2_hash",
            digest=digest(state),
            phase="session",
            now=self._now(),
            to_phase="checking",
            fields={},
        )
        if (
            pending is None
            or error
            or not code
            or len(code) > CODE_MAX
            or not cookie
            or not hmac.compare_digest(pending.bind_hash, digest(cookie))
            or pending.sealed is None
        ):
            return None
        application = await self.store.application(pending.application)
        target = None if application is None else await self.store.target(application.target_id)
        if application is None or target is None:
            return None
        opened = await open_values(self.registry.keys, pending.sealed, target.id)
        try:
            sub = await self.platform.subject(
                code=code,
                verifier=opened["verifier2"],
                redirect_uri=self.config.session_uri,
                nonce_digest=pending.nonce2_hash,
                digest=digest,
            )
        except SessionError:
            return None
        # The person signed in at the platform in this browser must be the one who started.
        if not hmac.compare_digest(digest(sub), digest(pending.person)):
            return None
        return await self._to_microsoft(pending, application, target.id, cookie)

    async def _to_microsoft(
        self, pending: Pending, application: Application, target_id: str, old_cookie: str
    ) -> Step | None:
        cookie, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        state = f"{pending.id}.{secrets.token_urlsafe(32)}"
        sealed = await seal_values(
            self.registry.keys, f"pending-{pending.id}", target_id, {"verifier": verifier}
        )
        moved = await self.store.advance_pending(
            pending.id,
            key="bind_hash",
            digest=digest(old_cookie),
            phase="checking",
            now=self._now(),
            to_phase="microsoft",
            fields={
                "bind_hash": digest(cookie),
                "state_hash": digest(state),
                "nonce_hash": digest(nonce),
                "sealed": sealed,
            },
        )
        if moved is None:
            return None
        query = urlencode(
            {
                "client_id": application.client_id,
                "response_type": "code",
                "redirect_uri": self.config.redirect_uri,
                "response_mode": "query",
                "scope": scope_of(pending.classes),
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge_of(verifier),
                "code_challenge_method": "S256",
            }
        )
        url = f"https://{LOGIN_HOST}/{application.tenant_id}/oauth2/v2.0/authorize?{query}"
        return Step(url, cookie)

    # --- step 4: Microsoft returns ------------------------------------------

    async def callback(
        self, *, code: str | None, state: str | None, error: str | None, cookie: str | None
    ) -> str:
        """The result word for the browser; the process is consumed whatever the result."""
        pending_id = pending_id_of(state or "")
        if pending_id is None:
            return "invalid"
        try:
            pending = await self.store.consume_pending(
                pending_id, digest(state or ""), digest(cookie or ""), self._now()
            )
            if pending is None:
                return "invalid"
            if error:
                self.errors[error if ERROR_WORD.fullmatch(error) else "unknown"] += 1
                return "denied" if error == "access_denied" else "failed"
            if not code or len(code) > CODE_MAX:
                return "invalid"
            return await self._redeem(pending, code)
        except RegistryError as exc:
            return {"CONNECT-STATE": "locked", "CONNECT-FORBIDDEN": "forbidden"}.get(
                exc.code, "failed"
            )
        except Exception as exc:  # noqa: BLE001 - the browser gets a fixed word
            log.error("connection failed: %s", type(exc).__name__)
            return "failed"

    async def _refuse(self, pending: Pending, reason: str) -> None:
        """A refusal in the journal: the application and a short reason, never an identifier."""
        async with self.store.atomic():
            await self.registry._log(  # noqa: SLF001
                "m365.connect.refused",
                pending.person,
                {"application": pending.application, "reason": reason},
            )

    async def _redeem(self, pending: Pending, code: str) -> str:
        application = await self.store.application(pending.application)
        target = None if application is None else await self.store.target(application.target_id)
        if application is None or target is None or pending.sealed is None:
            return "invalid"
        await self._allowed(pending.person)
        opened = await open_values(self.registry.keys, pending.sealed, target.id)
        try:
            tokens = await self.redeemer.redeem_code(
                CodeRequest(
                    application.tenant_id,
                    application.client_id,
                    await self.registry.person_assertion(application),
                    code,
                    opened["verifier"],
                    self.config.redirect_uri,
                    scope_of(pending.classes),
                )
            )
        except RedeemError as exc:
            log.warning("redemption refused: %s", exc.error)
            self.errors[exc.error] += 1
            return "unavailable" if exc.kind == "transient" else "failed"
        if (
            not tokens.id_token
            or not tokens.refresh_token
            or len(tokens.refresh_token) > REFRESH_MAX
        ):
            return "failed"

        async def key(kid: str) -> Any:
            return await self.redeemer.signing_key(application.tenant_id, kid)

        try:
            who = await validate_microsoft(
                tokens.id_token,
                key,
                tenant_id=application.tenant_id,
                client_id=application.client_id,
                nonce_digest=pending.nonce_hash,
                digest=digest,
            )
        except IdTokenError as exc:
            log.warning("id token refused: %s", exc)
            await self._refuse(pending, "id-token")
            return "failed"
        if who.guest and not self.config.allow_guests:
            await self._refuse(pending, "guest")
            return "guest"
        expected = None if self.expected_oid is None else await self.expected_oid(pending.person)
        if expected is not None and expected.lower() != who.object_id:
            await self._refuse(pending, "identity")
            return "forbidden"
        return await self._store(
            pending,
            application=application,
            target_id=target.id,
            tid=who.tenant_id,
            oid=who.object_id,
            display=who.display,
            refresh_token=tokens.refresh_token,
            confirmed=expected is not None,
        )

    async def _store(  # noqa: PLR0913
        self,
        pending: Pending,
        *,
        application: Application,
        target_id: str,
        tid: str,
        oid: str,
        display: str,
        refresh_token: str,
        confirmed: bool,
    ) -> str:
        now = self._now()
        async with self.store.atomic():
            existing = await self.store.grant_of(pending.person, application.id)
            other = await self.store.grant_by_identity(tid, oid)
            if (existing and (existing.tid, existing.oid) != (tid, oid)) or (
                other and (existing is None or other.account_id != existing.account_id)
            ):
                # A second Microsoft account for the person, or one that belongs to another person.
                await self._refuse(pending, "identity")
                return "forbidden"
            account_id = existing.account_id if existing else uuid.uuid4().hex
            confirmed = confirmed or bool(existing and existing.confirmed)
            envelope = await seal_values(
                self.registry.keys, account_id, target_id, {"refresh_token": refresh_token}
            )
            grant = Grant(
                account_id,
                application.id,
                pending.person,
                tid,
                oid,
                pending.classes,
                "active" if confirmed else "pending-confirm",
                confirmed,
                now,
                now,
                "" if confirmed else display,
                pending.mode,
            )
            if existing is None:
                account = Account(
                    account_id,
                    target_id,
                    f"person:{pending.person}",
                    LABEL,
                    "",
                    (SERVICE,),
                    pending.person,
                    "",
                    application.id,
                    "",
                )
                await self.store.create_grant(account, envelope, grant)
            elif not await self.store.renew_grant(replace(grant), envelope):
                return "invalid"
            await self.registry._log(  # noqa: SLF001
                "m365.grant.connected",
                pending.person,
                {
                    "account": account_id,
                    "application": application.id,
                    "mode": pending.mode,
                    "classes": ",".join(pending.classes),
                    "state": grant.state,
                },
            )
        return "connected" if confirmed else "confirm"

    # --- the person's own view ----------------------------------------------

    def _view(self, grant: Grant) -> dict[str, Any]:
        """What a person may see of a connection: never a token, never `tid` or `oid`."""
        out: dict[str, Any] = {
            "account": grant.account_id,
            "application": grant.application,
            "state": grant.state,
            "mode": grant.mode,
            "classes": list(grant.classes),
            "connected_at": _iso(grant.connected_at),
            "last_ok_at": _iso(grant.last_ok_at),
            "identity_fixed": grant.confirmed,
        }
        if not grant.confirmed:
            out["display"] = grant.display
        return out

    async def connections_of(self, person: Person) -> list[dict[str, Any]]:
        self._require_on()
        return [self._view(g) for g in await self.store.grants() if g.person == person.subject]

    async def confirm(self, person: Person, account_id: str) -> dict[str, Any]:
        self._require_on()
        async with self.store.atomic():
            grant = await self.store.grant(account_id)
            if grant is None or grant.person != person.subject:
                raise RegistryError("CONNECT-NOT-FOUND")
            if grant.state != "pending-confirm":
                raise RegistryError("CONNECT-STATE", "nothing to confirm")
            await self.store.confirm_grant(account_id)
            await self.registry._log(  # noqa: SLF001
                "m365.grant.confirmed", person.subject, {"account": account_id}
            )
            confirmed = await self.store.grant(account_id)
        assert confirmed is not None  # noqa: S101
        return self._view(confirmed)
