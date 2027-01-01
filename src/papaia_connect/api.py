"""REST interface of the registry.

Two kinds of callers, both with a token of the platform's identity provider:

- **Persons** manage their accounts and, as administrators, the targets. They
  never get a credential back.
- **Services** of the platform list the accounts a person lets them use and
  fetch credentials sealed for one call. A service token never manages
  accounts. With its own token a service also lists and fetches the company
  accounts its service account owns (`/api/v1/use/own`), which an
  administrator adds for it (`/api/v1/service-owned/accounts`).

Every route is one operation of the catalog entry `connect`
(`deploy/catalog/exposes.yaml`). A request body is an object with the fields
of its operation only. Uses, writes, deletes, refusals and calls of services
leave an audit row with the correlation id of the request
(`X-Papaia-Correlation-Id`), which the answer repeats.

Every refusal and failure answers with the error envelope of the platform
(`error.v1` of papaia-kit, `application/problem+json`): the registry's code
(`code`, unchanged for existing clients), its class in the kit list, title,
message and hint from the kit's message catalog in the language of
`Accept-Language` (German unless English is asked for) and the correlation id.
The envelope carries no free text, so no target, account, credential or detail
of the refusal reaches it.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import time
from collections.abc import Awaitable, Callable, Collection
from dataclasses import asdict, dataclass
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from papaia_kit.correlation import correlation_id_from_headers
from papaia_kit.errors import build_envelope, is_known_code
from starlette.exceptions import HTTPException as StarletteHTTPException

from papaia_connect.audit import (
    PENDING,
    SOURCE,
    Operation,
    Pending,
    finished,
    operation_event,
    refer,
)
from papaia_connect.m365_resources import handover_resources
from papaia_connect.model import (
    CONSENT_MISSING,
    SUBJECT_MAX,
    Account,
    Application,
    KeyVersion,
    Person,
    RegistryError,
    Target,
)
from papaia_connect.person_config import CALLBACK_PATH, SESSION_PATH, START_PATH
from papaia_connect.person_connections import COOKIE, PersonConnections, Step
from papaia_connect.registry import NONCE_MAX, Registry
from papaia_connect.service_accounts import PLATFORM_ACCOUNTS, ServiceAccounts

log = logging.getLogger("papaia_connect.api")

READY_TIMEOUT_S = 2.0
# Requests are small; anything larger is refused before it is parsed.
BODY_MAX = 16 * 1024
SECRET_FIELDS_MAX = 8
SECRET_KEY_MAX = 64
SECRET_VALUE_MAX = 4096
# Fields of a use: an id of the registry, the public half of the key of the
# call (base64 of 1665 bytes; the limit of the catalog entry) and the caller's nonce.
ACCOUNT_ID_MAX = 64
PUBLIC_KEY_MAX = 8192
CORRELATION_HEADER = "X-Papaia-Correlation-Id"
# Calls of one service to the use endpoints: burst and refill per second.
USE_RATE = (100, 50.0)

# HTTP status of a code where it is not the default of its class in the kit
# (forbidden_or_not_found: 404). Refusals of a known object answer 403; every
# status must be one the kit allows for the class of the code (tests).
STATUS = {
    "CONNECT-FORBIDDEN": 403,
    "CONNECT-NOT-ALLOWED": 403,
    CONSENT_MISSING: 403,
    "CONNECT-FOUR-EYES": 403,
    "CONNECT-TARGET-NOT-APPROVED": 403,
}
# Who may hold a service by hand: `admin` is a person with the role connect-admin;
# `service:<account>=<service>` is a service account that may hold that one service and no
# other. Only a person releases.
HOLD_CALLERS = frozenset({"admin"})
HOLD_ADMIN = "admin"
HOLD_SERVICE_PREFIX = "service:"


def parse_hold_callers(
    text: str,
    *,
    services: Collection[str] | None = None,
    is_account: Callable[[str], bool] | None = None,
    belongs: Callable[[str, str], bool] | None = None,
) -> frozenset[str]:
    """`CONNECT_HOLD_CALLERS`: a comma-separated list of `admin` and `service:<account>=<service>`.

    With `services` and `is_account` an entry that names an unknown service or a service
    account no register lists is refused (the start stops). With `belongs` an account may
    be named only for the service it belongs to.
    """
    if not text.strip():
        return HOLD_CALLERS
    found = frozenset(part.strip() for part in text.split(",") if part.strip())
    for entry in found:
        if entry == HOLD_ADMIN:
            continue
        account, _, service = entry.removeprefix(HOLD_SERVICE_PREFIX).partition("=")
        if not (entry.startswith(HOLD_SERVICE_PREFIX) and account and service):
            raise RegistryError(
                "CONNECT-INVALID",
                f"CONNECT_HOLD_CALLERS entry {entry!r}: use admin or service:<account>=<service>",
            )
        if is_account is not None and not is_account(account):
            raise RegistryError(
                "CONNECT-INVALID",
                f"CONNECT_HOLD_CALLERS: {account!r} is no registered service account",
            )
        if services is not None and service not in services:
            raise RegistryError(
                "CONNECT-INVALID",
                f"CONNECT_HOLD_CALLERS: {service!r} is no service of this registry",
            )
        if belongs is not None and not belongs(account, service):
            raise RegistryError(
                "CONNECT-INVALID",
                f"CONNECT_HOLD_CALLERS: {account!r} does not belong to service {service!r}",
            )
    return found


def hold_accounts(permitted: Collection[str]) -> frozenset[str]:
    """The service accounts that may hold a service: their token needs a single audience."""
    return frozenset(
        e.removeprefix(HOLD_SERVICE_PREFIX).partition("=")[0]
        for e in permitted
        if e.startswith(HOLD_SERVICE_PREFIX)
    )


def allowed_to_hold(caller: Caller, permitted: frozenset[str], service: str) -> str:
    """The name for the journal when the caller may hold this service, else CONNECT-FORBIDDEN.

    A person needs the role connect-admin and `admin` in the list. A service account needs the
    entry `service:<its account>=<this service>`: it holds the one service it is bound to.
    """
    if caller.kind == "person":
        if HOLD_ADMIN in permitted and caller.as_person().admin:
            return caller.name
    elif (
        caller.kind == "service"
        and caller.account
        and f"{HOLD_SERVICE_PREFIX}{caller.account}={service}" in permitted
    ):
        return caller.account
    raise RegistryError("CONNECT-FORBIDDEN")


# Code of a failure the registry did not expect; its text is never shown.
GENERIC_CODE = "CONNECT-ERROR"
# Answers of the framework itself (no route, method not served).
FRAMEWORK_CODES = {404: "CONNECT-NOT-FOUND"}
FRAMEWORK_DEFAULT = "CONNECT-INVALID"
CLIENT_ERRORS = (400, 500)
LANGUAGES = ("de", "en")
ACCEPT_LANGUAGE_MAX = 256


@dataclass(frozen=True)
class Caller:
    """A person (subject, groups), a service of the platform (its name), or a
    service acting with the token of a person (`delegated`: name and person).

    `client` is the client the token was issued to and `subject` the subject
    of a service's token; both only name the caller in the audit row.
    `account` is the service account of a service, taken from the naming
    register of the kit, or of the installed add-ons, by its client; empty
    when no register lists one, and such a service is not signed in.
    """

    kind: str
    name: str
    groups: frozenset[str] = frozenset()
    roles: frozenset[str] = frozenset()
    on_behalf: str = ""
    client: str = ""
    subject: str = ""
    account: str = ""

    @classmethod
    def person(
        cls,
        subject: str,
        groups: set[str] | frozenset[str],
        roles: set[str] | frozenset[str] = frozenset(),
        *,
        client: str = "",
    ) -> Caller:
        return cls(
            "person", subject, frozenset(groups) | frozenset(roles), frozenset(roles), client=client
        )

    @classmethod
    def service(
        cls,
        name: str,
        *,
        client: str = "",
        subject: str = "",
        known_accounts: ServiceAccounts = PLATFORM_ACCOUNTS,
    ) -> Caller:
        account = known_accounts.account(client) or ""
        return cls("service", name, client=client, subject=subject, account=account)

    @classmethod
    def delegated(cls, service: str, person: str, *, client: str = "") -> Caller:
        return cls("delegated", service, on_behalf=person, client=client)

    def acting(self) -> tuple[str, str | None]:
        """Subject and, for a service, its service account, as the audit names them."""
        if self.kind == "service":
            return self.subject, self.account
        return (self.on_behalf if self.kind == "delegated" else self.name), None

    def as_person(self) -> Person:
        if self.kind != "person":
            raise RegistryError("CONNECT-FORBIDDEN")
        return Person(self.name, self.groups, self.roles)

    def as_service(self) -> str:
        if self.kind not in ("service", "delegated"):
            raise RegistryError("CONNECT-FORBIDDEN")
        return self.name


Verify = Callable[[str], Awaitable[Caller | None] | Caller | None]
Handler = Callable[[Request, Caller], Awaitable[Response]]


def _target(t: Target) -> dict[str, Any]:
    out = asdict(t)
    out["groups"] = list(t.groups)
    return out


def _account(a: Account, target: Target | None) -> dict[str, Any]:
    # What the account releases, in the form the hand-over carries (also for an older text).
    extra = (
        {"application": a.application, "resources": handover_resources(a.resources, a.id)}
        if a.application
        else {}
    )
    return {
        "id": a.id,
        "label": a.label,
        "username": a.username,
        "path": a.path,
        "owner": a.owner,
        "services": list(a.services),
        **extra,
        "target": None
        if target is None
        else {
            "id": target.id,
            "protocol": target.protocol,
            "host": target.host,
            "port": target.port,
            "tls": target.tls,
            "kind": target.kind,
            "max_class": target.max_class,
            "state": target.state,
        },
    }


def _application(a: Application, keys: list[KeyVersion]) -> dict[str, Any]:
    """An application with its key versions: public data, never key material."""
    return {
        "id": a.id,
        "tenant_id": a.tenant_id,
        "client_id": a.client_id,
        "target": a.target_id,
        "cloud": a.cloud,
        "kind": a.kind,
        "assertion_format": a.assertion_format,
        "created_by": a.created_by,
        "keys": [
            {
                "version": k.version,
                "generation": k.generation,
                "label": k.label,
                "key_version": k.inner_version,
                "provider": k.provider,
                "state": k.state,
                "thumbprint_sha256": k.thumbprint_sha256,
                "thumbprint_sha1": k.thumbprint_sha1,
                "not_after": k.not_after.isoformat(timespec="seconds"),
            }
            for k in keys
        ],
    }


def _language(request: Request) -> str:
    """The first language of `Accept-Language` the kit has texts in; German otherwise."""
    header = request.headers.get("Accept-Language", "")[:ACCEPT_LANGUAGE_MAX]
    for part in header.split(","):
        tag = part.split(";", 1)[0].strip().lower()
        primary = tag.split("-", 1)[0]
        if primary in LANGUAGES:
            return primary
    return LANGUAGES[0]


def _error(code: str, correlation_id: str, lang: str) -> JSONResponse:
    """The `error.v1` answer of a code; a code outside the kit list counts as a failure."""
    if not is_known_code(code):
        log.error("error code outside the kit list correlation_id=%s", correlation_id)
        code = GENERIC_CODE
    envelope = build_envelope(
        code, correlation_id=correlation_id, lang=lang, status=STATUS.get(code)
    )
    response = JSONResponse(envelope.to_dict(), envelope.status)
    response.headers.update(envelope.http_headers())
    return response


def _answered(response: Response, correlation_id: str) -> Response:
    response.headers[CORRELATION_HEADER] = correlation_id
    # No answer is kept on the way, least of all a sealed hand-over.
    response.headers["Cache-Control"] = "no-store"
    return response


BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)


class Metrics:
    """Request counts and latency per route template and status, in the text format
    scrapers read. Route templates only: no person, account or token appears."""

    def __init__(self) -> None:
        self.counts: dict[tuple[str, int], int] = {}
        self.latency: dict[str, list[int]] = {}
        self.sums: dict[str, float] = {}

    def observe(self, route: str, code: int, seconds: float) -> None:
        self.counts[(route, code)] = self.counts.get((route, code), 0) + 1
        buckets = self.latency.setdefault(route, [0] * (len(BUCKETS) + 1))
        for i, bound in enumerate(BUCKETS):
            if seconds <= bound:
                buckets[i] += 1
        buckets[-1] += 1
        self.sums[route] = self.sums.get(route, 0.0) + seconds

    def render(self, held: int) -> str:
        out = ["# TYPE connect_requests_total counter"]
        for (route, code), n in sorted(self.counts.items()):
            out.append(f'connect_requests_total{{route="{route}",code="{code}"}} {n}')
        out.append("# TYPE connect_request_seconds histogram")
        for route, buckets in sorted(self.latency.items()):
            for bound, n in zip((*BUCKETS, "+Inf"), buckets, strict=True):
                out.append(f'connect_request_seconds_bucket{{route="{route}",le="{bound}"}} {n}')
            out.append(f'connect_request_seconds_sum{{route="{route}"}} {self.sums[route]:.6f}')
            out.append(f'connect_request_seconds_count{{route="{route}"}} {buckets[-1]}')
        out.append("# TYPE connect_services_held gauge")
        out.append(f"connect_services_held {held}")
        return "\n".join(out) + "\n"


class Bucket:
    """Token bucket per key: `burst` calls at once, `rate` new calls per second."""

    def __init__(
        self, burst: int, rate: float, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.burst, self.rate, self.clock = burst, rate, clock
        self._state: dict[str, tuple[float, float]] = {}

    def take(self, key: str) -> bool:
        now = self.clock()
        tokens, last = self._state.get(key, (float(self.burst), now))
        tokens = min(float(self.burst), tokens + (now - last) * self.rate)
        if tokens < 1:
            self._state[key] = (tokens, now)
            return False
        self._state[key] = (tokens - 1, now)
        return True


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """A key twice in one object is refused: two readers of the body could take different ones."""
    found: dict[str, Any] = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("duplicate key")
        found[key] = value
    return found


async def _json(request: Request, *fields: str) -> dict[str, Any]:
    """The body as an object with fields of `fields` only."""
    declared = request.headers.get("Content-Length", "")
    if declared.isdigit() and int(declared) > BODY_MAX:
        raise RegistryError("CONNECT-TOO-LARGE")
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > BODY_MAX:
            raise RegistryError("CONNECT-TOO-LARGE")
    try:
        body = json.loads(raw, object_pairs_hook=_no_duplicates)
    except ValueError:
        raise RegistryError("CONNECT-INVALID", "body is not JSON") from None
    if not isinstance(body, dict):
        raise RegistryError("CONNECT-INVALID", "body must be an object")
    if not set(body) <= set(fields):
        raise RegistryError("CONNECT-INVALID", "unknown field")
    return body


def _text(body: dict[str, Any], name: str, limit: int) -> str:
    """A field that is a text of 1 to `limit` characters; nothing is converted."""
    value = body.get(name)
    if not isinstance(value, str) or not 0 < len(value) <= limit:
        raise RegistryError("CONNECT-INVALID", name)
    return value


def _secret(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or not 0 < len(value) <= SECRET_FIELDS_MAX:
        raise RegistryError("CONNECT-INVALID", "secret")
    out = {str(k): str(v) for k, v in value.items()}
    if any(len(k) > SECRET_KEY_MAX or len(v) > SECRET_VALUE_MAX for k, v in out.items()):
        raise RegistryError("CONNECT-INVALID", "secret too large")
    return out


def create_app(  # noqa: C901, PLR0915
    registry: Registry,
    verify: Verify,
    *,
    use_rate: tuple[int, float] = USE_RATE,
    audience: str = SOURCE,
    hold_callers: frozenset[str] = HOLD_CALLERS,
) -> FastAPI:
    bucket = Bucket(*use_rate)

    def limited(caller: Caller) -> str:
        """The service calling a use endpoint, within its rate."""
        service = caller.as_service()
        if not bucket.take(service):
            raise RegistryError("CONNECT-RATE")
        return service

    def for_person(caller: Caller, body: dict[str, Any]) -> str:
        """With the person's token the person comes from the token, never the body."""
        named = body.get("person")
        if caller.kind == "delegated":
            if named not in (None, "", caller.on_behalf):
                raise RegistryError("CONNECT-FORBIDDEN")
            return caller.on_behalf
        return _text(body, "person", SUBJECT_MAX)

    def owning(caller: Caller) -> tuple[str, str]:
        """Service and service account of a service calling with its own token."""
        service = limited(caller)
        if caller.kind != "service" or not caller.account:
            raise RegistryError("CONNECT-FORBIDDEN")
        return service, caller.account

    def protocol_of(body: dict[str, Any]) -> str | None:
        protocol = body.get("protocol")
        if protocol is not None and not isinstance(protocol, str):
            raise RegistryError("CONNECT-INVALID", "protocol")
        return protocol

    metrics = Metrics()
    app = FastAPI(title="papaia-connect", openapi_url=None, docs_url=None, redoc_url=None)

    async def framework_error(request: Request, exc: Exception) -> Response:
        """No route or method not served: the same envelope as every other refusal."""
        status = exc.status_code if isinstance(exc, StarletteHTTPException) else 0
        code = FRAMEWORK_CODES.get(status, GENERIC_CODE)
        if code == GENERIC_CODE and CLIENT_ERRORS[0] <= status < CLIENT_ERRORS[1]:
            code = FRAMEWORK_DEFAULT
        correlation_id = correlation_id_from_headers(request.headers)
        return _answered(_error(code, correlation_id, _language(request)), correlation_id)

    app.add_exception_handler(StarletteHTTPException, framework_error)
    # The operations served, for the comparison with the catalog entry.
    app.state.operations = []

    async def record(pending: Pending, code: str | None = None) -> None:
        """The row of a call that wrote none in a transaction of its own."""
        if pending.written or (code is None and not pending.on_success):
            return
        async with registry.store.atomic():
            await registry.store.audit(finished(pending.event, code))
        pending.written = True

    def route(
        method: str, path: str, status: int = 200, *, op: str, effect: str, always: bool = False
    ) -> Callable[[Handler], Handler]:
        operation = Operation(op, method, path, effect, always)
        app.state.operations.append(operation)

        def wrap(fn: Handler) -> Handler:
            async def endpoint(request: Request) -> Response:
                started = time.monotonic()
                correlation_id = correlation_id_from_headers(request.headers)
                try:
                    response = await handle(request, correlation_id)
                except Exception as exc:  # noqa: BLE001 - every failure answers with the envelope
                    # The type only: the text of an exception may name a target or a value.
                    log.error(
                        "%s failed: %s correlation_id=%s", path, type(exc).__name__, correlation_id
                    )
                    response = _error(GENERIC_CODE, correlation_id, _language(request))
                _answered(response, correlation_id)
                metrics.observe(path, response.status_code, time.monotonic() - started)
                return response

            async def handle(request: Request, correlation_id: str) -> Response:
                auth = request.headers.get("Authorization", "")
                caller = None
                if auth.startswith("Bearer "):
                    found = verify(auth.removeprefix("Bearer "))
                    caller = await found if inspect.isawaitable(found) else found
                # A caller the token check cannot name by client and subject,
                # or a service without a registered service account, could
                # not be recorded, so it is not signed in.
                if (
                    caller is None
                    or not caller.client
                    or not caller.acting()[0]
                    or (caller.kind == "service" and not caller.account)
                ):
                    return _error("CONNECT-UNAUTHENTICATED", correlation_id, _language(request))
                sub, account = caller.acting()
                pending = Pending(
                    operation_event(
                        operation,
                        sub=sub,
                        service_account=account,
                        azp=caller.client,
                        aud=audience,
                        correlation_id=correlation_id,
                    ),
                    on_success=effect != "read" or always or caller.kind == "service",
                )
                token = PENDING.set(pending)
                try:
                    if caller.kind == "person":
                        await registry.seen(caller.as_person())
                    response = await fn(request, caller)
                    await record(pending)
                    return response
                except RegistryError as exc:
                    await record(pending, exc.code)
                    return _error(exc.code, correlation_id, _language(request))
                except Exception:
                    # The row of the failed call, as far as the storage still takes it.
                    try:
                        await record(pending, GENERIC_CODE)
                    except Exception as failed:  # noqa: BLE001 - the answer goes out regardless
                        log.error(
                            "audit row of a failed call not written: %s correlation_id=%s",
                            type(failed).__name__,
                            correlation_id,
                        )
                    raise
                finally:
                    PENDING.reset(token)

            app.add_api_route(path, endpoint, methods=[method], status_code=status)
            return fn

        return wrap

    async def health() -> JSONResponse:
        return JSONResponse({"status": "ok"})

    app.add_api_route("/healthz", health, methods=["GET"])

    async def ready() -> JSONResponse:
        """Ready only when the storage answers; liveness above stays independent."""
        try:
            await asyncio.wait_for(registry.store.ping(), READY_TIMEOUT_S)
        except Exception:  # noqa: BLE001 - any failure means not ready
            return JSONResponse({"status": "not ready"}, 503)
        return JSONResponse({"status": "ready"})

    app.add_api_route("/readyz", ready, methods=["GET"])

    async def scrape() -> Response:
        held = len(await registry.store.holds())
        depth = await registry.store.audit_depth()
        text = (
            metrics.render(held)
            + await registry.m365_metrics()
            + (
                "# TYPE papaia_audit_outbox_depth gauge\n"
                f'papaia_audit_outbox_depth{{source="{SOURCE}"}} {depth}\n'
            )
        )
        return Response(text, media_type="text/plain; version=0.0.4")

    app.add_api_route("/metrics", scrape, methods=["GET"])

    async def described(accounts: list[Account]) -> list[dict[str, Any]]:
        return [_account(a, await registry.store.target(a.target_id)) for a in accounts]

    @route("GET", "/api/v1/services", op="list_services", effect="read")
    async def services(request: Request, caller: Caller) -> Response:
        return JSONResponse({"services": list(registry.services)})

    @route("GET", "/api/v1/me/uses", op="list_uses", effect="read")
    async def uses(request: Request, caller: Caller) -> Response:
        return JSONResponse({"uses": await registry.uses_of(caller.as_person())})

    @route("GET", "/api/v1/me/mandates", op="list_mandates", effect="read")
    async def mandates(request: Request, caller: Caller) -> Response:
        return JSONResponse({"mandates": await registry.mandates_of(caller.as_person())})

    @route(
        "DELETE", "/api/v1/me/mandates/{account}/{service}", 204, op="end_mandate", effect="delete"
    )
    async def end_mandate(request: Request, caller: Caller) -> Response:
        p = request.path_params
        refer("account", p["account"])
        await registry.end_mandate(caller.as_person(), p["account"], p["service"])
        return Response(status_code=204)

    @route("GET", "/api/v1/services/held", op="list_held_services", effect="read")
    async def held(request: Request, caller: Caller) -> Response:
        if not caller.as_person().admin:
            raise RegistryError("CONNECT-FORBIDDEN")
        return JSONResponse({"held": sorted(await registry.store.holds())})

    @route("POST", "/api/v1/services/{service}/release", 204, op="release_service", effect="write")
    async def release(request: Request, caller: Caller) -> Response:
        await registry.release_service(caller.as_person(), request.path_params["service"])
        return Response(status_code=204)

    @route("POST", "/api/v1/services/{service}/hold", 204, op="hold_service", effect="write")
    async def hold(request: Request, caller: Caller) -> Response:
        await registry.hold_service(
            allowed_to_hold(caller, hold_callers, request.path_params["service"]),
            request.path_params["service"],
        )
        return Response(status_code=204)

    @route("GET", "/api/v1/m365/applications", op="list_m365_applications", effect="read")
    async def m365_applications(request: Request, caller: Caller) -> Response:
        found = await registry.applications(caller.as_person())
        return JSONResponse({"applications": [_application(a, keys) for a, keys in found]})

    @route("POST", "/api/v1/m365/applications", 201, op="add_m365_application", effect="write")
    async def add_m365_application(request: Request, caller: Caller) -> Response:
        person = caller.as_person()
        body = await _json(request, "tenant_id", "client_id", "target", "assertion_format", "kind")
        for name in ("tenant_id", "client_id", "target"):
            _text(body, name, ACCOUNT_ID_MAX)
        for name in ("assertion_format", "kind"):
            if name in body:
                _text(body, name, ACCOUNT_ID_MAX)
        a = await registry.add_application(person, body)
        return JSONResponse(_application(a, []), 201)

    @route(
        "PATCH",
        "/api/v1/m365/applications/{application_id}",
        op="change_m365_application",
        effect="write",
    )
    async def change_m365_application(request: Request, caller: Caller) -> Response:
        person = caller.as_person()
        refer("application", request.path_params["application_id"])
        body = await _json(request, "assertion_format", "tenant_id", "client_id")
        for name in body:
            _text(body, name, ACCOUNT_ID_MAX)
        a = await registry.change_application(
            person,
            request.path_params["application_id"],
            body.get("assertion_format"),
            tenant_id=body.get("tenant_id"),
            client_id=body.get("client_id"),
        )
        keys = await registry.store.assertion_keys(a.id)
        return JSONResponse(_application(a, keys))

    def persons() -> PersonConnections:
        """The connections of persons, or a refusal as long as the function is off."""
        if registry.persons is None or not registry.persons.config.on:
            raise RegistryError("CONNECT-NOT-FOUND")
        return registry.persons

    @route("POST", "/api/v1/me/m365/connections", op="start_m365_connection", effect="write")
    async def start_m365_connection(request: Request, caller: Caller) -> Response:
        person = caller.as_person()
        body = await _json(request, "application", "classes")
        application = _text(body, "application", ACCOUNT_ID_MAX)
        refer("application", application)
        started = await persons().start(person, application, body.get("classes", []))
        return JSONResponse(started)

    @route("GET", "/api/v1/me/m365/connections", op="list_my_m365_connections", effect="read")
    async def my_m365_connections(request: Request, caller: Caller) -> Response:
        found = await persons().connections_of(caller.as_person())
        return JSONResponse({"connections": found})

    @route(
        "POST",
        "/api/v1/me/m365/connections/{account_id}/confirm",
        op="confirm_m365_connection",
        effect="write",
    )
    async def confirm_m365_connection(request: Request, caller: Caller) -> Response:
        refer("account", request.path_params["account_id"])
        done = await persons().confirm(caller.as_person(), request.path_params["account_id"])
        return JSONResponse(done)

    @route(
        "DELETE",
        "/api/v1/me/m365/connections/{account_id}",
        204,
        op="delete_my_m365_connection",
        effect="delete",
    )
    async def delete_my_m365_connection(request: Request, caller: Caller) -> Response:
        refer("account", request.path_params["account_id"])
        await persons().revoke(caller.as_person(), request.path_params["account_id"])
        return Response(status_code=204)

    @route("GET", "/api/v1/m365/connections", op="list_m365_connections", effect="read")
    async def list_m365_connections(request: Request, caller: Caller) -> Response:
        found = await persons().all_connections(caller.as_person())
        return JSONResponse({"connections": found})

    @route(
        "DELETE",
        "/api/v1/m365/connections/{account_id}",
        204,
        op="delete_m365_connection",
        effect="delete",
    )
    async def delete_m365_connection(request: Request, caller: Caller) -> Response:
        refer("account", request.path_params["account_id"])
        await persons().revoke_as_admin(caller.as_person(), request.path_params["account_id"])
        return Response(status_code=204)

    def browser(request: Request, step: Step | None = None, *, word: str | None = None) -> Response:
        """The answer of a route the browser follows: a redirect and the binding cookie, with
        nothing in the address and nothing kept on the way."""
        owner = persons()
        target = step.location if step is not None else owner.back(word or "invalid")
        response = Response(status_code=303, headers={"Location": target})
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        value = step.cookie if step is not None else None
        # The `__Host-` prefix needs `Secure`, `Path=/` and no `Domain`; `Lax` brings the cookie
        # back on the top-level GET of a redirect, and only there.
        response.set_cookie(
            COOKIE,
            value or "",
            max_age=int(owner.config.pending_s) if value else 0,
            path="/",
            secure=True,
            httponly=True,
            samesite="lax",
        )
        return response

    async def refused_browser(request: Request, exc: RegistryError) -> Response:
        correlation_id = correlation_id_from_headers(request.headers)
        return _answered(_error(exc.code, correlation_id, _language(request)), correlation_id)

    async def connect_start(request: Request) -> Response:
        try:
            owner = persons()
        except RegistryError as exc:
            return await refused_browser(request, exc)
        return browser(request, await owner.begin_session(request.query_params.get("ticket", "")))

    async def connect_session(request: Request) -> Response:
        try:
            owner = persons()
        except RegistryError as exc:
            return await refused_browser(request, exc)
        q = request.query_params
        step = await owner.session_callback(
            code=q.get("code"),
            state=q.get("state"),
            error=q.get("error"),
            cookie=request.cookies.get(COOKIE),
        )
        return browser(request, step)

    async def connect_callback(request: Request) -> Response:
        try:
            owner = persons()
        except RegistryError as exc:
            return await refused_browser(request, exc)
        q = request.query_params
        word = await owner.callback(
            code=q.get("code"),
            state=q.get("state"),
            error=q.get("error"),
            cookie=request.cookies.get(COOKIE),
        )
        return browser(request, word=word)

    # The browser's routes carry no bearer token: the ticket, the states and the cookie are
    # the proof. They are not operations of the catalog and write no audit row of a caller.
    app.add_api_route(START_PATH, connect_start, methods=["GET"])
    app.add_api_route(SESSION_PATH, connect_session, methods=["GET"])
    app.add_api_route(CALLBACK_PATH, connect_callback, methods=["GET"])

    @route("GET", "/api/v1/targets", op="list_targets", effect="read")
    async def targets(request: Request, caller: Caller) -> Response:
        found = await registry.targets_for(caller.as_person())
        return JSONResponse({"targets": [_target(t) for t in found]})

    @route("POST", "/api/v1/targets", 201, op="propose_target", effect="write")
    async def propose(request: Request, caller: Caller) -> Response:
        fields = ("protocol", "kind", "host", "port", "max_class", "groups", "tls")
        t = await registry.propose_target(caller.as_person(), await _json(request, *fields))
        return JSONResponse(_target(t), 201)

    @route("POST", "/api/v1/targets/{target_id}/approve", op="approve_target", effect="write")
    async def approve(request: Request, caller: Caller) -> Response:
        refer("target", request.path_params["target_id"])
        t = await registry.approve_target(caller.as_person(), request.path_params["target_id"])
        return JSONResponse(_target(t))

    @route("POST", "/api/v1/targets/{target_id}/withdraw", op="withdraw_target", effect="write")
    async def withdraw(request: Request, caller: Caller) -> Response:
        refer("target", request.path_params["target_id"])
        t = await registry.withdraw_target(caller.as_person(), request.path_params["target_id"])
        return JSONResponse(_target(t))

    @route("GET", "/api/v1/me/accounts", op="list_accounts", effect="read")
    async def mine(request: Request, caller: Caller) -> Response:
        accounts = await registry.accounts_of(caller.as_person())
        return JSONResponse({"accounts": await described(accounts)})

    @route("POST", "/api/v1/me/accounts", 201, op="add_account", effect="write")
    async def add(request: Request, caller: Caller) -> Response:
        person = caller.as_person()
        body = await _json(
            request, "target", "label", "username", "secret", "team", "services", "path"
        )
        secret = _secret(body.get("secret"))
        services = body.get("services")
        if services is not None and not isinstance(services, list):
            raise RegistryError("CONNECT-INVALID", "services")
        account = await registry.add_account(
            person,
            str(body.get("target", "")),
            label=str(body.get("label", "")),
            username=str(body.get("username", "")),
            secret=secret,
            team=str(body["team"]) if body.get("team") else None,
            services=[str(s) for s in services] if services is not None else None,
            path=str(body.get("path", "")),
        )
        [out] = await described([account])
        return JSONResponse(out, 201)

    @route("PATCH", "/api/v1/me/accounts/{account_id}", op="set_account_services", effect="write")
    async def change(request: Request, caller: Caller) -> Response:
        refer("account", request.path_params["account_id"])
        body = await _json(request, "services")
        services = body.get("services")
        if not isinstance(services, list):
            raise RegistryError("CONNECT-INVALID", "services")
        account = await registry.set_services(
            caller.as_person(), request.path_params["account_id"], [str(s) for s in services]
        )
        [out] = await described([account])
        return JSONResponse(out)

    @route("DELETE", "/api/v1/me/accounts/{account_id}", 204, op="delete_account", effect="delete")
    async def delete(request: Request, caller: Caller) -> Response:
        refer("account", request.path_params["account_id"])
        await registry.delete_account(caller.as_person(), request.path_params["account_id"])
        return Response(status_code=204)

    @route("POST", "/api/v1/use/accounts", op="list_usable_accounts", effect="read")
    async def usable(request: Request, caller: Caller) -> Response:
        service = limited(caller)
        body = await _json(request, "person", "protocol")
        person, protocol = for_person(caller, body), protocol_of(body)
        accounts = await registry.usable(
            service, person, protocol=protocol, by_person=caller.kind == "delegated"
        )
        return JSONResponse({"accounts": await described(accounts)})

    @route("POST", "/api/v1/use", op="use_account", effect="read", always=True)
    async def use(request: Request, caller: Caller) -> Response:
        service = limited(caller)
        body = await _json(request, "person", "account", "public_key", "client_nonce")
        account = _text(body, "account", ACCOUNT_ID_MAX)
        refer("account", account)
        handed = await registry.use(
            service,
            for_person(caller, body),
            account,
            _text(body, "public_key", PUBLIC_KEY_MAX),
            _text(body, "client_nonce", NONCE_MAX),
            by_person=caller.kind == "delegated",
            actor=caller.account or None,
        )
        # Only the sealed claims count for the destination; the clear part is
        # for display and logs.
        return JSONResponse(
            {
                "reference": handed.reference,
                "sealed": handed.sealed,
                **_account(handed.account, handed.target),
            }
        )

    @route("GET", "/api/v1/service-owned/accounts", op="list_service_owned_accounts", effect="read")
    async def service_owned(request: Request, caller: Caller) -> Response:
        accounts = await registry.service_owned(caller.as_person())
        return JSONResponse(
            {
                "accounts": await described(accounts),
                "service_accounts": sorted(registry.service_accounts),
            }
        )

    @route(
        "POST",
        "/api/v1/service-owned/accounts",
        201,
        op="add_service_owned_account",
        effect="write",
    )
    async def add_service_owned(request: Request, caller: Caller) -> Response:
        person = caller.as_person()
        body = await _json(
            request,
            "service_account",
            "target",
            "label",
            "username",
            "secret",
            "path",
            "application",
            "resources",
        )
        account = await registry.add_service_account(
            person,
            _text(body, "target", ACCOUNT_ID_MAX),
            service_account=_text(body, "service_account", SUBJECT_MAX),
            label=str(body.get("label", "")),
            username=str(body.get("username", "")),
            # Whether a secret is needed depends on the target; the registry decides.
            secret=_secret(body["secret"]) if "secret" in body else None,
            path=str(body.get("path", "")),
            application=str(body.get("application", "")),
            resources=str(body.get("resources", "")),
        )
        [out] = await described([account])
        return JSONResponse(out, 201)

    @route(
        "PATCH",
        "/api/v1/service-owned/accounts/{account_id}",
        op="change_service_owned_account",
        effect="write",
    )
    async def change_service_owned(request: Request, caller: Caller) -> Response:
        person = caller.as_person()
        refer("account", request.path_params["account_id"])
        body = await _json(request, "label", "resources")
        if not body:
            raise RegistryError("CONNECT-INVALID", "nothing to change")
        for name in body:
            if not isinstance(body[name], str):
                raise RegistryError("CONNECT-INVALID", name)
        account = await registry.change_service_account(
            person,
            request.path_params["account_id"],
            label=body.get("label"),
            resources=body.get("resources"),
        )
        [out] = await described([account])
        return JSONResponse(out)

    @route(
        "DELETE",
        "/api/v1/service-owned/accounts/{account_id}",
        204,
        op="delete_service_owned_account",
        effect="delete",
    )
    async def delete_service_owned(request: Request, caller: Caller) -> Response:
        refer("account", request.path_params["account_id"])
        await registry.delete_service_account(caller.as_person(), request.path_params["account_id"])
        return Response(status_code=204)

    @route("POST", "/api/v1/use/own/accounts", op="list_own_accounts", effect="read")
    async def own_accounts(request: Request, caller: Caller) -> Response:
        service, service_account = owning(caller)
        body = await _json(request, "protocol")
        accounts = await registry.own_accounts(service, service_account, protocol=protocol_of(body))
        return JSONResponse({"accounts": await described(accounts)})

    @route("POST", "/api/v1/use/own/signatures", op="list_own_signatures", effect="read")
    async def own_signatures(request: Request, caller: Caller) -> Response:
        service, service_account = owning(caller)
        body = await _json(request, "account")
        account = _text(body, "account", ACCOUNT_ID_MAX) if "account" in body else None
        found = await registry.own_signatures(service, service_account, account)
        return JSONResponse({"signatures": found})

    @route("POST", "/api/v1/use/own", op="use_own_account", effect="read", always=True)
    async def use_own(request: Request, caller: Caller) -> Response:
        service, service_account = owning(caller)
        body = await _json(request, "account", "public_key", "client_nonce")
        account = _text(body, "account", ACCOUNT_ID_MAX)
        refer("account", account)
        handed = await registry.use_own(
            service,
            service_account,
            account,
            _text(body, "public_key", PUBLIC_KEY_MAX),
            _text(body, "client_nonce", NONCE_MAX),
        )
        return JSONResponse(
            {
                "reference": handed.reference,
                "sealed": handed.sealed,
                **_account(handed.account, handed.target),
            }
        )

    return app
