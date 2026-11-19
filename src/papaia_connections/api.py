"""REST interface of the registry.

Two kinds of callers, both with a token of the platform's identity provider:

- **Persons** manage their accounts and, as administrators, the targets. They
  never get a credential back.
- **Services** of the platform list the accounts a person lets them use and
  fetch credentials sealed for one call. A service token never manages
  accounts.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import time
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from papaia_connections.model import Account, Person, RegistryError, Target
from papaia_connections.registry import Registry

READY_TIMEOUT_S = 2.0
# Requests are small; anything larger is refused before it is parsed.
BODY_MAX = 16 * 1024
SECRET_FIELDS_MAX = 8
SECRET_KEY_MAX = 64
SECRET_VALUE_MAX = 4096
# Calls of one service to the use endpoints: burst and refill per second.
USE_RATE = (100, 50.0)

STATUS = {
    "CONNECTIONS-UNAUTHENTICATED": 401,
    "CONNECTIONS-FORBIDDEN": 403,
    "CONNECTIONS-NOT-ALLOWED": 403,
    "CONNECTIONS-NOT-FOUND": 404,
    "CONNECTIONS-FOUR-EYES": 409,
    "CONNECTIONS-STATE": 409,
    "CONNECTIONS-TARGET-NOT-APPROVED": 409,
    "CONNECTIONS-INVALID": 422,
    "CONNECTIONS-TOO-LARGE": 413,
    "CONNECTIONS-RATE": 429,
    "CONNECTIONS-SERVICE-HELD": 423,
    "CONNECTIONS-KEYS": 503,
    "CONNECTIONS-TLS": 503,
}


@dataclass(frozen=True)
class Caller:
    """A person (subject, groups), a service of the platform (its name), or a
    service acting with the token of a person (`delegated`: name and person)."""

    kind: str
    name: str
    groups: frozenset[str] = frozenset()
    roles: frozenset[str] = frozenset()
    on_behalf: str = ""

    @classmethod
    def person(
        cls,
        subject: str,
        groups: set[str] | frozenset[str],
        roles: set[str] | frozenset[str] = frozenset(),
    ) -> Caller:
        return cls("person", subject, frozenset(groups) | frozenset(roles), frozenset(roles))

    @classmethod
    def service(cls, name: str) -> Caller:
        return cls("service", name)

    @classmethod
    def delegated(cls, service: str, person: str) -> Caller:
        return cls("delegated", service, on_behalf=person)

    def as_person(self) -> Person:
        if self.kind != "person":
            raise RegistryError("CONNECTIONS-FORBIDDEN")
        return Person(self.name, self.groups, self.roles)

    def as_service(self) -> str:
        if self.kind not in ("service", "delegated"):
            raise RegistryError("CONNECTIONS-FORBIDDEN")
        return self.name


Verify = Callable[[str], Awaitable[Caller | None] | Caller | None]
Handler = Callable[[Request, Caller], Awaitable[Response]]


def _target(t: Target) -> dict[str, Any]:
    out = asdict(t)
    out["groups"] = list(t.groups)
    return out


def _account(a: Account, target: Target | None) -> dict[str, Any]:
    return {
        "id": a.id,
        "label": a.label,
        "username": a.username,
        "path": a.path,
        "owner": a.owner,
        "services": list(a.services),
        "target": None
        if target is None
        else {
            "id": target.id,
            "protocol": target.protocol,
            "host": target.host,
            "port": target.port,
            "tls": target.tls,
            "max_class": target.max_class,
            "state": target.state,
        },
    }


def _error(code: str) -> JSONResponse:
    return JSONResponse({"code": code}, STATUS.get(code, 400))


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
        out = ["# TYPE connections_requests_total counter"]
        for (route, code), n in sorted(self.counts.items()):
            out.append(f'connections_requests_total{{route="{route}",code="{code}"}} {n}')
        out.append("# TYPE connections_request_seconds histogram")
        for route, buckets in sorted(self.latency.items()):
            for bound, n in zip((*BUCKETS, "+Inf"), buckets, strict=True):
                out.append(
                    f'connections_request_seconds_bucket{{route="{route}",le="{bound}"}} {n}'
                )
            out.append(f'connections_request_seconds_sum{{route="{route}"}} {self.sums[route]:.6f}')
            out.append(f'connections_request_seconds_count{{route="{route}"}} {buckets[-1]}')
        out.append("# TYPE connections_services_held gauge")
        out.append(f"connections_services_held {held}")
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


async def _json(request: Request) -> dict[str, Any]:
    declared = request.headers.get("Content-Length", "")
    if declared.isdigit() and int(declared) > BODY_MAX:
        raise RegistryError("CONNECTIONS-TOO-LARGE")
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > BODY_MAX:
            raise RegistryError("CONNECTIONS-TOO-LARGE")
    try:
        body = json.loads(raw)
    except ValueError:
        raise RegistryError("CONNECTIONS-INVALID", "body is not JSON") from None
    if not isinstance(body, dict):
        raise RegistryError("CONNECTIONS-INVALID", "body must be an object")
    return body


def _secret(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or not 0 < len(value) <= SECRET_FIELDS_MAX:
        raise RegistryError("CONNECTIONS-INVALID", "secret")
    out = {str(k): str(v) for k, v in value.items()}
    if any(len(k) > SECRET_KEY_MAX or len(v) > SECRET_VALUE_MAX for k, v in out.items()):
        raise RegistryError("CONNECTIONS-INVALID", "secret too large")
    return out


def create_app(  # noqa: C901, PLR0915
    registry: Registry, verify: Verify, *, use_rate: tuple[int, float] = USE_RATE
) -> FastAPI:
    bucket = Bucket(*use_rate)

    def limited(caller: Caller) -> str:
        """The service calling a use endpoint, within its rate."""
        service = caller.as_service()
        if not bucket.take(service):
            raise RegistryError("CONNECTIONS-RATE")
        return service

    def for_person(caller: Caller, body: dict[str, Any]) -> str:
        """With the person's token the person comes from the token, never the body."""
        named = body.get("person")
        if caller.kind == "delegated":
            if named not in (None, "", caller.on_behalf):
                raise RegistryError("CONNECTIONS-FORBIDDEN")
            return caller.on_behalf
        if not isinstance(named, str) or not named:
            raise RegistryError("CONNECTIONS-INVALID", "person")
        return named

    metrics = Metrics()
    app = FastAPI(title="papaia-connections", openapi_url=None, docs_url=None, redoc_url=None)

    def route(method: str, path: str, status: int = 200) -> Callable[[Handler], Handler]:
        def wrap(fn: Handler) -> Handler:
            async def endpoint(request: Request) -> Response:
                started = time.monotonic()
                response = await handle(request)
                metrics.observe(path, response.status_code, time.monotonic() - started)
                return response

            async def handle(request: Request) -> Response:
                auth = request.headers.get("Authorization", "")
                caller = None
                if auth.startswith("Bearer "):
                    found = verify(auth.removeprefix("Bearer "))
                    caller = await found if inspect.isawaitable(found) else found
                if caller is None:
                    return _error("CONNECTIONS-UNAUTHENTICATED")
                try:
                    if caller.kind == "person":
                        await registry.seen(caller.as_person())
                    return await fn(request, caller)
                except RegistryError as exc:
                    return _error(exc.code)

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
        return Response(metrics.render(held), media_type="text/plain; version=0.0.4")

    app.add_api_route("/metrics", scrape, methods=["GET"])

    async def described(accounts: list[Account]) -> list[dict[str, Any]]:
        return [_account(a, await registry.store.target(a.target_id)) for a in accounts]

    @route("GET", "/api/v1/services")
    async def services(request: Request, caller: Caller) -> Response:
        return JSONResponse({"services": list(registry.services)})

    @route("GET", "/api/v1/me/uses")
    async def uses(request: Request, caller: Caller) -> Response:
        return JSONResponse({"uses": await registry.uses_of(caller.as_person())})

    @route("GET", "/api/v1/me/mandates")
    async def mandates(request: Request, caller: Caller) -> Response:
        return JSONResponse({"mandates": await registry.mandates_of(caller.as_person())})

    @route("DELETE", "/api/v1/me/mandates/{account}/{service}", 204)
    async def end_mandate(request: Request, caller: Caller) -> Response:
        p = request.path_params
        await registry.end_mandate(caller.as_person(), p["account"], p["service"])
        return Response(status_code=204)

    @route("GET", "/api/v1/services/held")
    async def held(request: Request, caller: Caller) -> Response:
        if not caller.as_person().admin:
            raise RegistryError("CONNECTIONS-FORBIDDEN")
        return JSONResponse({"held": sorted(await registry.store.holds())})

    @route("POST", "/api/v1/services/{service}/release", 204)
    async def release(request: Request, caller: Caller) -> Response:
        await registry.release_service(caller.as_person(), request.path_params["service"])
        return Response(status_code=204)

    @route("GET", "/api/v1/targets")
    async def targets(request: Request, caller: Caller) -> Response:
        found = await registry.targets_for(caller.as_person())
        return JSONResponse({"targets": [_target(t) for t in found]})

    @route("POST", "/api/v1/targets", 201)
    async def propose(request: Request, caller: Caller) -> Response:
        t = await registry.propose_target(caller.as_person(), await _json(request))
        return JSONResponse(_target(t), 201)

    @route("POST", "/api/v1/targets/{target_id}/approve")
    async def approve(request: Request, caller: Caller) -> Response:
        t = await registry.approve_target(caller.as_person(), request.path_params["target_id"])
        return JSONResponse(_target(t))

    @route("POST", "/api/v1/targets/{target_id}/withdraw")
    async def withdraw(request: Request, caller: Caller) -> Response:
        t = await registry.withdraw_target(caller.as_person(), request.path_params["target_id"])
        return JSONResponse(_target(t))

    @route("GET", "/api/v1/me/accounts")
    async def mine(request: Request, caller: Caller) -> Response:
        accounts = await registry.accounts_of(caller.as_person())
        return JSONResponse({"accounts": await described(accounts)})

    @route("POST", "/api/v1/me/accounts", 201)
    async def add(request: Request, caller: Caller) -> Response:
        person = caller.as_person()
        body = await _json(request)
        secret = _secret(body.get("secret"))
        services = body.get("services")
        if services is not None and not isinstance(services, list):
            raise RegistryError("CONNECTIONS-INVALID", "services")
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

    @route("PATCH", "/api/v1/me/accounts/{account_id}")
    async def change(request: Request, caller: Caller) -> Response:
        body = await _json(request)
        services = body.get("services")
        if not isinstance(services, list):
            raise RegistryError("CONNECTIONS-INVALID", "services")
        account = await registry.set_services(
            caller.as_person(), request.path_params["account_id"], [str(s) for s in services]
        )
        [out] = await described([account])
        return JSONResponse(out)

    @route("DELETE", "/api/v1/me/accounts/{account_id}", 204)
    async def delete(request: Request, caller: Caller) -> Response:
        await registry.delete_account(caller.as_person(), request.path_params["account_id"])
        return Response(status_code=204)

    @route("POST", "/api/v1/use/accounts")
    async def usable(request: Request, caller: Caller) -> Response:
        service = limited(caller)
        body = await _json(request)
        person, protocol = for_person(caller, body), body.get("protocol")
        if protocol is not None and not isinstance(protocol, str):
            raise RegistryError("CONNECTIONS-INVALID", "protocol")
        accounts = await registry.usable(
            service, person, protocol=protocol, by_person=caller.kind == "delegated"
        )
        return JSONResponse({"accounts": await described(accounts)})

    @route("POST", "/api/v1/use")
    async def use(request: Request, caller: Caller) -> Response:
        service = limited(caller)
        body = await _json(request)
        handed = await registry.use(
            service,
            for_person(caller, body),
            str(body.get("account", "")),
            str(body.get("public_key", "")),
            str(body.get("client_nonce", "")),
            by_person=caller.kind == "delegated",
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

    return app
