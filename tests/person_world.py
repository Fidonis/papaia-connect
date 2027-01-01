"""A registry with the connections of persons switched on, a replica of the sign-in service,
a stand-in for the platform's identity provider and a browser that follows the flow."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from m365_world import World
from signin_replica import AUTHORITY, Replica

from papaia_connect.crypto import open_values
from papaia_connect.model import RegistryError
from papaia_connect.person_config import PersonsConfig
from papaia_connect.person_connections import COOKIE, PersonConnections, challenge_of, digest
from papaia_connect.platform_session import SessionError
from papaia_connect.redeemer import DirectRedeemer

TENANT = "00000000-0000-4000-8000-000000000001"
PERSON_CLIENT = "99999999-2222-4333-8444-555555555555"
OID_ANNA = "aaaaaaaa-1111-4222-8333-444444444444"
OID_BERT = "bbbbbbbb-1111-4222-8333-444444444444"
PUBLIC = "https://connect.test"


class FakePlatform:
    """The platform's identity provider: a browser with a session gets a code for its `sub`."""

    def __init__(self) -> None:
        self.codes: dict[str, tuple[str, str, str, str]] = {}
        self.count = 0
        self.checked = 0  # how often a code was redeemed

    def authorize_url(self, *, state: str, nonce: str, challenge: str, redirect_uri: str) -> str:
        return (
            f"https://id.test/auth?state={state}&nonce={nonce}&challenge={challenge}"
            f"&redirect_uri={redirect_uri}&prompt=none"
        )

    def issue(self, sub: str, url: str) -> str:
        q = parse_qs(urlsplit(url).query)
        self.count += 1
        code = f"kc-{self.count}"
        self.codes[code] = (sub, q["nonce"][0], q["challenge"][0], q["redirect_uri"][0])
        return code

    async def subject(
        self, *, code: str, verifier: str, redirect_uri: str, nonce_digest: str, digest: Any
    ) -> str:
        self.checked += 1
        sub, nonce, challenge, redirect = self.codes.pop(code, ("", "", "", ""))
        if (
            not sub
            or challenge_of(verifier) != challenge
            or redirect != redirect_uri
            or digest(nonce) != nonce_digest
        ):
            raise SessionError
        return sub


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


class PersonWorld(World):
    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        *,
        on: bool = True,
        revoke_old: bool = False,
        expected: Any = None,
        halt: Any = None,
        **config: Any,
    ) -> None:
        self.clock = Clock()
        super().__init__(tmp_path, monkeypatch, wall=self.clock, halt=halt)
        self.replica = Replica(TENANT, PERSON_CLIENT, revoke_old=revoke_old)
        self.platform = FakePlatform()
        self.config = PersonsConfig(
            mode="direct" if on else "off",
            public_url=PUBLIC,
            return_path="/me",
            session_client="connect-m365-session",
            issuer="https://id.test/realms/papaia",
            **config,
        )
        http = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.replica.app))
        self.redeemer = DirectRedeemer(http, authority=AUTHORITY)
        self.registry.persons = PersonConnections(
            self.registry, self.config, self.redeemer, self.platform, expected_oid=expected
        )
        self.target_id = self.target()
        self.app_id = self.application(self.target_id, client=PERSON_CLIENT, kind="person")
        self.key(self.app_id)

    def raw(self, url: str, cookies: dict[str, str] | None = None) -> httpx.Response:
        """A navigation of a browser: no bearer token, only a cookie."""

        async def go() -> httpx.Response:
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url=PUBLIC) as c:
                headers = {}
                if cookies:
                    headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
                return await c.get(url, headers=headers)

        return asyncio.run(go())

    def start(self, who: str = "anna", classes: list[str] | None = None) -> httpx.Response:
        body: dict[str, Any] = {"application": self.app_id, "classes": classes or ["mail.read"]}
        return self.call("POST", "/api/v1/me/m365/connections", who, json=body)

    def grants(self) -> list[Any]:
        return asyncio.run(self.store.grants())

    def pending(self) -> int:
        return asyncio.run(self.store.pending_count())

    def connect_anna(self, who: str = "anna", oid: str = OID_ANNA) -> str:
        """A connection of `who` that is active (the link names the account); its account id."""
        assert Browser(self, who, oid).connect(who) == "connected"
        return str(next(g.account_id for g in self.grants() if g.person == who))

    def token(self, who: str, account: str, classes: tuple[str, ...] = ()) -> Any:
        """An access token, or the code of the refusal."""

        async def go() -> Any:
            assert self.registry.persons is not None
            try:
                return await self.registry.persons.access_token(who, account, classes)
            except RegistryError as exc:
                return exc.code

        return asyncio.run(go())

    def refresh_token_of(self, account: str) -> str:
        env = asyncio.run(self.store.envelope(account))
        assert env is not None
        opened = asyncio.run(open_values(self.registry.keys, env, self.target_id))
        return str(opened["refresh_token"])


class Browser:
    """One person's browser: a platform session as `sub`, a Microsoft account as `oid`."""

    def __init__(self, world: PersonWorld, sub: str | None, oid: str) -> None:
        self.w, self.sub, self.oid = world, sub, oid
        self.cookies: dict[str, str] = {}
        self.cookie_headers: list[str] = []
        self.trail: list[str] = []

    def _take_cookie(self, r: httpx.Response) -> None:
        for header in r.headers.get_list("set-cookie"):
            self.cookie_headers.append(header)
            name, _, rest = header.partition("=")
            value = rest.split(";", 1)[0]
            if "Max-Age=0" in header or not value:
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value

    def get(self, url: str) -> httpx.Response:
        parts = urlsplit(url)
        r = self.w.raw(parts.path + (f"?{parts.query}" if parts.query else ""), self.cookies)
        self._take_cookie(r)
        self.trail.append(url)
        return r

    def step_start(self, start_url: str) -> str:
        r = self.get(start_url)
        assert r.status_code == 303, r.text
        return r.headers["location"]

    def step_platform(self, location: str) -> str:
        """The identity provider's answer to the silent request; the registry's session route."""
        q = parse_qs(urlsplit(location).query)
        redirect = q["redirect_uri"][0]
        if self.sub is None:
            return f"{redirect}?error=login_required&state={q['state'][0]}"
        code = self.w.platform.issue(self.sub, location)
        return f"{redirect}?code={code}&state={q['state'][0]}"

    def step_session(self, location: str) -> str:
        r = self.get(location)
        assert r.status_code == 303, r.text
        return r.headers["location"]

    def step_microsoft(self, location: str, **claims: Any) -> str:
        """The sign-in service after the person signed in: a code for the callback."""
        parts = urlsplit(location)
        q = {k: v[0] for k, v in parse_qs(parts.query).items()}
        assert parts.netloc == "login.microsoftonline.com", location
        assert parts.path == f"/{TENANT}/oauth2/v2.0/authorize"
        code = self.w.replica.authorize(
            oid=self.oid,
            nonce=q["nonce"],
            challenge=q["code_challenge"],
            redirect_uri=q["redirect_uri"],
            scope=q["scope"],
            **claims,
        )
        return f"{q['redirect_uri']}?code={code}&state={q['state']}"

    def word(self, location: str) -> str:
        parts = urlsplit(location)
        assert f"{parts.scheme}://{parts.netloc}{parts.path}" == f"{PUBLIC}/me", location
        return parse_qs(parts.query)["m365"][0]

    def connect(self, who: str = "anna", classes: list[str] | None = None, **claims: Any) -> str:
        """The whole flow; the result word."""
        started = self.w.start(who, classes)
        assert started.status_code == 200, started.text
        location = self.step_start(started.json()["start_url"])
        back = self.get(self.step_platform(location)).headers["location"]
        if urlsplit(back).netloc == "login.microsoftonline.com":
            back = self.get(self.step_microsoft(back, **claims)).headers["location"]
        return self.word(back)


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


__all__ = [
    "COOKIE",
    "OID_ANNA",
    "OID_BERT",
    "PERSON_CLIENT",
    "PUBLIC",
    "TENANT",
    "Browser",
    "PersonWorld",
    "digest",
    "sha",
]
