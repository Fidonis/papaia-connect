"""The add-on's own service account may hold its service; a release stays with a person.

The wiring is the one of an installation: the list of permitted callers is read with the
installation register of the add-on, the token check takes the audience of a service account
that may hold exactly, and the route decides from the caller kind, not from a name.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from m365_world import OTHER, SVC, World, installed_names
from test_m365_ceilings_and_outages import OneKey, _token

from papaia_connect.api import Caller, create_app, hold_accounts
from papaia_connect.auth import TokenVerifier
from papaia_connect.main import checked_hold_callers

SERVICE = "m365-connect"
ISSUER = "https://sso.example.test/realms/p"
LISTED = {"CONNECT_HOLD_CALLERS": f"admin, service:{SVC}={SERVICE}"}


class Wired:
    """The registry of a world behind the real token check, with persons by a fixed token."""

    def __init__(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, env: dict[str, str]
    ) -> None:
        self.world = World(tmp_path, monkeypatch)
        accounts = installed_names()
        permitted = checked_hold_callers(env, {SVC: SERVICE, OTHER: "flow"}, {}, accounts)
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        verify = TokenVerifier(
            ISSUER,
            audience="papaia-connect",
            keys=OneKey(self.private),
            person_clients=set(),
            service_clients={SVC: SERVICE, OTHER: "flow"},
            known_accounts=accounts,
            exact_audience_clients=hold_accounts(permitted),
        )
        persons = {
            "t-admin": Caller.person("dora", {"staff"}, {"connect-admin"}, client="connect-web"),
            "t-plain": Caller.person("anna", {"staff"}, client="connect-web"),
            "t-gate-admin": Caller.delegated("assist", "dora", client="assist-gate"),
        }

        async def check(bearer: str) -> Any:
            return persons.get(bearer) or await verify(bearer)

        self.app = create_app(self.world.registry, check, hold_callers=permitted)

    def post(self, path: str, bearer: str) -> int:
        async def go() -> int:
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://r") as c:
                r = await c.post(path, headers={"Authorization": f"Bearer {bearer}"})
                return r.status_code

        return asyncio.run(go())

    def token(self, client: str, aud: Any = "papaia-connect") -> str:
        return jwt.encode(
            {"iss": ISSUER, "sub": "s", "aud": aud, "azp": client, "exp": 4_000_000_000},
            self.private,
            algorithm="RS256",
            headers={"kid": "k"},
        )


def test_the_service_account_of_the_add_on_holds_its_service_and_a_person_releases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = Wired(tmp_path, monkeypatch, LISTED)
    hold, release = f"/api/v1/services/{SERVICE}/hold", f"/api/v1/services/{SERVICE}/release"
    token = _token(w.private, SVC, "papaia-connect")
    assert w.post(hold, token) == 204
    assert asyncio.run(w.world.store.holds()) == {SERVICE}
    [entry] = w.world.journal("service.held")
    assert entry.actor == SVC
    assert w.post(release, token) == 403  # the account that held cannot lift the hold
    assert asyncio.run(w.world.store.holds()) == {SERVICE}
    assert w.post(release, "t-plain") == 403  # a person without the role neither
    assert w.post(release, "t-gate-admin") == 403  # nor a service acting for an administrator
    assert w.post(release, "t-admin") == 204
    assert asyncio.run(w.world.store.holds()) == set()


def test_no_other_caller_holds_the_service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    w = Wired(tmp_path, monkeypatch, LISTED)
    hold = f"/api/v1/services/{SERVICE}/hold"
    assert w.post(hold, "t-plain") == 403
    assert w.post(hold, "t-gate-admin") == 403  # no new kind of caller
    assert w.post(hold, w.token(OTHER)) == 403  # a registered account of another service
    # the token of the add-on's account with a second audience is not taken at all
    assert w.post(hold, w.token(SVC, ["papaia-connect", "elsewhere"])) == 401
    assert asyncio.run(w.world.store.holds()) == set()


def test_without_an_entry_the_service_account_holds_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = Wired(tmp_path, monkeypatch, {})
    hold = f"/api/v1/services/{SERVICE}/hold"
    assert w.post(hold, w.token(SVC)) == 403
    assert w.post(hold, "t-admin") == 204
