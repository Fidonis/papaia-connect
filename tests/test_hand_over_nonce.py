"""A client nonce is used once in the registry, and a recorded answer is no use to another call."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from person_world import PersonWorld
from test_use_without_viewing import MARK, as_service, registry, run

from papaia_connect.client import ConnectClient, ConnectError
from papaia_connect.sealing import recipient_key


def team_account(w: PersonWorld) -> str:
    app = w.application(w.target_id, client="10000000-0000-4000-8000-0000000000aa")
    w.key(app)
    return w.account(w.target_id, app)


def test_a_nonce_of_the_hand_over_to_a_service_is_used_once(tmp_path: Path) -> None:
    c, account = registry(tmp_path)

    def use(nonce: str) -> httpx.Response:
        _, public = recipient_key()
        body = {"person": "anna", "account": account, "public_key": public, "client_nonce": nonce}
        return c.call("POST", "/api/v1/use", "flow", json=body)

    assert use("nonce-a").status_code == 200
    again = use("nonce-a")
    assert again.status_code == 422 and again.json()["code"] == "CONNECT-INVALID"
    assert "sealed" not in again.text
    assert use("nonce-b").status_code == 200
    # Another service with the same nonce is the same nonce: the registry knows it once.
    _, public = recipient_key()
    body = {"account": account, "public_key": public, "client_nonce": "nonce-a"}
    assert c.call("POST", "/api/v1/use", "gate-anna", json=body).status_code == 422


def test_a_nonce_of_the_hand_over_of_an_own_account_is_used_once_and_signs_nothing_twice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch)
    team = team_account(w)
    first, _ = w.use_own(team, nonce="nonce-a")
    assert first.status_code == 200
    signed = len(w.assertions())
    again, _ = w.use_own(team, nonce="nonce-a")
    assert again.status_code == 422 and again.json()["code"] == "CONNECT-INVALID"
    assert len(w.assertions()) == signed  # the second call was refused before a key was used
    assert w.use_own(team, nonce="nonce-b")[0].status_code == 200


def test_a_recorded_answer_presented_to_a_client_again_is_of_no_use(tmp_path: Path) -> None:
    c, account = registry(tmp_path)
    flow, wire, http = as_service(c, "flow", "t-flow")

    async def go() -> None:
        async with flow.use("anna", account) as credentials:
            assert credentials.secret("password") == MARK
        recorded = json.loads("{" + wire.answers[-1].rsplit("} {", 1)[1])
        assert "sealed" in recorded
        replay_http = httpx.AsyncClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json=recorded)),
            base_url="http://r",
        )

        async def bearer() -> str:
            return "t-flow"

        replaying: Any = ConnectClient(replay_http, bearer, service="flow")
        # Whatever the registry's answer is, a client takes only what is sealed to its own key
        # of this call and names its own nonce: a recorded one opens for nobody.
        with pytest.raises(ConnectError) as refused:
            await replaying.credentials("anna", account)
        assert refused.value.code == "CONNECT-SEALING" and MARK not in str(refused.value)
        await http.aclose()
        await replay_http.aclose()

    run(go)
