"""REST interface: persons with their sign-in, services with their service account."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import httpx
import pytest
from api_client import fresh_nonce
from catalogs import four_eyes as rule
from memory_store import MemoryStore, ephemeral_signer

from papaia_connect.api import Caller, create_app
from papaia_connect.crypto import MasterKeys
from papaia_connect.registry import Registry
from papaia_connect.sealing import open_sealed, recipient_key

CALLERS = {
    "t-dora": Caller.person("dora", {"staff"}, {"connect-admin"}, client="connect-web"),
    "t-erik": Caller.person("erik", {"staff"}, {"connect-admin"}, client="connect-web"),
    "t-anna": Caller.person("anna", {"staff"}, client="connect-web"),
    "t-ben": Caller.person("ben", {"staff"}, client="connect-web"),
    # services by their registered service account; the assistant only through its gate
    "t-flow": Caller.service("flow", client="flow-control", subject="f3a1c0de"),
    "t-gate-anna": Caller.delegated("assist", "anna", client="assist-gate"),
}


class Client:
    def __init__(
        self,
        tmp_path: Path,
        *,
        four_eyes: bool = False,
        use_rate: tuple[int, float] = (100, 50.0),
    ) -> None:
        reg = Registry(
            MemoryStore(),
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=ephemeral_signer(),
            services=["assist", "flow"],
            four_eyes=rule(tmp_path, "on" if four_eyes else "off"),
        )
        self.registry = reg
        self.app = create_app(reg, CALLERS.get, use_rate=use_rate)

    def call(self, method: str, url: str, who: str | None, **kw: Any) -> httpx.Response:
        headers = {"Authorization": f"Bearer t-{who}"} if who else {}
        headers |= kw.pop("headers", {})

        async def go() -> httpx.Response:
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://r") as c:
                return await c.request(method, url, headers=headers, **kw)

        return asyncio.run(go())


IMAP = {
    "protocol": "imap",
    "host": "mail.example.test",
    "port": 993,
    "max_class": "personal",
    "groups": ["staff"],
}


def setup(c: Client) -> str:
    r = c.call("POST", "/api/v1/targets", "dora", json=IMAP)
    assert r.status_code == 201 and r.json()["state"] == "approved"
    return str(r.json()["id"])


def test_everything_needs_a_sign_in(tmp_path: Path) -> None:
    c = Client(tmp_path)
    for method, url in [
        ("GET", "/api/v1/targets"),
        ("GET", "/api/v1/me/accounts"),
        ("POST", "/api/v1/use"),
        ("POST", "/api/v1/use/accounts"),
    ]:
        r = c.call(method, url, None)
        assert r.status_code == 401 and r.json()["code"] == "CONNECT-UNAUTHENTICATED"


def test_a_person_adds_an_account_and_sees_it_without_the_password(tmp_path: Path) -> None:
    c = Client(tmp_path)
    t = setup(c)
    r = c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        json={"target": t, "label": "Post", "username": "anna", "secret": {"password": "pw-1"}},
    )
    assert r.status_code == 201
    listed = c.call("GET", "/api/v1/me/accounts", "anna").json()
    assert [a["label"] for a in listed["accounts"]] == ["Post"]
    assert listed["accounts"][0]["services"] == ["assist", "flow"]
    assert "pw-1" not in c.call("GET", "/api/v1/me/accounts", "anna").text
    assert c.call("GET", "/api/v1/me/accounts", "ben").json()["accounts"] == []


def test_a_service_uses_the_account_for_its_person(tmp_path: Path) -> None:
    c = Client(tmp_path)
    t = setup(c)
    acc = c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        json={"target": t, "label": "Post", "username": "anna", "secret": {"password": "pw-1"}},
    ).json()["id"]
    usable = c.call(
        "POST", "/api/v1/use/accounts", "flow", json={"person": "anna", "protocol": "imap"}
    ).json()
    assert [a["id"] for a in usable["accounts"]] == [acc]
    assert usable["accounts"][0]["target"]["host"] == "mail.example.test"
    private, public = recipient_key()
    r = c.call(
        "POST",
        "/api/v1/use",
        "flow",
        json={"person": "anna", "account": acc, "public_key": public, "client_nonce": "n-1"},
    )
    assert r.status_code == 200 and "pw-1" not in r.text
    body = r.json()
    claims = open_sealed(
        body["sealed"],
        private,
        reference=body["reference"],
        service="flow",
        account=acc,
        person="anna",
        client_nonce="n-1",
    )
    assert claims["values"]["password"] == "pw-1"
    assert claims["target"]["host"] == "mail.example.test"


def test_a_person_token_cannot_fetch_credentials(tmp_path: Path) -> None:
    c = Client(tmp_path)
    t = setup(c)
    acc = c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        json={"target": t, "label": "Post", "username": "anna", "secret": {"password": "pw-1"}},
    ).json()["id"]
    _, public = recipient_key()
    r = c.call(
        "POST",
        "/api/v1/use",
        "anna",
        json={"person": "anna", "account": acc, "public_key": public, "client_nonce": "n"},
    )
    assert r.status_code == 403


def test_a_service_token_cannot_manage_accounts(tmp_path: Path) -> None:
    c = Client(tmp_path)
    assert c.call("GET", "/api/v1/me/accounts", "flow").status_code == 403
    assert c.call("POST", "/api/v1/targets", "flow", json=IMAP).status_code == 403


def test_the_person_limits_the_services(tmp_path: Path) -> None:
    c = Client(tmp_path)
    t = setup(c)
    acc = c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        json={"target": t, "label": "Post", "username": "anna", "secret": {"password": "pw-1"}},
    ).json()["id"]
    r = c.call("PATCH", f"/api/v1/me/accounts/{acc}", "anna", json={"services": ["assist"]})
    assert r.status_code == 200
    _, public = recipient_key()
    r = c.call(
        "POST",
        "/api/v1/use",
        "flow",
        json={"person": "anna", "account": acc, "public_key": public, "client_nonce": "n"},
    )
    assert r.status_code == 403 and r.json()["code"] == "CONNECT-NOT-ALLOWED"


def test_four_eyes_over_the_interface_when_switched_on(tmp_path: Path) -> None:
    c = Client(tmp_path, four_eyes=True)
    t = c.call("POST", "/api/v1/targets", "dora", json=IMAP).json()["id"]
    r = c.call("POST", f"/api/v1/targets/{t}/approve", "dora")
    assert r.status_code == 403 and r.json()["code"] == "CONNECT-FOUR-EYES"
    r = c.call("POST", f"/api/v1/targets/{t}/approve", "erik")
    assert r.status_code == 200 and r.json()["state"] == "approved"


def test_the_person_deletes_an_account(tmp_path: Path) -> None:
    c = Client(tmp_path)
    t = setup(c)
    acc = c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        json={"target": t, "label": "Post", "username": "anna", "secret": {"password": "pw-1"}},
    ).json()["id"]
    assert c.call("DELETE", f"/api/v1/me/accounts/{acc}", "ben").status_code == 404
    assert c.call("DELETE", f"/api/v1/me/accounts/{acc}", "anna").status_code == 204
    assert c.call("GET", "/api/v1/me/accounts", "anna").json()["accounts"] == []


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"target": "x"},
        {"target": "x", "label": "", "username": "a", "secret": {"password": "p"}},
    ],
)
def test_malformed_requests_are_refused(tmp_path: Path, body: dict[str, Any]) -> None:
    c = Client(tmp_path)
    r = c.call("POST", "/api/v1/me/accounts", "anna", json=body)
    assert r.status_code in (404, 422)


def test_the_installed_services_are_listed(tmp_path: Path) -> None:
    c = Client(tmp_path)
    assert c.call("GET", "/api/v1/services", "anna").json() == {"services": ["assist", "flow"]}


def test_health_answers_without_sign_in(tmp_path: Path) -> None:
    c = Client(tmp_path)
    r = c.call("GET", "/healthz", None)
    assert r.status_code == 200 and r.json() == {"status": "ok"}


def test_the_path_of_an_account_is_listed(tmp_path: Path) -> None:
    c = Client(tmp_path)
    t = setup(c)
    c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        json={
            "target": t,
            "label": "K",
            "username": "anna",
            "path": "/cal/anna/",
            "secret": {"password": "pw-1"},
        },
    )
    [acc] = c.call("POST", "/api/v1/use/accounts", "flow", json={"person": "anna"}).json()[
        "accounts"
    ]
    assert acc["path"] == "/cal/anna/"


def test_readiness_checks_the_store(tmp_path: Path) -> None:
    c = Client(tmp_path)
    r = c.call("GET", "/readyz", None)
    assert r.status_code == 200 and r.json() == {"status": "ready"}


def test_readiness_fails_when_the_store_does_not_answer(tmp_path: Path) -> None:
    c = Client(tmp_path)

    async def down() -> None:
        raise OSError("database down")

    c.registry.store.ping = down  # type: ignore[method-assign]
    r = c.call("GET", "/readyz", None)
    assert r.status_code == 503 and r.json() == {"status": "not ready"}
    assert c.call("GET", "/healthz", None).status_code == 200  # liveness stays up


def test_an_oversized_request_is_refused(tmp_path: Path) -> None:
    c = Client(tmp_path)
    r = c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        content=b"{" + b" " * 20000 + b"}",
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 422 and r.json()["code"] == "CONNECT-TOO-LARGE"


def test_an_oversized_secret_is_refused(tmp_path: Path) -> None:
    c = Client(tmp_path)
    t = setup(c)
    r = c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        json={"target": t, "label": "P", "username": "a", "secret": {"password": "x" * 5000}},
    )
    assert r.status_code == 422


def test_a_service_is_slowed_down_beyond_its_rate(tmp_path: Path) -> None:
    c = Client(tmp_path, use_rate=(2, 0.0001))  # two calls, then next to no refill
    t = setup(c)
    acc = c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        json={"target": t, "label": "P", "username": "a", "secret": {"password": "p"}},
    ).json()["id"]
    _, public = recipient_key()

    def body() -> dict[str, str]:
        return {
            "person": "anna",
            "account": acc,
            "public_key": public,
            "client_nonce": fresh_nonce(),
        }

    codes = [c.call("POST", "/api/v1/use", "flow", json=body()).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
    assert c.call("POST", "/api/v1/use", "gate-anna", json=body()).status_code != 429  # per service


def test_a_person_lists_the_uses_of_their_accounts(tmp_path: Path) -> None:
    c = Client(tmp_path)
    t = setup(c)
    acc = c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        json={"target": t, "label": "P", "username": "a", "secret": {"password": "p"}},
    ).json()["id"]
    _, public = recipient_key()
    body = {"person": "anna", "account": acc, "public_key": public, "client_nonce": "n"}
    assert c.call("POST", "/api/v1/use", "flow", json=body).status_code == 200
    uses = c.call("GET", "/api/v1/me/uses", "anna").json()["uses"]
    assert [(u["service"], u["account"]) for u in uses] == [("flow", acc)]
    assert c.call("GET", "/api/v1/me/uses", "ben").json()["uses"] == []
    assert c.call("GET", "/api/v1/me/uses", "flow").status_code == 403


def test_only_an_administrator_releases_a_held_service(tmp_path: Path) -> None:
    c = Client(tmp_path)
    c.registry.persons_per_hour = 1
    t = setup(c)
    _, public = recipient_key()
    for who in ("anna", "ben"):
        acc = c.call(
            "POST",
            "/api/v1/me/accounts",
            who,
            json={"target": t, "label": "P", "username": who, "secret": {"password": "p"}},
        ).json()["id"]
        body = {
            "person": who,
            "account": acc,
            "public_key": public,
            "client_nonce": fresh_nonce(),
        }
        last = c.call("POST", "/api/v1/use", "flow", json=body)
    assert last.status_code == 429 and last.json()["code"] == "CONNECT-SERVICE-HELD"
    assert c.call("GET", "/api/v1/services/held", "dora").json()["held"] == ["flow"]
    assert c.call("POST", "/api/v1/services/flow/release", "anna").status_code == 403
    assert c.call("POST", "/api/v1/services/flow/release", "dora").status_code == 204
    assert c.call("GET", "/api/v1/services/held", "dora").json()["held"] == []


def test_metrics_count_requests_by_route_and_code_without_personal_data(tmp_path: Path) -> None:
    c = Client(tmp_path)
    setup(c)
    c.call("GET", "/api/v1/me/accounts", "anna")
    c.call("GET", "/api/v1/me/accounts", None)
    text = c.call("GET", "/metrics", None).text
    assert 'connect_requests_total{route="/api/v1/me/accounts",code="200"} 1' in text
    assert 'connect_requests_total{route="/api/v1/me/accounts",code="401"} 1' in text
    assert "connect_request_seconds_bucket" in text
    assert "connect_services_held 0" in text
    assert "anna" not in text and "dora" not in text


def test_with_the_persons_token_the_person_comes_from_the_token(tmp_path: Path) -> None:
    c = Client(tmp_path)
    t = setup(c)
    acc = c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        json={"target": t, "label": "P", "username": "a", "secret": {"password": "p"}},
    ).json()["id"]
    _, public = recipient_key()
    body = {"account": acc, "public_key": public}
    assert (
        c.call(
            "POST", "/api/v1/use", "gate-anna", json={**body, "client_nonce": fresh_nonce()}
        ).status_code
        == 200
    )
    same = {**body, "person": "anna", "client_nonce": fresh_nonce()}
    assert c.call("POST", "/api/v1/use", "gate-anna", json=same).status_code == 200
    other = {**body, "person": "ben", "client_nonce": fresh_nonce()}
    r = c.call("POST", "/api/v1/use", "gate-anna", json=other)
    assert r.status_code == 403 and r.json()["code"] == "CONNECT-FORBIDDEN"
    listed = c.call("POST", "/api/v1/use/accounts", "gate-anna", json={})
    assert [a["id"] for a in listed.json()["accounts"]] == [acc]
    # a person token is no administrator and no person session of its own
    assert c.call("GET", "/api/v1/me/accounts", "gate-anna").status_code == 403


def test_a_person_lists_and_ends_mandates(tmp_path: Path) -> None:
    c = Client(tmp_path)
    t = setup(c)
    acc = c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        json={"target": t, "label": "P", "username": "a", "secret": {"password": "p"}},
    ).json()["id"]
    mandates = c.call("GET", "/api/v1/me/mandates", "anna").json()["mandates"]
    assert {(m["account"], m["service"]) for m in mandates} >= {(acc, "assist")}
    r = c.call("DELETE", f"/api/v1/me/mandates/{acc}/assist", "anna")
    assert r.status_code == 204
    r = c.call("DELETE", f"/api/v1/me/mandates/{acc}/assist", "ben")
    assert r.status_code == 404


def test_an_ended_mandate_stays_ended_after_the_persons_next_request(tmp_path: Path) -> None:
    c = Client(tmp_path)
    c.registry.mandate_days = 30
    t = setup(c)
    acc = c.call(
        "POST",
        "/api/v1/me/accounts",
        "anna",
        json={"target": t, "label": "P", "username": "a", "secret": {"password": "p"}},
    ).json()["id"]
    assert c.call("DELETE", f"/api/v1/me/mandates/{acc}/flow", "anna").status_code == 204
    assert c.call("GET", "/api/v1/me/accounts", "anna").status_code == 200  # renews the rest
    _, public = recipient_key()

    def body() -> dict[str, str]:
        return {
            "account": acc,
            "person": "anna",
            "public_key": public,
            "client_nonce": fresh_nonce(),
        }

    r = c.call("POST", "/api/v1/use", "flow", json=body())
    assert r.status_code == 403 and r.json()["code"] == "CONNECT-CONSENT-MISSING"
    # a use with the person's token (the assistant's gate) does not bring it back
    assert c.call("POST", "/api/v1/use", "gate-anna", json=body()).status_code == 200
    assert c.call("POST", "/api/v1/use", "flow", json=body()).status_code == 403
