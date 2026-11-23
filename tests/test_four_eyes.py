"""The four-eyes rule follows the platform setting `approvals.four_eyes` (E-18, OPS-18, Ä-52)."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

import httpx
import pytest
from catalogs import four_eyes, write_catalog
from memory_store import MemoryStore, ephemeral_signer
from papaia_kit.audit import validate_event

from papaia_connections.api import Caller, create_app
from papaia_connections.approvals import FOLLOW_EVERY_S, FourEyes, SettingsFollower
from papaia_connections.crypto import MasterKeys
from papaia_connections.model import Person, RegistryError
from papaia_connections.registry import Registry

ROOT = Path(__file__).resolve().parents[1]
CALLERS = {
    "t-dora": Caller.person("dora", {"staff"}, {"connections-admin"}, client="connections-web"),
    "t-erik": Caller.person("erik", {"staff"}, {"connections-admin"}, client="connections-web"),
    "t-gerd": Caller.person("gerd", {"staff"}, {"papaia-confirm"}, client="connections-web"),
    "t-anna": Caller.person("anna", {"staff"}, client="connections-web"),
}
IMAP = {
    "protocol": "imap",
    "host": "mail.example.test",
    "port": 993,
    "max_class": "personal",
    "groups": ["staff"],
}
DORA = Person("dora", frozenset({"staff"}), frozenset({"connections-admin"}))


class Client:
    def __init__(self, tmp_path: Path, rule: FourEyes, *, profile: str = "standard") -> None:
        self.store = MemoryStore()
        self.registry = Registry(
            self.store,
            MasterKeys.create(tmp_path / "k", kid="k1"),
            signer=ephemeral_signer(),
            services=["assist"],
            four_eyes=rule,
            profile=profile,
        )
        self.app = create_app(self.registry, CALLERS.get)

    def call(self, method: str, url: str, who: str, **kw: Any) -> httpx.Response:
        async def go() -> httpx.Response:
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://r") as c:
                return await c.request(
                    method, url, headers={"Authorization": f"Bearer t-{who}"}, **kw
                )

        return asyncio.run(go())

    def rows(self, operation: str) -> list[dict[str, Any]]:
        rows = [r for r in self.store.audit_rows if r.get("operation") == operation]
        for row in rows:
            validate_event(row, stage="submission")
        return rows


# --- catalog off ------------------------------------------------------------


def test_catalog_off_the_proposer_approves_and_the_row_carries_the_flag(tmp_path: Path) -> None:
    c = Client(tmp_path, four_eyes(tmp_path, "off"))
    r = c.call("POST", "/api/v1/targets", "dora", json=IMAP)
    assert r.status_code == 201, r.text
    assert (r.json()["state"], r.json()["approved_by"]) == ("approved", "dora")
    [row] = c.rows("propose_target")
    assert row["result"] == "allowed"
    assert row["detail"] == {"selbstfreigabe": True}


def test_the_default_of_the_setting_is_off(tmp_path: Path) -> None:
    # A catalog without an `approvals` block publishes the default.
    c = Client(tmp_path, four_eyes(tmp_path, None))
    r = c.call("POST", "/api/v1/targets", "dora", json=IMAP)
    assert r.json()["state"] == "approved"
    assert c.rows("propose_target")[0]["detail"] == {"selbstfreigabe": True}


def test_catalog_off_a_second_person_approves_without_the_flag(tmp_path: Path) -> None:
    reg = Registry(
        MemoryStore(),
        MasterKeys.create(tmp_path / "k", kid="k1"),
        signer=ephemeral_signer(),
        services=["assist"],
        four_eyes=four_eyes(tmp_path, "on"),
    )
    target = asyncio.run(reg.propose_target(DORA, IMAP))
    assert target.state == "proposed"
    # the operator switches four eyes off while the target waits
    write_catalog(tmp_path / "platform" / "services.json", "off")
    erik = Person("erik", frozenset({"staff"}), frozenset({"connections-admin"}))
    reg.approvals = FourEyes.from_env(
        {"CONNECTIONS_PLATFORM_CATALOG": str(tmp_path / "platform" / "services.json")}
    )
    assert asyncio.run(reg.approve_target(erik, target.id)).approved_by == "erik"


# --- catalog on -------------------------------------------------------------


def test_catalog_on_the_proposer_is_refused_and_a_second_person_approves(tmp_path: Path) -> None:
    c = Client(tmp_path, four_eyes(tmp_path, "on"))
    r = c.call("POST", "/api/v1/targets", "dora", json=IMAP)
    assert r.status_code == 201 and r.json()["state"] == "proposed"
    t = r.json()["id"]
    r = c.call("POST", f"/api/v1/targets/{t}/approve", "dora")
    assert r.status_code == 409 and r.json()["code"] == "CONNECTIONS-FOUR-EYES"
    r = c.call("POST", f"/api/v1/targets/{t}/approve", "erik")
    assert r.status_code == 200 and r.json()["approved_by"] == "erik"
    refused, approved = c.rows("approve_target")
    assert (refused["result"], refused["error_code"]) == ("denied", "CONNECTIONS-FOUR-EYES")
    assert "detail" not in refused and "detail" not in approved
    assert "detail" not in c.rows("propose_target")[0]


def test_catalog_on_the_confirmation_role_suffices_as_second_person(tmp_path: Path) -> None:
    c = Client(tmp_path, four_eyes(tmp_path, "on"))
    t = c.call("POST", "/api/v1/targets", "dora", json=IMAP).json()["id"]
    listed = c.call("GET", "/api/v1/targets", "gerd").json()["targets"]
    assert [x["id"] for x in listed] == [t]  # the target waiting for the second person
    r = c.call("POST", f"/api/v1/targets/{t}/approve", "gerd")
    assert r.status_code == 200 and r.json()["approved_by"] == "gerd"
    # a person without either role never approves
    t2 = c.call("POST", "/api/v1/targets", "dora", json=IMAP).json()["id"]
    r = c.call("POST", f"/api/v1/targets/{t2}/approve", "anna")
    assert r.status_code == 403


def test_catalog_off_the_confirmation_role_alone_is_no_approval_right(tmp_path: Path) -> None:
    rule = four_eyes(tmp_path, "on")
    c = Client(tmp_path, rule)
    t = c.call("POST", "/api/v1/targets", "dora", json=IMAP).json()["id"]
    write_catalog(tmp_path / "platform" / "services.json", "off")
    c.registry.approvals = FourEyes.from_env(
        {"CONNECTIONS_PLATFORM_CATALOG": str(tmp_path / "platform" / "services.json")}
    )
    assert c.call("GET", "/api/v1/targets", "gerd").json()["targets"] == []
    r = c.call("POST", f"/api/v1/targets/{t}/approve", "gerd")
    assert r.status_code == 403 and r.json()["code"] == "CONNECTIONS-FORBIDDEN"


def test_a_refused_row_never_carries_the_flag(tmp_path: Path) -> None:
    """A self-approval that fails later (here: the database refuses) is a denied row."""

    class Refusing(MemoryStore):
        async def put_target(self, target: Any) -> None:
            if target.state == "approved":
                raise RegistryError("CONNECTIONS-FOUR-EYES")
            await super().put_target(target)

    c = Client(tmp_path, four_eyes(tmp_path, "off"))
    c.store = c.registry.store = Refusing()
    r = c.call("POST", "/api/v1/targets", "dora", json=IMAP)
    assert r.status_code == 409
    [row] = c.rows("propose_target")
    assert row["result"] == "denied" and "detail" not in row


# --- profile kritis and a missing catalog -----------------------------------


def test_kritis_refuses_the_proposer_with_the_catalog_off(tmp_path: Path) -> None:
    c = Client(tmp_path, four_eyes(tmp_path, "off", profile="kritis"), profile="kritis")
    t = c.call("POST", "/api/v1/targets", "dora", json={**IMAP, "tls": True}).json()
    assert t["state"] == "proposed"
    r = c.call("POST", f"/api/v1/targets/{t['id']}/approve", "dora")
    assert r.status_code == 409 and r.json()["code"] == "CONNECTIONS-FOUR-EYES"
    # also when the rule object was built for another profile: the registry's profile counts
    reg = Registry(
        MemoryStore(),
        MasterKeys.create(tmp_path / "k2", kid="k1"),
        signer=ephemeral_signer(),
        services=["assist"],
        four_eyes=four_eyes(tmp_path, "off"),
        profile="kritis",
    )
    assert reg.four_eyes


def test_a_missing_or_invalid_catalog_means_four_eyes_on(tmp_path: Path) -> None:
    missing = {"CONNECTIONS_PLATFORM_CATALOG": str(tmp_path / "none" / "services.json")}
    assert FourEyes.from_env(missing).required()
    assert FourEyes.from_env({**missing, "CONNECTIONS_PROFILE": "kritis"}).required()
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps({"format": "papaia.platform-services/1"}))
    assert FourEyes.from_env({"CONNECTIONS_PLATFORM_CATALOG": str(broken)}).required()
    # an `off` with the old field next to it is no valid catalog either
    path = write_catalog(tmp_path / "old" / "services.json", "off")
    data = json.loads(path.read_text())
    data["approvals"]["single_admin_exception"] = True
    path.write_text(json.dumps(data))
    assert FourEyes.from_env({"CONNECTIONS_PLATFORM_CATALOG": str(path)}).required()
    # and a registry built without a rule needs four eyes
    reg = Registry(
        MemoryStore(),
        MasterKeys.create(tmp_path / "k", kid="k1"),
        signer=ephemeral_signer(),
        services=["a"],
    )
    assert reg.four_eyes


def test_an_unknown_profile_is_refused(tmp_path: Path) -> None:
    with pytest.raises(RegistryError):
        FourEyes(lambda: None, profile="klein")


def test_the_catalog_path_comes_from_the_environment(tmp_path: Path) -> None:
    path = write_catalog(tmp_path / "p" / "services.json", "off")
    assert not FourEyes.from_env({"CONNECTIONS_PLATFORM_CATALOG": str(path)}).required()
    assert FourEyes.from_env({}).path == Path("/etc/papaia/platform/services.json")


def test_no_setting_of_its_own() -> None:
    """A3: the only setting is `approvals.four_eyes` in the platform catalog."""
    for name in (".env.example", "README.md"):
        assert "CONNECTIONS_FOUR_EYES" not in (ROOT / name).read_text()
    for source in (ROOT / "src" / "papaia_connections").rglob("*.py"):
        assert "CONNECTIONS_FOUR_EYES" not in source.read_text(), source


# --- the database setting follows the catalog --------------------------------


class Database:
    """`settings.four_eyes` as the service sets it (`DbStore.set_four_eyes`)."""

    def __init__(self, value: bool = False, fail: int = 0) -> None:
        self.value, self.fail, self.writes = value, fail, 0

    async def apply(self, four_eyes: bool) -> bool:
        if self.fail:
            self.fail -= 1
            raise OSError("connection refused")
        self.writes += 1
        changed, self.value = self.value != four_eyes, four_eyes
        return changed

    def on(self) -> bool:
        return self.value


def test_a_change_from_off_to_on_reaches_the_database_within_60_s(tmp_path: Path) -> None:
    now = [1000.0]
    rule = four_eyes(tmp_path, "off", clock=lambda: now[0])
    db, store = Database(), MemoryStore()
    follower = SettingsFollower(rule, db.apply, store)
    assert asyncio.run(follower.tick()) is False  # at the start: off stays off
    assert not db.value and not store.audit_rows
    write_catalog(tmp_path / "platform" / "services.json", "on")
    changed_at = now[0]
    # the follower runs every FOLLOW_EVERY_S seconds
    while not db.on():
        now[0] += FOLLOW_EVERY_S
        asyncio.run(follower.tick())
        assert now[0] - changed_at <= 60, "not within 60 s"  # noqa: PLR2004
    [row] = store.audit_rows
    validate_event(row, stage="submission")
    assert (row["event"], row["writer"]) == ("config_changed", "papaia-connections/settings")
    # unchanged afterwards: nothing written again
    writes = db.writes
    now[0] += 60
    assert asyncio.run(follower.tick()) is False
    assert db.writes == writes and len(store.audit_rows) == 1


def test_at_the_start_kritis_switches_the_database_on(tmp_path: Path) -> None:
    db, store = Database(False), MemoryStore()
    follower = SettingsFollower(four_eyes(tmp_path, "off", profile="kritis"), db.apply, store)
    assert asyncio.run(follower.tick()) is True
    assert db.value is True and len(store.audit_rows) == 1


def test_a_failed_write_is_tried_again(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    db, store = Database(False, fail=1), MemoryStore()
    follower = SettingsFollower(four_eyes(tmp_path, "on"), db.apply, store, every=0.01)

    async def run() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(follower.run(stop))
        for _ in range(200):
            await asyncio.sleep(0.01)
            if db.value:
                break
        stop.set()
        await task

    with caplog.at_level(logging.WARNING, logger="papaia_connections.approvals"):
        asyncio.run(run())
    assert db.value is True
    assert any("four eyes" in r.getMessage() for r in caplog.records)
