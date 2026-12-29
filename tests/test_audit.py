"""Audit rows `papaia.audit/1`: one per use, write, delete and refusal, in the outbox
of the kit and in the transaction of what they record."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any, cast

import pytest
from api_client import CALLERS, Client, fresh_nonce
from memory_store import MemoryStore
from papaia_kit.audit import validate_event
from papaia_kit.audit.outbox import outbox_ddl
from papaia_kit.correlation import is_valid_correlation_id

from papaia_connect.api import Caller, create_app
from papaia_connect.audit import transport_from_env
from papaia_connect.db import DbStore, numbered
from papaia_connect.model import RegistryError
from papaia_connect.sealing import recipient_key

CID = "X-Papaia-Correlation-Id"


def use(c: Client, account: str, who: str = "flow", person: str = "anna", **kw: Any) -> Any:
    _, public = recipient_key()
    body = {
        "person": person,
        "account": account,
        "public_key": public,
        "client_nonce": fresh_nonce(),
    }
    if who.startswith("gate"):
        del body["person"]
    return c.call("POST", "/api/v1/use", who, json=body, **kw)


def of(c: Client, operation: str) -> list[dict[str, Any]]:
    return [r for r in c.rows() if r.get("operation") == operation]


def test_every_use_leaves_one_row_with_the_correlation_id(tmp_path: Path) -> None:
    c = Client(tmp_path)
    account = c.account(c.target(), "pw-1")
    r = use(c, account, headers={CID: "run-42-step-3"})
    assert r.status_code == 200 and r.headers[CID] == "run-42-step-3"
    [row] = of(c, "use_account")
    validate_event(row, stage="submission")
    assert row == row | {
        "format": "papaia.audit/1",
        "event": "operation",
        "role": "server",
        "writer": "papaia-connect",
        "catalog_id": "connect",
        "effect": "read",
        "result": "allowed",
        "correlation_id": "run-42-step-3",
        "sub": "f3a1c0de",
        "identity_kind": "service",
        "service_account": "flow-control",
        "azp": "flow-control",
        "aud": "papaia-connect",
        "object_ref": {"type": "account", "id": account},
    }
    assert use(c, account, who="gate-anna").status_code == 200
    second = of(c, "use_account")[1]
    assert (second["sub"], second["identity_kind"], second["azp"]) == (
        "anna",
        "person",
        "assist-gate",
    )
    assert second["service_account"] is None
    assert [r["source_seq"] for r in c.rows()] == list(range(1, len(c.rows()) + 1))


def test_a_use_that_cannot_be_recorded_does_not_happen(tmp_path: Path) -> None:
    class NoAudit(MemoryStore):
        failing = False

        async def audit(self, event: dict[str, Any]) -> None:
            if self.failing:
                raise RuntimeError("outbox down")
            await super().audit(event)

    store = NoAudit()
    c = Client(tmp_path, store)
    account = c.account(c.target(), "pw-1")
    store.failing = True
    # The call fails as a whole: an internal error, no credential handed over.
    r = use(c, account)
    assert r.status_code == 500 and r.json()["code"] == "CONNECT-ERROR"
    assert "sealed" not in r.json()
    assert "account.used" not in [e.kind for e in store._journal]


def test_a_refused_call_leaves_a_denied_row(tmp_path: Path) -> None:
    c = Client(tmp_path)
    account = c.account(c.target(), "pw-1")
    assert use(c, account, who="flow", person="ben").status_code == 403
    [row] = of(c, "use_account")
    assert (row["result"], row["error_code"]) == ("denied", "CONNECT-NOT-ALLOWED")
    assert c.call("DELETE", f"/api/v1/me/accounts/{account}", "ben").status_code == 404
    [row] = of(c, "delete_account")
    assert (row["result"], row["sub"], row["effect"]) == ("denied", "ben", "delete")
    assert c.call("GET", "/api/v1/services/held", "anna").status_code == 403
    assert of(c, "list_held_services")[0]["result"] == "denied"


def test_writes_and_service_calls_are_recorded_reads_of_persons_are_not(tmp_path: Path) -> None:
    c = Client(tmp_path)
    target = c.target()
    account = c.account(target, "pw-1")
    for url in ("/api/v1/me/accounts", "/api/v1/targets", "/api/v1/me/uses", "/api/v1/services"):
        assert c.call("GET", url, "anna").status_code == 200
    r = c.call("POST", "/api/v1/use/accounts", "flow", json={"person": "anna"})
    assert r.status_code == 200
    body = {"services": ["assist"]}
    assert c.call("PATCH", f"/api/v1/me/accounts/{account}", "anna", json=body).status_code == 200
    assert c.call("DELETE", f"/api/v1/me/accounts/{account}", "anna").status_code == 204
    rows = [(r["operation"], r["effect"], r["result"], r["sub"]) for r in c.rows()]
    assert rows == [
        ("propose_target", "write", "allowed", "dora"),
        ("add_account", "write", "allowed", "anna"),
        ("list_usable_accounts", "read", "allowed", "f3a1c0de"),
        ("set_account_services", "write", "allowed", "anna"),
        ("delete_account", "delete", "allowed", "anna"),
    ]
    for row in c.rows():
        validate_event(row, stage="submission")
    assert c.rows()[0]["object_ref"] == {"type": "target", "id": target}


def test_no_row_carries_a_value_and_a_bad_correlation_id_is_replaced(tmp_path: Path) -> None:
    c = Client(tmp_path)
    account = c.account(c.target(), "pw-mark-1")
    bad = "sk-" + "a1B2" * 8
    r = use(c, account, headers={CID: bad})
    assert r.headers[CID] != bad and is_valid_correlation_id(r.headers[CID])
    r = use(c, "pw-mark-1 typed into the wrong field")
    assert r.status_code == 403
    text = json.dumps(c.rows())
    assert "pw-mark-1" not in text and bad not in text and "public_key" not in text


def test_a_caller_whose_client_is_unknown_is_not_signed_in(tmp_path: Path) -> None:
    c = Client(tmp_path)
    callers = {
        "t-x": Caller.service("flow"),
        # a client id the naming register lists as no service account
        "t-y": Caller.service("assist", client="assist-core", subject="a7b2c9d4"),
    }
    c.app = create_app(c.registry, callers.get)
    for who in ("x", "y"):
        r = c.call("POST", "/api/v1/use/accounts", who, json={"person": "anna"})
        assert r.status_code == 401 and c.rows() == []
    assert CALLERS["t-flow"].account == "flow-control"


def test_the_outbox_depth_is_a_metric(tmp_path: Path) -> None:
    c = Client(tmp_path)
    c.account(c.target(), "pw-1")
    text = c.call("GET", "/metrics", None).text
    assert 'papaia_audit_outbox_depth{source="papaia-connect"} 2' in text


# Tables of the kit's outbox that only a writer with a source name uses: the quarantine
# and the record of its circuit breaker. The writers of the registry have none, so its
# migration leaves them out.
QUARANTINE_TABLES = ("audit_outbox_quarantine", "audit_outbox_breaker")


def test_the_migration_creates_the_outbox_of_the_kit() -> None:
    text = (resources.files("papaia_connect.migrations") / "0011_audit_outbox.sql").read_text()
    statements = outbox_ddl("postgres")
    left_out = [
        statement
        for statement in statements
        if any(f"CREATE TABLE IF NOT EXISTS {table} (" in statement for table in QUARANTINE_TABLES)
    ]
    assert len(left_out) == len(QUARANTINE_TABLES)
    for statement in statements:
        assert (f"{statement};" in text) is (statement not in left_out)
    assert "ON audit_outbox TO connect_app" in text


def test_the_writers_of_the_registry_have_no_source_and_never_quarantine() -> None:
    # The kit has no public accessor for the source of a writer; the version is pinned.
    core = DbStore(cast(Any, None)).audit_writer(cast(Any, None))._core
    assert core.source is None
    assert core.select == core.sql.select_batch


def test_the_statements_of_the_kit_get_numbered_parameters() -> None:
    assert (
        numbered("INSERT INTO t (a, b) VALUES (%s, %s)") == "INSERT INTO t (a, b) VALUES ($1, $2)"
    )
    assert numbered("SELECT 1") == "SELECT 1"


def test_delivery_needs_the_whole_client_certificate_and_kritis_needs_delivery(
    tmp_path: Path,
) -> None:
    assert transport_from_env({}) is None  # the rows wait in the outbox
    with pytest.raises(RegistryError) as exc:
        transport_from_env({"CONNECT_PROFILE": "kritis"})
    assert exc.value.code == "CONNECT-TLS"
    with pytest.raises(RegistryError):
        transport_from_env({"CONNECT_AUDIT_CERT": str(tmp_path / "c.crt")})
    files = {
        "CONNECT_AUDIT_CERT": str(tmp_path / "c.crt"),
        "CONNECT_AUDIT_KEY": str(tmp_path / "c.key"),
        "CONNECT_AUDIT_CA": str(tmp_path / "ca.crt"),
    }
    with pytest.raises(RegistryError) as exc:
        transport_from_env(files)  # the files do not exist
    assert exc.value.code == "CONNECT-TLS" and str(tmp_path) not in str(exc.value)
    with pytest.raises(RegistryError):
        transport_from_env({**files, "CONNECT_AUDIT_URL": "http://papaia-audit:8443/v1/ingest"})
