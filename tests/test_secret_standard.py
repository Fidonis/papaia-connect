"""Minimum standard of the credential store: no way back to the clear value,
a key change that re-encrypts, an export without credentials."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

import pytest
from api_client import ROLES, Client
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from jsonschema import Draft202012Validator
from person_world import FakePlatform

from papaia_connect.crypto import MasterKeys, _aad, open_values
from papaia_connect.main import export_exit, rotate_keys
from papaia_connect.model import RegistryError
from papaia_connect.person_config import PersonsConfig
from papaia_connect.person_connections import PersonConnections
from papaia_connect.redeemer import DirectRedeemer
from papaia_connect.sealing import open_sealed, recipient_key

MARK = "mark-PLT65-7f3a9c41d2"
ROOT = Path(__file__).resolve().parents[1]


def _everything_stored(c: Client) -> str:
    store = c.store
    parts: list[Any] = [
        [vars(e) for e in store._journal],
        store.audit_rows,
        [vars(a) for a in store._accounts.values()],
        [
            (e.wrapped.hex(), e.ciphertext.hex(), e.ciphertext.decode("latin-1"))
            for e in store._envelopes.values()
        ],
    ]
    return json.dumps(parts, default=str)


def test_no_route_returns_the_clear_value_to_any_role(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    c = Client(tmp_path)
    # The connections of persons are on, so their routes answer like the others; the service
    # they belong to is configured then.
    c.registry.services = (*c.registry.services, "m365-connect")
    config = PersonsConfig(mode="direct", public_url="https://connect.test", issuer="https://id")
    c.registry.persons = PersonConnections(c.registry, config, DirectRedeemer(), FakePlatform())
    target = c.target()
    account = c.account(target, MARK)
    m365 = {
        "protocol": "m365",
        "host": "login.microsoftonline.com",
        "port": 443,
        "max_class": "confidential",
        "groups": ["staff"],
    }
    m365_target = c.call("POST", "/api/v1/targets", "dora", json=m365).json()["id"]
    person_app = c.call(
        "POST",
        "/api/v1/m365/applications",
        "dora",
        json={
            "tenant_id": "00000000-0000-4000-8000-000000000001",
            "client_id": "99999999-2222-4333-8444-555555555555",
            "target": m365_target,
            "kind": "person",
        },
    ).json()["id"]
    body: dict[str, Any] = {"service_account": "flow-control", "target": target}
    body |= {"label": "Source"}
    body |= {"username": "ingest", "secret": {"password": MARK}}
    assert c.call("POST", "/api/v1/service-owned/accounts", "dora", json=body).status_code == 201
    _, public = recipient_key()
    path = {"account": account, "account_id": account, "target_id": target, "service": "assist"}
    bodies: dict[str, dict[str, Any]] = {
        "use_account": {
            "person": "anna",
            "account": account,
            "public_key": public,
            "client_nonce": "n-1",
        },
        "start_m365_connection": {"application": person_app},
        "list_usable_accounts": {"person": "anna"},
        "list_own_accounts": {"protocol": "imap"},
        "use_own_account": {"account": account, "public_key": public, "client_nonce": "n-2"},
        "set_account_services": {"services": ["assist", "flow"]},
    }
    operations = sorted(c.app.state.operations, key=lambda op: op.effect == "delete")
    assert {"use_account", "list_accounts", "delete_account"} <= {op.name for op in operations}
    seen = 0
    for op in operations:
        if op.name in ("add_account", "add_service_owned_account", "propose_target"):
            continue  # they take values, covered by the set-up above
        if op.name in ("hold_service", "add_m365_application", "change_m365_application"):
            continue  # they take no credential; a hold would stop the calls that follow
        for who in ROLES:
            body = dict(bodies.get(op.name, {}))
            if who == "gate-anna":
                body.pop("person", None)
            r = c.call(op.method, op.path.format(**path), who, json=body or None)
            assert MARK not in r.text and MARK not in str(r.headers), (op.name, who)
            seen += r.status_code < 300
    assert seen >= len(operations)  # the calls reached the handlers, they were not all refused
    assert MARK not in caplog.text
    assert MARK not in _everything_stored(c)


def test_an_unknown_field_is_refused(tmp_path: Path) -> None:
    c = Client(tmp_path)
    target = c.target()
    body = {"target": target, "label": "P", "username": "a", "secret": {"password": "p"}}
    r = c.call("POST", "/api/v1/me/accounts", "anna", json={**body, "reveal": True})
    assert r.status_code == 422 and r.json()["code"] == "CONNECT-INVALID"
    r = c.call("POST", "/api/v1/use/accounts", "flow", json={"person": "anna", "values": 1})
    assert r.status_code == 422
    assert c.call("POST", "/api/v1/me/accounts", "anna", json=body).status_code == 201


def test_a_key_change_reencrypts_and_the_old_key_opens_nothing(tmp_path: Path) -> None:
    c = Client(tmp_path)
    target = c.target()
    account = c.account(target, MARK)
    keys = c.registry.keys
    assert isinstance(keys, MasterKeys)
    old_file = (keys.directory / "k1.kek").read_bytes()
    old = c.store._envelopes[account]
    old_dek = asyncio.run(keys.unwrap(account, old.kid, old.wrapped))

    count, retired = asyncio.run(c.registry.rotate_keys())

    assert (count, retired) == (1, ["k1"])
    new = c.store._envelopes[account]
    assert new.kid == keys.active != "k1" and keys.kids() == [new.kid]
    assert (new.wrapped, new.nonce, new.ciphertext) != (old.wrapped, old.nonce, old.ciphertext)
    assert new.nonce != old.nonce and new.ciphertext != old.ciphertext
    # The old key file, kept by someone, opens neither the new wrap nor the new values.
    kept = tmp_path / "kept"
    kept.mkdir()
    (kept / "k1.kek").write_bytes(old_file)
    (kept / "k1.kek").chmod(0o600)
    (kept / "active").write_text("k1")
    (kept / f"{new.kid}.kek").write_bytes(old_file)
    (kept / f"{new.kid}.kek").chmod(0o600)
    with pytest.raises(RegistryError):
        asyncio.run(open_values(MasterKeys(kept), new, target))
    with pytest.raises(InvalidTag):
        AESGCM(old_dek).decrypt(new.nonce, new.ciphertext, _aad(account, target))
    # The account stays usable.
    private, public = recipient_key()
    r = c.call(
        "POST",
        "/api/v1/use",
        "flow",
        json={"person": "anna", "account": account, "public_key": public, "client_nonce": "n-2"},
    )
    claims = open_sealed(
        r.json()["sealed"],
        private,
        reference=r.json()["reference"],
        service="flow",
        account=account,
        person="anna",
        client_nonce="n-2",
    )
    assert claims["values"]["password"] == MARK
    kinds = [e.kind for e in c.store._journal]
    assert kinds.count("keys.rotated") == 1 and kinds.count("keys.retired") == 1
    [row] = [r for r in c.rows() if r["event"] == "config_changed"]
    assert row["result"] == "allowed" and row["detail"] == {"count": 1}
    assert row["writer"] == "papaia-connect/rotate-keys"


def test_the_command_rotate_keys_reports_counts_and_key_ids_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    c = Client(tmp_path)
    c.account(c.target(), MARK)
    assert asyncio.run(rotate_keys(c.registry)) == 0
    out = capsys.readouterr().out
    assert "1 credentials re-encrypted" in out and "retired: k1" in out and MARK not in out
    # A second change works the same way: the command is the whole procedure.
    assert asyncio.run(rotate_keys(c.registry)) == 0
    assert len(c.registry.keys.kids()) == 1  # type: ignore[attr-defined]


def test_the_exit_export_follows_its_schema_and_holds_no_credential(tmp_path: Path) -> None:
    c = Client(tmp_path)
    target = c.target()
    account = c.account(target, MARK)
    exported = asyncio.run(export_exit(c.store))
    schema = json.loads((ROOT / "schemas" / "connect-export-1.json").read_text("utf-8"))
    Draft202012Validator.check_schema(schema)
    assert list(Draft202012Validator(schema).iter_errors(exported)) == []
    assert exported["format"] == "papaia.connect-export/1"
    assert [a["id"] for a in exported["accounts"]] == [account]
    assert [t["id"] for t in exported["targets"]] == [target]
    text = json.dumps(exported)
    env = c.store._envelopes[account]
    assert MARK not in text and env.ciphertext.hex() not in text and env.wrapped.hex() not in text
    assert schema["properties"]["accounts"]["items"]["additionalProperties"] is False
