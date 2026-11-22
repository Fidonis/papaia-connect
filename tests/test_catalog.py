"""The catalog entry `connections`: valid for the kit and equal to the routes served."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from api_client import Client
from papaia_kit.cli import main as kit

from papaia_connections.registry import SECRET_FIELDS

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "deploy" / "catalog" / "exposes.yaml"


def entry() -> dict[str, Any]:
    [found] = yaml.safe_load(ENTRY.read_text(encoding="utf-8"))["exposes"]
    assert isinstance(found, dict)
    return found


def test_the_entry_passes_the_manifest_suite_of_the_kit() -> None:
    assert kit(["conformance", "manifest", "--core-profile", str(ENTRY)]) == 0


def test_the_reader_of_the_platform_catalog_passes_the_consumer_suite_of_the_kit() -> None:
    assert kit(["conformance", "catalog-consumer"]) == 0


def test_the_registry_is_the_entry_connections_of_generation_9() -> None:
    e = entry()
    assert (e["id"], e["kind"], e["audience"]) == ("connections", "rest", "papaia-connections")
    assert e["address"] == {"service": "connections", "port": 8080}
    assert e["identity"] == ["person", "service"]
    assert e["requires"] == {"addon_api": [9]}
    assert [r["name"] for r in e["roles"]] == ["connections-admin"]


def test_every_route_is_declared_and_every_operation_is_served(tmp_path: Path) -> None:
    served = {
        (op.name, op.method, op.path, op.effect) for op in Client(tmp_path).app.state.operations
    }
    declared = {(o["name"], o["method"], o["path"], o["effect"]) for o in entry()["operations"]}
    assert served and served == declared
    assert all(o["via"] == "rest" and o["rights_check"] == "server" for o in entry()["operations"])


def _property_names(schema: Any) -> set[str]:
    if isinstance(schema, dict):
        own = set(schema.get("properties", {}))
        return own.union(*(_property_names(v) for v in schema.values()))
    if isinstance(schema, list):
        return set().union(*(_property_names(v) for v in schema))
    return set()


def test_no_operation_returns_a_credential_and_only_one_takes_it() -> None:
    secret_names = {*SECRET_FIELDS, "secret", "values", "credentials"}
    takes = []
    for o in entry()["operations"]:
        assert not _property_names(o["output_schema"]) & secret_names, o["name"]
        assert o["input_schema"]["additionalProperties"] is False, o["name"]
        if _property_names(o["input_schema"]) & secret_names:
            takes.append(o["name"])
    assert takes == ["add_account"]


def test_the_secret_stores_and_their_volumes_are_declared() -> None:
    e = entry()
    volumes = {v["name"]: v["backup"] for v in e["volumes"]}
    assert volumes == {"connections-db": "include", "connections-keys": "include"}
    assert e["storage"]["secrets"] == [
        {"kind": "database", "location": "connections-db"},
        {"kind": "file", "location": "connections-keys"},
    ]
    assert e["storage"]["personal_data"] is True
    schema = ROOT / e["export"]["exit"]["schema"]
    assert e["export"]["exit"]["format"] == "papaia.connections-export/1" and schema.is_file()
