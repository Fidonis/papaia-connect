"""The schema owner's login stays out of the serving process (PLT-53, least privilege).

- Migrations run as the owner in the one-shot command `migrate` (the init
  container `connections-migrate`); the service connects with its own login.
- Equal logins, or a service login that can change the schema, refuse the
  start unless the development flag is set; never under `kritis`.
- `Registry` needs its journal signer; no product module carries test helpers.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import logging
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from memory_store import MemoryStore

from papaia_connections import main
from papaia_connections.crypto import MasterKeys
from papaia_connections.model import RegistryError
from papaia_connections.registry import Registry

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "papaia_connections"
OWNER = "postgresql://connections_owner:owner-pw-x1@db:5432/connections"
SERVICE = "postgresql://connections_service:service-pw-y2@db:5432/connections"
SAME = "postgresql://connections_owner:owner-pw-x1@db:5432/connections"
DEV = "CONNECTIONS_DEV_OWNER_LOGIN"


class Calls:
    """Stands in for the database steps of `migrate`; records what ran."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.migrated: list[str] = []
        self.granted: list[tuple[str, str]] = []

        async def migrate(dsn: str) -> list[int]:
            self.migrated.append(dsn)
            return [1, 2]

        async def grant(owner_dsn: str, login: str) -> None:
            self.granted.append((owner_dsn, login))

        monkeypatch.setattr(main, "migrate", migrate)
        monkeypatch.setattr(main, "grant_service", grant)


def run_migrate(env: dict[str, str]) -> int:
    return asyncio.run(main.migrate_command(env))


# --- the init container ------------------------------------------------------


def test_migrate_runs_as_the_owner_and_grants_the_service_login(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls = Calls(monkeypatch)
    env = {"CONNECTIONS_MIGRATE_DB_URL": OWNER, "CONNECTIONS_DB_URL": SERVICE}
    assert run_migrate(env) == 0
    assert calls.migrated == [OWNER]
    assert calls.granted == [(OWNER, "connections_service")]
    out = capsys.readouterr().out
    assert "owner-pw-x1" not in out and "service-pw-y2" not in out and "postgresql://" not in out


def test_migrate_refuses_equal_logins_with_a_clear_message(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls = Calls(monkeypatch)
    env = {"CONNECTIONS_MIGRATE_DB_URL": OWNER, "CONNECTIONS_DB_URL": SAME}
    assert run_migrate(env) == 1
    assert calls.migrated == [] and calls.granted == []
    out = capsys.readouterr().out
    assert "own login" in out and DEV in out
    assert "owner-pw-x1" not in out + caplog.text and "postgresql://" not in out + caplog.text


def test_migrate_with_the_development_flag_runs_and_warns(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    calls = Calls(monkeypatch)
    env = {"CONNECTIONS_MIGRATE_DB_URL": OWNER, "CONNECTIONS_DB_URL": SAME, DEV: "true"}
    with caplog.at_level(logging.WARNING):
        assert run_migrate(env) == 0
    assert calls.migrated == [OWNER] and calls.granted == []  # nothing to grant to itself
    assert "owner of the schema" in caplog.text and "development" in caplog.text
    assert "owner-pw-x1" not in caplog.text


def test_kritis_refuses_equal_logins_even_with_the_development_flag(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls = Calls(monkeypatch)
    env = {
        "CONNECTIONS_MIGRATE_DB_URL": OWNER,
        "CONNECTIONS_DB_URL": SAME,
        DEV: "true",
        "CONNECTIONS_PROFILE": "kritis",
    }
    assert run_migrate(env) == 1
    assert calls.migrated == [] and "kritis" in capsys.readouterr().out


@pytest.mark.parametrize(
    "env",
    [
        {"CONNECTIONS_DB_URL": SERVICE},
        {"CONNECTIONS_MIGRATE_DB_URL": OWNER},
        {"CONNECTIONS_MIGRATE_DB_URL": OWNER, "CONNECTIONS_DB_URL": "postgresql://db/x"},
        {"CONNECTIONS_MIGRATE_DB_URL": "postgresql://db/x", "CONNECTIONS_DB_URL": SERVICE},
        {"CONNECTIONS_MIGRATE_DB_URL": OWNER, "CONNECTIONS_DB_URL": SERVICE, DEV: "yes"},
    ],
)
def test_migrate_refuses_missing_or_invalid_settings(
    env: dict[str, str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls = Calls(monkeypatch)
    assert run_migrate(env) == 1
    assert calls.migrated == []
    out = capsys.readouterr().out
    assert out.startswith("not migrated:") and "pw-" not in out


def test_migrate_is_a_command_of_the_entry_point(monkeypatch: pytest.MonkeyPatch) -> None:
    Calls(monkeypatch)
    env = {"CONNECTIONS_MIGRATE_DB_URL": OWNER, "CONNECTIONS_DB_URL": SERVICE}
    assert main.command(["migrate"], env) == 0


# --- the serving process -----------------------------------------------------


class Probe:
    """What the start asks of the database about its own login."""

    def __init__(self, *, can_change: bool, pending: list[str] | None = None) -> None:
        self.can_change, self.pending = can_change, pending or []

    async def can_change_schema(self) -> bool:
        return self.can_change

    async def pending_migrations(self) -> list[str]:
        return self.pending


def check(env: dict[str, str], probe: Probe) -> bool:
    return asyncio.run(main.check_service_login(env, probe))


def test_the_service_starts_with_its_own_login() -> None:
    assert check({"CONNECTIONS_DB_URL": SERVICE}, Probe(can_change=False)) is False


def test_the_service_refuses_a_login_that_can_change_the_schema(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with pytest.raises(RegistryError) as refused:
        check({"CONNECTIONS_DB_URL": SAME}, Probe(can_change=True))
    text = str(refused.value)
    assert "owner of the schema" in text and DEV in text
    assert "owner-pw-x1" not in text + caplog.text and "postgresql://" not in text


def test_the_service_with_the_development_flag_starts_as_owner_and_warns(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING):
        assert check({"CONNECTIONS_DB_URL": SAME, DEV: "true"}, Probe(can_change=True)) is True
    assert "development" in caplog.text and "owner-pw-x1" not in caplog.text


def test_kritis_never_serves_as_the_owner() -> None:
    env = {"CONNECTIONS_DB_URL": SAME, DEV: "true", "CONNECTIONS_PROFILE": "kritis"}
    with pytest.raises(RegistryError) as refused:
        check(env, Probe(can_change=True))
    assert "kritis" in str(refused.value)


def test_the_development_flag_is_refused_under_kritis_also_with_two_logins() -> None:
    env = {"CONNECTIONS_DB_URL": SERVICE, DEV: "true", "CONNECTIONS_PROFILE": "kritis"}
    with pytest.raises(RegistryError):
        check(env, Probe(can_change=False))


def test_the_service_refuses_to_hold_the_owner_dsn() -> None:
    env = {"CONNECTIONS_DB_URL": SERVICE, "CONNECTIONS_MIGRATE_DB_URL": OWNER}
    with pytest.raises(RegistryError) as refused:
        check(env, Probe(can_change=False))
    text = str(refused.value)
    assert "CONNECTIONS_MIGRATE_DB_URL" in text and "connections-migrate" in text
    assert "owner-pw-x1" not in text


def test_the_service_refuses_a_schema_that_is_not_migrated() -> None:
    with pytest.raises(RegistryError) as refused:
        check({"CONNECTIONS_DB_URL": SERVICE}, Probe(can_change=False, pending=["0012"]))
    assert "connections-migrate" in str(refused.value)


def test_main_takes_no_owner_login_for_the_running_service() -> None:
    """The serving path neither migrates as owner nor writes settings with the owner DSN."""
    tree = ast.parse((SRC / "main.py").read_text())
    serving = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    names = {n.id for n in ast.walk(serving) if isinstance(n, ast.Name)}
    texts = {n.value for n in ast.walk(serving) if isinstance(n, ast.Constant)}
    assert "apply_settings" not in names and "grant_service" not in names
    assert "CONNECTIONS_MIGRATE_DB_URL" not in texts


# --- the four-eyes setting through one function -----------------------------


def _migration() -> str:
    [path] = (SRC / "migrations").glob("*_four_eyes_function.sql")
    return path.read_text()


def test_the_four_eyes_function_is_narrow() -> None:
    sql = _migration()
    code = "\n".join(line for line in sql.splitlines() if not line.lstrip().startswith("--"))
    assert re.search(r"CREATE FUNCTION set_four_eyes\(\s*\w+ boolean\s*\)", code)
    assert "SECURITY DEFINER" in code
    assert re.search(r"SET search_path = pg_catalog, pg_temp", code)
    assert "REVOKE ALL ON FUNCTION set_four_eyes(boolean) FROM PUBLIC" in code
    grants = re.findall(r"\bGRANT\b[^;]*;", code)
    assert grants == ["GRANT EXECUTE ON FUNCTION set_four_eyes(boolean) TO connections_app;"]
    # Only settings.four_eyes is written, under the schema's own name.
    assert re.findall(r"\b(UPDATE|INSERT INTO|DELETE FROM)\s+([\w.]+)", code) == [
        ("UPDATE", "public.settings")
    ]


# --- the signer is required, test helpers stay in tests ---------------------


def test_a_registry_without_a_signer_is_a_type_error(tmp_path: Path) -> None:
    param = inspect.signature(Registry).parameters["signer"]
    assert param.default is inspect.Parameter.empty
    keys = MasterKeys.create(tmp_path / "k", kid="k1")
    with pytest.raises(TypeError):
        Registry(MemoryStore(), keys, services=["assist"])  # type: ignore[call-arg]


def test_no_product_module_carries_or_imports_test_helpers() -> None:
    helpers = {p.stem for p in (ROOT / "tests").glob("*.py")}
    for source in SRC.rglob("*.py"):
        tree = ast.parse(source.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                assert node.name != "MemoryStore", source
            if isinstance(node, ast.FunctionDef):
                assert node.name != "ephemeral", source
            if isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] not in helpers | {"tests"}, source
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in helpers | {"tests"}, source


# --- documentation -----------------------------------------------------------


def _readme_compose() -> dict[str, Any]:
    text = (ROOT / "README.md").read_text()
    blocks = re.findall(r"```yaml\n(.*?)```", text, flags=re.S)
    composes = [yaml.safe_load(b) for b in blocks if "connections-migrate" in b]
    assert len(composes) == 1, "one compose example with the init container"
    compose = composes[0]
    assert isinstance(compose, dict)
    return compose


def _login(dsn: str) -> str:
    return dsn.split("://", 1)[1].split(":", 1)[0]


def test_the_readme_compose_example_uses_two_logins_and_the_init_container() -> None:
    services = _readme_compose()["services"]
    migrate, serve = services["connections-migrate"], services["connections"]
    assert migrate["command"] == ["migrate"]
    assert migrate.get("restart", "no") == "no"
    assert serve["depends_on"]["connections-migrate"] == {
        "condition": "service_completed_successfully"
    }
    owner = migrate["environment"]["CONNECTIONS_MIGRATE_DB_URL"]
    service = serve["environment"]["CONNECTIONS_DB_URL"]
    assert _login(owner) != _login(service)
    assert "CONNECTIONS_MIGRATE_DB_URL" not in serve["environment"]
    assert DEV not in serve["environment"] and DEV not in migrate["environment"]


def test_env_example_names_two_different_logins() -> None:
    values = dict(
        line.split("=", 1)
        for line in (ROOT / ".env.example").read_text().splitlines()
        if line.startswith("CONNECTIONS_") and "=" in line
    )
    assert _login(values["CONNECTIONS_MIGRATE_DB_URL"]) != _login(values["CONNECTIONS_DB_URL"])
    assert "CHANGE_ME" in values["CONNECTIONS_MIGRATE_DB_URL"]
    assert values.get(DEV, "") == ""
