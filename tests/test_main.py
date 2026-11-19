"""Start-up: key provider, fail-closed rules and the profile for critical infrastructure."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest

from papaia_connections.crypto import MasterKeys, OpenBaoTransit, seal_values
from papaia_connections.main import keys_from_env
from papaia_connections.model import RegistryError
from papaia_connections.store import MemoryStore


def run_keys(env: dict[str, str], store: MemoryStore) -> object:
    async def go() -> object:
        async with httpx.AsyncClient() as http:
            return await keys_from_env(env, store, http)

    return asyncio.run(go())


def test_the_first_start_with_files_creates_a_key(tmp_path: Path) -> None:
    keys = run_keys({"CONNECTIONS_KEY_DIR": str(tmp_path)}, MemoryStore())
    assert isinstance(keys, MasterKeys) and (tmp_path / "k1.kek").is_file()


def test_lost_keys_with_stored_credentials_refuse_the_start(tmp_path: Path) -> None:
    store = MemoryStore()
    old = MasterKeys.create(tmp_path / "old", kid="k1")
    env = asyncio.run(seal_values(old, "a1", "t1", {"password": "p"}))
    store._envelopes["a1"] = env
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(RegistryError) as exc:
        run_keys({"CONNECTIONS_KEY_DIR": str(empty)}, store)
    assert exc.value.code == "CONNECTIONS-KEYS"


def test_a_key_set_lacking_a_used_key_refuses_the_start(tmp_path: Path) -> None:
    store = MemoryStore()
    other = MasterKeys.create(tmp_path / "other", kid="k7")
    store._envelopes["a1"] = asyncio.run(seal_values(other, "a1", "t1", {"password": "p"}))
    MasterKeys.create(tmp_path / "keys", kid="k1")
    with pytest.raises(RegistryError):
        run_keys({"CONNECTIONS_KEY_DIR": str(tmp_path / "keys")}, store)


def test_critical_infrastructure_refuses_key_files(tmp_path: Path) -> None:
    with pytest.raises(RegistryError) as exc:
        run_keys(
            {"CONNECTIONS_KEY_DIR": str(tmp_path), "CONNECTIONS_PROFILE": "kritis"}, MemoryStore()
        )
    assert exc.value.code == "CONNECTIONS-KEYS"


def test_openbao_is_chosen_with_its_token_from_a_file(tmp_path: Path) -> None:
    token = tmp_path / "bao-token"
    token.write_text("bao-token\n")
    token.chmod(0o600)
    keys = run_keys(
        {
            "CONNECTIONS_PROFILE": "kritis",
            "CONNECTIONS_KEY_PROVIDER": "openbao",
            "CONNECTIONS_OPENBAO_URL": "https://bao.example.test",
            "CONNECTIONS_OPENBAO_TOKEN_FILE": str(token),
            "CONNECTIONS_OPENBAO_KEY": "registry",
        },
        MemoryStore(),
    )
    assert isinstance(keys, OpenBaoTransit) and keys.active == "openbao:registry"


def test_an_unknown_provider_refuses_the_start(tmp_path: Path) -> None:
    with pytest.raises(RegistryError):
        run_keys({"CONNECTIONS_KEY_PROVIDER": "nowhere"}, MemoryStore())


def test_a_lost_journal_key_with_marked_entries_refuses_the_start(tmp_path: Path) -> None:
    from papaia_connections.journal import FileSigner  # noqa: PLC0415
    from papaia_connections.main import signer_from_env  # noqa: PLC0415

    store = MemoryStore()
    asyncio.run(store.append("x", "a", {}, FileSigner.ephemeral()))
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(RegistryError):
        asyncio.run(signer_from_env({"CONNECTIONS_KEY_DIR": str(empty)}, store))
    first = tmp_path / "first"
    first.mkdir()
    assert asyncio.run(signer_from_env({"CONNECTIONS_KEY_DIR": str(first)}, MemoryStore()))


def test_the_platform_wide_profile_is_the_default_of_the_registry() -> None:
    from papaia_connections.main import profile_of  # noqa: PLC0415

    assert profile_of({}) == "standard"
    assert profile_of({"PAPAIA_SECURITY_PROFILE": "kritis"}) == "kritis"
    assert (
        profile_of({"PAPAIA_SECURITY_PROFILE": "kritis", "CONNECTIONS_PROFILE": "kritis"})
        == "kritis"
    )
    # the registry may be stricter than the platform, never weaker
    assert profile_of({"CONNECTIONS_PROFILE": "kritis"}) == "kritis"
    with pytest.raises(RegistryError):
        profile_of({"PAPAIA_SECURITY_PROFILE": "kritis", "CONNECTIONS_PROFILE": "standard"})


def test_mandates_and_person_tokens_follow_the_profile() -> None:
    from papaia_connections.main import person_rules  # noqa: PLC0415

    gates = "CONNECTIONS_DELEGATE_CLIENTS"
    assert person_rules({}) == (0, frozenset(), {})
    assert person_rules({gates: "assist-gate=assist", "CONNECTIONS_MANDATE_DAYS": "90"}) == (
        90,
        frozenset(),
        {"assist-gate": "assist"},
    )
    strict = {"CONNECTIONS_PROFILE": "kritis", gates: "assist-gate=assist"}
    # kritis: mandates end after 30 days at most; a service with a gate never
    # works without the person's token
    assert person_rules(strict) == (30, frozenset({"assist"}), {"assist-gate": "assist"})
    assert person_rules({**strict, "CONNECTIONS_MANDATE_DAYS": "7"})[0] == 7
    for weaker in ("0", "31"):
        with pytest.raises(RegistryError):
            person_rules({**strict, "CONNECTIONS_MANDATE_DAYS": weaker})
    named = person_rules({"CONNECTIONS_PERSON_TOKEN_SERVICES": "assist,flow"})
    assert named[1] == frozenset({"assist", "flow"})


def _pkcs11_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    pin = tmp_path / "pin"
    pin.write_text("pin-q7x\n")
    pin.chmod(0o600)
    return {
        "CONNECTIONS_KEY_PROVIDER": "pkcs11",
        "CONNECTIONS_PKCS11_MODULE": str(tmp_path / "no-such-module.so"),
        "CONNECTIONS_PKCS11_TOKEN_LABEL": "registry",
        "CONNECTIONS_PKCS11_PIN_FILE": str(pin),
        **extra,
    }


def test_pkcs11_without_a_loadable_module_refuses_the_start(tmp_path: Path) -> None:
    with pytest.raises(RegistryError) as exc:
        run_keys(_pkcs11_env(tmp_path), MemoryStore())
    assert exc.value.code == "CONNECTIONS-KEYS" and "does not open" in str(exc.value)


def test_pkcs11_counts_as_a_key_service_in_critical_infrastructure(tmp_path: Path) -> None:
    # Refused for the missing module, not for the profile.
    with pytest.raises(RegistryError) as exc:
        run_keys(_pkcs11_env(tmp_path, CONNECTIONS_PROFILE="kritis"), MemoryStore())
    assert "needs a key service" not in str(exc.value)


def test_pkcs11_pin_file_readable_by_others_refuses_the_start(tmp_path: Path) -> None:
    env = _pkcs11_env(tmp_path)
    Path(env["CONNECTIONS_PKCS11_PIN_FILE"]).chmod(0o644)
    with pytest.raises(RegistryError) as exc:
        run_keys(env, MemoryStore())
    assert "readable by others" in str(exc.value) and "pin-q7x" not in str(exc.value)


def test_pkcs11_needs_its_settings(tmp_path: Path) -> None:
    env = _pkcs11_env(tmp_path)
    del env["CONNECTIONS_PKCS11_PIN_FILE"]
    with pytest.raises(RegistryError) as exc:
        run_keys(env, MemoryStore())
    assert "CONNECTIONS_PKCS11_PIN_FILE" in str(exc.value)


def test_the_pkcs11_journal_signer_fails_closed_without_a_token(tmp_path: Path) -> None:
    from papaia_connections.main import signer_from_env  # noqa: PLC0415

    with pytest.raises(RegistryError):
        asyncio.run(signer_from_env(_pkcs11_env(tmp_path), MemoryStore()))


def test_init_pkcs11_keys_without_a_token_fails_and_names_no_pin(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from papaia_connections.main import init_keys_command  # noqa: PLC0415

    assert asyncio.run(init_keys_command(_pkcs11_env(tmp_path))) == 1
    out = capsys.readouterr().out
    assert "does not open" in out and "pin-q7x" not in out


def test_init_pkcs11_keys_needs_its_settings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from papaia_connections.main import init_keys_command  # noqa: PLC0415

    env = _pkcs11_env(tmp_path)
    del env["CONNECTIONS_PKCS11_TOKEN_LABEL"]
    assert asyncio.run(init_keys_command(env)) == 1
    assert "CONNECTIONS_PKCS11_TOKEN_LABEL" in capsys.readouterr().out
    env = _pkcs11_env(
        tmp_path, CONNECTIONS_PKCS11_JOURNAL_KEY_LABEL="same", CONNECTIONS_PKCS11_KEY_LABEL="same"
    )
    assert asyncio.run(init_keys_command(env)) == 1
    assert "differ" in capsys.readouterr().out


def test_the_export_interval_comes_from_the_command_or_the_environment() -> None:
    from papaia_connections.main import export_every  # noqa: PLC0415

    assert export_every([], {}) is None
    assert export_every(["--every", "300"], {}) == 300.0
    assert export_every([], {"CONNECTIONS_WORM_EVERY_S": "60"}) == 60.0
    assert export_every(["--every", "30"], {"CONNECTIONS_WORM_EVERY_S": "60"}) == 30.0
    for bad in (["--every"], ["--every", "0"], ["--every", "x"], ["--other"]):
        with pytest.raises(RegistryError):
            export_every(bad, {})


def test_without_a_storage_the_interval_copy_is_off_except_under_kritis() -> None:
    from papaia_connections.main import export_command  # noqa: PLC0415

    # No database is reached: the targets are checked first.
    env = {"CONNECTIONS_DB_URL": "postgresql://nobody@127.0.0.1:1/none"}
    assert asyncio.run(export_command(env, every=60)) == 0  # switched off, the service stops
    assert asyncio.run(export_command(env)) == 1  # asked once for a copy without a storage
    kritis = {**env, "PAPAIA_SECURITY_PROFILE": "kritis"}
    assert asyncio.run(export_command(kritis, every=60)) == 1  # kritis needs the copy
