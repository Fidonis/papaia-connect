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
