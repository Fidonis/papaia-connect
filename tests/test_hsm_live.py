"""Key provider and journal marks against SoftHSM2 (container of `make test-hsm`).

A PKCS#11 library is initialised once per process, so all tests share one
token and use their own key labels.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import uuid
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap_with_padding
from memory_store import MemoryStore

from papaia_connections.crypto import open_values, rewrap, seal_values
from papaia_connections.journal import verify_journal
from papaia_connections.main import keys_from_env, signer_from_env
from papaia_connections.model import RegistryError

pytestmark = pytest.mark.hsm

MODULE = os.environ.get("SOFTHSM2_MODULE", "/usr/lib/softhsm/libsofthsm2.so")
TOKEN = "registry-test"
PIN = "4711-test"  # test token only


@pytest.fixture(scope="module")
def softhsm(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    """A fresh token in a directory of its own; returns the PIN file."""
    if not Path(MODULE).is_file():
        pytest.fail(f"no SoftHSM2 module at {MODULE}; run `make test-hsm`")
    root = tmp_path_factory.mktemp("softhsm")
    (root / "tokens").mkdir()
    conf = root / "softhsm2.conf"
    conf.write_text(f"directories.tokendir = {root / 'tokens'}\nobjectstore.backend = file\n")
    os.environ["SOFTHSM2_CONF"] = str(conf)
    subprocess.run(  # noqa: S603 - fixed arguments
        [
            "/usr/bin/softhsm2-util",
            "--init-token",
            "--free",
            "--label",
            TOKEN,
            "--pin",
            PIN,
            "--so-pin",
            "so-4711-test",
        ],
        check=True,
        capture_output=True,
    )
    pin = root / "pin"
    pin.write_text(PIN + "\n")
    pin.chmod(0o600)
    yield pin


def _env(pin: Path, **extra: str) -> dict[str, str]:
    return {
        "CONNECTIONS_KEY_PROVIDER": "pkcs11",
        "CONNECTIONS_PKCS11_MODULE": MODULE,
        "CONNECTIONS_PKCS11_TOKEN_LABEL": TOKEN,
        "CONNECTIONS_PKCS11_PIN_FILE": str(pin),
        **extra,
    }


def _label() -> str:
    return f"k-{uuid.uuid4().hex[:8]}"


def _token(pin: Path) -> Any:
    from papaia_connections.hsm import Pkcs11Token  # noqa: PLC0415

    return Pkcs11Token.open(MODULE, TOKEN, PIN)


def test_data_keys_are_wrapped_in_the_token_with_rfc5649(softhsm: Path) -> None:
    from papaia_connections.hsm import KWP, Pkcs11Keys  # noqa: PLC0415

    async def run() -> None:
        label = _label()
        keys = await Pkcs11Keys.open(_token(softhsm), label, may_create=True)
        assert keys.mechanism is not None, "SoftHSM2 offers RFC 5649 key wrap"
        env = await seal_values(keys, "acc-1", "t-1", {"password": "pw-hsm"})
        assert env.kid == f"pkcs11:{label}" and env.wrapped.startswith(KWP)
        assert await open_values(keys, env, "t-1") == {"password": "pw-hsm"}
        with pytest.raises(RegistryError):
            await open_values(keys, replace(env, account_id="acc-2"), "t-1")
        broken = env.wrapped[:-1] + bytes([env.wrapped[-1] ^ 1])
        with pytest.raises(RegistryError):
            await open_values(keys, replace(env, wrapped=broken), "t-1")

    asyncio.run(run())


def test_the_token_output_is_rfc5649(softhsm: Path) -> None:
    """Cross-check with an independent implementation on a known throw-away key."""
    from pkcs11.constants import Attribute  # noqa: PLC0415

    from papaia_connections.hsm import _session_key, kwp_wrap, rfc5649_mechanism  # noqa: PLC0415

    token = _token(softhsm)

    def go(s: Any) -> None:
        mechanism = rfc5649_mechanism(s, token.mechanisms)
        assert mechanism is not None
        kek_value, dek = os.urandom(32), os.urandom(32)
        kek = _session_key(s, kek_value, {Attribute.WRAP: True, Attribute.UNWRAP: True})
        try:
            wrapped = kwp_wrap(s, kek, dek, mechanism)
        finally:
            kek.destroy()
        assert aes_key_unwrap_with_padding(kek_value, wrapped) == dek

    asyncio.run(token.run(go))


def test_aes_gcm_wrapping_binds_the_account(softhsm: Path) -> None:
    from papaia_connections.hsm import GCM, Pkcs11Keys  # noqa: PLC0415

    async def run() -> None:
        keys = await Pkcs11Keys.open(_token(softhsm), _label(), may_create=True, kwp=False)
        dek = os.urandom(32)
        kid, blob = await keys.wrap("acc-1", dek)
        assert blob.startswith(GCM)
        assert await keys.unwrap("acc-1", kid, blob) == dek
        with pytest.raises(RegistryError):
            await keys.unwrap("acc-2", kid, blob)
        env = await seal_values(keys, "acc-1", "t-1", {"password": "pw-gcm"})
        assert await open_values(keys, env, "t-1") == {"password": "pw-gcm"}

    asyncio.run(run())


def test_the_master_key_is_generated_in_the_token_and_cannot_leave_it(softhsm: Path) -> None:
    from pkcs11.constants import Attribute, ObjectClass  # noqa: PLC0415
    from pkcs11.exceptions import PKCS11Error  # noqa: PLC0415
    from pkcs11.mechanisms import KeyType, Mechanism  # noqa: PLC0415

    from papaia_connections.hsm import Pkcs11Keys  # noqa: PLC0415

    label = _label()
    token = _token(softhsm)
    asyncio.run(Pkcs11Keys.open(token, label, may_create=True))

    def go(s: Any) -> None:
        kek = s.get_key(ObjectClass.SECRET_KEY, KeyType.AES, label=label)
        a = kek.get_attributes(
            [
                Attribute.SENSITIVE,
                Attribute.EXTRACTABLE,
                Attribute.NEVER_EXTRACTABLE,
                Attribute.LOCAL,
                Attribute.TOKEN,
            ]
        )
        assert a == {
            Attribute.SENSITIVE: True,
            Attribute.EXTRACTABLE: False,
            Attribute.NEVER_EXTRACTABLE: True,
            Attribute.LOCAL: True,
            Attribute.TOKEN: True,
        }
        with pytest.raises(PKCS11Error):
            kek[Attribute.VALUE]  # noqa: B018 - reading it must fail
        wrapper = s.generate_key(KeyType.AES, 256, label=f"{label}-w", store=False)
        with pytest.raises(PKCS11Error):
            wrapper.wrap_key(kek, mechanism=Mechanism.AES_KEY_WRAP_PAD)

    asyncio.run(token.run(go))


def test_a_key_that_could_leave_the_token_is_refused(softhsm: Path) -> None:
    from pkcs11.constants import Attribute  # noqa: PLC0415
    from pkcs11.mechanisms import KeyType  # noqa: PLC0415

    from papaia_connections.hsm import Pkcs11Keys  # noqa: PLC0415

    label = _label()
    token = _token(softhsm)
    asyncio.run(
        token.run(
            lambda s: s.generate_key(
                KeyType.AES,
                256,
                label=label,
                store=True,
                template={Attribute.EXTRACTABLE: True, Attribute.SENSITIVE: False},
            )
        )
    )
    with pytest.raises(RegistryError) as exc:
        asyncio.run(Pkcs11Keys.open(token, label, may_create=False))
    assert "could leave the token" in str(exc.value)


def test_rotation_rewraps_and_old_keys_still_unwrap(softhsm: Path) -> None:
    from papaia_connections.hsm import Pkcs11Keys  # noqa: PLC0415

    async def run() -> None:
        token = _token(softhsm)
        old = await Pkcs11Keys.open(token, _label(), may_create=True)
        env = await seal_values(old, "acc-1", "t-1", {"password": "pw-rot"})
        new = await Pkcs11Keys.open(token, _label(), may_create=True)
        again = await rewrap(new, env)
        assert again.kid == new.active != env.kid and again.ciphertext == env.ciphertext
        assert await open_values(new, again, "t-1") == {"password": "pw-rot"}
        assert await open_values(new, env, "t-1") == {"password": "pw-rot"}
        assert await new.has(env.kid) and not await new.has("pkcs11:missing-key")

    asyncio.run(run())


def test_journal_marks_are_computed_in_the_token(softhsm: Path) -> None:
    from papaia_connections.hsm import Pkcs11Signer  # noqa: PLC0415

    async def run() -> None:
        signer = await Pkcs11Signer.open(_token(softhsm), _label(), may_create=True)
        mark = await signer.mac("a" * 64)
        assert len(mark) == 96  # HMAC-SHA384, hex
        assert await signer.check("a" * 64, mark)
        assert not await signer.check("b" * 64, mark)
        assert not await signer.check("a" * 64, "not-hex")
        store = MemoryStore()
        for i in range(3):
            await store.append("x", "a", {"i": i}, signer)
        assert await verify_journal(await store.journal(), signer) == (True, 3)

    asyncio.run(run())


def test_start_up_with_pkcs11_and_the_profile_kritis(softhsm: Path) -> None:
    from papaia_connections.hsm import Pkcs11Keys, Pkcs11Signer  # noqa: PLC0415

    async def keys(env: dict[str, str], store: MemoryStore) -> Any:
        import httpx  # noqa: PLC0415

        async with httpx.AsyncClient() as http:
            return await keys_from_env(env, store, http)

    label, journal = _label(), _label()
    env = _env(
        softhsm,
        CONNECTIONS_PKCS11_KEY_LABEL=label,
        CONNECTIONS_PKCS11_JOURNAL_KEY_LABEL=journal,
    )
    kritis = {**env, "CONNECTIONS_PROFILE": "kritis"}
    # kritis: no key is generated automatically
    with pytest.raises(RegistryError):
        asyncio.run(keys(kritis, MemoryStore()))
    with pytest.raises(RegistryError):
        asyncio.run(signer_from_env(kritis, MemoryStore()))
    # first start of the profile standard generates both keys in the token
    first = asyncio.run(keys(env, MemoryStore()))
    assert isinstance(first, Pkcs11Keys) and first.active == f"pkcs11:{label}"
    assert isinstance(asyncio.run(signer_from_env(env, MemoryStore())), Pkcs11Signer)
    # kritis accepts keys made beforehand
    store = MemoryStore()
    store._envelopes["a1"] = asyncio.run(seal_values(first, "a1", "t1", {"password": "p"}))
    assert isinstance(asyncio.run(keys(kritis, store)), Pkcs11Keys)
    assert isinstance(asyncio.run(signer_from_env(kritis, store)), Pkcs11Signer)
    # stored credentials whose key the token lacks stop the start
    lost = {**env, "CONNECTIONS_PKCS11_KEY_LABEL": _label()}
    with pytest.raises(RegistryError):
        asyncio.run(keys(lost, store))
    store._envelopes["a2"] = replace(store._envelopes["a1"], account_id="a2", kid="pkcs11:gone")
    with pytest.raises(RegistryError) as exc:
        asyncio.run(keys(env, store))
    assert "keys missing: pkcs11:gone" in str(exc.value)


def test_a_wrong_pin_refuses_the_start(softhsm: Path) -> None:
    # A fresh process: the login of this one would hold for every session.
    wrong = softhsm.parent / "wrong-pin"
    wrong.write_text("not-the-pin\n")
    wrong.chmod(0o600)
    code = (
        "import asyncio, httpx, sys\n"
        "from papaia_connections.main import keys_from_env\n"
        "from papaia_connections.model import RegistryError\n"
        "from memory_store import MemoryStore\n"
        "async def go(env):\n"
        "    async with httpx.AsyncClient() as http:\n"
        "        await keys_from_env(env, MemoryStore(), http)\n"
        "try:\n"
        f"    asyncio.run(go({_env(wrong)!r}))\n"
        "except RegistryError as exc:\n"
        "    print(exc); sys.exit(3)\n"
    )
    out = subprocess.run(  # noqa: S603 - the same interpreter
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        env={
            **os.environ,
            "PYTHONPATH": os.pathsep.join(
                str(Path(__file__).parents[1] / d) for d in ("src", "tests")
            ),
        },
    )
    assert out.returncode == 3, out.stderr
    assert "does not open (PinIncorrect)" in out.stdout and "not-the-pin" not in out.stdout


def test_the_key_ceremony_command_creates_both_keys_once(
    softhsm: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from pkcs11.constants import Attribute  # noqa: PLC0415

    from papaia_connections.hsm import Pkcs11Keys, Pkcs11Signer  # noqa: PLC0415
    from papaia_connections.main import init_keys_command  # noqa: PLC0415

    label, journal = _label(), _label()
    kritis = _env(
        softhsm,
        CONNECTIONS_PROFILE="kritis",
        CONNECTIONS_PKCS11_KEY_LABEL=label,
        CONNECTIONS_PKCS11_JOURNAL_KEY_LABEL=journal,
    )
    assert asyncio.run(init_keys_command(kritis)) == 0
    out = capsys.readouterr().out
    assert f"pkcs11:{label}" in out and journal in out and PIN not in out

    def count(s: Any, name: str) -> int:
        return len(list(s.get_objects({Attribute.LABEL: name})))

    token = _token(softhsm)
    # a second run creates nothing and overwrites nothing
    assert asyncio.run(init_keys_command(kritis)) == 1
    assert "exists already" in capsys.readouterr().out
    assert asyncio.run(token.run(lambda s: (count(s, label), count(s, journal)))) == (1, 1)
    # the registry then starts under kritis with these keys
    store = MemoryStore()

    async def start() -> tuple[Any, Any]:
        import httpx  # noqa: PLC0415

        async with httpx.AsyncClient() as http:
            return await keys_from_env(kritis, store, http), await signer_from_env(kritis, store)

    keys, signer = asyncio.run(start())
    assert isinstance(keys, Pkcs11Keys) and keys.active == f"pkcs11:{label}"
    assert isinstance(signer, Pkcs11Signer)
    env = asyncio.run(seal_values(keys, "a1", "t1", {"password": "p"}))
    assert asyncio.run(open_values(keys, env, "t1")) == {"password": "p"}


def test_the_key_ceremony_creates_nothing_if_one_key_exists(
    softhsm: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from pkcs11.constants import Attribute  # noqa: PLC0415

    from papaia_connections.hsm import Pkcs11Signer  # noqa: PLC0415
    from papaia_connections.main import init_keys_command  # noqa: PLC0415

    label, journal = _label(), _label()
    token = _token(softhsm)
    asyncio.run(Pkcs11Signer.open(token, journal, may_create=True))
    env = _env(
        softhsm, CONNECTIONS_PKCS11_KEY_LABEL=label, CONNECTIONS_PKCS11_JOURNAL_KEY_LABEL=journal
    )
    assert asyncio.run(init_keys_command(env)) == 1
    assert "exists already" in capsys.readouterr().out
    found = asyncio.run(token.run(lambda s: list(s.get_objects({Attribute.LABEL: label}))))
    assert found == []
