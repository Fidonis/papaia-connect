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

from papaia_connect.crypto import open_values, rewrap, seal_values
from papaia_connect.journal import verify_journal
from papaia_connect.main import keys_from_env, signer_from_env
from papaia_connect.model import RegistryError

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
        "CONNECT_KEY_PROVIDER": "pkcs11",
        "CONNECT_PKCS11_MODULE": MODULE,
        "CONNECT_PKCS11_TOKEN_LABEL": TOKEN,
        "CONNECT_PKCS11_PIN_FILE": str(pin),
        **extra,
    }


def _label() -> str:
    return f"k-{uuid.uuid4().hex[:8]}"


def _token(pin: Path) -> Any:
    from papaia_connect.hsm import Pkcs11Token  # noqa: PLC0415

    return Pkcs11Token.open(MODULE, TOKEN, PIN)


def test_data_keys_are_wrapped_in_the_token_with_rfc5649(softhsm: Path) -> None:
    from papaia_connect.hsm import KWP, Pkcs11Keys  # noqa: PLC0415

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

    from papaia_connect.hsm import _session_key, kwp_wrap, rfc5649_mechanism  # noqa: PLC0415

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
    from papaia_connect.hsm import GCM, Pkcs11Keys  # noqa: PLC0415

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

    from papaia_connect.hsm import Pkcs11Keys  # noqa: PLC0415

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

    from papaia_connect.hsm import Pkcs11Keys  # noqa: PLC0415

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
    from papaia_connect.hsm import Pkcs11Keys  # noqa: PLC0415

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
    from papaia_connect.hsm import Pkcs11Signer  # noqa: PLC0415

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
    from papaia_connect.hsm import Pkcs11Keys, Pkcs11Signer  # noqa: PLC0415

    async def keys(env: dict[str, str], store: MemoryStore) -> Any:
        import httpx  # noqa: PLC0415

        async with httpx.AsyncClient() as http:
            return await keys_from_env(env, store, http)

    label, journal = _label(), _label()
    env = _env(
        softhsm,
        CONNECT_PKCS11_KEY_LABEL=label,
        CONNECT_PKCS11_JOURNAL_KEY_LABEL=journal,
    )
    kritis = {**env, "CONNECT_PROFILE": "kritis"}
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
    lost = {**env, "CONNECT_PKCS11_KEY_LABEL": _label()}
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
        "from papaia_connect.main import keys_from_env\n"
        "from papaia_connect.model import RegistryError\n"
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

    from papaia_connect.hsm import Pkcs11Keys, Pkcs11Signer  # noqa: PLC0415
    from papaia_connect.main import init_keys_command  # noqa: PLC0415

    label, journal = _label(), _label()
    kritis = _env(
        softhsm,
        CONNECT_PROFILE="kritis",
        CONNECT_PKCS11_KEY_LABEL=label,
        CONNECT_PKCS11_JOURNAL_KEY_LABEL=journal,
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

    from papaia_connect.hsm import Pkcs11Signer  # noqa: PLC0415
    from papaia_connect.main import init_keys_command  # noqa: PLC0415

    label, journal = _label(), _label()
    token = _token(softhsm)
    asyncio.run(Pkcs11Signer.open(token, journal, may_create=True))
    env = _env(softhsm, CONNECT_PKCS11_KEY_LABEL=label, CONNECT_PKCS11_JOURNAL_KEY_LABEL=journal)
    assert asyncio.run(init_keys_command(env)) == 1
    assert "exists already" in capsys.readouterr().out
    found = asyncio.run(token.run(lambda s: list(s.get_objects({Attribute.LABEL: label}))))
    assert found == []


# --- RSA keys of the client assertions (target m365) ------------------------

TENANT = "00000000-0000-4000-8000-000000000001"
CLIENT = "11111111-2222-4333-8444-555555555555"
RSA_FLAGS = ("SENSITIVE", "EXTRACTABLE", "NEVER_EXTRACTABLE", "ALWAYS_SENSITIVE", "LOCAL")


def _rsa_label() -> str:
    return f"m365-t{uuid.uuid4().hex[:8]}"


def _rsa(softhsm: Path, *, ceremony: bool = True, strict: bool = False) -> Any:
    from papaia_connect.hsm import Pkcs11Rsa  # noqa: PLC0415

    return asyncio.run(Pkcs11Rsa.open(_token(softhsm), ceremony=ceremony, strict=strict))


def test_an_rsa_key_is_made_in_the_token_signs_both_formats_and_cannot_leave_it(
    softhsm: Path,
) -> None:
    from cryptography.exceptions import InvalidSignature  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import padding  # noqa: PLC0415
    from pkcs11.constants import Attribute, ObjectClass  # noqa: PLC0415
    from pkcs11.exceptions import PKCS11Error  # noqa: PLC0415
    from pkcs11.mechanisms import KeyType  # noqa: PLC0415

    from papaia_connect.assertion import verify_signature  # noqa: PLC0415
    from papaia_connect.assertion_keys import PS256, RS256  # noqa: PLC0415

    keys, label = _rsa(softhsm), _rsa_label()
    ref = asyncio.run(keys.create_version(label, 1))
    token = _token(softhsm)

    def attributes(s: Any) -> dict[str, bool]:
        private = s.get_key(ObjectClass.PRIVATE_KEY, KeyType.RSA, label=f"{label}.v1")
        got = private.get_attributes([getattr(Attribute, name) for name in RSA_FLAGS])
        with pytest.raises(PKCS11Error):
            private[Attribute.PRIVATE_EXPONENT]  # noqa: B018 - reading it must fail
        with pytest.raises(PKCS11Error):
            private[Attribute.PRIME_1]  # noqa: B018
        wrapper = s.generate_key(KeyType.AES, 256, label=f"{label}-w", store=False)
        with pytest.raises(PKCS11Error):
            wrapper.wrap_key(private)  # the private key cannot be wrapped out
        return {Attribute(k).name: v for k, v in got.items()}

    assert asyncio.run(token.run(attributes)) == {
        "SENSITIVE": True,
        "EXTRACTABLE": False,
        "NEVER_EXTRACTABLE": True,
        "ALWAYS_SENSITIVE": True,
        "LOCAL": True,
    }
    service = _rsa(softhsm, ceremony=False)
    public = asyncio.run(service.public(ref))
    for alg in (PS256, RS256):
        signature = asyncio.run(service.sign(ref, alg, b"header.payload"))
        assert verify_signature(public, alg, signature, b"header.payload")
    pss = asyncio.run(service.sign(ref, PS256, b"m"))  # the salt is the hash length, and only that
    with pytest.raises(InvalidSignature):
        public.verify(pss, b"m", padding.PSS(padding.MGF1(hashes.SHA256()), 222), hashes.SHA256())
    asyncio.run(service.check(ref))
    # a second make of the same version replaces nothing
    with pytest.raises(RegistryError, match="exists already"):
        asyncio.run(keys.create_version(label, 1))


def test_an_assertion_and_a_certificate_come_from_the_token_without_a_value_in_the_log(
    softhsm: Path, caplog: pytest.LogCaptureFixture
) -> None:
    import logging  # noqa: PLC0415

    from papaia_connect.assertion import build_assertion  # noqa: PLC0415
    from papaia_connect.assertion_keys import PS256, RS256  # noqa: PLC0415
    from papaia_connect.certificate import self_signed_certificate  # noqa: PLC0415

    keys, label = _rsa(softhsm), _rsa_label()
    ref = asyncio.run(keys.create_version(label, 1))
    cert = asyncio.run(self_signed_certificate(keys, ref, "m365-connect-hsm"))
    with caplog.at_level(logging.DEBUG):
        for fmt in (PS256, RS256):
            a = asyncio.run(
                build_assertion(keys, ref, cert.der, tenant_id=TENANT, client_id=CLIENT, fmt=fmt)
            )
            assert a.token not in caplog.text and a.token.rsplit(".", 1)[1] not in caplog.text
    assert PIN not in caplog.text


def test_two_versions_overlap_and_a_retired_one_is_gone_from_the_token(softhsm: Path) -> None:
    from pkcs11.constants import Attribute  # noqa: PLC0415

    from papaia_connect.assertion_keys import PS256  # noqa: PLC0415

    keys, label = _rsa(softhsm), _rsa_label()
    one = asyncio.run(keys.create_version(label, 1))
    two = asyncio.run(keys.create_version(label, 2))
    first, second = (asyncio.run(keys.public(r)) for r in (one, two))
    assert first.public_numbers() != second.public_numbers()
    for ref in (one, two):
        asyncio.run(keys.sign(ref, PS256, b"m"))
    assert asyncio.run(keys.retire(one, keep_from=2)) is True
    assert asyncio.run(keys.retire(one, keep_from=2)) is True  # repeated: nothing left to do
    with pytest.raises(RegistryError, match="not available"):
        asyncio.run(_rsa(softhsm, ceremony=False).sign(one, PS256, b"m"))
    left = asyncio.run(
        _token(softhsm).run(
            lambda s: [o[Attribute.LABEL] for o in s.get_objects({Attribute.LABEL: f"{label}.v1"})]
        )
    )
    assert left == []
    asyncio.run(keys.sign(two, PS256, b"m"))


def test_an_rsa_key_that_was_extractable_once_or_was_imported_is_refused(softhsm: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: PLC0415
    from pkcs11.constants import Attribute, MechanismFlag, ObjectClass  # noqa: PLC0415
    from pkcs11.mechanisms import KeyType  # noqa: PLC0415

    from papaia_connect.assertion_keys import KeyRef  # noqa: PLC0415

    keys, token = _rsa(softhsm), _token(softhsm)
    # made extractable, then switched off: EXTRACTABLE shows false, NEVER_EXTRACTABLE shows it
    once = _rsa_label()

    def make_once(s: Any) -> None:
        _, private = s.generate_keypair(
            KeyType.RSA,
            2048,
            label=f"{once}.v1",
            store=True,
            private_template={Attribute.EXTRACTABLE: True, Attribute.SENSITIVE: True},
            capabilities=MechanismFlag.SIGN | MechanismFlag.VERIFY,
        )
        private[Attribute.EXTRACTABLE] = False

    asyncio.run(token.run(make_once))
    with pytest.raises(RegistryError, match="could leave the token"):
        asyncio.run(keys.check(KeyRef(once, 1)))
    # imported: not LOCAL, and never ALWAYS_SENSITIVE
    imported = _rsa_label()
    numbers = rsa.generate_private_key(65537, 2048).private_numbers()
    pub = numbers.public_numbers

    def be(n: int) -> bytes:
        return n.to_bytes((n.bit_length() + 7) // 8, "big")

    def make_imported(s: Any) -> None:
        s.create_object(
            {
                Attribute.CLASS: ObjectClass.PRIVATE_KEY,
                Attribute.KEY_TYPE: KeyType.RSA,
                Attribute.LABEL: f"{imported}.v1",
                Attribute.TOKEN: True,
                Attribute.PRIVATE: True,
                Attribute.SENSITIVE: True,
                Attribute.EXTRACTABLE: False,
                Attribute.SIGN: True,
                Attribute.MODULUS: be(pub.n),
                Attribute.PUBLIC_EXPONENT: be(pub.e),
                Attribute.PRIVATE_EXPONENT: be(numbers.d),
                Attribute.PRIME_1: be(numbers.p),
                Attribute.PRIME_2: be(numbers.q),
                Attribute.EXPONENT_1: be(numbers.dmp1),
                Attribute.EXPONENT_2: be(numbers.dmq1),
                Attribute.COEFFICIENT: be(numbers.iqmp),
            }
        )
        s.create_object(
            {
                Attribute.CLASS: ObjectClass.PUBLIC_KEY,
                Attribute.KEY_TYPE: KeyType.RSA,
                Attribute.LABEL: f"{imported}.v1",
                Attribute.TOKEN: True,
                Attribute.VERIFY: True,
                Attribute.MODULUS: be(pub.n),
                Attribute.PUBLIC_EXPONENT: be(pub.e),
            }
        )

    asyncio.run(token.run(make_imported))
    with pytest.raises(RegistryError, match="could leave the token"):
        asyncio.run(keys.check(KeyRef(imported, 1)))
    with pytest.raises(RegistryError, match="not available"):
        asyncio.run(keys.check(KeyRef(_rsa_label(), 1)))


def test_an_rsa_key_is_limited_to_its_two_mechanisms_and_a_key_that_is_not_is_refused_under_kritis(
    softhsm: Path, caplog: pytest.LogCaptureFixture
) -> None:
    import logging  # noqa: PLC0415

    from pkcs11.constants import Attribute, MechanismFlag, ObjectClass  # noqa: PLC0415
    from pkcs11.mechanisms import KeyType, Mechanism  # noqa: PLC0415

    from papaia_connect.assertion_keys import KeyRef  # noqa: PLC0415

    token = _token(softhsm)
    needed = {Mechanism.SHA256_RSA_PKCS, Mechanism.SHA256_RSA_PKCS_PSS}
    # made by the ceremony: limited to the two mechanisms, no recovery
    label = _rsa_label()
    ref = asyncio.run(_rsa(softhsm).create_version(label, 1))

    def limits(s: Any) -> tuple[set[Any], bool]:
        private = s.get_key(ObjectClass.PRIVATE_KEY, KeyType.RSA, label=f"{label}.v1")
        got = private.get_attributes([Attribute.ALLOWED_MECHANISMS, Attribute.SIGN_RECOVER])
        return set(got[Attribute.ALLOWED_MECHANISMS]), bool(got[Attribute.SIGN_RECOVER])

    assert asyncio.run(token.run(limits)) == (needed, False)
    asyncio.run(_rsa(softhsm, ceremony=False, strict=True).check(ref))

    def make(name: str, extra: dict[Any, Any] | None = None) -> None:
        def go(s: Any) -> None:
            s.generate_keypair(
                KeyType.RSA,
                2048,
                label=f"{name}.v1",
                store=True,
                public_template={Attribute.TOKEN: True},
                private_template={
                    Attribute.TOKEN: True,
                    Attribute.PRIVATE: True,
                    Attribute.SENSITIVE: True,
                    Attribute.EXTRACTABLE: False,
                    Attribute.SIGN: True,
                    **(extra or {}),
                },
                capabilities=MechanismFlag.SIGN | MechanismFlag.VERIFY,
            )

        asyncio.run(token.run(go))

    unlimited, too_wide = _rsa_label(), _rsa_label()
    make(unlimited)  # the module's default: every mechanism of the key type
    make(too_wide, {Attribute.ALLOWED_MECHANISMS: [Mechanism.SHA256_RSA_PKCS]})
    for name in (unlimited, too_wide):
        strict = _rsa(softhsm, ceremony=False, strict=True)
        with pytest.raises(RegistryError, match="not limited to its two"):
            asyncio.run(strict.check(KeyRef(name, 1)))
    # other profiles use it and say so
    with caplog.at_level(logging.WARNING, logger="papaia_connect.keys"):
        asyncio.run(_rsa(softhsm, ceremony=False).check(KeyRef(unlimited, 1)))
    assert "not limited to its two signing mechanisms" in caplog.text


def test_a_token_without_the_signing_mechanisms_is_refused_at_the_start() -> None:
    from pkcs11.mechanisms import Mechanism  # noqa: PLC0415

    from papaia_connect.hsm import Pkcs11Rsa  # noqa: PLC0415

    class Bare:
        mechanisms = frozenset({Mechanism.SHA256_RSA_PKCS})

    with pytest.raises(RegistryError, match="SHA256_RSA_PKCS_PSS"):
        asyncio.run(Pkcs11Rsa.open(Bare()))  # type: ignore[arg-type]

    class NoPairs:
        mechanisms = frozenset({Mechanism.SHA256_RSA_PKCS, Mechanism.SHA256_RSA_PKCS_PSS})

    asyncio.run(Pkcs11Rsa.open(NoPairs()))  # type: ignore[arg-type]  # the service needs no generation
    with pytest.raises(RegistryError, match="RSA_PKCS_KEY_PAIR_GEN"):
        asyncio.run(Pkcs11Rsa.open(NoPairs(), ceremony=True))  # type: ignore[arg-type]


def test_a_token_that_does_not_answer_in_time_fails_closed_without_the_pin(
    softhsm: Path,
) -> None:
    import time  # noqa: PLC0415

    from papaia_connect.assertion_keys import PS256, KeyRef  # noqa: PLC0415
    from papaia_connect.hsm import Pkcs11Rsa  # noqa: PLC0415

    class Slow:
        mechanisms = _token(softhsm).mechanisms

        async def run(self, fn: Any) -> Any:
            await asyncio.sleep(1)
            return fn(None)

    keys = Pkcs11Rsa(Slow())  # type: ignore[arg-type]
    keys.TIMEOUT_S = 0.05
    started = time.monotonic()
    with pytest.raises(RegistryError) as e:
        asyncio.run(keys.sign(KeyRef("m365-slow", 1), PS256, b"m"))
    assert e.value.code == "CONNECT-KEYS" and "did not answer in time" in str(e.value)
    assert time.monotonic() - started < 0.9 and keys.failures == 1 and PIN not in str(e.value)


def test_the_ceremony_runs_in_the_token_with_a_pin_file_of_its_own(softhsm: Path) -> None:
    from memory_store import ephemeral_signer  # noqa: PLC0415

    from papaia_connect.assertion import build_assertion  # noqa: PLC0415
    from papaia_connect.keyceremony import (  # noqa: PLC0415
        Ceremony,
        key_in_use,
        label_of,
        ref_of,
    )
    from papaia_connect.main import assertion_keys_from_env  # noqa: PLC0415

    manager_pin = softhsm.parent / "pin-manager"
    manager_pin.write_text(PIN + "\n")
    manager_pin.chmod(0o600)
    env = _env(softhsm, CONNECT_M365_MANAGER_PKCS11_PIN_FILE=str(manager_pin))
    manager, provider = asyncio.run(assertion_keys_from_env(env, manager=True))
    service, _ = asyncio.run(assertion_keys_from_env(_env(softhsm)))
    assert provider == "pkcs11" and getattr(manager, "strict", None) is False
    kritis, _ = asyncio.run(assertion_keys_from_env(_env(softhsm, CONNECT_PROFILE="kritis")))
    assert getattr(kritis, "strict", None) is True  # kritis: refused without the limit
    with pytest.raises(RegistryError, match="belong to the ceremony command"):
        asyncio.run(assertion_keys_from_env(env))  # a service that holds the manager's PIN file

    application = f"t{uuid.uuid4().hex[:8]}"
    store, signer = MemoryStore(), ephemeral_signer()
    ceremony = Ceremony(store, manager, provider, signer)
    who: dict[str, Any] = {"operator": "ops-anna", "reason": "hsm test", "confirm": True}

    async def go() -> None:
        _, cert1 = await ceremony.create_version(application, **who)
        await ceremony.activate(application, 1, **who)
        _, cert2 = await ceremony.create_version(application, **who)
        assert cert1 is not None and cert2 is not None
        rows = await store.assertion_keys(application)
        for row, cert in zip(rows, (cert1, cert2), strict=True):
            await build_assertion(
                service, ref_of(row), cert.der, tenant_id=TENANT, client_id=CLIENT
            )
        await ceremony.activate(application, 2, **who)
        assert key_in_use(await store.assertion_keys(application)).version == 2
        await ceremony.retire(application, 1, **who)
        journal = [e for e in await store.journal() if e.kind.startswith("m365.")]
        assert [e.kind for e in journal] == [
            "m365.key.created",
            "m365.key.activated",
            "m365.key.created",
            "m365.key.activated",
            "m365.key.retired",
        ]
        assert PIN not in repr([e.facts for e in journal])
        # a pair that exists in the token and that nobody recorded: found, then destroyed
        label = label_of(application)
        assert await manager.latest(label) == 2
        await manager.create_version(label, 3)
        assert await manager.latest(label) == 3
        await ceremony.resume(application, action="retire", **who)
        assert await manager.latest(label) == 2
        assert {k.version: k.state for k in await store.assertion_keys(application)}[3] == "retired"
        assert (await store.journal())[-1].facts["removed"] is True

    asyncio.run(go())
