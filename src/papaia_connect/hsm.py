"""Master key and journal key inside a PKCS#11 token (hardware security module).

`Pkcs11Keys` wraps the per-account data keys with an AES-256 key that was
generated in the token and can never leave it. It prefers AES key wrap with
padding (RFC 5649) and uses it only after the token has shown, on a
throw-away key, that its output is RFC 5649: tokens disagree on what the
mechanism number of "wrap with padding" means. Otherwise it encrypts the data
key with AES-256-GCM in the token, the account id as associated data, so a
wrapped key copied to another account does not open.

`Pkcs11Signer` computes the HMAC-SHA384 marks of the journal in the token. A
token without that mechanism is refused at the start; there is no fallback
to a key outside the token.

`Pkcs11Rsa` signs the client assertions of the target `m365` with RSA keys
generated in the token (RS256 and PS256).

A wrapped data key starts with the format it was made in (`kwp1:`,
`gcm1:`), so a token that later gains or loses a mechanism still unwraps
older keys.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import struct
import threading
from collections.abc import Callable
from typing import Any, TypeVar, cast

import pkcs11
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.keywrap import aes_key_wrap_with_padding
from pkcs11 import attributes as pkcs11_attributes
from pkcs11.constants import Attribute, MechanismFlag, ObjectClass
from pkcs11.exceptions import MultipleObjectsReturned, NoSuchKey, PKCS11Error
from pkcs11.mechanisms import MGF, GCMParams, KeyType, Mechanism
from pkcs11.types import Key, Session

from papaia_connect.assertion_keys import (
    PS256,
    RSA_BITS,
    SALT_BYTES,
    KeyRef,
    check_algorithm,
    valid_label,
)
from papaia_connect.model import RegistryError

PREFIX = "pkcs11:"
log = logging.getLogger("papaia_connect.keys")
KWP, GCM = b"kwp1:", b"gcm1:"
NONCE_BYTES = 12
AES_BYTES = 32
HMAC_BYTES = 48
LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
GCM_AAD = b"papaia-connect/data-key/v1\x00"
# Mechanism numbers that may mean RFC 5649 key wrap; the probe decides.
KWP_CANDIDATES = (Mechanism.AES_KEY_WRAP_KWP, Mechanism.AES_KEY_WRAP_PAD)

T = TypeVar("T")

_ULONG = struct.Struct("L")
# CKA_ALLOWED_MECHANISMS is a list of mechanism numbers; the library has no converter.
pkcs11_attributes.ATTRIBUTE_TYPES[Attribute.ALLOWED_MECHANISMS] = (
    lambda mechanisms: b"".join(_ULONG.pack(int(m)) for m in mechanisms),
    lambda raw: [Mechanism(_ULONG.unpack_from(raw, i)[0]) for i in range(0, len(raw), _ULONG.size)],
)


def _error(detail: str) -> RegistryError:
    return RegistryError("CONNECT-KEYS", detail)


class Pkcs11Token:
    """One logged-in session on a token.

    A PKCS#11 session must not be used by two threads at once, and its calls
    block; they are serialised and run off the event loop.
    """

    _open: dict[tuple[str, str], Pkcs11Token] = {}  # one login per token and process

    def __init__(self, session: Session) -> None:
        self.session = session
        self._lock = threading.Lock()
        self.mechanisms = frozenset(session.token.slot.get_mechanisms())

    @classmethod
    def open(cls, module: str, token_label: str, pin: str) -> Pkcs11Token:
        """The session on `token_label`; the login holds for the whole process."""
        key = (module, token_label)
        if key in cls._open:
            return cls._open[key]
        try:
            token = pkcs11.lib(module).get_token(token_label=token_label)
            session = token.open(rw=True, user_pin=pin)
        except (PKCS11Error, OSError, RuntimeError) as exc:
            # The name of the error only: a message could echo the PIN.
            raise _error(f"token {token_label} does not open ({type(exc).__name__})") from None
        cls._open[key] = opened = cls(session)
        return opened

    async def run(self, fn: Callable[[Session], T]) -> T:
        def call() -> T:
            with self._lock:
                return fn(self.session)

        try:
            return await asyncio.to_thread(call)
        except PKCS11Error as exc:
            raise _error(f"token refused the operation ({type(exc).__name__})") from None


def _label(label: str) -> str:
    if not LABEL.fullmatch(label):
        raise _error("invalid key label")
    return label


def _held(key: Key, size: int) -> Key:
    """Refuse a key that was ever extractable or was not generated in the token."""
    a = key.get_attributes(
        [
            Attribute.SENSITIVE,
            Attribute.EXTRACTABLE,
            Attribute.NEVER_EXTRACTABLE,
            Attribute.LOCAL,
            Attribute.VALUE_LEN,
        ]
    )
    if not (
        a[Attribute.SENSITIVE]
        and not a[Attribute.EXTRACTABLE]
        and a[Attribute.NEVER_EXTRACTABLE]
        and a[Attribute.LOCAL]
    ):
        raise _error(f"key {key.label} could leave the token")
    if a[Attribute.VALUE_LEN] != size:
        raise _error(f"key {key.label} has the wrong size")
    return key


def _secret(
    session: Session,
    key_type: KeyType,
    label: str,
    size: int,
    *,
    may_create: bool,
    capabilities: MechanismFlag,
    mechanism: Mechanism | None = None,
) -> Key:
    try:
        key = session.get_key(ObjectClass.SECRET_KEY, key_type, label=label)
    except NoSuchKey:
        if not may_create:
            raise _error(f"no key {label} in the token") from None
        key = session.generate_key(
            key_type,
            size * 8,
            label=label,
            store=True,
            capabilities=capabilities,
            mechanism=mechanism,
            template={
                Attribute.TOKEN: True,
                Attribute.PRIVATE: True,
                Attribute.SENSITIVE: True,
                Attribute.EXTRACTABLE: False,
            },
        )
    except MultipleObjectsReturned:
        raise _error(f"more than one key {label} in the token") from None
    return _held(key, size)


def _session_key(session: Session, value: bytes, flags: dict[Attribute, Any]) -> Any:
    """A temporary AES key object holding `value`, gone with the session at the latest."""
    return session.create_object(
        {
            Attribute.CLASS: ObjectClass.SECRET_KEY,
            Attribute.KEY_TYPE: KeyType.AES,
            Attribute.VALUE: value,
            Attribute.TOKEN: False,
            Attribute.SENSITIVE: False,
            Attribute.EXTRACTABLE: True,
            **flags,
        }
    )


def kwp_wrap(session: Session, kek: Any, dek: bytes, mechanism: Mechanism) -> bytes:
    """Wrap `dek` under `kek` in the token; `dek` exists there only for this call."""
    tmp = _session_key(session, dek, {})
    try:
        return cast(bytes, kek.wrap_key(tmp, mechanism=mechanism))
    finally:
        tmp.destroy()


def kwp_unwrap(session: Session, kek: Any, blob: bytes, mechanism: Mechanism) -> bytes:
    tmp = kek.unwrap_key(
        ObjectClass.SECRET_KEY,
        KeyType.AES,
        blob,
        mechanism=mechanism,
        template={
            Attribute.TOKEN: False,
            Attribute.SENSITIVE: False,
            Attribute.EXTRACTABLE: True,
        },
    )
    try:
        return bytes(tmp[Attribute.VALUE])
    finally:
        tmp.destroy()


def rfc5649_mechanism(session: Session, offered: frozenset[Any]) -> Mechanism | None:
    """The mechanism whose output equals RFC 5649 on a throw-away key, if any."""
    for mechanism in KWP_CANDIDATES:
        if mechanism not in offered:
            continue
        kek_value, dek = os.urandom(AES_BYTES), os.urandom(AES_BYTES)
        kek = _session_key(session, kek_value, {Attribute.WRAP: True, Attribute.UNWRAP: True})
        try:
            if kwp_wrap(session, kek, dek, mechanism) == aes_key_wrap_with_padding(kek_value, dek):
                return mechanism
        except PKCS11Error:
            continue
        finally:
            kek.destroy()
    return None


class Pkcs11Keys:
    """Data keys wrapped by an AES-256 key held in a PKCS#11 token."""

    def __init__(self, token: Pkcs11Token, label: str, mechanism: Mechanism | None) -> None:
        self.token, self.label, self.mechanism = token, _label(label), mechanism

    @classmethod
    async def open(
        cls, token: Pkcs11Token, label: str, *, may_create: bool, kwp: bool = True
    ) -> Pkcs11Keys:
        """The provider for key `label`; generated in the token only if `may_create`.

        With `kwp=False` the provider wraps with AES-GCM even when the token
        offers RFC 5649.
        """
        _label(label)
        await token.run(lambda s: cls._kek(s, label, may_create=may_create))
        mechanism = await token.run(lambda s: rfc5649_mechanism(s, token.mechanisms))
        if mechanism is None and Mechanism.AES_GCM not in token.mechanisms:
            raise _error("the token offers neither RFC 5649 key wrap nor AES-GCM")
        return cls(token, label, mechanism if kwp else None)

    @staticmethod
    def _kek(session: Session, label: str, *, may_create: bool = False) -> Key:
        return _secret(
            session,
            KeyType.AES,
            label,
            AES_BYTES,
            may_create=may_create,
            capabilities=MechanismFlag.WRAP
            | MechanismFlag.UNWRAP
            | MechanismFlag.ENCRYPT
            | MechanismFlag.DECRYPT,
        )

    @property
    def active(self) -> str:
        return f"{PREFIX}{self.label}"

    @staticmethod
    def label_of(kid: str) -> str:
        if not kid.startswith(PREFIX):
            raise _error(f"key {kid} is not served here")
        return _label(kid.removeprefix(PREFIX))

    async def has(self, kid: str) -> bool:
        try:
            label = self.label_of(kid)
            await self.token.run(lambda s: self._kek(s, label))
        except RegistryError:
            return False
        return True

    async def wrap(self, account_id: str, dek: bytes) -> tuple[str, bytes]:
        mechanism = self.mechanism

        def go(s: Session) -> bytes:
            kek: Any = self._kek(s, self.label)
            if mechanism is not None:
                return KWP + kwp_wrap(s, kek, dek, mechanism)
            nonce = os.urandom(NONCE_BYTES)
            params = GCMParams(nonce, GCM_AAD + account_id.encode())
            return (
                GCM
                + nonce
                + bytes(kek.encrypt(dek, mechanism=Mechanism.AES_GCM, mechanism_param=params))
            )

        return self.active, await self.token.run(go)

    async def unwrap(self, account_id: str, kid: str, blob: bytes) -> bytes:
        label = self.label_of(kid)

        def go(s: Session) -> bytes:
            kek: Any = self._kek(s, label)
            if blob.startswith(KWP):
                mechanism = self.mechanism or rfc5649_mechanism(s, self.token.mechanisms)
                if mechanism is None:
                    raise _error("the token no longer offers RFC 5649 key wrap")
                return kwp_unwrap(s, kek, blob.removeprefix(KWP), mechanism)
            if blob.startswith(GCM):
                body = blob.removeprefix(GCM)
                params = GCMParams(body[:NONCE_BYTES], GCM_AAD + account_id.encode())
                return bytes(
                    kek.decrypt(
                        body[NONCE_BYTES:], mechanism=Mechanism.AES_GCM, mechanism_param=params
                    )
                )
            raise _error("unknown format of a wrapped data key")

        try:
            dek = await self.token.run(go)
        except RegistryError:
            raise _error("data key does not unwrap") from None
        if len(dek) != AES_BYTES:
            raise _error("data key does not unwrap")
        return dek


class Pkcs11Signer:
    """HMAC-SHA384 marks of the journal, computed in the token."""

    def __init__(self, token: Pkcs11Token, label: str) -> None:
        self.token, self.label = token, _label(label)

    @classmethod
    async def open(cls, token: Pkcs11Token, label: str, *, may_create: bool) -> Pkcs11Signer:
        if Mechanism.SHA384_HMAC not in token.mechanisms:
            raise _error("the token offers no HMAC-SHA384 for the journal marks")
        signer = cls(token, label)
        await token.run(lambda s: signer._key(s, may_create=may_create))
        return signer

    def _key(self, session: Session, *, may_create: bool = False) -> Key:
        return _secret(
            session,
            KeyType.GENERIC_SECRET,
            self.label,
            HMAC_BYTES,
            may_create=may_create,
            capabilities=MechanismFlag.SIGN | MechanismFlag.VERIFY,
            mechanism=Mechanism.GENERIC_SECRET_KEY_GEN,
        )

    async def mac(self, digest: str) -> str:
        def go(s: Session) -> str:
            key: Any = self._key(s)
            return bytes(key.sign(digest.encode(), mechanism=Mechanism.SHA384_HMAC)).hex()

        return await self.token.run(go)

    async def check(self, digest: str, mac: str) -> bool:
        try:
            raw = bytes.fromhex(mac)
        except ValueError:
            return False

        def go(s: Session) -> bool:
            key: Any = self._key(s)
            return bool(key.verify(digest.encode(), raw, mechanism=Mechanism.SHA384_HMAC))

        return await self.token.run(go)


async def create_keys(token: Pkcs11Token, key_label: str, journal_label: str) -> list[str]:
    """Generate the master key and the journal key in the token: the key ceremony.

    Both keys are made in the token, sensitive, never extractable and kept as
    token objects. If an object with either label exists already, nothing is
    created: a key is never replaced. Returns the key ids it created.
    """
    _label(key_label)
    _label(journal_label)
    if key_label == journal_label:
        raise _error("the master key and the journal key must differ in their labels")
    if Mechanism.SHA384_HMAC not in token.mechanisms:
        raise _error("the token offers no HMAC-SHA384 for the journal marks")

    def go(s: Session) -> None:
        for label in (key_label, journal_label):
            if list(s.get_objects({Attribute.LABEL: label})):
                raise _error(f"a key {label} exists already in the token, nothing created")
        Pkcs11Keys._kek(s, key_label, may_create=True)
        Pkcs11Signer(token, journal_label)._key(s, may_create=True)

    await token.run(go)
    # Both open as the service will open them: held, right size, usable.
    keys = await Pkcs11Keys.open(token, key_label, may_create=False)
    await Pkcs11Signer.open(token, journal_label, may_create=False)
    return [keys.active, f"{PREFIX}{journal_label}"]


class Pkcs11Rsa:
    """RSA keys of the client assertions, generated and used inside the token.

    The object of a version carries the label `<label>.v<version>`. Before
    each use the private key must show `SENSITIVE`, not `EXTRACTABLE`,
    `NEVER_EXTRACTABLE`, `ALWAYS_SENSITIVE` and `LOCAL`: a key that was
    extractable once, or was imported, is refused. A token without the two
    signing mechanisms is refused at the start; there is no fallback to a key
    outside the token. A call that does not return within `TIMEOUT_S` fails.
    """

    TIMEOUT_S = 10.0
    NEEDED = (Mechanism.SHA256_RSA_PKCS, Mechanism.SHA256_RSA_PKCS_PSS)

    def __init__(self, token: Pkcs11Token, *, strict: bool = False) -> None:
        self.token = token
        # Under `kritis` a key that the module does not limit to the two mechanisms is
        # refused; in other profiles it is used with a warning.
        self.strict = strict
        self.failures = 0
        self.calls = 0  # signatures asked for
        self._public: dict[KeyRef, rsa.RSAPublicKey] = {}

    @classmethod
    async def open(
        cls, token: Pkcs11Token, *, ceremony: bool = False, strict: bool = False
    ) -> Pkcs11Rsa:
        needed = (*cls.NEEDED, Mechanism.RSA_PKCS_KEY_PAIR_GEN) if ceremony else cls.NEEDED
        missing = [m.name for m in needed if m not in token.mechanisms]
        if missing:
            raise _error(f"the token offers no {', '.join(missing)} for the signing keys")
        return cls(token, strict=strict)

    @staticmethod
    def _object(ref: KeyRef) -> str:
        return f"{ref.label}.v{ref.version}"

    def _held_rsa(self, key: Any, label: str) -> None:
        a = key.get_attributes(
            [
                Attribute.SENSITIVE,
                Attribute.EXTRACTABLE,
                Attribute.NEVER_EXTRACTABLE,
                Attribute.ALWAYS_SENSITIVE,
                Attribute.LOCAL,
            ]
        )
        if not (
            a[Attribute.SENSITIVE]
            and not a[Attribute.EXTRACTABLE]
            and a[Attribute.NEVER_EXTRACTABLE]
            and a[Attribute.ALWAYS_SENSITIVE]
            and a[Attribute.LOCAL]
        ):
            raise _error(f"key {label} could leave the token")
        self._limited(key, label)

    def _limited(self, key: Any, label: str) -> None:
        """The key signs with the two mechanisms only, where the module can say so."""
        try:
            allowed = set(
                key.get_attributes([Attribute.ALLOWED_MECHANISMS])[Attribute.ALLOWED_MECHANISMS]
            )
            recover = key.get_attributes([Attribute.SIGN_RECOVER])[Attribute.SIGN_RECOVER]
        except (PKCS11Error, NotImplementedError, KeyError):
            allowed, recover = set(), True
        if allowed == set(self.NEEDED) and not recover:
            return
        if self.strict:
            raise _error(f"key {label} is not limited to its two signing mechanisms")
        log.warning("key %s is not limited to its two signing mechanisms by the module", label)

    def _pair(self, session: Session, ref: KeyRef) -> tuple[Any, Any]:
        label = self._object(ref)
        try:
            private = session.get_key(ObjectClass.PRIVATE_KEY, KeyType.RSA, label=label)
            public = session.get_key(ObjectClass.PUBLIC_KEY, KeyType.RSA, label=label)
        except NoSuchKey:
            raise _error("key version not available") from None
        except MultipleObjectsReturned:
            raise _error(f"more than one key {label} in the token") from None
        self._held_rsa(private, label)
        return private, public

    async def _run(self, fn: Callable[[Session], T]) -> T:
        try:
            return await asyncio.wait_for(self.token.run(fn), self.TIMEOUT_S)
        except TimeoutError:
            self.failures += 1
            raise _error("the token did not answer in time") from None
        except RegistryError:
            self.failures += 1
            raise

    async def public(self, ref: KeyRef) -> rsa.RSAPublicKey:
        if ref in self._public:
            return self._public[ref]

        def go(s: Session) -> rsa.RSAPublicKey:
            _, public = self._pair(s, ref)
            n = int.from_bytes(public[Attribute.MODULUS], "big")
            e = int.from_bytes(public[Attribute.PUBLIC_EXPONENT], "big")
            key = rsa.RSAPublicNumbers(e, n).public_key()
            if key.key_size != RSA_BITS:
                raise _error("the token returned an unexpected key")
            return key

        self._public[ref] = key = await self._run(go)
        return key

    async def check(self, ref: KeyRef) -> None:
        await self._run(lambda s: self._pair(s, ref))
        await self.public(ref)

    async def sign(self, ref: KeyRef, algorithm: str, message: bytes) -> bytes:
        check_algorithm(algorithm)
        self.calls += 1

        def go(s: Session) -> bytes:
            private, _ = self._pair(s, ref)
            if algorithm == PS256:
                return bytes(
                    private.sign(
                        message,
                        mechanism=Mechanism.SHA256_RSA_PKCS_PSS,
                        mechanism_param=(Mechanism.SHA256, MGF.SHA256, SALT_BYTES),
                    )
                )
            return bytes(private.sign(message, mechanism=Mechanism.SHA256_RSA_PKCS))

        signature = await self._run(go)
        if len(signature) != RSA_BITS // 8:
            raise _error("the token returned no signature")
        return signature

    # --- the ceremony -------------------------------------------------------

    async def latest(self, label: str) -> int:
        """The highest version of `label` in the token; 0 when there is none."""
        pattern = re.compile(rf"^{re.escape(valid_label(label))}\.v(\d+)$")

        def go(s: Session) -> int:
            found = [
                int(m.group(1))
                for obj in s.get_objects({Attribute.CLASS: ObjectClass.PRIVATE_KEY})
                if (m := pattern.match(str(obj[Attribute.LABEL])))
            ]
            return max(found, default=0)

        return await self._run(go)

    async def create_version(self, label: str, version: int) -> KeyRef:
        """Generate the pair in the token; an object of that label is never replaced."""
        ref = KeyRef(label, version)
        name = self._object(ref)

        def go(s: Session) -> None:
            if list(s.get_objects({Attribute.LABEL: name})):
                raise _error(f"a key {name} exists already in the token, nothing created")
            private_template: dict[Any, Any] = {
                Attribute.TOKEN: True,
                Attribute.PRIVATE: True,
                Attribute.SENSITIVE: True,
                Attribute.EXTRACTABLE: False,
                Attribute.SIGN: True,
                Attribute.SIGN_RECOVER: False,
            }
            try:  # a module that cannot limit the mechanisms is not asked twice
                s.generate_keypair(
                    KeyType.RSA,
                    RSA_BITS,
                    label=name,
                    store=True,
                    public_template={Attribute.TOKEN: True},
                    private_template={
                        **private_template,
                        Attribute.ALLOWED_MECHANISMS: list(self.NEEDED),
                    },
                    capabilities=MechanismFlag.SIGN | MechanismFlag.VERIFY,
                )
            except PKCS11Error:
                if list(s.get_objects({Attribute.LABEL: name})):
                    raise
                s.generate_keypair(
                    KeyType.RSA,
                    RSA_BITS,
                    label=name,
                    store=True,
                    public_template={Attribute.TOKEN: True},
                    private_template=private_template,
                    capabilities=MechanismFlag.SIGN | MechanismFlag.VERIFY,
                )
            try:
                self._held_rsa(self._pair(s, ref)[0], name)
            except RegistryError:
                for obj in list(s.get_objects({Attribute.LABEL: name})):
                    obj.destroy()
                raise

        await self._run(go)
        await self.public(ref)
        return ref

    def can_retire(self, ref: KeyRef, *, keep_from: int | None) -> bool:  # noqa: ARG002
        return True

    async def retire(self, ref: KeyRef, *, keep_from: int | None) -> bool:
        """Destroy the pair in the token; the certificate of it is useless afterwards."""
        name = self._object(ref)

        def go(s: Session) -> int:
            objects = list(s.get_objects({Attribute.LABEL: name}))
            for obj in objects:
                obj.destroy()
            return len(objects)

        await self._run(go)  # nothing to destroy: retired before, the step may be repeated
        self._public.pop(ref, None)
        return True
