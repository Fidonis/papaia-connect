"""RSA signing keys for client assertions, held by a key service.

A second interface next to `KeyProvider` (wrapping) and `Signer` (journal
marks). It has two parts with different holders:

- `AssertionKeys` is the service part: sign and read the public key of a key
  version. The running registry holds nothing else, and neither provider
  offers more to it than that.
- `CeremonyKeys` is the part of the operator's command (`m365-key`): make a
  key version, retire one. It needs credentials the service never has.

The private key never exists outside the key service. `OpenBaoRsa` signs
with the Transit engine, `hsm.Pkcs11Rsa` in a PKCS#11 token. The provider
`file` cannot hold such a key and is refused.

Every call fails closed: an unreachable or refusing key service ends in
`CONNECT-KEYS` after a bounded time, there is no local fallback, and the
text names the operation only, never a token, a signature or a key value.
"""

from __future__ import annotations

import base64
import logging
import re
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from papaia_connect.model import RegistryError

log = logging.getLogger("papaia_connect.keys")

PS256, RS256 = "PS256", "RS256"
ALGORITHMS = (PS256, RS256)
RSA_BITS = 2048
# The salt of PS256 is as long as the hash (RFC 7518 section 3.5).
SALT_BYTES = 32
LABEL = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
TIMEOUT_S = 3.0
# A read is tried once more. A signature only when the connection was never made
# (then the key service cannot have signed); a write is never repeated.
ATTEMPTS = 2
RETRY_STATUS = frozenset({502, 503, 504})


def key_error(detail: str) -> RegistryError:
    return RegistryError("CONNECT-KEYS", detail)


def valid_label(label: str) -> str:
    if not isinstance(label, str) or not LABEL.fullmatch(label):
        raise key_error("invalid key label")
    return label


@dataclass(frozen=True)
class KeyRef:
    """One version of a signing key: the label of the key and its version.

    The version is always passed explicitly, never "latest": a certificate
    belongs to one version, and so does its thumbprint in the header.
    """

    label: str
    version: int

    def __post_init__(self) -> None:
        valid_label(self.label)
        if not isinstance(self.version, int) or self.version < 1:
            raise key_error("invalid key version")


class AssertionKeys(Protocol):
    """The part of the running service."""

    async def public(self, ref: KeyRef) -> rsa.RSAPublicKey: ...

    async def sign(self, ref: KeyRef, algorithm: str, message: bytes) -> bytes:
        """The signature of `message`: PS256 (PSS, MGF1 SHA-256, salt of 32 bytes) or
        RS256 (PKCS#1 v1.5), both over SHA-256, always with these parameters."""
        ...

    async def check(self, ref: KeyRef) -> None:
        """Raises unless the key is still one that cannot leave the key service."""
        ...


class CeremonyKeys(AssertionKeys, Protocol):
    """The part of the operator's command."""

    async def latest(self, label: str) -> int:
        """The highest version of `label` that exists in the key service; 0 when there is none."""
        ...

    async def create_version(self, label: str, version: int) -> KeyRef:
        """A new key pair in the key service; `version` must be the next one of `label`."""
        ...

    def can_retire(self, ref: KeyRef, *, keep_from: int | None) -> bool:
        """Whether the key service can make this version unusable (Transit: only the lowest)."""
        ...

    async def retire(self, ref: KeyRef, *, keep_from: int | None) -> bool:
        """Make the version unusable; True when it is removed, False when only blocked.

        `keep_from` is the lowest version that stays (Transit blocks everything below it).
        """
        ...


def check_algorithm(algorithm: str) -> str:
    if algorithm not in ALGORITHMS:
        raise key_error("unknown signature algorithm")
    return algorithm


def public_from_pem(pem: str) -> rsa.RSAPublicKey:
    try:
        key = serialization.load_pem_public_key(pem.encode())
    except ValueError:
        raise key_error("the key service returned no public key") from None
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != RSA_BITS:
        raise key_error("the key service returned an unexpected key")
    return key


class OpenBaoRsa:
    """RSA keys in the Transit engine of OpenBao (or a compatible server).

    The token is the one of the service (`OpenBaoRsa` signs and reads the key
    and nothing else) or the one of the manager (the ceremony); the policies
    under `deploy/openbao` give each exactly its part. Protection against a
    key that was made exportable is the manager's policy, not the flag: `check`
    refuses a key that shows the flag, but cannot know about one that was
    exported while it showed `false`.
    """

    def __init__(self, http: httpx.AsyncClient, *, token: str, mount: str = "transit") -> None:
        self.http, self._token, self.mount = http, token, mount
        self.failures = 0
        self.calls = 0  # requests started, visible to a caller that counts signatures
        self.renew_failures = 0
        self.token_ttl = 0.0  # seconds left after the last renewal, 0 until one succeeded
        self._public: dict[KeyRef, rsa.RSAPublicKey] = {}

    async def renew_self(self) -> float:
        """Renew the token of this service (`auth/token/renew-self`); the seconds it lives now.

        The token is created periodic (`-period`) with the service policy, which allows
        exactly this path. A refusal or an outage raises `CONNECT-KEYS` and is counted;
        the text holds no token.
        """
        try:
            r = await self.http.post(
                "/v1/auth/token/renew-self",
                json={},
                headers={"X-Vault-Token": self._token},
                timeout=TIMEOUT_S,
            )
            auth = r.json().get("auth") if r.status_code == 200 else None  # noqa: PLR2004
        except (httpx.HTTPError, ValueError, AttributeError) as exc:
            self.renew_failures += 1
            log.warning("token renewal failed: %s", type(exc).__name__)
            raise key_error("the token of the key service could not be renewed") from None
        ttl = auth.get("lease_duration") if isinstance(auth, dict) else None
        if not isinstance(ttl, int | float) or isinstance(ttl, bool) or ttl < 0:
            self.renew_failures += 1
            log.warning("token renewal refused status=%d", r.status_code)
            raise key_error("the token of the key service could not be renewed")
        self.token_ttl = float(ttl)
        return self.token_ttl

    async def _call(
        self,
        op: str,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        retry: str = "never",
    ) -> tuple[int, dict[str, Any]]:
        """(status, data) of an answer; raises CONNECT-KEYS when the service does not answer.

        `retry` is `read` (a read: any failure, once more), `connect` (a signature:
        only when the connection was never made, so nothing can have been signed) or
        `never` (every write: whether it ran is unknown after a failure, so the
        caller looks, never repeats). The text holds `op` only, no token, no value.
        """
        attempts = ATTEMPTS if retry != "never" else 1
        self.calls += 1
        status = 0
        for _ in range(attempts):
            try:
                r = await self.http.request(
                    method,
                    f"/v1/{self.mount}/{path}",
                    json=body,
                    headers={"X-Vault-Token": self._token},
                    timeout=TIMEOUT_S,
                )
            except httpx.HTTPError as exc:
                status = 0
                log.warning("key service did not answer op=%s error=%s", op, type(exc).__name__)
                if retry == "read" or (
                    retry == "connect"
                    and isinstance(exc, httpx.ConnectError | httpx.ConnectTimeout)
                ):
                    continue
                break
            status = r.status_code
            if status in RETRY_STATUS and retry == "read":
                log.warning("key service unavailable op=%s status=%d", op, status)
                continue
            try:
                payload = r.json() if r.content else {}
            except ValueError:
                payload = {}
            data = payload.get("data") if isinstance(payload, dict) else None
            return status, data if isinstance(data, dict) else {}
        self.failures += 1
        raise key_error(f"key service unavailable ({op})")

    async def _ok(
        self,
        op: str,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        answer: bool = True,
        retry: str = "never",
    ) -> dict[str, Any]:
        """The data of a 200 answer; with `answer=False` a write that may answer 204 as well."""
        status, data = await self._call(op, method, path, body, retry=retry)
        if status not in ((200,) if answer else (200, 204)) or (answer and not data):
            self.failures += 1
            log.warning("key service refused op=%s status=%d", op, status)
            raise key_error(f"key service refused {op}")
        return data

    async def _key(self, op: str, label: str) -> dict[str, Any]:
        return await self._ok(op, "GET", f"keys/{valid_label(label)}", retry="read")

    async def public(self, ref: KeyRef) -> rsa.RSAPublicKey:
        if ref in self._public:
            return self._public[ref]
        data = await self._key("read key", ref.label)
        entry = (data.get("keys") or {}).get(str(ref.version))
        if (
            data.get("type") != f"rsa-{RSA_BITS}"
            or not isinstance(entry, dict)
            or int(data.get("min_decryption_version") or 1) > ref.version
        ):
            raise key_error("key version not available")
        self._public[ref] = key = public_from_pem(str(entry.get("public_key", "")))
        return key

    async def check(self, ref: KeyRef) -> None:
        data = await self._key("read key", ref.label)
        if data.get("exportable") is not False or data.get("allow_plaintext_backup") is not False:
            raise key_error(f"key {ref.label} can leave the key service")
        # An imported key comes from material somebody else knew; a key that rotates
        # by itself would undo the versions of the ceremony.
        if data.get("imported_key") is not False or data.get("auto_rotate_period") not in (0, None):
            raise key_error(f"key {ref.label} was not made here or rotates by itself")
        await self.public(ref)

    async def sign(self, ref: KeyRef, algorithm: str, message: bytes) -> bytes:
        # Every parameter is set here, none is left to the default of the
        # server: its default is PSS with the largest salt, which Entra
        # does not take. The message goes in the body, never in the path,
        # and there is no `batch_input`.
        body: dict[str, Any] = {
            "input": base64.b64encode(message).decode(),
            "hash_algorithm": "sha2-256",
            "key_version": ref.version,
        }
        if check_algorithm(algorithm) == PS256:
            body |= {"signature_algorithm": "pss", "salt_length": "hash"}
        else:
            body["signature_algorithm"] = "pkcs1v15"
        data = await self._ok("sign", "POST", f"sign/{ref.label}", body, retry="connect")
        prefix, _, blob = str(data.get("signature", "")).partition(f"vault:v{ref.version}:")
        if prefix or not blob:
            raise key_error("the key service signed with another version")
        try:
            signature = base64.b64decode(blob, validate=True)
        except ValueError:
            raise key_error("the key service returned no signature") from None
        if len(signature) != RSA_BITS // 8:
            raise key_error("the key service returned no signature")
        return signature

    # --- the ceremony: a manager's token only -------------------------------

    async def latest(self, label: str) -> int:
        valid_label(label)
        status, data = await self._call("read key", "GET", f"keys/{label}", retry="read")
        if status == 404 or (status == 200 and not data):  # noqa: PLR2004
            return 0
        if status != 200:  # noqa: PLR2004
            self.failures += 1
            raise key_error("key service refused read key")
        return int(data.get("latest_version", 0))

    async def create_version(self, label: str, version: int) -> KeyRef:
        """The first version creates the key (`exportable` stays at its default, false),
        every further one rotates it; the key is read back and must show what is expected."""
        valid_label(label)
        status, data = await self._call("read key", "GET", f"keys/{label}", retry="read")
        if version == 1:
            if status == 200 and data:  # noqa: PLR2004
                raise key_error(f"key {label} exists already, nothing created")
            # `exportable` and `allow_plaintext_backup` are not sent: the manager's
            # policy forbids the parameters in any value, and false is the default.
            await self._ok(
                "create key", "POST", f"keys/{label}", {"type": f"rsa-{RSA_BITS}"}, answer=False
            )
        else:
            if status != 200 or int(data.get("latest_version", 0)) != version - 1:  # noqa: PLR2004
                raise key_error(f"key {label} is not at version {version - 1}")
            await self._ok("rotate key", "POST", f"keys/{label}/rotate", answer=False)
        ref = KeyRef(label, version)
        data = await self._key("read key", label)
        if int(data.get("latest_version", 0)) != version:
            raise key_error(f"key {label} is not at version {version}")
        await self.check(ref)
        return ref

    def can_retire(self, ref: KeyRef, *, keep_from: int | None) -> bool:
        return keep_from is not None and keep_from > ref.version

    async def retire(self, ref: KeyRef, *, keep_from: int | None) -> bool:
        """Block every version below `keep_from`, then try to trim them away.

        Transit blocks by a floor, so only the lowest version can be retired.
        """
        if keep_from is None or keep_from <= ref.version:
            raise key_error("a Transit key retires its lowest version, the next one stays")
        # `trim` needs the floor of encryption set as well.
        await self._ok(
            "retire key",
            "POST",
            f"keys/{ref.label}/config",
            {"min_decryption_version": keep_from, "min_encryption_version": keep_from},
            answer=False,
        )
        self._public.pop(ref, None)
        # `trim` is not known to work on every server; a version that stays is blocked.
        try:
            status, _ = await self._call(
                "trim key", "POST", f"keys/{ref.label}/trim", {"min_available_version": keep_from}
            )
        except RegistryError:
            return False
        return status in (200, 204)
