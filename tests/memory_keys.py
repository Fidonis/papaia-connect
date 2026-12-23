"""RSA signing keys in memory, for the tests only.

The product has no such provider: the provider `file` is refused for the target
`m365`, because a file can be read. These keys stand in for a key service in the
tests of assertion, certificate and ceremony; the providers themselves are
tested against OpenBao and SoftHSM2.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from papaia_connect.assertion_keys import PS256, SALT_BYTES, KeyRef, check_algorithm, key_error


@dataclass
class MemoryRsa:
    """Implements `CeremonyKeys`; records every signature it makes."""

    keys: dict[KeyRef, rsa.RSAPrivateKey] = field(default_factory=dict)
    signed: list[tuple[KeyRef, str, bytes]] = field(default_factory=list)
    down: bool = False

    async def public(self, ref: KeyRef) -> rsa.RSAPublicKey:
        if ref not in self.keys:
            raise key_error("key version not available")
        return self.keys[ref].public_key()

    async def check(self, ref: KeyRef) -> None:
        await self.public(ref)

    async def sign(self, ref: KeyRef, algorithm: str, message: bytes) -> bytes:
        if self.down:
            raise key_error("key service unavailable (sign)")
        check_algorithm(algorithm)
        if ref not in self.keys:
            raise key_error("key version not available")
        self.signed.append((ref, algorithm, message))
        if algorithm == PS256:
            return self.keys[ref].sign(
                message,
                padding.PSS(padding.MGF1(hashes.SHA256()), SALT_BYTES),
                hashes.SHA256(),
            )
        return self.keys[ref].sign(message, padding.PKCS1v15(), hashes.SHA256())

    async def create_version(self, label: str, version: int) -> KeyRef:
        ref = KeyRef(label, version)
        if ref in self.keys:
            raise key_error("exists already")
        self.keys[ref] = rsa.generate_private_key(65537, 2048)
        return ref

    async def retire(self, ref: KeyRef, *, keep_from: int | None) -> bool:
        if ref not in self.keys:
            raise key_error("key version not available")
        del self.keys[ref]
        return True
