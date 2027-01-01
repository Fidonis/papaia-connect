"""Validation of the id token Microsoft returns for a code, and of the token of the platform.

A token is accepted only when its signature checks against the key set of the issuer (RS256
only), its issuer, audience, nonce and times fit, and, for Microsoft, the tenant is the one of
the application. What is returned are the claims the registry needs; the display text is for
the person to read once and is bounded.
"""

from __future__ import annotations

import hmac
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Protocol

import jwt

from papaia_connect.assertion import GUID, LOGIN_HOST

LEEWAY_S = 60
DISPLAY_MAX = 120
PRINTABLE = re.compile(r"^[^\x00-\x1f\x7f]*$")
# Control characters and line or paragraph separators, and the characters that change the
# direction of text around them (overrides, embeddings, isolates) or show nothing and need no
# script (zero width space, word joiner, byte order mark, invisible operators, fillers, annotation
# marks, tag characters). The flag of England is tag characters and goes too, on purpose.
# The joiners and non-joiners, the direction marks and the soft hyphen stay: scripts need them.
UNSAFE_CATEGORIES = frozenset({"Cc", "Zl", "Zp"})
UNSAFE_CHARACTERS = frozenset(
    {chr(c) for c in range(0x202A, 0x202F)}
    | {chr(c) for c in range(0x2066, 0x206A)}
    | {chr(c) for c in range(0x2060, 0x2070)}
    | {chr(c) for c in range(0xFFF9, 0xFFFC)}
    | {chr(c) for c in range(0xE0000, 0xE0080)}
    | {chr(c) for c in (0x200B, 0x2060, 0xFEFF, 0x3164, 0x115F, 0x1160, 0xFFA0, 0x180E, 0x2800)}
)


def _safe_text(value: str) -> bool:
    return PRINTABLE.fullmatch(value) is not None and not any(
        c in UNSAFE_CHARACTERS or unicodedata.category(c) in UNSAFE_CATEGORIES for c in value
    )


class IdTokenError(Exception):
    """Why a token was refused: a short reason for the log, never a claim."""


class KeyFinder(Protocol):
    async def __call__(self, kid: str) -> Any: ...


@dataclass(frozen=True)
class MicrosoftIdentity:
    tenant_id: str
    object_id: str
    guest: bool
    display: str


def _display(claims: dict[str, Any]) -> str:
    parts = []
    for name in ("name", "preferred_username"):
        value = claims.get(name)
        if isinstance(value, str) and value and _safe_text(value):
            parts.append(value[:DISPLAY_MAX])
    return " ".join(parts)


async def _decode(
    token: str, keys: KeyFinder, *, issuer: str, audience: str, algorithms: list[str]
) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") not in algorithms:
            raise IdTokenError("algorithm")
        key = await keys(str(header.get("kid", "")))
        if key is None:
            raise IdTokenError("key")
        claims = jwt.decode(
            token,
            key,
            algorithms=algorithms,
            issuer=issuer,
            audience=audience,
            leeway=LEEWAY_S,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except IdTokenError:
        raise
    except (jwt.PyJWTError, ValueError):
        raise IdTokenError("token") from None
    if not isinstance(claims, dict):
        raise IdTokenError("token")
    return claims


def _nonce_ok(claims: dict[str, Any], nonce_digest: str, digest: Any) -> bool:
    value = claims.get("nonce")
    return isinstance(value, str) and hmac.compare_digest(digest(value), nonce_digest)


async def validate_microsoft(
    token: str,
    keys: KeyFinder,
    *,
    tenant_id: str,
    client_id: str,
    nonce_digest: str,
    digest: Any,
) -> MicrosoftIdentity:
    """The `tid` and `oid` of an id token for this application and this nonce."""
    if not GUID.fullmatch(tenant_id):
        raise IdTokenError("tenant")
    issuer = f"https://{LOGIN_HOST}/{tenant_id}/v2.0"
    claims = await _decode(token, keys, issuer=issuer, audience=client_id, algorithms=["RS256"])
    if not _nonce_ok(claims, nonce_digest, digest):
        raise IdTokenError("nonce")
    tid, oid = claims.get("tid"), claims.get("oid")
    if not isinstance(tid, str) or tid.lower() != tenant_id:
        raise IdTokenError("tenant")
    if not isinstance(oid, str) or not GUID.fullmatch(oid.lower()):
        raise IdTokenError("oid")
    idp = claims.get("idp")
    name = claims.get("preferred_username")
    guest = (
        (isinstance(idp, str) and idp != issuer)
        or claims.get("acct") == 1
        or (isinstance(name, str) and "#EXT#" in name)
    )
    return MicrosoftIdentity(tenant_id, oid.lower(), bool(guest), _display(claims))


async def validate_platform(
    token: str,
    keys: KeyFinder,
    *,
    issuer: str,
    client_id: str,
    nonce_digest: str,
    digest: Any,
) -> str:
    """The `sub` of the id token of the platform's identity provider."""
    claims = await _decode(
        token,
        keys,
        issuer=issuer,
        audience=client_id,
        algorithms=["RS256", "PS256", "ES256"],
    )
    if not _nonce_ok(claims, nonce_digest, digest):
        raise IdTokenError("nonce")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        raise IdTokenError("sub")
    return sub
