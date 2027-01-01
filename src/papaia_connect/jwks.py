"""The signing keys of an identity provider by key id, fetched with care."""

from __future__ import annotations

import time
from typing import Any, Protocol

import httpx
import jwt

FETCH_TIMEOUT_S = 3.0


class Keys(Protocol):
    async def key(self, kid: str) -> Any: ...


class Jwks:
    """The identity provider's signing keys by key id."""

    def __init__(self, url: str, http: httpx.AsyncClient, *, min_refresh_s: float = 60.0) -> None:
        self.url, self.http, self.min_refresh_s = url, http, min_refresh_s
        self.keys: dict[str, Any] = {}
        self.last_fetch = 0.0

    async def _refresh(self) -> None:
        if time.monotonic() - self.last_fetch < self.min_refresh_s and self.keys:
            return
        self.last_fetch = time.monotonic()
        try:
            r = await self.http.get(self.url, timeout=FETCH_TIMEOUT_S)
            r.raise_for_status()
            found = jwt.PyJWKSet.from_dict(r.json())
        except (httpx.HTTPError, ValueError, jwt.PyJWTError):
            return  # keep the last good set
        self.keys = {k.key_id: k.key for k in found.keys if k.key_id}

    async def key(self, kid: str) -> Any:
        if kid not in self.keys:
            await self._refresh()
        return self.keys.get(kid)


__all__ = ["Jwks", "Keys"]
