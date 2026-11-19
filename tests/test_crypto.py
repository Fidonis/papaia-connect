"""Credentials at rest: AES-256-GCM per account, data keys wrapped by a key provider."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from papaia_connections.crypto import (
    MasterKeys,
    OpenBaoTransit,
    open_values,
    rewrap,
    seal_values,
)
from papaia_connections.model import RegistryError

VALUES = {"password": "pw-1", "username": "anna"}


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def test_values_open_only_for_their_account_and_target(tmp_path: Path) -> None:
    keys = MasterKeys.create(tmp_path, kid="k1")
    env = run(seal_values(keys, "a1", "t1", VALUES))
    assert env.alg == "aes-256-gcm+kwp" and b"pw-1" not in env.ciphertext
    assert run(open_values(keys, env, "t1")) == VALUES
    with pytest.raises(RegistryError):
        run(open_values(keys, env.__class__(**{**env.__dict__, "account_id": "a2"}), "t1"))
    with pytest.raises(RegistryError):
        run(open_values(keys, env, "t2"))


def test_rotation_rewraps_only_the_data_key(tmp_path: Path) -> None:
    keys = MasterKeys.create(tmp_path, kid="k1")
    env = run(seal_values(keys, "a1", "t1", VALUES))
    keys.add("k2", activate=True)
    new = run(rewrap(keys, env))
    assert new.kid == "k2" and new.ciphertext == env.ciphertext and new.wrapped != env.wrapped
    keys.retire("k1")
    assert run(open_values(keys, new, "t1")) == VALUES


def test_a_key_file_readable_by_others_is_refused(tmp_path: Path) -> None:
    keys = MasterKeys.create(tmp_path, kid="k1")
    (tmp_path / "k1.kek").chmod(0o644)
    with pytest.raises(RegistryError) as exc:
        run(seal_values(keys, "a1", "t1", VALUES))
    assert exc.value.code == "CONNECTIONS-KEYS"


def test_the_first_start_creates_a_key_once_and_only_when_allowed(tmp_path: Path) -> None:
    d = tmp_path / "keys"
    d.mkdir()
    first = MasterKeys.open_or_create(d)
    assert (d / f"{first.active}.kek").stat().st_mode & 0o077 == 0
    assert MasterKeys.open_or_create(d).active == first.active
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(RegistryError) as exc:
        MasterKeys.open_or_create(empty, may_create=False)
    assert exc.value.code == "CONNECTIONS-KEYS"


class Bao:
    """Stand-in of an OpenBao Transit engine: encrypt/decrypt with a context."""

    def __init__(self) -> None:
        self.key = AESGCM.generate_key(bit_length=256)
        self.calls: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["X-Vault-Token"] == "bao-token"
        body = json.loads(request.content)
        ctx = base64.b64decode(body["context"])
        self.calls.append(request.url.path)
        if request.url.path.endswith("/encrypt/registry"):
            nonce = b"\x00" * 11 + bytes([len(self.calls)])
            ct = AESGCM(self.key).encrypt(nonce, base64.b64decode(body["plaintext"]), ctx)
            return httpx.Response(
                200,
                json={"data": {"ciphertext": "vault:v1:" + base64.b64encode(nonce + ct).decode()}},
            )
        if request.url.path.endswith("/decrypt/registry"):
            raw = base64.b64decode(body["ciphertext"].removeprefix("vault:v1:"))
            try:
                plain = AESGCM(self.key).decrypt(raw[:12], raw[12:], ctx)
            except Exception:  # noqa: BLE001
                return httpx.Response(
                    400, json={"errors": ["cipher: message authentication failed"]}
                )
            return httpx.Response(
                200, json={"data": {"plaintext": base64.b64encode(plain).decode()}}
            )
        return httpx.Response(404)


def test_openbao_transit_wraps_the_data_keys() -> None:
    bao = Bao()

    async def go() -> None:
        http = httpx.AsyncClient(transport=httpx.MockTransport(bao.handler), base_url="http://bao")
        keys = OpenBaoTransit(http, token="bao-token", key="registry")
        env = await seal_values(keys, "a1", "t1", VALUES)
        assert env.kid == "openbao:registry"
        assert await open_values(keys, env, "t1") == VALUES
        swapped = env.__class__(**{**env.__dict__, "account_id": "a2"})
        with pytest.raises(RegistryError):
            await open_values(keys, swapped, "t1")
        await http.aclose()

    run(go())


def test_an_unreachable_openbao_fails_closed() -> None:
    async def go() -> None:
        def down(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("down")

        http = httpx.AsyncClient(transport=httpx.MockTransport(down), base_url="http://bao")
        keys = OpenBaoTransit(http, token="bao-token", key="registry")
        with pytest.raises(RegistryError) as exc:
            await seal_values(keys, "a1", "t1", VALUES)
        assert exc.value.code == "CONNECTIONS-KEYS"
        await http.aclose()

    run(go())
