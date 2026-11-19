"""Key provider and journal marks against a live OpenBao (development compose)."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from papaia_connections.crypto import OpenBaoTransit, open_values, rewrap, seal_values
from papaia_connections.journal import OpenBaoSigner
from papaia_connections.model import RegistryError

pytestmark = pytest.mark.live

BAO = "http://127.0.0.1:56782"
TOKEN = "dev-only-bao"  # noqa: S105 - fixed development value of deploy/dev
HEADERS = {"X-Vault-Token": TOKEN}


def _prepare() -> None:
    try:
        httpx.get(f"{BAO}/v1/sys/health", timeout=2).raise_for_status()
    except httpx.HTTPError:
        pytest.fail("OpenBao of deploy/dev does not run on 127.0.0.1:56782")
    httpx.post(f"{BAO}/v1/sys/mounts/transit", headers=HEADERS, json={"type": "transit"})
    for name, body in (
        ("registry", {"type": "aes256-gcm96", "derived": True, "exportable": False}),
        ("registry-journal", {"type": "hmac", "key_size": 48}),
    ):
        httpx.post(f"{BAO}/v1/transit/keys/{name}", headers=HEADERS, json=body)


def test_data_keys_are_wrapped_by_openbao_and_bound_to_the_account() -> None:
    _prepare()

    async def run() -> None:
        async with httpx.AsyncClient(base_url=BAO) as http:
            keys = OpenBaoTransit(http, token=TOKEN, key="registry")
            env = await seal_values(keys, "acc-1", "t-1", {"password": "pw-bao"})
            assert env.wrapped.startswith(b"vault:v1:") and env.kid == "openbao:registry"
            assert await open_values(keys, env, "t-1") == {"password": "pw-bao"}
            # the derivation context is the account: another account does not unwrap it
            from dataclasses import replace  # noqa: PLC0415

            with pytest.raises(RegistryError):
                await open_values(keys, replace(env, account_id="acc-2"), "t-1")
            # rotation in OpenBao, then rewrap: same ciphertext, new wrapped key
            await http.post("/v1/transit/keys/registry/rotate", headers=HEADERS)
            again = await rewrap(keys, env)
            assert again.ciphertext == env.ciphertext and again.wrapped.startswith(b"vault:v2:")
            assert await open_values(keys, again, "t-1") == {"password": "pw-bao"}
            bad = OpenBaoTransit(http, token="wrong-token", key="registry")  # noqa: S106
            with pytest.raises(RegistryError):
                await seal_values(bad, "acc-1", "t-1", {"password": "x"})

    asyncio.run(run())


def test_journal_marks_come_from_openbao() -> None:
    _prepare()

    async def run() -> None:
        async with httpx.AsyncClient(base_url=BAO) as http:
            signer = OpenBaoSigner(http, token=TOKEN, key="registry-journal")
            mark = await signer.mac("a" * 64)
            assert mark.startswith("vault:v1:")
            assert await signer.check("a" * 64, mark)
            assert not await signer.check("b" * 64, mark)

    asyncio.run(run())
