"""Key provider and journal marks against a live OpenBao (`make test-live`).

`CONNECTIONS_TEST_BAO_URL` and `CONNECTIONS_TEST_BAO_TOKEN` name the server of
the run; without them the development server of deploy/dev/compose.yaml.
"""

from __future__ import annotations

import asyncio
import os
import uuid

import httpx
import pytest

from papaia_connections.crypto import OpenBaoTransit, open_values, rewrap, seal_values
from papaia_connections.journal import OpenBaoSigner
from papaia_connections.model import RegistryError

pytestmark = pytest.mark.live

BAO = os.environ.get("CONNECTIONS_TEST_BAO_URL", "http://127.0.0.1:56782")
# fixed development value of deploy/dev/compose.yaml unless the run made one
TOKEN = os.environ.get("CONNECTIONS_TEST_BAO_TOKEN", "dev-only-bao")
HEADERS = {"X-Vault-Token": TOKEN}
# A fresh key per run: the in-memory server keeps rotations between runs.
RUN = uuid.uuid4().hex[:8]
DATA_KEY, MARK_KEY = f"registry-{RUN}", f"registry-journal-{RUN}"


def _prepare() -> None:
    try:
        httpx.get(f"{BAO}/v1/sys/health", timeout=2).raise_for_status()
    except httpx.HTTPError:
        pytest.fail(f"no OpenBao on {BAO}; run `make test-live`")
    httpx.post(f"{BAO}/v1/sys/mounts/transit", headers=HEADERS, json={"type": "transit"})
    for name, body in (
        (DATA_KEY, {"type": "aes256-gcm96", "derived": True, "exportable": False}),
        (MARK_KEY, {"type": "hmac", "key_size": 48}),
    ):
        httpx.post(f"{BAO}/v1/transit/keys/{name}", headers=HEADERS, json=body)


def test_data_keys_are_wrapped_by_openbao_and_bound_to_the_account() -> None:
    _prepare()

    async def run() -> None:
        async with httpx.AsyncClient(base_url=BAO) as http:
            keys = OpenBaoTransit(http, token=TOKEN, key=DATA_KEY)
            env = await seal_values(keys, "acc-1", "t-1", {"password": "pw-bao"})
            assert env.wrapped.startswith(b"vault:v1:") and env.kid == f"openbao:{DATA_KEY}"
            assert await open_values(keys, env, "t-1") == {"password": "pw-bao"}
            # the derivation context is the account: another account does not unwrap it
            from dataclasses import replace  # noqa: PLC0415

            with pytest.raises(RegistryError):
                await open_values(keys, replace(env, account_id="acc-2"), "t-1")
            # rotation in OpenBao, then rewrap: same ciphertext, new wrapped key
            await http.post(f"/v1/transit/keys/{DATA_KEY}/rotate", headers=HEADERS)
            again = await rewrap(keys, env)
            assert again.ciphertext == env.ciphertext and again.wrapped.startswith(b"vault:v2:")
            assert await open_values(keys, again, "t-1") == {"password": "pw-bao"}
            bad = OpenBaoTransit(http, token="wrong-token", key=DATA_KEY)  # noqa: S106
            with pytest.raises(RegistryError):
                await seal_values(bad, "acc-1", "t-1", {"password": "x"})

    asyncio.run(run())


def test_journal_marks_come_from_openbao() -> None:
    _prepare()

    async def run() -> None:
        async with httpx.AsyncClient(base_url=BAO) as http:
            signer = OpenBaoSigner(http, token=TOKEN, key=MARK_KEY)
            mark = await signer.mac("a" * 64)
            assert mark.startswith("vault:v1:")
            assert await signer.check("a" * 64, mark)
            assert not await signer.check("b" * 64, mark)

    asyncio.run(run())
