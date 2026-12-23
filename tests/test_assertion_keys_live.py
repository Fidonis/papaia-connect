"""Signing keys of the target m365 against a live OpenBao and PostgreSQL (`make test-live`).

The policies are the committed files of `deploy/openbao`, loaded with the key
name of the run; the tokens carry exactly those policies. The root token of the
run only prepares the mount, the policies and the tokens.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import time
import uuid
from pathlib import Path
from typing import Any

import asyncpg
import httpx
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from memory_store import ephemeral_signer

from papaia_connect.assertion import build_assertion, verify_signature
from papaia_connect.assertion_keys import PS256, RS256, KeyRef, OpenBaoRsa
from papaia_connect.certificate import self_signed_certificate
from papaia_connect.db import DbStore, migrate
from papaia_connect.keyceremony import Ceremony, key_in_use
from papaia_connect.main import key_args, m365_key
from papaia_connect.model import RegistryError

pytestmark = pytest.mark.live

BAO = os.environ.get("CONNECT_TEST_BAO_URL", "http://127.0.0.1:56782")
ROOT = os.environ.get("CONNECT_TEST_BAO_TOKEN", "dev-only-bao")
DSN = os.environ.get(
    "CONNECT_TEST_DB_URL", "postgresql://connect:dev-only-db@127.0.0.1:56732/connect_test"
)
POLICIES = Path(__file__).resolve().parent.parent / "deploy" / "openbao"
TENANT = "00000000-0000-4000-8000-000000000001"
CLIENT = "11111111-2222-4333-8444-555555555555"
EXAMPLE = "m365-example"


class Bao:
    """A key name of this run, its two policies and one token for each."""

    def __init__(self) -> None:
        run = uuid.uuid4().hex[:8]
        self.label = f"m365-t{run}"
        try:
            httpx.get(f"{BAO}/v1/sys/health", timeout=2).raise_for_status()
        except httpx.HTTPError:
            pytest.fail(f"no OpenBao on {BAO}; run `make test-live`")
        self.call("POST", "sys/mounts/transit", {"type": "transit"}, ROOT)  # exists or not
        self.sign_policy, self.manage_policy = f"sign-{run}", f"manage-{run}"
        for policy, name in (
            (self.sign_policy, "connect-m365-sign.hcl"),
            (self.manage_policy, "connect-m365-manage.hcl"),
        ):
            text = (POLICIES / name).read_text().replace(EXAMPLE, self.label)
            status, _ = self.call("PUT", f"sys/policies/acl/{policy}", {"policy": text}, ROOT)
            assert status == 204
        self.sign_token = self._token(self.sign_policy)
        self.manage_token = self._token(self.manage_policy)

    def call(
        self, method: str, path: str, body: dict[str, Any] | None, token: str
    ) -> tuple[int, dict[str, Any]]:
        r = httpx.request(
            method, f"{BAO}/v1/{path}", json=body, headers={"X-Vault-Token": token}, timeout=10
        )
        try:
            data = r.json() if r.content else {}
        except ValueError:
            data = {}
        return r.status_code, data

    def _token(self, policy: str) -> str:
        status, data = self.call(
            "POST",
            "auth/token/create",
            {"policies": [policy], "no_default_policy": True, "ttl": "1h"},
            ROOT,
        )
        assert status == 200
        return str(data["auth"]["client_token"])

    def keys(self, token: str) -> OpenBaoRsa:
        # No kept-alive connection: each test runs several event loops one after the other.
        limits = httpx.Limits(max_keepalive_connections=0)
        return OpenBaoRsa(httpx.AsyncClient(base_url=BAO, limits=limits), token=token)

    def state(self) -> dict[str, Any]:
        status, data = self.call("GET", f"transit/keys/{self.label}", None, ROOT)
        assert status == 200
        return dict(data["data"])


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def _made() -> tuple[Bao, KeyRef]:
    bao = Bao()
    ref = run(bao.keys(bao.manage_token).create_version(bao.label, 1))
    return bao, ref


def test_the_manager_makes_the_key_and_the_service_signs_with_the_explicit_parameters() -> None:
    bao, ref = _made()
    state = bao.state()
    assert state["type"] == "rsa-2048" and state["exportable"] is False
    assert state["allow_plaintext_backup"] is False
    service = bao.keys(bao.sign_token)
    public = run(service.public(ref))
    message = b"header.payload"
    for alg in (PS256, RS256):
        signature = run(service.sign(ref, alg, message))
        assert verify_signature(public, alg, signature, message)
    # PSS with the salt of the hash length, and only that one (the server's default is the largest)
    pss = run(service.sign(ref, PS256, message))
    with pytest.raises(InvalidSignature):
        public.verify(
            pss, message, padding.PSS(padding.MGF1(hashes.SHA256()), 222), hashes.SHA256()
        )
    run(service.check(ref))


def test_an_assertion_from_the_key_service_verifies_with_its_certificate(
    caplog: pytest.LogCaptureFixture,
) -> None:
    bao, ref = _made()
    manager, service = bao.keys(bao.manage_token), bao.keys(bao.sign_token)
    cert = run(self_signed_certificate(manager, ref, "papaia-m365-live"))
    with caplog.at_level(logging.DEBUG):
        for fmt in (PS256, RS256):
            a = run(
                build_assertion(service, ref, cert.der, tenant_id=TENANT, client_id=CLIENT, fmt=fmt)
            )
            assert a.token.count(".") == 2
            # nothing of it, of the signature or of a token, in a log line
            signature = a.token.rsplit(".", 1)[1]
            assert a.token not in caplog.text and signature not in caplog.text
            assert bao.sign_token not in caplog.text and bao.manage_token not in caplog.text


def test_the_second_version_signs_beside_the_first_and_the_retired_one_does_not() -> None:
    bao, one = _made()
    manager, service = bao.keys(bao.manage_token), bao.keys(bao.sign_token)
    two = run(manager.create_version(bao.label, 2))
    assert two == KeyRef(bao.label, 2)
    assert run(service.public(one)).public_numbers() != run(service.public(two)).public_numbers()
    for ref in (one, two):  # both overlap: each signs, each verifies with its own key
        assert verify_signature(
            run(service.public(ref)), PS256, run(service.sign(ref, PS256, b"m")), b"m"
        )
    with pytest.raises(RegistryError, match="is not at version"):
        run(manager.create_version(bao.label, 5))  # not the next one
    removed = run(manager.retire(one, keep_from=2))
    assert removed is True  # blocked and trimmed away
    assert list(bao.state()["keys"]) == ["2"]
    with pytest.raises(RegistryError):
        run(bao.keys(bao.sign_token).sign(one, PS256, b"m"))
    assert verify_signature(
        run(service.public(two)), PS256, run(service.sign(two, PS256, b"m")), b"m"
    )
    with pytest.raises(RegistryError, match="lowest version"):
        run(manager.retire(two, keep_from=None))


def test_the_key_cannot_be_made_exportable_nor_taken_out() -> None:
    bao, _ = _made()
    key = f"transit/keys/{bao.label}"
    # with the token of the service: export, backup and configuration are refused
    for path in ("export/signing-key", "export/encryption-key", "export/hmac-key",
                 "export/public-key", "export/signing-key/1"):  # fmt: skip
        assert bao.call("GET", f"transit/{path}/{bao.label}", None, bao.sign_token)[0] == 403, path
    assert bao.call("GET", f"transit/backup/{bao.label}", None, bao.sign_token)[0] == 403
    for body in (
        {"exportable": True},
        {"allow_plaintext_backup": True},
        {"min_decryption_version": 1},
        {"deletion_allowed": True},
    ):
        assert bao.call("POST", f"{key}/config", body, bao.sign_token)[0] == 403, body
    for tail in ("rotate", "trim", "csr"):
        assert (
            bao.call("POST", f"{key}/{tail}", {"min_available_version": 1}, bao.sign_token)[0]
            == 403
        )
    assert bao.call("DELETE", key, None, bao.sign_token)[0] == 403
    # with the token of the manager: the flag is refused in every shape of the value
    for value in (True, "true", "True", "t", "1", 1):
        for name in ("exportable", "allow_plaintext_backup"):
            status, _ = bao.call("POST", f"{key}/config", {name: value}, bao.manage_token)
            assert status == 403, (name, value)
            assert bao.call("POST", key, {name: value}, bao.manage_token)[0] == 403
    assert (
        bao.call(
            "POST",
            f"transit/keys/{bao.label}-new",
            {"type": "rsa-2048", "exportable": True},
            bao.manage_token,
        )[0]
        == 403
    )
    assert bao.call("POST", f"{key}/config", {"deletion_allowed": True}, bao.manage_token)[0] == 403
    assert bao.call("POST", key, {"type": "aes256-gcm96"}, bao.manage_token)[0] == 403
    # and the manager has no way out of the key either
    for path in ("export/signing-key", "export/public-key"):
        assert bao.call("GET", f"transit/{path}/{bao.label}", None, bao.manage_token)[0] == 403
    for method, path in (
        ("GET", "backup"),
        ("POST", "restore"),
    ):
        assert bao.call(method, f"transit/{path}/{bao.label}", {}, bao.manage_token)[0] in (
            403,
            404,
        )
    assert bao.call("DELETE", key, None, bao.manage_token)[0] == 403
    # the state did not change
    state = bao.state()
    assert state["exportable"] is False and state["allow_plaintext_backup"] is False
    assert state["deletion_allowed"] is False and state["min_decryption_version"] == 1


def test_a_key_that_was_switched_to_exportable_is_refused_by_the_service() -> None:
    bao, ref = _made()
    service = bao.keys(bao.sign_token)
    run(service.check(ref))
    # someone with more than the manager's rights (here the root token) switches it
    assert (
        bao.call("POST", f"transit/keys/{bao.label}/config", {"exportable": True}, ROOT)[0] == 200
    )
    # switching back answers 200 and changes nothing: the key is burned
    bao.call("POST", f"transit/keys/{bao.label}/config", {"exportable": False}, ROOT)
    with pytest.raises(RegistryError, match="can leave the key service"):
        run(service.check(ref))


def test_the_service_policy_allows_one_signature_with_sha256_and_nothing_else() -> None:
    bao, ref = _made()
    path = f"transit/sign/{bao.label}"
    ok = {"input": base64.b64encode(b"m").decode(), "key_version": 1}
    assert bao.call("POST", path, {**ok, "hash_algorithm": "sha2-256"}, bao.sign_token)[0] == 200
    forbidden: list[tuple[str, dict[str, Any]]] = [
        (path, {**ok, "batch_input": [{"input": ok["input"]}] * 3}),
        (path, {**ok, "hash_algorithm": "sha2-512"}),
        (path, {**ok, "hash_algorithm": "sha1", "signature_algorithm": "pkcs1v15"}),
        (path, {**ok, "salt_length": "auto"}),
        (path, {**ok, "salt_length": 20}),
        (path, {**ok, "prehashed": True}),
        (path, {**ok, "marshaling_algorithm": "jws"}),
        (path, {**ok, "context": "eA=="}),
        (f"{path}/sha2-256", ok),
    ]
    for where, body in forbidden:
        assert bao.call("POST", where, body, bao.sign_token)[0] == 403, (where, list(body))
    # the manager signs the certificate with the same limits
    assert (
        bao.call("POST", path, {**ok, "batch_input": [{"input": ok["input"]}]}, bao.manage_token)[0]
        == 403
    )
    del ref


def test_another_key_is_out_of_reach_of_both_tokens() -> None:
    bao, _ = _made()
    other = f"m365-other-{uuid.uuid4().hex[:6]}"
    assert bao.call("POST", f"transit/keys/{other}", {"type": "rsa-2048"}, ROOT)[0] in (200, 204)
    ok = {"input": base64.b64encode(b"m").decode(), "hash_algorithm": "sha2-256"}
    for token in (bao.sign_token, bao.manage_token):
        assert bao.call("POST", f"transit/sign/{other}", ok, token)[0] == 403
        assert bao.call("GET", f"transit/keys/{other}", None, token)[0] == 403
    assert (
        bao.call("POST", f"transit/keys/{other}/config", {"exportable": True}, bao.manage_token)[0]
        == 403
    )


def test_an_unreachable_or_refusing_key_service_fails_closed_and_leaks_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    bao, ref = _made()
    dead = OpenBaoRsa(httpx.AsyncClient(base_url="http://127.0.0.1:9"), token=bao.sign_token)
    started = time.monotonic()
    with caplog.at_level(logging.DEBUG), pytest.raises(RegistryError) as e:
        run(dead.sign(ref, PS256, b"m"))
    assert e.value.code == "CONNECT-KEYS" and time.monotonic() - started < 10
    assert bao.sign_token not in str(e.value) + caplog.text
    wrong = bao.keys("s.not-a-token")
    with caplog.at_level(logging.DEBUG), pytest.raises(RegistryError) as e:
        run(wrong.sign(ref, PS256, b"m"))
    assert str(e.value) == "CONNECT-KEYS: key service refused sign"
    assert "s.not-a-token" not in str(e.value) + caplog.text


def test_the_ceremony_in_the_database_with_the_key_service(
    capsys: pytest.CaptureFixture[str],
) -> None:
    bao = Bao()
    application = f"t{uuid.uuid4().hex[:8]}"
    # the policies of this run name the key of `bao`: the application takes that label
    label = f"m365-{application}"
    for policy, name in (
        (bao.sign_policy, "connect-m365-sign.hcl"),
        (bao.manage_policy, "connect-m365-manage.hcl"),
    ):
        text = (POLICIES / name).read_text().replace(EXAMPLE, label)
        assert bao.call("PUT", f"sys/policies/acl/{policy}", {"policy": text}, ROOT)[0] == 204

    async def go() -> None:
        await migrate(DSN)
        store = await DbStore.connect(DSN)
        signer = ephemeral_signer()
        manager = bao.keys(bao.manage_token)
        try:
            ceremony = Ceremony(store, manager, "openbao", signer)
            who: dict[str, Any] = {"operator": "ops-anna", "reason": "live test", "confirm": True}
            _, cert1 = await ceremony.create_version(application, **who)
            await ceremony.activate(application, 1, **who)
            _, cert2 = await ceremony.create_version(application, **who)
            assert cert1 is not None and cert2 is not None and cert1.sha256 != cert2.sha256
            rows = await store.assertion_keys(application)
            service = bao.keys(bao.sign_token)
            # the service takes the active version by its own certificate; both sign
            for row, cert in zip(rows, (cert1, cert2), strict=True):
                a = await build_assertion(
                    service,
                    KeyRef(row.label, row.version),
                    cert.der,
                    tenant_id=TENANT,
                    client_id=CLIENT,
                )
                assert a.key.version == row.version
            assert key_in_use(rows).version == 1
            await ceremony.activate(application, 2, **who)
            assert key_in_use(await store.assertion_keys(application)).version == 2
            await ceremony.retire(application, 1, **who)
            states = {k.version: k.state for k in await store.assertion_keys(application)}
            assert states == {1: "retired", 2: "active"}
            # a second active version or successor cannot be written, whoever writes
            row = (await store.assertion_keys(application))[1]
            from dataclasses import replace  # noqa: PLC0415

            with pytest.raises(asyncpg.UniqueViolationError):
                await store.put_assertion_key(replace(row, version=9, state="active"))
            journal = [
                e for e in await store.journal() if e.facts.get("application") == application
            ]
            assert [e.kind for e in journal] == [
                "m365.key.created",
                "m365.key.activated",
                "m365.key.created",
                "m365.key.activated",
                "m365.key.retired",
            ]
            assert all(e.actor == "ops-anna" for e in journal)
            ok = [e for e in journal if e.v == 2]
            assert len(ok) == 5 and all([await signer.check(e.digest, e.mac) for e in ok])
            text = repr([e.facts for e in journal])
            assert "PRIVATE" not in text and bao.manage_token not in text
            # the command prints public data
            parsed = key_args(["certificate", application, "2"])
            assert parsed is not None
            assert await m365_key(store, signer, None, "openbao", parsed) == 0
        finally:
            await store.pool.close()

    run(go())
    out = capsys.readouterr().out
    assert "-----BEGIN CERTIFICATE-----" in out and bao.manage_token not in out


def test_the_service_login_reads_the_key_versions_and_writes_none() -> None:
    from test_db_live import _service_login  # noqa: PLC0415 - the helper of the database suite

    async def go() -> None:
        svc = await asyncpg.connect(await _service_login())
        try:
            assert await svc.fetchval("SELECT count(*) FROM assertion_keys") >= 0
            for sql in (
                "INSERT INTO assertion_keys (application, version, label, provider, state,"
                " certificate, thumbprint_sha256, thumbprint_sha1, not_after)"
                " VALUES ('x', 1, 'x', 'openbao', 'active', '-----BEGIN CERTIFICATE-----',"
                " 'a', 'b', now())",
                "UPDATE assertion_keys SET state = 'retired'",
                "DELETE FROM assertion_keys",
            ):
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    await svc.execute(sql)
        finally:
            await svc.close()

    run(go())


def test_the_command_runs_from_the_environment_with_both_tokens(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`m365-key` as the container runs it: environment variables, owner login, manager token."""
    from papaia_connect.main import command  # noqa: PLC0415

    bao = Bao()
    application = f"t{uuid.uuid4().hex[:8]}"
    label = f"m365-{application}"
    for policy, name in (
        (bao.sign_policy, "connect-m365-sign.hcl"),
        (bao.manage_policy, "connect-m365-manage.hcl"),
    ):
        text = (POLICIES / name).read_text().replace(EXAMPLE, label)
        assert bao.call("PUT", f"sys/policies/acl/{policy}", {"policy": text}, ROOT)[0] == 204
    # the key of the journal marks of this run, and the files of the three tokens
    mark_key = f"journal-{uuid.uuid4().hex[:8]}"
    assert bao.call("POST", f"transit/keys/{mark_key}", {"type": "hmac", "key_size": 48}, ROOT)[
        0
    ] in (
        200,
        204,
    )
    files = {}
    for name, value in (("marks", ROOT), ("manager", bao.manage_token)):
        files[name] = tmp_path / name
        files[name].write_text(value)
        files[name].chmod(0o600)
    env = {
        "CONNECT_KEY_PROVIDER": "openbao",
        "CONNECT_OPENBAO_URL": BAO,
        "CONNECT_OPENBAO_TOKEN_FILE": str(files["marks"]),
        "CONNECT_OPENBAO_JOURNAL_KEY": mark_key,
        "CONNECT_M365_MANAGER_TOKEN_FILE": str(files["manager"]),
        "CONNECT_MIGRATE_DB_URL": DSN,
    }
    asyncio.run(migrate(DSN))
    assert command(["m365-key", "create", application], env) == 0
    assert "to carry it out" in capsys.readouterr().out
    assert command(["m365-key", "list", application], env) == 0
    assert capsys.readouterr().out == ""  # the dry run made nothing
    confirm = ["--confirm", "--operator", "ops-anna", "--reason", "end to end"]
    assert command(["m365-key", "create", application, *confirm], env) == 0
    out = capsys.readouterr().out
    assert "x5t#S256:" in out and "BEGIN CERTIFICATE" in out
    assert command(["m365-key", "activate", application, "1", *confirm], env) == 0
    assert command(["m365-key", "list", application], env) == 0
    assert f"{application} v1 active openbao {label}" in capsys.readouterr().out
    # a wrong manager token ends in a clear refusal, without the token
    files["manager"].write_text("s.wrong-manager-token")
    assert command(["m365-key", "create", application, *confirm], env) == 1
    printed = capsys.readouterr().out
    assert "not done: CONNECT-KEYS" in printed and "s.wrong-manager-token" not in printed
    # the provider file cannot make signing keys
    assert (
        command(["m365-key", "create", application], {**env, "CONNECT_KEY_PROVIDER": "file"}) == 1
    )
    assert "file cannot hold signing keys" in capsys.readouterr().out
