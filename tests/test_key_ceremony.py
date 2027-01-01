"""The key ceremony: steps, states, journal, refusals (in memory)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from memory_keys import MemoryRsa
from memory_store import MemoryStore, ephemeral_signer

from papaia_connect.assertion import build_assertion
from papaia_connect.assertion_keys import RS256, KeyRef
from papaia_connect.certificate import load_certificate
from papaia_connect.journal import verify_journal
from papaia_connect.keyceremony import (
    Ceremony,
    key_in_use,
    label_of,
    ref_of,
    signing_versions,
)
from papaia_connect.main import (
    KEY_USAGE,
    assertion_keys_from_env,
    key_args,
    m365_key,
    m365_key_command,
)
from papaia_connect.model import RegistryError

TENANT = "00000000-0000-4000-8000-000000000001"
CLIENT = "11111111-2222-4333-8444-555555555555"
APP = "acme"
WHO: dict[str, Any] = {
    "operator": "ops-anna",
    "reason": "first key of the application",
    "confirm": True,
}


def run(coro: Any) -> Any:
    return asyncio.run(coro)


class World:
    def __init__(self) -> None:
        self.store = MemoryStore()
        self.keys = MemoryRsa()
        self.signer = ephemeral_signer()
        self.ceremony = Ceremony(self.store, self.keys, "openbao", self.signer)

    def go(self, step: str, *args: Any, **kw: Any) -> Any:
        return run(getattr(self.ceremony, step)(*args, **{**WHO, **kw}))

    def states(self) -> dict[int, str]:
        return {k.version: k.state for k in run(self.store.assertion_keys(APP))}

    def journal(self) -> list[Any]:
        return [e for e in run(self.store.journal()) if e.kind.startswith("m365.")]


def test_a_dry_run_changes_nothing_and_says_what_it_would_do() -> None:
    w = World()
    step, cert = run(w.ceremony.create_version(APP))
    assert cert is None and step.version == 1 and "would make version 1" in step.lines[0]
    assert run(w.store.assertion_keys()) == [] and w.keys.keys == {} and w.journal() == []
    assert w.store.audit_rows == []


def test_creating_a_version_makes_key_certificate_state_journal_and_audit_row() -> None:
    w = World()
    step, cert = w.go("create_version", APP)
    assert step.version == 1 and cert is not None
    (key,) = run(w.store.assertion_keys(APP))
    assert (key.label, key.version, key.state, key.provider) == (
        "m365-acme",
        1,
        "successor",
        "openbao",
    )
    assert key.thumbprint_sha256 == cert.sha256 and key.certificate == cert.pem
    parsed = x509.load_pem_x509_certificate(key.certificate.encode())
    assert parsed.subject.rfc4514_string() == "CN=m365-connect-acme"
    (entry,) = w.journal()
    assert entry.kind == "m365.key.created" and entry.actor == "ops-anna"
    assert entry.facts == {
        "application": APP,
        "label": "m365-acme",
        "version": 1,
        "generation": 1,
        "key_version": 1,
        "thumbprint_sha256": cert.sha256,
        "provider": "openbao",
        "not_after": cert.not_after.date().isoformat(),
        "reason": "first key of the application",
    }
    assert len(w.store.audit_rows) == 1
    assert run(verify_journal(run(w.store.journal()), w.signer)) == (True, 1)


def test_rotation_with_two_overlapping_keys_switches_without_an_outage() -> None:
    w = World()
    w.go("create_version", APP)
    w.go("activate", APP, 1)
    w.go("create_version", APP)
    assert w.states() == {1: "active", 2: "successor"}
    # both sign: an assertion with each, while version 1 is the one in use
    rows = run(w.store.assertion_keys(APP))
    assert [k.version for k in signing_versions(rows)] == [1, 2]
    der = {k.version: load_certificate(k.certificate).der for k in rows}
    for version in (1, 2):
        row = rows[version - 1]
        a = run(
            build_assertion(
                w.keys,
                ref_of(row),
                der[version],
                tenant_id=TENANT,
                client_id=CLIENT,
            )
        )
        assert a.key == KeyRef(label_of(APP), version)
    assert key_in_use(rows).version == 1
    # switch: the service takes version 2 at once, version 1 still signs
    w.go("activate", APP, 2, reason="customer uploaded the new certificate")
    rows = run(w.store.assertion_keys(APP))
    assert w.states() == {1: "previous", 2: "active"} and key_in_use(rows).version == 2
    assert [k.version for k in signing_versions(rows)] == [1, 2]
    run(
        build_assertion(
            w.keys,
            ref_of(rows[0]),
            der[1],
            tenant_id=TENANT,
            client_id=CLIENT,
            fmt=RS256,
        )
    )
    # undo: the switch back is a step like the first
    w.go("activate", APP, 1)
    assert w.states() == {1: "active", 2: "previous"}
    w.go("activate", APP, 2)
    # the old one goes, the new one stays
    w.go("retire", APP, 1)
    assert w.states() == {1: "retired", 2: "active"}
    assert [k.version for k in signing_versions(run(w.store.assertion_keys(APP)))] == [2]
    assert KeyRef("m365-acme", 1) not in w.keys.keys  # the key service dropped it


def test_every_step_writes_one_entry_with_registry_facts_and_no_key_material() -> None:
    w = World()
    w.go("create_version", APP)
    w.go("activate", APP, 1)
    w.go("create_version", APP)
    run(w.ceremony.request(APP, 2, **WHO))
    w.go("activate", APP, 2)
    w.go("retire", APP, 1)
    kinds = [e.kind for e in w.journal()]
    assert kinds == [
        "m365.key.created",
        "m365.key.activated",
        "m365.key.created",
        "m365.csr.issued",
        "m365.key.activated",
        "m365.key.retired",
    ]
    assert len(w.store.audit_rows) == 6
    assert {e.actor for e in w.journal()} == {"ops-anna"}
    text = json.dumps([e.facts for e in w.journal()])
    assert "PRIVATE" not in text and "BEGIN" not in text
    allowed = {
        "application", "label", "version", "thumbprint_sha256", "provider",
        "not_after", "reason", "previous_version", "removed", "db_only",
        "generation", "key_version",
    }  # fmt: skip
    for e in w.journal():
        assert set(e.facts) <= allowed
    assert run(verify_journal(run(w.store.journal()), w.signer))[0]


def test_the_active_version_is_never_retired_or_made_active_twice() -> None:
    w = World()
    w.go("create_version", APP)
    w.go("activate", APP, 1)
    with pytest.raises(RegistryError, match="active, it cannot be retired"):
        w.go("retire", APP, 1)
    with pytest.raises(RegistryError, match="cannot be activated"):
        w.go("activate", APP, 1)
    with pytest.raises(RegistryError):
        w.go("activate", APP, 7)
    assert w.states() == {1: "active"}


def test_a_retired_version_cannot_come_back() -> None:
    w = World()
    w.go("create_version", APP)
    w.go("activate", APP, 1)
    w.go("create_version", APP)
    w.go("retire", APP, 2)
    assert w.states() == {1: "active", 2: "retired"}
    with pytest.raises(RegistryError, match="retired"):
        w.go("activate", APP, 2)
    with pytest.raises(RegistryError, match="retired"):
        w.go("retire", APP, 2)
    with pytest.raises(RegistryError):
        run(w.ceremony.request(APP, 2, **WHO))


def test_at_most_two_versions_sign_and_one_successor_exists() -> None:
    w = World()
    w.go("create_version", APP)
    with pytest.raises(RegistryError, match="successor exists"):
        w.go("create_version", APP)
    w.go("activate", APP, 1)
    w.go("create_version", APP)
    with pytest.raises(RegistryError, match="two versions sign"):
        w.go("create_version", APP)
    assert sorted(w.states()) == [1, 2]
    assert len(w.keys.keys) == 2  # nothing was made for a refused step


def test_applications_do_not_share_keys_or_states() -> None:
    w = World()
    w.go("create_version", "acme")
    w.go("create_version", "other")
    w.go("activate", "other", 1)
    assert [(k.application, k.state) for k in run(w.store.assertion_keys())] == [
        ("acme", "successor"),
        ("other", "active"),
    ]
    assert label_of("acme") != label_of("other")


def test_the_ceremony_checks_operator_reason_and_application() -> None:
    w = World()
    for bad in (
        {"operator": ""},
        {"operator": "a b"},
        {"operator": "x" * 65},
        {"reason": ""},
        {"reason": "x" * 201},
    ):
        with pytest.raises(RegistryError):
            w.go("create_version", APP, **bad)
    for app in ("", "Acme", "a/b", "../x", "a" * 41, "-a"):
        with pytest.raises(RegistryError):
            w.go("create_version", app)
    assert w.keys.keys == {} and w.journal() == []
    with pytest.raises(RegistryError, match="journal marks"):
        run(Ceremony(w.store, w.keys, "openbao", None).create_version(APP, **WHO))
    assert w.keys.keys == {}


def test_keys_of_another_provider_are_not_touched() -> None:
    w = World()
    w.go("create_version", APP)
    other = Ceremony(w.store, w.keys, "pkcs11", w.signer)
    with pytest.raises(RegistryError, match="another key provider"):
        run(other.activate(APP, 1, **WHO))


def test_a_failure_after_the_key_was_made_names_the_key_and_no_value() -> None:
    w = World()

    async def broken(key: Any) -> None:
        raise RuntimeError("database says: secret-value")

    w.store.put_assertion_key = broken  # type: ignore[method-assign]
    with pytest.raises(RegistryError) as e:
        w.go("create_version", APP)
    text = str(e.value)
    assert "m365-acme version 1 exists in the key service" in text
    assert "secret-value" not in text and "RuntimeError" in text
    assert w.journal() == []


def test_a_state_change_and_its_journal_entry_commit_together() -> None:
    w = World()
    w.go("create_version", APP)
    before = w.states()

    async def broken(*a: Any, **k: Any) -> Any:
        raise RuntimeError("journal down")

    w.store.append = broken  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        w.go("activate", APP, 1)
    assert w.states() == before  # rolled back with the entry that failed


def test_a_certificate_that_ran_out_cannot_be_activated() -> None:
    w = World()
    w.go("create_version", APP)
    (key,) = run(w.store.assertion_keys(APP))
    import datetime as dt  # noqa: PLC0415
    from dataclasses import replace  # noqa: PLC0415

    run(w.store.put_assertion_key(replace(key, version=2, state="retired")))
    w.store._keys[(APP, 1)] = replace(key, not_after=dt.datetime(2020, 1, 1, tzinfo=dt.UTC))
    with pytest.raises(RegistryError, match="expired"):
        w.go("activate", APP, 1)


def test_retire_tells_the_key_service_which_version_stays() -> None:
    w = World()
    seen: list[tuple[KeyRef, int | None]] = []
    inner = w.keys.retire

    async def spy(ref: KeyRef, *, keep_from: int | None) -> bool:
        seen.append((ref, keep_from))
        return await inner(ref, keep_from=keep_from)

    w.keys.retire = spy  # type: ignore[method-assign]
    w.go("create_version", APP)
    w.go("activate", APP, 1)
    w.go("create_version", APP)
    w.go("activate", APP, 2)
    w.go("retire", APP, 1)
    assert seen == [(KeyRef("m365-acme", 1), 2)]


# --- the command line ---------------------------------------------------------


def test_the_arguments_of_the_command_are_checked_before_anything_runs() -> None:
    ok = key_args(["create", "acme", "--confirm", "--operator", "anna", "--reason", "first key"])
    assert ok == (
        "create",
        ["acme"],
        {"--confirm": "", "--operator": "anna", "--reason": "first key"},
    )
    assert key_args(["list"]) == ("list", [], {})
    assert key_args(["activate", "acme", "2"]) == ("activate", ["acme", "2"], {})
    for bad in (
        [],
        ["unknown"],
        ["create"],
        ["create", "Acme"],
        ["create", "acme", "extra"],
        ["activate", "acme"],
        ["activate", "acme", "0"],
        ["activate", "acme", "x"],
        ["create", "acme", "--confirm"],
        ["create", "acme", "--confirm", "--operator", "anna"],
        ["create", "acme", "--confirm", "--dry-run", "--operator", "a", "--reason", "r"],
        ["create", "acme", "--operator", "a", "--operator", "b"],
        ["create", "acme", "--exportable"],
        ["list", "--confirm"],
        ["certificate", "acme", "1", "--dry-run"],
        ["create", "acme", "--operator", "a b", "--reason", "r"],
    ):
        assert key_args(bad) is None, bad


def test_the_command_prints_usage_and_exits_with_two_for_wrong_arguments(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run(m365_key_command({}, ["create"])) == 2
    assert KEY_USAGE in capsys.readouterr().out


def test_the_command_needs_the_owners_login(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(m365_key_command({}, ["list"])) == 1
    assert "CONNECT_MIGRATE_DB_URL" in capsys.readouterr().out


def test_the_command_runs_the_steps_and_prints_public_data_only(
    capsys: pytest.CaptureFixture[str],
) -> None:
    w = World()

    def cmd(*args: str) -> int:
        parsed = key_args(list(args))
        assert parsed is not None
        return int(run(m365_key(w.store, w.signer, w.keys, "openbao", parsed)))

    assert cmd("create", APP) == 0
    dry = capsys.readouterr()
    assert "to carry it out: add --confirm" in dry.err and dry.out == ""
    assert run(w.store.assertion_keys()) == []
    assert cmd("create", APP, "--confirm", "--operator", "anna", "--reason", "first") == 0
    made = capsys.readouterr()
    # only the PEM block is on the standard output; the notes and the fingerprints are not
    assert made.out.startswith("-----BEGIN CERTIFICATE-----") and made.out.rstrip().endswith(
        "-----END CERTIFICATE-----"
    )
    assert "PRIVATE" not in made.out + made.err
    cert = load_certificate(made.out)
    for line in (
        f"thumbprint SHA-1 (hex, as the portal shows it): {cert.sha1_hex}",
        f"thumbprint SHA-256 (hex): {cert.sha256_hex}",
        f"x5t: {cert.sha1}",
        f"x5t#S256: {cert.sha256}",
    ):
        assert line in made.err
    assert cmd("list") == 0
    assert "acme v1 successor openbao m365-acme" in capsys.readouterr().out
    assert cmd("certificate", APP, "1") == 0
    shown = capsys.readouterr()
    assert shown.out == made.out  # the same PEM, nothing else, on the standard output
    assert f"x5t#S256: {cert.sha256}" in shown.err and cert.sha256_hex in shown.err
    assert cmd("activate", APP, "1", "--confirm", "--operator", "anna", "--reason", "go") == 0
    assert w.states() == {1: "active"}
    capsys.readouterr()
    assert cmd("csr", APP, "1", "--confirm", "--operator", "anna", "--reason", "ca") == 0
    requested = capsys.readouterr()
    assert requested.out.startswith("-----BEGIN CERTIFICATE REQUEST-----")


# --- which key service the environment names ----------------------------------


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    sign = tmp_path / "sign"
    sign.write_text("s.sign-token")
    sign.chmod(0o600)
    manager = tmp_path / "manager"
    manager.write_text("s.manager-token")
    manager.chmod(0o600)
    return {
        "CONNECT_KEY_PROVIDER": "openbao",
        "CONNECT_OPENBAO_URL": "http://bao.invalid",
        "CONNECT_M365_SIGN_TOKEN_FILE": str(sign),
        "CONNECT_M365_MANAGER_TOKEN_FILE": str(manager),
        **extra,
    }


def test_the_provider_file_is_refused_with_a_clear_error() -> None:
    for env in ({}, {"CONNECT_KEY_PROVIDER": "file"}):
        for manager in (False, True):
            with pytest.raises(RegistryError, match="file cannot hold signing keys") as e:
                run(assertion_keys_from_env(env, manager=manager))
            assert e.value.code == "CONNECT-KEYS"


def test_the_profile_kritis_takes_a_hardware_module_only(tmp_path: Path) -> None:
    env = _env(tmp_path, CONNECT_PROFILE="kritis")
    env.pop("CONNECT_M365_MANAGER_TOKEN_FILE")
    with pytest.raises(RegistryError, match="hardware module"):
        run(assertion_keys_from_env(env))
    with pytest.raises(RegistryError, match="unknown key provider"):
        run(assertion_keys_from_env({"CONNECT_KEY_PROVIDER": "vault"}))


def test_the_service_and_the_ceremony_use_different_credentials(tmp_path: Path) -> None:
    env = _env(tmp_path)
    service_env = {k: v for k, v in env.items() if "MANAGER" not in k}
    keys, provider = run(assertion_keys_from_env(service_env))
    assert provider == "openbao" and keys._token == "s.sign-token"
    keys, _ = run(assertion_keys_from_env(env, manager=True))
    assert keys._token == "s.manager-token"
    # the AES and HMAC token is not a substitute for either
    only_aes = {
        "CONNECT_KEY_PROVIDER": "openbao",
        "CONNECT_OPENBAO_TOKEN_FILE": env["CONNECT_M365_SIGN_TOKEN_FILE"],
    }
    with pytest.raises(RegistryError, match="CONNECT_M365_SIGN_TOKEN_FILE is not set"):
        run(assertion_keys_from_env(only_aes))
    with pytest.raises(RegistryError, match="CONNECT_M365_MANAGER_TOKEN_FILE is not set"):
        run(assertion_keys_from_env(only_aes, manager=True))


def test_a_service_that_holds_the_managers_credentials_does_not_start(tmp_path: Path) -> None:
    with pytest.raises(RegistryError, match="belong to the ceremony command") as e:
        run(assertion_keys_from_env(_env(tmp_path)))
    assert "s.manager-token" not in str(e.value)
    with pytest.raises(RegistryError, match="belong to the ceremony command"):
        run(
            assertion_keys_from_env(
                {"CONNECT_KEY_PROVIDER": "pkcs11", "CONNECT_M365_MANAGER_PKCS11_PIN_FILE": "/x"}
            )
        )


def test_a_token_file_that_others_can_read_is_refused(tmp_path: Path) -> None:
    env = _env(tmp_path)
    Path(env["CONNECT_M365_MANAGER_TOKEN_FILE"]).chmod(0o644)
    with pytest.raises(RegistryError, match="readable by others"):
        run(assertion_keys_from_env(env, manager=True))


# --- an interrupted ceremony, and steps that overlap ------------------------


class DbFails(MemoryStore):
    """A store whose write of a new key version fails once (the database refuses)."""

    fail = True

    async def put_assertion_key(self, key: Any) -> None:
        if self.fail:
            self.fail = False
            raise RuntimeError("database refused")
        await super().put_assertion_key(key)


def test_case_a_a_database_error_after_the_key_exists_is_resumed_by_adopting_it() -> None:
    w = World()
    w.store = DbFails()
    w.ceremony = Ceremony(w.store, w.keys, "openbao", w.signer)
    with pytest.raises(RegistryError, match="resume"):
        w.go("create_version", APP)
    assert list(w.keys.keys) == [KeyRef("m365-acme", 1)] and w.states() == {}
    # a new create refuses, it never rotates a second time
    with pytest.raises(RegistryError, match="does not know"):
        w.go("create_version", APP)
    assert len(w.keys.keys) == 1
    dry = run(w.ceremony.resume(APP, action="adopt"))
    assert "would adopt version 1" in dry.lines[0] and w.states() == {}
    step = w.go("resume", APP, action="adopt")
    assert step.version == 1 and w.states() == {1: "successor"}
    (entry,) = w.journal()
    assert entry.kind == "m365.key.adopted" and entry.facts["version"] == 1
    w.go("activate", APP, 1)
    assert w.states() == {1: "active"}
    with pytest.raises(RegistryError, match="nothing to resume"):
        w.go("resume", APP, action="adopt")


def test_case_b_a_lost_answer_leaves_a_version_that_resume_retires_for_good() -> None:
    w = World()
    w.keys.transit_like = True
    w.go("create_version", APP)
    w.go("activate", APP, 1)
    run(w.keys.create_version("m365-acme", 2))  # the version exists, nobody recorded it
    with pytest.raises(RegistryError, match="does not know"):
        w.go("create_version", APP)
    step = w.go("resume", APP, action="retire")
    assert step.version == 2 and w.states() == {1: "active", 2: "retired"}
    kinds = [e.kind for e in w.journal()]
    expected = (
        "m365.key.created",
        "m365.key.activated",
        "m365.key.retired",
    )
    assert tuple(kinds) == expected
    assert w.journal()[-1].facts["removed"] is False  # Transit cannot retire the highest version
    # the numbering goes on after the retired orphan
    step, _ = w.go("create_version", APP)
    assert step.version == 3 and w.states()[3] == "successor"


def test_case_c_two_creates_at_once_make_one_version() -> None:
    w = World()

    async def both() -> list[Any]:
        return list(
            await asyncio.gather(
                w.ceremony.create_version(APP, **WHO),
                w.ceremony.create_version(APP, **WHO),
                return_exceptions=True,
            )
        )

    results = run(both())
    assert sum(isinstance(r, RegistryError) for r in results) == 1
    assert len(w.keys.keys) == 1 and w.states() == {1: "successor"}
    assert len(w.journal()) == 1


def test_activate_and_retire_at_once_never_leave_a_state_without_an_active_version() -> None:
    for first, second in (("activate", "retire"), ("retire", "activate")):
        w = World()
        w.go("create_version", APP)
        w.go("activate", APP, 1)
        w.go("create_version", APP)

        async def both(first: str = first, second: str = second, w: World = w) -> list[Any]:
            return list(
                await asyncio.gather(
                    getattr(w.ceremony, first)(APP, 2, **WHO),
                    getattr(w.ceremony, second)(APP, 2, **WHO),
                    return_exceptions=True,
                )
            )

        results = run(both())
        assert sum(isinstance(r, RegistryError) for r in results) == 1, results
        states = w.states()
        assert list(states.values()).count("active") == 1
        assert states[1] in ("active", "previous") and states[2] in ("active", "retired")


def test_a_retired_version_cannot_be_activated_by_a_step_that_read_before() -> None:
    # the second step re-reads under the lock: activate on a version that was retired meanwhile
    w = World()
    w.go("create_version", APP)
    w.go("activate", APP, 1)
    w.go("create_version", APP)
    w.go("retire", APP, 2)
    with pytest.raises(RegistryError, match="retired"):
        w.go("activate", APP, 2)
    assert list(w.states().values()).count("active") == 1


def test_db_only_retire_keeps_the_key_in_the_service_and_says_so_in_the_journal() -> None:
    w = World()
    w.keys.transit_like = True
    w.go("create_version", APP)
    w.go("activate", APP, 1)
    w.go("create_version", APP)  # successor 2; version 1 is active
    with pytest.raises(RegistryError, match="--db-only"):
        w.go("retire", APP, 2)
    dry = run(w.ceremony.retire(APP, 2, db_only=True))
    assert "database only" in dry.lines[0] and w.states() == {1: "active", 2: "successor"}
    w.go("retire", APP, 2, db_only=True)
    assert w.states() == {1: "active", 2: "retired"}
    assert KeyRef("m365-acme", 2) in w.keys.keys  # still held, still able to sign
    last = w.journal()[-1]
    assert last.kind == "m365.key.retired"
    assert last.facts["db_only"] is True and last.facts["removed"] is False
    with pytest.raises(RegistryError, match="retired"):
        w.go("activate", APP, 2)


# --- N1: the key service lost its key ------------------------------------------


def _made(w: World) -> None:
    w.go("create_version", APP)
    w.go("activate", APP, 1)


def test_create_tells_a_lost_key_from_an_orphan_version() -> None:
    w = World()
    _made(w)
    w.keys.keys.clear()  # a new key service instance
    with pytest.raises(RegistryError, match="fewer versions.*m365-key lost"):
        w.go("create_version", APP)


def test_a_lost_key_starts_a_new_generation_and_never_reuses_a_version() -> None:
    w = World()
    _made(w)
    old = ref_of(key_in_use(run(w.store.assertion_keys(APP))))
    w.keys.keys.clear()
    step, numbers = run(w.ceremony.lost(APP))  # a dry run
    assert numbers == [1] and "mark versions 1 as lost" in step.lines[0]
    assert w.states() == {1: "active"}
    w.go("lost", APP)
    assert w.states() == {1: "lost"}
    entry = w.journal()[-1]
    assert entry.kind == "m365.key.lost" and entry.actor == "ops-anna"
    assert entry.facts["version"] == 1 and entry.facts["generation"] == 1
    assert "certificate" not in json.dumps(entry.facts) and "BEGIN" not in json.dumps(entry.facts)
    with pytest.raises(RegistryError, match="no active key version"):
        key_in_use(run(w.store.assertion_keys(APP)))
    step, cert = w.go("create_version", APP)
    assert step.version == 2 and cert is not None
    w.go("activate", APP, 2)
    keys = run(w.store.assertion_keys(APP))
    second = key_in_use(keys)
    assert (second.version, second.label, second.generation, second.inner_version) == (
        2,
        "m365-acme-g2",
        2,
        1,
    )
    assert ref_of(second) == KeyRef("m365-acme-g2", 1) and ref_of(second) != old
    assert [k.state for k in signing_versions(keys)] == ["active"]
    # the third version continues the new generation
    w.go("create_version", APP)
    assert {k.version: (k.label, k.inner_version) for k in run(w.store.assertion_keys(APP))}[3] == (
        "m365-acme-g2",
        2,
    )


def test_lost_refuses_while_the_key_service_still_holds_the_key() -> None:
    w = World()
    _made(w)
    with pytest.raises(RegistryError, match="no loss"):
        w.go("lost", APP)
    assert w.states() == {1: "active"}


def test_lost_does_not_read_an_outage_as_a_loss() -> None:
    w = World()
    _made(w)

    async def down(label: str) -> int:
        raise RegistryError("CONNECT-KEYS", "key service unavailable (read key)")

    w.keys.latest = down  # type: ignore[method-assign]
    with pytest.raises(RegistryError, match="unavailable"):
        w.go("lost", APP)
    assert w.states() == {1: "active"}


def test_lost_finds_another_key_under_the_same_name() -> None:
    w = World()
    _made(w)
    w.keys.keys.clear()
    run(w.keys.create_version("m365-acme", 1))  # the key was made again, a different key
    w.go("lost", APP)
    assert w.states() == {1: "lost"}


def test_lost_does_not_guess_when_the_key_service_cannot_show_a_version() -> None:
    w = World()
    _made(w)
    w.go("create_version", APP)
    w.go("activate", APP, 2)  # 1 is previous, 2 active
    del w.keys.keys[KeyRef("m365-acme", 1)]  # the older one cannot be shown, the newer is there
    with pytest.raises(RegistryError, match="cannot tell"):
        w.go("lost", APP)


def test_the_command_line_takes_lost() -> None:
    assert key_args(["lost", APP]) == ("lost", [APP], {})
    assert key_args(["lost"]) is None and key_args(["lost", APP, "1"]) is None
    assert (
        key_args(["lost", APP, "--confirm", "--operator", "ops-anna", "--reason", "new instance"])
        is not None
    )
