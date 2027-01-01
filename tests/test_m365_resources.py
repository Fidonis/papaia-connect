"""The released resources of a team account: format, refusals, hand-over."""

from __future__ import annotations

import asyncio
import json
import logging
import random
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from m365_world import DRIVE, FOLDER, LEGACY_RESOURCES, RESOURCES, SITE, SVC, World

from papaia_connect import resources_check
from papaia_connect.m365_resources import (
    AREAS_MAX,
    KINDS,
    MAILBOXES_MAX,
    RESOURCES_MAX,
    canonical_resources,
    handover_resources,
)
from papaia_connect.model import RegistryError

SITE2 = (
    "example.sharepoint.com,11111111-1111-4111-8111-111111111111,"
    "22222222-2222-4222-8222-222222222222"
)
DRIVE2 = "b!AAAAAAAAAAAAAAAAAAAAAAAAAAAA"
USER_ID = "00000000-0000-4000-8000-0000000000a3"


def doc(**over: Any) -> str:
    base: dict[str, Any] = {
        "version": 1,
        "mailboxes": ["team@example.test"],
        "areas": [{"site": SITE, "drive": DRIVE, "effects": ["read"]}],
    }
    base.update(over)
    return json.dumps({k: v for k, v in base.items() if v is not None})


def area(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"site": SITE, "drive": DRIVE, "effects": ["read"]}
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


def refused(text: object) -> None:
    with pytest.raises(RegistryError) as exc:
        canonical_resources(text)
    assert exc.value.code == "CONNECT-INVALID"


# --- the format ---------------------------------------------------------------------


def test_the_canonical_form_is_sorted_lower_case_and_compact() -> None:
    messy = json.dumps(
        {
            "mailboxes": ["Zed@Example.test", USER_ID.upper(), "alpha@example.test"],
            "version": 1,
            "areas": [
                area(site=SITE2.upper(), drive=DRIVE2, effects=["write", "read"]),
                area(folder=FOLDER, effects=["write"]),
                area(),
            ],
        },
        indent=4,
    )
    text = canonical_resources(messy)
    parsed = json.loads(text)
    assert text == json.dumps(parsed, sort_keys=True, separators=(",", ":"))
    assert parsed["mailboxes"] == [USER_ID, "alpha@example.test", "zed@example.test"]
    assert [(a["site"], a["drive"], a.get("folder")) for a in parsed["areas"]] == [
        (SITE2, DRIVE2, None),
        (SITE, DRIVE, None),
        (SITE, DRIVE, FOLDER),
    ]
    assert parsed["areas"][2]["effects"] == ["write"]
    assert parsed["areas"][0]["effects"] == ["read", "write"]
    assert canonical_resources(text) == text


def test_the_fixture_of_the_world_is_canonical() -> None:
    assert canonical_resources(RESOURCES) == RESOURCES


def test_a_list_may_be_empty_and_a_missing_list_is_empty() -> None:
    assert canonical_resources('{"version":1}') == '{"areas":[],"mailboxes":[],"version":1}'


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[]",
        '"x"',
        "null",
        "{}",
        '{"mailboxes": ["team@example.test"]}',  # the older text is not written any more
        doc(version=2),
        doc(version="1"),
        doc(version=True),
        doc(version=1.0),
        doc(extra=1),
        doc(mailboxes="team@example.test"),
        doc(areas={}),
        '{"version":1,"version":1}',
        '{"version":1,"mailboxes":[],"mailboxes":[]}',
        '{"version":NaN}',
        doc(mailboxes=["a@example.test", "A@Example.test"]),  # duplicate after folding
        doc(mailboxes=["*@example.test"]),
        doc(mailboxes=["team@*.test"]),
        doc(mailboxes=["not an address"]),
        doc(mailboxes=["x" * 70 + "@example.test"]),
        doc(mailboxes=[1]),
        doc(mailboxes=["Tëam@example.test"]),
        doc(mailboxes=["{" + USER_ID + "}"]),
        doc(mailboxes=[f"{i}@example.test" for i in range(MAILBOXES_MAX + 1)]),
        doc(areas=[area()] * 2),
        doc(areas=[area(effects=["read"]), area(effects=["write"])]),  # same area twice
        doc(areas=[area(**{"extra": 1})]),
        doc(areas=[area(site=None)]),
        doc(areas=[area(drive=None)]),
        doc(areas=[area(effects=None)]),
        doc(areas=["x"]),
        doc(areas=[area(site=SITE.replace("example", "*"))]),
        doc(areas=[area(site="example.sharepoint.com")]),  # a host is no site id
        doc(areas=[area(site=SITE.replace("example.sharepoint.com", "example-my.sharepoint.com"))]),
        doc(areas=[area(site=SITE.replace("example.sharepoint.com", "example.sharepoint.org"))]),
        doc(areas=[area(site=SITE.replace("example.sharepoint.com", "a.b.sharepoint.com"))]),
        doc(
            areas=[area(site=SITE.replace("example.sharepoint.com", "example.sharepoint.com:443"))]
        ),
        doc(areas=[area(site=SITE.replace("example.sharepoint.com", "*"))]),
        doc(areas=[area(site=SITE.rsplit(",", 1)[0] + ",not-a-guid")]),
        doc(areas=[area(site=SITE + ",extra")]),
        doc(areas=[area(drive="Documents")]),
        doc(areas=[area(drive="b!*")]),
        doc(areas=[area(drive="b!short")]),
        doc(areas=[area(drive="b!" + "A" * 200)]),
        doc(areas=[area(folder="/Shared Documents/Team")]),  # a path, not an item id
        doc(areas=[area(folder="*")]),
        doc(areas=[area(folder="")]),
        doc(areas=[area(folder=1)]),
        doc(areas=[area(folder="A" * 200)]),
        doc(areas=[area(effects=[])]),
        doc(areas=[area(effects="read")]),
        doc(areas=[area(effects=["read", "read"])]),
        doc(areas=[area(effects=["delete"])]),
        doc(areas=[area(effects=["send"])]),
        doc(areas=[area(effects=["*"])]),
        doc(areas=[area(effects=["READ"])]),
        doc(areas=[area(effects=[1])]),
        # R1: only the hosts of the cloud of the application (worldwide) are accepted
        doc(areas=[area(site=SITE.replace("sharepoint.com", "sharepoint.us"))]),
        doc(areas=[area(site=SITE.replace("sharepoint.com", "sharepoint.cn"))]),
        doc(areas=[area(site=SITE.replace("sharepoint.com", "sharepoint-mil.us"))]),
        # R2: no folding of what is not ASCII, no stripping of white space
        doc(areas=[area(site=SITE.replace("example", "e\u212aample"))]),
        doc(areas=[area(site="\u00a0" + SITE)]),
        doc(areas=[area(site=SITE + "\n")]),
        doc(areas=[area(site=" " + SITE)]),
        doc(areas=[area(drive=DRIVE + "\u00e4")]),
        doc(areas=[area(folder=FOLDER + "\u212a")]),
        doc(mailboxes=["\u212aim@example.test"]),
        doc(mailboxes=[" team@example.test"]),
        doc(mailboxes=["team@example.test\n"]),
        doc(mailboxes=["team@example.test\u00a0"]),
        # R3: the host of the admin centre is no team resource, like the host of OneDrive
        doc(areas=[area(site=SITE.replace("example", "example-admin"))]),
        doc(areas=[area(site=SITE.replace("example", "a-admin-b-admin"))]),
        # R5: an entry for a folder that adds nothing to the entry of its library
        doc(areas=[area(effects=["read", "write"]), area(folder=FOLDER, effects=["read"])]),
        doc(areas=[area(effects=["read"]), area(folder=FOLDER, effects=["read"])]),
        doc(areas=[area(effects=["write"]), area(folder=FOLDER, effects=["write"])]),
    ],
)
def test_what_does_not_fit_is_refused_with_connect_invalid(text: str) -> None:
    refused(text)


def test_too_many_areas_too_long_and_not_text_are_refused() -> None:
    many = [area(folder=f"01ABCDEFGH{i:04d}") for i in range(AREAS_MAX + 1)]
    refused(doc(areas=many))
    refused("x" * (RESOURCES_MAX + 1))
    refused(doc(mailboxes=["a@example.test"]) + " " * RESOURCES_MAX)
    refused(None)
    refused(b"{}")
    refused(1)


def test_the_largest_allowed_text_fits_the_bound_of_the_storage() -> None:
    full = [area(folder=f"01ABCDEFGH{i:04d}", effects=["read", "write"]) for i in range(AREAS_MAX)]
    text = canonical_resources(
        doc(mailboxes=[f"u{i}@example.test" for i in range(100)], areas=full)
    )
    assert len(text.encode()) <= RESOURCES_MAX


def test_a_detail_never_names_the_value() -> None:
    with pytest.raises(RegistryError) as exc:
        canonical_resources(doc(mailboxes=["secret-name@*.example.test"]))
    assert "secret-name" not in str(exc.value)


def test_a_folder_that_adds_an_effect_or_stands_in_another_library_is_accepted() -> None:
    both = [area(effects=["read"]), area(folder=FOLDER, effects=["write"])]
    assert len(json.loads(canonical_resources(doc(areas=both)))["areas"]) == 2
    other = [area(effects=["read", "write"]), area(drive=DRIVE2, folder=FOLDER, effects=["read"])]
    assert len(json.loads(canonical_resources(doc(areas=other)))["areas"]) == 2
    only_folders = [area(folder=FOLDER, effects=["read"])]
    assert len(json.loads(canonical_resources(doc(areas=only_folders)))["areas"]) == 1


def test_the_host_follows_the_cloud_and_a_cloud_without_a_known_host_is_refused() -> None:
    assert canonical_resources(RESOURCES, "worldwide") == RESOURCES
    refused_cloud = doc(areas=[area(site=SITE.replace("sharepoint.com", "sharepoint.us"))])
    with pytest.raises(RegistryError):
        canonical_resources(refused_cloud, "worldwide")
    for cloud in ("usgov", "china", ""):
        with pytest.raises(RegistryError):
            canonical_resources(RESOURCES, cloud)
    # No area, no host: the check of the cloud still stands, so nothing slips through.
    with pytest.raises(RegistryError):
        canonical_resources(doc(areas=[]), "usgov")


# --- the older text -----------------------------------------------------------------


def test_the_older_text_is_read_as_version_1_with_the_same_mailboxes_and_no_areas() -> None:
    expected = '{"areas":[],"mailboxes":["team@example.test"],"version":1}'
    assert handover_resources(LEGACY_RESOURCES) == expected
    assert handover_resources('["Team@Example.test", "team@example.test"]') == expected
    assert handover_resources('{"mailboxes": []}') == '{"areas":[],"mailboxes":[],"version":1}'


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        '"x"',
        "{}",
        '{"mailboxes": "team@example.test"}',
        '{"mailboxes": ["a@example.test"], "sites": ["x"]}',
        '{"areas": [{"site": "x"}]}',
        '{"version": 7, "mailboxes": ["a@example.test"]}',
        '{"version": 1, "mailboxes": ["a@example.test", "*"]}',
        "",
        "[1, 2]",
    ],
)
def test_what_cannot_be_read_releases_nothing(text: str, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        assert handover_resources(text, "acc") == '{"areas":[],"mailboxes":[],"version":1}'
    assert "a@example.test" not in caplog.text


def test_an_older_entry_that_is_no_mailbox_is_dropped_the_rest_stays() -> None:
    text = '{"mailboxes": ["ok@example.test", "*@example.test", 3]}'
    assert handover_resources(text) == '{"areas":[],"mailboxes":["ok@example.test"],"version":1}'


# --- the property: canonical, idempotent, never more ------------------------------


def released(canonical: str) -> set[tuple[Any, ...]]:
    """What a canonical text releases, as a set: every mailbox, every area with every effect."""
    parsed = json.loads(canonical)
    out: set[tuple[Any, ...]] = {("mailbox", m) for m in parsed["mailboxes"]}
    for a in parsed["areas"]:
        out |= {("area", a["site"], a["drive"], a.get("folder"), e) for e in a["effects"]}
    return out


def noisy(rng: random.Random, value: str) -> str:
    return value.upper() if rng.random() < 0.3 else value


def generated(rng: random.Random) -> str:
    """A text that is mostly version 1 and sometimes damaged in one place."""
    mailboxes = [noisy(rng, f"u{rng.randrange(30)}@example.test") for _ in range(rng.randrange(6))]
    areas = []
    for _ in range(rng.randrange(5)):
        a = area(
            site=noisy(rng, SITE if rng.random() < 0.5 else SITE2),
            drive=DRIVE if rng.random() < 0.5 else DRIVE2,
            folder=rng.choice([None, FOLDER, "01ABCDEFGH0001"]),
            effects=rng.sample(["read", "write"], rng.randrange(0, 3)),
        )
        areas.append(a)
    body: dict[str, Any] = {"version": 1, "mailboxes": mailboxes, "areas": areas}
    if rng.random() < 0.3:
        junk: Any = rng.choice(["*", 7, None, [], {}, "x" * 50, "a@*"])
        target = rng.choice(["version", "mailboxes", "areas", "other"])
        body[target] = junk
    return json.dumps(body, indent=rng.choice([None, 2]))


def test_canonicalizing_is_idempotent_and_never_widens() -> None:
    rng = random.Random(20261223)  # noqa: S311 - a seed for a test
    accepted = 0
    for _ in range(3000):
        text = generated(rng)
        try:
            first = canonical_resources(text)
        except RegistryError as exc:
            assert exc.code == "CONNECT-INVALID"
            continue
        accepted += 1
        assert canonical_resources(first) == first
        assert handover_resources(first) == first
        # Nothing is added: every mailbox and every (area, effect) comes from the input.
        source = json.loads(text)
        allowed: set[tuple[Any, ...]] = {("mailbox", str(m).lower()) for m in source["mailboxes"]}
        for a in source["areas"]:
            allowed |= {
                ("area", a["site"].lower(), a["drive"], a.get("folder"), e) for e in a["effects"]
            }
        assert released(first) <= allowed
        assert len(released(first)) == len(allowed)  # and nothing is lost either
    assert accepted > 300  # the generator reaches the accepted part, too


def test_the_older_text_never_releases_more_than_it_names() -> None:
    rng = random.Random(7)  # noqa: S311 - a seed for a test
    pool = ["a@example.test", "b@example.test", "*", "x", USER_ID, "A@EXAMPLE.TEST", 3, None]
    for _ in range(2000):
        items = [rng.choice(pool) for _ in range(rng.randrange(6))]
        text = json.dumps(rng.choice([{"mailboxes": items}, items]))
        result = json.loads(handover_resources(text))
        assert result["areas"] == [] and result["version"] == 1
        names = {str(i).lower() for i in items if isinstance(i, str)}
        assert set(result["mailboxes"]) <= names
        assert handover_resources(json.dumps(result)) == json.dumps(
            result, sort_keys=True, separators=(",", ":")
        )


# --- creating, changing, handing over ---------------------------------------------


def make_world(tmp_path: Path, mp: pytest.MonkeyPatch) -> tuple[World, str, str, str]:
    w = World(tmp_path, mp)
    target = w.target()
    app = w.application(target)
    w.key(app)
    return w, target, app, w.account(target, app)


def handed(w: World, account: str, nonce: str = "n-1") -> dict[str, str]:
    r, private = w.use_own(account, nonce=nonce)
    assert r.status_code == 200, r.text
    return w.values(r, private, account, nonce)


def test_the_hand_over_holds_exactly_the_canonical_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, target, app, _ = make_world(tmp_path, monkeypatch)
    messy = doc(
        mailboxes=["Team@Example.test"],
        areas=[area(folder=FOLDER, effects=["write", "read"])],
    )
    body = {
        "service_account": SVC,
        "target": target,
        "label": "T2",
        "application": app,
        "resources": messy,
    }
    r = w.call("POST", "/api/v1/service-owned/accounts", "dora", json=body)
    assert r.status_code == 201, r.text
    account = r.json()["id"]
    [stored] = [a for a in asyncio.run(w.store.accounts()) if a.id == account]
    assert stored.resources == canonical_resources(messy) == RESOURCES
    assert handed(w, account)["resources"] == RESOURCES
    assert r.json()["resources"] == RESOURCES


@pytest.mark.parametrize("text", ["", "x", '{"mailboxes": ["a@example.test"]}', doc(version=3)])
def test_creating_and_changing_refuse_a_bad_text_and_store_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    w, target, app, account = make_world(tmp_path, monkeypatch)
    body = {
        "service_account": SVC,
        "target": target,
        "label": "T2",
        "application": app,
        "resources": text,
    }
    r = w.call("POST", "/api/v1/service-owned/accounts", "dora", json=body)
    assert r.status_code == 422 and r.json()["code"] == "CONNECT-INVALID"
    assert len(asyncio.run(w.store.accounts())) == 1
    r = w.call(
        "PATCH", f"/api/v1/service-owned/accounts/{account}", "dora", json={"resources": text}
    )
    assert r.status_code == 422 and r.json()["code"] == "CONNECT-INVALID"
    [stored] = asyncio.run(w.store.accounts())
    assert stored.resources == RESOURCES


def test_a_change_of_the_resources_acts_at_the_next_hand_over(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, _, account = make_world(tmp_path, monkeypatch)
    assert handed(w, account, "n-1")["resources"] == RESOURCES
    narrower = doc(mailboxes=[], areas=[area(drive=DRIVE2)])
    r = w.call(
        "PATCH", f"/api/v1/service-owned/accounts/{account}", "dora", json={"resources": narrower}
    )
    assert r.status_code == 200
    assert handed(w, account, "n-2")["resources"] == canonical_resources(narrower)
    assert json.loads(handed(w, account, "n-3")["resources"])["mailboxes"] == []


def test_an_account_of_the_older_text_stays_valid_and_is_handed_over_as_version_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, _, account = make_world(tmp_path, monkeypatch)
    [stored] = asyncio.run(w.store.accounts())
    asyncio.run(w.store.put_account(replace(stored, resources=LEGACY_RESOURCES), None))
    values = handed(w, account)
    assert values["resources"] == '{"areas":[],"mailboxes":["team@example.test"],"version":1}'
    assert released(values["resources"]) <= released(RESOURCES)
    # The stored text stays as it was written; the lists show what is handed over.
    [again] = asyncio.run(w.store.accounts())
    assert again.resources == LEGACY_RESOURCES
    listed = w.call("POST", "/api/v1/use/own/accounts", "m365-connect", json={"protocol": "m365"})
    assert listed.json()["accounts"][0]["resources"] == values["resources"]
    # A change of the label alone does not touch it.
    r = w.call(
        "PATCH", f"/api/v1/service-owned/accounts/{account}", "dora", json={"label": "Renamed"}
    )
    assert r.status_code == 200
    assert handed(w, account, "n-2")["resources"] == values["resources"]


def test_journal_and_audit_hold_counts_and_no_identifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, _, account = make_world(tmp_path, monkeypatch)
    handed(w, account)
    w.call(
        "PATCH",
        f"/api/v1/service-owned/accounts/{account}",
        "dora",
        json={"resources": doc(areas=[area(), area(drive=DRIVE2)])},
    )
    [added] = w.journal("account.added")
    assert (added.facts["mailboxes"], added.facts["areas"]) == (1, 1)
    [changed] = w.journal("account.changed")
    assert (changed.facts["mailboxes"], changed.facts["areas"]) == (1, 2)
    everything = json.dumps(
        [e.facts for e in w.journal()] + [dict(r) for r in w.store.audit_rows], default=str
    )
    for identifier in ("team@example.test", SITE, SITE.split(",")[1], DRIVE, FOLDER, "sharepoint"):
        assert identifier not in everything, identifier


# --- an account whose text cannot be read (R4) -----------------------------------


def break_resources(w: World, text: str) -> None:
    [stored] = asyncio.run(w.store.accounts())
    asyncio.run(w.store.put_account(replace(stored, resources=text), None))


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        '{"mailboxes": ["a@example.test"], "sites": ["x"]}',
        '{"version": 2}',
        '"x"',
        # the older forms with more mailboxes than a text of version 1 may name
        json.dumps({"mailboxes": [f"m{i}@example.test" for i in range(MAILBOXES_MAX + 1)]}),
        json.dumps([f"m{i}@example.test" for i in range(500)]),
    ],
)
def test_the_hand_over_of_an_unreadable_account_is_refused_not_answered_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str, caplog: pytest.LogCaptureFixture
) -> None:
    w, _, app, account = make_world(tmp_path, monkeypatch)
    break_resources(w, text)
    signed = len(w.assertions())
    with caplog.at_level(logging.WARNING):
        for nonce in ("n-1", "n-2", "n-3"):
            r, _ = w.use_own(account, nonce=nonce)
            assert r.status_code == 409, r.text
            assert r.json()["code"] == "CONNECT-STATE" and r.json()["retryable"] is False
    assert len(w.assertions()) == signed  # nothing was signed
    # The warning of the log: once for the account, not for every call.
    assert len([m for m in caplog.messages if account in m and "cannot be read" in m]) <= 1
    assert "sites" not in caplog.text and "a@example.test" not in caplog.text
    [entry, *_] = w.journal("m365.assertion.refused")
    assert entry.facts["code"] == "CONNECT-STATE" and entry.facts["account"] == account
    metrics = w.call("GET", "/metrics", "m365-connect").text
    assert "connect_m365_unreadable_resources_total 3" in metrics
    assert 'connect_m365_refusals_total{code="CONNECT-STATE"} 3' in metrics
    # The operator mends it with a change of the resources; the next hand-over works.
    r = w.call(
        "PATCH", f"/api/v1/service-owned/accounts/{account}", "dora", json={"resources": RESOURCES}
    )
    assert r.status_code == 200
    assert handed(w, account, "n-9")["resources"] == RESOURCES


def test_the_metric_has_no_label_and_the_alert_rule_names_it() -> None:
    rules = (Path(__file__).parent.parent / "deploy" / "alerts" / "m365.rules.yaml").read_text()
    assert "connect_m365_unreadable_resources_total" in rules


# --- the check of the stored text and its lift -----------------------------------------


def _legacy(n: int) -> str:
    return json.dumps({"mailboxes": [f"m{i}@example.test" for i in range(n)]})


def test_the_check_names_every_kind_and_the_lift_takes_only_what_loses_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, _, account = make_world(tmp_path, monkeypatch)
    [stored] = asyncio.run(w.store.accounts())
    texts = {
        "version-1": RESOURCES,
        "legacy": _legacy(100),
        "legacy-too-many": _legacy(150),
        "legacy-drops-entries": '["a@example.test", "not a mailbox"]',
        "unreadable": "not json",
    }
    seen: dict[str, str] = {}
    for kind, text in texts.items():
        asyncio.run(w.store.put_account(replace(stored, resources=text), None))
        [finding] = asyncio.run(resources_check.scan(w.store))
        assert finding.kind == kind and finding.account == account
        seen[kind] = text
        if kind == "legacy":
            lifted = finding.lifted
            assert lifted is not None and canonical_resources(lifted) == lifted
            assert released(lifted) == {("mailbox", f"m{i}@example.test") for i in range(100)}
    assert resources_check.counts([]) == dict.fromkeys(KINDS, 0)
    # The lift takes the one that loses nothing, writes a journal entry and no identifier.
    for kind in ("legacy-too-many", "legacy-drops-entries", "unreadable", "version-1"):
        asyncio.run(w.store.put_account(replace(stored, resources=texts[kind]), None))
        assert asyncio.run(_lift(w)) == []
        [again] = asyncio.run(w.store.accounts())
        assert again.resources == texts[kind]
    asyncio.run(w.store.put_account(replace(stored, resources=texts["legacy"]), None))
    assert asyncio.run(_lift(w)) == [account]
    [lifted_account] = asyncio.run(w.store.accounts())
    assert lifted_account.resources == canonical_resources(lifted_account.resources)
    [entry] = w.journal("m365.resources.lifted")
    assert entry.facts["ids"] == [account] and "example.test" not in json.dumps(entry.facts)
    assert handed(w, account)["resources"] == lifted_account.resources
    assert asyncio.run(_lift(w)) == []  # nothing left to lift


async def _lift(w: World) -> list[str]:
    return await resources_check.lift(w.store, w.signer, operator="ops", reason="older form")


def test_the_gauge_counts_the_accounts_by_the_state_of_their_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, _, _, _ = make_world(tmp_path, monkeypatch)
    break_resources(w, _legacy(150))
    asyncio.run(w.registry.scan_resources())
    metrics = w.call("GET", "/metrics", "m365-connect").text
    assert 'connect_m365_resources_accounts{kind="legacy-too-many"} 1' in metrics
    assert 'connect_m365_resources_accounts{kind="version-1"} 0' in metrics
