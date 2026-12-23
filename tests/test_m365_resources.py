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

from papaia_connect.m365_resources import (
    AREAS_MAX,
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
USER_ID = "48d31887-5fad-4d73-a9f5-3c356e68a038"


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
                area(folder=FOLDER),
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
    listed = w.call("POST", "/api/v1/use/own/accounts", "m365", json={"protocol": "m365"})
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
