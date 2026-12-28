"""A connection of a person is made only while the service m365 is configured."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

import pytest
from person_world import OID_ANNA, Browser, PersonWorld
from test_m365_person_rotation import link


def make(tmp_path: Path, mp: pytest.MonkeyPatch) -> PersonWorld:
    return PersonWorld(tmp_path, mp, expected=link({"anna": OID_ANNA}))


def take_out(w: PersonWorld) -> None:
    """The installation no longer maps a client to m365, and the registry was restarted."""
    w.registry.services = tuple(s for s in w.registry.services if s != "m365")


def test_a_new_connection_is_refused_once_the_service_is_not_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    take_out(w)
    refused = w.start()
    assert refused.status_code == 409, refused.text
    assert w.grants() == [] and w.pending() == 0


def test_a_process_begun_before_cannot_end_in_a_connection_afterwards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    b = Browser(w, "anna", OID_ANNA)
    started = w.start()
    assert started.status_code == 200
    location = b.step_start(started.json()["start_url"])
    back = b.get(b.step_platform(location)).headers["location"]
    assert urlsplit(back).netloc == "login.microsoftonline.com"
    take_out(w)
    done = b.get(b.step_microsoft(back)).headers["location"]
    assert b.word(done) != "connected"
    assert w.grants() == []
    assert [e.facts["reason"] for e in w.journal("m365.connect.refused")] == ["service"]
