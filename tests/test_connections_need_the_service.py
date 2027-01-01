"""A connection of a person is made only while the service m365-connect is configured."""

from __future__ import annotations

import asyncio
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from person_world import OID_ANNA, Browser, PersonWorld
from test_m365_person_rotation import link

from papaia_connect.main import persons_have_their_service
from papaia_connect.person_config import persons_config
from papaia_connect.person_connections import Access, PersonConnections
from papaia_connect.removal import remove_service


def make(tmp_path: Path, mp: pytest.MonkeyPatch) -> PersonWorld:
    return PersonWorld(tmp_path, mp, expected=link({"anna": OID_ANNA}))


def take_out(w: PersonWorld) -> None:
    """The installation no longer maps a client to m365, and the registry was restarted."""
    w.registry.services = tuple(s for s in w.registry.services if s != "m365-connect")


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
    assert b.word(done) == "locked"  # the browser gets the word of a refused step
    assert w.grants() == []


def test_a_renewal_is_refused_once_the_service_is_not_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = PersonWorld(tmp_path, monkeypatch, expected=link({"anna": OID_ANNA}), exchanges_per_hour=1)
    account = w.connect_anna()
    services = w.registry.services
    take_out(w)
    before = (w.refresh_token_of(account), len(w.replica.requests), w.grants()[0].generation)
    assert w.token("anna", account) == "CONNECT-STATE"
    assert (
        w.refresh_token_of(account),
        len(w.replica.requests),
        w.grants()[0].generation,
    ) == before
    # The refused call used none of the single exchange of the hour.
    w.registry.services = services
    assert isinstance(w.token("anna", account), Access)


def test_a_registry_not_restarted_makes_no_connection_once_the_service_was_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = make(tmp_path, monkeypatch)
    b = Browser(w, "anna", OID_ANNA)
    started = w.start()  # the registry has seen the service and no removal
    assert started.status_code == 200
    location = b.step_start(started.json()["start_url"])
    back = b.get(b.step_platform(location)).headers["location"]
    # The operator removes the service from the database; this process still maps a client.
    asyncio.run(
        w.store.put_hold("m365-connect", "brake")
    )  # something to remove, so the run goes on
    asyncio.run(remove_service(w.store, w.signer, "m365-connect", operator="dora", reason="gone"))
    assert "m365-connect" in w.registry.services
    done = b.get(b.step_microsoft(back)).headers["location"]
    assert b.word(done) == "locked"
    assert w.grants() == [] and not w.store._envelopes
    assert [a.id for a in asyncio.run(w.store.accounts()) if a.owner == "person:anna"] == []
    assert w.start().status_code == 409
    # A registry started afterwards has seen the removal and works as a service installed anew.
    w.registry.persons = PersonConnections(
        w.registry,
        w.config,
        w.redeemer,
        w.platform,
        expected_oid=link({"anna": OID_ANNA}),
    )
    assert Browser(w, "anna", OID_ANNA).connect() == "connected"


def test_the_start_warns_when_connections_are_on_and_the_service_is_not_configured(
    caplog: pytest.LogCaptureFixture,
) -> None:
    on = persons_config(
        {
            "CONNECT_M365_PERSONS": "direct",
            "CONNECT_PUBLIC_URL": "https://connect.example.test",
            "CONNECT_M365_SESSION_CLIENT": "connect-m365-session",
            "CONNECT_OIDC_ISSUER": "https://id.example.test/realms/papaia",
        }
    )
    with caplog.at_level("WARNING", logger="papaia_connect.start"):
        assert persons_have_their_service(on, {"flow", "m365-connect"})
        assert persons_have_their_service(persons_config({}), {"flow"})  # off: nothing to say
        assert caplog.records == []
        assert not persons_have_their_service(on, {"flow"})
    [record] = caplog.records
    assert "CONNECT_M365_PERSONS" in record.getMessage() and "m365-connect" in record.getMessage()
