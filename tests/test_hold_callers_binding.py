"""A service account that may hold is bound to the one service it belongs to."""

from __future__ import annotations

import logging

import pytest
from installed_names import register, row

from papaia_connect.main import checked_hold_callers
from papaia_connect.service_accounts import ServiceAccounts

SYNC = "svc-acme-sync"  # of the installed add-on `acme`
KNOWN = ServiceAccounts(register(row(SYNC, "acme")))
SERVICES = {SYNC: "acme", "flow-control": "flow"}


def start(entry: str) -> frozenset[str]:
    return checked_hold_callers({"CONNECT_HOLD_CALLERS": entry}, SERVICES, {}, KNOWN)


def test_an_account_of_an_add_on_holds_the_service_of_that_add_on(
    caplog: pytest.LogCaptureFixture,
) -> None:
    assert start(f"service:{SYNC}=acme") == {f"service:{SYNC}=acme"}


def test_an_account_of_an_add_on_cannot_be_named_for_a_service_of_the_platform(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.ERROR), pytest.raises(SystemExit) as stop:
        start(f"service:{SYNC}=flow")
    assert stop.value.code == 1
    assert "does not belong to service 'flow'" in caplog.text


def test_an_account_of_the_platform_cannot_be_named_for_another_service(
    caplog: pytest.LogCaptureFixture,
) -> None:
    env = {"CONNECT_HOLD_CALLERS": "service:svc-rag-ingest=flow"}
    with caplog.at_level(logging.ERROR), pytest.raises(SystemExit) as stop:
        checked_hold_callers(env, {"svc-rag-ingest": "rag", "flow-control": "flow"}, {}, KNOWN)
    assert stop.value.code == 1
    assert "does not belong to service 'flow'" in caplog.text
    ok = checked_hold_callers(
        {"CONNECT_HOLD_CALLERS": "service:svc-rag-ingest=rag"},
        {"svc-rag-ingest": "rag", "flow-control": "flow"},
        {},
        KNOWN,
    )
    assert ok == {"service:svc-rag-ingest=rag"}
