"""A time limit for every test: a test that hangs fails instead of running for ever."""

from __future__ import annotations

import os
import signal
from collections.abc import Iterator
from types import FrameType

import pytest

LIMIT_S = int(os.environ.get("TEST_TIMEOUT_S", "240"))


@pytest.fixture(autouse=True)
def _time_limit() -> Iterator[None]:
    if not hasattr(signal, "SIGALRM"):  # not on every platform
        yield
        return

    def expired(signum: int, frame: FrameType | None) -> None:
        pytest.fail(f"the test ran longer than {LIMIT_S} s", pytrace=False)

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(LIMIT_S)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
