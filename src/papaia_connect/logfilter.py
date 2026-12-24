"""Keep what the browser carries in the address of the connection routes out of the access log."""

from __future__ import annotations

import logging

from papaia_connect.person_config import CALLBACK_PATH, SESSION_PATH, START_PATH

PATHS = (START_PATH, SESSION_PATH, CALLBACK_PATH)
REDACTED = "?redacted"


class QueryRedactor(logging.Filter):
    """The access log of uvicorn names the full path of a request, query included. The ticket,
    the state and the code of a connection are in that query, so it is cut off for these routes."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):  # noqa: PLR2004
            path = args[2]
            head, mark, _ = path.partition("?")
            if mark and head in PATHS:
                record.args = (*args[:2], head + REDACTED, *args[3:])
        return True
