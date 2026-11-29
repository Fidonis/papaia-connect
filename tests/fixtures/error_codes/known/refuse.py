"""Fixture of the error code check: only codes of the kit list, also in an f-string."""

STATE = "CONNECT-STATE"
KIND = "KEYS"
JOINED = f"CONNECT-{KIND}"
DETAIL = f"CONNECT-TLS: {KIND}"
