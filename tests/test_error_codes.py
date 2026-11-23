"""Static check: every CONNECTIONS-* code in the server code is in the kit list."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import error_codes

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "error_codes"


def test_the_server_code_emits_only_codes_of_the_kit_list() -> None:
    found = error_codes.emitted(ROOT / "src" / "papaia_connections")
    assert "CONNECTIONS-UNAUTHENTICATED" in found and "CONNECTIONS-SERVICE-HELD" in found
    assert error_codes.unknown(found) == {}


def test_a_code_outside_the_kit_list_is_reported_with_its_place() -> None:
    found = error_codes.emitted(FIXTURES / "unknown")
    assert set(found) == {"CONNECTIONS-INVALID", "CONNECTIONS-NOT-IN-KIT"}
    assert error_codes.unknown(found) == {"CONNECTIONS-NOT-IN-KIT": ["refuse.py:4"]}


def test_a_code_assembled_in_an_f_string_is_refused() -> None:
    """Only whole literals count: a code built at run time cannot be checked."""
    found = error_codes.emitted(FIXTURES / "known")
    assert error_codes.unknown(found) == {"CONNECTIONS-": ["refuse.py:5"]}


def test_the_command_fails_on_an_unknown_code_and_passes_on_the_server_code() -> None:
    script = ROOT / "ci" / "error_codes.py"
    bad = subprocess.run(
        [sys.executable, str(script), str(FIXTURES / "unknown")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == 1
    assert "CONNECTIONS-NOT-IN-KIT" in bad.stdout and "refuse.py:4" in bad.stdout
    good = subprocess.run(
        [sys.executable, str(script), str(ROOT / "src" / "papaia_connections")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert good.returncode == 0, good.stdout + good.stderr
