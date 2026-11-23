"""Check that every CONNECTIONS-* code in the server code is in the kit's error list.

The registry answers with the error envelope of the kit (`error.v1`); a code
the kit does not list would get the generic class and text, so a client could
not tell what happened. Every string literal of the Python files under the
given directories is searched; a code must stand whole in one literal, so a
code put together at run time (for example in an f-string) is reported too.

    uv run --locked python ci/error_codes.py src/papaia_connections

Exit code 0 when every code is listed, 1 with one line per unknown code and
its places, 2 on a usage error.
"""

from __future__ import annotations

import ast
import re
import sys
from collections.abc import Iterator
from pathlib import Path

from papaia_kit.errors import is_known_code

# The prefix and whatever follows of the characters a code is made of: an
# incomplete code ("CONNECTIONS-" in front of a placeholder) is reported.
_CODE = re.compile(r"(?<![A-Z0-9-])CONNECTIONS-[A-Z0-9-]*")


def _literals(tree: ast.AST) -> Iterator[tuple[str, int]]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.value, node.lineno


def emitted(root: Path) -> dict[str, list[str]]:
    """Every code in a string literal under `root`, with its places `file:line`."""
    found: dict[str, list[str]] = {}
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        where = path.relative_to(root).as_posix()
        for text, line in _literals(tree):
            for match in _CODE.finditer(text):
                places = found.setdefault(match.group(0), [])
                if f"{where}:{line}" not in places:
                    places.append(f"{where}:{line}")
    return found


def unknown(found: dict[str, list[str]]) -> dict[str, list[str]]:
    """The codes of `found` that the kit list does not hold."""
    return {code: places for code, places in sorted(found.items()) if not is_known_code(code)}


def main(argv: list[str]) -> int:
    if not argv or not all(Path(a).is_dir() for a in argv):
        print("usage: error_codes.py DIR [DIR ...]")
        return 2
    missing: dict[str, list[str]] = {}
    total = 0
    for arg in argv:
        found = emitted(Path(arg))
        total += len(found)
        for code, places in unknown(found).items():
            missing.setdefault(code, []).extend(f"{arg}/{p}" for p in places)
    for code, places in missing.items():
        print(f"{code}: not in the error list of the kit ({', '.join(places)})")
    if missing:
        return 1
    print(f"{total} error codes, all in the error list of the kit")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
