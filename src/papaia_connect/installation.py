"""Names of installed add-ons, from the installation register of the platform core.

The core records the names every installed add-on holds in
`names-installation.json` (format `papaia.names-installation/1`) and mounts its
folder read-only into the registry. The registry reads it once, at start, with
the rule the core reads it with: a regular file, no link, not writable by group
or others, owned by root or by the account the core writes its files with. That
account is the one that owns the mounted folder or the platform catalog, which
the core writes too: a folder made by the container engine belongs to root
while the files in it belong to the account of the installation.

The kit's loader then checks every entry: roles, service accounts and audiences
only (no token exchange), each in the namespace of its add-on, never a name or
a module of the platform. A file that fails any of this is refused as a whole,
so the registry never knows half of it.
"""

from __future__ import annotations

import contextlib
import json
import os
import stat
from collections.abc import Collection
from pathlib import Path

from papaia_kit.names import InstallationRegister, load_installation_register

from papaia_connect.model import RegistryError

NAMES_FILE = "/etc/papaia/names/names-installation.json"
MAX_BYTES = 1024 * 1024
# Writable by the group or by others: anyone but the owner could change the names.
SHARED_WRITE = stat.S_IWGRP | stat.S_IWOTH
# A link is never followed, a pipe in place of the file never blocks the start.
# POSIX flags; on a system without them `lstat` alone refuses the link.
OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


def refusal_of(found: os.stat_result, owners: Collection[int]) -> str | None:
    """Why a file of this kind, mode and owner is not read, or None."""
    if stat.S_ISLNK(found.st_mode):
        return "is a link"
    if not stat.S_ISREG(found.st_mode):
        return "is not a regular file"
    if found.st_mode & SHARED_WRITE:
        return "is writable by group or others"
    if found.st_uid not in owners:
        return "belongs to another account"
    return None


def _refused(reason: str) -> RegistryError:
    return RegistryError("CONNECT-INVALID", f"installation register {reason}")


def _owners(path: Path, also: Path | None) -> set[int]:
    owners = {0, os.stat(path.parent).st_uid}
    if also is not None:
        with contextlib.suppress(OSError):  # no catalog yet: it adds no account
            owners.add(os.stat(also).st_uid)
    return owners


def _content(path: Path, also: Path | None) -> bytes | None:
    """The bytes of the register, None when there is none."""
    try:
        named = os.lstat(path)
    except FileNotFoundError:
        return None
    owners = _owners(path, also)
    if reason := refusal_of(named, owners):
        raise _refused(reason)
    with os.fdopen(os.open(path, OPEN_FLAGS), "rb") as handle:
        # The file that was opened is the one that is judged.
        if reason := refusal_of(os.fstat(handle.fileno()), owners):
            raise _refused(reason)
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise _refused(f"is larger than {MAX_BYTES} bytes")
    return data


def read_installed(
    path: str | Path = NAMES_FILE, *, also: Path | None = None
) -> InstallationRegister:
    """The names of the installed add-ons; empty while there is no register.

    `also`: another file the core writes, whose owner may own the register.
    Raises `CONNECT-INVALID` for a file that is not read or not accepted.
    """
    try:
        data = _content(Path(path), also)
    except OSError as exc:
        raise _refused(f"cannot be read ({type(exc).__name__})") from None
    if data is None:
        return InstallationRegister(())
    try:
        return load_installation_register(json.loads(data.decode("utf-8")))
    except (ValueError, RecursionError) as exc:
        # InvalidRegister is a ValueError and names the entry and the rule.
        raise _refused(f"is not accepted: {exc}") from None
