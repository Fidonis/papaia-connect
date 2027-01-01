"""The released resources of an account of the target `m365` (ADR 0004, addendum).

`resources` is JSON text. Version 1 names mailboxes and file areas, in one
canonical form: the text the registry stores and hands over is byte for byte
the text `canonical_resources` returns, so "exactly the released resources" is
a comparison of strings. The identifiers are those of Microsoft Graph (v1.0):

- site: `{hostname},{site collection GUID},{site GUID}`, the `id` of a `site`
  (https://learn.microsoft.com/en-us/graph/api/resources/site#id-property,
  example in https://learn.microsoft.com/en-us/graph/api/site-get);
- drive: the `id` of a `drive`, a document library, in the form `b!...`
  (https://learn.microsoft.com/en-us/graph/api/drive-list);
- folder: the `id` of a `driveItem` (https://learn.microsoft.com/en-us/graph/api/driveitem-get).

The older text (no `version`: `{"mailboxes": [...]}` or a list of mailboxes) is
read, never written: `handover_resources` derives version 1 from it and can only
leave things out, never add them. The bounds of version 1 hold for it as well: an older
text with more than `MAILBOXES_MAX` mailboxes cannot be read and is refused, not cut.
Nothing here talks to Microsoft.
"""

from __future__ import annotations

import json
import logging
import re
import time
from typing import Any

from papaia_connect.model import RegistryError

log = logging.getLogger("papaia_connect.resources")

VERSION = 1
# The bound of the text as it was before version 1; the canonical text is never longer.
RESOURCES_MAX = 15 * 1024
MAILBOXES_MAX = 100
AREAS_MAX = 50
EFFECTS = ("read", "write")

_GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
GUID = re.compile(_GUID)
# An SMTP address (lower case) or the object id of the user, which never changes.
MAILBOX = re.compile(r"[a-z0-9._+'-]{1,64}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
# The host of a site depends on the cloud of the application of the account. Only the
# worldwide cloud is known to an application today; another cloud is one row here once
# an application can name it. The suffixes of the others, from the endpoint lists of
# Microsoft 365 (SharePoint Online and OneDrive for Business) and the national clouds of
# https://learn.microsoft.com/en-us/graph/deployments:
#   US Government GCC High   `*.sharepoint.us`
#   US Government DoD        `*.sharepoint-mil.us`
#   China (21Vianet)         `*.sharepoint.cn`
# (learn.microsoft.com/en-us/microsoft-365/enterprise/: the pages
# microsoft-365-u-s-government-gcc-high-endpoints, microsoft-365-u-s-government-dod-endpoints
# and urls-and-ip-address-ranges-21vianet, section "SharePoint Online and OneDrive")
# GCC (the US Government cloud that shares the global endpoints) uses `sharepoint.com`.
SITE_SUFFIX = {"worldwide": "sharepoint.com"}
# `<tenant>.<suffix>`: exactly three labels, no wildcard, no port. The hosts of OneDrive
# (`<tenant>-my`) and of the admin centre (`<tenant>-admin`) are no team resources.
_TENANT = r"(?![a-z0-9-]*-(?:my|admin)\.)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"


def site_pattern(cloud: str) -> re.Pattern[str]:
    suffix = SITE_SUFFIX.get(cloud)
    if suffix is None:
        raise _bad("the cloud of the application has no known SharePoint host")
    return re.compile(rf"{_TENANT}\.{re.escape(suffix)},{_GUID},{_GUID}")


# Drive ids are opaque and case sensitive; Graph writes them `b!` + base64url.
DRIVE = re.compile(r"b![A-Za-z0-9_-]{16,128}")
# Item ids are opaque and case sensitive; SharePoint writes 34 upper-case letters and digits.
ITEM = re.compile(r"[A-Za-z0-9!_-]{8,128}")

_KEYS = frozenset({"version", "mailboxes", "areas"})
_AREA_KEYS = frozenset({"site", "drive", "folder", "effects"})


def _bad(detail: str) -> RegistryError:
    # Never the value itself: the detail may reach a log or a caller.
    return RegistryError("CONNECT-INVALID", f"resources: {detail}")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _bad("duplicate key")
        out[key] = value
    return out


def _refuse_constant(_: str) -> Any:
    raise _bad("not JSON")


def _parse(value: object) -> Any:
    if not isinstance(value, str) or not 0 < len(value.encode()) <= RESOURCES_MAX:
        raise _bad("empty or too long")
    try:
        return json.loads(value, object_pairs_hook=_pairs, parse_constant=_refuse_constant)
    except RegistryError:
        raise
    except ValueError:
        raise _bad("not JSON") from None


def _folded(value: object) -> str:
    """Lower case of an ASCII text. Anything else is refused, not folded: U+212A (Kelvin)
    would otherwise become `k`, and white space around a value would vanish unseen."""
    return value.lower() if isinstance(value, str) and value.isascii() else ""


def _mailbox(value: object) -> str | None:
    text = _folded(value)
    return text if MAILBOX.fullmatch(text) or GUID.fullmatch(text) else None


def _site(value: object, pattern: re.Pattern[str]) -> str | None:
    text = _folded(value)
    return text if pattern.fullmatch(text) else None


def _dump(mailboxes: list[str], areas: list[dict[str, Any]]) -> str:
    body = {"version": VERSION, "mailboxes": mailboxes, "areas": areas}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _area(item: object, index: int, pattern: re.Pattern[str]) -> dict[str, Any]:
    if not isinstance(item, dict) or not {"site", "drive", "effects"} <= item.keys():
        raise _bad(f"areas[{index}] needs site, drive and effects")
    if item.keys() - _AREA_KEYS:
        raise _bad(f"areas[{index}] has an unknown key")
    site = _site(item["site"], pattern)
    drive, folder = item["drive"], item.get("folder")
    if site is None:
        raise _bad(f"areas[{index}].site is not a site id of Microsoft Graph")
    if not isinstance(drive, str) or not DRIVE.fullmatch(drive):
        raise _bad(f"areas[{index}].drive is not a drive id of Microsoft Graph")
    if "folder" in item and (not isinstance(folder, str) or not ITEM.fullmatch(folder)):
        raise _bad(f"areas[{index}].folder is not an item id of Microsoft Graph")
    effects = item["effects"]
    if (
        not isinstance(effects, list)
        or not 0 < len(effects) <= len(EFFECTS)
        or not all(isinstance(e, str) and e in EFFECTS for e in effects)
        or len(set(effects)) != len(effects)
    ):
        raise _bad(f"areas[{index}].effects must be a list of read and write, once each")
    out: dict[str, Any] = {"site": site, "drive": drive, "effects": sorted(effects)}
    if folder is not None:
        out["folder"] = folder
    return out


def canonical_resources(value: object, cloud: str = "worldwide") -> str:
    """Check version 1 and return its canonical text; raises `CONNECT-INVALID` otherwise.

    Sorted, lower case where Microsoft does not care (addresses, hosts, GUIDs), compact,
    ASCII. A second pass changes nothing, and nothing is added: no effect implies another.
    The hosts of the sites must be those of `cloud`, the cloud of the application.
    """
    pattern = site_pattern(cloud)
    parsed = _parse(value)
    if not isinstance(parsed, dict) or parsed.keys() - _KEYS or "version" not in parsed:
        raise _bad("an object with version, mailboxes and areas is needed")
    version = parsed["version"]
    if type(version) is not int or version != VERSION:
        raise _bad("unknown version")
    raw_mailboxes, raw_areas = parsed.get("mailboxes", []), parsed.get("areas", [])
    if not isinstance(raw_mailboxes, list) or not isinstance(raw_areas, list):
        raise _bad("mailboxes and areas must be lists")
    if len(raw_mailboxes) > MAILBOXES_MAX or len(raw_areas) > AREAS_MAX:
        raise _bad("too many entries")
    mailboxes = []
    for i, item in enumerate(raw_mailboxes):
        mailbox = _mailbox(item)
        if mailbox is None:
            raise _bad(f"mailboxes[{i}] is no address and no object id")
        mailboxes.append(mailbox)
    if len(set(mailboxes)) != len(mailboxes):
        raise _bad("duplicate mailbox")
    areas = [_area(item, i, pattern) for i, item in enumerate(raw_areas)]
    keys = [(a["site"], a["drive"], a.get("folder", "")) for a in areas]
    if len(set(keys)) != len(keys):
        raise _bad("duplicate area")
    whole = {(a["site"], a["drive"]): set(a["effects"]) for a in areas if "folder" not in a}
    for i, a in enumerate(areas):
        # What the whole library already allows, a folder in it adds nothing to: the entries
        # add up, so this one has no effect and is most likely a slip of the operator.
        if "folder" in a and set(a["effects"]) <= whole.get((a["site"], a["drive"]), set()):
            raise _bad(f"areas[{i}] adds nothing to the entry of its library")
    areas.sort(key=lambda a: (a["site"], a["drive"], a.get("folder", "")))
    text = _dump(sorted(mailboxes), areas)
    if len(text.encode()) > RESOURCES_MAX:
        raise _bad("empty or too long")
    return text


def _legacy_mailboxes(parsed: Any, account: str) -> list[str] | None:
    if isinstance(parsed, dict) and set(parsed) == {"mailboxes"}:
        parsed = parsed["mailboxes"]
    if not isinstance(parsed, list):
        return None
    found = {m for m in map(_mailbox, parsed) if m is not None}
    if len(found) > MAILBOXES_MAX:
        # The bound of the writes holds for what is read. Leaving some out would take
        # mailboxes away unseen, so a text beyond it cannot be read: it is refused.
        return None
    if len(found) != len(parsed):
        warn_once(
            account, f"resources of the older form: {len(parsed) - len(found)} entries dropped"
        )
    return sorted(found)


WARN_EVERY_S = 3600.0
WARNED_MAX = 1024
_warned: dict[str, float] = {}


def warn_once(account: str, message: str) -> None:
    """A warning with the id of the account, at most once an hour for each account."""
    now = time.monotonic()
    if now - _warned.get(account, -WARN_EVERY_S) < WARN_EVERY_S:
        return
    if len(_warned) >= WARNED_MAX:
        _warned.clear()
    _warned[account] = now
    log.warning("account %s: %s", account, message)


def read_resources(stored: str, account: str = "") -> str | None:
    """The canonical text of what a stored `resources` releases; None when it cannot be read.

    Version 1 is checked again, with the hosts of any known cloud (the cloud of the
    application was checked when the text was written). The older form is mapped to
    version 1 with its valid mailboxes and no areas. Never more than the text names.
    """
    try:
        parsed = _parse(stored)
        if isinstance(parsed, dict) and "version" in parsed:
            return _dump_checked(stored)
        mailboxes = _legacy_mailboxes(parsed, account)
    except RegistryError:
        return None
    return None if mailboxes is None else _dump(mailboxes, [])


def _dump_checked(stored: str) -> str:
    # The host belongs to a cloud that is not known here; every known one is allowed.
    last: RegistryError | None = None
    for cloud in SITE_SUFFIX:
        try:
            return canonical_resources(stored, cloud)
        except RegistryError as exc:
            last = exc
    raise last or _bad("no cloud")


def handover_resources(stored: str, account: str = "") -> str:
    """What a stored `resources` releases, for the lists; nothing when it cannot be read.

    Never raises. The hand-over itself does not use this: it refuses an unreadable text.
    """
    text = read_resources(stored, account)
    if text is None:
        warn_once(account, "resources cannot be read: nothing is released")
        return _dump([], [])
    return text


def resource_counts(text: str) -> dict[str, int]:
    """How many mailboxes and areas a text releases, for the journal (never the identifiers)."""
    parsed = json.loads(handover_resources(text))
    return {"mailboxes": len(parsed["mailboxes"]), "areas": len(parsed["areas"])}


LEGACY_OK, LEGACY_DROPS, LEGACY_TOO_MANY = "legacy", "legacy-drops-entries", "legacy-too-many"
LEGACY_LONG = "legacy-too-long"
CURRENT, UNREADABLE = "version-1", "unreadable"
KINDS = (CURRENT, LEGACY_OK, LEGACY_DROPS, LEGACY_TOO_MANY, LEGACY_LONG, UNREADABLE)


def assess(stored: str) -> tuple[str, str | None]:
    """(kind, version 1 text) of a stored `resources`, for the operator's check.

    `legacy` is an older text that version 1 names without loss: every entry valid, at most
    `MAILBOXES_MAX` of them; its second part is the text it can be lifted to. Nothing else
    has a second part. The text is never written here.
    """
    try:
        parsed = _parse(stored)
        if isinstance(parsed, dict) and "version" in parsed:
            return (CURRENT, None) if _dump_checked(stored) else (UNREADABLE, None)
        if isinstance(parsed, dict) and set(parsed) == {"mailboxes"}:
            parsed = parsed["mailboxes"]
        if not isinstance(parsed, list):
            return UNREADABLE, None
        valid = [m for m in map(_mailbox, parsed) if m is not None]
        found = set(valid)
    except RegistryError:
        return UNREADABLE, None
    if len(found) > MAILBOXES_MAX:
        return LEGACY_TOO_MANY, None
    if len(valid) != len(parsed):
        return LEGACY_DROPS, None
    lifted = _dump(sorted(found), [])
    # Version 1 names the same mailboxes in a longer text; it must still be readable, and be
    # handed over as the older text is, or lifting would take a working account away.
    if read_resources(lifted) != read_resources(stored) or read_resources(lifted) is None:
        return LEGACY_LONG, None
    return LEGACY_OK, lifted


def liftable(stored: str) -> str | None:
    """The version 1 text an older text can be lifted to without any change of what it
    releases, or None. Checked again by the lift itself, right before it writes."""
    kind, lifted = assess(stored)
    if kind != LEGACY_OK or lifted is None:
        return None
    return lifted if read_resources(lifted) == read_resources(stored) else None
