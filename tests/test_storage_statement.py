"""The storage statement: concrete journal retention, complete categories, controller notice."""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from papaia_kit.cli import main as kit

from papaia_connect.model import RegistryError
from papaia_connect.worm import RETENTION_DAYS, S3Target

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "deploy" / "catalog" / "exposes.yaml"
README = ROOT / "README.md"
OPERATOR_PAGE = ROOT / "docs" / "betrieb" / "journal-aufbewahrung.md"
CHANGELOG = ROOT / "CHANGELOG.md"
EXAMPLE = ROOT / ".env.example"


def release_section() -> str:
    """The CHANGELOG section of the version in pyproject.toml (the release of this tree)."""
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = pyproject["project"]["version"]
    text = CHANGELOG.read_text(encoding="utf-8")
    return text.split(f"## [{version}]", 1)[1].split("\n## [", 1)[0]


def storage() -> dict[str, Any]:
    [found] = yaml.safe_load(ENTRY.read_text(encoding="utf-8"))["exposes"]
    result = found["storage"]
    assert isinstance(result, dict)
    return result


def category(cid: str) -> dict[str, Any]:
    [found] = [c for c in storage()["categories"] if c["id"] == cid]
    assert isinstance(found, dict)
    return found


def rendered(path: Path) -> str:
    """The text a reader sees: no markup, no line breaks inside sentences."""
    text = path.read_text(encoding="utf-8")
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[`*>#|]", " ", text)
    return re.sub(r"\s+", " ", text)


# --- catalog ------------------------------------------------------------------


def test_the_statement_passes_the_manifest_suite_of_the_kit() -> None:
    assert kit(["conformance", "manifest", "--core-profile", str(ENTRY)]) == 0


def test_the_journal_is_kept_180_days_with_its_reason() -> None:
    journal = category("journal")
    retention = journal["retention"]
    assert retention["days"] == 180 == RETENTION_DAYS
    assert "until" not in retention
    assert "legal_obligation" not in ENTRY.read_text(encoding="utf-8")
    note = retention["note"]
    assert "Prüfzyklus" in note["de"] and "audit cycle" in note["en"]
    assert "Betreiber" in note["de"] and "operator" in note["en"]


@pytest.mark.parametrize("cid", ["persons", "mandates"])
def test_persons_and_mandates_are_declared_completely(cid: str) -> None:
    c = category(cid)
    for key in ("title", "purpose", "legal_basis"):
        assert c[key]["de"] and c[key]["en"], key
    assert c["retention"]["until"] == "account_deleted"
    assert c["retention"]["note"]["de"] and c["retention"]["note"]["en"]
    assert c["data_class"] == "personal"
    assert c["erasure"] in {"me_api", "on_request"}


def test_persons_are_erased_by_the_operator_and_mandates_with_the_account() -> None:
    persons, mandates = category("persons"), category("mandates")
    assert persons["erasure"] == "on_request"
    assert persons["on_request"]["responsible"]["en"] == "Operator of the installation"
    assert "Gruppen" in persons["purpose"]["de"] and "groups" in persons["purpose"]["en"]
    assert mandates["erasure"] == "me_api"
    assert "Zustimmung" in mandates["purpose"]["de"] and "consent" in mandates["purpose"]["en"]


def test_an_ended_mandate_is_kept_until_the_account_or_the_service_goes() -> None:
    """Ending a mandate only sets ended_at; the row goes with the account or the service."""
    retention = category("mandates")["retention"]
    assert retention["until"] == "account_deleted"
    de, en = retention["note"]["de"], retention["note"]["en"]
    assert "Bis die Vollmacht endet" not in de and "until the mandate ends" not in en.lower()
    assert "Konto gelöscht" in de and "Dienst" in de and "ended_at" in de
    assert "account is deleted" in en and "service is removed" in en and "ended_at" in en


def test_the_docs_keep_an_ended_mandate_until_the_account_or_the_service_goes() -> None:
    readme = rendered(README)
    assert "until the mandate ends" not in readme
    assert "the service is removed from the account" in readme
    assert "an ended mandate stays recorded" in readme
    [row] = [
        line
        for line in OPERATOR_PAGE.read_text(encoding="utf-8").splitlines()
        if line.startswith("| `mandates` |")
    ]
    *_, term, erasure, _ = row.split("|")
    assert "bis die Vollmacht endet" not in term
    assert "Konto gelöscht" in term and "Dienst" in term
    assert "DELETE /api/v1/me/accounts/{id}" in erasure
    assert "löscht nicht" in erasure


def test_the_removal_of_persons_who_left_is_documented() -> None:
    added, limits = release_section().split("### Known limitations", 1)
    assert "remove-person" in added and "ausgeschiedene-personen.md" in added
    assert "persons who left follows" not in limits
    page = ROOT / "docs" / "betrieb" / "ausgeschiedene-personen.md"
    assert "--confirm" in page.read_text(encoding="utf-8")
    readme = README.read_text(encoding="utf-8")
    assert "docs/betrieb/ausgeschiedene-personen.md" in readme
    assert "ausgeschiedene-personen.md" in OPERATOR_PAGE.read_text(encoding="utf-8")


def test_every_category_names_the_operator_as_controller() -> None:
    for c in storage()["categories"]:
        assert "Verantwortlich" in c["legal_basis"]["de"], c["id"]
        assert "controller" in c["legal_basis"]["en"], c["id"]
    assert [c["id"] for c in storage()["categories"]] == [
        "accounts",
        "journal",
        "persons",
        "mandates",
    ]


# --- write-once copy ----------------------------------------------------------


@pytest.fixture
def s3_env(tmp_path: Path) -> dict[str, str]:
    ak, sk = tmp_path / "ak", tmp_path / "sk"
    for f in (ak, sk):
        f.write_text("x\n")
        f.chmod(0o600)
    return {
        "CONNECT_WORM_S3_URL": "https://s3.example.test",
        "CONNECT_WORM_S3_BUCKET": "worm",
        "CONNECT_WORM_S3_ACCESS_KEY_FILE": str(ak),
        "CONNECT_WORM_S3_SECRET_KEY_FILE": str(sk),
    }


@pytest.fixture
def http() -> Iterator[httpx.AsyncClient]:
    yield httpx.AsyncClient()


def _s3(env: dict[str, str], http: httpx.AsyncClient) -> S3Target:
    from papaia_connect.main import worm_targets_from_env  # noqa: PLC0415

    [target] = worm_targets_from_env(env, http)
    assert isinstance(target, S3Target)
    return target


def test_the_copy_is_kept_180_days_by_default(
    s3_env: dict[str, str], http: httpx.AsyncClient
) -> None:
    assert _s3(s3_env, http).retention_days == 180


def test_a_longer_retention_of_the_operator_is_used_as_given(
    s3_env: dict[str, str], http: httpx.AsyncClient
) -> None:
    longer = {**s3_env, "CONNECT_WORM_RETENTION_DAYS": "730"}
    assert _s3(longer, http).retention_days == 730


@pytest.mark.parametrize("value", ["0", "-1", "-365", "abc", "365d", "", "3.5"])
def test_zero_negative_or_non_numeric_retention_is_refused(
    s3_env: dict[str, str], http: httpx.AsyncClient, value: str
) -> None:
    from papaia_connect.main import worm_targets_from_env  # noqa: PLC0415

    with pytest.raises(RegistryError) as exc:
        worm_targets_from_env({**s3_env, "CONNECT_WORM_RETENTION_DAYS": value}, http)
    assert exc.value.code == "CONNECT-INVALID"


def test_the_example_configuration_has_the_default_retention() -> None:
    lines = EXAMPLE.read_text(encoding="utf-8").splitlines()
    assert "CONNECT_WORM_RETENTION_DAYS=180" in lines


# --- static exception ---------------------------------------------------------


def test_the_execve_exception_names_the_operator_configuration() -> None:
    data = tomllib.loads((ROOT / "static-exceptions.toml").read_text(encoding="utf-8"))
    [entry] = [
        e
        for e in data["exception"]
        if (e["path"], e["within"], e["subject"])
        == ("src/papaia_connect/main.py", "main", "os.execve")
    ]
    assert entry["input"] == "operator-config"
    assert "CONNECT_OPENSSL_KRITIS_CONF" in entry["reason"]
    assert entry["approved_by"] == (
        "connect maintainers; countersigned by the security officer (ISB, Fidonis GmbH), 2026-11-25"
    )


def test_the_static_suite_passes_with_approved_exceptions_only() -> None:
    cwd = Path.cwd()
    os.chdir(ROOT)
    try:
        assert kit(["conformance", "static", "src/papaia_connect", "--require-approved"]) == 0
    finally:
        os.chdir(cwd)


# --- documentation ------------------------------------------------------------


LEGAL_EN = ("controller", "balancing of interests", "Art. 6(1)(f)", "Art. 6(1)(b)", "§ 26 BDSG")
LEGAL_DE = (
    "Verantwortlicher",
    "Interessenabwägung",
    "Art. 6 Abs. 1 lit. f",
    "Art. 6 Abs. 1 lit. b",
    "§ 26 BDSG",
    "Art. 30",
)


def test_the_readme_has_the_controller_notice() -> None:
    text = rendered(README)
    for word in (*LEGAL_EN, "Art. 30", "record of processing activities"):
        assert word in text, word


def test_the_operator_page_has_the_controller_notice() -> None:
    text = rendered(OPERATOR_PAGE)
    for word in (*LEGAL_DE, "Verzeichnis der Verarbeitungstätigkeiten"):
        assert word in text, word


def test_the_operator_page_describes_the_term_and_the_truncation() -> None:
    text = rendered(OPERATOR_PAGE)
    for word in (
        "180 Tage",
        "CONNECT_WORM_RETENTION_DAYS",
        "Prüfpunkt",
        "verify-journal",
        "HMAC",
        "90 Tage",
        "nichts automatisch entfernt",
        "COMPLIANCE",
    ):
        assert word in text, word
    assert "365 Tage" not in text
    assert "365 Tage" not in rendered(ROOT / "docs" / "betrieb" / "ausgeschiedene-personen.md")


def test_the_readme_describes_the_term_and_warns_before_the_first_export() -> None:
    text = rendered(README)
    assert "default 180" in text and "default 365" not in text
    assert "checkpoint" in text and "verify-journal starts at the newest checkpoint" in text
    assert "cannot be shortened" in text and "before the first export" in text
    assert "operator's decision" in text


def test_the_changelog_names_the_truncation_as_a_known_limitation() -> None:
    section = release_section()
    assert "### Known limitations" in section
    limits = section.split("### Known limitations", 1)[1]
    assert "truncation" in limits and "180-day" in limits


LINK = re.compile(r"\]\(([^)\s]+)\)")


def _anchors(path: Path) -> set[str]:
    anchors = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        if m := re.match(r"#{1,6}\s+(.*)", line):
            slug = re.sub(r"[^\w\- ]", "", m.group(1).strip().lower()).replace(" ", "-")
            anchors.add(slug)
    return anchors


def _docs() -> list[Path]:
    return [README, CHANGELOG, *sorted((ROOT / "docs").rglob("*.md"))]


def test_every_relative_link_of_the_docs_resolves() -> None:
    assert OPERATOR_PAGE in _docs()
    broken = []
    for doc in _docs():
        for target in LINK.findall(doc.read_text(encoding="utf-8")):
            if re.match(r"[a-z]+:", target):
                continue
            file, _, anchor = target.partition("#")
            dest = (doc.parent / file).resolve() if file else doc
            missing = not dest.exists()
            if missing or (anchor and dest.suffix == ".md" and anchor not in _anchors(dest)):
                broken.append(f"{doc.name}: {target}")
    assert broken == []


def test_the_readme_links_the_operator_page() -> None:
    assert "docs/betrieb/journal-aufbewahrung.md" in README.read_text(encoding="utf-8")
