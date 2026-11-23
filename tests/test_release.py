"""The release gate: version, changelog, open decisions and the recorded image digest."""

import json
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
import release

ROOT = Path(__file__).resolve().parent.parent
MAKEFILE = ROOT / "Makefile"
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


def project_version() -> str:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = data["project"]["version"]
    assert isinstance(version, str)
    return version


# This repository


def test_the_project_version_is_a_release_version() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", project_version())


def test_a_tag_of_the_project_version_passes_the_version_and_changelog_checks() -> None:
    tag = f"v{project_version()}"
    assert release.version_problems(ROOT, tag) == []
    assert release.changelog_problems(ROOT, tag) == []


def test_the_dockerfile_default_is_the_project_version() -> None:
    assert release.dockerfile_version(ROOT) == project_version()


def test_the_changelog_names_no_internal_ticket() -> None:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert release.INTERNAL_ID.search(text) is None


# Fixture trees


def tree(
    tmp_path: Path,
    *,
    version: str = "0.1.0",
    docker_version: str = "0.1.0",
    changelog: str = "## [0.1.0] - 2026-11-23\n\n### Added\n\n- The registry.\n",
    adr_status: str = "accepted",
    approved_by: str = "connections maintainers, security officer",
) -> Path:
    (tmp_path / "pyproject.toml").write_text(
        f'[project]\nname = "papaia-connections"\nversion = "{version}"\n', encoding="utf-8"
    )
    (tmp_path / "Dockerfile").write_text(
        f"FROM scratch\nARG VERSION={docker_version}\nARG REVISION=unknown\n", encoding="utf-8"
    )
    (tmp_path / "CHANGELOG.md").write_text(f"# Changelog\n\n{changelog}", encoding="utf-8")
    adr = tmp_path / "docs" / "adr"
    adr.mkdir(parents=True)
    (adr / "0001-one.md").write_text(
        f"# 0001: One\n\nStatus: {adr_status}\nDate: 2026-11-21\n", encoding="utf-8"
    )
    for name in ("license-exceptions.toml", "static-exceptions.toml"):
        (tmp_path / name).write_text(
            f'version = 1\n\n[[exception]]\napproved_by = "{approved_by}"\n', encoding="utf-8"
        )
    return tmp_path


def test_a_complete_tree_passes(tmp_path: Path) -> None:
    assert release.problems(tree(tmp_path), "v0.1.0") == []


@pytest.mark.parametrize("tag", ["0.1.0", "v0.1", "v0.1.0-rc1", "v0.1.0\n", "v01.1.0x", ""])
def test_a_tag_not_of_the_form_vxyz_is_refused(tmp_path: Path, tag: str) -> None:
    found = release.problems(tree(tmp_path), tag)
    assert found
    assert "vX.Y.Z" in found[0]


def test_a_tag_other_than_the_project_version_is_refused(tmp_path: Path) -> None:
    found = release.problems(tree(tmp_path), "v0.1.1")
    assert any("pyproject.toml" in p and "0.1.0" in p for p in found)


def test_a_development_version_is_refused(tmp_path: Path) -> None:
    found = release.problems(tree(tmp_path, version="0.1.0.dev0"), "v0.1.0")
    assert any("pyproject.toml" in p for p in found)


def test_a_dockerfile_default_other_than_the_version_is_refused(tmp_path: Path) -> None:
    found = release.problems(tree(tmp_path, docker_version="0.1.0.dev0"), "v0.1.0")
    assert any("Dockerfile" in p for p in found)


@pytest.mark.parametrize(
    "changelog",
    [
        "## [Unreleased]\n\n- Something.\n",
        "## [0.1.0]\n\n- No date.\n",
        "## [0.1.0] - 2026-13-01\n\n- No such date.\n",
        "## [0.1.0] - 2026-11-23\n\n## [0.0.9] - 2026-11-01\n\n- Empty section above.\n",
    ],
)
def test_a_changelog_without_a_dated_section_of_the_version_is_refused(
    tmp_path: Path, changelog: str
) -> None:
    found = release.problems(tree(tmp_path, changelog=changelog), "v0.1.0")
    assert any("CHANGELOG.md" in p for p in found)


@pytest.mark.parametrize("ticket", ["CONN-006", "MEB-033", "PLT-36", "E-66"])
def test_a_changelog_naming_an_internal_ticket_is_refused(tmp_path: Path, ticket: str) -> None:
    changelog = f"## [0.1.0] - 2026-11-23\n\n- The registry ({ticket}).\n"
    found = release.problems(tree(tmp_path, changelog=changelog), "v0.1.0")
    assert any("internal" in p for p in found)


def test_algorithm_names_are_not_taken_for_tickets(tmp_path: Path) -> None:
    changelog = "## [0.1.0] - 2026-11-23\n\n- AES-256, SHA-256, ML-KEM-1024, HMAC-SHA384.\n"
    assert release.problems(tree(tmp_path, changelog=changelog), "v0.1.0") == []


@pytest.mark.parametrize(
    "status", ["proposed", "accepted (security officer countersignature pending)", ""]
)
def test_an_open_decision_record_blocks_the_release(tmp_path: Path, status: str) -> None:
    found = release.problems(tree(tmp_path, adr_status=status), "v0.1.0")
    assert any("0001-one.md" in p for p in found)


def test_a_pending_countersignature_of_an_exception_blocks_the_release(tmp_path: Path) -> None:
    found = release.problems(
        tree(tmp_path, approved_by="maintainers (security officer countersignature pending)"),
        "v0.1.0",
    )
    assert any("license-exceptions.toml" in p for p in found)
    assert any("static-exceptions.toml" in p for p in found)


# The recorded digest: a trailer of the annotated tag


def git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
        cwd=repo,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "--quiet")
    git(tmp_path, "commit", "--quiet", "--allow-empty", "-m", "release")
    return tmp_path


def test_the_recorded_digest_is_read_from_the_annotated_tag(repo: Path) -> None:
    git(
        repo,
        "tag",
        "-a",
        "v0.1.0",
        "-m",
        "papaia-connections 0.1.0",
        "-m",
        f"Image-Digest: {DIGEST_A}",
    )
    assert release.recorded_digest(repo, "v0.1.0") == DIGEST_A


@pytest.mark.parametrize(
    "message",
    [
        "papaia-connections 0.1.0",
        f"Image-Digest: {DIGEST_A}\nImage-Digest: {DIGEST_B}",
        "Image-Digest: sha256:abc",
        f"Image-Digest: {DIGEST_A.upper()}",
    ],
)
def test_a_tag_without_exactly_one_valid_digest_is_refused(repo: Path, message: str) -> None:
    git(repo, "tag", "-a", "v0.1.0", "-m", message)
    with pytest.raises(release.ReleaseError):
        release.recorded_digest(repo, "v0.1.0")


def test_a_lightweight_tag_is_refused(repo: Path) -> None:
    git(repo, "tag", "v0.1.0")
    with pytest.raises(release.ReleaseError, match="annotated"):
        release.recorded_digest(repo, "v0.1.0")


def test_a_missing_tag_and_a_malformed_tag_name_are_refused(repo: Path) -> None:
    with pytest.raises(release.ReleaseError):
        release.recorded_digest(repo, "v9.9.9")
    with pytest.raises(release.ReleaseError, match="vX.Y.Z"):
        release.recorded_digest(repo, "v0.1.0;id")


def metadata(tmp_path: Path, digest: str) -> Path:
    path = tmp_path / "image-metadata.json"
    path.write_text(json.dumps({"containerimage.digest": digest}), encoding="utf-8")
    return path


def test_the_built_digest_must_equal_the_recorded_one(repo: Path) -> None:
    git(repo, "tag", "-a", "v0.1.0", "-m", f"Image-Digest: {DIGEST_A}")
    assert release.compare(repo, "v0.1.0", metadata(repo, DIGEST_A)) == []
    found = release.compare(repo, "v0.1.0", metadata(repo, DIGEST_B))
    assert found
    assert DIGEST_A in found[0]
    assert DIGEST_B in found[0]


def test_metadata_without_a_digest_is_refused(repo: Path) -> None:
    git(repo, "tag", "-a", "v0.1.0", "-m", f"Image-Digest: {DIGEST_A}")
    path = repo / "image-metadata.json"
    path.write_text("{}", encoding="utf-8")
    assert release.compare(repo, "v0.1.0", path)


def test_the_command_line_exits_1_on_a_refusal(tmp_path: Path) -> None:
    assert release.main(["check", "--tag", "v0.1.1", "--root", str(tree(tmp_path))]) == 1
    assert release.main(["check", "--tag", "v0.1.0", "--root", str(tmp_path)]) == 0


# The publish target


def publish_recipe() -> list[str]:
    lines = MAKEFILE.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("publish:"))
    recipe = []
    for line in lines[start + 1 :]:
        if line and not line.startswith(("\t", " ")):
            break
        recipe.append(line)
    return recipe


def first_line(recipe: list[str], needle: str) -> int:
    return next(i for i, line in enumerate(recipe) if needle in line)


def test_publish_refuses_to_push_before_the_built_digest_matches_the_recorded_one() -> None:
    recipe = publish_recipe()
    check = first_line(recipe, "$(RELEASE) check")
    local_build = first_line(recipe, "$(MAKE) image sbom")
    compare = first_line(recipe, "$(RELEASE) compare")
    push = first_line(recipe, "type=registry")
    sign = first_line(recipe, " sign ")
    assert check < local_build < compare < push < sign
    # After the push the pushed digest is compared once more before it is signed.
    second_compare = next(
        i for i, line in enumerate(recipe) if "$(RELEASE) compare" in line and i > push
    )
    assert second_compare < sign
    assert "type=registry" not in recipe[local_build]


def test_publish_runs_the_release_gate_of_this_repository() -> None:
    assert re.search(
        r"^RELEASE := \$\(UV_RUN\) python ci/release\.py$",
        MAKEFILE.read_text(encoding="utf-8"),
        re.MULTILINE,
    )


def test_publish_labels_and_tags_the_image_with_the_version_without_the_v() -> None:
    text = "\n".join(publish_recipe())
    assert "VERSION=$(RELEASE_VERSION)" in text
    assert "$(IMAGE_NAME):$(RELEASE_VERSION)" in text
    assert re.search(
        r"^RELEASE_VERSION = \$\(patsubst v%,%,\$\(VERSION\)\)$",
        MAKEFILE.read_text(encoding="utf-8"),
        re.MULTILINE,
    )


# Contents of the release


def test_the_example_configuration_names_no_client_that_does_not_exist() -> None:
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "connections-web" not in text


def test_no_unused_form_parser_is_a_runtime_dependency() -> None:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    names = [re.split(r"[<>=!~ \[;]", d, maxsplit=1)[0] for d in data["project"]["dependencies"]]
    assert "python-multipart" not in names
    assert "python-multipart" not in (ROOT / "uv.lock").read_text(encoding="utf-8")


def base_image() -> str:
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    froms = re.findall(r"^FROM (\S+)", text, re.MULTILINE)
    assert len(set(froms)) == 1
    return str(froms[0])


def test_the_package_list_of_the_base_image_belongs_to_the_pinned_base_image() -> None:
    listing = (ROOT / "licenses" / "base-image-packages.md").read_text(encoding="utf-8")
    assert f"`{base_image()}`" in listing.split("\n|", 1)[0]
    rows = [line for line in listing.splitlines() if line.startswith("| ") and "---" not in line]
    # header row plus the packages of a Debian slim image
    assert len(rows) > 50
    for row in rows[1:]:
        cells = [c.strip() for c in row.strip("|").split("|")]
        assert len(cells) == 3
        assert all(cells), row


def test_the_image_ships_the_package_list_of_the_base_image() -> None:
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert (
        "COPY licenses/base-image-packages.md "
        "/usr/share/licenses/papaia-connections/BASE_IMAGE_PACKAGES.md" in text
    )
