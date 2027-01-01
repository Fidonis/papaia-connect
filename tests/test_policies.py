"""The policy files of the key service: what they allow and what they do not."""

from __future__ import annotations

import re
from pathlib import Path
from typing import NamedTuple

import pytest

DIR = Path(__file__).resolve().parent.parent / "deploy" / "openbao"
EXAMPLE = "m365-example"
RENEW = "auth/token/renew-self"
PATH = re.compile(r'path\s+"([^"]+)"\s*\{(.*?)\n\}', re.S)
# What may never be allowed to either token.
FORBIDDEN = ("export", "backup", "restore", "import", "csr", "hmac", "encrypt", "decrypt", "sudo")


class Rule(NamedTuple):
    capabilities: set[str]
    allowed: dict[str, list[str]]
    denied: dict[str, list[str]]
    required: list[str] = []  # noqa: RUF012 - read only


def parse(name: str) -> dict[str, Rule]:
    """The rules of a policy file by path."""
    text = "\n".join(
        line for line in (DIR / name).read_text().splitlines() if not line.lstrip().startswith("#")
    )
    out: dict[str, Rule] = {}
    for path, body in PATH.findall(text):
        caps = re.search(r"capabilities\s*=\s*\[([^\]]*)\]", body)
        assert caps, path
        found: dict[str, dict[str, list[str]]] = {}
        for kind in ("allowed_parameters", "denied_parameters"):
            block = re.search(kind + r"\s*=\s*\{(.*?)\}", body, re.S)
            found[kind] = {}
            if block:
                for key, values in re.findall(r'"([^"]+)"\s*=\s*\[([^\]]*)\]', block.group(1)):
                    found[kind][key] = re.findall(r'"([^"]+)"', values)
        out[path] = Rule(
            set(re.findall(r'"([^"]+)"', caps.group(1))),
            found["allowed_parameters"],
            found["denied_parameters"],
            re.findall(
                r'"([^"]+)"',
                m.group(1)
                if (m := re.search(r"required_parameters\s*=\s*\[([^\]]*)\]", body))
                else "",
            ),
        )
    return out


@pytest.mark.parametrize("name", ["connect-m365-sign.hcl", "connect-m365-manage.hcl"])
def test_no_policy_has_a_glob_a_forbidden_path_or_sudo(name: str) -> None:
    policy = parse(name)
    assert policy
    for path, entry in policy.items():
        if path == RENEW:
            continue  # the one path outside the key: the token renews itself
        assert path.endswith(EXAMPLE) or path.startswith(f"transit/keys/{EXAMPLE}/")
        assert not re.search(r"[*+]", path), path  # no glob over key names
        assert not any(f"/{word}" in path for word in FORBIDDEN), path
        assert not {"sudo", "delete"} & entry.capabilities
    text = (DIR / name).read_text()
    assert "sys/" not in text
    assert text.count("auth/") == (1 if name == "connect-m365-sign.hcl" else 0)


def test_the_service_policy_signs_and_reads_one_key_with_limited_parameters() -> None:
    policy = parse("connect-m365-sign.hcl")
    assert set(policy) == {f"transit/sign/{EXAMPLE}", f"transit/keys/{EXAMPLE}", RENEW}
    # the token renews itself and can do nothing else with `auth/`
    assert policy[RENEW].capabilities == {"update"} and not policy[RENEW].allowed
    sign, read = policy[f"transit/sign/{EXAMPLE}"], policy[f"transit/keys/{EXAMPLE}"]
    assert sign.capabilities == {"update"} and read.capabilities == {"read"}
    assert sign.allowed == {
        "input": [],
        "hash_algorithm": ["sha2-256"],
        "signature_algorithm": ["pss", "pkcs1v15"],
        "salt_length": ["hash"],
        "key_version": [],
    }
    assert "batch_input" not in sign.allowed
    assert read.allowed == {} == read.denied


def test_the_manager_policy_denies_the_two_flags_with_empty_lists_where_they_could_be_set() -> None:
    policy = parse("connect-m365-manage.hcl")
    assert set(policy) == {
        f"transit/keys/{EXAMPLE}",
        f"transit/keys/{EXAMPLE}/config",
        f"transit/keys/{EXAMPLE}/rotate",
        f"transit/keys/{EXAMPLE}/trim",
        f"transit/sign/{EXAMPLE}",
    }
    for path in (f"transit/keys/{EXAMPLE}", f"transit/keys/{EXAMPLE}/config"):
        denied = policy[path].denied
        # an EMPTY list refuses the parameter in every value; ["true"] would be bypassed
        assert denied["exportable"] == [] and denied["allow_plaintext_backup"] == []
    assert policy[f"transit/keys/{EXAMPLE}"].allowed == {"type": ["rsa-2048"]}
    config = policy[f"transit/keys/{EXAMPLE}/config"]
    assert set(config.allowed) == {"min_decryption_version", "min_encryption_version"}
    assert config.denied["deletion_allowed"] == []
    for entry in policy.values():  # no value list in any denial
        assert not any(entry.denied.values())


def test_the_manager_signs_pkcs1v15_only_and_must_say_so() -> None:
    manage, sign = parse("connect-m365-manage.hcl"), parse("connect-m365-sign.hcl")
    path = f"transit/sign/{EXAMPLE}"
    assert manage[path].allowed["signature_algorithm"] == ["pkcs1v15"]
    # the Transit default is `pss`: leaving the parameter out must not be a way around
    assert manage[path].required == ["signature_algorithm"]
    assert manage[path].allowed["hash_algorithm"] == ["sha2-256"]
    assert "salt_length" not in manage[path].allowed  # no PSS parameter at all
    for forbidden in ("prehashed", "marshaling_algorithm", "context", "batch_input"):
        assert forbidden not in manage[path].allowed
    # the service keeps both algorithms; it is the manager that is narrower
    assert sorted(sign[path].allowed["signature_algorithm"]) == ["pkcs1v15", "pss"]
    assert set(manage[path].allowed) < set(sign[path].allowed)


def test_the_two_policies_differ_in_what_only_the_manager_may_do() -> None:
    manage, sign = parse("connect-m365-manage.hcl"), parse("connect-m365-sign.hcl")
    only_manager = set(manage) - set(sign)
    assert set(sign) - set(manage) == {RENEW}  # only the service renews a token of its own
    assert only_manager == {
        f"transit/keys/{EXAMPLE}/config",
        f"transit/keys/{EXAMPLE}/rotate",
        f"transit/keys/{EXAMPLE}/trim",
    }
    key = f"transit/keys/{EXAMPLE}"
    assert manage[key].capabilities > sign[key].capabilities
