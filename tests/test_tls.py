"""TLS of the registry: 1.3 only, client certificates when a client CA is set."""

from __future__ import annotations

import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from papaia_connections.model import RegistryError
from papaia_connections.tls import server_context


def cert(tmp_path: Path, name: str) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    c = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA384())
    )
    cp, kp = tmp_path / f"{name}.crt", tmp_path / f"{name}.key"
    cp.write_bytes(c.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    kp.chmod(0o600)
    return cp, kp


def test_no_tls_settings_mean_plain_http_outside_critical_infrastructure() -> None:
    assert server_context({}) is None


def test_critical_infrastructure_refuses_plain_http() -> None:
    with pytest.raises(RegistryError):
        server_context({"CONNECTIONS_PROFILE": "kritis"})


def test_tls_is_1_3_only(tmp_path: Path) -> None:
    crt, key = cert(tmp_path, "connections")
    ctx = server_context({"CONNECTIONS_TLS_CERT": str(crt), "CONNECTIONS_TLS_KEY": str(key)})
    assert ctx is not None
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_NONE


def test_a_client_ca_requires_client_certificates(tmp_path: Path) -> None:
    crt, key = cert(tmp_path, "connections")
    ca, _ = cert(tmp_path, "services-ca")
    ctx = server_context(
        {
            "CONNECTIONS_TLS_CERT": str(crt),
            "CONNECTIONS_TLS_KEY": str(key),
            "CONNECTIONS_TLS_CLIENT_CA": str(ca),
        }
    )
    assert ctx is not None and ctx.verify_mode == ssl.CERT_REQUIRED


def test_critical_infrastructure_requires_client_certificates(tmp_path: Path) -> None:
    crt, key = cert(tmp_path, "connections")
    with pytest.raises(RegistryError):
        server_context(
            {
                "CONNECTIONS_PROFILE": "kritis",
                "CONNECTIONS_TLS_CERT": str(crt),
                "CONNECTIONS_TLS_KEY": str(key),
            }
        )


def test_critical_infrastructure_offers_only_hybrid_post_quantum_groups(tmp_path: Path) -> None:
    from papaia_connections.tls import openssl_conf_for  # noqa: PLC0415

    strict = tmp_path / "kritis.cnf"
    strict.write_text("Groups = SecP384r1MLKEM1024:X25519MLKEM768\n")
    env = {"CONNECTIONS_PROFILE": "kritis", "CONNECTIONS_OPENSSL_KRITIS_CONF": str(strict)}
    assert openssl_conf_for(env) == str(strict)
    assert openssl_conf_for({**env, "OPENSSL_CONF": str(strict)}) is None  # already in force
    assert openssl_conf_for({"CONNECTIONS_PROFILE": "standard"}) is None
    with pytest.raises(RegistryError):
        openssl_conf_for({**env, "CONNECTIONS_OPENSSL_KRITIS_CONF": str(tmp_path / "missing")})
