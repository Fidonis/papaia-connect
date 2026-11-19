"""TLS of the registry's own port.

TLS 1.3 only. With `CONNECTIONS_TLS_CLIENT_CA` every caller needs a client
certificate of that CA (mutual TLS); bearer tokens are checked on top. The
profile `kritis` refuses plain HTTP and one-sided TLS.

Hybrid post-quantum key exchange needs OpenSSL 3.5 or later (the image ships
3.5). Python 3.13 cannot set the groups, so the image sets them through
OPENSSL_CONF: SecP384r1MLKEM1024 and X25519MLKEM768 first, classical groups
after them; in the profile kritis the registry restarts itself with a
configuration that offers only the hybrid groups.
"""

from __future__ import annotations

import ssl
from collections.abc import Mapping
from pathlib import Path

from papaia_connections.model import RegistryError


def _file(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(name, "")
    if not value:
        return None
    if not Path(value).is_file():
        raise RegistryError("CONNECTIONS-TLS", f"{name} is not a file")
    return value


def server_context(env: Mapping[str, str]) -> ssl.SSLContext | None:
    """The server's TLS context, or None for plain HTTP inside a closed network."""
    kritis = env.get("CONNECTIONS_PROFILE", "standard") == "kritis"
    cert = _file(env, "CONNECTIONS_TLS_CERT")
    key = _file(env, "CONNECTIONS_TLS_KEY")
    client_ca = _file(env, "CONNECTIONS_TLS_CLIENT_CA")
    if cert is None or key is None:
        if kritis:
            raise RegistryError("CONNECTIONS-TLS", "critical infrastructure needs TLS")
        if cert or key or client_ca:
            raise RegistryError("CONNECTIONS-TLS", "certificate and key belong together")
        return None
    if kritis and client_ca is None:
        raise RegistryError("CONNECTIONS-TLS", "critical infrastructure needs client certificates")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    if client_ca is not None:
        ctx.load_verify_locations(client_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


KRITIS_CONF = "/app/openssl-connections-kritis.cnf"


def openssl_conf_for(env: Mapping[str, str]) -> str | None:
    """The OpenSSL configuration the process must be restarted with, or None."""
    if env.get("CONNECTIONS_PROFILE") != "kritis":
        return None
    wanted = env.get("CONNECTIONS_OPENSSL_KRITIS_CONF", KRITIS_CONF)
    if env.get("OPENSSL_CONF") == wanted:
        return None
    if not Path(wanted).is_file():
        raise RegistryError("CONNECTIONS-TLS", "the OpenSSL configuration for kritis is missing")
    return wanted
