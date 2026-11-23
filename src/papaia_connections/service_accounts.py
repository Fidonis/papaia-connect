"""Service accounts of the callers, from the naming register of the platform kit.

A service calls with the token of its service account; the client the token
was issued to (`azp`) is that account's client and carries its name. The
registry names a service in its journal and its audit rows by this service
account, and only when the kit's register lists it as one
(`papaia_kit.names`, kind `service-account`, `svc-<module>-<purpose>` or an
existing registered name such as `flow-control`). A client the register does
not list is refused; no field of a request names an account.

The installation maps clients to the services persons choose for their
accounts (`CONNECTIONS_SERVICE_CLIENTS`, `CONNECTIONS_DELEGATE_CLIENTS`).
Each entry must belong to the module of its service in the register, so a
client of one module cannot act as another.
"""

from __future__ import annotations

from collections.abc import Mapping

from papaia_kit.names import MAX_NAME_LENGTH, Kind, lookup

from papaia_connections.model import RegistryError


def service_account(client: object) -> str | None:
    """The registered service account of a client, or None when the register lists none."""
    if not isinstance(client, str) or not 0 < len(client) <= MAX_NAME_LENGTH:
        return None
    entry = lookup(client, Kind.SERVICE_ACCOUNT)
    return None if entry is None else entry.name


def is_service_account(name: object) -> bool:
    """Whether the register lists `name` as a service account."""
    return service_account(name) is not None


def _module(service: str) -> str:
    return f"papaia-{service}"


def belongs_to(account: object, service: str) -> bool:
    """Whether `account` is a registered service account of the module of `service`."""
    name = service_account(account)
    entry = None if name is None else lookup(name, Kind.SERVICE_ACCOUNT)
    return entry is not None and entry.owner == _module(service)


def check_service_clients(clients: Mapping[str, str]) -> None:
    """Every client is a registered service account of its service's module.

    Raises `CONNECTIONS-INVALID` naming the first client that is not; the
    registry does not start with such a configuration.
    """
    for client, service in clients.items():
        if not is_service_account(client):
            raise RegistryError(
                "CONNECTIONS-INVALID", f"service client {client!r} is no registered service account"
            )
        if not belongs_to(client, service):
            raise RegistryError(
                "CONNECTIONS-INVALID",
                f"service account {client!r} does not belong to the module of service {service!r}",
            )


def check_gates(gates: Mapping[str, str]) -> None:
    """Every gate is a registered client with token exchange of its service's module."""
    for client, service in gates.items():
        entry = lookup(client, Kind.CLIENT) if isinstance(client, str) else None
        if entry is None or not entry.token_exchange:
            raise RegistryError(
                "CONNECTIONS-INVALID",
                f"gate {client!r} is no registered client with token exchange",
            )
        if entry.owner != _module(service):
            raise RegistryError(
                "CONNECTIONS-INVALID",
                f"gate {client!r} belongs to {entry.owner}, not to service {service!r}",
            )
