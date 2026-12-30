"""Service accounts of the callers, from the naming register of the platform kit
and from the installation register of the core.

A service calls with the token of its service account; the client the token
was issued to (`azp`) is that account's client and carries its name. The
registry names a service in its journal and its audit rows by this service
account, and only when one of the registers lists it as one
(`papaia_kit.names`, kind `service-account`, `svc-<module>-<purpose>` or an
existing registered name such as `flow-control`). A client neither lists is
refused; no field of a request names an account.

The kit's register lists the accounts of the platform. The installation
register (`installation.py`) lists those of add-ons installed from a catalog.
`AWAITED_ACCOUNTS` holds the account of a module of the platform that is ready
before the kit release with its names; where the kit lists an account, the kit
alone counts.

The installation maps clients to the services persons choose for their
accounts (`CONNECT_SERVICE_CLIENTS`, `CONNECT_DELEGATE_CLIENTS`).
Each entry must belong to the module of its service, so a client of one module
cannot act as another. An account of the platform belongs to the module
`papaia-<service>`; an account of an installed add-on belongs to the add-on
that bears the service's name, and never to a service of the platform. Gates
are clients of the platform only.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from papaia_kit.names import MAX_NAME_LENGTH, InstallationRegister, Kind, lookup
from papaia_kit.names.layers import platform_modules

from papaia_connect.model import RegistryError

# Service account -> its module, until the vendored kit lists them. The test
# test_the_list_goes_when_the_kit_lists_the_accounts fails from then on.
AWAITED_ACCOUNTS: Mapping[str, str] = MappingProxyType(
    {"svc-messenger-connect": "papaia-messenger"}
)

_PLATFORM_MODULES = platform_modules() | frozenset(AWAITED_ACCOUNTS.values())


def _module(service: str) -> str:
    return f"papaia-{service}"


def _platform_service(service: str) -> bool:
    """Whether `service` is a module of the platform, with or without its prefix."""
    return service in _PLATFORM_MODULES or _module(service) in _PLATFORM_MODULES


def _platform_owner(account: str) -> str | None:
    """The module of the platform a service account belongs to, or None."""
    entry = lookup(account, Kind.SERVICE_ACCOUNT)
    return AWAITED_ACCOUNTS.get(account) if entry is None else entry.owner


@dataclass(frozen=True)
class ServiceAccounts:
    """The service accounts the registry knows: the platform's and the installed add-ons'."""

    installed: InstallationRegister = field(default_factory=lambda: InstallationRegister(()))

    def account(self, client: object) -> str | None:
        """The registered service account of a client, or None when no register lists one."""
        if not isinstance(client, str) or not 0 < len(client) <= MAX_NAME_LENGTH:
            return None
        if _platform_owner(client) is not None:
            return client
        entry = self.installed.lookup(client, Kind.SERVICE_ACCOUNT)
        return None if entry is None else entry.name

    def belongs_to(self, account: object, service: str) -> bool:
        """Whether `account` is a registered service account of the module of `service`."""
        name = self.account(account)
        if name is None:
            return False
        owner = _platform_owner(name)
        if owner is not None:
            return owner == _module(service)
        own = self.installed.lookup(name, Kind.SERVICE_ACCOUNT)
        return own is not None and own.owner == service and not _platform_service(service)

    def of_add_on(self, service: str) -> bool:
        """Whether `service` is the service of an installed add-on, not of the platform."""
        return service in self.installed.modules() and not _platform_service(service)

    def check_service_clients(self, clients: Mapping[str, str]) -> None:
        """Every client is a registered service account of its service's module.

        Raises `CONNECT-INVALID` naming the first client that is not; the
        registry does not start with such a configuration.
        """
        for client, service in clients.items():
            if self.account(client) is None:
                raise RegistryError(
                    "CONNECT-INVALID", f"service client {client!r} is no registered service account"
                )
            if not self.belongs_to(client, service):
                raise RegistryError(
                    "CONNECT-INVALID",
                    f"service account {client!r} does not belong to the module of service"
                    f" {service!r}",
                )


# The accounts of the platform alone: an installation without add-on accounts.
PLATFORM_ACCOUNTS = ServiceAccounts()


def service_account(client: object) -> str | None:
    """The service account of the platform for a client, or None."""
    return PLATFORM_ACCOUNTS.account(client)


def is_service_account(name: object) -> bool:
    """Whether `name` is a service account of the platform."""
    return service_account(name) is not None


def check_service_clients(clients: Mapping[str, str]) -> None:
    """`ServiceAccounts.check_service_clients` against the accounts of the platform alone."""
    PLATFORM_ACCOUNTS.check_service_clients(clients)


def check_gates(gates: Mapping[str, str]) -> None:
    """Every gate is a registered client with token exchange of its service's module."""
    for client, service in gates.items():
        entry = lookup(client, Kind.CLIENT) if isinstance(client, str) else None
        if entry is None or not entry.token_exchange:
            raise RegistryError(
                "CONNECT-INVALID",
                f"gate {client!r} is no registered client with token exchange",
            )
        if entry.owner != _module(service):
            raise RegistryError(
                "CONNECT-INVALID",
                f"gate {client!r} belongs to {entry.owner}, not to service {service!r}",
            )
