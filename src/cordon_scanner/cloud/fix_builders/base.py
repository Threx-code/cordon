"""What a Runner builds for a fix from the organisation's own registry: the versions it holds for a package, and the values a
lockfile entry needs for one of them. The registry's credential is read from the Runner's own environment and sent only to
that registry (`PrivateRegistries.get` refuses any other host); the platform is told the versions and the values, never the
credential. One class per ecosystem, in a module of its own, listed once in `RunnerBuilders.TABLE`."""

from __future__ import annotations

import json
from typing import Any, ClassVar

from cordon_scanner.cloud import JobRefused
from cordon_scanner.intel.base import PrivateRegistry
from cordon_scanner.intel.registries.private_registries import PrivateRegistries
from cordon_scanner.intel.registries.registry_client import PackageNotFound, RegistryError


class BuildRefused(JobRefused):
    """The registry could not be read or does not hold what a fix needs; the message says why (never a credential)."""


class RunnerBuilder:
    ecosystem: ClassVar[str] = ""
    #: Where the dependency came from, as the platform kept it (set before `versions`): a chart repository's address.
    source: str = ""
    #: What the repository itself says about the dependency (a vcpkg baseline), set before `versions`.
    facts: dict[str, Any] = {}  # noqa: RUF012 - replaced, never changed in place

    def __init__(self, registry: PrivateRegistry) -> None:
        self.registry = registry

    def versions(self, name: str) -> dict[str, Any]:
        """What the registry holds for the package, by version."""
        raise NotImplementedError

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        """The values for a move from `current` to `target`, in the shape the platform checks."""
        raise NotImplementedError

    def read(self, url: str, accept: str = "application/json") -> bytes:
        credential = PrivateRegistries.credential(self.registry)
        if credential is None:
            raise BuildRefused(
                f"{self.registry.variable} is not set, so {self.registry.host} was not asked"
            )
        try:
            return PrivateRegistries.get(self.registry, url, credential, accept=accept)
        except PackageNotFound:
            raise BuildRefused(f"{self.registry.host} does not hold this package") from None
        except RegistryError as exc:
            raise BuildRefused(str(exc)) from None

    def read_json(self, url: str, accept: str = "application/json") -> dict[str, Any]:
        try:
            document = json.loads(self.read(url, accept))
        except ValueError:
            raise BuildRefused(
                f"{self.registry.host} answered with something that is not JSON"
            ) from None
        if not isinstance(document, dict):
            raise BuildRefused(
                f"{self.registry.host} answered with something that is not a JSON object"
            )
        return document
