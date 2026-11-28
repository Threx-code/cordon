"""Which ecosystems the online registry check asks, held to the registry client's own table (`detect/supply/registries/detector.py`)."""

from __future__ import annotations

from cordon_scanner.detect.supply.registries.detector import NO_PUBLIC_REGISTRY, REGISTRY_ECOSYSTEMS
from cordon_scanner.ecosystems.registry import EcosystemRegistry
from cordon_scanner.intel.registries.private_registries import PrivateRegistries
from cordon_scanner.intel.registries.registry_client import RegistryClient


class TestEveryEcosystemIsAskedOrSaysWhyNot:
    def test_the_client_has_a_reader_for_every_ecosystem(self) -> None:
        assert set(RegistryClient.CLIENTS) == set(EcosystemRegistry.BY_ID)

    def test_an_ecosystem_is_asked_exactly_when_it_has_a_public_registry(self) -> None:
        assert set(RegistryClient.CLIENTS) - set(NO_PUBLIC_REGISTRY) == REGISTRY_ECOSYSTEMS
        assert REGISTRY_ECOSYSTEMS | set(NO_PUBLIC_REGISTRY) == set(EcosystemRegistry.BY_ID)
        assert not REGISTRY_ECOSYSTEMS & set(NO_PUBLIC_REGISTRY)

    def test_each_ecosystem_with_no_public_registry_gives_its_reason(self) -> None:
        assert set(NO_PUBLIC_REGISTRY) == {"nix", "swift"}
        assert all(len(reason) >= 20 for reason in NO_PUBLIC_REGISTRY.values())

    def test_an_ecosystem_with_no_public_registry_can_still_be_asked_through_a_private_one(
        self,
    ) -> None:
        assert set(NO_PUBLIC_REGISTRY) <= PrivateRegistries.supported()
