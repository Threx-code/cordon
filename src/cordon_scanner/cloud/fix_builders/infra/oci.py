"""An OCI registry's repository, asked with the organisation's credential for it: the tag list and a tag's manifest (an
index, so every platform is covered) as served. A manifest's digest is the SHA-256 of exactly those bytes."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder
from cordon_scanner.intel.registries.image_registries import ImageRegistries
from cordon_scanner.intel.registries.private_registries import PrivateRegistries
from cordon_scanner.intel.registries.registry_client import PackageNotFound, RegistryError

REPOSITORY = re.compile(
    r"^[a-z0-9]++(?:(?:[._]|__|-++)[a-z0-9]++)*+(?:/[a-z0-9]++(?:(?:[._]|__|-++)[a-z0-9]++)*+)*+$"
)
TAG = re.compile(r"^[\w][\w.-]{0,127}$")


class OciBuilder(RunnerBuilder):
    """The reading of one repository; the ecosystem builders (images, OCI chart repositories) build on it."""

    def repository_url(self, repository: str) -> str:
        if not REPOSITORY.match(repository):
            raise BuildRefused(f"{repository!r} is not a repository on {self.registry.host}")
        return f"https://{self.registry.host}/v2/{repository}"

    def authorization(self, base_url: str) -> str:
        credential = PrivateRegistries.credential(self.registry)
        if credential is None:
            raise BuildRefused(
                f"{self.registry.variable} is not set, so {self.registry.host} was not asked"
            )
        try:
            return PrivateRegistries._oci_authorization(self.registry, credential, base_url)
        except RegistryError as exc:
            raise BuildRefused(str(exc)) from None

    def fetch(self, url: str, accept: str, authorization: str) -> bytes:
        credential = PrivateRegistries.credential(self.registry) or ""
        try:
            return PrivateRegistries.get(
                self.registry, url, credential, accept=accept, authorization=authorization
            )
        except PackageNotFound:
            raise BuildRefused(
                f"{self.registry.host} does not hold this repository or tag"
            ) from None
        except RegistryError as exc:
            raise BuildRefused(str(exc)) from None

    def tags(self, repository: str) -> list[str]:
        base_url = self.repository_url(repository)
        raw = self.fetch(f"{base_url}/tags/list", "application/json", self.authorization(base_url))
        try:
            listed: Any = json.loads(raw).get("tags")
        except (ValueError, AttributeError):
            raise BuildRefused(
                f"{self.registry.host} answered with something that is not a tag list"
            ) from None
        return [t for t in listed or [] if isinstance(t, str) and TAG.match(t)]

    def digest(self, repository: str, tag: str) -> str:
        if not TAG.match(tag):
            raise BuildRefused("not a tag")
        base_url = self.repository_url(repository)
        raw = self.fetch(
            f"{base_url}/manifests/{tag}",
            ImageRegistries.MANIFEST_TYPES,
            self.authorization(base_url),
        )
        return "sha256:" + hashlib.sha256(raw).hexdigest()
