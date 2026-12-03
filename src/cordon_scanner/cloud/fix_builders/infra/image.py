"""Container images on the organisation's own registry (its host is the first part of the image name): the version-like
tags it lists for the image and, for a move, the digest of the target tag's manifest (an index, so every platform is
covered), as a `name:tag@sha256:…` reference pins it. A tag such as `latest` names no version and is not offered."""

from __future__ import annotations

import re
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.cloud.fix_builders.infra.oci import OciBuilder

VERSION_TAG = re.compile(r"^v?\d+(?:\.\d+){0,3}(?:-[A-Za-z0-9._]+)?$")


class ImageBuilder(OciBuilder):
    ecosystem = "image"

    def __init__(self, registry: Any) -> None:
        super().__init__(registry)
        self.repository = ""

    def versions(self, name: str) -> dict[str, Any]:
        host, _, repository = name.partition("/")
        if host.lower() != self.registry.host or not repository:
            raise BuildRefused(
                "the image is not on the registry this runner holds a credential for"
            )
        self.repository = repository
        return {t: None for t in self.tags(repository) if VERSION_TAG.match(t)}

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        return {"digest": self.digest(self.repository, target), "tag": target}
