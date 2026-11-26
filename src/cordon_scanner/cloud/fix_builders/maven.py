"""Maven: the versions the registry lists for `group:artifact` in its `maven-metadata.xml`. A pom carries no checksum, so the
values are none: the writer changes the pin and nothing else."""

from __future__ import annotations

import re
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

NAME = re.compile(r"^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$")
VERSION = re.compile(r"<version>\s*([0-9A-Za-z][0-9A-Za-z.+_-]{0,63})\s*</version>")


class MavenBuilder(RunnerBuilder):
    ecosystem = "maven"

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name) or ".." in name:
            raise BuildRefused("not a Maven group:artifact")
        group, artifact = name.split(":")
        text = self.read(
            f"{self.registry.base}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml",
            "application/xml",
        ).decode("utf-8", "replace")
        return dict.fromkeys(VERSION.findall(text))

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        return {}
