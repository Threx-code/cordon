"""Bazel: the versions a Bazel registry lists for a module (its yanked ones left out) and, for a move, the SHA-256 of the
target's `MODULE.bazel` and `source.json` (what a `MODULE.bazel.lock` records for them, as the registry serves the bytes)
and the `bazel_dep` versions of both `MODULE.bazel` files (a move whose own dependencies differ needs Bazel to resolve
again)."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

NAME = re.compile(r"^[a-z][a-z0-9._-]{0,99}$")
VERSION = re.compile(r"^[0-9][0-9A-Za-z.+_-]{0,63}$")
DEP = re.compile(
    r"bazel_dep\(\s*name\s*=\s*\"([^\"]+)\"(?:[^)]*?version\s*=\s*\"([^\"]+)\")?", re.DOTALL
)


class BazelBuilder(RunnerBuilder):
    ecosystem = "bazel"

    def __init__(self, registry: Any) -> None:
        super().__init__(registry)
        self.module = ""

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a Bazel module name")
        self.module = name
        document = self.read_json(f"{self.registry.base.rstrip('/')}/modules/{name}/metadata.json")
        held_yanked, held_versions = document.get("yanked_versions"), document.get("versions")
        yanked: dict[str, Any] = held_yanked if isinstance(held_yanked, dict) else {}
        listed: list[Any] = held_versions if isinstance(held_versions, list) else []
        return {str(v): None for v in listed if str(v) not in yanked and VERSION.match(str(v))}

    def file(self, version: str, filename: str) -> bytes:
        if not VERSION.match(version):
            raise BuildRefused("not a Bazel module version")
        return self.read(
            f"{self.registry.base.rstrip('/')}/modules/{self.module}/{version}/{filename}",
            "application/octet-stream",
        )

    @staticmethod
    def dependencies(module_file: bytes) -> dict[str, str]:
        text = re.sub(r"#[^\n]*", "", module_file.decode("utf-8", "replace"))
        return {name: version or "" for name, version in DEP.findall(text)}

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        module = self.file(target, "MODULE.bazel")
        source = self.file(target, "source.json")
        try:
            before: dict[str, str] | None = self.dependencies(self.file(current, "MODULE.bazel"))
        except BuildRefused:
            before = None
        return {
            "module_sha256": hashlib.sha256(module).hexdigest(),
            "source_sha256": hashlib.sha256(source).hexdigest(),
            "dependencies_from": before,
            "dependencies_to": self.dependencies(module),
        }
