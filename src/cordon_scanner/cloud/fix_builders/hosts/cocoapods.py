"""CocoaPods on an organisation's own spec repository (a git repository the operator names, whose podspecs are JSON): the versions
a pod has in it and, for a move, the SHA-1 CocoaPods records for the new podspec and the pods it depends on, as in the old one.
The repository is read as a shallow bare clone without file contents, and only the podspec asked for is fetched."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.cloud.fix_builders.hosts.git_builder import GitBuilder


class CocoapodsBuilder(GitBuilder):
    ecosystem = "cocoapods"
    POD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$")
    VERSION = re.compile(r"^[0-9][0-9A-Za-z.+-]{0,63}$")

    def __init__(self, *arguments: Any, **keywords: Any) -> None:
        super().__init__(*arguments, **keywords)
        self.pod = ""
        self.folder = ""

    @classmethod
    def folders(cls, pod: str) -> tuple[str, str]:
        """Where a spec repository keeps a pod: sharded by the first three hex digits of the MD5 of its name (`Specs/1/1/7/Pod`),
        or flat (`Pod`)."""
        a, b, c = tuple(hashlib.md5(pod.encode()).hexdigest()[:3])  # noqa: S324 - CocoaPods' own sharding
        return f"Specs/{a}/{b}/{c}/{pod}", pod

    def versions(self, name: str) -> dict[str, Any]:
        root = name.partition("/")[0]
        if not all(self.POD.match(part) for part in name.split("/")):
            raise BuildRefused("not a CocoaPods pod name")
        self.pod = root
        with self.git.bare(self.registry.base) as clone:
            for folder in self.folders(root):
                found = [v for v in clone.names(folder) if self.VERSION.match(v)]
                if found:
                    self.folder = folder
                    return dict.fromkeys(found)
        raise BuildRefused("the spec repository does not know this pod")

    def spec(self, clone: Any, version: str) -> bytes:
        raw: bytes = clone.read(f"{self.folder}/{version}/{self.pod}.podspec.json")
        return raw

    @staticmethod
    def dependencies(raw: bytes) -> dict[str, list[str]]:
        try:
            document = json.loads(raw)
        except ValueError:
            raise BuildRefused("the podspec could not be read") from None
        listed = document.get("dependencies") if isinstance(document, dict) else None
        return {
            str(k): [str(r) for r in (v if isinstance(v, list) else [])]
            for k, v in (listed.items() if isinstance(listed, dict) else [])
        }

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        with self.git.bare(self.registry.base) as clone:
            spec = self.spec(clone, target)
            try:
                before: dict[str, list[str]] | None = self.dependencies(self.spec(clone, current))
            except BuildRefused:
                before = None
        return {
            "checksum": hashlib.sha1(spec).hexdigest(),  # noqa: S324 - CocoaPods' own checksum
            "dependencies_from": before,
            "dependencies_to": self.dependencies(spec),
        }
