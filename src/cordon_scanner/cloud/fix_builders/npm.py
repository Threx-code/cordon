"""npm: the registry's tarball address and sha512 integrity of a version, and both versions' dependency lists, read from the
package document the registry serves. A version whose tarball is not on the registry's own host is left out."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

INTEGRITY = re.compile(r"^sha512-[A-Za-z0-9+/]{86}==$")
NAME = re.compile(r"^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$")


class NpmBuilder(RunnerBuilder):
    ecosystem = "npm"

    def versions(self, name: str) -> dict[str, Any]:
        if len(name) > 214 or not NAME.match(name):
            raise BuildRefused("not an npm package name")
        document = self.read_json(
            f"{self.registry.base}/{urllib.parse.quote(name, safe='@')}",
            "application/vnd.npm.install-v1+json",
        )
        out: dict[str, Any] = {}
        for version, meta in (document.get("versions") or {}).items():
            dist = (
                meta.get("dist")
                if isinstance(meta, dict) and isinstance(meta.get("dist"), dict)
                else {}
            )
            tarball, integrity = str(dist.get("tarball", "")), str(dist.get("integrity", ""))
            if urllib.parse.urlsplit(
                tarball
            ).netloc.lower() != self.registry.host or not INTEGRITY.match(integrity):
                continue
            raw = meta.get("dependencies")
            dependencies = raw if isinstance(raw, dict) else {}
            out[str(version)] = {
                "resolved": tarball,
                "integrity": integrity,
                "dependencies": {str(k): str(v) for k, v in dependencies.items()},
            }
        return out

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        return {
            "resolved": found[target]["resolved"],
            "integrity": found[target]["integrity"],
            "dependencies_from": (found.get(current) or {}).get("dependencies"),
            "dependencies_to": found[target]["dependencies"],
        }
