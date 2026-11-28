"""pub: the archive's sha256 from a pub server's package document, and both versions' dependency names. A retracted
version is not offered, nor one whose archive is not on the server itself."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

NAME = re.compile(r"^[a-z_][a-z0-9_]{0,99}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")


class PubBuilder(RunnerBuilder):
    ecosystem = "pub"

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a pub package name")
        document = self.read_json(
            f"{self.registry.base}/api/packages/{urllib.parse.quote(name, safe='')}",
            "application/vnd.pub.v2+json",
        )
        out: dict[str, Any] = {}
        for entry in document.get("versions") or []:
            if not isinstance(entry, dict) or entry.get("retracted"):
                continue
            digest = str(entry.get("archive_sha256", ""))
            archive = urllib.parse.urlsplit(str(entry.get("archive_url", "")))
            if (
                not SHA256.match(digest)
                or (archive.hostname or "").lower() != self.registry.host.split(":")[0]
            ):
                continue
            held = entry.get("pubspec")
            pubspec: dict[str, Any] = held if isinstance(held, dict) else {}
            listed = pubspec.get("dependencies")
            dependencies: dict[str, Any] = listed if isinstance(listed, dict) else {}
            out[str(entry.get("version"))] = {
                "sha256": digest,
                "dependencies": sorted(str(k) for k in dependencies),
            }
        return out

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        return {
            "sha256": found[target]["sha256"],
            "dependencies_from": (found.get(current) or {}).get("dependencies"),
            "dependencies_to": found[target]["dependencies"],
        }
