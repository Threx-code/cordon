"""RubyGems: the sha256 checksum of a version and both versions' runtime dependencies, from the gem server's compact index
(`/info/<gem>`: a line is `<version> <deps>|checksum:<sha256>,…`), for the platform-independent versions only."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")


class RubygemsBuilder(RunnerBuilder):
    ecosystem = "rubygems"

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a gem name")
        text = self.read(
            f"{self.registry.base}/info/{urllib.parse.quote(name, safe='')}", "text/plain"
        ).decode("utf-8", "replace")
        out: dict[str, Any] = {}
        for line in text.splitlines():
            head, bar, tail = line.partition("|")
            if not bar or line.startswith("---"):
                continue
            version, _, deps = head.strip().partition(" ")
            if not re.fullmatch(r"[0-9][0-9A-Za-z.]{0,63}", version):
                continue
            fields = dict(part.partition(":")[::2] for part in re.split(r",(?=[a-z_]+:)", tail))
            if SHA256.match(fields.get("checksum", "")):
                out[version] = {
                    "checksum": fields["checksum"],
                    "dependencies": sorted(d.strip() for d in deps.split(",") if d.strip()),
                }
        return out

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        return {
            "checksum": found[target]["checksum"],
            "dependencies_from": (found.get(current) or {}).get("dependencies"),
            "dependencies_to": found[target]["dependencies"],
        }
