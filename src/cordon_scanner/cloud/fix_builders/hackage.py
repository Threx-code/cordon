"""Hackage: the versions a Hackage server lists for a package as normal (not deprecated), from `/package/<name>.json`. A
`cabal.project.freeze` or a `.cabal` file carries no checksum, so the payload is empty."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

NAME = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,99}$")
VERSION = re.compile(r"^[0-9][0-9.]{0,63}$")


class HackageBuilder(RunnerBuilder):
    ecosystem = "hackage"

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a Hackage package name")
        document = self.read_json(
            f"{self.registry.base}/package/{urllib.parse.quote(name, safe='')}.json"
        )
        return {
            v: None
            for v, status in document.items()
            if status == "normal" and VERSION.match(str(v))
        }

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        return {}
