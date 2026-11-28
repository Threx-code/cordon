"""Editor extensions on an organisation's own Open VSX registry: the versions an extension (`publisher.name`) has, from the
registry's own listing of it (`allVersions`, whose `latest` key is an alias and no version). A dev container pins an extension by
its version alone, so a move carries no values."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder


class VscodeBuilder(RunnerBuilder):
    ecosystem = "vscode"
    NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9-]{0,99})\.([A-Za-z0-9][A-Za-z0-9._-]{0,99})$")
    VERSION = re.compile(r"^[0-9][0-9A-Za-z.+-]{0,63}$")

    def versions(self, name: str) -> dict[str, Any]:
        found = self.NAME.match(name)
        if not found:
            raise BuildRefused("not an extension id (publisher.name)")
        document = self.read_json(
            f"{self.registry.base}/api/{urllib.parse.quote(found.group(1), safe='')}/{urllib.parse.quote(found.group(2), safe='')}"
        )
        listed = document.get("allVersions")
        if not isinstance(listed, dict):
            raise BuildRefused("the registry does not list this extension's versions")
        return {v: None for v in listed if v != "latest" and self.VERSION.match(str(v))}

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        return {}
