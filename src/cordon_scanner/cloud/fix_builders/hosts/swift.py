"""Swift packages on an organisation's own git host: the semantic-version tags of the package's repository (the address the
dependency was resolved from) and, for a move, the tag and the commit it names, read twice."""

from __future__ import annotations

import re
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.cloud.fix_builders.hosts.git_builder import GitBuilder


class SwiftBuilder(GitBuilder):
    ecosystem = "swift"
    VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$")

    def versions(self, name: str) -> dict[str, Any]:
        if not self.source:
            raise BuildRefused("the dependency does not say which repository it came from")
        out: dict[str, Any] = {}
        for tag, commit in self.tags(self.source.removesuffix("/")).items():
            version = tag.removeprefix("v") if re.fullmatch(r"v\d.*", tag) else tag
            if self.VERSION.match(version):
                out[version] = {"tag": tag, "commit": commit}
        if not out:
            raise BuildRefused("the repository holds no semantic-version tag")
        return out

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        entry = found[target]
        self.agree(self.source.removesuffix("/"), entry["tag"], entry["commit"])
        return {"revision": entry["commit"], "tag": entry["tag"]}
