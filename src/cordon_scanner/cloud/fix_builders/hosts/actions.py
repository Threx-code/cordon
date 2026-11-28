"""GitHub Actions on an organisation's own git host: the tags of `owner/repo` on the host the operator holds a credential for, and
for a move the commit the tag names (an annotated tag peeled to its commit), read twice so a tag being moved is refused."""

from __future__ import annotations

import re
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.cloud.fix_builders.hosts.git_builder import GitBuilder


class ActionsBuilder(GitBuilder):
    ecosystem = "actions"
    NAME = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")

    def __init__(self, *arguments: Any, **keywords: Any) -> None:
        super().__init__(*arguments, **keywords)
        self.url = ""

    def versions(self, name: str) -> dict[str, Any]:
        if not self.NAME.match(name):
            raise BuildRefused("not an action (owner/repo)")
        self.url = f"{self.registry.base}/{name}.git"
        return dict(self.tags(self.url))

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        commit = found[target]
        self.agree(self.url, target, commit)
        return {"tag": target, "commit": commit}
