"""The base of the builders that read a git host: the repository a fix is about, read through `GitHost` and nothing else."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder
from cordon_scanner.cloud.fix_builders.git_host import GitHost

if TYPE_CHECKING:
    import subprocess
    from collections.abc import Callable

    from cordon_scanner.intel.base import PrivateRegistry


class GitBuilder(RunnerBuilder):
    #: What a tag may be called for a fix to name it.
    TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+-]{0,127}$")
    MOST_TAGS = 1000
    #: The repository's own facts the platform reported (a vcpkg baseline), set before `versions`.
    facts: dict[str, Any]

    def __init__(
        self,
        registry: PrivateRegistry,
        run: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
    ) -> None:
        super().__init__(registry)
        self.facts = {}
        self.git = GitHost(registry, run)

    def tags(self, url: str) -> dict[str, str]:
        found = {tag: commit for tag, commit in self.git.tags(url).items() if self.TAG.match(tag)}
        if not found:
            raise BuildRefused("the repository holds no tags")
        return dict(sorted(found.items())[: self.MOST_TAGS])

    def agree(self, url: str, tag: str, commit: str) -> None:
        """The tag read again names the same commit: a tag being moved is not one a fix pins."""
        if self.git.tags(url).get(tag) != commit:
            raise BuildRefused(
                f"{tag} names different commits in two answers of the host: it is being moved"
            )
