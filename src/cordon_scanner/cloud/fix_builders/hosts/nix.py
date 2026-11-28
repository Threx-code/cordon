"""Flake inputs on an organisation's own git host: not built. Moving an input means the `narHash` of the tree its archive holds,
which needs the files themselves; a private git host is read here without file contents and never checked out, so nothing in a
repository it holds is run. The fix is refused, with the command that does it."""

from __future__ import annotations

from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.cloud.fix_builders.hosts.git_builder import GitBuilder


class NixBuilder(GitBuilder):
    ecosystem = "nix"
    REASON = (
        "a flake input on a private git host is moved by hashing the files of the tree it locks, which Cordon does not fetch "
        "from such a host (it reads one without file contents and checks nothing out): run `nix flake update` for the input"
    )

    def versions(self, name: str) -> dict[str, Any]:
        raise BuildRefused(self.REASON)

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        raise BuildRefused(self.REASON)
