"""Flake inputs on an organisation's own git host: the commit an input moves to, and the hash Nix records for its tree.

The commit is chosen as the platform does for a public host: the newest tag when the input follows a tag, else the head of its
branch (or the default branch), from the refs the host advertises. The hash is of the host's own archive of that commit, streamed
and hashed as it arrives (`host_archive`): no clone, no checkout, nothing written to disk, and only the hash leaves.

The hash is trusted only after a self-check: the archive of the commit the input is locked at, hashed the same way, must equal the
`narHash` already in `flake.lock`. Where it does not (an `export-ignore` in the repository's `.gitattributes` makes a host's
archive hold fewer files than Nix's own fetch of it), where the budget is spent (2 GB or ten minutes for one input), or where
the kind of host is not known, the fix falls back: it carries only the commit, and the pull request moves the input's ref and
drops its stale lock entry, saying that CI must run `nix flake lock`."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.cloud.fix_builders.hosts.git_builder import GitBuilder
from cordon_scanner.cloud.fix_builders.hosts.host_archive import (
    Budget,
    BudgetSpent,
    HostArchive,
    HostKinds,
)
from cordon_scanner.cloud.fix_builders.hosts.nar_stream import NarRefused
from cordon_scanner.intel.advisories.versions import Versions

if TYPE_CHECKING:
    import subprocess
    from collections.abc import Callable

    from cordon_scanner.intel.base import PrivateRegistry


class NixBuilder(GitBuilder):
    ecosystem = "nix"
    NAME = re.compile(r"^~?[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9._-]{1,100}$")
    COMMIT = re.compile(r"^[0-9a-f]{40}$")
    SRI = re.compile(r"^sha256-[A-Za-z0-9+/]{43}=$")
    LOOKS = re.compile(r"^[vV=]?\d")
    #: The kind of host an input locked as one of Nix's own host types is on, when the operator has not named it.
    LOCK_TYPES: ClassVar[dict[str, str]] = {"github": "github", "gitlab": "gitlab"}

    def __init__(
        self,
        registry: PrivateRegistry,
        run: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
        opener: Callable[..., object] | None = None,
        budget: Callable[[], Budget] | None = None,
    ) -> None:
        super().__init__(registry, run)
        self.opener, self.new_budget = opener, budget or Budget
        #: The kind of host the operator named (`gitea`), set before `versions`.
        self.host_type = ""
        self.name = ""

    def versions(self, name: str) -> dict[str, Any]:
        if not self.NAME.match(name):
            raise BuildRefused("not a repository on a git host")
        self.name = name
        ref = str(self.facts.get("ref", ""))
        refs = self.git.refs(f"{self.registry.base}/{name}.git")
        heads = {r: sha for sha, r in refs}
        tags: dict[str, str] = {}
        for sha, r in refs:
            if r.startswith("refs/tags/"):
                tag = r.removeprefix("refs/tags/")
                if tag.endswith("^{}"):
                    tags[tag.removesuffix("^{}")] = sha
                else:
                    tags.setdefault(tag, sha)
        if ref and ref in tags:
            newest = max(
                (tag for tag in tags if self.LOOKS.match(tag)),
                key=lambda tag: Versions.sort_key("nix", tag),
                default=ref,
            )
            return {tags[newest]: {"ref": newest}}
        head = heads.get(f"refs/heads/{ref}") if ref else heads.get("HEAD")
        if head is None:
            raise BuildRefused(f"the repository has no branch or tag named {ref}")
        return {head: {"ref": ref}}

    def kind(self) -> Any:
        return HostKinds.TABLE.get(
            self.host_type or self.LOCK_TYPES.get(str(self.facts.get("type", "")), "")
        )

    def fallback(self, target: str, found: dict[str, Any], why: str) -> dict[str, Any]:
        """The fix that carries the commit alone, and why: the pull request moves the input's ref and CI locks it."""
        return {
            "rev": target,
            "ref": str(found[target].get("ref", "")),
            "fallback": why,
        }

    def payload(
        self, found: dict[str, Any], current: str, target: str
    ) -> dict[str, Any]:
        if not self.COMMIT.match(target):
            raise BuildRefused("not a commit")
        kind = self.kind()
        locked = self.facts.get("nar_hash")
        if kind is None:
            return self.fallback(target, found, "host-type")
        if not (
            isinstance(locked, str) and self.SRI.match(locked)
        ) or not self.COMMIT.match(current):
            return self.fallback(target, found, "self-check")
        archive = HostArchive(self.registry, kind, self.opener)
        budget = self.new_budget()
        try:
            before, _ = archive.hash(self.name, current, budget)
            if before != locked:
                return self.fallback(target, found, "self-check")
            after, modified = archive.hash(self.name, target, budget)
        except BudgetSpent:
            return self.fallback(target, found, "budget")
        except NarRefused:
            return self.fallback(target, found, "self-check")
        return {"rev": target, "nar_hash": after, "last_modified": modified}
