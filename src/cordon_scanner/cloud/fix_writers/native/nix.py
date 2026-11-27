"""Nix: an input of `flake.lock` on GitHub, GitLab or sourcehut, locked at the old commit. The node's `rev`, `narHash`
and `lastModified` become the new commit's (which the fix carries: the commit, the hash of its source tree and the tree's
time), as `nix flake update` writes them; the input's `original` (its owner, repo and ref) is never touched. An input
whose `original` names a commit is pinned in `flake.nix` too and is left to the author."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles
from cordon_scanner.ecosystems.packages.nix import FlakeRef

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

SRI = re.compile(r"^sha256-[A-Za-z0-9+/]{43}=$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")


class FlakeInputs:
    @staticmethod
    def matching(document: Any, name: str, rev: str) -> list[dict[str, Any]]:
        """The lock nodes for the code host input `name` (`owner/repo`) locked at `rev`."""
        nodes = document.get("nodes") if isinstance(document, dict) else None
        found = []
        for node in (nodes or {}).values():
            locked = node.get("locked") if isinstance(node, dict) else None
            if (
                not isinstance(locked, dict)
                or locked.get("type") not in FlakeRef.FORGES
                or locked.get("rev") != rev
            ):
                continue
            if f"{locked.get('owner')}/{locked.get('repo')}".lower() == name.lower():
                found.append(node)
        return found

    @staticmethod
    def files(repo: Path) -> list[Path]:
        return RepoFiles.find(repo, ("flake.lock",))


class NixWriter(FixWriter):
    ecosystem = "nix"
    NAME: ClassVar[re.Pattern[str]] = re.compile(
        r"^~?[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9._-]{1,100}$"
    )

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if payload.get("rev") != new or not COMMIT.match(new):
            raise FixRefused("the fix's commit is not the version it moves to")
        if not (isinstance(payload.get("nar_hash"), str) and SRI.match(payload["nar_hash"])):
            raise FixRefused("the fix's tree hash is not a sha256 SRI hash")
        modified = payload.get("last_modified")
        if type(modified) is not int or not 0 < modified < 10**11:
            raise FixRefused("the fix's modification time is not a Unix time")

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for path in FlakeInputs.files(repo):
            original = path.read_text(encoding="utf-8")
            try:
                document = json.loads(original)
            except ValueError:
                continue
            nodes = FlakeInputs.matching(document, spec.name, spec.from_version)
            if not nodes:
                continue
            if any("rev" in (node.get("original") or {}) for node in nodes):
                raise FixRefused(
                    f"{spec.name} is pinned to a commit in flake.nix as well as in flake.lock: change both by hand"
                )
            for node in nodes:
                node["locked"].update(
                    rev=spec.to_version,
                    narHash=spec.payload["nar_hash"],
                    lastModified=spec.payload["last_modified"],
                )
            path.write_text(RepoFiles.dump_json(original, document), encoding="utf-8", newline="")
            changed.append(path)
        if not changed:
            raise FixRefused(f"no flake.lock here locks {spec.name} at {spec.from_version}")
        return changed
