"""Nix: an input of `flake.lock` on GitHub, GitLab or sourcehut, or on an organisation's own host (a `git` input of a Gitea host),
locked at the old commit. The node's `rev`, `narHash` and `lastModified` become the new commit's (which the fix carries: the
commit, the hash of its source tree and the tree's time), as `nix flake update` writes them; the input's `original` (its owner,
repo and ref) is never touched. An input whose `original` names a commit is pinned in `flake.nix` too and is left to the author.

A fix that could not hash the new tree (`fallback`: the host's archive did not hash to the locked `narHash`, the budget was spent,
or the kind of host is not known) carries the commit alone. It moves only the input's ref in `flake.nix` (when the input follows a
tag and a newer one was found) and drops the input's stale entry from `flake.lock`, and the pull request says that CI must run
`nix flake lock`. Nothing else is written."""

from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles
from cordon_scanner.ecosystems.packages.nix import FlakeRef

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

SRI = re.compile(r"^sha256-[A-Za-z0-9+/]{43}=$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
FALLBACKS = frozenset({"host-type", "self-check", "budget"})


class FlakeInputs:
    @staticmethod
    def named(locked: dict[str, Any]) -> str:
        """`owner/repo` of a locked input: its owner and repo, or (for a `git` input on an https host) its address's path."""
        if locked.get("type") == "git":
            parts = urllib.parse.urlsplit(str(locked.get("url", "")))
            if parts.scheme != "https" or not parts.netloc:
                return ""
            return parts.path.strip("/").removesuffix(".git")
        return f"{locked.get('owner')}/{locked.get('repo')}"

    @staticmethod
    def host(locked: dict[str, Any]) -> str:
        """The host a locked input is on when it is not the type's own (`host` of a GitHub or GitLab input, an address's host)."""
        if locked.get("type") == "git":
            return urllib.parse.urlsplit(str(locked.get("url", ""))).netloc.lower()
        host = locked.get("host")
        return host.lower() if isinstance(host, str) else ""

    @staticmethod
    def matching(document: Any, name: str, rev: str) -> list[dict[str, Any]]:
        """The lock nodes for the input `name` (`owner/repo`) locked at `rev`."""
        nodes = document.get("nodes") if isinstance(document, dict) else None
        found = []
        for node in (nodes or {}).values():
            locked = node.get("locked") if isinstance(node, dict) else None
            if (
                not isinstance(locked, dict)
                or (
                    locked.get("type") not in FlakeRef.FORGES
                    and locked.get("type") != "git"
                )
                or locked.get("rev") != rev
            ):
                continue
            if FlakeInputs.named(locked).lower() == name.lower():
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
    REF: ClassVar[re.Pattern[str]] = re.compile(r"^(?!.*\.\.)[A-Za-z0-9._/+-]{0,200}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if payload.get("rev") != new or not COMMIT.match(new):
            raise FixRefused("the fix's commit is not the version it moves to")
        if "fallback" in payload:
            if (
                set(payload) != {"rev", "ref", "fallback"}
                or payload["fallback"] not in FALLBACKS
            ):
                raise FixRefused(
                    "a fix that falls back carries its commit, the ref and one of the reasons it fell back"
                )
            if not (isinstance(payload["ref"], str) and self.REF.match(payload["ref"])):
                raise FixRefused("the fix's ref is not a branch or tag name")
            return
        if not (
            isinstance(payload.get("nar_hash"), str) and SRI.match(payload["nar_hash"])
        ):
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
            if "fallback" in spec.payload:
                changed += self.fall_back(path, document, original, nodes, spec)
                continue
            if any(
                node["locked"].get("narHash") == spec.payload["nar_hash"]
                for node in nodes
            ):
                raise FixRefused(
                    f"the tree hash for {spec.name} at {spec.to_version} is the one the lock already holds: a lock is not moved to a commit with its old hash"
                )
            for node in nodes:
                node["locked"].update(
                    rev=spec.to_version,
                    narHash=spec.payload["nar_hash"],
                    lastModified=spec.payload["last_modified"],
                )
                # The host's archive cannot give a commit count; Nix 2.24.10 takes a git lock without one (flake lock
                # --no-update-lock-file leaves it as it is and flake metadata reads it).
                node["locked"].pop("revCount", None)
            RepoFiles.put(path, RepoFiles.dump_json(original, document))
            changed.append(path)
        if not changed:
            raise FixRefused(
                f"no flake.lock here locks {spec.name} at {spec.from_version}"
            )
        return changed

    def fall_back(
        self,
        path: Path,
        document: dict[str, Any],
        original: str,
        nodes: list[dict[str, Any]],
        spec: FixSpec,
    ) -> list[Path]:
        """The input's ref moved in `flake.nix` and its stale lock entry dropped, judged before either is written."""
        before = {str((node.get("original") or {}).get("ref", "")) for node in nodes}
        new = str(spec.payload["ref"])
        manifest = path.parent / "flake.nix"
        edited: str | None = None
        if new and before != {new} and before != {""}:
            if not manifest.is_file():
                raise FixRefused(
                    f"{spec.name} follows {sorted(before)[0]}, which is written in a flake.nix this repository does not hold beside the lock"
                )
            edited = self.moved_ref(
                manifest.read_text(encoding="utf-8"), spec.name, next(iter(before)), new
            )
            if edited is None:
                raise FixRefused(
                    f"flake.nix does not name {spec.name} with the ref {next(iter(before))}: change it by hand"
                )
        keys = {
            key
            for key, node in document["nodes"].items()
            if any(node is n for n in nodes)
        }
        for key in keys:
            del document["nodes"][key]
        for node in document["nodes"].values():
            inputs = node.get("inputs") if isinstance(node, dict) else None
            for name in [
                n
                for n, target in (inputs or {}).items()
                if target in keys or (isinstance(target, list) and set(target) & keys)
            ]:
                del inputs[name]
        RepoFiles.put(path, RepoFiles.dump_json(original, document))
        out = [path]
        if edited is not None:
            RepoFiles.put(manifest, edited)
            out.append(manifest)
        return out

    @staticmethod
    def moved_ref(text: str, name: str, old: str, new: str) -> str | None:
        """`flake.nix` with the ref of the string that names `name` moved from `old` to `new` (`.../owner/repo/old`,
        `...?ref=old`), or None when no string does."""
        literal = re.compile(rf'"([^"\n]*{re.escape(name)}[^"\n]*)"', re.IGNORECASE)
        done = False

        def swap(found: re.Match[str]) -> str:
            nonlocal done
            value = found.group(1)
            moved = re.sub(
                rf"(?<=/){re.escape(name)}/{re.escape(old)}(?=[?\"\s]|$)",
                f"{name}/{new}",
                value,
                flags=re.IGNORECASE,
            )
            moved = re.sub(
                rf"([?&]ref=){re.escape(old)}(?=[&\"\s]|$)", rf"\g<1>{new}", moved
            )
            if moved != value:
                done = True
            return f'"{moved}"'

        edited = literal.sub(swap, text)
        return edited if done else None
