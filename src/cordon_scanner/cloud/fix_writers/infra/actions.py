"""GitHub Actions: a workflow's or composite action's `uses: owner/repo[/path]@ref`, where the ref is the old version (a tag) or
a commit with the old tag in its trailing comment (`@<sha> # v1.2.3`). It becomes the new tag's commit with the tag in a
comment (`@<commit> # v1.2.4`), which the fix carries (an annotated tag already peeled to its commit): a pin that no one can
move. Another action, a local `./` action and a reference to another version are left as they are."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

FILES = re.compile(r"^(?:.+\.ya?ml)$")
SHA = re.compile(r"^[0-9a-f]{40}$")
TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+-]{0,127}$")


class ActionsWriter(FixWriter):
    ecosystem = "actions"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if not (isinstance(payload.get("commit"), str) and SHA.match(payload["commit"])):
            raise FixRefused("the fix's commit is not a 40-character SHA-1")
        if payload.get("tag") != new or not TAG.match(new):
            raise FixRefused("the fix's tag is not the version it moves to")

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        uses = re.compile(
            r"^(?P<head>\s*(?:-\s+)?uses:\s*)(?P<q>[\"']?)(?P<action>"
            + "(?i:"
            + re.escape(spec.name)
            + ")"
            + r"(?:/[^@\s\"']+)?)@(?P<ref>[^\s\"'#]+)(?P=q)(?P<space>\s*)(?:#\s*(?P<comment>[^\r\n]*?))?\s*$"
        )
        changed: list[Path] = []
        for path in self._files(repo):
            lines = RepoFiles.read(path)
            touched = False
            for index, line in enumerate(lines):
                found = uses.match(line.rstrip("\r\n"))
                if not found or not self._is_old(found["ref"], found["comment"], spec.from_version):
                    continue
                lines[index] = (
                    f"{found['head']}{found['q']}{found['action']}@{spec.payload['commit']}{found['q']} "
                    f"# {self._comment(found['ref'], found['comment'], spec)}{RepoFiles.ending(line)}"
                )
                touched = True
            if touched:
                RepoFiles.write(path, lines)
                changed.append(path)
        if not changed:
            raise FixRefused(f"no workflow or action here uses {spec.name} at {spec.from_version}")
        return changed

    @staticmethod
    def _comment(ref: str, comment: str | None, spec: FixSpec) -> str:
        """The new comment: the new tag, then what the old comment said after its tag (or all of it, on a tag reference)."""
        text = (comment or "").strip()
        if ref != spec.from_version and text.split()[:1] == [spec.from_version]:
            return spec.to_version + text[len(spec.from_version) :]
        return f"{spec.to_version} {text}" if text else spec.to_version

    @staticmethod
    def _is_old(ref: str, comment: str | None, old: str) -> bool:
        if ref == old:
            return True
        words = (comment or "").split()
        return bool(SHA.match(ref) and words and words[0] == old)

    @staticmethod
    def _files(repo: Path) -> list[Path]:
        return [
            p
            for p in RepoFiles.find(repo, (), FILES)
            if ".github" in p.relative_to(repo).parts or p.name in ("action.yml", "action.yaml")
        ]
