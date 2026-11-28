"""Ansible Galaxy: the `version:` of the collection or role in a `requirements.yml` (an item named by `name:` or `src:`) and the
version a `galaxy.yml` lists under `dependencies:`, where it is exactly the old version. A range (`>=`, `<`, `*`) admits the
new version and is left as it is; an exact pin written `==old` keeps its `==`. Galaxy records no checksum in these files, so the fix carries no values.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

FILES = re.compile(r"^(?:requirements(?:[-_.][A-Za-z0-9_.-]*)?\.ya?ml|galaxy\.ya?ml)$")


class AnsibleWriter(FixWriter):
    ecosystem = "ansible"
    NAME: ClassVar[re.Pattern[str]] = re.compile(
        r"^[a-z0-9_]{1,100}\.[a-z0-9_]{1,100}$"
    )

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if payload:
            raise FixRefused(
                "a requirements file has no place for the values this fix carries"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for path in RepoFiles.find(repo, (), FILES):
            if self._file(path, spec):
                changed.append(path)
        if not changed:
            raise FixRefused(
                f"no requirements.yml or galaxy.yml here pins {spec.name} {spec.from_version}"
            )
        return changed

    @staticmethod
    def _file(path: Path, spec: FixSpec) -> bool:
        name, old = re.escape(spec.name), re.escape(spec.from_version)
        item = re.compile(
            rf"^(?P<indent>\s*)-\s+(?:name|src):\s*[\"']?(?:[^\"'\s#]*/)?{name}[\"']?\s*(?:#.*)?$"
        )
        version = re.compile(
            rf"^(?P<head>\s+(?:-\s+)?version:\s*)(?P<q>[\"']?)(?P<eq>==)?{old}(?P=q)(?P<tail>\s*(?:#.*)?)$"
        )
        dependency = re.compile(
            rf"^(?P<head>\s+{name}:\s*)(?P<q>[\"']?){old}(?P=q)(?P<tail>\s*(?:#.*)?)$"
        )
        lines = RepoFiles.read(path)
        touched = False
        inside: int | None = None
        for index, line in enumerate(lines):
            text = line.rstrip("\r\n")
            ending = RepoFiles.ending(line)
            starts = re.match(r"^(?P<indent>\s*)-\s", text)
            if starts and (inside is None or len(starts.group("indent")) <= inside):
                inside = None
            found = item.match(text)
            if found:
                inside = len(found.group("indent"))
                continue
            if inside is not None:
                replaced = version.match(text)
                if replaced:
                    lines[index] = (
                        f"{replaced.group('head')}{replaced.group('q')}{replaced.group('eq') or ''}{spec.to_version}{replaced.group('q')}{replaced.group('tail')}{ending}"
                    )
                    touched = True
                    continue
            replaced = dependency.match(text)
            if replaced:
                lines[index] = (
                    f"{replaced.group('head')}{replaced.group('q')}{spec.to_version}{replaced.group('q')}{replaced.group('tail')}{ending}"
                )
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched
