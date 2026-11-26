"""Hex: `mix.lock` (the package's entry at the old version gets the new version and the registry's two checksums) and a
`mix.exs` requirement that names exactly the old version (bare or `==`). A requirement that is a range admits the new version
and is left as it is. A new version whose dependencies differ from the old one's is refused: that needs mix to resolve
again."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import SHA256, FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec


class HexWriter(FixWriter):
    ecosystem = "hex"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[a-z][a-z0-9_]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        for key in ("inner_checksum", "outer_checksum"):
            if not isinstance(payload.get(key), str) or not SHA256.match(payload[key]):
                raise FixRefused("the fix's checksums are not sha256 digests")
        before, after = payload.get("dependencies_from"), payload.get("dependencies_to")
        for value in (before, after):
            if value is not None and not (
                isinstance(value, list) and all(isinstance(v, str) for v in value)
            ):
                raise FixRefused("the fix's dependency lists are malformed")
        if before is not None and after is not None and sorted(before) != sorted(after):
            raise FixRefused(
                f"the new version depends on different packages: run `mix deps.update {name}`"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for lock in RepoFiles.find(repo, ("mix.lock",)):
            if self._lock(lock, spec):
                changed.append(lock)
        for manifest in RepoFiles.find(repo, ("mix.exs",)):
            if self._manifest(manifest, spec):
                changed.append(manifest)
        if not changed:
            raise FixRefused(f"no mix.lock or mix.exs here pins {spec.name} {spec.from_version}")
        return changed

    @staticmethod
    def _lock(path: Path, spec: FixSpec) -> bool:
        entry = re.compile(
            rf'^(?P<head>\s*"{re.escape(spec.name)}": \{{:hex, :[a-z_0-9]+, ")(?:{re.escape(spec.from_version)})'
            r'(?P<mid>", ")[0-9a-f]{64}(?P<build>", \[[^\]]*\], \[.*\], "hexpm", ")[0-9a-f]{64}(?P<tail>".*)$'
        )
        lines = RepoFiles.read(path)
        touched = False
        for index, line in enumerate(lines):
            found = entry.match(line.rstrip("\r\n"))
            if found:
                lines[index] = (
                    f"{found.group('head')}{spec.to_version}{found.group('mid')}{spec.payload['inner_checksum']}"
                    f"{found.group('build')}{spec.payload['outer_checksum']}{found.group('tail')}{RepoFiles.ending(line)}"
                )
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched

    @staticmethod
    def _manifest(path: Path, spec: FixSpec) -> bool:
        pin = re.compile(
            rf'(?P<head>\{{:{re.escape(spec.name)},\s*")(?:==\s*)?{re.escape(spec.from_version)}(?P<tail>")'
        )
        lines = RepoFiles.read(path)
        touched = False
        for index, line in enumerate(lines):
            swapped = pin.sub(rf"\g<head>{spec.to_version}\g<tail>", line)
            if swapped != line:
                lines[index] = swapped
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched
