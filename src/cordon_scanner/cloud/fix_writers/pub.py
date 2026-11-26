"""pub: `pubspec.lock` (the hosted package's block at the old version gets the new version and the archive's sha256) and a
`pubspec.yaml` dependency that names exactly the old version. A caret or ranged constraint admits the new version and is left
as it is. A package fetched from anywhere but pub.dev is not touched. A new version whose dependencies differ from the old
one's is refused: that needs pub to resolve again."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import SHA256, FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec


class PubWriter(FixWriter):
    ecosystem = "pub"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if not isinstance(payload.get("sha256"), str) or not SHA256.match(payload["sha256"]):
            raise FixRefused("the fix's archive hash is not a sha256 digest")
        before, after = payload.get("dependencies_from"), payload.get("dependencies_to")
        for value in (before, after):
            if value is not None and not (
                isinstance(value, list) and all(isinstance(v, str) for v in value)
            ):
                raise FixRefused("the fix's dependency lists are malformed")
        if before is not None and after is not None and sorted(before) != sorted(after):
            raise FixRefused(
                f"the new version depends on different packages: run `dart pub upgrade {name}` "
                f"(`flutter pub upgrade {name}` in a Flutter app)"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for lock in RepoFiles.find(repo, ("pubspec.lock",)):
            if self._lock(lock, spec):
                changed.append(lock)
        for manifest in RepoFiles.find(repo, ("pubspec.yaml",)):
            if self._manifest(manifest, spec):
                changed.append(manifest)
        if not changed:
            raise FixRefused(
                f"no pubspec.lock or pubspec.yaml here pins {spec.name} {spec.from_version}"
            )
        return changed

    @staticmethod
    def _lock(path: Path, spec: FixSpec) -> bool:
        lines = RepoFiles.read(path)
        start = next(
            (i for i, line in enumerate(lines) if line.rstrip("\r\n") == f"  {spec.name}:"), None
        )
        if start is None:
            return False
        end = next(
            (
                i
                for i in range(start + 1, len(lines))
                if lines[i].strip() and not lines[i].startswith("   ")
            ),
            len(lines),
        )
        block = [line.rstrip("\r\n") for line in lines[start:end]]
        hosted = any(line.strip() == "source: hosted" for line in block) and any(
            re.fullmatch(r'\s+url: "?https://pub\.dev/?"?', line) for line in block
        )
        if not hosted or not any(
            re.fullmatch(rf'    version: "?{re.escape(spec.from_version)}"?', line)
            for line in block
        ):
            return False
        for index in range(start, end):
            text = lines[index].rstrip("\r\n")
            ending = RepoFiles.ending(lines[index])
            if re.fullmatch(rf'    version: "?{re.escape(spec.from_version)}"?', text):
                lines[index] = f'    version: "{spec.to_version}"{ending}'
            elif re.fullmatch(r'      sha256: "?[0-9a-f]{64}"?', text):
                lines[index] = f'      sha256: "{spec.payload["sha256"]}"{ending}'
        RepoFiles.write(path, lines)
        return True

    @staticmethod
    def _manifest(path: Path, spec: FixSpec) -> bool:
        pin = re.compile(
            rf"^(?P<head>\s+{re.escape(spec.name)}:\s+)(?P<q>['\"]?){re.escape(spec.from_version)}(?P=q)(?P<tail>\s*(?:#.*)?)$"
        )
        lines = RepoFiles.read(path)
        touched = False
        for index, line in enumerate(lines):
            found = pin.match(line.rstrip("\r\n"))
            if found:
                lines[index] = (
                    f"{found.group('head')}{found.group('q')}{spec.to_version}{found.group('q')}{found.group('tail')}{RepoFiles.ending(line)}"
                )
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched
