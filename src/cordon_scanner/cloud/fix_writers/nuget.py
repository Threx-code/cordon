"""NuGet: `packages.lock.json` (in every target framework the package is locked in at the old version: the resolved version,
the content hash the fix carries, and a requested lower bound that was exactly the old version) and the project files that
reference it at exactly the old version (`PackageReference` and `PackageVersion` `Version="..."`). A new version whose
dependencies differ from the old one's is refused: that needs NuGet to restore again."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

CONTENT_HASH = re.compile(r"^[A-Za-z0-9+/]{86}==$")
PROJECTS = re.compile(r"^.+\.(csproj|fsproj|vbproj|props|targets)$", re.IGNORECASE)


class NugetWriter(FixWriter):
    ecosystem = "nuget"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if not isinstance(payload.get("content_hash"), str) or not CONTENT_HASH.match(
            payload["content_hash"]
        ):
            raise FixRefused("the fix's content hash is not a base64 SHA-512")
        before, after = payload.get("dependencies_from"), payload.get("dependencies_to")
        for value in (before, after):
            if value is not None and not (
                isinstance(value, list) and all(isinstance(v, str) for v in value)
            ):
                raise FixRefused("the fix's dependency lists are malformed")
        if before is not None and after is not None and sorted(before) != sorted(after):
            raise FixRefused(
                f"the new version has different dependencies than the old one: run `dotnet add package {name} "
                f"--version {new}` and commit the lock"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for lock in RepoFiles.find(repo, ("packages.lock.json",)):
            if self._lock(lock, spec):
                changed.append(lock)
        for project in RepoFiles.find(repo, (), PROJECTS):
            if self._project(project, spec):
                changed.append(project)
        if not changed:
            raise FixRefused(
                f"no packages.lock.json or project file here references {spec.name} {spec.from_version}"
            )
        return changed

    @staticmethod
    def _lock(path: Path, spec: FixSpec) -> bool:
        original = path.read_text(encoding="utf-8")
        document = json.loads(original)
        touched = False
        frameworks = (
            document.get("dependencies") if isinstance(document.get("dependencies"), dict) else {}
        )
        for packages in frameworks.values():
            if not isinstance(packages, dict):
                continue
            for key, entry in packages.items():
                if not (
                    isinstance(entry, dict)
                    and key.lower() == spec.name.lower()
                    and entry.get("resolved") == spec.from_version
                ):
                    continue
                entry["resolved"] = spec.to_version
                entry["contentHash"] = spec.payload["content_hash"]
                if entry.get("requested") == f"[{spec.from_version}, )":
                    entry["requested"] = f"[{spec.to_version}, )"
                touched = True
        if touched:
            path.write_text(RepoFiles.dump_json(original, document), encoding="utf-8", newline="")
        return touched

    @staticmethod
    def _project(path: Path, spec: FixSpec) -> bool:
        name, old = re.escape(spec.name), re.escape(spec.from_version)
        reference = re.compile(
            rf'(?P<head><(?:PackageReference|PackageVersion)\b[^>]*\bInclude="{name}"[^>]*\bVersion=")(?:{old})(?P<tail>")',
            re.IGNORECASE,
        )
        reverse = re.compile(
            rf'(?P<head><(?:PackageReference|PackageVersion)\b[^>]*\bVersion=")(?:{old})(?P<tail>"[^>]*\bInclude="{name}")',
            re.IGNORECASE,
        )
        lines = RepoFiles.read(path)
        touched = False
        for index, line in enumerate(lines):
            swapped = reverse.sub(
                rf"\g<head>{spec.to_version}\g<tail>",
                reference.sub(rf"\g<head>{spec.to_version}\g<tail>", line),
            )
            if swapped != line:
                lines[index] = swapped
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched
