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
        """Everything is read and judged before anything is written: a lock that asks for exactly the old version in its
        `requested` field is only moved together with a project file that asks for the new one, or the two would disagree
        and a locked restore would fail."""
        locks: dict[Path, tuple[str, bool]] = {}
        for lock in RepoFiles.find(repo, ("packages.lock.json",)):
            moved = self._lock(lock, spec)
            if moved is not None:
                locks[lock] = moved
        projects: dict[Path, list[str]] = {}
        for project in RepoFiles.find(repo, (), PROJECTS):
            moved_lines = self._project(project, spec)
            if moved_lines is not None:
                projects[project] = moved_lines
        if any(exact for _, exact in locks.values()) and not projects:
            raise FixRefused(
                f"the lock asks for exactly {spec.name} {spec.from_version}, but no project file here references it in a "
                "form this writer moves (a property, an Update or a VersionOverride): change the project, then run "
                "`dotnet restore --force-evaluate` and commit the lock"
            )
        changed: list[Path] = []
        for lock, (text, _) in locks.items():
            RepoFiles.put(lock, text)
            changed.append(lock)
        for project, lines in projects.items():
            RepoFiles.write(project, lines)
            changed.append(project)
        if not changed:
            raise FixRefused(
                f"no packages.lock.json or project file here references {spec.name} {spec.from_version}"
            )
        return changed

    @staticmethod
    def _lock(path: Path, spec: FixSpec) -> tuple[str, bool] | None:
        """The lock's new text and whether an entry in it asked for exactly the old version, or None when no entry is
        this package at the old version."""
        original = path.read_text(encoding="utf-8")
        document = json.loads(original)
        touched = exact = False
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
                    exact = True
                touched = True
        return (RepoFiles.dump_json(original, document), exact) if touched else None

    @staticmethod
    def _project(path: Path, spec: FixSpec) -> list[str] | None:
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
        return lines if touched else None
