"""Gradle: the coordinate in a build script (`group:name:version` strings, and the map notation), in the version catalog
(`gradle/libs.versions.toml`: a literal, or a `version.ref` used by that library alone) and in a dependency lockfile
(`gradle.lockfile`). The fix carries no values: Gradle records no checksum in any of these. A repository with dependency
verification (`verification-metadata.xml`) that lists the version needs checksums Gradle itself writes: refused, with its
command. A `version.ref` other libraries share is not moved here: it would move them as well."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles
from cordon_scanner.cloud.fix_writers.maven import COORDINATE

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

BUILD_FILES = re.compile(r"^(?:.+\.gradle|.+\.gradle\.kts)$")


class GradleWriter(FixWriter):
    ecosystem = "gradle"
    NAME: ClassVar[re.Pattern[str]] = COORDINATE

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if payload:
            raise FixRefused(
                "Gradle records no checksum in the files a fix writes: this fix carries values it has no place for"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        group, artifact = spec.name.split(":")
        verification = [
            p
            for p in RepoFiles.find(repo, ("verification-metadata.xml",))
            if f'group="{group}" name="{artifact}" version="{spec.from_version}"'
            in p.read_text(encoding="utf-8")
        ]
        if verification:
            raise FixRefused(
                f"{verification[0].name} holds checksums for {spec.name} {spec.from_version}, which only Gradle can write: "
                "run `./gradlew --write-verification-metadata sha256 dependencies` after changing the version"
            )
        changed: list[Path] = []
        for path in RepoFiles.find(repo, (), BUILD_FILES):
            if self._script(path, spec, group, artifact):
                changed.append(path)
        for path in RepoFiles.find(repo, ("libs.versions.toml",)):
            if self._catalog(path, spec, group, artifact):
                changed.append(path)
        for path in RepoFiles.find(repo, ("gradle.lockfile", "buildscript-gradle.lockfile")):
            if self._lockfile(path, spec, group, artifact):
                changed.append(path)
        if not changed:
            raise FixRefused(f"nothing here declares {spec.name} {spec.from_version}")
        return changed

    @staticmethod
    def _script(path: Path, spec: FixSpec, group: str, artifact: str) -> bool:
        coordinate = re.compile(
            rf"(?P<head>[\"']{re.escape(group)}:{re.escape(artifact)}:){re.escape(spec.from_version)}(?P<tail>(?:[:@][^\"']*)?[\"'])"
        )
        notation = re.compile(
            rf"(?P<head>group\s*[:=]\s*[\"']{re.escape(group)}[\"']\s*,\s*name\s*[:=]\s*[\"']{re.escape(artifact)}[\"']\s*,\s*version\s*[:=]\s*[\"']){re.escape(spec.from_version)}(?P<tail>[\"'])"
        )
        lines = RepoFiles.read(path)
        touched = False
        for index, line in enumerate(lines):
            swapped = notation.sub(
                rf"\g<head>{spec.to_version}\g<tail>",
                coordinate.sub(rf"\g<head>{spec.to_version}\g<tail>", line),
            )
            if swapped != line:
                lines[index] = swapped
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched

    @staticmethod
    def _catalog(path: Path, spec: FixSpec, group: str, artifact: str) -> bool:
        old = re.escape(spec.from_version)
        module = re.escape(f"{group}:{artifact}")
        literal = re.compile(rf"(?P<head>=\s*[\"']{module}:){old}(?P<tail>[\"'])")
        inline = re.compile(
            rf"(?P<head>\{{[^}}]*(?:module\s*=\s*[\"']{module}[\"']|group\s*=\s*[\"']{re.escape(group)}[\"'][^}}]*name\s*=\s*[\"']{re.escape(artifact)}[\"'])[^}}]*version\s*=\s*[\"']){old}(?P<tail>[\"'])"
        )
        referenced = re.compile(
            rf"\{{[^}}]*(?:module\s*=\s*[\"']{module}[\"']|group\s*=\s*[\"']{re.escape(group)}[\"'][^}}]*name\s*=\s*[\"']{re.escape(artifact)}[\"'])[^}}]*version\.ref\s*=\s*[\"'](?P<ref>[^\"']+)[\"']"
        )
        text = path.read_text(encoding="utf-8")
        touched = False
        lines = text.splitlines(keepends=True)
        for index, line in enumerate(lines):
            swapped = inline.sub(
                rf"\g<head>{spec.to_version}\g<tail>",
                literal.sub(rf"\g<head>{spec.to_version}\g<tail>", line),
            )
            if swapped != line:
                lines[index] = swapped
                touched = True
        text = "".join(lines)
        for found in referenced.finditer(text):
            name = found.group("ref")
            holder = re.compile(
                rf"(?m)^(?P<head>{re.escape(name)}\s*=\s*[\"']){old}(?P<tail>[\"'])"
            )
            if not holder.search(text):
                continue
            if len(re.findall(rf"version\.ref\s*=\s*[\"']{re.escape(name)}[\"']", text)) != 1:
                raise FixRefused(
                    f"the version of {spec.name} is the catalog version {name}, which other libraries use too: give "
                    f"{spec.name} a version of its own in libs.versions.toml and run the fix again"
                )
            text = holder.sub(rf"\g<head>{spec.to_version}\g<tail>", text, count=1)
            touched = True
        if touched:
            with path.open("w", encoding="utf-8", newline="") as handle:
                handle.write(text)
        return touched

    @staticmethod
    def _lockfile(path: Path, spec: FixSpec, group: str, artifact: str) -> bool:
        pin = re.compile(
            rf"^(?P<head>{re.escape(group)}:{re.escape(artifact)}:){re.escape(spec.from_version)}(?P<tail>=.*)$"
        )
        lines = RepoFiles.read(path)
        touched = False
        for index, line in enumerate(lines):
            found = pin.match(line.rstrip("\r\n"))
            if found:
                lines[index] = (
                    f"{found.group('head')}{spec.to_version}{found.group('tail')}{RepoFiles.ending(line)}"
                )
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched
