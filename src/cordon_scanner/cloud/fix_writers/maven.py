"""Maven: the `version` of the dependency in a `pom.xml` (a literal, or a property used by that dependency alone). A pom
carries no checksum, so the fix carries no values and nothing else is written. A version in a property that other places
use too is not moved here: that would move them as well, and the command that does it on purpose is printed."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

COORDINATE = re.compile(r"^[A-Za-z0-9_.-]{1,200}:[A-Za-z0-9_.-]{1,200}$")


class MavenWriter(FixWriter):
    ecosystem = "maven"
    NAME: ClassVar[re.Pattern[str]] = COORDINATE

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if payload:
            raise FixRefused("a pom has no place for the values this fix carries")

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        group, artifact = spec.name.split(":")
        changed: list[Path] = []
        for pom in RepoFiles.find(repo, ("pom.xml",)):
            if self._pom(pom, spec, re.escape(group), re.escape(artifact)):
                changed.append(pom)
        if not changed:
            raise FixRefused(f"no pom.xml here declares {spec.name} {spec.from_version}")
        return changed

    @staticmethod
    def _pom(path: Path, spec: FixSpec, group: str, artifact: str) -> bool:
        text = path.read_text(encoding="utf-8")
        block = re.compile(r"<dependency>(?P<body>.*?)</dependency>", re.DOTALL)
        version_tag = re.compile(r"(?P<head><version>\s*)(?P<value>[^<\s]+)(?P<tail>\s*</version>)")
        properties: list[str] = []
        touched = False

        def swap(found: re.Match[str]) -> str:
            nonlocal touched
            body = found.group("body")
            if not (
                re.search(rf"<groupId>\s*{group}\s*</groupId>", body)
                and re.search(rf"<artifactId>\s*{artifact}\s*</artifactId>", body)
            ):
                return found.group(0)
            version = version_tag.search(body)
            if version is None:
                return found.group(0)
            if version.group("value") == spec.from_version:
                touched = True
                new = version_tag.sub(rf"\g<head>{spec.to_version}\g<tail>", body, count=1)
                return f"<dependency>{new}</dependency>"
            reference = re.fullmatch(r"\$\{([A-Za-z0-9_.-]+)\}", version.group("value"))
            if reference:
                properties.append(reference.group(1))
            return found.group(0)

        text = block.sub(swap, text)
        for name in properties:
            holder = re.compile(
                rf"(?P<head><{re.escape(name)}>\s*){re.escape(spec.from_version)}(?P<tail>\s*</{re.escape(name)}>)"
            )
            if not holder.search(text):
                continue
            if text.count("${" + name + "}") != 1:
                raise FixRefused(
                    f"the version of {spec.name} is the property {name}, which other places use too: to move all of "
                    f"them run `mvn versions:set-property -Dproperty={name} -DnewVersion={spec.to_version}`"
                )
            text = holder.sub(rf"\g<head>{spec.to_version}\g<tail>", text, count=1)
            touched = True
        if touched:
            with path.open("w", encoding="utf-8", newline="") as handle:
                handle.write(text)
        return touched
