"""Cargo: `Cargo.lock` (the crate's block at the old version gets the new version and the registry's checksum) and the
`Cargo.toml` requirements that name exactly the old version (bare, `=`, `^` or `~`). A new version whose own dependencies
differ from the old one's is refused: that needs cargo to resolve again, which this does not do."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import SHA256, FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

CRATES_SOURCES = (
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
)


class CargoWriter(FixWriter):
    ecosystem = "cargo"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
    SECTION: ClassVar[re.Pattern[str]] = re.compile(r"^\s*\[([^\]]+)\]\s*(#.*)?$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if not isinstance(payload.get("checksum"), str) or not SHA256.match(payload["checksum"]):
            raise FixRefused("the fix's checksum is not a sha256 digest")
        before, after = payload.get("dependencies_from"), payload.get("dependencies_to")
        for value in (before, after):
            if value is not None and not (
                isinstance(value, list) and all(isinstance(v, str) for v in value)
            ):
                raise FixRefused("the fix's dependency lists are malformed")
        if before is not None and after is not None and sorted(before) != sorted(after):
            raise FixRefused(
                "the new version depends on different crates than the old one: run `cargo update -p "
                f"{name} --precise {new}` and commit the lock"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for lock in RepoFiles.find(repo, ("Cargo.lock",)):
            if self._lock(lock, spec):
                changed.append(lock)
        for manifest in RepoFiles.find(repo, ("Cargo.toml",)):
            if self._manifest(manifest, spec):
                changed.append(manifest)
        if not changed:
            raise FixRefused(
                f"no Cargo.lock or Cargo.toml here pins {spec.name} {spec.from_version}"
            )
        return changed

    @staticmethod
    def _field(line: str, key: str) -> str | None:
        found = re.match(rf'^{key}\s*=\s*"([^"]*)"\s*$', line.rstrip("\r\n"))
        return found.group(1) if found else None

    def _lock(self, path: Path, spec: FixSpec) -> bool:
        lines = RepoFiles.read(path)
        blocks = [i for i, line in enumerate(lines) if line.strip() == "[[package]]"]
        edits: list[tuple[int, str]] = []
        for number, start in enumerate(blocks):
            end = blocks[number + 1] if number + 1 < len(blocks) else len(lines)
            for stop in range(start + 1, end):  # a table that is not a package ends the block
                if lines[stop].startswith("[") and lines[stop].strip() != "[[package]]":
                    end = stop
                    break
            body = lines[start:end]
            name = next(
                (self._field(line, "name") for line in body if self._field(line, "name")), None
            )
            version = next(
                (self._field(line, "version") for line in body if self._field(line, "version")),
                None,
            )
            source = (
                next(
                    (self._field(line, "source") for line in body if self._field(line, "source")),
                    None,
                )
                or ""
            )
            if (
                name != spec.name
                or version != spec.from_version
                or not source.startswith(CRATES_SOURCES)
            ):
                continue
            for offset, line in enumerate(body):
                ending = RepoFiles.ending(line)
                if self._field(line, "version") == spec.from_version:
                    edits.append((start + offset, f'version = "{spec.to_version}"{ending}'))
                elif self._field(line, "checksum") is not None:
                    edits.append(
                        (start + offset, f'checksum = "{spec.payload["checksum"]}"{ending}')
                    )
        if not edits:
            return False
        for index, text in edits:
            lines[index] = text
        RepoFiles.write(path, lines)
        return True

    def _manifest(self, path: Path, spec: FixSpec) -> bool:
        lines = RepoFiles.read(path)
        old = re.escape(spec.from_version)
        name = re.escape(spec.name)
        requirement = rf'"(?P<op>[=^~]?){old}"'
        inline = re.compile(
            rf"^(?P<head>\s*{name}\s*=\s*)(?:{requirement}|(?P<table>\{{.*\}}))(?P<tail>.*)$"
        )
        within = re.compile(rf'(?P<head>\bversion\s*=\s*)"(?P<op>[=^~]?){old}"')
        keyed = re.compile(rf'^(?P<head>\s*version\s*=\s*)"(?P<op>[=^~]?){old}"(?P<tail>.*)$')
        section = ""
        touched = False
        for index, line in enumerate(lines):
            header = self.SECTION.match(line)
            if header:
                section = header.group(1).strip()
                continue
            text = line.rstrip("\r\n")
            ending = RepoFiles.ending(line)
            dependencies = re.search(
                r"(^|\.)(dev-|build-)?dependencies$", section
            ) or section.startswith("workspace.dependencies")
            if dependencies:
                found = inline.match(text)
                if found and found.group("op") is not None and found.group("table") is None:
                    lines[index] = (
                        f'{found.group("head")}"{found.group("op")}{spec.to_version}"{found.group("tail")}{ending}'
                    )
                    touched = True
                elif found and found.group("table"):
                    swapped = within.sub(
                        lambda m: f'{m.group("head")}"{m.group("op")}{spec.to_version}"',
                        found.group("table"),
                    )
                    if swapped != found.group("table"):
                        lines[index] = (
                            f"{found.group('head')}{swapped}{found.group('tail')}{ending}"
                        )
                        touched = True
            elif re.search(rf"dependencies\.{name}$", section):
                found = keyed.match(text)
                if found:
                    lines[index] = (
                        f'{found.group("head")}"{found.group("op")}{spec.to_version}"{found.group("tail")}{ending}'
                    )
                    touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched
