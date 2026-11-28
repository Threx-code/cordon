"""RubyGems: `Gemfile.lock` (the gem's line under `specs:` of a `GEM` section, an exact `= old` requirement under
`DEPENDENCIES`, and its line under `CHECKSUMS` with the new gem's sha256) and a `Gemfile` that pins the gem exactly at the old
version. A pessimistic or ranged requirement admits the new version and is left as it is. A new version whose runtime
dependencies differ from the old one's is refused: that needs bundler to resolve again."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import SHA256, FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec


class RubygemsWriter(FixWriter):
    ecosystem = "rubygems"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")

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
                f"the new version has different runtime dependencies than the old one: run `bundle update "
                f"--conservative {name}` and commit the lock"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for lock in RepoFiles.find(repo, ("Gemfile.lock",)):
            if self._lock(lock, spec):
                changed.append(lock)
        for gemfile in RepoFiles.find(repo, ("Gemfile",)):
            if self._gemfile(gemfile, spec):
                changed.append(gemfile)
        if not changed:
            raise FixRefused(
                f"no Gemfile.lock or Gemfile here pins {spec.name} {spec.from_version}"
            )
        return changed

    @staticmethod
    def _refuse_what_cannot_move_whole(lines: list[str], spec: FixSpec) -> None:
        """A platform build of the gem (`name (old-x86_64-linux)`, in specs or CHECKSUMS) needs its own checksum, and a gem
        that requires exactly the old version (`name (= old)` under another gem) would be left unsatisfiable: bundler
        resolves those, so the fix is refused with its command rather than half moved."""
        name, old = re.escape(spec.name), re.escape(spec.from_version)
        platform = re.compile(rf"^ {{2,4}}{name} \({old}-[^)]+\)")
        needs_exactly = re.compile(rf"^ {{6}}{name} \((?:[^)]*, )?={{1,2}} ?{old}(?:, [^)]*)?\)")
        for line in lines:
            text = line.rstrip("\r\n")
            if platform.match(text) or needs_exactly.match(text):
                raise FixRefused(
                    f"the lock holds a platform build of {spec.name} {spec.from_version}, or a gem that requires exactly "
                    f"that version: run `bundle update --conservative {spec.name}` and commit the lock"
                )

    @staticmethod
    def _lock(path: Path, spec: FixSpec) -> bool:
        name, old, new = re.escape(spec.name), re.escape(spec.from_version), spec.to_version
        spec_line = re.compile(rf"^(?P<head>    {name} \()(?:{old})(?P<tail>\)\s*)$")
        checksum = re.compile(
            rf"^(?P<head>  {name} \()(?:{old})\) sha256=[0-9a-f]{{64}}(?P<tail>\s*)$"
        )
        lines = RepoFiles.read(path)
        RubygemsWriter._refuse_what_cannot_move_whole(lines, spec)
        section = ""
        in_specs = False
        touched = False
        for index, line in enumerate(lines):
            text = line.rstrip("\r\n")
            ending = RepoFiles.ending(line)
            if text and not text.startswith(" "):
                section, in_specs = text.strip(), False
                continue
            if section in ("GEM",) and text.strip() == "specs:":
                in_specs = True
                continue
            if section == "GEM" and in_specs:
                found = spec_line.match(text)
                if found:
                    lines[index] = f"{found.group('head')}{new}{found.group('tail')}{ending}"
                    touched = True
            elif section == "DEPENDENCIES":
                found = re.match(rf"^(?P<head>  {name} \(= ){old}(?P<tail>\)!?\s*)$", text)
                if found:
                    lines[index] = f"{found.group('head')}{new}{found.group('tail')}{ending}"
                    touched = True
            elif section == "CHECKSUMS":
                found = checksum.match(text)
                if found:
                    lines[index] = (
                        f"{found.group('head')}{new}) sha256={spec.payload['checksum']}{found.group('tail')}{ending}"
                    )
                    touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched

    @staticmethod
    def _gemfile(path: Path, spec: FixSpec) -> bool:
        name, old = re.escape(spec.name), re.escape(spec.from_version)
        pin = re.compile(
            rf"""^(?P<head>\s*gem\s+(?P<q>['"]){name}(?P=q)\s*,\s*(?P<v>['"])(?:=\s*)?){old}(?P<tail>(?P=v).*)$"""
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
