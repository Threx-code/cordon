"""conda-forge: an exact pin (`name=old` or `name==old`, with no build) in an `environment.yml`; the entry of a `conda-lock.yml`
(version, url, md5 and sha256); and the line of an explicit lock file (`url#md5`). The lock entries take the file the fix
carries for the platform they already name, in the same build family (the build string without its hash) and the same
archive format, and a platform with no such file is refused rather than guessed. A range admits the new version and is left
as it is."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

ENVIRONMENT = re.compile(r"^(?:environment[-_.A-Za-z0-9]*|conda[-_.A-Za-z0-9]*)\.ya?ml$")
LOCK_YAML = re.compile(r"^conda-lock(?:\.[A-Za-z0-9_-]+)?\.ya?ml$")
EXPLICIT = re.compile(
    r"^(?:conda-[A-Za-z0-9_.-]+\.lock|[A-Za-z0-9_.-]+\.conda\.lock|explicit[A-Za-z0-9_.-]*\.txt)$"
)
CHANNEL = "https://conda.anaconda.org/conda-forge/"
SUBDIR = r"[a-z0-9-]{3,30}"
BASENAME = r"[A-Za-z0-9._+-]+\.(?:conda|tar\.bz2)"


class CondaWriter(FixWriter):
    ecosystem = "conda"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        files = payload.get("files")
        if not isinstance(files, list) or not files or len(files) > 80:
            raise FixRefused("the fix names no package files")
        for entry in files:
            if not isinstance(entry, dict):
                raise FixRefused("a package file in the fix is not an object")
            subdir, basename = entry.get("subdir"), entry.get("basename")
            if not (isinstance(subdir, str) and re.fullmatch(SUBDIR, subdir)):
                raise FixRefused("a package file in the fix has an unusable platform")
            if not (isinstance(basename, str) and re.fullmatch(BASENAME, basename)):
                raise FixRefused("a package file in the fix has an unusable name")
            if not basename.startswith(f"{name}-{new}-"):
                raise FixRefused(
                    "a package file in the fix is not of the package and version it moves to"
                )
            if entry.get("url") != f"{CHANNEL}{subdir}/{basename}":
                raise FixRefused("a package file in the fix is not on the channel's own address")
            if not (
                isinstance(entry.get("md5"), str) and re.fullmatch(r"[0-9a-f]{32}", entry["md5"])
            ):
                raise FixRefused("a package file in the fix has an md5 that is not a digest")
            if not (
                isinstance(entry.get("sha256"), str)
                and re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])
            ):
                raise FixRefused("a package file in the fix has a sha256 that is not a digest")

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for path in RepoFiles.find(repo, (), ENVIRONMENT):
            if self._environment(path, spec):
                changed.append(path)
        for path in RepoFiles.find(repo, (), LOCK_YAML):
            if self._lock_yaml(path, spec):
                changed.append(path)
        for path in RepoFiles.find(repo, (), EXPLICIT):
            if self._explicit(path, spec):
                changed.append(path)
        if not changed:
            raise FixRefused(f"no conda file here pins {spec.name} {spec.from_version}")
        return changed

    @staticmethod
    def family(build: str) -> str:
        return re.sub(r"h[0-9a-f]{7}", "H", build)

    @classmethod
    def pick(cls, spec: FixSpec, subdir: str, old_basename: str) -> dict[str, Any]:
        """The file the fix carries for this platform that stands where the old file did."""
        candidates = [f for f in spec.payload["files"] if f["subdir"] == subdir]
        if not candidates:
            raise FixRefused(f"the fix has no file of {spec.name} {spec.to_version} for {subdir}")
        stem = old_basename.removeprefix(f"{spec.name}-{spec.from_version}-")
        old_build, _, old_format = re.sub(r"\.(conda|tar\.bz2)$", r"|\1", stem).partition("|")
        same = [f for f in candidates if cls.family(f["build"]) == cls.family(old_build)]
        if same:
            candidates = same
        elif len(candidates) > 1:
            raise FixRefused(
                f"the fix has several builds of {spec.name} {spec.to_version} for {subdir}, none like the old one"
            )
        in_format = [f for f in candidates if f["basename"].endswith(old_format)]
        return max(in_format or candidates, key=lambda f: f["build_number"])

    @staticmethod
    def _environment(path: Path, spec: FixSpec) -> bool:
        pin = re.compile(
            rf"(?P<head>(?:^|[\s'\"-])(?:[A-Za-z0-9_.-]+::)?{re.escape(spec.name)}\s*==?\s*){re.escape(spec.from_version)}"
            r"(?=\s*(?:['\",#]|$))"
        )
        lines = RepoFiles.read(path)
        touched = False
        for index, line in enumerate(lines):
            swapped = pin.sub(rf"\g<head>{spec.to_version}", line)
            if swapped != line:
                lines[index] = swapped
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched

    @classmethod
    def _explicit(cls, path: Path, spec: FixSpec) -> bool:
        line_re = re.compile(
            rf"^(?P<url>https://conda\.anaconda\.org/conda-forge/(?P<subdir>{SUBDIR})/"
            rf"(?P<basename>{re.escape(spec.name)}-{re.escape(spec.from_version)}-{BASENAME}))#(?P<md5>[0-9a-f]{{32}})$"
        )
        lines = RepoFiles.read(path)
        touched = False
        for index, line in enumerate(lines):
            found = line_re.match(line.rstrip("\r\n"))
            if found:
                chosen = cls.pick(spec, found.group("subdir"), found.group("basename"))
                lines[index] = f"{chosen['url']}#{chosen['md5']}{RepoFiles.ending(line)}"
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched

    @classmethod
    def _lock_yaml(cls, path: Path, spec: FixSpec) -> bool:
        lines = RepoFiles.read(path)
        starts = [i for i, line in enumerate(lines) if re.match(r"^- name:\s", line)]
        touched = False
        for begin, end in zip(starts, [*starts[1:], len(lines)], strict=True):
            if lines[begin].rstrip("\r\n").split(":", 1)[1].strip().strip("'\"") != spec.name:
                continue
            block = {
                key: index
                for index in range(begin, end)
                for key in ("version", "url", "md5", "sha256")
                if re.match(rf"^\s+{key}:\s", lines[index])
            }
            version = block.get("version")
            if (
                version is None
                or lines[version].split(":", 1)[1].strip().strip("'\"") != spec.from_version
            ):
                continue
            if "url" not in block or "md5" not in block or "sha256" not in block:
                raise FixRefused(f"a lock entry for {spec.name} has no url or hashes to move")
            old_url = lines[block["url"]].split(":", 1)[1].strip().strip("'\"")
            found = re.fullmatch(
                rf"{re.escape(CHANNEL)}(?P<subdir>{SUBDIR})/(?P<basename>{BASENAME})", old_url
            )
            if not found:
                raise FixRefused(f"a lock entry for {spec.name} is not on the conda-forge channel")
            chosen = cls.pick(spec, found.group("subdir"), found.group("basename"))
            for key, value in (
                ("version", spec.to_version),
                ("url", chosen["url"]),
                ("md5", chosen["md5"]),
                ("sha256", chosen["sha256"]),
            ):
                old = lines[block[key]]
                lines[block[key]] = f"{old.split(':', 1)[0]}: {value}{RepoFiles.ending(old)}"
            touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched
