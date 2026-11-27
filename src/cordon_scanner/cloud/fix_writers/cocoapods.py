"""CocoaPods: a pod's locked version in `Podfile.lock` (its `PODS` entry and the entries of its subspecs, the exact
requirements `(= old)` the lock and the Podfile hold on it) and the lock's `SPEC CHECKSUMS` value (the SHA-1 of the podspec,
which the fix carries). An exact pin in the Podfile (`pod 'Name', '1.2.3'`) moves with it, and `PODFILE CHECKSUM`, the SHA-1
of the Podfile itself, follows. A range stays as it is. A pod whose spec repository is not the public one, one pulled from a
git source, and a move whose podspec depends on other pods than the old one's are refused with the command to run."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

SHA1 = re.compile(r"^[0-9a-f]{40}$")
PUBLIC_REPOS = ("trunk", "https://github.com/CocoaPods/Specs.git", "https://cdn.cocoapods.org/")


class CocoapodsWriter(FixWriter):
    ecosystem = "cocoapods"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if not isinstance(payload.get("checksum"), str) or not SHA1.match(payload["checksum"]):
            raise FixRefused("the fix's checksum is not a SHA-1 digest")
        before, after = payload.get("dependencies_from"), payload.get("dependencies_to")
        for value in (before, after):
            if value is not None and not (
                isinstance(value, dict)
                and all(
                    isinstance(k, str)
                    and isinstance(v, list)
                    and all(isinstance(r, str) for r in v)
                    for k, v in value.items()
                )
            ):
                raise FixRefused("the fix's dependency lists are malformed")
        if before is not None and after is not None and before != after:
            raise FixRefused(
                f"the new podspec depends on other pods than the old one: run `pod update {name}` to resolve them"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for lock in RepoFiles.find(repo, ("Podfile.lock",)):
            podfile = lock.parent / "Podfile"
            locked, podfile_moved = self._lock(lock, podfile, spec)
            if locked:
                changed.append(lock)
                if podfile_moved:
                    changed.append(podfile)
        if not changed:
            raise FixRefused(f"no Podfile.lock here locks {spec.name} {spec.from_version}")
        return changed

    @classmethod
    def _lock(cls, lock: Path, podfile: Path, spec: FixSpec) -> tuple[bool, bool]:
        """`(whether the lock moved, whether the Podfile did)`."""
        lines = RepoFiles.read(lock)
        root = re.escape(spec.name)
        entry = re.compile(
            rf"^(?P<head>  - {root}(?:/[^ ]+)? \()(?P<ver>{re.escape(spec.from_version)})(?P<tail>\):?)\s*$"
        )
        exact = re.compile(
            rf"^(?P<head>\s+- {root}(?:/[^ ]+)? \(= )(?P<ver>{re.escape(spec.from_version)})(?P<tail>\))\s*$"
        )
        section = ""
        moved = repos = False
        checksum_at = None
        for index, line in enumerate(lines):
            text = line.rstrip("\r\n")
            if re.match(r"^[A-Z][A-Z ]+:", text):
                section = text.split(":")[0]
            ending = RepoFiles.ending(line)
            if section == "PODS" and (found := entry.match(text)):
                lines[index] = f"{found['head']}{spec.to_version}{found['tail']}{ending}"
                moved = True
            elif section in ("PODS", "DEPENDENCIES") and (found := exact.match(text)):
                lines[index] = f"{found['head']}{spec.to_version}{found['tail']}{ending}"
            elif section == "SPEC REPOS" and re.match(rf"^    - {root}\s*$", text):
                repos = cls._repo_of(lines, index) in PUBLIC_REPOS
            elif section == "SPEC CHECKSUMS" and re.match(rf"^  [\"']?{root}[\"']?:\s", text):
                checksum_at = index
        if not moved:
            return False, False
        if not repos:
            raise FixRefused(
                f"{spec.name} does not come from the public spec repository: run `pod update {spec.name}`"
            )
        if checksum_at is None:
            raise FixRefused(f"the lock has no SPEC CHECKSUMS entry for {spec.name}")
        key = lines[checksum_at].split(":")[0]
        lines[checksum_at] = (
            f"{key}: {spec.payload['checksum']}{RepoFiles.ending(lines[checksum_at])}"
        )
        podfile_moved = podfile.is_file() and cls._podfile(lines, podfile, spec)
        RepoFiles.write(lock, lines)
        return True, podfile_moved

    @staticmethod
    def _repo_of(lines: list[str], index: int) -> str:
        for back in range(index - 1, -1, -1):
            held = re.match(r"^  (\S.*):\s*$", lines[back].rstrip("\r\n"))
            if held:
                return held.group(1)
        return ""

    @classmethod
    def _podfile(cls, lines: list[str], podfile: Path, spec: FixSpec) -> bool:
        """An exact pin in the Podfile moves, and the lock's `PODFILE CHECKSUM` becomes the SHA-1 of the Podfile as written."""
        text = podfile.read_text(encoding="utf-8")
        pin = re.compile(
            rf"(?P<head>\bpod\s+(?P<q>['\"]){re.escape(spec.name)}(?P=q)\s*,\s*(?P<v>['\"])(?:=\s*)?){re.escape(spec.from_version)}(?P=v)"
        )
        moved = pin.sub(lambda m: f"{m['head']}{spec.to_version}{m['v']}", text)
        if moved == text:
            return False
        podfile.write_text(moved, encoding="utf-8", newline="")
        digest = hashlib.sha1(moved.encode("utf-8")).hexdigest()  # noqa: S324 - CocoaPods' own checksum
        for index, line in enumerate(lines):
            if line.startswith("PODFILE CHECKSUM:"):
                lines[index] = f"PODFILE CHECKSUM: {digest}{RepoFiles.ending(line)}"
                break
        return True
