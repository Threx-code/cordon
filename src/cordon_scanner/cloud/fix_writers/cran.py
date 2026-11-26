"""CRAN: `renv.lock` (the package's entry, when it is a CRAN one at the old version, gets the new version and the `Hash` renv
records for the DESCRIPTION CRAN serves, which the fix carries) and a package `DESCRIPTION` whose dependency field names the
package at exactly the old version (`pkg (== old)`). A range admits the new version and is left as it is. An entry from
anywhere but CRAN (Bioconductor, a git host) is not touched."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

HASH = re.compile(r"^[0-9a-f]{32}$")


class CranWriter(FixWriter):
    ecosystem = "cran"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9.]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if not isinstance(payload.get("hash"), str) or not HASH.match(payload["hash"]):
            raise FixRefused("the fix's hash is not an MD5 digest")

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for lock in RepoFiles.find(repo, ("renv.lock",)):
            if self._lock(lock, spec):
                changed.append(lock)
        for description in RepoFiles.find(repo, ("DESCRIPTION",)):
            if self._description(description, spec):
                changed.append(description)
        if not changed:
            raise FixRefused(
                f"no renv.lock or DESCRIPTION here pins {spec.name} {spec.from_version}"
            )
        return changed

    @staticmethod
    def _lock(path: Path, spec: FixSpec) -> bool:
        original = path.read_text(encoding="utf-8")
        document = json.loads(original)
        packages = document.get("Packages") if isinstance(document.get("Packages"), dict) else {}
        entry = packages.get(spec.name)
        if not (
            isinstance(entry, dict)
            and entry.get("Version") == spec.from_version
            and entry.get("Source") == "Repository"
            and entry.get("Repository") == "CRAN"
        ):
            return False
        entry["Version"] = spec.to_version
        entry["Hash"] = spec.payload["hash"]
        path.write_text(RepoFiles.dump_json(original, document), encoding="utf-8", newline="")
        return True

    @staticmethod
    def _description(path: Path, spec: FixSpec) -> bool:
        pin = re.compile(
            rf"(?P<head>(?<![\w.]){re.escape(spec.name)}\s*\(\s*==\s*){re.escape(spec.from_version)}(?P<tail>\s*\))"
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
