"""Hackage: an exact version constraint (`==old`) of the package in `cabal.project.freeze`, `cabal.config`, a `.cabal` file's
`build-depends` or an hpack `package.yaml`. A range (`^>=`, `>=`, `==1.2.*`) admits the new version and is left as it is.
Cabal records no checksum in any of these, so the fix carries no values and nothing else is written."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

FILES = re.compile(r"^(?:.+\.cabal|cabal\.project\.freeze|cabal\.config|package\.yaml)$")


class HackageWriter(FixWriter):
    ecosystem = "hackage"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if payload:
            raise FixRefused("a cabal file has no place for the values this fix carries")

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        pin = re.compile(
            rf"(?P<head>(?<![\w.-])(?:any\.)?{re.escape(spec.name)}\s*==\s*){re.escape(spec.from_version)}(?![\w.*-])"
        )
        changed: list[Path] = []
        for path in RepoFiles.find(repo, (), FILES):
            lines = RepoFiles.read(path)
            touched = False
            for index, line in enumerate(lines):
                swapped = pin.sub(rf"\g<head>{spec.to_version}", line)
                if swapped != line:
                    lines[index] = swapped
                    touched = True
            if touched:
                RepoFiles.write(path, lines)
                changed.append(path)
        if not changed:
            raise FixRefused(f"no cabal file here pins {spec.name} =={spec.from_version}")
        return changed
