"""Editor extensions: a dev container's `publisher.name@version` pin in a `devcontainer.json` (`extensions`, and anywhere
else the file lists one), where the version is exactly the old one. The id is matched without regard to case, as the editor
does, and written as it was. An id without a version, or at another version, is left as it is. The editor fetches by that
version and nothing else, so the fix carries no values."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

FILES = re.compile(r"^\.?devcontainer\.json$")


class VscodeWriter(FixWriter):
    ecosystem = "vscode"
    NAME: ClassVar[re.Pattern[str]] = re.compile(
        r"^[A-Za-z0-9][A-Za-z0-9-]{0,99}\.[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
    )

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if payload:
            raise FixRefused(
                "a dev container pins an extension by its version alone: this fix carries no values"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        pin = re.compile(
            rf"(?P<q>[\"'])(?P<id>{re.escape(spec.name)})@{re.escape(spec.from_version)}(?P=q)",
            re.IGNORECASE,
        )
        changed: list[Path] = []
        for path in RepoFiles.find(repo, (), FILES):
            lines = RepoFiles.read(path)
            touched = False
            for index, line in enumerate(lines):
                swapped = pin.sub(rf"\g<q>\g<id>@{spec.to_version}\g<q>", line)
                if swapped != line:
                    lines[index] = swapped
                    touched = True
            if touched:
                RepoFiles.write(path, lines)
                changed.append(path)
        if not changed:
            raise FixRefused(f"no dev container here pins {spec.name}@{spec.from_version}")
        return changed
