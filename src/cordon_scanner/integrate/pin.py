"""The scanner release a generated pipeline installs, pinned by the sha256 of every published file.

The pin ships inside the package (`data/scanner-pin.txt`), so writing an integration needs no
network. A wheel cannot carry its own hash, so the pin is always that of the newest release when
this version was built; `--pin-file` takes a newer one, for example the `requirements.txt` a release
publishes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from importlib import resources
from typing import TYPE_CHECKING

from cordon_scanner.foundation.errors import ConfigError

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True, slots=True)
class ScannerPin:
    version: str
    hashes: tuple[str, ...]

    _REQUIREMENT = re.compile(r"^cordon-scanner==([0-9][0-9A-Za-z.+-]*)\b")
    _HASH = re.compile(r"--hash=sha256:([0-9a-f]{64})\b")

    @classmethod
    def packaged(cls) -> ScannerPin:
        text = resources.files("cordon_scanner.integrate").joinpath("data/scanner-pin.txt")
        return cls.parse(text.read_text(encoding="utf-8"))

    @classmethod
    def from_file(cls, path: Path) -> ScannerPin:
        try:
            return cls.parse(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise ConfigError(f"cannot read the pin file {path}: {exc}") from exc

    @classmethod
    def parse(cls, text: str) -> ScannerPin:
        version = next(
            (
                m.group(1)
                for line in text.splitlines()
                if (m := cls._REQUIREMENT.match(line.strip()))
            ),
            None,
        )
        hashes = tuple(dict.fromkeys(cls._HASH.findall(text)))
        if version is None or not hashes:
            raise ConfigError(
                "a pin file needs a `cordon-scanner==VERSION` line and at least one "
                "`--hash=sha256:...`"
            )
        return cls(version, hashes)

    def requirements(self) -> str:
        """The pin as pip reads it: one requirement, every allowed file's hash."""
        rows = [f"cordon-scanner=={self.version} \\"]
        rows += [f"    --hash=sha256:{h} \\" for h in self.hashes[:-1]]
        rows.append(f"    --hash=sha256:{self.hashes[-1]}")
        return "\n".join(rows) + "\n"


__all__ = ["ScannerPin"]
