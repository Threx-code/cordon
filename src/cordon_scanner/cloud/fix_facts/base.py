"""What a Runner reports about a dependency from the repository itself, for an ecosystem whose registry the platform reads
with it (vcpkg's versions database, as of the project's baseline). One class per ecosystem, in a module of its own, listed
once in `FactReaders.TABLE`. A reader only reads files of the clone; it runs nothing."""

from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar

from cordon_scanner.cloud import JobRefused


class FactsRefused(JobRefused):
    """The repository does not say what a fix needs; the message says what is missing."""


class FactReader:
    ecosystem: ClassVar[str] = ""

    def read(self, repo: Path, name: str, version: str) -> dict[str, Any]:
        raise NotImplementedError
