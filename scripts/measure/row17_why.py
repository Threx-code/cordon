"""Why an archive is `unreadable` (row 17): counts of its shape, never its name or content.

Runs INSIDE a container with no network, started through the safe runner, over the archives and the `row17-outcomes.json`
a scan wrote: for each archive whose outcome is `unreadable`, how many members it has (a bucket) and at which depths a
manifest named like the ecosystem's is found.

    python3 row17_why.py ARCHIVES_DIR OUTCOMES.json ECOSYSTEM
"""

from __future__ import annotations

import json
import sys
import tarfile
import zipfile
from collections import Counter
from pathlib import Path
from typing import Final

MANIFESTS: Final = (
    "package.json",
    "PKG-INFO",
    "METADATA",
    "metadata.config",
    "composer.json",
    "Cargo.toml",
    "go.mod",
    "Package.swift",
    "manifest.json",
)


SUFFIXES: Final = (
    ".nuspec",
    ".podspec",
    ".podspec.json",
    ".pom",
    "build.gradle",
    "build.gradle.kts",
    "pom.xml",
    "action.yml",
    "action.yaml",
)


class Why:
    @staticmethod
    def members(path: Path) -> list[str]:
        try:
            if zipfile.is_zipfile(path):
                with zipfile.ZipFile(path) as archive:
                    return archive.namelist()
            with tarfile.open(path) as archive:
                return archive.getnames()
        except (tarfile.TarError, zipfile.BadZipFile, OSError, EOFError):
            return []

    @classmethod
    def shape(cls, path: Path) -> str:
        names = cls.members(path)
        if not names:
            return "not an archive this script opens"
        bucket = "1-5" if len(names) <= 5 else "6-50" if len(names) <= 50 else "51+"
        depths = sorted(
            {
                n.count("/")
                for n in names
                if n.rsplit("/", 1)[-1] in MANIFESTS or n.endswith(SUFFIXES)
            }
        )
        return f"members {bucket}; manifest depths {depths[:3] or 'none'}"

    @classmethod
    def main(cls, archives: Path, outcomes: Path, ecosystem: str) -> int:
        counts: Counter[str] = Counter()
        for key, outcome in json.loads(outcomes.read_text(encoding="utf-8")).items():
            if not key.startswith(f"{ecosystem}/") or not outcome.startswith("unreadable"):
                continue
            counts[cls.shape(archives / key)] += 1
        for shape, count in counts.most_common():
            print(f"{ecosystem}: {count:>4}  {shape}")
        return 0


if __name__ == "__main__":
    sys.exit(Why.main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]))
