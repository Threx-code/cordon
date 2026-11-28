"""vcpkg: an `overrides` entry of `vcpkg.json` that pins the port at the old version (its `version`, `version-semver`,
`version-date` or `version-string`, and its `port-version`), moved to the version and port version the fix carries, under
the key the entry already uses. The version must exist in the versions database at the manifest's own baseline: the platform
reads the database there, and refuses a move to one it does not hold; the baseline is never moved here. A `version>=`
constraint is a minimum and stays."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

KEYS = ("version", "version-semver", "version-date", "version-string")


class VcpkgWriter(FixWriter):
    ecosystem = "vcpkg"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if payload.get("scheme") not in KEYS:
            raise FixRefused("the fix's version scheme is not one vcpkg writes")
        if payload.get("version") != new:
            raise FixRefused("the fix's version is not the version it moves to")
        if (
            type(payload.get("port_version")) is not int
            or not 0 <= payload["port_version"] <= 100000
        ):
            raise FixRefused("the fix's port version is not a number")

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for path in RepoFiles.find(repo, ("vcpkg.json",)):
            original = path.read_text(encoding="utf-8")
            try:
                document = json.loads(original)
            except ValueError:
                continue
            if not isinstance(document, dict) or not self._move(document, spec):
                continue
            RepoFiles.put(path, RepoFiles.dump_json(original, document))
            changed.append(path)
        if not changed:
            raise FixRefused(f"no vcpkg.json here overrides {spec.name} at {spec.from_version}")
        return changed

    @staticmethod
    def _move(document: dict[str, Any], spec: FixSpec) -> bool:
        moved = False
        found = document.get("overrides")
        overrides: list[Any] = found if isinstance(found, list) else []
        for index, entry in enumerate(overrides):
            key = next(
                (k for k in KEYS if isinstance(entry, dict) and entry.get(k) == spec.from_version),
                None,
            )
            if not (isinstance(entry, dict) and entry.get("name") == spec.name and key):
                continue
            if key != spec.payload["scheme"]:
                raise FixRefused(
                    f"{spec.name} is pinned with {key} and the registry writes {spec.to_version} as "
                    f"{spec.payload['scheme']}: change the pin by hand"
                )
            fresh: dict[str, Any] = {}
            for name, value in entry.items():
                if name == "port-version":
                    continue
                fresh[name] = spec.to_version if name == key else value
                if name == key and spec.payload["port_version"] > 0:
                    fresh["port-version"] = spec.payload["port_version"]
            overrides[index] = fresh
            moved = True
        return moved
