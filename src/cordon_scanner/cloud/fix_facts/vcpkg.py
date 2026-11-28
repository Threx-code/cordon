"""vcpkg: the project's baseline, the commit of the registry whose versions database resolves its ports: the `builtin-baseline` of
the `vcpkg.json` that overrides the port at the old version, else the default registry's baseline in its
`vcpkg-configuration.json` (or the manifest's own `vcpkg-configuration`). Two manifests that override the port with different
baselines are refused rather than guessed between."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from cordon_scanner.cloud.fix_facts.base import FactReader, FactsRefused
from cordon_scanner.cloud.fix_writers import RepoFiles

SHA = re.compile(r"^[0-9a-f]{40}$")
VERSION_KEYS = ("version", "version-semver", "version-date", "version-string")


class VcpkgFacts(FactReader):
    ecosystem = "vcpkg"

    @staticmethod
    def _json(path: Path) -> dict[str, Any]:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return document if isinstance(document, dict) else {}

    @staticmethod
    def overrides(manifest: dict[str, Any], name: str, version: str) -> bool:
        return any(
            isinstance(o, dict)
            and o.get("name") == name
            and any(o.get(k) == version for k in VERSION_KEYS)
            for o in manifest.get("overrides") or []
        )

    @staticmethod
    def baseline(manifest: dict[str, Any], configuration: dict[str, Any]) -> str | None:
        found = manifest.get("builtin-baseline")
        if isinstance(found, str) and SHA.match(found):
            return found
        for document in (manifest.get("vcpkg-configuration"), configuration):
            registry = (
                (document or {}).get("default-registry") if isinstance(document, dict) else None
            )
            candidate = registry.get("baseline") if isinstance(registry, dict) else None
            if isinstance(candidate, str) and SHA.match(candidate):
                return candidate
        return None

    def read(self, repo: Path, name: str, version: str) -> dict[str, Any]:
        found: set[str] = set()
        for path in RepoFiles.find(repo, ("vcpkg.json",)):
            manifest = self._json(path)
            if not self.overrides(manifest, name, version):
                continue
            baseline = self.baseline(manifest, self._json(path.parent / "vcpkg-configuration.json"))
            if baseline is None:
                raise FactsRefused(
                    f"{path.name} overrides {name} but names no baseline commit: vcpkg reads versions at one"
                )
            found.add(baseline)
        if not found:
            raise FactsRefused(f"no vcpkg.json here overrides {name} at {version}")
        if len(found) > 1:
            raise FactsRefused(
                f"the vcpkg.json files that override {name} name different baselines"
            )
        return {"baseline": found.pop()}
