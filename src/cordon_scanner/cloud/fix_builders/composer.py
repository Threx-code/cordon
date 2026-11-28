"""Composer: the commit reference, dist address and shasum a Composer repository's `p2` metadata lists for a version, and
both versions' requirements. The metadata is Composer's minified form: each entry after the first names only what changed
from the one before it (`__unset` removes a key)."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

NAME = re.compile(r"^[a-z0-9]++(?:[_.-][a-z0-9]++)*+/[a-z0-9]++(?:(?:[_.]|-{1,2})[a-z0-9]++)*+$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")


class ComposerBuilder(RunnerBuilder):
    ecosystem = "composer"

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a Composer package name")
        document = self.read_json(
            f"{self.registry.base}/p2/{urllib.parse.quote(name, safe='/')}.json"
        )
        entries = (document.get("packages") or {}).get(name) or []
        out: dict[str, Any] = {}
        current: dict[str, Any] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            for key, value in entry.items():
                if value == "__unset":
                    current.pop(key, None)
                else:
                    current[key] = value
            held_dist, held_source = current.get("dist"), current.get("source")
            dist: dict[str, Any] = held_dist if isinstance(held_dist, dict) else {}
            source: dict[str, Any] = held_source if isinstance(held_source, dict) else {}
            reference = str(dist.get("reference") or source.get("reference") or "")
            version = str(current.get("version", ""))
            if not COMMIT.match(reference) or not dist.get("url") or version.startswith("dev-"):
                continue
            held_requires = current.get("require")
            requires: dict[str, Any] = held_requires if isinstance(held_requires, dict) else {}
            out[version] = {
                "reference": reference,
                "dist_url": str(dist["url"]),
                "shasum": str(dist.get("shasum") or ""),
                "requires": {str(k): str(v) for k, v in requires.items()},
            }
        return out

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        chosen = found[target]
        return {
            "reference": chosen["reference"],
            "dist_url": chosen["dist_url"],
            "shasum": chosen["shasum"],
            "requires_from": (found.get(current) or {}).get("requires"),
            "requires_to": chosen["requires"],
        }
