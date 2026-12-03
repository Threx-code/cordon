"""Cargo: the crate's sha256 checksum from the registry's sparse index (one JSON line per version), and both versions'
dependency crates (the fix is refused by the writer when they differ: that needs cargo to resolve again)."""

from __future__ import annotations

import json
import re
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")


class CargoBuilder(RunnerBuilder):
    ecosystem = "cargo"

    @staticmethod
    def index_path(name: str) -> str:
        lowered = name.lower()
        return {1: f"1/{lowered}", 2: f"2/{lowered}", 3: f"3/{lowered[0]}/{lowered}"}.get(
            len(lowered), f"{lowered[:2]}/{lowered[2:4]}/{lowered}"
        )

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a crate name")
        text = self.read(f"{self.registry.base}/{self.index_path(name)}", "text/plain").decode(
            "utf-8", "replace"
        )
        out: dict[str, Any] = {}
        for line in text.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if (
                not isinstance(row, dict)
                or row.get("yanked")
                or not SHA256.match(str(row.get("cksum", "")))
            ):
                continue
            crates = sorted(
                {
                    str(d.get("package") or d.get("name"))
                    for d in row.get("deps") or []
                    if isinstance(d, dict) and d.get("kind") != "dev"
                }
            )
            out[str(row.get("vers"))] = {"checksum": row["cksum"], "dependencies": crates}
        return out

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        return {
            "checksum": found[target]["checksum"],
            "dependencies_from": (found.get(current) or {}).get("dependencies"),
            "dependencies_to": found[target]["dependencies"],
        }
