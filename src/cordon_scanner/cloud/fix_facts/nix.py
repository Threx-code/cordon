"""Nix: the ref a flake input asks for, from the `original` of its node in `flake.lock` (empty when it names none, the
default branch), its type, and the `narHash` it is locked with (what the runner checks its own hash of the locked commit against). Nodes for one input that ask for different refs are refused rather than guessed between.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cordon_scanner.cloud.fix_facts.base import FactReader, FactsRefused
from cordon_scanner.cloud.fix_writers.native.nix import FlakeInputs


class NixFacts(FactReader):
    ecosystem = "nix"

    def read(self, repo: Path, name: str, version: str) -> dict[str, Any]:
        refs: set[str] = set()
        kinds: set[str] = set()
        hashes: set[str] = set()
        for path in FlakeInputs.files(repo):
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            for node in FlakeInputs.matching(document, name, version):
                ref = (node.get("original") or {}).get("ref", "")
                refs.add(ref if isinstance(ref, str) else "\0")
                kinds.add(node["locked"]["type"])
                hashes.add(str(node["locked"].get("narHash", "")))
        if not refs:
            raise FactsRefused(
                f"no flake.lock here locks {name} at {version} as a code host input"
            )
        if len(refs) > 1 or len(kinds) > 1 or len(hashes) > 1:
            raise FactsRefused(
                f"{name} is locked under different refs in this repository: change it by hand"
            )
        ref, kind = refs.pop(), kinds.pop()
        if ref == "\0":
            raise FactsRefused(f"{name}'s ref is not a name")
        return {"type": kind, "ref": ref, "nar_hash": hashes.pop()}
