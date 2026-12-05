"""A shipped verdict model carries no name derived from a corpus.

The manifest of a model records how it was trained and measured. It must hold counts and plain input names only: a package name, a file path or any free
text would put corpus content (and the names of held-out units) into the repository. The same identifier rule is what the landing check applies
(`~/cordon-work-backup/tools/land-model/land_model_check.py`), so a model that passes there passes here.
"""

from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import Any

import pytest
from support import ROOT

DATA = ROOT / "src" / "cordon_scanner" / "detect" / "data"
MODELS = sorted(DATA.glob("verdict*.json.gz"))
IDENTIFIER = re.compile(r"[A-Za-z0-9_.:#\-]{1,120}")
#: The measured-holdout record is by source, never by unit; a model with more entries than this is keyed by something finer.
MAX_HOLDOUT_KEYS = 16


class Walk:
    @staticmethod
    def strings(value: Any, where: str = "") -> list[str]:
        """The places in a parsed model where a string or a key is not identifier-shaped (the place, never the text)."""
        found: list[str] = []
        if isinstance(value, str):
            if not IDENTIFIER.fullmatch(value):
                found.append(where or "/")
        elif isinstance(value, list):
            for item in value:
                found.extend(Walk.strings(item, where))
        elif isinstance(value, dict):
            for key, item in value.items():
                if not IDENTIFIER.fullmatch(key):
                    found.append(f"{where}/(a key)")
                found.extend(
                    Walk.strings(item, f"{where}/{key}" if where.count("/") < 3 else where)
                )
        return found


@pytest.mark.parametrize("path", MODELS, ids=lambda p: p.name)
class TestAShippedModelsManifest:
    def test_every_string_and_key_is_identifier_shaped(self, path: Path) -> None:
        model = json.loads(gzip.decompress(path.read_bytes()))
        places = Walk.strings(model)
        assert not places, (
            f"{len(places)} strings in {path.name} are not identifier-shaped, first at {sorted(set(places))[:3]}"
        )

    def test_the_holdout_record_is_by_source_not_by_unit(self, path: Path) -> None:
        model = json.loads(gzip.decompress(path.read_bytes()))
        caught = model["manifest"]["measured_holdout"]["malware_caught"]
        assert len(caught) <= MAX_HOLDOUT_KEYS, f"{len(caught)} entries: keyed finer than by source"

    def test_the_inputs_are_plain_names(self, path: Path) -> None:
        manifest = json.loads(gzip.decompress(path.read_bytes()))["manifest"]
        for field in (manifest["trained_on"]["inputs"], manifest.get("rows", {}).get("files", [])):
            for entry in field:
                assert "/" not in str(entry) and "\\" not in str(entry)


class TestThereIsAShippedModel:
    def test_there_is_a_shipped_model(self) -> None:
        assert MODELS, f"no verdict model under {DATA}"
