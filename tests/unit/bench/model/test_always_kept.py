"""The rules the trainer always ships in `keep` are in the shipped npm model's `keep`, so a refit and the shipped file agree."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

from bench.model.verdict_train import ALWAYS_KEPT, CODE_EVIDENCE_KEPT, NAME_PROVENANCE_RULES

MODEL = (
    Path(__file__).resolve().parents[4]
    / "src"
    / "cordon_scanner"
    / "detect"
    / "data"
    / "verdict.json.gz"
)


class TestTheAlwaysKeptRules:
    def test_they_are_the_name_provenance_rules_and_the_code_evidence_rules(self) -> None:
        assert ALWAYS_KEPT == NAME_PROVENANCE_RULES | CODE_EVIDENCE_KEPT

    def test_the_code_model_reading_is_kept_at_its_own_grade(self) -> None:
        assert "SUSPECT.CODE.MODEL.001" in CODE_EVIDENCE_KEPT

    def test_the_shipped_model_keeps_every_one_of_them(self) -> None:
        kept = set(json.loads(gzip.decompress(MODEL.read_bytes()))["keep"])
        assert sorted(ALWAYS_KEPT - kept) == []
