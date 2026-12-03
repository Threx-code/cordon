"""What the canary tests share: the fixed vectors, a delivered rule-pack set with a canary entry, and how an install is told."""

from __future__ import annotations

import json
from typing import Any

import pytest

from cordon_scanner.intel.malware.feed_rules import FeedRules
from kits.delivered_sets import GOOD, Sets
from support import ROOT

VECTORS = json.loads(
    (ROOT / "tests" / "unit" / "rules" / "canary_vectors.json").read_text(encoding="utf-8")
)["vectors"]
IN = next(v for v in VECTORS if v["member_at_5_percent"] and v["salt"] == "pack-a")
OUT = next(v for v in VECTORS if not v["member_at_5_percent"] and v["salt"] == "pack-a")


class Delivered:
    @staticmethod
    def install(enforcement: str = "shadow", canary: Any = "default") -> None:
        field = {"share": 0.05, "salt": "pack-a"} if canary == "default" else canary
        index: dict[str, Any] = {
            "file": "rulepack-pack-a.yaml",
            "enforcement": enforcement,
            "candidate_id": "cand:pack-a",
        }
        if field is not None:
            index["canary"] = field
        files = {
            "rulepack-pack-a.yaml": Sets.pack("pack-a", GOOD).encode(),
            "rulepacks.json": json.dumps(
                {"packs": [index], "disabled_rules": [], "tombstones": []}
            ).encode(),
        }
        FeedRules.install(Sets.archive(files))

    @staticmethod
    def tell(
        monkeypatch: pytest.MonkeyPatch, tenant: str, *, opted_in: bool = True, pins: bool = False
    ) -> None:
        monkeypatch.setenv("CORDON_CANARY_TENANT", tenant)
        for name, on in (("CORDON_CANARY", opted_in), ("CORDON_PIN_RULE_PACKS", pins)):
            if on:
                monkeypatch.setenv(name, "1")
            else:
                monkeypatch.delenv(name, raising=False)

    @staticmethod
    def ids(packs) -> set[str]:
        return {c.rule.id for p in packs for c in p.rules}
