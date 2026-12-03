"""Each language construct the lowering reads carries a value through it: one small file per construct, a value read from the
environment goes in and is sent, and the engine must report it. A construct the lowering drops is a flow the engine loses."""

from __future__ import annotations

import json
from functools import cache
from typing import Any

import pytest

from cordon_scanner.analysis.flow_engine.engine import FlowEngine
from support import ROOT

DATA = ROOT / "tests" / "unit" / "analysis" / "flow_engine" / "data" / "constructs.json"


class Constructs:
    @staticmethod
    @cache
    def cases() -> list[dict[str, Any]]:
        loaded: list[dict[str, Any]] = json.loads(DATA.read_text(encoding="utf-8"))["cases"]
        return loaded


class TestEveryConstructCarriesTheValue:
    @pytest.mark.parametrize("case", Constructs.cases(), ids=lambda c: c["id"])
    def test_the_environment_read_reaches_the_send(self, case: dict[str, Any]) -> None:
        result = FlowEngine.analyse(case["files"])
        seen = {(flow.source, flow.effect.value) for flow in result.flows}
        for source, effect in case["expect"]:
            assert (source, effect) in seen, (case["id"], sorted(seen))
