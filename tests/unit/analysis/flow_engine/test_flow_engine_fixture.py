"""The flow engine answers the query on a fixture of cross-function, cross-file flows, in both languages, with the effect named.

`data/flows.json` holds the flows: each is a small project (a few files), the source kind a value starts as, the effect it ends in and
the file the effect is in. A flow is found when the engine reports that source, that effect, in that file. The controls are projects
that look like a flow and are not one: the engine reports nothing for them."""

from __future__ import annotations

import json
from functools import cache
from typing import Any

import pytest

from cordon_scanner.analysis.flow_engine.engine import FlowEngine
from cordon_scanner.analysis.flow_engine.vocabulary import FlowVocabulary
from cordon_scanner.foundation.capabilities import Capability
from support import ROOT

DATA = ROOT / "tests" / "unit" / "analysis" / "flow_engine" / "data" / "flows.json"


class Fixture:
    @staticmethod
    @cache
    def load() -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads(DATA.read_text(encoding="utf-8"))
        return loaded

    @classmethod
    def flows(cls) -> list[dict[str, Any]]:
        return list(cls.load()["flows"])

    @classmethod
    def controls(cls) -> list[dict[str, Any]]:
        return list(cls.load()["controls"])

    @staticmethod
    def seen(case: dict[str, Any]) -> set[tuple[str, str, str]]:
        result = FlowEngine.analyse(case["files"])
        return {(flow.source, flow.effect.value, flow.sink_at[0]) for flow in result.flows}


class TestTheFixtureItself:
    def test_it_has_at_least_fifty_flows_in_both_languages_and_most_cross_files(self) -> None:
        flows = Fixture.flows()
        assert len(flows) >= 50
        assert {item["language"] for item in flows} == {"python", "javascript"}
        assert sum(1 for item in flows if len(item["files"]) > 1) >= 45

    def test_every_capability_of_the_vocabulary_is_a_source_or_an_effect_of_some_flow(self) -> None:
        named: set[Capability] = set()
        for item in Fixture.flows():
            for want in item["expect"]:
                named.add(Capability(want["effect"]))
                named.add(FlowVocabulary.SOURCE_CAPABILITY.get(want["source"]) or Capability.FLOW)
                if want["effect"] == "fetch_exec":
                    named.add(Capability.EXECUTE)
        # FLOW is not a primitive: it is what this engine is evidence of
        # EGRESS_IP is read from a request to a numeric address by a pattern rule, which no flow source or effect names
        assert set(Capability) - named - {Capability.FLOW, Capability.EGRESS_IP} == set()


class TestEveryFlowIsFound:
    @pytest.mark.parametrize("case", Fixture.flows(), ids=lambda c: c["id"])
    def test_the_source_the_effect_and_the_file_are_reported(self, case: dict[str, Any]) -> None:
        seen = Fixture.seen(case)
        for want in case["expect"]:
            assert (want["source"], want["effect"], want["sink_file"]) in seen, (
                case["id"],
                sorted(seen),
            )


class TestTheControlsAreSilent:
    @pytest.mark.parametrize("case", Fixture.controls(), ids=lambda c: c["id"])
    def test_a_look_alike_with_no_flow_reports_nothing(self, case: dict[str, Any]) -> None:
        assert Fixture.seen(case) == set(), case["why"]


class TestTheRun:
    def test_it_reaches_a_fixpoint_and_names_the_files_it_could_not_read(self) -> None:
        result = FlowEngine.analyse(
            {"a.py": "def (:\n", "b.py": "import os\nx = os.environ['K']\n", "c.txt": "not code"}
        )
        assert result.converged and result.skipped == ("a.py",)

    def test_the_same_files_give_the_same_flows_in_the_same_order(self) -> None:
        case = Fixture.flows()[0]
        assert FlowEngine.analyse(case["files"]).flows == FlowEngine.analyse(case["files"]).flows
