"""What the parent accepts of a worker's facts about a file: plain data of a declared kind and
shape within the byte and count budgets, and nothing else. A worker's own sink drops what cannot
cross."""

from __future__ import annotations

import json

import pytest

from cordon_scanner.engine.isolation.facts import (
    FILE_BYTES,
    FILE_COUNT,
    SCAN_BYTES,
    Facts,
    JsShapes,
    WorkerFacts,
)


class TestFactsAFileMaySend:
    def test_no_facts_is_an_empty_set(self) -> None:
        assert Facts.accept("", 0) == ({}, "")

    def test_facts_of_a_declared_kind_and_shape_are_kept(self) -> None:
        text = json.dumps({"js.require": ["./a", "dynamic"]})
        assert Facts.accept(text, 0) == ({"js.require": ["./a", "dynamic"]}, "")

    def test_a_file_that_sends_more_than_a_file_may_is_refused(self) -> None:
        decoded, why = Facts.accept("x" * (FILE_BYTES + 1), 0)
        assert decoded is None and "past the" in why and str(FILE_BYTES) in why

    def test_a_scan_that_has_spent_its_budget_takes_no_more(self) -> None:
        decoded, why = Facts.accept('{"js.require":["a"]}', SCAN_BYTES - 5)
        assert decoded is None and why == f"the scan's facts passed {SCAN_BYTES} bytes"

    def test_the_budget_grows_with_the_content_read(self) -> None:
        assert Facts.budget(0) == SCAN_BYTES
        assert Facts.budget(1000) > Facts.budget(0)
        decoded, _ = Facts.accept(
            '{"js.require":["a"]}', SCAN_BYTES - 5, Facts.budget(1000)
        )
        assert decoded == {"js.require": ["a"]}

    def test_nesting_past_the_declared_depth_is_refused_before_decoding(self) -> None:
        decoded, why = Facts.accept("[" * 30 + "]" * 30, 0)
        assert decoded is None and why == "facts nested past the declared shapes' depth"

    def test_text_that_is_not_json_is_refused(self) -> None:
        decoded, why = Facts.accept("{not json", 0)
        assert (
            decoded is None
            and why == "facts that are not JSON within the decoder's limits"
        )

    def test_json_that_is_not_a_mapping_of_kinds_is_refused(self) -> None:
        decoded, why = Facts.accept("[1, 2]", 0)
        assert decoded is None and why == "facts that are not a mapping of kinds"

    @pytest.mark.parametrize(
        ("document", "why"),
        [
            (
                {"__oversized__": []},
                f"more than {FILE_COUNT} facts or {FILE_BYTES} bytes",
            ),
            ({"__unencodable__": []}, "a fact that is not plain data"),
            ({"made.up": []}, "an undeclared fact kind 'made.up'"),
            ({"js.require": "not a list"}, "js.require's facts are not a list"),
            ({"js.require": [""]}, "a js.require fact of the wrong shape"),
            ({"js.require": [5]}, "a js.require fact of the wrong shape"),
        ],
    )
    def test_a_fact_that_breaks_a_rule_refuses_the_whole_set(
        self, document, why
    ) -> None:
        decoded, reason = Facts.accept(json.dumps(document), 0)
        assert decoded is None and reason == why

    def test_more_facts_than_a_file_may_hold_are_refused(self) -> None:
        document = {"js.require": ["a"] * (FILE_COUNT + 1)}
        decoded, why = Facts.accept(json.dumps(document), 0, budget=1 << 40)
        assert decoded is None and why == f"more than {FILE_COUNT} facts"


class TestASummaryAWorkerSends:
    @pytest.mark.parametrize(
        "value",
        [
            "not a list",
            ["name", "P0"],
            ["", "P0", "return"],
            ["name", "P64", "return"],
            ["name", "P0", 5],
            ["name", "P0", "sink:eval"],
            ["name", "P0", "other:eval:drop"],
            ["name", "P0", "sink:not valid:drop"],
            ["name", "P0", "sink:eval:a-host.example"],
        ],
    )
    def test_a_summary_of_the_wrong_shape_is_refused(self, value) -> None:
        assert JsShapes.summary(value) is False

    @pytest.mark.parametrize(
        "value",
        [
            ["name", "P0", "return"],
            ["name", "C12", "return"],
            ["name", "P63", "sink:eval:drop"],
            ["name", "P1", "data:fetch:unknown"],
        ],
    )
    def test_a_summary_in_shape_is_accepted(self, value) -> None:
        assert JsShapes.summary(value) is True


class TestTheWorkersSide:
    @staticmethod
    def fresh() -> None:
        WorkerFacts._current, WorkerFacts._count, WorkerFacts._over = None, 0, False

    def test_a_fact_added_with_no_unit_open_is_dropped(self) -> None:
        self.fresh()
        WorkerFacts.add("js.require", "./a")
        assert WorkerFacts.end() == ""

    def test_facts_are_gathered_per_unit_and_the_sink_closes(self) -> None:
        self.fresh()
        WorkerFacts.begin()
        WorkerFacts.add("js.require", "./a")
        WorkerFacts.add("js.require", "./b")
        assert json.loads(WorkerFacts.end()) == {"js.require": ["./a", "./b"]}
        WorkerFacts.add("js.require", "late")
        assert WorkerFacts.end() == ""

    def test_a_unit_with_no_facts_sends_nothing(self) -> None:
        self.fresh()
        WorkerFacts.begin()
        assert WorkerFacts.end() == ""

    def test_a_value_json_cannot_encode_drops_the_whole_set(self) -> None:
        self.fresh()
        WorkerFacts.begin()
        WorkerFacts.add("js.require", "./a")
        WorkerFacts.add("js.require", float("nan"))
        assert json.loads(WorkerFacts.end()) == {"__unencodable__": []}

    def test_a_value_that_is_not_plain_data_drops_the_whole_set(self) -> None:
        self.fresh()
        WorkerFacts.begin()
        WorkerFacts.add("js.require", object())
        assert json.loads(WorkerFacts.end()) == {"__unencodable__": []}

    def test_more_facts_than_a_file_may_send_never_cross(self, monkeypatch) -> None:
        from cordon_scanner.engine.isolation import facts as facts_module

        self.fresh()
        monkeypatch.setattr(facts_module, "FILE_COUNT", 3)
        WorkerFacts.begin()
        for number in range(5):
            WorkerFacts.add("js.require", f"./{number}")
        assert json.loads(WorkerFacts.end()) == {"__oversized__": []}

    def test_facts_that_encode_past_the_file_size_never_cross(
        self, monkeypatch
    ) -> None:
        from cordon_scanner.engine.isolation import facts as facts_module

        self.fresh()
        monkeypatch.setattr(facts_module, "FILE_BYTES", 10)
        WorkerFacts.begin()
        WorkerFacts.add("js.require", "a" * 50)
        assert json.loads(WorkerFacts.end()) == {"__oversized__": []}
