"""The context worker's two sides at their edges: a worker with no scan state or whose file changed, a context step that tries to
set what no worker may, and every shape of answer the parent refuses (not JSON, sections or lists of the wrong shape, records,
listed vulnerabilities, findings and archive graphs of the wrong shape), and a worker that answers something else or nothing."""

from __future__ import annotations

import json
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.engine.isolation import supervisor as supervisor_module
from cordon_scanner.engine.isolation.context import (
    ContextFacts,
    ContextRun,
    ContextStage,
    ContextWork,
    Refused,
)
from cordon_scanner.engine.parallel import ParallelScanner
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.limits import DEFAULT_LIMITS


@dataclass
class Faked:
    repository: Any = None
    zzz: int = 0


class TestTheWorkersSide:
    def test_a_context_with_no_repository_gets_no_hooks_added(self) -> None:
        ctx = types.SimpleNamespace(repository=None)
        assert ContextWork.with_hooks(None, ctx, [], 0, []) is ctx  # type: ignore[arg-type]

    def test_a_step_that_sets_a_field_no_worker_may_send_is_refused(self) -> None:
        with pytest.raises(TypeError, match=r"a context step set zzz"):
            ContextWork.encode_context(Faked(zzz=0), Faked(zzz=1))  # type: ignore[arg-type]

    def test_a_worker_with_no_scan_state_refuses(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(ParallelScanner, "_worker", None)
        with pytest.raises(RuntimeError, match=r"the context worker has no scan state"):
            ContextRun("tree", [], "/root", "where")

    def test_a_file_that_is_not_what_the_parent_read_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        engine = types.SimpleNamespace(
            config=types.SimpleNamespace(limits=DEFAULT_LIMITS),
            stages=types.SimpleNamespace(),
            archive_stages=types.SimpleNamespace(),
        )
        state = types.SimpleNamespace(engine=engine, context=None)
        monkeypatch.setattr(ParallelScanner, "_worker", state)
        items = [("missing.txt", "0" * 64, None, "text", "", False)]
        with pytest.raises(ValueError, match=r"could not be read again as the parent read it"):
            ContextRun("tree", items, str(tmp_path), "where")


class TestWhatTheParentRefuses:
    def test_a_document_that_is_not_json_is_refused(self) -> None:
        with pytest.raises(Refused, match=r"not JSON within the decoder's limits"):
            ContextFacts._decoded("{nope")

    def test_a_section_that_is_not_a_list_is_refused_by_name(self) -> None:
        doc: dict[str, Any] = {name: [] for name in ContextFacts.SECTIONS}
        doc["findings"] = "not a list"
        with pytest.raises(Refused, match=r"findings is not a list within"):
            ContextFacts._decoded(json.dumps(doc))

    def test_dependency_records_that_are_not_a_list_are_refused(self) -> None:
        with pytest.raises(Refused, match=r"dependency records of the wrong shape"):
            ContextFacts._records("junk")

    def test_a_listed_vulnerability_of_the_wrong_shape_is_refused(self) -> None:
        with pytest.raises(Refused, match=r"a listed vulnerability of the wrong shape"):
            ContextFacts._listed([["too", "short"]], set())

    def test_findings_that_are_not_a_list_are_refused(self) -> None:
        with pytest.raises(Refused, match=r"findings of the wrong shape"):
            ContextFacts._found("junk", set())

    def test_an_archive_graph_with_other_sections_is_refused(self) -> None:
        with pytest.raises(Refused, match=r"an archive graph of the wrong shape"):
            ContextFacts._graph({"unknown": 1}, set())

    def test_a_dependency_record_that_cannot_be_read_is_the_reason_given(self) -> None:
        before = types.SimpleNamespace()
        fields, why = ContextFacts._context(
            {"dependencies": [1]},
            set(),
            before,
            frozenset(),  # type: ignore[arg-type]
        )
        assert fields is None and "wrong shape" in why


class TestTheWorkersAnswer:
    @staticmethod
    def stage(monkeypatch: pytest.MonkeyPatch, outcome: Any) -> tuple[Any, Any]:
        class Stand:
            def __init__(self, *args: Any, **keywords: Any) -> None:
                self.template = None

            def run_or_lose(self, units: Any) -> Any:
                list(units)
                return outcome

        monkeypatch.setattr(supervisor_module, "Supervisor", Stand)
        engine = types.SimpleNamespace(
            config=Config.default(), cache=types.SimpleNamespace(enabled=False)
        )
        ctx = types.SimpleNamespace(deadline=None, repository=None, facts=dict)
        return ContextStage(engine), ctx  # type: ignore[arg-type]

    def test_an_answer_that_is_not_a_document_is_said_so(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        outcome = types.SimpleNamespace(results={0: 5}, failed={}, unstarted=[])
        stage, ctx = self.stage(monkeypatch, outcome)
        accepted, why = stage._answer("tree", [], ctx, tmp_path, False, "", False, None)
        assert (
            accepted is None and why == "its worker answered with something that is not a document"
        )

    def test_a_worker_that_gave_no_answer_is_said_so(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        outcome = types.SimpleNamespace(results={}, failed={}, unstarted=[])
        stage, ctx = self.stage(monkeypatch, outcome)
        accepted, why = stage._answer("tree", [], ctx, tmp_path, False, "", False, None)
        assert accepted is None and why == "its worker gave no answer"


class TestADocumentWhoseManifestsAreRefused:
    def test_the_reason_the_stores_check_gives_is_the_reason_returned(self) -> None:
        doc: dict[str, Any] = {name: [] for name in ContextFacts.SECTIONS}
        doc.update(
            {
                "context": {},
                "complete": True,
                "raised": {},
                "archive_dependencies": None,
                "inventory_hooks": None,
                "js_references": [],
                "manifests": ["not a manifest entry"],
            }
        )
        accepted, why = ContextFacts.accept(json.dumps(doc), [], types.SimpleNamespace())  # type: ignore[arg-type]
        assert accepted is None and why == "a manifest entry of the wrong shape"
