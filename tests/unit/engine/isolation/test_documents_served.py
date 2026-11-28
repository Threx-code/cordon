"""What the parent accepts of the context worker's documents, and what it does when one is missing:
a section of the wrong shape is refused whole, a miss is a recorded gap and never a parse.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import ClassVar

import pytest

from cordon_scanner.ecosystems.base import Manifest
from cordon_scanner.engine.isolation.documents import Documents
from cordon_scanner.engine.isolation.records import Codec
from cordon_scanner.foundation.formats.served_json import DocumentUnavailable


class Scan:
    """A store for one test, never shared with another."""

    @pytest.fixture(autouse=True)
    def fresh(self):
        Documents.end()
        yield
        Documents.end()

    @staticmethod
    def entry(**changes) -> list:
        record = Codec.encode(Manifest(path="package.json", ecosystem="npm", name="a"))
        base = ["npm", "package.json", "alone", record, None]
        for index, value in changes.items():
            base[int(index[1:])] = value
        return base


class TestTheManifestsAWorkerSends(Scan):
    KNOWN: ClassVar[set[str]] = {"package.json", "lib/a.js"}

    def accept(self, manifests, references=None, documents=None) -> str:
        return Documents.accept(
            manifests,
            [] if documents is None else documents,
            references or {},
            self.KNOWN,
        )

    def test_a_manifest_the_worker_decoded_is_held_and_served(self) -> None:
        assert self.accept([self.entry()]) == ""
        held = Documents.manifest(
            SimpleNamespace(id="npm"), SimpleNamespace(path="package.json"), None
        )
        assert held.name == "a"

    @pytest.mark.parametrize(
        "manifests",
        [
            "not a list",
            [None],
            [["npm", "package.json", "alone", None]],
            [["npm", "unknown.json", "alone", None, None]],
            [["npm", "package.json", "somewhere", None, None]],
            [["npm", "package.json", "alone", None, 5]],
            [["npm", "package.json", "alone", None, "x" * 129]],
            [[7, "package.json", "alone", None, None]],
        ],
    )
    def test_an_entry_of_the_wrong_shape_refuses_the_section(self, manifests) -> None:
        assert self.accept(manifests) == "a manifest entry of the wrong shape"

    def test_a_record_that_is_not_the_declared_one_is_refused(self) -> None:
        why = self.accept([self.entry(e3={"path": "package.json"})])
        assert why == "a manifest record of the wrong shape"

    def test_a_manifest_that_did_not_parse_is_held_as_the_error_it_raised(self) -> None:
        assert self.accept([self.entry(e3=None, e4="JSONDecodeError")]) == ""
        with pytest.raises(DocumentUnavailable, match="JSONDecodeError"):
            Documents.manifest(
                SimpleNamespace(id="npm"), SimpleNamespace(path="package.json"), None
            )

    def test_a_failure_with_no_name_is_held_as_a_plain_exception(self) -> None:
        assert self.accept([self.entry(e3=None, e4=None)]) == ""
        with pytest.raises(DocumentUnavailable, match="Exception"):
            Documents.manifest(
                SimpleNamespace(id="npm"), SimpleNamespace(path="package.json"), None
            )

    def test_a_refused_section_leaves_the_store_as_it_was(self) -> None:
        assert self.accept([self.entry()]) == ""
        assert self.accept([self.entry(), ["bad"]]) != ""
        assert (
            Documents.manifest(
                SimpleNamespace(id="npm"), SimpleNamespace(path="package.json"), None
            ).name
            == "a"
        )


class TestTheReferencesAWorkerSends(Scan):
    KNOWN: ClassVar[set[str]] = {"lib/a.js", "lib/b.js"}

    def accept(self, references) -> str:
        return Documents.accept([], [], references, self.KNOWN)

    @pytest.mark.parametrize(
        "references", [[], "x", {"lib/a.js": "b"}, {"elsewhere.js": []}]
    )
    def test_references_of_the_wrong_shape_are_refused(self, references) -> None:
        assert self.accept(references) == "JavaScript references of the wrong shape"

    def test_a_reference_that_is_not_a_short_string_is_refused(self) -> None:
        assert (
            self.accept({"lib/a.js": [3]})
            == "a JavaScript reference of the wrong shape"
        )
        assert (
            self.accept({"lib/a.js": ["x" * 4097]})
            == "a JavaScript reference of the wrong shape"
        )

    def test_references_in_shape_are_held_and_join_into_a_closure(self) -> None:
        assert self.accept({"lib/a.js": ["lib/b"], "lib/b.js": []}) == ""
        Documents.activate([])
        units = [
            SimpleNamespace(path="lib/a.js", content=SimpleNamespace(is_binary=False)),
            SimpleNamespace(path="lib/b.js", content=SimpleNamespace(is_binary=False)),
        ]
        found = Documents.js_closure(units, {"lib/a.js"}, lambda *_: {"never used"})
        assert found == {"lib/b.js"}


class TestWhatTheStoreSays:
    def test_outside_a_scan_the_closure_is_the_callers_own(self) -> None:
        Documents.end()
        assert Documents.active() is False
        assert Documents.js_closure(
            [], {"a.js"}, lambda units, seeds: {"made here"}
        ) == {"made here"}

    def test_a_script_the_worker_sent_no_references_for_is_a_recorded_gap(self) -> None:
        Documents.end()
        Documents.activate([])
        unit = SimpleNamespace(
            path="lib/a.js", content=SimpleNamespace(is_binary=False)
        )
        binary = SimpleNamespace(
            path="lib/b.js", content=SimpleNamespace(is_binary=True)
        )
        other = SimpleNamespace(
            path="lib/c.py", content=SimpleNamespace(is_binary=False)
        )
        assert (
            Documents.js_closure([unit, binary, other], {"lib/a.js"}, lambda *_: set())
            == set()
        )
        assert Documents._scan().missing == {"lib/a.js": "JavaScript references"}
        Documents.end()

    def test_a_manifest_the_worker_never_sent_is_a_miss_not_a_parse(self) -> None:
        Documents.end()
        Documents.activate([])
        with pytest.raises(DocumentUnavailable, match="no npm manifest"):
            Documents.manifest(
                SimpleNamespace(id="npm"), SimpleNamespace(path="p.json"), None
            )
        assert Documents._scan().missing == {"p.json": "npm manifest"}
        Documents.end()

    def test_a_manifest_read_in_another_view_of_the_tree_is_a_miss(self) -> None:
        Documents.end()
        Documents.activate([])
        content = SimpleNamespace(sha256="abc")
        ecosystem = SimpleNamespace(id="npm", parse_in_tree=lambda *_: None)
        with pytest.raises(DocumentUnavailable, match="manifest, in another view"):
            Documents.manifest(
                ecosystem, SimpleNamespace(path="p.json"), {"p.json": content}
            )
        assert Documents._scan().missing == {"p.json": "npm manifest, in another view"}
        Documents.end()

    def test_the_store_serves_nothing_after_the_scan_ends(self) -> None:
        Documents.activate([])
        assert Documents.active() is True
        Documents.end()
        assert Documents.active() is False


class TestTheDocumentsAWorkerSends(Scan):
    def test_a_documents_section_of_the_wrong_shape_refuses_the_answer(self) -> None:
        why = Documents.accept(
            [], [["short", "package.json", None, "x"]], {}, {"package.json"}
        )
        assert why == "a document entry of the wrong shape"


class TestReportingWhatWasMissing(Scan):
    class Acc:
        def __init__(self) -> None:
            self.found: list = []

        def incomplete(self, finding) -> None:
            self.found.append(finding)

    def test_each_missing_file_is_a_gap_and_the_list_is_cleared(self) -> None:
        Documents.activate([])
        for path in ("b.json", "a.json"):
            with pytest.raises(DocumentUnavailable):
                Documents.manifest(
                    SimpleNamespace(id="npm"), SimpleNamespace(path=path), None
                )
        acc = self.Acc()
        Documents.report_missing(acc)
        assert [f.location.path for f in acc.found] == ["a.json", "b.json"]
        assert {f.rule_id for f in acc.found} == {
            "OPERATIONAL.WORKER.DOCUMENT_UNAVAILABLE"
        }
        again = self.Acc()
        Documents.report_missing(again)
        assert again.found == []

    def test_a_scan_whose_context_worker_failed_reports_nothing_per_file(self) -> None:
        Documents.activate([], failed=True)
        with pytest.raises(DocumentUnavailable):
            Documents.manifest(
                SimpleNamespace(id="npm"), SimpleNamespace(path="a.json"), None
            )
        acc = self.Acc()
        Documents.report_missing(acc)
        assert acc.found == []
