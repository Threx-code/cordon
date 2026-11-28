"""A manifest's campaign facets are read in the worker and a failure of one parser costs only that
manifest's facets; the parent reads a file's capability labels only when the worker labelled it.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import ClassVar

import pytest

from cordon_scanner.engine.isolation.analysis_facts import CampaignFacts, ParentAnalysis
from cordon_scanner.engine.isolation.facts import WorkerFacts
from cordon_scanner.intel.registry import CampaignFingerprint


class Worker:
    @staticmethod
    def collect(unit, ctx) -> dict:
        WorkerFacts.begin()
        CampaignFacts.produce(unit, ctx)
        text = WorkerFacts.end()
        return json.loads(text) if text else {}

    @staticmethod
    def unit(path: str = "package.json", *, truncated: bool = False):
        return SimpleNamespace(path=path, content=SimpleNamespace(truncated=truncated))

    @staticmethod
    def context(reuse_keys: bool = True):
        return SimpleNamespace(config=SimpleNamespace(reuse_keys=reuse_keys))


class TestCampaignFacets:
    def test_nothing_is_read_when_reuse_keys_are_off(self, monkeypatch) -> None:
        monkeypatch.setattr(
            CampaignFingerprint, "root_manifest", staticmethod(lambda p: "npm")
        )
        assert Worker.collect(Worker.unit(), Worker.context(False)) == {}

    def test_nothing_is_read_from_a_truncated_file(self, monkeypatch) -> None:
        monkeypatch.setattr(
            CampaignFingerprint, "root_manifest", staticmethod(lambda p: "npm")
        )
        assert Worker.collect(Worker.unit(truncated=True), Worker.context()) == {}

    def test_a_file_that_is_no_root_manifest_gives_no_facets(self, monkeypatch) -> None:
        monkeypatch.setattr(
            CampaignFingerprint, "root_manifest", staticmethod(lambda p: None)
        )
        assert Worker.collect(Worker.unit("src/app.py"), Worker.context()) == {}

    def test_a_parser_that_fails_costs_this_manifests_facets_and_not_the_scan(
        self, monkeypatch
    ) -> None:
        def broken(ecosystem, content):
            raise ValueError("cannot parse")

        monkeypatch.setattr(
            CampaignFingerprint, "root_manifest", staticmethod(lambda p: "npm")
        )
        monkeypatch.setattr(CampaignFingerprint, "content_facets", staticmethod(broken))
        assert Worker.collect(Worker.unit(), Worker.context()) == {}

    def test_each_facet_that_was_read_is_sent_under_its_name(self, monkeypatch) -> None:
        monkeypatch.setattr(
            CampaignFingerprint, "root_manifest", staticmethod(lambda p: "npm")
        )
        monkeypatch.setattr(
            CampaignFingerprint,
            "content_facets",
            staticmethod(
                lambda eco, content: {"manifest": "m" * 16, "deps": "", "other": "x"}
            ),
        )
        assert Worker.collect(Worker.unit(), Worker.context()) == {
            "campaign.facet": [["manifest", "m" * 16]]
        }


class TestTheLabelsOfAFile:
    FACTS: ClassVar[dict] = {
        "a.js": {"cap.label": ["net", "fs"]},
        "b.js": {"cap.error": ["x"], "cap.label": ["net"]},
        "c.js": {"js.require": ["./a"]},
    }

    def test_the_labels_a_worker_sent_are_read_as_a_set(self) -> None:
        assert ParentAnalysis.labels(self.FACTS, "a.js") == {"net", "fs"}

    def test_a_file_whose_labelling_raised_has_no_labels_at_all(self) -> None:
        assert ParentAnalysis.labels(self.FACTS, "b.js") is None

    def test_a_file_the_worker_did_not_label_has_an_empty_set(self) -> None:
        assert ParentAnalysis.labels(self.FACTS, "c.js") == set()
        assert ParentAnalysis.labels(self.FACTS, "absent.js") == set()
        assert ParentAnalysis.of(self.FACTS, "absent.js") == {}
        assert ParentAnalysis.of(self.FACTS, "c.js") == {"js.require": ["./a"]}


class TestWithoutTheSetting:
    @pytest.mark.parametrize("reuse", [None, False])
    def test_a_context_without_the_setting_reads_nothing(self, monkeypatch, reuse) -> None:
        monkeypatch.setattr(
            CampaignFingerprint, "root_manifest", staticmethod(lambda p: "npm")
        )
        ctx = SimpleNamespace(
            config=SimpleNamespace() if reuse is None else SimpleNamespace(reuse_keys=reuse)
        )
        assert Worker.collect(Worker.unit(), ctx) == {}
