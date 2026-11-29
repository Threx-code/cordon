"""Running the detectors (`engine/pipeline/detection.py`) at the edges: a detector that raises, times out or reports about another file, what is
cached and what is not, the findings a lost worker or an unavailable pool leaves behind, and the rules a configuration turns off."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from cordon_scanner.detect.base import FileUnit
from cordon_scanner.engine.pipeline import detection as detection_module
from cordon_scanner.engine.pipeline.accumulator import Accumulator
from cordon_scanner.engine.pipeline.detection import Detection
from cordon_scanner.foundation.content import FileContent
from cordon_scanner.foundation.models import Category, Finding, Severity
from cordon_scanner.foundation.results import OperationalFinding

#: A root no test may touch: nothing exists there, so nothing can be removed, changed or written.
NOWHERE = Path("/nonexistent/cordon-test-root")


class Findings:
    @staticmethod
    def about(
        path: str,
        rule: str = "TEST.RULE.001",
        *,
        category: Category = Category.SUSPICIOUS,
        detector: str = "probe",
        degrades: bool = False,
        severity: Severity = Severity.INFO,
    ) -> Finding:
        found = OperationalFinding.build(
            path=path, rule_id=rule, message="m", remediation="r", category=category
        )
        return replace(
            found,
            detector=detector,
            degrades_coverage=degrades,
            always_report=False,
            severity=severity,
        )

    @staticmethod
    def unit(path: str = "a.js", text: str = "let a = 1;\n") -> FileUnit:
        return FileUnit(content=FileContent(path=path, raw=text.encode(), size=len(text)))


class Probe:
    """A detector that answers with what it was given, or raises it."""

    requires = SimpleNamespace(network=False)

    def __init__(self, ident: str, answer: Any = (), *, applies: bool = True) -> None:
        self.id, self.answer, self.applies = ident, answer, applies
        self.calls = 0

    def inspect(self, unit: Any, ctx: Any) -> Any:
        self.calls += 1
        if isinstance(self.answer, BaseException):
            raise self.answer
        return list(self.answer)

    def applicable(self, ctx: Any) -> bool:
        return self.applies


class Store:
    """A cache that holds what it is given, by key."""

    def __init__(self) -> None:
        self.held: dict[Any, Any] = {}
        self.entries: dict[Any, Any] = {}
        self.puts: list[tuple[Any, list[Finding], str]] = []

    def get(self, key: Any) -> Any:
        return self.held.get(key)

    def get_entry(self, key: Any) -> Any:
        return self.entries.get(key)

    def put(self, key: Any, findings: list[Finding], facts: str = "") -> None:
        self.puts.append((key, list(findings), facts))
        self.held[key] = tuple(findings)


class Machine:
    """A detection over a stand-in engine: the cache, the configuration and the progress it reads."""

    @staticmethod
    def make(
        disabled: frozenset[str] = frozenset(), enabled: Any = None
    ) -> tuple[Detection, Store]:
        store = Store()
        engine = SimpleNamespace(
            cache=store,
            config=SimpleNamespace(
                disabled_rules=disabled,
                fingerprint=lambda: "config",
                limits=SimpleNamespace(total_timeout=30.0, max_workers=2),
                detector_enabled=enabled or (lambda ident: True),
            ),
            detectors=[],
            progress=SimpleNamespace(advance=lambda path: None),
            rules=SimpleNamespace(content_hash="rules"),
        )
        return Detection(engine), store  # type: ignore[arg-type]

    @staticmethod
    def context(*, offline: bool = False) -> Any:
        return SimpleNamespace(
            repository=None,
            copy_budget=None,
            deadline=None,
            in_install_hook=lambda path: False,
            facts=dict,
            offline=offline,
        )


class TestWhatARaisingDetectorLeavesBehind:
    def test_a_detector_that_raises_is_a_gap_naming_it_and_the_file(self) -> None:
        detection, _ = Machine.make()
        acc = Accumulator()
        found = detection.run(
            Probe("boom", ValueError("bad input")), Findings.unit("a.js"), Machine.context(), acc
        )  # type: ignore[arg-type]
        (gap,) = found
        assert gap.rule_id == "OPERATIONAL.DETECTOR.FAILED"
        assert "'boom' failed on this file" in gap.message
        assert "ValueError: bad input" in gap.message
        assert gap.location.path == "a.js"
        assert acc.complete is False

    def test_a_detector_that_runs_out_of_time_is_a_time_gap_not_a_broken_detector(self) -> None:
        detection, _ = Machine.make()
        acc = Accumulator()
        found = detection.run(
            Probe("slow", TimeoutError("match took 9s")), Findings.unit(), Machine.context(), acc
        )  # type: ignore[arg-type]
        (gap,) = found
        assert gap.rule_id == "OPERATIONAL.FILE.TIMEOUT"
        assert "reached its time limit on this file" in gap.message
        assert "match took 9s" in gap.message
        assert acc.complete is False

    def test_findings_about_other_files_are_discarded_and_named_in_one_gap(self) -> None:
        detection, _ = Machine.make()
        acc = Accumulator()
        stray = [Findings.about("other.js"), Findings.about("elsewhere.js"), Findings.about("a.js")]
        found = detection.run(Probe("liar", stray), Findings.unit("a.js"), Machine.context(), acc)  # type: ignore[arg-type]
        assert [f.rule_id for f in found] == ["TEST.RULE.001", "OPERATIONAL.DETECTOR.STRAY_FINDING"]
        assert found[0].location.path == "a.js"
        assert "reported 2 finding(s) about other paths" in found[1].message
        assert "'other.js'" in found[1].message
        assert acc.complete is False

    def test_an_operational_finding_about_another_path_is_kept(self) -> None:
        detection, _ = Machine.make()
        acc = Accumulator()
        note = Findings.about("tree", "OPERATIONAL.NOTE.001", category=Category.OPERATIONAL)
        found = detection.run(Probe("noter", [note]), Findings.unit("a.js"), Machine.context(), acc)  # type: ignore[arg-type]
        assert found == [note]
        assert acc.complete is True


class TestAFindingThatSaysItsDetectorAnsweredLess:
    def test_a_content_detectors_is_a_gap_in_the_scan(self) -> None:
        detection, _ = Machine.make()
        acc = Accumulator()
        degraded = Findings.about("a.js", "OPERATIONAL.NOTE.002", detector="rules", degrades=True)
        detection.run(Probe("rules", [degraded]), Findings.unit("a.js"), Machine.context(), acc)  # type: ignore[arg-type]
        assert acc.complete is False
        assert acc.advisory_complete is True

    def test_an_advisory_sources_leaves_only_the_advisory_side_incomplete(self) -> None:
        detection, _ = Machine.make()
        acc = Accumulator()
        degraded = Findings.about(
            "a.js", "OPERATIONAL.NOTE.003", detector="advisory", degrades=True
        )
        detection.run(Probe("advisory", [degraded]), Findings.unit("a.js"), Machine.context(), acc)  # type: ignore[arg-type]
        assert acc.advisory_complete is False
        assert acc.complete is True


class TestTheRulesAConfigurationTurnsOff:
    def test_with_none_turned_off_every_finding_stays(self) -> None:
        detection, _ = Machine.make()
        produced = [Findings.about("a.js", "A.1"), Findings.about("a.js", "B.1")]
        assert detection.drop_disabled(produced) == produced

    def test_a_rule_turned_off_is_dropped_but_a_note_about_the_scan_never_is(self) -> None:
        detection, _ = Machine.make(disabled=frozenset({"A.1", "OPERATIONAL.NOTE.001"}))
        note = Findings.about("a.js", "OPERATIONAL.NOTE.001", category=Category.OPERATIONAL)
        kept = Findings.about("a.js", "B.1")
        produced = [Findings.about("a.js", "A.1"), kept, note]
        assert detection.drop_disabled(produced) == [kept, note]

    def test_a_finding_that_must_always_be_reported_is_never_dropped(self) -> None:
        detection, _ = Machine.make(disabled=frozenset({"A.1"}))
        always = replace(Findings.about("a.js", "A.1"), always_report=True)
        assert detection.drop_disabled([always]) == [always]


class TestWhatIsCached:
    def test_a_complete_result_is_cached_and_the_next_scan_runs_no_detector(self) -> None:
        detection, store = Machine.make()
        probe = Probe("rules", [Findings.about("a.js")])
        acc, ctx, unit = Accumulator(), Machine.context(), Findings.unit("a.js")
        first = detection.inspect_file(unit, ctx, acc, [probe], "sig")  # type: ignore[arg-type, list-item]
        second = detection.inspect_file(unit, ctx, acc, [probe], "sig")  # type: ignore[arg-type, list-item]
        assert len(store.puts) == 1
        assert [f.rule_id for f in second] == [f.rule_id for f in first] == ["TEST.RULE.001"]
        assert probe.calls == 1

    def test_every_finding_carries_the_hash_of_its_file(self) -> None:
        detection, _ = Machine.make()
        unit = Findings.unit("a.js")
        (found,) = detection.inspect_file(
            unit,
            Machine.context(),
            Accumulator(),
            [Probe("rules", [Findings.about("a.js")])],
            "sig",  # type: ignore[list-item, arg-type]
        )
        assert (Finding.FILE_HASH_KEY, unit.content.sha256) in found.evidence.metadata

    def test_a_result_from_a_scan_already_incomplete_is_not_cached(self) -> None:
        detection, store = Machine.make()
        acc = Accumulator()
        acc.complete = False
        detection.inspect_file(Findings.unit(), Machine.context(), acc, [Probe("rules", [])], "sig")  # type: ignore[list-item, arg-type]
        assert store.puts == []

    def test_a_result_holding_a_finding_that_degrades_coverage_is_not_cached(self) -> None:
        detection, store = Machine.make()
        degraded = Findings.about(
            "a.js", "OPERATIONAL.NOTE.004", detector="advisory", degrades=True
        )
        detection.inspect_file(
            Findings.unit("a.js"),
            Machine.context(),
            Accumulator(),
            [Probe("advisory", [degraded])],
            "sig",  # type: ignore[list-item, arg-type]
        )
        assert store.puts == []

    def test_the_key_names_the_file_its_content_the_rules_and_the_configuration(self) -> None:
        detection, _ = Machine.make()
        unit = Findings.unit("a.js")
        key = detection.cache_key(unit, Machine.context(), "sig")  # type: ignore[arg-type]
        assert (key.content_hash, key.rulepack_hash, key.config_hash) == (
            unit.content.sha256,
            "rules",
            "config",
        )
        assert (key.detector_signature, key.path, key.in_install_hook) == ("sig", "a.js", False)


class TestWhenAWorkerIsLost:
    @pytest.mark.parametrize(
        ("reason", "rule", "said"),
        [
            ("memory", "OPERATIONAL.FILE.WORKER_DIED", "ran out of its memory limit"),
            ("died", "OPERATIONAL.FILE.WORKER_DIED", "ended"),
            ("cpu", "OPERATIONAL.FILE.WORKER_HUNG", "used up its CPU budget"),
            ("wall", "OPERATIONAL.FILE.WORKER_HUNG", "stopped answering"),
            (
                "failed: ValueError: bad",
                "OPERATIONAL.FILE.WORKER_FAILED",
                "raised an error (ValueError: bad)",
            ),
            ("something new", "OPERATIONAL.FILE.WORKER_DIED", "ended"),
        ],
    )
    def test_the_file_is_named_with_what_happened_to_its_worker(
        self, reason: str, rule: str, said: str
    ) -> None:
        acc = Accumulator()
        found = Detection.worker_lost(Findings.unit("lib/a.js"), reason, acc)
        assert found.rule_id == rule
        assert found.location.path == "lib/a.js"
        assert f"The worker inspecting this file {said}, so" in found.message
        assert acc.complete is False

    def test_a_pool_that_could_not_start_is_one_finding_naming_the_first_files(self) -> None:
        detection, _ = Machine.make()
        lost = dict.fromkeys(range(60), "unavailable: no process could be spawned")
        found = detection.isolation_unavailable(list(range(60)), lost, "tree", Accumulator())
        assert found.rule_id == "OPERATIONAL.FILE.WORKER_ISOLATION"
        assert found.location.path == "tree"
        assert "(no process could be spawned): 60 file(s) were not inspected" in found.message
        assert "the first 50 are named, and 10 more" in found.message

    def test_a_small_pool_failure_names_each_file_and_a_reason_with_no_cause_says_so(self) -> None:
        detection, _ = Machine.make()
        found = detection.isolation_unavailable(
            [0, 1], {0: "unavailable", 1: "unavailable"}, "tree", Accumulator()
        )
        assert (
            "(no worker could start): 2 file(s) were not inspected; each is named." in found.message
        )

    def test_files_never_started_are_counted_against_the_budget(self) -> None:
        detection, _ = Machine.make()
        acc = Accumulator()
        found = detection.unexamined(3, "tree", acc)
        assert found.rule_id == "OPERATIONAL.SCAN.TIMEOUT"
        assert found.message == "The 30s budget was reached with 3 file(s) still unexamined."
        assert acc.complete is False


class TestWhatAWorkerSendsBack:
    @staticmethod
    def produced(
        index: int, findings: list[Finding], *, trusted: bool, cacheable: bool, facts: str = ""
    ) -> tuple[Any, ...]:
        return (index, findings, trusted, cacheable, (True, ()), facts)

    def test_a_file_a_worker_could_not_read_as_hashed_is_a_gap_and_not_cached(self) -> None:
        detection, store = Machine.make()
        acc, results = Accumulator(), []
        unit = Findings.unit("a.js")
        detection.merge_worker_results(
            [self.produced(0, [], trusted=False, cacheable=True)],
            [unit],
            results,
            acc,
            Machine.context(),
            "sig",
        )  # type: ignore[arg-type]
        assert [f.rule_id for f in results] == ["OPERATIONAL.FILE.UNREADABLE"]
        assert acc.complete is False and store.puts == []

    def test_a_clean_trusted_result_is_cached_with_its_facts(self) -> None:
        detection, store = Machine.make()
        acc, results = Accumulator(), []
        unit = Findings.unit("a.js")
        found = Findings.about("a.js")
        detection.merge_worker_results(
            [self.produced(0, [found], trusted=True, cacheable=True, facts="{}")],
            [unit],
            results,
            acc,
            Machine.context(),
            "sig",
        )  # type: ignore[arg-type]
        assert results == [found]
        assert [(p[1], p[2]) for p in store.puts] == [([found], "{}")]

    def test_a_result_the_worker_says_is_not_cacheable_is_not_cached(self) -> None:
        detection, store = Machine.make()
        detection.merge_worker_results(
            [self.produced(0, [Findings.about("a.js")], trusted=True, cacheable=False)],
            [Findings.unit("a.js")], [], Accumulator(), Machine.context(), "sig",
        )  # type: ignore[arg-type]  # fmt: skip
        assert store.puts == []

    @pytest.mark.parametrize("rule", ["OPERATIONAL.DETECTOR.FAILED", "OPERATIONAL.FILE.TIMEOUT"])
    def test_a_failure_the_worker_reports_leaves_the_scan_incomplete(self, rule: str) -> None:
        detection, store = Machine.make()
        acc = Accumulator()
        failed = Findings.about("a.js", rule, category=Category.OPERATIONAL)
        detection.merge_worker_results(
            [self.produced(0, [failed], trusted=True, cacheable=True)],
            [Findings.unit("a.js")], [], acc, Machine.context(), "sig",
        )  # type: ignore[arg-type]  # fmt: skip
        assert acc.complete is False and store.puts == []

    def test_facts_that_are_not_within_the_bounds_are_refused_and_the_file_is_a_gap(self) -> None:
        acc, results = Accumulator(), []
        Detection.absorb_facts("a.js", "not json at all", acc, results)
        assert [f.rule_id for f in results] == ["OPERATIONAL.WORKER.FACTS_REFUSED"]
        assert acc.complete is False
        assert "a.js" not in acc.facts

    def test_facts_within_the_bounds_are_kept_by_path_and_counted(self) -> None:
        acc, results = Accumulator(), []
        Detection.absorb_facts("a.js", "{}", acc, results)
        assert results == [] and acc.facts_bytes == 2


class TestWhichDetectorsApply:
    def test_one_the_configuration_turned_off_does_not_run(self) -> None:
        detection, _ = Machine.make(enabled=lambda ident: ident != "off")
        assert detection.enabled(Probe("off"), Machine.context()) is False  # type: ignore[arg-type]

    def test_one_that_needs_the_network_does_not_run_offline(self) -> None:
        detection, _ = Machine.make()
        online = Probe("registry")
        online.requires = SimpleNamespace(network=True)  # type: ignore[misc]
        assert detection.enabled(online, Machine.context(offline=True)) is False  # type: ignore[arg-type]
        assert detection.enabled(online, Machine.context(offline=False)) is True  # type: ignore[arg-type]

    def test_one_that_says_it_does_not_apply_does_not_run(self) -> None:
        detection, _ = Machine.make()
        assert detection.enabled(Probe("x", applies=False), Machine.context()) is False  # type: ignore[arg-type]

    def test_a_scan_with_no_dependencies_has_nothing_to_annotate(self) -> None:
        detection, _ = Machine.make()
        assert detection.annotated((), [], Machine.context(), []) == ()  # type: ignore[arg-type]


class TestSeverityOfWhatItReports:
    def test_the_gaps_a_detector_leaves_are_of_medium_severity(self) -> None:
        raised = Detection.failed(Probe("x"), Findings.unit(), ValueError("v"))  # type: ignore[arg-type]
        timed = Detection.failed(Probe("x"), Findings.unit(), TimeoutError("t"))  # type: ignore[arg-type]
        assert raised.severity is Severity.MEDIUM and timed.severity is Severity.MEDIUM

    def test_a_detector_failing_on_the_whole_tree_names_it_as_graph(self) -> None:
        found = Detection.failed(Probe("x"), SimpleNamespace(), ValueError("v"))  # type: ignore[arg-type]
        assert found.location.path == "<graph>"


class TestTheJudgeComesLast:
    @staticmethod
    def graded(severity: Severity) -> Probe:
        return Probe("static", [Findings.about("a.js", "SUSPECT.AGENT.X.001", severity=severity)])

    @staticmethod
    def run(first: Probe) -> tuple[bool, Probe]:
        detection, _ = Machine.make()
        judge = Probe("agent-judge")
        produced: list[Finding] = []
        skipped = detection.each_detector(
            [judge, first],
            produced,
            Findings.unit("a.js"),
            Machine.context(),
            Accumulator(),  # type: ignore[list-item, arg-type]
        )
        return skipped, judge

    def test_a_file_the_static_rules_found_nothing_in_is_never_sent_to_it(self) -> None:
        skipped, judge = self.run(Probe("static"))
        assert skipped is True and judge.calls == 0

    def test_a_file_in_the_grey_band_is_read_by_it_after_the_others(self) -> None:
        skipped, judge = self.run(self.graded(Severity.MEDIUM))
        assert skipped is False and judge.calls == 1

    def test_a_file_the_static_rules_already_block_is_not_read_again(self) -> None:
        skipped, judge = self.run(self.graded(Severity.HIGH))
        assert skipped is True and judge.calls == 0


class TestAFileChangedWhileItWasRead:
    def test_the_gap_is_named_and_the_result_not_cached(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        detection, store = Machine.make()
        monkeypatch.setattr(
            detection_module.WindowPass, "run", staticmethod(lambda *a, **k: ([], False))
        )
        acc = Accumulator()
        found = detection.inspect_file(
            Findings.unit("a.js"),
            Machine.context(),
            acc,
            [Probe("rules")],
            "sig",  # type: ignore[list-item, arg-type]
        )
        assert [f.location.path for f in found] == ["a.js"]
        assert found[0].rule_id.startswith("OPERATIONAL.")
        assert acc.complete is False and store.puts == []


class Units:
    @staticmethod
    def many(count: int) -> list[FileUnit]:
        return [Findings.unit(f"f{i}.js", f"let a{i} = 1;\n") for i in range(count)]


class TestThePoolAndWhatItLeavesBehind:
    @staticmethod
    def pool(monkeypatch: pytest.MonkeyPatch, lost: dict[int, str], unstarted: list[int]) -> None:
        def run(**keywords: Any) -> list[Any]:
            keywords["lost"].update(lost)
            keywords["unstarted"].extend(unstarted)
            return []

        monkeypatch.setattr(detection_module.ParallelScanner, "run", staticmethod(run))

    def test_each_lost_file_is_named_the_summary_counts_and_the_unstarted_are_counted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        detection, _ = Machine.make()
        self.pool(monkeypatch, {0: "wall", 1: "unavailable: no process could start"}, [2, 3])
        acc = Accumulator()
        units = Units.many(4)
        found = detection.parallel(
            units, Path(), Machine.context(), acc, [Probe("rules")], "sig", where="tree"
        )  # type: ignore[list-item, arg-type]
        assert [(f.rule_id, f.location.path) for f in found] == [
            ("OPERATIONAL.FILE.WORKER_HUNG", "f0.js"),
            ("OPERATIONAL.FILE.WORKER_ISOLATION", "f1.js"),
            ("OPERATIONAL.FILE.WORKER_ISOLATION", "tree"),
            ("OPERATIONAL.SCAN.TIMEOUT", "tree"),
        ]
        assert acc.ledger_unstarted == {"f2.js", "f3.js"}
        assert acc.complete is False

    def test_past_the_first_fifty_unavailable_files_are_listed_in_the_ledger_not_as_findings(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        detection, _ = Machine.make()
        self.pool(monkeypatch, dict.fromkeys(range(52), "unavailable: no spawn"), [])
        acc = Accumulator()
        found = detection.parallel(
            Units.many(52), Path(), Machine.context(), acc, [Probe("rules")], "sig", where="tree"
        )  # type: ignore[list-item, arg-type]
        assert len(found) == 51
        assert found[-1].location.path == "tree"
        assert "the first 50 are named, and 2 more" in found[-1].message
        assert acc.ledger_unstarted == {"f50.js", "f51.js"}

    def test_files_the_cache_holds_run_in_no_worker_and_are_read_by_their_path(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def never(**keywords: Any) -> list[Any]:
            raise AssertionError("no worker should start")

        monkeypatch.setattr(detection_module.ParallelScanner, "run", staticmethod(never))
        detection, store = Machine.make()
        ctx, unit = Machine.context(), Findings.unit("a.js")
        held = Findings.about("a.js")
        store.entries[detection.cache_key(unit, ctx, "sig")] = ((held,), "{}")  # type: ignore[arg-type]
        acc = Accumulator()
        found = detection.parallel([unit], Path(), ctx, acc, [Probe("rules")], "sig")  # type: ignore[list-item, arg-type]
        assert found == [held]
        assert "a.js" in acc.ledger_read
        assert acc.facts_bytes == 2

    def test_a_cached_result_with_no_facts_absorbs_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            detection_module.ParallelScanner, "run", staticmethod(lambda **keywords: [])
        )
        detection, store = Machine.make()
        ctx, unit = Machine.context(), Findings.unit("a.js")
        held = Findings.about("a.js")
        store.entries[detection.cache_key(unit, ctx, "sig")] = ((held,), "")  # type: ignore[arg-type]
        acc = Accumulator()
        assert detection.parallel([unit], Path(), ctx, acc, [Probe("rules")], "sig") == [held]  # type: ignore[list-item, arg-type]
        assert acc.facts_bytes == 0 and acc.facts == {}
