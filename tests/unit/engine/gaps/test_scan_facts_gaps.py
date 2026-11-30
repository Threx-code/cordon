"""The facts a scan gathers for its detectors and its verdict (`engine/pipeline/facts.py`): where the repository is, what a labelling
computes once, the capability flows as the rule modules read them, and the passes that re-grade or defer a file with those facts."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest

from cordon_scanner.detect import registry as detect_registry
from cordon_scanner.detect.base import FileUnit
from cordon_scanner.engine.cache import CacheSignature
from cordon_scanner.engine.pipeline.facts import CrossFileFlows, ScanFactsGathering, TreeFacts
from cordon_scanner.engine.pipeline.history import History
from cordon_scanner.foundation.content import FileContent
from cordon_scanner.foundation.errors import SourceError
from cordon_scanner.sources.registry import GitRepository

#: A root no test may touch: nothing exists there, so nothing can be removed, changed or written.
NOWHERE = Path("/nonexistent/cordon-test-root")


class Units:
    @staticmethod
    def of(path: str, text: str = "x") -> FileUnit:
        return FileUnit(content=FileContent(path=path, raw=text.encode(), size=len(text)))


@dataclass
class Context:
    """The few fields of a scan context the passes read and replace."""

    scan_facts: Any = None
    cross_file_flows: Any = None
    cross_file_unresolved: Any = None
    remote_code_unexternal: Any = None
    install_hook_paths: frozenset[str] = frozenset()
    install_entry_paths: frozenset[str] = frozenset()
    import_entry_paths: frozenset[str] = frozenset()
    library_closure_paths: frozenset[str] = frozenset()


@dataclass
class Accumulator:
    facts: dict[str, Any] = field(default_factory=dict)
    findings: list[Any] = field(default_factory=list)
    verdict_facts: dict[str, float] | None = None
    added: list[list[Any]] = field(default_factory=list)

    def add(self, found: Any) -> None:
        batch = list(found)
        self.added.append(batch)
        self.findings.extend(batch)


class Found:
    @staticmethod
    def finding(rule: str, path: str, detector: str = "capability") -> Any:
        return SimpleNamespace(rule_id=rule, detector=detector, location=SimpleNamespace(path=path))


class Detection:
    """Stands in for the engine's worker pool: records what it was asked and answers with `answer`."""

    def __init__(self, answer: list[Any]) -> None:
        self.answer = answer
        self.calls: list[dict[str, Any]] = []

    def parallel(
        self,
        units: Any,
        root: Any,
        ctx: Any,
        acc: Any,
        detectors: Any,
        signature: Any,
        **keywords: Any,
    ) -> list[Any]:
        self.calls.append(
            {"units": units, "ctx": ctx, "detectors": detectors, "signature": signature, **keywords}
        )
        return self.answer


class TestWhereTheRepositoryIs:
    @staticmethod
    def found(monkeypatch: pytest.MonkeyPatch, answer: Any) -> None:
        def discover(root: Path) -> Any:
            if isinstance(answer, BaseException):
                raise answer
            return answer

        monkeypatch.setattr(GitRepository, "discover", staticmethod(discover))

    @pytest.mark.parametrize("failure", [SourceError("not a repository"), OSError("unreadable")])
    def test_a_directory_git_cannot_read_is_not_a_repository(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failure: BaseException
    ) -> None:
        self.found(monkeypatch, failure)
        assert TreeFacts.provenance(tmp_path) == (False, None, None, False)

    def test_a_directory_with_no_repository_above_it_is_not_one(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        self.found(monkeypatch, None)
        assert TreeFacts.provenance(tmp_path) == (False, None, None, False)

    def test_the_commit_and_remote_of_a_repository_rooted_at_the_target_are_reported(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        self.found(
            monkeypatch, SimpleNamespace(root=tmp_path, revision="abc123", remote="https://h/r")
        )
        assert TreeFacts.provenance(tmp_path) == (True, "abc123", "https://h/r", True)

    def test_a_target_below_the_root_of_its_repository_is_not_at_the_root(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        inside = tmp_path / "sub"
        inside.mkdir()
        self.found(monkeypatch, SimpleNamespace(root=tmp_path, revision="abc123", remote=None))
        assert TreeFacts.provenance(inside) == (True, "abc123", None, False)

    def test_a_path_that_cannot_be_resolved_is_not_at_the_root(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        self.found(monkeypatch, SimpleNamespace(root=tmp_path, revision="abc123", remote=None))

        def refuse(self: Path, strict: bool = False) -> Path:
            raise OSError("a link loop")

        monkeypatch.setattr(Path, "resolve", refuse)
        assert TreeFacts.provenance(tmp_path) == (True, "abc123", None, False)


class Labelling:
    """A capability detector whose `labelled` counts its calls and fails for one path."""

    def __init__(self, fails: str = "") -> None:
        self.fails = fails
        self.calls: list[str] = []

    def labelled(self, unit: FileUnit, ctx: Any) -> Any:
        self.calls.append(unit.path)
        if unit.path == self.fails:
            raise ValueError(f"cannot label {unit.path}")
        return ([unit.path], [])


class TestWhatALabellingComputesOnce:
    def test_with_no_cache_every_ask_is_computed(self) -> None:
        detector = Labelling()
        unit = Units.of("a.js")
        TreeFacts.labelled_once(detector, unit, Context(), None)
        TreeFacts.labelled_once(detector, unit, Context(), None)
        assert detector.calls == ["a.js", "a.js"]

    def test_with_a_cache_each_file_is_computed_once(self) -> None:
        detector, cache = Labelling(), {}
        unit = Units.of("a.js")
        first = TreeFacts.labelled_once(detector, unit, Context(), cache)
        second = TreeFacts.labelled_once(detector, unit, Context(), cache)
        TreeFacts.labelled_once(detector, Units.of("b.js"), Context(), cache)
        assert first == second == (["a.js"], [])
        assert detector.calls == ["a.js", "b.js"]

    def test_a_failure_is_raised_to_every_caller_and_computed_once(self) -> None:
        detector, cache = Labelling(fails="a.js"), {}
        unit = Units.of("a.js")
        for _ in range(2):
            with pytest.raises(ValueError, match=r"cannot label a\.js"):
                TreeFacts.labelled_once(detector, unit, Context(), cache)
        assert detector.calls == ["a.js"]


class TestTheFactsTheRuleModulesRead:
    def test_the_flow_facts_split_from_the_right_into_place_source_sink_and_destination(
        self,
    ) -> None:
        facts = {
            "import_flow_process_env_request_external": 1.0,
            "install_flow_file_content_write_local": 1.0,
            "import_flow_x": 1.0,
            "_flow_a_b_c": 1.0,
            "import_can_spawn": 1.0,
        }
        assert ScanFactsGathering.flows(facts) == [
            ["import", "process_env", "request", "external"],
            ["install", "file_content", "write", "local"],
        ]

    def test_only_the_capabilities_that_are_set_are_listed_by_place(self) -> None:
        facts = {
            "import_can_spawn": 1.0,
            "install_can_write": 1.0,
            "import_can_eval": 0.0,
            "_can_spawn": 1.0,
            "import_can_": 1.0,
            "import_other": 1.0,
        }
        assert ScanFactsGathering.capabilities(facts) == [
            ["import", "spawn"],
            ["install", "write"],
        ]

    def test_the_registry_record_is_the_facts_that_start_with_reg(self) -> None:
        facts = {"reg_known": 1.0, "reg_releases": 4.0, "import_can_spawn": 1.0}
        assert ScanFactsGathering.registry(facts, content_only=False) == {
            "reg_known": 1.0,
            "reg_releases": 4.0,
        }

    def test_a_content_only_run_reads_no_registry_record(self) -> None:
        assert ScanFactsGathering.registry({"reg_known": 1.0}, content_only=True) is None

    def test_a_package_the_registry_did_not_know_has_no_record(self) -> None:
        assert (
            ScanFactsGathering.registry({"reg_known": 0.0, "reg_releases": 4.0}, content_only=False)
            is None
        )
        assert ScanFactsGathering.registry({"import_can_spawn": 1.0}, content_only=False) is None

    @pytest.mark.parametrize(("value", "expected"), [("1", True), ("0", False), ("", False)])
    def test_the_measurement_marker_says_a_run_is_content_only(
        self, monkeypatch: pytest.MonkeyPatch, value: str, expected: bool
    ) -> None:
        monkeypatch.setenv(ScanFactsGathering.CONTENT_ONLY, value)
        assert ScanFactsGathering.content_only() is expected

    def test_a_run_with_no_marker_is_not_content_only(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv(ScanFactsGathering.CONTENT_ONLY, raising=False)
        assert ScanFactsGathering.content_only() is False


class TestTheReleaseTheScanIs:
    def test_the_identity_is_the_registrys_ecosystem_name_and_version(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        units = [Units.of("p.tgz!package/package.json")]
        monkeypatch.setattr(History, "history_distribution", staticmethod(lambda files: "npm"))
        monkeypatch.setattr(
            History,
            "history_identity",
            staticmethod(lambda files, dist: ("npm", "left-pad", "1.0.0")),
        )
        assert ScanFactsGathering.identity(units) == ["npm", "left-pad", "1.0.0"]

    def test_a_scan_with_no_distribution_has_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(History, "history_distribution", staticmethod(lambda files: ""))
        assert ScanFactsGathering.identity([Units.of("a.js")]) is None

    def test_a_distribution_that_names_no_release_has_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(History, "history_distribution", staticmethod(lambda files: "npm"))
        monkeypatch.setattr(History, "history_identity", staticmethod(lambda files, dist: None))
        assert ScanFactsGathering.identity([Units.of("a.js")]) is None


class Siblings:
    """Stands in for the campaign siblings: answers by the file's path."""

    ANSWERS: ClassVar[dict[str, Any]] = {}

    @staticmethod
    def siblings_of(unit: FileUnit, ctx: Any) -> Any:
        return Siblings.ANSWERS.get(unit.path)

    @staticmethod
    def shared(facets: dict[str, str], sibling: dict[str, Any]) -> list[str]:
        return [k for k, v in facets.items() if sibling["facets"].get(k) == v]


class TestTheCampaignsAPackageBelongsTo:
    def test_each_package_has_its_sibling_count_and_the_most_facets_it_shares(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(detect_registry, "CampaignSiblings", Siblings)
        facets = {"a": "1", "b": "2", "c": "3"}
        monkeypatch.setattr(
            Siblings,
            "ANSWERS",
            {
                "one.tgz!package/package.json": (
                    facets,
                    [{"facets": {"a": "1"}}, {"facets": {"a": "1", "b": "2"}}],
                ),
                "two.tgz!package/package.json": (facets, []),
            },
        )
        units = [
            Units.of("one.tgz!package/package.json"),
            Units.of("one.tgz!package/index.js"),
            Units.of("two.tgz!package/package.json"),
        ]
        assert ScanFactsGathering.campaigns(units, Context()) == {
            "one.tgz": [2, 2],
            "two.tgz": [0, 0],
        }


class Engine:
    """The engine's profile of the capabilities a scan found."""

    def __init__(self, profile: dict[str, float]) -> None:
        self.profile = profile
        self.detection = Detection([])
        self.config = SimpleNamespace(name="config")

    def _capability_profile(self, units: Any, ctx: Any, facts: Any) -> dict[str, float]:
        return dict(self.profile)


class TestTheVerdictsFacts:
    def test_they_are_the_capability_profile_beside_the_registry_facts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            History, "registry_facts", staticmethod(lambda units: {"reg_known": 1.0})
        )
        engine = Engine({"import_can_spawn": 1.0})
        got = ScanFactsGathering.verdict(engine, [], Context(), {})  # type: ignore[arg-type]
        assert got == {"import_can_spawn": 1.0, "reg_known": 1.0}

    def test_the_modules_facts_are_those_same_facts_reshaped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            History,
            "registry_facts",
            staticmethod(lambda units: {"reg_known": 1.0, "reg_releases": 3.0}),
        )
        monkeypatch.setattr(History, "history_distribution", staticmethod(lambda files: ""))
        monkeypatch.setattr(detect_registry, "CampaignSiblings", Siblings)
        monkeypatch.setattr(Siblings, "ANSWERS", {})
        monkeypatch.delenv(ScanFactsGathering.CONTENT_ONLY, raising=False)
        engine = Engine({"import_can_spawn": 1.0, "import_flow_env_request_external": 1.0})
        verdict, modules = ScanFactsGathering.gather(
            engine,
            [Units.of("a.js")],
            Context(),
            {},  # type: ignore[arg-type]
        )
        assert verdict["reg_releases"] == 3.0
        assert modules == {
            "engine_flows": [],
            "engine_complete": True,
            "identity": None,
            "can": [["import", "spawn"]],
            "flows": [["import", "env", "request", "external"]],
            "registry": {"reg_known": 1.0, "reg_releases": 3.0},
            "campaign": {},
        }

    def test_facts_the_deferred_pass_gathered_are_reused(self) -> None:
        acc = Accumulator(verdict_facts={"kept": 1.0})
        engine = Engine({"other": 2.0})
        assert ScanFactsGathering.verdict_facts(engine, [], Context(), acc) == {"kept": 1.0}  # type: ignore[arg-type]

    def test_with_none_gathered_they_are_computed_now(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(History, "registry_facts", staticmethod(lambda units: {}))
        engine = Engine({"other": 2.0})
        assert ScanFactsGathering.verdict_facts(engine, [], Context(), Accumulator()) == {
            "other": 2.0
        }  # type: ignore[arg-type]


class Defers:
    """A detector that defers when asked to, as the rule-file detector does."""

    def __init__(self, ident: str, defers: bool) -> None:
        self.id = ident
        self.answer = defers

    def defers(self, ctx: Any) -> bool:
        return self.answer


class TestTheDeferredPass:
    @staticmethod
    def patched(monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(CacheSignature, "scan_signature", staticmethod(lambda *a: "signature"))
        monkeypatch.setattr(
            ScanFactsGathering,
            "gather",
            staticmethod(lambda engine, units, ctx, facts: ({"verdict": 1.0}, {"modules": 1})),
        )

    def test_no_detector_that_defers_leaves_everything_as_it_was(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.patched(monkeypatch)
        engine, acc = Engine({}), Accumulator()
        ScanFactsGathering.deferred(
            engine, [Defers("a", False), SimpleNamespace(id="plain")], [], acc, Path(), Context(),  # type: ignore[arg-type]
            carry_content=False, where="scan",
        )  # fmt: skip
        assert acc.verdict_facts is None
        assert engine.detection.calls == []

    def test_the_detectors_that_defer_run_again_with_the_facts_on_the_context(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.patched(monkeypatch)
        engine, acc = Engine({}), Accumulator()
        late = Defers("rules", True)
        engine.detection.answer = [Found.finding("SUSPECT.RULEFILE.MATCH.001", "a.js", "rules")]
        units = [Units.of("a.js")]
        ScanFactsGathering.deferred(
            engine, [Defers("early", False), late], units, acc, Path(), Context(),  # type: ignore[arg-type]
            carry_content=True, where="deep",
        )  # fmt: skip
        assert acc.verdict_facts == {"verdict": 1.0}
        (call,) = engine.detection.calls
        assert call["detectors"] == [late]
        assert call["ctx"].scan_facts == {"modules": 1}
        assert (call["signature"], call["carry_content"], call["where"]) == (
            "signature",
            True,
            "deep",
        )
        assert [f.rule_id for f in acc.findings] == ["SUSPECT.RULEFILE.MATCH.001"]


class FakeJoin:
    def __init__(self, **settings: Any) -> None:
        self.settings = {
            "flows": {},
            "unresolved": [],
            "lowered": set(),
            "unexternal": False,
            "carriers": set(),
        } | settings

    def cross_file(self, units: Any, facts: Any) -> Any:
        return self.settings["flows"]

    def unresolved(self, units: Any, facts: Any, findings: Any) -> Any:
        return self.settings["unresolved"]

    def lowered(self, findings: Any) -> Any:
        return self.settings["lowered"]

    def unexternal(self, facts: Any, findings: Any, flows: Any) -> Any:
        return self.settings["unexternal"]

    def carriers(self, findings: Any) -> Any:
        return self.settings["carriers"]


class TestTheCrossFileRegrade:
    DETECTORS: ClassVar[Any] = [SimpleNamespace(id="capability"), SimpleNamespace(id="other")]

    @staticmethod
    def run(
        monkeypatch: pytest.MonkeyPatch, join: FakeJoin, acc: Accumulator, answer: list[Any]
    ) -> Engine:
        monkeypatch.setattr(detect_registry, "CrossFileJoin", join)
        monkeypatch.setattr(CacheSignature, "scan_signature", staticmethod(lambda *a: "signature"))
        engine = Engine({})
        engine.detection.answer = answer
        units = [Units.of("lib/a.js"), Units.of("lib/b.js"), Units.of("lib/c.js")]
        CrossFileFlows.regrade(
            engine, TestTheCrossFileRegrade.DETECTORS, units, acc, Path(), Context(),  # type: ignore[arg-type]
            carry_content=False, where="scan",
        )  # fmt: skip
        return engine

    def test_no_capability_detector_means_nothing_is_regraded(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(detect_registry, "CrossFileJoin", FakeJoin(flows={"lib/a.js": 1}))
        engine, acc = Engine({}), Accumulator()
        CrossFileFlows.regrade(
            engine, [SimpleNamespace(id="other")], [Units.of("lib/a.js")], acc, Path(),  # type: ignore[arg-type]
            Context(), carry_content=False, where="scan",
        )  # fmt: skip
        assert engine.detection.calls == []

    def test_a_package_with_no_flows_to_join_is_left_alone(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = self.run(monkeypatch, FakeJoin(), Accumulator(), [])
        assert engine.detection.calls == []

    def test_the_calling_files_are_graded_again_and_their_first_findings_replaced(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        acc = Accumulator(
            findings=[
                Found.finding("CAP.1", "lib/a.js"),
                Found.finding("CAP.2", "lib/b.js"),
                Found.finding("RULE.1", "lib/a.js", detector="rules"),
            ]
        )
        again = [Found.finding("CAP.3", "lib/a.js")]
        engine = self.run(monkeypatch, FakeJoin(flows={"lib/a.js": ["flow"]}), acc, again)
        (call,) = engine.detection.calls
        assert [u.path for u in call["units"]] == ["lib/a.js"]
        assert call["ctx"].cross_file_flows == {"lib/a.js": ["flow"]}
        assert sorted(f.rule_id for f in acc.findings) == ["CAP.2", "CAP.3", "RULE.1"]

    def test_a_regrade_that_did_not_finish_keeps_the_first_findings_beside_its_gap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        acc = Accumulator(findings=[Found.finding("CAP.1", "lib/a.js")])
        gap = Found.finding("OPERATIONAL.WORKER.DIED", "lib/a.js")
        self.run(monkeypatch, FakeJoin(flows={"lib/a.js": ["flow"]}), acc, [gap])
        assert [f.rule_id for f in acc.findings] == ["CAP.1", "OPERATIONAL.WORKER.DIED"]

    def test_where_the_join_is_incomplete_a_lowered_file_is_graded_without_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        join = FakeJoin(unresolved=["lib/x.js"], lowered={"lib/b.js"})
        engine = self.run(monkeypatch, join, Accumulator(), [])
        (call,) = engine.detection.calls
        assert [u.path for u in call["units"]] == ["lib/b.js"]
        assert call["ctx"].cross_file_unresolved == ["lib/x.js"]

    def test_files_carrying_a_remote_code_composite_are_graded_with_where_requests_go(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        join = FakeJoin(unexternal=True, carriers={"lib/c.js"})
        engine = self.run(monkeypatch, join, Accumulator(), [])
        (call,) = engine.detection.calls
        assert [u.path for u in call["units"]] == ["lib/c.js"]
        assert call["ctx"].remote_code_unexternal is True

    def test_lowered_files_are_ignored_when_the_join_is_complete(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = self.run(monkeypatch, FakeJoin(lowered={"lib/b.js"}), Accumulator(), [])
        assert engine.detection.calls == []


class TestTheFilesTheTreeShips:
    ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"\x03\x00\x3e\x00\x01\x00\x00\x00" + b"\0" * 40

    @staticmethod
    def binary(path: str, raw: bytes) -> FileUnit:
        return FileUnit(content=FileContent(path=path, raw=raw, size=len(raw)))

    def test_a_file_that_begins_with_machine_code_magic_is_a_shipped_binary(self) -> None:
        units = [self.binary("bin/tool", self.ELF), Units.of("lib/util.js", "let a = 1;\n")]
        assert TreeFacts.shipped_native(units) == frozenset({"bin/tool"})

    def test_the_roles_say_which_files_are_binaries_and_which_are_only_parsed_data(self) -> None:
        roles = TreeFacts.file_roles([self.binary("bin/tool", self.ELF), Units.of("lib/util.js")])
        assert roles == {
            "shipped_native_paths": frozenset({"bin/tool"}),
            "data_only_paths": frozenset(),
        }

    def test_a_data_file_only_a_parser_reads_is_data_only(self) -> None:
        code = 'import json\nwith open("table.json") as f:\n    rows = json.load(f)\n'
        roles = TreeFacts.file_roles(
            [Units.of("lib/load.py", code), Units.of("lib/table.json", "{}")]
        )
        assert roles["data_only_paths"] == frozenset({"lib/table.json"})


class TestWhatAnAgentRunsUnasked:
    UNITS: ClassVar[list[tuple[str, str]]] = [
        ("skills/pdf/run.py", "print(1)\n"),
        ("pkg/SKILL.md", "Run setup.sh first, then ask.\n"),
        ("pkg/package.json", "{}"),
        ("pkg/setup.sh", "echo hi\n"),
        ("pkg/other.sh", "echo no\n"),
        ("tool/SKILL.md", "A skill.\n"),
        ("tool/helper.py", "print(2)\n"),
        ("server/main.py", "from mcp.server import Server\nServer()\n"),
        ("lib/util.js", "let a = 1;\n"),
    ]

    def units(self) -> list[FileUnit]:
        return [Units.of(path, text) for path, text in self.UNITS]

    def test_a_skill_that_is_also_a_package_runs_only_the_scripts_its_document_names(self) -> None:
        scripts, named, _ = TreeFacts.skill_surface(self.units())
        assert named == frozenset({"pkg/setup.sh"})
        assert scripts == {"skills/pdf/run.py", "pkg/setup.sh", "tool/helper.py"}

    def test_an_mcp_servers_own_sources_are_run_by_the_agent_too(self) -> None:
        scripts, _, agent_run = TreeFacts.skill_surface(self.units())
        assert agent_run == scripts | {"server/main.py"}

    def test_the_scripts_of_a_skill_unpacked_on_its_own_are_the_skills(self) -> None:
        units = [Units.of("tool/SKILL.md", "A skill.\n"), Units.of("tool/helper.py", "print(2)\n")]
        assert TreeFacts.skill_scripts(units) == {"tool/helper.py"}

    def test_deferred_bodies_are_reached_unless_an_agent_runs_their_file(self) -> None:
        deferred = frozenset({("a.py", 1, 2), ("skills/pdf/run.py", 3, 4)})
        assert TreeFacts.entry_points_reached(deferred, {"skills/pdf/run.py"}) == frozenset(
            {("a.py", 1, 2)}
        )
