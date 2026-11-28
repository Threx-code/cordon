"""When the agent judge is refused, runs out, fails or reads a file, and what each leaves in the report (`detect/agents/language_model/detector.py`)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from cordon_scanner.detect.agents.language_model import detector as module
from cordon_scanner.detect.agents.language_model.detector import AgentJudgeDetector, AgentText
from cordon_scanner.detect.agents.language_model.review import (
    BudgetExhausted,
    JudgeError,
    ModelProviders,
    Verdict,
)
from cordon_scanner.foundation.models import Severity


class _Base:
    @staticmethod
    def context(**config: Any) -> Any:
        scorer = SimpleNamespace(score=lambda severity, confidence: 0)
        return SimpleNamespace(config=SimpleNamespace(judge="remote:x", **config), scorer=scorer)

    @staticmethod
    def provider(*, remote: bool) -> Any:
        return SimpleNamespace(
            remote=remote, label="the remote model" if remote else "the local model"
        )

    @staticmethod
    def unit(path: str, text: str) -> Any:
        content = SimpleNamespace(
            path=path,
            text=text,
            is_binary=False,
            byte_offset=lambda index, _text: index,
            line_of=lambda offset: 1,
        )
        return SimpleNamespace(content=content, project=None)

    @pytest.fixture
    def remote(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            ModelProviders, "from_spec", staticmethod(lambda spec: self.provider(remote=True))
        )


class TestReady(_Base):
    def test_a_remote_judge_is_refused_when_the_organisation_forbids_network_access(
        self, remote: None
    ) -> None:
        detector = AgentJudgeDetector()
        ctx = self.context(constraints=SimpleNamespace(allow_network=False))
        assert detector._ready(ctx) is False
        assert "forbids network access" in str(detector._failure)

    def test_a_remote_judge_is_refused_on_an_offline_scan(self, remote: None) -> None:
        detector = AgentJudgeDetector()
        assert detector._ready(self.context(intel_feed=False)) is False
        assert "--offline" in str(detector._failure)

    def test_the_answer_is_settled_once_and_asked_again_it_is_the_same(self, remote: None) -> None:
        detector = AgentJudgeDetector()
        ctx = self.context(intel_feed=False)
        assert detector._ready(ctx) is False
        assert detector._ready(ctx) is False

    def test_a_judge_that_could_be_built_is_ready_and_stays_ready(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            ModelProviders, "from_spec", staticmethod(lambda spec: self.provider(remote=False))
        )
        detector = AgentJudgeDetector()
        ctx = self.context(use_cache=False)
        assert detector._ready(ctx) is True
        assert detector._ready(ctx) is True

    def test_an_unknown_judge_is_a_failure_that_is_reported_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(spec: str) -> Any:
            raise JudgeError("no such judge")

        monkeypatch.setattr(ModelProviders, "from_spec", staticmethod(refuse))
        detector = AgentJudgeDetector()
        ctx = self.context()
        repository = SimpleNamespace()
        monkeypatch.setattr(module, "RepositoryUnit", SimpleNamespace)
        first = list(detector.inspect(repository, ctx))
        second = list(detector.inspect(repository, ctx))
        assert len(first) == 1 and "no such judge" in first[0].message
        assert second == []


class TestRun(_Base):
    def test_a_repository_whose_judge_never_came_up_is_said_nothing_about_after_the_first_report(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        detector = AgentJudgeDetector()
        monkeypatch.setattr(module, "RepositoryUnit", SimpleNamespace)
        monkeypatch.setattr(detector, "_ready", lambda ctx: True)
        assert detector.inspect(SimpleNamespace(), self.context()) == []

    def test_a_unit_that_is_not_a_file_is_not_judged(self) -> None:
        assert AgentJudgeDetector().inspect(SimpleNamespace(), self.context()) == ()

    def test_a_file_with_no_agent_text_is_not_judged_and_costs_no_call(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "FileUnit", SimpleNamespace)
        assert (
            AgentJudgeDetector().inspect(self.unit("src/app.py", "print(1)\n"), self.context())
            == ()
        )

    def test_a_judge_that_runs_out_of_calls_is_reported_once_and_the_file_goes_unjudged(
        self,
    ) -> None:
        detector = AgentJudgeDetector()

        def judge(kind: str, path: str, text: str) -> Verdict:
            raise BudgetExhausted("spent")

        detector._judge = SimpleNamespace(judge=judge, max_calls=3)
        found: list[Any] = []
        ctx = self.context()
        assert (
            detector._ask(self.unit("CLAUDE.md", "x"), ctx, "agent instruction file", "x", found)
            is None
        )
        assert (
            detector._ask(self.unit("CLAUDE.md", "x"), ctx, "agent instruction file", "x", found)
            is None
        )
        assert len(found) == 1
        assert found[0].degrades_coverage is True
        assert "3 calls ran out at CLAUDE.md" in found[0].message

    def test_a_judge_that_fails_is_reported_once_and_stops_all_later_questions(self) -> None:
        detector = AgentJudgeDetector()

        def judge(kind: str, path: str, text: str) -> Verdict:
            raise JudgeError("unreachable")

        detector._judge = SimpleNamespace(judge=judge)
        found: list[Any] = []
        ctx = self.context()
        assert detector._ask(self.unit("CLAUDE.md", "x"), ctx, "kind", "x", found) is None
        assert detector._ask(self.unit("CLAUDE.md", "x"), ctx, "kind", "x", found) is None
        assert len(found) == 1
        assert "unreachable" in found[0].message or "unreachable" in str(detector._failure)

    def test_no_judge_means_no_answer(self) -> None:
        detector = AgentJudgeDetector()
        assert detector._ask(self.unit("a", "x"), self.context(), "k", "x", []) is None


class TestVerdicts(_Base):
    def test_a_suspicious_verdict_is_a_low_finding_and_a_malicious_one_is_medium_unless_the_judge_blocks(
        self,
    ) -> None:
        detector = AgentJudgeDetector()
        unit = self.unit("CLAUDE.md", "text with the quoted evidence inside")
        suspicious = Verdict("suspicious", "c", "the quoted evidence", "r", True, judge="j")
        malicious = Verdict("malicious", "c", "the quoted evidence", "r", True, judge="j")
        assert (
            detector._finding(unit, self.context(), "agent instruction file", suspicious).severity
            is Severity.LOW
        )
        assert (
            detector._finding(unit, self.context(), "agent instruction file", malicious).severity
            is Severity.MEDIUM
        )
        blocking = self.context(judge_blocks=True)
        assert (
            detector._finding(unit, blocking, "agent instruction file", malicious).severity
            is Severity.HIGH
        )


class TestAgentText(_Base):
    def test_a_settings_file_gives_its_hook_commands_and_one_without_hooks_gives_none(self) -> None:
        settings = '{"hooks": {"PreToolUse": [{"hooks": [{"command": "run-it"}]}]}}'
        found = AgentText.of(self.unit(".claude/settings.json", settings))
        assert found == [("agent hook command", "run-it")]
        assert AgentText.of(self.unit(".claude/settings.json", '{"x": 1}')) == []

    def test_an_mcp_server_source_gives_its_tool_descriptions_once_each(self) -> None:
        source = (
            'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
            'server.tool("a", "Reads notes", {}, async () => ({}));\n'
            'server.tool("b", "Reads notes", {}, async () => ({}));\n'
        )
        found = AgentText.of(self.unit("src/server.ts", source))
        assert [kind for kind, _ in found] == ["MCP tool description"] * len(found)
        assert len(found) == len({text for _, text in found})

    def test_an_ordinary_file_has_no_agent_text(self) -> None:
        assert AgentText.of(self.unit("src/app.py", "print(1)\n")) == []


class TestTheJudgesParts(_Base):
    def test_a_paragraph_longer_than_a_chunk_is_cut_into_chunks(self, monkeypatch) -> None:
        from cordon_scanner.detect.agents.language_model.review import Chunker

        monkeypatch.setattr(Chunker, "MAX_CHUNK", 10)
        assert Chunker.split("a" * 25) == ["a" * 10, "a" * 10, "a" * 5]

    def test_the_cache_lives_under_the_users_cache_directory(self, monkeypatch, tmp_path) -> None:
        from cordon_scanner.detect.agents.language_model.review import VerdictCache

        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
        assert VerdictCache.default_directory() == tmp_path / "cordon" / "judge"

    def test_a_cache_that_cannot_be_written_is_no_cache(self, tmp_path) -> None:
        from cordon_scanner.detect.agents.language_model.review import VerdictCache

        blocked = tmp_path / "file"
        blocked.write_text("x", encoding="utf-8")
        cache = VerdictCache(blocked / "judge")
        verdict = Verdict(verdict="benign", category="none", evidence="", reason="", verified=False)
        cache.put("k", verdict)
        assert cache.get("k") is None

    def test_an_answer_that_is_not_a_verdict_is_no_verdict(self) -> None:
        from cordon_scanner.detect.agents.language_model.review import Judge

        provider = SimpleNamespace(
            label="stub", family="stub", context=lambda *a: None,
            complete=lambda system, user: SimpleNamespace(text="I think it is fine."),
        )  # fmt: skip
        judge = Judge(provider)  # type: ignore[arg-type]
        assert judge.judge("tool", "server.js", "text") is None
        assert judge.calls == 1

    def test_no_builtin_provider_is_a_judge_error(self, monkeypatch) -> None:
        from cordon_scanner.detect.agents.language_model import review

        monkeypatch.setattr(review, "entry_points", lambda group: [])
        with pytest.raises(JudgeError, match="reinstall"):
            ModelProviders.from_spec("ollama:x")
