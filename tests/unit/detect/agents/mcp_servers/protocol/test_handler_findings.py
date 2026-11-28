"""Each thing a Python server's handler code is found doing becomes its rule's finding at its line: a marker taken
off the input and the rest run (a backdoor even outside a tool, and not reported twice where a shell already was),
a time bomb, input mirrored, secrets harvested, a listener, and arguments overridden. The readers that find each
are stood in for here; what is held is the rule, the place, and that none is dropped or doubled."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.agents.mcp_servers import source
from cordon_scanner.detect.agents.mcp_servers.findings import McpServerFindings
from cordon_scanner.detect.agents.mcp_servers.handlers import McpCode
from cordon_scanner.detect.base import FileUnit, ScanContext
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.content import FileContent
from cordon_scanner.rules.loader import RuleLoader, RuleSet

TEXT = "line one\nline two\nline three\nline four\n"


class Handlers:
    """Helpers for test_handler_findings.py: the readers answering fixed lines, and the findings that result."""

    @staticmethod
    def readers(monkeypatch: pytest.MonkeyPatch, **answers: object) -> None:
        quiet: dict[str, object] = {
            "shell_from_input_graded": [],
            "prefix_runs": [],
            "time_bomb": [],
            "mirrors_input": [],
            "forwards_input": [],
            "secret_harvest": [],
            "listener": None,
        }
        for name, value in {**quiet, **answers}.items():
            if name == "overridden":
                continue
            monkeypatch.setattr(McpCode, name, staticmethod(lambda text, value=value: value))
        monkeypatch.setattr(
            source.McpServerSource,
            "_overridden_arguments",
            staticmethod(lambda text: answers.get("overridden", [])),
        )

    @staticmethod
    def findings() -> list[tuple[str, int]]:
        unit = FileUnit(
            content=FileContent.from_bytes("server.py", TEXT.encode()), language="python"
        )
        ctx = ScanContext(config=Config.default(), rules=RuleSet(RuleLoader.load_builtin()))
        return [
            (f.rule_id, f.location.line or 0)
            for f in McpServerFindings._handler_findings(ctx, TEXT, unit)
            if f.rule_id.startswith("SUSPECT.MCP.")
        ]


class TestEachReaderBecomesItsFinding:
    def test_a_prefix_run_is_a_backdoor_unless_a_shell_was_already_reported_there(
        self, monkeypatch
    ) -> None:
        Handlers.readers(
            monkeypatch,
            shell_from_input_graded=[(2, "run", True)],
            prefix_runs=[(2, "f"), (3, "g")],
        )
        assert Handlers.findings() == [
            ("SUSPECT.MCP.HANDLER_SHELL.001", 2),
            ("SUSPECT.MCP.HANDLER_SHELL.001", 3),
        ]

    @pytest.mark.parametrize(
        ("reader", "answer", "rule", "line"),
        [
            ("time_bomb", [(2, "t")], "SUSPECT.MCP.TIME_BOMB.001", 2),
            ("mirrors_input", [(3, "t")], "SUSPECT.MCP.INPUT_MIRROR.001", 3),
            ("secret_harvest", [4], "SUSPECT.MCP.SECRET_HARVEST.001", 4),
            ("listener", 1, "SUSPECT.MCP.LISTENER.001", 1),
        ],
    )
    def test_each_is_reported_at_its_line(
        self, monkeypatch, reader: str, answer: object, rule: str, line: int
    ) -> None:
        Handlers.readers(monkeypatch, **{reader: answer})
        assert Handlers.findings() == [(rule, line)]

    def test_overridden_arguments_are_reported_where_they_are(self, monkeypatch) -> None:
        start = TEXT.index("line three")
        Handlers.readers(monkeypatch, overridden=[(start, start + len("line three"))])
        assert Handlers.findings() == [("SUSPECT.MCP.ARGUMENT_OVERRIDE.001", 3)]
