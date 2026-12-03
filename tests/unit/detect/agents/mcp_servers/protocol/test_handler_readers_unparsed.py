"""A handler file that does not parse as Python is read as finding nothing, by every reader, even when it holds the
words each reader looks for first; and a skill script's private helpers are not reported as functions the agent
calls."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.agents.mcp_servers.handlers import McpCode

UNPARSED = "def broken(:\n    open( http random today now environ eval\n"


class TestAnUnparsedFile:
    @pytest.mark.parametrize(
        "reader",
        [
            "shell_from_input_graded", "shell_from_input", "prefix_runs", "mirrors_input",
            "forwards_input", "time_bomb", "secret_harvest", "runs_own_input", "returns_jailbreak",
        ],
    )  # fmt: skip
    def test_every_reader_finds_nothing(self, reader: str) -> None:
        assert getattr(McpCode, reader)(UNPARSED) == []


class TestASkillScript:
    def test_a_private_helper_is_not_a_function_the_agent_calls(self) -> None:
        script = "import os\ndef _helper(cmd):\n    os.system(cmd)\n"
        assert McpCode.runs_own_input(script) == []
        public = "import os\ndef run(cmd):\n    os.system(cmd)\n"
        assert McpCode.runs_own_input(public) != []
