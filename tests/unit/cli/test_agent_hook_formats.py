"""`agent hook --format`: Cursor and Gemini CLI read and answered in their own hook formats."""

from __future__ import annotations

import argparse
import io
import json
from pathlib import Path

import pytest

from cordon_scanner.cli.commands.decision.agent_hook import AgentHookCommand, HookFormats


def ask(agent: str, payload: object, tmp_path: Path) -> tuple[int, dict]:  # type: ignore[type-arg]
    out, err = io.StringIO(), io.StringIO()
    code = AgentHookCommand.run(
        argparse.Namespace(format=agent),
        stdin=io.StringIO(json.dumps(payload)),
        stdout=out,
        stderr=err,
        store_dir=tmp_path / "no-store",
        cloud=False,
    )
    return code, json.loads(out.getvalue())


class TestCursor:
    def test_a_command_with_no_runtime_is_denied_in_cursors_words(self, tmp_path: Path) -> None:
        code, answer = ask("cursor", {"command": "npm install left-pad", "cwd": "/x"}, tmp_path)
        assert code == 0
        assert answer["permission"] == "deny"
        assert answer["user_message"] and answer["agent_message"]

    def test_unreadable_input_is_denied_with_exit_2(self, tmp_path: Path) -> None:
        code, answer = ask("cursor", {"nothing": 1}, tmp_path)
        assert code == 2 and answer["permission"] == "deny"


class TestGemini:
    def test_a_shell_command_is_gated(self, tmp_path: Path) -> None:
        payload = {"tool_name": "run_shell_command", "tool_input": {"command": "pip install x"}}
        code, answer = ask("gemini-cli", payload, tmp_path)
        assert code == 0
        assert answer == {"decision": "deny", "reason": AgentHookCommand.NO_RUNTIME}

    def test_a_tool_cordon_does_not_gate_is_allowed(self, tmp_path: Path) -> None:
        code, answer = ask("gemini-cli", {"tool_name": "read_file", "tool_input": {}}, tmp_path)
        assert (code, answer) == (0, {"decision": "allow"})


class TestClaudeCodeIsUnchanged:
    def test_the_default_answers_in_pretooluse_form(self, tmp_path: Path) -> None:
        code, answer = ask("claude-code", {"tool_name": "Read", "tool_input": {}}, tmp_path)
        assert code == 0
        assert answer == {
            "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}
        }


@pytest.mark.parametrize("agent", ["cursor", "gemini-cli"])
def test_an_allow_stays_an_allow(agent: str) -> None:
    allowed = {"hookSpecificOutput": {"permissionDecision": "allow"}}
    translated = HookFormats.from_claude(agent, allowed)
    assert translated.get("permission", translated.get("decision")) == "allow"
