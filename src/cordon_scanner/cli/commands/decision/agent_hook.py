"""`agent hook`: the pre-tool hook an agent runs, asking the decision runtime.

The agent gives its `PreToolUse` input as JSON on standard input; the answer is printed in the agent's own form (`allow`, or
`deny` with the reason the agent shows its user). A call that is not one of the four gated calls is allowed without a question.
It fails closed: input that is not a JSON object is refused (exit 2, which the agent reads as a block), and a gated call on a
device with no decision runtime is denied with the way to get one, never allowed for want of an answer.
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from cordon_scanner.foundation.errors import ExitCode

if TYPE_CHECKING:
    import argparse
    from pathlib import Path
    from typing import TextIO

    from cordon_scanner.cloud.local_store import LocalStore
    from cordon_scanner.cloud.runtime import CordonRuntime


class HookFormats:
    """Each agent's hook format, read into and answered from Claude Code's `PreToolUse` form,
    which the decision runtime speaks.

    - Cursor (`.cursor/hooks.json`, `beforeShellExecution`): `{"command": ...}` in;
      `{"permission": "allow"|"deny", "user_message", "agent_message"}` out. Cursor blocks on output
      it cannot read, and exit code 2 denies.
    - Gemini CLI (`.gemini/settings.json`, `BeforeTool`): `{"tool_name": "run_shell_command",
      "tool_input": {"command": ...}}` in; `{"decision": "allow"|"deny", "reason"}` out.
    """

    @staticmethod
    def to_claude(agent: str, hook_input: dict[str, Any]) -> dict[str, Any]:
        if agent == "cursor":
            command = hook_input.get("command")
            if not isinstance(command, str):
                raise ValueError("a Cursor shell hook input carries `command`")
            return {"tool_name": "Bash", "tool_input": {"command": command}}
        if agent == "gemini-cli":
            tool, arguments = hook_input.get("tool_name"), hook_input.get("tool_input")
            if tool == "run_shell_command" and isinstance(arguments, dict):
                return {"tool_name": "Bash", "tool_input": {"command": arguments.get("command")}}
            return {
                "tool_name": str(tool),
                "tool_input": arguments if isinstance(arguments, dict) else {},
            }
        return hook_input

    @staticmethod
    def from_claude(agent: str, answer: dict[str, Any]) -> dict[str, Any]:
        body = answer.get("hookSpecificOutput") or {}
        permission = "allow" if body.get("permissionDecision") == "allow" else "deny"
        reason = str(body.get("permissionDecisionReason") or "")
        if agent == "cursor":
            out: dict[str, Any] = {"continue": True, "permission": permission}
            if reason:
                out["user_message"] = out["agent_message"] = reason
            return out
        if agent == "gemini-cli":
            gemini: dict[str, Any] = {"decision": permission}
            if permission == "deny":
                gemini["reason"] = reason or "Cordon refused this call."
            return gemini
        return answer


class AgentHookCommand:
    ENVIRONMENT = "workstation"
    NO_RUNTIME = (
        "Cordon has no decision runtime on this device, so it cannot clear this call: "
        "run `cordon-scanner policy pull` to fetch the policy bundle."
    )

    @classmethod
    def run(
        cls,
        args: argparse.Namespace,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
        runtime: tuple[CordonRuntime, LocalStore] | None = None,
        clock: datetime | None = None,
        store_dir: Path | None = None,
        archive: Any = None,
        cloud: Any = None,
    ) -> int:
        from cordon_scanner.cloud.agent.agent_hook import AgentCalls, AgentHook

        out, err = stdout or sys.stdout, stderr or sys.stderr
        clock = clock or datetime.now(UTC)
        agent = getattr(args, "format", "claude-code") or "claude-code"
        try:
            hook_input: Any = json.loads((stdin or sys.stdin).read())
            if not isinstance(hook_input, dict):
                raise ValueError("the hook input is not a JSON object")
            hook_input = HookFormats.to_claude(agent, hook_input)
        except ValueError as problem:
            err.write(f"cordon-scanner agent hook: unreadable input, call refused ({problem})\n")
            denied = AgentHook.answer("deny", "Cordon could not read this call.")
            out.write(json.dumps(HookFormats.from_claude(agent, denied), sort_keys=True) + "\n")
            return 2
        if AgentCalls.of(hook_input) is None:
            answer = AgentHook.answer("allow")
        else:
            cloud = cloud or cls._cloud()
            runtime = runtime or cls._device(store_dir, clock, archive, cloud)
            if runtime is None:
                answer = AgentHook.answer("deny", cls.NO_RUNTIME)
            else:
                answer = AgentHook.respond(
                    runtime[0],
                    runtime[1],
                    hook_input,
                    clock,
                    environment=cls.ENVIRONMENT,
                    retry_online=cloud is not None,
                )
        out.write(json.dumps(HookFormats.from_claude(agent, answer), sort_keys=True) + "\n")
        return int(ExitCode.CLEAN)

    @classmethod
    def _cloud(cls) -> Any:
        """How this device asks the platform for a decision after a local denial: with the device token the MDM profile supplies,
        or not at all (a device with no token decides locally)."""
        import os

        from cordon_scanner.cloud.agent.cloud_decisions import CloudAsk

        token = os.environ.get("CORDON_DEVICE_TOKEN", "")
        return CloudAsk(token, cls.ENVIRONMENT) if token else None

    @staticmethod
    def _device(
        store_dir: Path | None, clock: datetime, archive: Any = None, cloud: Any = None
    ) -> tuple[CordonRuntime, LocalStore] | None:
        """The runtime the device store was pulled for, or None when it never was."""
        from cordon_scanner.cloud.agent.collection_status import STORE_FOLDER
        from cordon_scanner.cloud.agent.device_runtime import DeviceRuntime
        from cordon_scanner.cloud.auth import CloudAuth

        return DeviceRuntime.open(
            store_dir or CloudAuth.config_dir() / STORE_FOLDER, clock, archive, cloud
        )
