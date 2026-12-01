"""The scan runner on the failures that are rarely met: a warm scanner that cannot start or dies mid-call, a scan the caller cancels, and a child that ignores the first signal (`mcp/runner.py`)."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from typing import Any

import pytest

from cordon_scanner.mcp.runner import Cancelled, CancelToken, Runner
from cordon_scanner.mcp.tools.agents import AgentTools
from cordon_scanner.mcp.warm import WarmScanner


class Stub:
    """Stands in for the warm scanner's handle: it answers the calls `_run_warm` makes."""

    def __init__(self, *, ready: bool, done: bool) -> None:
        self.ready = ready
        self.done = done
        self.ended = False
        self.asked = 0

    def submit(self, args: list[str], *, cwd: str, out: str, err: str) -> int:
        return 1

    def finished(self, ident: int) -> bool:
        return self.done

    def exit_code(self, ident: int) -> int:
        self.asked += 1
        return 0

    def end(self, ident: int) -> None:
        self.ended = True


class TestAWarmScannerThatFails:
    def test_one_that_cannot_start_leaves_every_call_cold(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(self: WarmScanner, home: str) -> None:
            raise OSError("no fork here")

        monkeypatch.setattr(WarmScanner, "wanted", staticmethod(lambda environment: True))
        monkeypatch.setattr(WarmScanner, "start", refuse)
        runner = Runner(offline=True, environment={})
        runner.start_warm()
        assert runner.warm is None
        runner.close()

    def test_one_that_ended_during_the_call_sends_the_call_to_run_cold(self) -> None:
        stub = Stub(ready=False, done=True)
        with pytest.raises(OSError, match="ended during the call"):
            Runner._run_warm(
                stub,  # type: ignore[arg-type]
                [],
                timeout=5,
                token=CancelToken(),
                cwd=None,
                start=time.monotonic(),
            )

    def test_a_cancelled_call_ends_the_forked_scan_and_collects_its_status(self) -> None:
        stub = Stub(ready=True, done=False)
        token = CancelToken()
        token.cancel()
        with pytest.raises(Cancelled):
            Runner._run_warm(
                stub,  # type: ignore[arg-type]
                [],
                timeout=5,
                token=token,
                cwd=None,
                start=time.monotonic(),
            )
        assert stub.ended
        assert stub.asked == 1


class TestEndingAScan:
    def test_a_cancelled_cold_scan_is_ended(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def sleeper(self: Runner, args: list[str]) -> list[str]:
            return [sys.executable, "-c", "import time; time.sleep(60)"]

        monkeypatch.setattr(Runner, "command", sleeper)
        token = CancelToken()
        token.cancel()
        with pytest.raises(Cancelled):
            Runner(offline=True, environment={}).run([], timeout=30, token=token)

    def test_a_child_that_ignores_the_first_signal_is_killed(self) -> None:
        """POSIX: TERM to the process group is ignored, so the grace period passes and KILL ends it (exit status -SIGKILL). Windows has no
        signals to ignore: `taskkill /T /F` and `kill()` end the tree, and the child is gone with the status the call gave it."""
        code = (
            "import signal, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "print('up', flush=True)\n"
            "time.sleep(60)\n"
        )
        process: subprocess.Popen[Any] = subprocess.Popen(
            [sys.executable, "-c", code],
            stdout=subprocess.PIPE,
            **(
                {"start_new_session": True}
                if os.name == "posix"
                else {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}  # type: ignore[attr-defined]
            ),
        )
        try:
            assert process.stdout is not None
            assert process.stdout.readline().strip() == b"up"
            Runner._end(process)
            assert process.returncode is not None
            if os.name == "posix":
                assert process.returncode == -signal.SIGKILL
        finally:
            if process.stdout is not None:
                process.stdout.close()


class TestAContainerLaunchWithoutAnImage:
    def test_only_flags_after_run_name_no_image(self) -> None:
        config = {"command": "docker", "args": ["run", "--rm", "-d"]}
        assert AgentTools.container_image(config) is None
