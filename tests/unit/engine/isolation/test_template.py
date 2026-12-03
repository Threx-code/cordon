"""engine.isolation.template: workers forked from a clean template behave as spawned ones do (each
unit's result or why it has none), and the template's own traps are closed: no worker inherits a
channel to another, interrupts are the parent's, and nothing outlives the parent."""

from __future__ import annotations

import multiprocessing
import os
import signal
import socket
import stat
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from cordon_scanner.engine.isolation.supervisor import Bounds, Reason, Supervisor, Unit, WorkerMain
from cordon_scanner.engine.isolation.template import Template
from support import NoFork


class Planted:
    """What a planted unit does in its worker."""

    @staticmethod
    def setup() -> None:
        return None

    @staticmethod
    def run(item: tuple[str, object]) -> object:
        kind, arg = item
        if kind == "echo":
            return arg
        if kind == "die":
            os._exit(9)
        if kind == "sockets":  # this worker and how many sockets it holds, after a pause so that
            time.sleep(float(arg))  # type: ignore[arg-type]  # the units spread across the workers
            return os.getpid(), Planted.sockets()
        if kind == "pid":
            return os.getpid()
        if kind == "sleep":
            time.sleep(float(arg))  # type: ignore[arg-type]
            return "woke"
        raise AssertionError(kind)

    @staticmethod
    def sockets() -> int:
        """How many sockets this process holds: its descriptors (/proc/self/fd on Linux, /dev/fd on
        macOS, which has no /proc), each asked of the kernel with fstat. Reading /proc's links alone
        failed every unit on macOS, so the test there checked nothing (4 Nov). The standard streams
        (0 to 2) are not counted: they are the host's, inherited by every process, and where the
        host's stdin is itself a socket (a terminal multiplexer, some CI agents) they are not a
        channel the template made."""
        listing = "/proc/self/fd" if Path("/proc/self/fd").is_dir() else "/dev/fd"
        count = 0
        for entry in Path(listing).iterdir():
            try:
                fd = int(entry.name)
                count += fd > 2 and stat.S_ISSOCK(os.fstat(fd).st_mode)
            except (OSError, ValueError):
                continue  # the listing's own descriptor, closed once listed
        return count


class Harness:
    @staticmethod
    def supervisor(
        template: Template, bounds: Bounds | None = None, workers: int = 2
    ) -> Supervisor:
        module = Planted.__module__
        supervisor = Supervisor(
            multiprocessing.get_context("spawn"),
            (f"{module}:Planted.setup", ()),
            f"{module}:Planted.run",
            bounds or Bounds(),
            workers,
        )
        supervisor.template = template
        return supervisor


class TemplateFixtures:
    """Fixtures for the tests in test_template.py; every test class here inherits them."""

    @pytest.fixture
    def template(self):
        started = Template.start(WorkerMain.from_template)
        assert started is not None
        try:
            yield started
        finally:
            started.close()


class TestWorkersFromTheTemplate(TemplateFixtures):
    def test_every_result_comes_back_by_its_index(self, template) -> None:
        if NoFork.here():
            return
        units = [Unit(i, ("echo", i * 3), 1) for i in range(10)]
        assert Harness.supervisor(template, workers=3).run(units).results == {
            i: i * 3 for i in range(10)
        }

    def test_a_worker_that_dies_costs_only_its_unit(self, template) -> None:
        if NoFork.here():
            return
        units = [Unit(0, ("echo", "a"), 1), Unit(1, ("die", None), 1), Unit(2, ("echo", "b"), 1)]
        outcome = Harness.supervisor(template).run(units)
        assert outcome.results == {0: "a", 2: "b"}
        assert outcome.failed == {1: Reason.DIED}

    def test_a_hang_meets_the_backstop_and_is_killed_through_the_template(self, template) -> None:
        if NoFork.here():
            return
        units = [Unit(0, ("sleep", 60), 1), Unit(1, ("echo", "after"), 1)]
        outcome = Harness.supervisor(template, Bounds(cpu_floor=0.5, wall_factor=2.0)).run(units)
        assert outcome.failed == {0: Reason.WALL}
        assert outcome.results == {1: "after"}

    def test_each_worker_holds_one_socket_its_own(self, template) -> None:
        if NoFork.here():
            return
        units = [Unit(i, ("sockets", 0.5), 1) for i in range(4)]
        outcome = Harness.supervisor(template, workers=4).run(units)
        pids = {pid for pid, _ in outcome.results.values()}
        assert len(pids) >= 2, "the units must reach later workers for this to test anything"
        # no channel to the template or another worker, in the last worker forked as in the first
        assert {count for _, count in outcome.results.values()} == {1}

    def test_a_socket_the_host_held_at_the_start_reaches_no_worker(self) -> None:
        """A fork copies every descriptor: a socket the host had open when the template started (a
        connection, another scan's channel) was held by every worker (macOS CI, 5 Nov)."""
        if NoFork.here():
            return
        held = socket.socketpair()
        started = Template.start(WorkerMain.from_template)
        assert started is not None
        try:
            units = [Unit(i, ("sockets", 0.5), 1) for i in range(2)]
            outcome = Harness.supervisor(started, workers=2).run(units)
            assert {count for _, count in outcome.results.values()} == {1}
            held[0].sendall(b"x")  # the host's pair still works: the template's copies were its own
            assert held[1].recv(1) == b"x"
        finally:
            started.close()
            for end in held:
                end.close()

    def test_workers_are_the_template_s_children_not_the_parent_s(self, template) -> None:
        if NoFork.here():
            return
        outcome = Harness.supervisor(template, workers=1).run([Unit(0, ("pid", None), 1)])
        with pytest.raises(ChildProcessError):
            os.waitpid(outcome.results[0], os.WNOHANG)  # not ours to reap


class TestTheTemplateLeavesNothingBehind(TemplateFixtures):
    SCRIPT = textwrap.dedent(
        """
        import time
        from cordon_scanner.engine.isolation.template import Template
        from cordon_scanner.engine.isolation.supervisor import WorkerMain
        def idle(sock):
            time.sleep(600)
        t = Template.start(idle)
        sock, pid = t.fork_worker()
        print(t.pid, pid, flush=True)
        time.sleep(600)
        """
    )

    @staticmethod
    def alive(pid: int) -> bool:
        """Running and not a zombie: from /proc where the platform has it (Linux), else from `ps` (macOS)."""
        if Path("/proc/self/stat").exists():
            try:
                return Path(f"/proc/{pid}/stat").read_text(encoding="ascii").split()[2] != "Z"
            except OSError:
                return False
        state = subprocess.run(
            ["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, check=False
        ).stdout.strip()
        return bool(state) and not state.startswith("Z")

    def test_killing_the_parent_ends_the_template_and_its_workers(self) -> None:
        """Linux holds this with the kernel's PR_SET_PDEATHSIG; macOS has none, and the template ends when its control socket
        closes with the parent: either way the template and its workers are gone within seconds."""
        if NoFork.here():
            return
        script = self.SCRIPT
        parent = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, text=True)
        try:
            template_pid, worker_pid = map(int, parent.stdout.readline().split())  # type: ignore[union-attr]
            assert self.alive(template_pid) and self.alive(worker_pid)
            parent.send_signal(signal.SIGKILL)
            parent.wait()
            # gone within seconds, polled: a single fixed sleep raced a loaded host
            until = time.monotonic() + 10.0
            while time.monotonic() < until and (self.alive(template_pid) or self.alive(worker_pid)):
                time.sleep(0.05)
            assert not self.alive(template_pid)
            assert not self.alive(worker_pid)
        finally:
            parent.kill()
            parent.wait()
            parent.stdout.close()  # type: ignore[union-attr]

    @pytest.mark.skipif(
        not Path("/proc/self/status").exists(),
        reason="only Linux shows another process's ignored signals (/proc); macOS's ps has no such field",
    )
    def test_an_interrupt_is_the_parent_s(self, template) -> None:
        if NoFork.here():
            return
        sock, pid = template.fork_worker()
        try:
            # until the kernel shows SIGINT ignored in both: a fixed sleep raced a loaded host
            for watched in (template.pid, pid):
                assert self.ignores_interrupts(watched), f"{watched} never ignored SIGINT"
            os.kill(template.pid, signal.SIGINT)
            os.kill(pid, signal.SIGINT)
            time.sleep(0.2)
            assert template.alive(pid)[0]
            assert self.alive(template.pid)
        finally:
            sock.close()
            template.kill(pid)
            template.wait(pid)

    alive = staticmethod(alive)

    @staticmethod
    def ignores_interrupts(pid: int, within: float = 10.0) -> bool:
        """Whether `pid`'s ignored-signal mask (SigIgn in /proc/<pid>/status) holds SIGINT, waiting
        up to `within` seconds for it to be set."""
        until = time.monotonic() + within
        while time.monotonic() < until:
            for line in Path(f"/proc/{pid}/status").read_text(encoding="ascii").splitlines():
                if line.startswith("SigIgn:") and int(line.split()[1], 16) & (
                    1 << (signal.SIGINT - 1)
                ):
                    return True
            time.sleep(0.01)
        return False


class TestAChildWhoseParentHasGone:
    """PR_SET_PDEATHSIG is armed only for a parent that ends after it: a parent killed between the fork
    and the `prctl` left the template or its worker reparented and alive (5 of 30 runs of the kill
    test on a loaded host, on the release code as on the branch). After arming, the child checks."""

    def test_a_child_whose_parent_is_not_the_one_that_forked_it_ends(self) -> None:
        """Only Linux arms PR_SET_PDEATHSIG and checks the parent after it; elsewhere the call does nothing and the child runs on."""
        if NoFork.here():
            return
        linux = sys.platform.startswith("linux")
        script = (
            "from cordon_scanner.engine.isolation.template import Lifeline\n"
            "import os\n"
            "Lifeline.die_with_parent(os.getppid() + 1_000_000)\n"
            "print('alive')\n"
        )
        done = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=60
        )
        assert done.returncode == (1 if linux else 0)
        assert ("alive" not in done.stdout) is linux
        assert "Traceback" not in done.stderr, done.stderr

    def test_a_child_whose_parent_is_still_there_runs_on(self) -> None:
        if NoFork.here():
            return
        script = (
            "from cordon_scanner.engine.isolation.template import Lifeline\n"
            "import os\n"
            "Lifeline.die_with_parent(os.getppid())\n"
            "print('alive')\n"
        )
        done = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=60
        )
        assert done.returncode == 0
        assert "alive" in done.stdout


class TestAThreadedHostStillForksItsTemplate:
    """Python 3.15 warns at a fork while another thread is alive; the template is forked from the host
    because it must carry the host's state, and the warning is said in `Template.fork_from_host`."""

    def test_a_threaded_host_s_scan_is_complete_and_uses_its_own_detectors(self, tmp_path) -> None:
        if NoFork.here():
            return
        from cordon_scanner import Scanner
        from cordon_scanner.foundation.config.settings import Config

        (tmp_path / "a.js").write_text("module.exports = 1;\n", encoding="utf-8")
        release = threading.Event()
        other = threading.Thread(target=release.wait, daemon=True)
        other.start()
        try:
            result = Scanner(Config.default().with_overrides(use_cache=False)).scan(tmp_path)
        finally:
            release.set()
            other.join()
        assert result.content_complete, [f.rule_id for f in result.findings]
