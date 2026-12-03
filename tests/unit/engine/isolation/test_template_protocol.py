"""The template's control stream and what it tells the parent of a worker: a fate read as alive or an
exit code, an answer that is out of step or refused, workers ended when the template is."""

from __future__ import annotations

import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from cordon_scanner.engine.isolation import template as template_module
from cordon_scanner.engine.isolation.template import Lifeline, Lines, Template, TemplateMain
from cordon_scanner.foundation.files.spill import Spill
from support import NoFork


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def idle(_sock: socket.socket) -> None:
        time.sleep(120)

    @staticmethod
    def gone(pid: int) -> bool:
        """Whether the process has ended (a zombie not yet reaped counts as ended)."""
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if not Spill.running(pid):  # portable: never signal 0, which is Ctrl+C on Windows
                return True
            try:
                if os.waitpid(pid, os.WNOHANG)[0] == pid:
                    return True
            except ChildProcessError:
                pass
            time.sleep(0.05)
        return False

    @staticmethod
    def _is_socket(fd: int) -> bool:
        import stat

        return stat.S_ISSOCK(os.fstat(fd).st_mode)


class TestTheControlStream:
    def test_lines_are_read_one_at_a_time_across_chunks(self) -> None:
        if NoFork.here():
            return
        near, far = socket.socketpair()
        lines = Lines(near)
        far.sendall(b"one\ntw")
        far.sendall(b"o\n")
        assert lines.read() == "one"
        assert lines.read() == "two"
        far.close()
        assert lines.read() is None
        near.close()

    def test_a_line_is_written_with_its_newline(self) -> None:
        if NoFork.here():
            return
        near, far = socket.socketpair()
        Lines(near).write("F")
        assert far.recv(10) == b"F\n"
        near.close()
        far.close()


class TestAWorkersFate:
    @staticmethod
    def child(code: int | None = None) -> int:
        pid = Template.fork_from_host()
        if pid == 0:
            if code is not None:
                os._exit(code)
            time.sleep(120)
            os._exit(0)
        return pid

    def test_a_pid_the_template_did_not_fork_has_exited_zero(self) -> None:
        if NoFork.here():
            return
        assert TemplateMain.status(999_999, set(), block=False) == "exit 0"

    def test_a_worker_that_is_running_is_alive_until_it_is_ended(self) -> None:
        if NoFork.here():
            return
        pid = self.child()
        children = {pid}
        try:
            assert TemplateMain.poll(pid, children) == "alive"
            assert pid in children
        finally:
            os.kill(pid, signal.SIGKILL)
        assert TemplateMain.status(pid, children, block=True) == "exit -9"
        assert pid not in children

    def test_a_worker_that_exited_reports_its_code(self) -> None:
        if NoFork.here():
            return
        pid = self.child(code=3)
        children = {pid}
        assert TemplateMain.status(pid, children, block=True) == "exit 3"
        assert children == set()

    def test_a_worker_reaped_elsewhere_is_forgotten_as_exited_zero(self) -> None:
        if NoFork.here():
            return
        pid = self.child(code=0)
        os.waitpid(pid, 0)
        children = {pid}
        assert TemplateMain.status(pid, children, block=False) == "exit 0"
        assert children == set()


class TestAnswers:
    def test_an_answer_is_alive_an_exit_code_or_nothing_known(self) -> None:
        if NoFork.here():
            return
        assert Template.answer("alive") == (True, None)
        assert Template.answer("exit 3") == (False, 3)
        assert Template.answer("exit -9") == (False, -9)
        assert Template.answer(None) == (False, None)
        assert Template.answer("garbled") == (False, None)

    def test_a_platform_that_cannot_fork_has_no_template(self, monkeypatch) -> None:
        if NoFork.here():
            return
        monkeypatch.setattr(Template, "available", staticmethod(lambda: False))
        assert Template.start(Kit.idle) is None


class TestAnAnswerThatIsWrong:
    @staticmethod
    def pair() -> tuple[Template, socket.socket]:
        near, far = socket.socketpair()
        return Template(near, 999_999), far

    def test_an_answer_that_is_not_a_worker_is_refused_and_descriptors_closed(self) -> None:
        if NoFork.here():
            return
        template, far = self.pair()
        spare_near, spare_far = socket.socketpair()

        def answer() -> None:
            far.recv(10)
            socket.send_fds(far, [b"no\n"], [spare_near.fileno()])

        threading.Thread(target=answer, daemon=True).start()
        with pytest.raises(OSError, match="did not fork a worker"):
            template.fork_worker()
        template.control.close()
        spare_far.close()
        spare_near.close()
        far.close()

    def test_an_answer_with_no_socket_is_refused(self) -> None:
        if NoFork.here():
            return
        template, far = self.pair()

        def answer() -> None:
            far.recv(10)
            far.sendall(b"W 12\n")

        threading.Thread(target=answer, daemon=True).start()
        with pytest.raises(OSError, match="did not fork a worker"):
            template.fork_worker()
        template.control.close()
        far.close()

    def test_a_stream_with_bytes_left_over_is_out_of_step(self) -> None:
        if NoFork.here():
            return
        template, far = self.pair()
        template.lines.buffer = b"stale"
        with pytest.raises(OSError, match="out of step"):
            template.fork_worker()
        template.control.close()
        far.close()

    def test_closing_a_template_that_is_already_gone_is_not_an_error(self) -> None:
        if NoFork.here():
            return
        template, far = self.pair()
        far.close()
        template.control.close()
        template.close()


class TestWorkersAndTheirTemplate:
    def test_a_worker_is_alive_then_ended_and_its_code_is_read(self) -> None:
        if NoFork.here():
            return
        template = Template.start(Kit.idle)
        assert template is not None
        try:
            sock, pid = template.fork_worker()
            assert template.alive(pid) == (True, None)
            template.kill(pid)
            assert template.wait(pid) == -9
            assert template.alive(pid) == (False, 0)
            template.kill(424242)  # a pid that is not its own is never signalled
            sock.close()
        finally:
            template.close()

    def test_ending_the_template_ends_the_workers_it_forked(self) -> None:
        if NoFork.here():
            return
        template = Template.start(Kit.idle)
        assert template is not None
        sock, pid = template.fork_worker()
        other, second = template.fork_worker()
        template.close()
        assert Kit.gone(pid) and Kit.gone(second)
        sock.close()
        other.close()

    def test_a_template_whose_control_stream_closes_ends_its_workers(self) -> None:
        if NoFork.here():
            return
        template = Template.start(Kit.idle)
        assert template is not None
        sock, pid = template.fork_worker()
        template.control.close()
        assert Kit.gone(pid)
        sock.close()
        assert os.waitpid(template.pid, 0)[0] == template.pid


class TestWhatAForkedChildKeeps:
    def test_a_child_whose_parent_is_not_the_one_named_ends_itself(self) -> None:
        """Linux arms the kernel's signal for a dead parent and a child named for another parent ends itself (exit 1). Off Linux no
        such signal exists (`Lifeline.die_with_parent` returns at once: the template ends by its control socket closing), so the
        child carries on and exits 0."""
        if NoFork.here():
            return
        pid = Template.fork_from_host()
        if pid == 0:
            Lifeline.die_with_parent(os.getppid() + 1)
            os._exit(0)
        _, status = os.waitpid(pid, 0)
        assert os.WEXITSTATUS(status) == (1 if sys.platform.startswith("linux") else 0)

    def test_where_the_kernel_offers_no_such_signal_nothing_is_armed(self, monkeypatch) -> None:
        if NoFork.here():
            return
        monkeypatch.setattr(template_module, "sys", SimpleNamespace(platform="darwin"))
        Lifeline.die_with_parent(os.getppid() + 1)

    def test_a_listing_of_descriptors_that_cannot_be_read_leaves_them_alone(
        self, monkeypatch
    ) -> None:
        if NoFork.here():
            return
        near, far = socket.socketpair()

        def refuse(self):
            raise OSError("no listing")

        monkeypatch.setattr(Path, "iterdir", refuse)
        TemplateMain.close_inherited_sockets(near)
        assert near.fileno() != -1
        far.sendall(b"x")
        assert near.recv(1) == b"x"
        near.close()
        far.close()

    def test_a_socket_the_host_held_is_replaced_by_the_null_device(self) -> None:
        if NoFork.here():
            return
        held_near, held_far = socket.socketpair()
        control_near, control_far = socket.socketpair()
        reader, writer = os.pipe()
        pid = Template.fork_from_host()
        if pid == 0:
            os.close(reader)
            TemplateMain.close_inherited_sockets(control_near)
            report = []
            for sock in (held_near, control_near):
                try:
                    os.fstat(sock.fileno())
                    report.append(b"S" if Kit._is_socket(sock.fileno()) else b"N")
                except OSError:
                    report.append(b"X")
            os.write(writer, b"".join(report))
            os._exit(0)
        os.close(writer)
        os.waitpid(pid, 0)
        seen = os.read(reader, 8)
        os.close(reader)
        for sock in (held_near, held_far, control_near, control_far):
            sock.close()
        assert seen == b"NS"
