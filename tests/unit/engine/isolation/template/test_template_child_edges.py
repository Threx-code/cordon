"""The two child sides of the template, run in this process: the fork is replaced by one that answers as the child does, and the exit
by one that raises, so what the child runs is measured and nothing is forked."""

from __future__ import annotations

import os
import socket
from typing import Any

import pytest

from cordon_scanner.engine.isolation import template as module
from cordon_scanner.engine.isolation.template import Lifeline, Template, TemplateMain
from support import NoFork


class Left(BaseException):
    """What the child's exit raises in place of leaving the process."""


class Child:
    """A fork that is the child, and an exit that leaves by raising."""

    @staticmethod
    def become(monkeypatch: pytest.MonkeyPatch) -> list[int]:
        exits: list[int] = []

        def leave(code: int) -> None:
            exits.append(code)
            raise Left

        monkeypatch.setattr(os, "fork", lambda: 0)
        monkeypatch.setattr(os, "_exit", leave)
        monkeypatch.setattr(Lifeline, "die_with_parent", staticmethod(lambda parent: None))
        monkeypatch.setattr(Lifeline, "leave_interrupts_to_the_parent", staticmethod(lambda: None))
        return exits


class TestAWorkerForkedByTheTemplate:
    def test_the_child_runs_the_worker_on_its_socket_and_leaves(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if NoFork.here():
            return
        exits = Child.become(monkeypatch)
        control, other = socket.socketpair()
        ran: list[Any] = []

        def worker(sock: socket.socket) -> None:
            ran.append(sock)
            sock.close()

        try:
            with pytest.raises(Left):
                TemplateMain.fork(control, module.Lines(control), set(), worker)
        finally:
            control.close()
            other.close()
        assert len(ran) == 1
        assert exits == [0]


class TestTheTemplateStartedInTheChild:
    def test_the_child_serves_the_worker_main_and_never_returns(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if NoFork.here():
            return
        served: list[Any] = []

        def serve(sock: socket.socket, worker_main: Any, parent: int) -> None:
            served.append((worker_main, parent))
            sock.close()
            raise Left

        monkeypatch.setattr(Template, "fork_from_host", staticmethod(lambda: 0))
        monkeypatch.setattr(TemplateMain, "serve", staticmethod(serve))
        with pytest.raises(Left):
            Template.start("the worker main")
        assert served == [("the worker main", os.getpid())]


class TestTheParentsSideOfAFork:
    def test_the_child_s_pid_is_kept_and_the_workers_end_of_the_pair_is_closed_here(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if NoFork.here():
            return
        monkeypatch.setattr(os, "fork", lambda: 4242)
        control, other = socket.socketpair()
        children: set[int] = set()
        try:
            TemplateMain.fork(control, module.Lines(control), children, lambda sock: None)
        finally:
            control.close()
            other.close()
        assert children == {4242}

    def test_the_template_s_own_fork_is_the_hosts_fork(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if NoFork.here():
            return
        monkeypatch.setattr(os, "fork", lambda: 77)
        assert Template.fork_from_host() == 77

    def test_a_platform_that_cannot_fork_has_no_template(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Template, "available", staticmethod(lambda: False))
        assert Template.start(lambda sock: None) is None
