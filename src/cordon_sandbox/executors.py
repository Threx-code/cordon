"""Where a detonation step runs: a Linux container (the default, `observe.py`) or one disposable macOS machine.

An ecosystem whose steps need the Apple toolchain (an Xcode build) cannot run in a Linux container. Its `Run.executor` is `"macos"` and its
`Run.mac_steps` are run on a macOS machine made for that one run, behind `Transport`: the interface a macOS runner (a cloned virtual machine on
Apple hardware) implements. Nothing here starts a machine; the transport does, and the isolation it gives is checked before anything runs:

* The machine is cloned from a pinned base image and destroyed after the run, whatever the run did.
* It must have no route out: `Transport.offline()` makes a connection to an outside address and the run is refused unless that fails.
* With no transport configured the result is the named verdict `NOT_RUN`, never a fallback to Linux and never a pass.
"""

from __future__ import annotations

import dataclasses
import shlex
from collections.abc import Sequence
from typing import ClassVar, Final, Protocol

from cordon_sandbox.isolation import IsolationError

NOT_RUN: Final = "not run: no macOS runner is configured"


@dataclasses.dataclass(frozen=True)
class Result:
    status: int
    stdout: str
    stderr: str
    timed_out: bool = False


class Transport(Protocol):
    """One macOS machine at a time, over whatever carries commands to it (an SSH session to a cloned virtual machine)."""

    def provision(self, base_image: str) -> str:
        """A fresh machine cloned from the pinned base image; its handle."""

    def offline(self, machine: str) -> bool:
        """True when a connection from the machine to an outside address fails."""

    def put(self, machine: str, name: str, data: bytes) -> None: ...

    def run(
        self, machine: str, argv: Sequence[str], env: dict[str, str], timeout: int
    ) -> Result: ...

    def destroy(self, machine: str) -> None: ...


@dataclasses.dataclass(frozen=True)
class MacRun:
    ran: bool
    verdict: str
    results: tuple[Result, ...] = ()


class MacExecutor:
    #: The base image every run is cloned from, by digest: a name alone could be moved to another image.
    BASE: ClassVar[str] = "cordon-macos-base@sha256:" + "0" * 64
    STEP_TIMEOUT: ClassVar[int] = 600

    def __init__(self, transport: Transport | None, base_image: str | None = None) -> None:
        self.transport = transport
        self.base_image = base_image or self.BASE

    def run(self, filename: str, data: bytes, steps: Sequence[str], env: dict[str, str]) -> MacRun:
        """The artefact put on a new machine, then each step in order, then the machine destroyed. A step that fails does not stop the next."""
        if self.transport is None:
            return MacRun(False, NOT_RUN)
        if "@sha256:" not in self.base_image:
            raise IsolationError("the macOS base image must be named by digest")
        machine = self.transport.provision(self.base_image)
        try:
            if not self.transport.offline(machine):
                return MacRun(False, "not run: the macOS machine has a route to the outside")
            self.transport.put(machine, filename, data)
            results = tuple(
                self.transport.run(
                    machine,
                    ["/bin/sh", "-c", f"cd ~ && ARTIFACT={shlex.quote(filename)} && {step}"],
                    env,
                    self.STEP_TIMEOUT,
                )
                for step in steps
            )
            return MacRun(True, "ran", results)
        finally:
            self.transport.destroy(machine)
