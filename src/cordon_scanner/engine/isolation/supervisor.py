"""Units of work run in supervised worker processes, one at a time each, so a unit that exhausts
memory or CPU costs that unit and nothing else (item 28, detector isolation).

A worker is started with spawn or forkserver (`ParallelScanner.start_context`), never forked from
this process, runs a setup function once, then takes one unit at a time down its pipe and answers
with its result. What it may use is bounded where the platform enforces it: address space by
RLIMIT_AS, and each unit's CPU by RLIMIT_CPU (its soft limit raised to the CPU used so far plus the
unit's budget before each unit, so a runaway unit is ended by the kernel with SIGXCPU, inside C code
too). A wall clock far above the CPU budget is the backstop for a unit that hangs without burning
CPU, and on a platform with no CPU limit.

A worker that dies, or is ended, takes only the unit in hand. That unit is run again once, alone:
dispatch is paused until nothing else is in flight, and it gets a fresh worker under the same bounds.
Which process the kernel's out-of-memory killer picks depends on what else runs beside it, so a unit
that died only in company keeps its result; one that dies alone is reported, with why, and never
passes. Results are keyed by the unit's index, so the caller restores input order.
"""

from __future__ import annotations

import contextlib
import faulthandler
import importlib
import math
import multiprocessing
import multiprocessing.connection
import os
import shutil
import signal
import tempfile
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.engine.isolation.platform_limits import Footprint, JobLimits
from cordon_scanner.foundation.errors import CordonError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable
    from multiprocessing.connection import Connection
    from multiprocessing.context import BaseContext

    from cordon_scanner.engine.isolation.template import Template

#: A worker's exit status when an allocation past its memory limit raised MemoryError in a unit.
MEMORY_EXIT = 86


class Reason:
    """Why a unit has no result: the words a report names it by."""

    MEMORY = "memory"  # MemoryError past the worker's address-space limit
    CPU = "cpu"  # the unit's CPU budget: SIGXCPU, or Windows' Job Object limit (`past_cpu_budget`)
    WALL = "wall"  # the wall-clock backstop: a unit that hangs without burning CPU
    DIED = "died"  # any other end: killed (the out-of-memory killer's SIGKILL), crashed
    FAILED = "failed"  # the unit raised: its exception's type and message follow, after ": "
    # no worker could start here, so the unit never ran; why follows, after ": "
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class Bounds:
    """What one worker may use. `memory_bytes` 0 sets no address-space limit; a unit's CPU budget is
    `max(cpu_floor, cpu_per_byte * size)` seconds, and its wall backstop `wall_factor` times that,
    never past `wall_ceiling`: with no scan deadline, a 300 MB archive's backstop was many hours, and a
    hung expander must be a gap in bounded time (outer-layer review of 6b441f3a)."""

    memory_bytes: int = 0
    cpu_floor: float = 30.0
    cpu_per_byte: float = 0.0
    wall_factor: float = 10.0
    wall_ceiling: float = 4 * 3600.0

    def cpu_budget(self, size: int) -> float:
        return max(self.cpu_floor, self.cpu_per_byte * size)

    def wall_budget(self, size: int) -> float:
        return min(self.wall_factor * self.cpu_budget(size), max(self.wall_ceiling, self.cpu_floor))


@dataclass(frozen=True, slots=True)
class Unit:
    """One unit of work: its index (input order), what the work function receives, its size."""

    index: int
    item: Any
    size: int


@dataclass(slots=True)
class Outcome:
    """What a supervised run produced: each unit's result by index, each unit with none and why,
    and what the workers recorded of the isolation they ran under."""

    results: dict[int, Any] = field(default_factory=dict)
    failed: dict[int, str] = field(default_factory=dict)
    isolation: dict[str, str] = field(default_factory=dict)
    #: Units never given to a worker because the deadline had passed first, or running when it
    #: passed and ended at it (item 64): unexamined either way.
    unstarted: list[int] = field(default_factory=list)


class IsolationUnavailable(CordonError):
    """No worker could be started: the work was not run anywhere. A scanner error (exit 2), never a
    note: a scan that examined nothing must not pass, and no content caused it (review 28)."""


class TemplateProcess:
    """A worker the template forked, seen as the supervisor sees a `multiprocessing.Process`: the
    template is its parent, so it answers whether the worker lives, and how it ended, and kills it."""

    def __init__(self, template: Template, pid: int, conn: Connection) -> None:
        self.template, self.pid, self.conn = template, pid, conn
        self.exitcode: int | None = None

    @property
    def sentinel(self) -> Connection:
        return self.conn  # end-of-file when the worker ends

    def is_alive(self) -> bool:
        if self.exitcode is not None:
            return False
        alive, code = self.template.alive(self.pid)
        if not alive:
            self.exitcode = 0 if code is None else code
        return alive

    def kill(self) -> None:
        self.template.kill(self.pid)

    def join(self, timeout: float | None = None) -> None:
        if self.exitcode is None:
            code = self.template.wait(self.pid)
            self.exitcode = 0 if code is None else code


class Worker:
    """One supervised process and the unit it holds: spawned, or forked by the scan's template."""

    #: Seconds a worker has to say it is ready. One that has not by then ends as a worker that
    #: ended before it was ready: tried once more, and a scan none can start is a scanner error.
    #: Without it a worker hung before it was ready, holding no unit, was waited for without a
    #: timeout (macOS CI: a one-file scan spent its whole 900 s budget).
    START_BACKSTOP: ClassVar[float] = 120.0

    #: Seconds before the backstop at which a worker not yet ready writes its threads' stacks
    #: (`StartStacks`), so the error that follows says where it hung.
    STACKS_BEFORE: ClassVar[float] = 5.0

    def __init__(self, context: BaseContext, setup: tuple[str, tuple[Any, ...]], work: str,
                 bounds: Bounds, template: Template | None = None,
                 stacks: str | None = None, backstop: float | None = None,
                 attempt: int = 0) -> None:  # fmt: skip
        #: This worker's own start backstop: the class's, or a longer one when many were starting at once.
        self.backstop = Worker.START_BACKSTOP if backstop is None else backstop
        #: 0 for a worker started first, 1 for the one that replaced a worker that did not become ready.
        self.attempt = attempt
        self.process: Any
        if template is not None:
            sock, pid = template.fork_worker()
            self.conn: Connection = multiprocessing.connection.Connection(sock.detach())
            # forked before they existed: its first message. A worker already gone is seen as one
            # that ended before it was ready, not as an error here.
            with contextlib.suppress(OSError):
                self.conn.send((setup, work, bounds, self.stacks_at(stacks, self.backstop)))
            self.process = TemplateProcess(template, pid, self.conn)
        else:
            ours, theirs = context.Pipe()
            self.conn = ours
            self.process = context.Process(  # type: ignore[attr-defined]  # spawn and forkserver have it
                target=WorkerMain.run,
                args=(theirs, setup, work, bounds, self.stacks_at(stacks, self.backstop)),
                daemon=True,
            )
            self.process.start()
            theirs.close()
        self.ready, self.started_at = False, time.monotonic()
        #: macOS: the footprint past which the parent ends this worker (S8); None where the kernel
        #: holds the memory bound itself, or none is set.
        self.footprint_limit: int | None = None
        self.unit: Unit | None = None
        self.given_at = 0.0
        #: The CPU budget of the unit it holds, and (Windows) its user time as it took that unit:
        #: what `past_cpu_budget` compares a death with.
        self.cpu_given = 0.0
        self.user_at_give: int | None = None

    @staticmethod
    def stacks_at(directory: str | None, backstop: float | None = None) -> tuple[str, float] | None:
        """Where and when a worker not ready writes its stacks: before the backstop, by
        `STACKS_BEFORE` or a quarter of it, whichever is less. The time is a wall-clock deadline
        counted from now, when the supervisor starts the worker, so the seconds the worker takes
        to start and import before it arms the dump do not push the dump past the backstop."""
        if directory is None:
            return None
        backstop = Worker.START_BACKSTOP if backstop is None else backstop
        return directory, time.time() + backstop - min(Worker.STACKS_BEFORE, backstop / 4)

    def stacks(self, directory: str | None) -> str:
        """The threads' stacks this worker wrote while not ready, or "": read once and removed, so a later worker that
        is given the same pid never reads them as its own. Paths are cut to what follows `site-packages/` or the
        package's own folder, so no home directory or user name reaches an error, a log or a report."""
        if directory is None:
            return ""
        path = Path(directory) / f"{self.process.pid}.stack"
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        with contextlib.suppress(OSError):
            path.unlink()
        return StartStacks.redacted(text)[-4000:].strip()

    def give(self, unit: Unit, bounds: Bounds) -> None:
        self.unit, self.given_at = unit, time.monotonic()
        self.cpu_given = bounds.cpu_budget(unit.size)
        # Read before the unit is sent, so before the worker sets its limit from its own user time:
        # what it uses past this reading is at least what it used past its limit's base.
        self.user_at_give = (
            JobLimits.user_time_of(self.process.sentinel) if os.name == "nt" else None
        )
        self.conn.send((unit.index, unit.item, self.cpu_given))

    def overdue(self, bounds: Bounds, now: float) -> bool:
        if not self.ready:
            return now - self.started_at > self.backstop
        return self.unit is not None and now - self.given_at > bounds.wall_budget(self.unit.size)

    def due(self, bounds: Bounds, now: float) -> float | None:
        """Seconds until `overdue`; None while it waits for no backstop (ready, holding nothing)."""
        if not self.ready:
            return self.started_at + self.backstop - now
        if self.unit is not None:
            return self.given_at + bounds.wall_budget(self.unit.size) - now
        return None

    def over_memory(self) -> bool:
        """macOS: busy, and past its footprint budget."""
        if self.footprint_limit is None or self.unit is None:
            return False
        footprint = Footprint.of(self.process.pid)
        return footprint is not None and footprint > self.footprint_limit

    @staticmethod
    def never_ready(worker: Worker, *, ended: bool) -> str:
        """Why no worker could start, from the last one tried. `ended`: the supervisor ended it, a
        worker still alive at the start backstop, rather than it ending by itself. Both show as
        SIGKILL (exit -9) once it is gone, so the message says which, and when: macOS CI's "died,
        exit -9" could not tell a worker hung at its start from one the system killed."""
        after = f"{time.monotonic() - worker.started_at:.0f} s after it started"
        how = (
            f"no ready message within {worker.backstop:.0f} s, ended by the start backstop"
            if ended
            else f"{worker.reason()}, exit {worker.process.exitcode}"
        )
        return f"no worker could start: it ended before it was ready ({how}, {after})"

    def end(self) -> None:
        if self.process.is_alive():
            self.process.kill()
        self.process.join(5)
        self.conn.close()

    def reason(self) -> str:
        code = self.process.exitcode
        if code == MEMORY_EXIT:
            return Reason.MEMORY
        # SIGXCPU only where the platform has it: the old fallback, `-getattr(signal, "SIGXCPU", -1)`,
        # was 1 on Windows, so every worker there that exited with code 1 -- an ordinary failure --
        # was reported as a unit past its CPU budget (Windows CI).
        sigxcpu = getattr(signal, "SIGXCPU", None)
        if (sigxcpu is not None and code == -sigxcpu) or self.past_cpu_budget():
            return Reason.CPU
        return Reason.DIED

    def past_cpu_budget(self) -> bool:
        """Windows: it ended holding a unit that had used its whole CPU budget, which is the Job
        Object's per-process time limit ending it (`JobLimits.cpu_for_next`). Read from its user
        time, what the system documents checking; the exit code it then gives is not documented,
        and on Windows CI it was not ERROR_NOT_ENOUGH_QUOTA. False elsewhere, where
        SIGXCPU says it."""
        if self.user_at_give is None or self.unit is None:
            return False
        used = JobLimits.user_time_of(self.process.sentinel)
        return used is not None and used - self.user_at_give >= self.cpu_given * JobLimits.TICKS


class WorkerMain:
    """What runs inside a worker process."""

    #: Set in a worker's environment as it starts, so code that would start processes of its own
    #: can tell it is inside one (`RulePool.wanted`): a process a worker spawned is not the
    #: supervisor's to bound, kill or reap, and outlives the worker it came from.
    INSIDE: ClassVar[str] = "CORDON_ISOLATED_WORKER"

    @staticmethod
    def from_template(sock: Any) -> None:
        """A worker the template forked: its setup, work and bounds arrive first on its socket."""
        conn = multiprocessing.connection.Connection(sock.detach())
        setup, work, bounds, stacks = conn.recv()
        WorkerMain.run(conn, setup, work, bounds, stacks)

    @staticmethod
    def resolve(name: str) -> Callable[..., Any]:
        module, _, attribute = name.partition(":")
        target: Any = importlib.import_module(module)
        for part in attribute.split("."):
            target = getattr(target, part)
        return target  # type: ignore[no-any-return]

    @staticmethod
    def run(
        conn: Connection,
        setup: tuple[str, tuple[Any, ...]],
        work: str,
        bounds: Bounds,
        stacks: tuple[str, float] | None = None,
    ) -> None:
        os.environ[WorkerMain.INSIDE] = "1"
        armed = StartStacks.arm(stacks)
        # A spawned worker is daemonic, so its parent ends it at exit, and a daemonic process may
        # not start processes: a detector's nested scan (an MCP server's installed copy,
        # `ScanContext.nested_scan`) starts its own workers. The worker clears the flag on itself:
        # on Windows the MCP package check failed on every file ("daemonic processes are not
        # allowed to have children"). Spawned non-daemonic instead, they are joined, not
        # ended, when their parent exits; the Windows test job ended interrupted at its exit.
        multiprocessing.current_process().daemon = False
        isolation = Limits.apply(bounds)
        WorkerMain.resolve(setup[0])(*setup[1])
        run = WorkerMain.resolve(work)
        StartStacks.disarm(armed)
        conn.send(("ready", isolation))
        while True:
            message = conn.recv()
            if message is None:
                return
            index, item, cpu_budget = message
            Limits.cpu_for_next(cpu_budget)
            try:
                result = run(item)
            except MemoryError:
                # Past the address-space limit: the unit is reported, and this process, whose
                # state a failed allocation may have left anywhere, is not used again.
                os._exit(MEMORY_EXIT)
            except Exception as exc:  # noqa: BLE001 - any exception costs the unit, named, not the scan
                # An ordinary exception leaves the process sound: the unit is reported with what
                # raised, and the worker takes the next one.
                Limits.cpu_release()
                conn.send(("failed", index, f"{Reason.FAILED}: {type(exc).__name__}: {exc}"[:500]))
                continue
            # Released before the worker waits for its next unit: an idle worker is never ended for
            # the CPU the unit before used.
            Limits.cpu_release()
            conn.send(("done", index, result))


class StartStacks:
    """A worker's threads written to `<directory>/<pid>.stack` if it is still not ready shortly
    before the start backstop kills it: without them, a run where no worker could start ends in
    "exit -9" and nothing else. Python's own `faulthandler` writes them from a signal handler
    (POSIX: a real-time timer's SIGALRM) or its watchdog thread (Windows), so a worker stuck in C
    code or a lock still says where. The file is the worker's own, created exclusively in the
    supervisor's private directory; disarmed and removed once the worker is ready.

    Never `faulthandler.dump_traceback_later` where a worker can be forked: a host that armed it
    (pytest's `faulthandler_timeout` does in every test; any application may) holds its watchdog's
    lock in a thread the fork does not copy, and arming or cancelling it in the child waits on that
    lock forever. Every worker then hung before it was ready until the start backstop ended it, and
    a scan of three files took eight minutes and lost its units."""

    #: The folders after which a traceback path is kept: what an installation holds, never where it is installed.
    KEEP_AFTER = ("/site-packages/", "/dist-packages/", "/cordon_scanner/")
    #: The signal the start timer raises (POSIX); None where there is none, and the watchdog thread is used.
    TIMER_SIGNAL: ClassVar[int | None] = (
        getattr(signal, "SIGALRM", None) if hasattr(signal, "setitimer") else None
    )

    @classmethod
    def _dump_after(cls, seconds: float, handle: Any) -> Any:
        """The threads written to `handle` in `seconds`; what `_cancel` needs to undo it."""
        if cls.TIMER_SIGNAL is None:
            faulthandler.dump_traceback_later(seconds, repeat=False, file=handle)
            return None
        faulthandler.register(cls.TIMER_SIGNAL, file=handle, all_threads=True, chain=False)
        return signal.setitimer(signal.ITIMER_REAL, seconds), time.monotonic()

    @classmethod
    def _cancel(cls, previous: Any) -> None:
        """The timer `_dump_after` set, ended; a real-time timer the process had before, set again for what it had
        left (one already due falls due at once)."""
        if cls.TIMER_SIGNAL is None:
            faulthandler.cancel_dump_traceback_later()
            return
        signal.setitimer(signal.ITIMER_REAL, 0)
        faulthandler.unregister(cls.TIMER_SIGNAL)
        (delay, interval), since = previous
        if delay > 0:
            left = max(delay - (time.monotonic() - since), 0.001)
            signal.setitimer(signal.ITIMER_REAL, left, interval)

    @classmethod
    def redacted(cls, text: str) -> str:
        """`text` with every absolute path cut: a traceback path to what follows the installation folder, any other
        to its last part. Plain string work, no pattern, so a long dump costs one pass."""
        return "\n".join(
            " ".join(cls._cut(word) for word in line.split(" ")) for line in text.split("\n")
        )

    @classmethod
    def _cut(cls, word: str) -> str:
        quote = word[:1] if word[:1] in "\"'" else ""
        body = word[len(quote) :]
        if not body.startswith("/"):
            return word
        for marker in cls.KEEP_AFTER:
            at = body.rfind(marker)
            if at >= 0:
                kept = body[at + len(marker) :]
                return quote + (f"cordon_scanner/{kept}" if marker == "/cordon_scanner/" else kept)
        return quote + body.rsplit("/", 1)[-1]

    @classmethod
    def arm(cls, stacks: tuple[str, float] | None) -> tuple[Any, Path, Any] | None:
        if stacks is None:
            return None
        directory, deadline = stacks
        path = Path(directory) / f"{os.getpid()}.stack"
        # A file of this name is a dead worker's whose pid this one was given (a live one holds its pid): it is not
        # this worker's, so it goes before this worker writes its own.
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_BINARY", 0)
        )
        try:
            handle = os.fdopen(os.open(path, flags, 0o600), "w", encoding="utf-8")
        except OSError:
            return None  # no stacks then, and the worker starts as before
        # Never later than the start backstop from now: the deadline was read on the supervisor's clock, and a worker
        # spawned fresh (Windows) reads its own, which a test may have moved; Windows also refuses a timeout past about
        # 49 days. A dump after the backstop could not help: the worker is ended by then.
        previous = cls._dump_after(
            min(max(deadline - time.time(), 0.1), Worker.START_BACKSTOP), handle
        )
        return handle, path, previous

    @classmethod
    def disarm(cls, armed: tuple[Any, Path, Any] | None) -> None:
        if armed is None:
            return
        handle, path, previous = armed
        cls._cancel(previous)
        handle.close()
        with contextlib.suppress(OSError):
            path.unlink()


class Limits:
    """The bounds a worker applies to itself, and what it recorded of them."""

    @staticmethod
    def apply(bounds: Bounds) -> dict[str, str]:
        recorded = {"memory_limit": "not_enforced", "cpu_limit": "not_enforced"}
        try:
            import resource
        except ImportError:  # Windows: no rlimits; a Job Object holds memory and CPU (S8)
            from cordon_scanner.engine.isolation.platform_limits import JobLimits

            if JobLimits.apply(bounds.memory_bytes):
                recorded["memory_limit"] = "enforced"
            if JobLimits.held():
                recorded["cpu_limit"] = "enforced"
            return recorded
        if bounds.memory_bytes > 0:
            try:
                _, hard = resource.getrlimit(resource.RLIMIT_AS)
                # The budget is what the worker may add to the address space it was forked with:
                # RLIMIT_AS counts every mapping, the parent's included, so a host process over the
                # budget (an MCP server, a library caller, a test runner grown large) had every
                # worker fail at once and every scan end incomplete, whatever it read.
                wanted = Limits.address_space() + bounds.memory_bytes
                limit = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
                resource.setrlimit(resource.RLIMIT_AS, (limit, hard))
                if resource.getrlimit(resource.RLIMIT_AS)[0] == limit:
                    recorded["memory_limit"] = "enforced"
            except (ValueError, OSError):
                pass  # macOS accepts no lower RLIMIT_AS than it has: recorded as not enforced
        if hasattr(resource, "RLIMIT_CPU") and hasattr(signal, "SIGXCPU"):
            recorded["cpu_limit"] = "enforced"
        # SIGXCPU's default action dumps core: a unit ended on its CPU budget must leave no core
        # file (the size of the worker's memory) behind in the directory it ran in.
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(
                resource.RLIMIT_CORE, (0, resource.getrlimit(resource.RLIMIT_CORE)[1])
            )
        recorded["oom_first"] = Limits.killed_first()
        return recorded

    @staticmethod
    def address_space() -> int:
        """This process's address space in bytes (Linux's /proc/self/statm), or 0 where unknown."""
        try:
            pages = int(Path("/proc/self/statm").read_text(encoding="ascii").split()[0])
        except (OSError, ValueError, IndexError):
            return 0
        return pages * os.sysconf("SC_PAGE_SIZE")

    #: Where Linux reads how readily the out-of-memory killer picks this process (-1000 to 1000).
    OOM_SCORE: ClassVar[str] = "/proc/self/oom_score_adj"

    @staticmethod
    def killed_first() -> str:
        """This worker made the out-of-memory killer's first choice (note 80): when the memory the
        scan is given runs out, the kernel ends a worker -- whose unit the supervisor runs again
        alone, then reports as a named gap -- never the scan's own process, which held every result
        and was killed with no report (exit 137). Raising one's own score needs no privilege.
        "enforced" where Linux has the knob, else "not_enforced"."""
        try:
            Path(Limits.OOM_SCORE).write_text("1000", encoding="ascii")
        except OSError:
            return "not_enforced"
        return "enforced"

    @staticmethod
    def cpu_for_next(budget: float) -> None:
        """RLIMIT_CPU's soft limit set to the CPU this process has used plus `budget`, rounded up:
        past it, the kernel ends the unit with SIGXCPU, whose default action (end the process) no
        code here replaces. Only the soft limit is set: an unprivileged process cannot raise a hard
        limit it lowered, so lowering it once would cap every later unit. A budget past the hard
        limit is not set at all; the wall backstop still bounds that unit.

        CPU time is the same for a unit from run to run on one machine whatever else runs, which is
        what makes it the budget; it differs between machines, and the budget's headroom (10 times
        a measured rate) keeps a two to three times slower runner from reaching it on a benign unit.
        """
        try:
            import resource
        except ImportError:
            from cordon_scanner.engine.isolation.platform_limits import JobLimits

            JobLimits.cpu_for_next(budget)
            return
        if not hasattr(resource, "RLIMIT_CPU"):
            return
        usage = resource.getrusage(resource.RUSAGE_SELF)
        soft = math.ceil(usage.ru_utime + usage.ru_stime + budget) + 1
        _, hard = resource.getrlimit(resource.RLIMIT_CPU)
        if hard != resource.RLIM_INFINITY and soft > hard:
            return
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_CPU, (soft, hard))

    @staticmethod
    def cpu_release() -> None:
        """RLIMIT_CPU's soft limit back to its hard limit, between units."""
        try:
            import resource
        except ImportError:
            from cordon_scanner.engine.isolation.platform_limits import JobLimits

            JobLimits.cpu_release()
            return
        if not hasattr(resource, "RLIMIT_CPU"):
            return
        _, hard = resource.getrlimit(resource.RLIMIT_CPU)
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_CPU, (hard, hard))


class Supervisor:
    """Runs units across up to `workers` supervised processes: each unit's result, or why it has
    none, by its index."""

    #: The longest one wait for a worker's answer lasts before the backstops are read again.
    MAX_WAIT: ClassVar[float] = 3600.0

    def __init__(self, context: BaseContext, setup: tuple[str, tuple[Any, ...]], work: str,
                 bounds: Bounds, workers: int, *, deadline: float | None = None,
                 on_result: Callable[[int, Any], None] | None = None) -> None:  # fmt: skip
        """`deadline`, a `time.monotonic()` reading: no unit is given to a worker after it (those
        go to `Outcome.unstarted`); one already running finishes. `on_result` is called in this
        process with each unit's index and result as it arrives."""
        self.context, self.setup, self.work, self.bounds = context, setup, work, bounds
        self.workers = max(1, workers)
        self.deadline, self.on_result = deadline, on_result
        #: What the deadline is read against: `time.monotonic`, the clock `deadline` is a reading
        #: of. A test drives the deadline through it, never through the host's speed.
        self.clock: Callable[[], float] = time.monotonic
        #: The scan's template (`template.Template`), forking each worker; None to spawn them.
        self.template: Template | None = None
        self.outcome = Outcome()
        self.retry: list[Unit] = []
        #: This run's private directory for `StartStacks`, removed when the run ends.
        self._stacks: str | None = None

    def run(self, units: Iterable[Unit]) -> Outcome:
        queue = deque(units)
        if not queue:
            return self.outcome
        with contextlib.suppress(OSError):
            self._stacks = tempfile.mkdtemp(prefix="cordon-start-")
        try:
            pool = [self._start() for _ in range(min(self.workers, len(queue)))]
            self._drain(pool, queue, retried=False)
            # Each unit that died in company, once more, alone: nothing else in flight beside it.
            for unit in self.retry:
                self._drain([self._start()], deque([unit]), retried=True)
        finally:
            if self._stacks is not None:
                shutil.rmtree(self._stacks, ignore_errors=True)
                self._stacks = None
        return self.outcome

    #: The most a start backstop is scaled by: a worker started again, when others were starting beside it, waits this many times
    #: the backstop at most (a loaded machine starts them slowly; a machine that cannot start them at all is still found out).
    START_SCALE_MAX: ClassVar[int] = 4
    #: How many times one worker slot is replaced when its worker never became ready; after that the slot is dropped.
    MAX_START_ATTEMPTS: ClassVar[int] = 2

    def _start(self, scale: int = 1, attempt: int = 0) -> Worker:
        backstop = Worker.START_BACKSTOP * max(1, min(scale, self.START_SCALE_MAX))
        return Worker(
            self.context,
            self.setup,
            self.work,
            self.bounds,
            self.template,
            self._stacks,
            backstop,
            attempt,
        )

    def run_or_lose(self, units: Iterable[Unit]) -> Outcome:
        """`run`, except that a run in which no worker could start (`IsolationUnavailable`) is reported, not raised: every unit it did not run is
        lost (`Reason.UNAVAILABLE`, the cause after ": "), and none is read in this process (the parent never parses scanned content). The
        scan ends incomplete naming each file, which the default policy blocks: a verdict, not a scanner error."""
        queued = list(units)
        try:
            return self.run(queued)
        except IsolationUnavailable as unavailable:
            why = str(unavailable)
            self.outcome.isolation["start"] = why
            short = why.split("; its threads before the backstop:", 1)[0]
            for unit in queued:
                if unit.index not in self.outcome.results and unit.index not in self.outcome.failed:
                    self.outcome.failed[unit.index] = f"{Reason.UNAVAILABLE}: {short}"
            return self.outcome

    def _drain(self, pool: list[Worker], queue: deque[Unit], *, retried: bool) -> None:
        """Every unit of `queue` run on `pool`, a dead worker replaced while units remain."""
        started_any = False
        try:
            while pool and (queue or any(w.unit is not None for w in pool)):
                if self.deadline is not None and self.clock() >= self.deadline:
                    self.outcome.unstarted.extend(unit.index for unit in queue)
                    queue.clear()
                    self._stop_in_flight(pool)
                    if not pool:
                        break
                for worker in pool:
                    if worker.ready and worker.unit is None and queue:
                        worker.give(queue.popleft(), self.bounds)
                if not queue and all(w.unit is None for w in pool):
                    # Nothing to give and nothing in flight (the deadline may have just emptied the
                    # queue): waiting now, with no unit's backstop to bound it, would never end.
                    break
                self._wait(pool)
                started_any = started_any or any(w.ready for w in pool)
                for worker in list(pool):
                    over_memory = worker.over_memory()
                    if (
                        worker.process.is_alive()
                        and not over_memory
                        and not worker.overdue(self.bounds, time.monotonic())
                    ):
                        continue
                    pool.remove(worker)
                    alive = worker.process.is_alive()
                    self._lost(
                        worker,
                        Reason.MEMORY if over_memory else Reason.WALL if alive else None,
                        retried,
                    )
                    worker.end()
                    if not worker.ready:
                        # It ended before it was ready: tried once more in a fresh worker; when no
                        # worker has started at all and that one ends too, nothing can run here.
                        stacks = worker.stacks(self._stacks)
                        if not started_any and worker.attempt >= 1:
                            where = (
                                f"; its threads before the backstop:\n{stacks}" if stacks else ""
                            )
                            raise IsolationUnavailable(
                                Worker.never_ready(worker, ended=alive) + where
                            )
                        # Once more, its backstop scaled by the workers starting beside it; a slot
                        # replaced MAX_START_ATTEMPTS times is given up, and the pool shrinks.
                        if worker.attempt < self.MAX_START_ATTEMPTS:
                            starting = 1 + sum(1 for other in pool if not other.ready)
                            pool.append(self._start(starting, worker.attempt + 1))
                    elif queue:
                        pool.append(self._start())
            # A pool that shrank to nothing with units left: each is reported lost, never left
            # unstarted with no finding.
            for unit in queue:
                self.outcome.failed[unit.index] = (
                    f"{Reason.UNAVAILABLE}: every worker slot ended before it was ready"
                )
            queue.clear()
        finally:
            self._stop(pool)

    #: Seconds an idle worker told to stop has to end on its own before it is killed: it reads
    #: the stop and returns at once. Killed straight after the message, none ever finished its own
    #: way out (the test suite's coverage of worker code was lost there).
    STOP_GRACE: ClassVar[float] = 2.0

    @staticmethod
    def _stop(pool: list[Worker]) -> None:
        """Every worker told to stop; the idle ones given `STOP_GRACE` together to end, a worker
        still holding a unit none: each still running after that is killed (`Worker.end`)."""
        idle = []
        for worker in pool:
            if worker.process.is_alive():
                with contextlib.suppress(OSError):
                    worker.conn.send(None)
                if worker.unit is None:
                    idle.append(worker.process.sentinel)
        deadline = time.monotonic() + Supervisor.STOP_GRACE
        while idle and (left := deadline - time.monotonic()) > 0:
            for ended in multiprocessing.connection.wait(idle, left):
                idle.remove(ended)
        for worker in pool:
            worker.end()

    def _stop_in_flight(self, pool: list[Worker]) -> None:
        """The scan's deadline holds for a unit already running too (item 64): each worker holding
        one is ended, and its unit is unexamined, never retried. Under load a running unit otherwise
        ran on to its own wall backstop, ten times its CPU budget, long past the deadline."""
        for worker in [w for w in pool if w.unit is not None]:
            unit, worker.unit = worker.unit, None
            assert unit is not None  # noqa: S101 - held, by the filter above
            self.outcome.unstarted.append(unit.index)
            pool.remove(worker)
            worker.end()

    def _wait(self, pool: list[Worker]) -> None:
        """Until a worker answers or ends, or the nearest wall backstop or the deadline falls due."""
        now = time.monotonic()
        due = [d for w in pool if (d := w.due(self.bounds, now)) is not None]
        if self.deadline is not None:
            due.append(self.deadline - self.clock())
        timeout = max(0.0, min(due)) if due else None
        if any(w.footprint_limit is not None and w.unit is not None for w in pool):
            # macOS: a busy worker's footprint is read this often (S8, `Footprint`).
            timeout = Footprint.POLL if timeout is None else min(timeout, Footprint.POLL)
        if timeout is not None:
            # A unit the size of a whole scan (the context worker's, the expander's) has a backstop
            # past what the selector takes (2**31 ms: "timeout is too large", exit 2 on a 300 MB
            # archive): wait at most an hour at a time; `overdue` still reads the whole backstop.
            timeout = min(timeout, Supervisor.MAX_WAIT)
        waitable: list[Any] = [w.conn for w in pool]
        # a template worker's sentinel is its connection: each object once, or the selector refuses it
        waitable += [w.process.sentinel for w in pool if w.process.sentinel is not w.conn]
        for ready in multiprocessing.connection.wait(waitable, timeout):
            worker = next((w for w in pool if ready is w.conn or ready == w.process.sentinel), None)
            if worker is None or ready is not worker.conn:
                continue
            try:
                message = worker.conn.recv()
            except (EOFError, OSError):
                continue  # it ended: its sentinel says how
            self._answer(worker, message)

    def _answer(self, worker: Worker, message: tuple[Any, ...]) -> None:
        if message[0] == "ready":
            worker.ready = True
            self.outcome.isolation = dict(message[1])
            if (
                self.bounds.memory_bytes > 0
                and self.outcome.isolation.get("memory_limit") != "enforced"
                and Footprint.available()
            ):
                base = Footprint.of(worker.process.pid)
                if base is not None:
                    worker.footprint_limit = base + self.bounds.memory_bytes
                    self.outcome.isolation["memory_limit"] = "enforced"
        elif message[0] == "done" and worker.unit is not None and message[1] == worker.unit.index:
            self.outcome.results[message[1]] = message[2]
            worker.unit = None
            if self.on_result is not None:
                self.on_result(message[1], message[2])
        elif message[0] == "failed" and worker.unit is not None and message[1] == worker.unit.index:
            # The same exception from the same input: not run again, which would only repeat it.
            self.outcome.failed[message[1]] = message[2]
            worker.unit = None

    def _lost(self, worker: Worker, reason: str | None, retried: bool) -> None:
        """The unit a worker held when it ended: once more alone, or reported."""
        unit = worker.unit
        if unit is None:
            return
        if retried:
            self.outcome.failed[unit.index] = reason or worker.reason()
        else:
            self.retry.append(unit)


__all__ = [
    "MEMORY_EXIT",
    "Bounds",
    "IsolationUnavailable",
    "Outcome",
    "Reason",
    "Supervisor",
    "Unit",
]
