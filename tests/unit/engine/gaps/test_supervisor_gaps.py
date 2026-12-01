"""The supervisor at the edges: the limits a worker applies to itself where the platform lacks or refuses them, the stacks it writes when
it starts, a pool whose workers all end before they are ready, and the wait on a worker's memory. The platform's own limit calls are
answered by a stand-in for the `resource` module, so no test changes a limit of the process that runs it."""

from __future__ import annotations

import math
import os
import sys
import time
from collections import deque
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from cordon_scanner.engine.isolation import supervisor as supervisor_module
from cordon_scanner.engine.isolation.platform_limits import Footprint, JobLimits
from cordon_scanner.engine.isolation.supervisor import (
    Bounds,
    Limits,
    StartStacks,
    Supervisor,
    Unit,
    Worker,
)


class FakeResource:
    """What the `resource` module answers: limits it holds, a setrlimit that may refuse, the CPU used."""

    RLIMIT_AS = 9
    RLIMIT_CPU = 0
    RLIMIT_CORE = 4
    RLIM_INFINITY = -1
    RUSAGE_SELF = 0

    def __init__(
        self, hard: int = -1, refuse: dict[int, BaseException] | None = None, used: float = 2.0
    ) -> None:
        self.limits = {
            self.RLIMIT_AS: (-1, hard),
            self.RLIMIT_CPU: (-1, hard),
            self.RLIMIT_CORE: (-1, -1),
        }
        self.refuse = refuse or {}
        self.used = used
        self.calls: list[tuple[int, tuple[int, int]]] = []

    def getrlimit(self, which: int) -> tuple[int, int]:
        return self.limits[which]

    def setrlimit(self, which: int, pair: tuple[int, int]) -> None:
        if which in self.refuse:
            raise self.refuse[which]
        self.limits[which] = pair
        self.calls.append((which, pair))

    def getrusage(self, who: int) -> Any:
        return SimpleNamespace(ru_utime=self.used / 2, ru_stime=self.used / 2)


class Installed:
    @staticmethod
    def resource(monkeypatch: pytest.MonkeyPatch, fake: Any) -> None:
        monkeypatch.setitem(sys.modules, "resource", fake)


class TestAPlatformWithNoResourceModule:
    """Windows has no `resource`: a Job Object holds the limits, and what it holds is what is recorded."""

    @pytest.mark.parametrize(("applied", "held"), [(True, True), (True, False), (False, False)])
    def test_the_job_object_decides_what_is_recorded(
        self, monkeypatch: pytest.MonkeyPatch, applied: bool, held: bool
    ) -> None:
        from cordon_scanner.engine.isolation.platform_limits import JobLimits

        monkeypatch.setitem(
            sys.modules, "resource", None
        )  # `import resource` raises ImportError, as on Windows
        monkeypatch.setattr(JobLimits, "apply", classmethod(lambda cls, memory: applied))
        monkeypatch.setattr(JobLimits, "held", classmethod(lambda cls: held))
        recorded = Limits.apply(Bounds(memory_bytes=1000))
        assert recorded["memory_limit"] == ("enforced" if applied else "not_enforced")
        assert recorded["cpu_limit"] == ("enforced" if held else "not_enforced")


class TestTheLimitsAWorkerAppliesToItself:
    @staticmethod
    def quiet(monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(Limits, "address_space", staticmethod(lambda: 5000))
        monkeypatch.setattr(Limits, "killed_first", staticmethod(lambda: "enforced"))

    def test_the_memory_budget_is_added_to_the_address_space_it_started_with(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeResource()
        Installed.resource(monkeypatch, fake)
        self.quiet(monkeypatch)
        recorded = Limits.apply(Bounds(memory_bytes=1000))
        assert (FakeResource.RLIMIT_AS, (6000, -1)) in fake.calls
        assert recorded["memory_limit"] == "enforced"
        assert recorded["cpu_limit"] == "enforced"
        assert recorded["oom_first"] == "enforced"

    def test_a_hard_limit_below_the_budget_caps_it(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = FakeResource(hard=4000)
        Installed.resource(monkeypatch, fake)
        self.quiet(monkeypatch)
        recorded = Limits.apply(Bounds(memory_bytes=1000))
        assert (FakeResource.RLIMIT_AS, (4000, 4000)) in fake.calls
        assert recorded["memory_limit"] == "enforced"

    @pytest.mark.parametrize("refusal", [ValueError("below what it has"), OSError("not allowed")])
    def test_a_platform_that_refuses_the_limit_is_recorded_as_not_enforced(
        self, monkeypatch: pytest.MonkeyPatch, refusal: BaseException
    ) -> None:
        Installed.resource(monkeypatch, FakeResource(refuse={FakeResource.RLIMIT_AS: refusal}))
        self.quiet(monkeypatch)
        recorded = Limits.apply(Bounds(memory_bytes=1000))
        assert recorded["memory_limit"] == "not_enforced"
        assert recorded["cpu_limit"] == "enforced"

    def test_a_limit_that_reads_back_as_another_is_not_enforced(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeResource()
        fake.setrlimit = lambda which, pair: fake.calls.append((which, pair))  # type: ignore[method-assign]
        Installed.resource(monkeypatch, fake)
        self.quiet(monkeypatch)
        assert Limits.apply(Bounds(memory_bytes=1000))["memory_limit"] == "not_enforced"

    def test_no_memory_budget_sets_no_address_space_limit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeResource()
        Installed.resource(monkeypatch, fake)
        self.quiet(monkeypatch)
        recorded = Limits.apply(Bounds(memory_bytes=0))
        assert all(call[0] != FakeResource.RLIMIT_AS for call in fake.calls)
        assert recorded["memory_limit"] == "not_enforced"

    def test_a_core_file_is_never_left_behind_by_a_unit_ended_on_its_cpu(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeResource()
        Installed.resource(monkeypatch, fake)
        self.quiet(monkeypatch)
        Limits.apply(Bounds())
        assert (FakeResource.RLIMIT_CORE, (0, -1)) in fake.calls


class TestWhereThereIsNoResourceModule:
    @pytest.mark.parametrize(
        ("memory", "cpu", "expected"),
        [(True, True, ("enforced", "enforced")), (False, False, ("not_enforced", "not_enforced")),
         (True, False, ("enforced", "not_enforced")), (False, True, ("not_enforced", "enforced"))],
    )  # fmt: skip
    def test_a_job_object_holds_what_it_can(
        self,
        monkeypatch: pytest.MonkeyPatch,
        memory: bool,
        cpu: bool,
        expected: tuple[str, str],
    ) -> None:
        Installed.resource(monkeypatch, None)
        monkeypatch.setattr(JobLimits, "apply", staticmethod(lambda limit: memory))
        monkeypatch.setattr(JobLimits, "held", staticmethod(lambda: cpu))
        recorded = Limits.apply(Bounds(memory_bytes=1000))
        assert (recorded["memory_limit"], recorded["cpu_limit"]) == expected

    def test_the_next_units_cpu_is_the_job_objects(self, monkeypatch: pytest.MonkeyPatch) -> None:
        Installed.resource(monkeypatch, None)
        seen: list[Any] = []
        monkeypatch.setattr(JobLimits, "cpu_for_next", staticmethod(seen.append))
        Limits.cpu_for_next(7.5)
        assert seen == [7.5]

    def test_the_release_between_units_is_the_job_objects(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Installed.resource(monkeypatch, None)
        seen: list[str] = []
        monkeypatch.setattr(JobLimits, "cpu_release", staticmethod(lambda: seen.append("released")))
        Limits.cpu_release()
        assert seen == ["released"]


class TestTheCpuAUnitMayUse:
    def test_the_soft_limit_is_the_cpu_used_so_far_plus_the_budget_rounded_up_and_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeResource(hard=100, used=2.0)
        Installed.resource(monkeypatch, fake)
        Limits.cpu_for_next(1.5)
        assert fake.calls == [(FakeResource.RLIMIT_CPU, (math.ceil(2.0 + 1.5) + 1, 100))]

    def test_a_budget_past_the_hard_limit_sets_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeResource(hard=10, used=2.0)
        Installed.resource(monkeypatch, fake)
        Limits.cpu_for_next(100.0)
        assert fake.calls == []

    def test_with_no_hard_limit_any_budget_is_set(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = FakeResource(hard=-1, used=2.0)
        Installed.resource(monkeypatch, fake)
        Limits.cpu_for_next(100.0)
        assert fake.calls == [(FakeResource.RLIMIT_CPU, (103, -1))]

    def test_a_platform_that_refuses_the_limit_is_left_as_it_is(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeResource(hard=-1, refuse={FakeResource.RLIMIT_CPU: ValueError("no")})
        Installed.resource(monkeypatch, fake)
        Limits.cpu_for_next(1.0)
        Limits.cpu_release()
        assert fake.calls == []

    def test_a_platform_with_no_cpu_limit_sets_none_and_releases_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Installed.resource(monkeypatch, SimpleNamespace())
        Limits.cpu_for_next(1.0)
        Limits.cpu_release()

    def test_the_release_puts_the_soft_limit_back_to_the_hard_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeResource(hard=50)
        Installed.resource(monkeypatch, fake)
        Limits.cpu_release()
        assert fake.calls == [(FakeResource.RLIMIT_CPU, (50, 50))]


class FakePath:
    """`Path` standing in where the worker reads its own address space."""

    outcome: Any = ""

    def __init__(self, name: str) -> None:
        self.name = name

    def read_text(self, encoding: str = "utf-8") -> str:
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return str(self.outcome)


class TestWhatTheWorkerKnowsOfItself:
    @pytest.mark.parametrize("answer", ["", "x y z", OSError("no /proc")])
    def test_an_address_space_that_cannot_be_read_is_zero(
        self, monkeypatch: pytest.MonkeyPatch, answer: Any
    ) -> None:
        monkeypatch.setattr(FakePath, "outcome", answer)
        monkeypatch.setattr(supervisor_module, "Path", FakePath)
        assert Limits.address_space() == 0

    def test_the_first_field_is_pages_of_the_address_space(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(FakePath, "outcome", "10 5 3 0 0 0 0")
        monkeypatch.setattr(supervisor_module, "Path", FakePath)
        assert Limits.address_space() == 10 * os.sysconf("SC_PAGE_SIZE")

    def test_the_out_of_memory_killers_first_choice_is_asked_for_by_writing_1000(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        knob = tmp_path / "oom_score_adj"
        knob.write_text("0", encoding="ascii")
        monkeypatch.setattr(Limits, "OOM_SCORE", str(knob))
        assert Limits.killed_first() == "enforced"
        assert knob.read_text(encoding="ascii") == "1000"

    def test_where_the_knob_is_missing_it_is_not_enforced(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(Limits, "OOM_SCORE", str(tmp_path / "missing" / "oom_score_adj"))
        assert Limits.killed_first() == "not_enforced"


class TestTheStartStacks:
    def test_a_worker_with_nowhere_to_write_them_arms_nothing(self) -> None:
        assert StartStacks.arm(None) is None
        StartStacks.disarm(None)

    def test_a_folder_the_worker_cannot_create_its_file_in_arms_nothing(
        self, tmp_path: Path
    ) -> None:
        assert StartStacks.arm((str(tmp_path / "missing"), time.time() + 60)) is None

    def test_a_worker_with_no_directory_has_no_stacks_to_report(self) -> None:
        worker = Worker.__new__(Worker)
        worker.process = SimpleNamespace(pid=4242)
        assert worker.stacks(None) == ""


class TestAWorkerPastItsMemory:
    @staticmethod
    def worker(limit: int | None, *, holding: bool = True) -> Worker:
        worker = Worker.__new__(Worker)
        worker.process = SimpleNamespace(pid=4242)
        worker.footprint_limit = limit
        worker.unit = Unit(0, "item", 1) if holding else None
        return worker

    def test_with_no_limit_it_is_never_over(self) -> None:
        assert self.worker(None).over_memory() is False

    def test_an_idle_worker_is_never_over(self) -> None:
        assert self.worker(100, holding=False).over_memory() is False

    @pytest.mark.parametrize(
        ("footprint", "over"), [(150, True), (100, False), (50, False), (None, False)]
    )
    def test_a_busy_worker_is_over_when_its_footprint_is_past_the_limit(
        self, monkeypatch: pytest.MonkeyPatch, footprint: int | None, over: bool
    ) -> None:
        monkeypatch.setattr(Footprint, "of", staticmethod(lambda pid: footprint))
        assert self.worker(100).over_memory() is over


class Pool:
    """A fake worker: what the supervisor reads of one, and what it does at each wait."""

    def __init__(self, kind: str, attempt: int = 0) -> None:
        self.kind, self.attempt = kind, attempt
        self.ready, self.unit, self.alive = False, None, True
        self.footprint_limit: int | None = None
        self.ticks = 0
        self.conn = SimpleNamespace(send=lambda message: None)
        self.process = SimpleNamespace(
            pid=1, is_alive=lambda: self.alive, sentinel=object(), exitcode=None
        )

    def give(self, unit: Unit, bounds: Bounds) -> None:
        self.unit = unit

    def overdue(self, bounds: Bounds, now: float) -> bool:
        return False

    def due(self, bounds: Bounds, now: float) -> float | None:
        return None

    def over_memory(self) -> bool:
        return False

    def end(self) -> None:
        self.alive = False

    def stacks(self, directory: str | None) -> str:
        return ""

    def reason(self) -> str:
        return "died"

    def tick(self, supervisor: Supervisor) -> None:
        self.ticks += 1
        if self.kind == "never_ready":
            self.alive = False
        elif self.kind == "ready_then_die":
            if self.ticks == 1:
                supervisor._answer(self, ("ready", {}))  # type: ignore[arg-type]
            else:
                self.alive = False
        elif self.kind == "serves":
            if self.ticks == 1:
                supervisor._answer(self, ("ready", {}))  # type: ignore[arg-type]
            elif self.unit is not None:
                supervisor._answer(self, ("done", self.unit.index, "result"))  # type: ignore[arg-type]


class TestAPoolWhoseWorkersAllEndBeforeTheyAreReady:
    def test_a_unit_left_in_the_queue_is_reported_lost_never_left_with_no_finding(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        kinds = deque(["ready_then_die", "never_ready", "never_ready", "never_ready", "serves"])
        started: list[Pool] = []

        def start(scale: int = 1, attempt: int = 0) -> Pool:
            worker = Pool(kinds.popleft(), attempt)
            started.append(worker)
            return worker

        supervisor = Supervisor(None, ("m:f", ()), "m:g", Bounds(), 1)  # type: ignore[arg-type]
        monkeypatch.setattr(supervisor, "_start", start)
        monkeypatch.setattr(
            supervisor,
            "_wait",
            lambda pool: [worker.tick(supervisor) for worker in list(pool)],
        )
        monkeypatch.setattr(Supervisor, "STOP_GRACE", 0.0)
        outcome = supervisor.run([Unit(0, "a", 1), Unit(1, "b", 1)])
        assert outcome.results == {0: "result"}
        assert outcome.failed == {1: "unavailable: every worker slot ended before it was ready"}
        assert outcome.unstarted == []
        assert [w.attempt for w in started] == [0, 0, 1, 2, 0]


class TestTheWaitOnABusyWorkersMemory:
    def test_a_worker_with_a_footprint_limit_is_read_this_often(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        waited: list[float | None] = []
        monkeypatch.setattr(
            supervisor_module.multiprocessing.connection,
            "wait",
            lambda objects, timeout=None: waited.append(timeout) or [],
        )
        supervisor = Supervisor(None, ("m:f", ()), "m:g", Bounds(), 1)  # type: ignore[arg-type]
        worker = Pool("serves")
        worker.footprint_limit, worker.unit = 1000, Unit(0, "a", 1)
        worker.conn = object()  # type: ignore[assignment]
        supervisor._wait([worker])  # type: ignore[list-item]
        assert waited == [Footprint.POLL]
        worker.due = lambda bounds, now: 10_000.0  # type: ignore[method-assign]
        supervisor._wait([worker])  # type: ignore[list-item]
        assert waited[1] == Footprint.POLL

    def test_with_nothing_to_poll_a_wait_with_no_backstop_has_no_timeout(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        waited: list[float | None] = []
        monkeypatch.setattr(
            supervisor_module.multiprocessing.connection,
            "wait",
            lambda objects, timeout=None: waited.append(timeout) or [],
        )
        supervisor = Supervisor(None, ("m:f", ()), "m:g", Bounds(), 1)  # type: ignore[arg-type]
        worker = Pool("serves")
        worker.conn = object()  # type: ignore[assignment]
        supervisor._wait([worker])  # type: ignore[list-item]
        assert waited == [None]

    def test_no_units_means_nothing_is_started(self) -> None:
        supervisor = Supervisor(None, ("m:f", ()), "m:g", Bounds(), 3)  # type: ignore[arg-type]
        outcome = supervisor.run([])
        assert (outcome.results, outcome.failed, outcome.unstarted) == ({}, {}, [])


class TestStoppingAPool:
    def test_only_a_living_worker_is_told_and_only_an_idle_one_is_waited_for(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        told: list[str] = []
        waited: list[list[Any]] = []

        def make(name: str, *, alive: bool, holding: bool) -> Pool:
            worker = Pool("serves")
            worker.alive = alive
            worker.unit = Unit(0, "a", 1) if holding else None
            worker.conn = SimpleNamespace(send=lambda message: told.append(name))  # type: ignore[assignment]
            return worker

        dead = make("dead", alive=False, holding=False)
        busy = make("busy", alive=True, holding=True)
        idle = make("idle", alive=True, holding=False)

        def wait(objects: list[Any], timeout: float | None = None) -> list[Any]:
            waited.append(list(objects))
            return list(objects)

        monkeypatch.setattr(supervisor_module.multiprocessing.connection, "wait", wait)
        Supervisor._stop([dead, busy, idle])  # type: ignore[list-item]
        assert sorted(told) == ["busy", "idle"]
        assert waited == [[idle.process.sentinel]]
        assert not busy.alive and not idle.alive


class TestARunWhoseScratchFolderCannotBeMade:
    def test_the_units_still_run_without_start_stacks(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(prefix: str = "") -> str:
            raise OSError("read-only temporary directory")

        monkeypatch.setattr(supervisor_module.tempfile, "mkdtemp", refuse)
        supervisor = Supervisor(None, ("m:f", ()), "m:g", Bounds(), 1)  # type: ignore[arg-type]
        monkeypatch.setattr(supervisor, "_start", lambda scale=1, attempt=0: Pool("serves"))
        monkeypatch.setattr(
            supervisor, "_wait", lambda pool: [worker.tick(supervisor) for worker in list(pool)]
        )
        monkeypatch.setattr(Supervisor, "STOP_GRACE", 0.0)
        assert supervisor.run([Unit(0, "a", 1)]).results == {0: "result"}


class TestAPlatformWithNoCpuLimit:
    def test_the_worker_records_the_cpu_limit_as_not_enforced(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = FakeResource()
        bare = SimpleNamespace(
            RLIMIT_AS=FakeResource.RLIMIT_AS,
            RLIMIT_CORE=FakeResource.RLIMIT_CORE,
            RLIM_INFINITY=-1,
            getrlimit=fake.getrlimit,
            setrlimit=fake.setrlimit,
        )
        Installed.resource(monkeypatch, bare)
        monkeypatch.setattr(Limits, "killed_first", staticmethod(lambda: "enforced"))
        assert Limits.apply(Bounds())["cpu_limit"] == "not_enforced"
