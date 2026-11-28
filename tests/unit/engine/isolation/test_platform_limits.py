"""A worker's memory and CPU bounds on macOS and Windows, run here against stand-ins for the
system libraries, so what the code asks of the kernel and what it does with the answers is
checked on every platform."""

from __future__ import annotations

import ctypes
import types

import pytest

from cordon_scanner.engine.isolation import platform_limits
from cordon_scanner.engine.isolation.platform_limits import (
    ExtendedLimits,
    Footprint,
    JobLimits,
)


class FakeFunction:
    """A library function: records the signature it is given and what it is called with."""

    def __init__(self, name: str, library: FakeLibrary) -> None:
        self.name, self.library = name, library
        self.restype = None
        self.argtypes = None

    def __call__(self, *args):
        self.library.calls.append((self.name, args))
        behaviour = self.library.behaviour.get(self.name)
        return behaviour(*args) if callable(behaviour) else behaviour


class FakeLibrary:
    """A DLL that makes a function up for any name it is asked for."""

    def __init__(self, **behaviour) -> None:
        self.behaviour = behaviour
        self.calls: list[tuple[str, tuple]] = []
        self.functions: dict[str, FakeFunction] = {}

    def __getattr__(self, name: str) -> FakeFunction:
        if name.startswith("__"):
            raise AttributeError(name)
        return self.functions.setdefault(name, FakeFunction(name, self))

    def called(self, name: str) -> list[tuple]:
        return [args for called, args in self.calls if called == name]


class OnWindows:
    """Makes the module see Windows and a kernel32 of the test's choosing."""

    @staticmethod
    def install(
        monkeypatch: pytest.MonkeyPatch, kernel32: FakeLibrary, psapi=None
    ) -> None:
        monkeypatch.setattr(platform_limits, "os", types.SimpleNamespace(name="nt"))
        monkeypatch.setattr(
            JobLimits, "_dlls", {"kernel32": kernel32, "psapi": psapi or FakeLibrary()}
        )
        monkeypatch.setattr(JobLimits, "_job", None)
        monkeypatch.setattr(JobLimits, "_info", None)

    @staticmethod
    def limits_at(address: int) -> ExtendedLimits:
        return ExtendedLimits.from_address(address)


class TestMacosFootprint:
    @staticmethod
    def darwin(monkeypatch: pytest.MonkeyPatch, library) -> None:
        monkeypatch.setattr(
            platform_limits, "sys", types.SimpleNamespace(platform="darwin")
        )
        monkeypatch.setattr(Footprint, "_libproc", library)

    def test_it_is_unavailable_off_macos(self, monkeypatch) -> None:
        monkeypatch.setattr(
            platform_limits, "sys", types.SimpleNamespace(platform="linux")
        )
        monkeypatch.setattr(Footprint, "_libproc", None)
        assert Footprint.available() is False
        assert Footprint.of(1) is None

    def test_it_is_available_where_the_library_loads(self, monkeypatch) -> None:
        self.darwin(monkeypatch, FakeLibrary())
        assert Footprint.available() is True

    def test_the_library_is_loaded_once_from_the_system_path(self, monkeypatch) -> None:
        loaded = []

        def load(path, **kwargs):
            loaded.append((path, kwargs))
            return FakeLibrary()

        self.darwin(monkeypatch, None)
        monkeypatch.setattr(ctypes, "CDLL", load)
        first = Footprint._library()
        assert first is Footprint._library()
        assert loaded == [("/usr/lib/libproc.dylib", {"use_errno": True})]

    def test_a_library_that_will_not_load_leaves_it_unavailable(
        self, monkeypatch
    ) -> None:
        def refuse(*_args, **_kwargs):
            raise OSError("no such library")

        self.darwin(monkeypatch, None)
        monkeypatch.setattr(ctypes, "CDLL", refuse)
        assert Footprint.available() is False
        assert Footprint.of(1) is None

    def test_the_footprint_is_read_from_the_second_flavor_of_the_struct(
        self, monkeypatch
    ) -> None:
        asked = []

        def rusage(pid, flavor, reference):
            asked.append((pid, flavor))
            ctypes.cast(
                reference, ctypes.POINTER(Footprint._RusageInfoV2)
            ).contents.ri_phys_footprint = 4096
            return 0

        self.darwin(monkeypatch, FakeLibrary(proc_pid_rusage=rusage))
        assert Footprint.of(4242) == 4096
        assert asked == [(4242, 2)]

    def test_a_process_the_system_will_not_describe_has_no_footprint(
        self, monkeypatch
    ) -> None:
        self.darwin(monkeypatch, FakeLibrary(proc_pid_rusage=1))
        assert Footprint.of(4242) is None

    def test_a_call_that_fails_has_no_footprint(self, monkeypatch) -> None:
        def broken(*_args):
            raise OSError("denied")

        self.darwin(monkeypatch, FakeLibrary(proc_pid_rusage=broken))
        assert Footprint.of(4242) is None


class TestWindowsLibraries:
    def test_every_function_is_declared_with_a_handle_sized_result(
        self, monkeypatch
    ) -> None:
        fake = FakeLibrary()
        monkeypatch.setattr(
            ctypes, "WinDLL", lambda name, **kwargs: fake, raising=False
        )
        monkeypatch.setattr(JobLimits, "_dlls", {})
        dll = JobLimits._kernel32()
        assert dll is fake and JobLimits._kernel32() is fake
        # A handle declared as a 32-bit int comes back truncated and the limit is never applied.
        assert fake.GetCurrentProcess.restype is ctypes.c_void_p
        assert fake.CreateJobObjectW.restype is ctypes.c_void_p
        assert fake.AssignProcessToJobObject.argtypes == [
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        assert fake.SetInformationJobObject.argtypes[1] is ctypes.c_int
        assert len(fake.GetProcessTimes.argtypes) == 5

    def test_the_memory_library_declares_what_it_takes(self, monkeypatch) -> None:
        fake = FakeLibrary()
        monkeypatch.setattr(
            ctypes, "WinDLL", lambda name, **kwargs: fake, raising=False
        )
        monkeypatch.setattr(JobLimits, "_dlls", {})
        assert JobLimits._psapi() is fake and JobLimits._psapi() is fake
        assert fake.GetProcessMemoryInfo.argtypes[2] is ctypes.c_uint32


class TestAJobForTheWorker:
    @staticmethod
    def kernel(**behaviour) -> FakeLibrary:
        defaults = {
            "GetCurrentProcess": 99,
            "CreateJobObjectW": 7,
            "SetInformationJobObject": 1,
            "AssignProcessToJobObject": 1,
        }
        return FakeLibrary(**{**defaults, **behaviour})

    def test_off_windows_nothing_is_applied(self) -> None:
        assert JobLimits.apply(1 << 30) is False

    def test_the_memory_limit_is_what_is_committed_now_plus_the_budget(
        self, monkeypatch
    ) -> None:
        seen = {}

        def set_information(job, kind, address, size):
            limits = OnWindows.limits_at(address)
            seen.update(
                job=job,
                kind=kind,
                size=size,
                limit=limits.ProcessMemoryLimit,
                flags=limits.BasicLimitInformation.LimitFlags,
            )
            return 1

        kernel = self.kernel(SetInformationJobObject=set_information)
        OnWindows.install(monkeypatch, kernel)
        monkeypatch.setattr(JobLimits, "_committed", staticmethod(lambda: 1000))
        assert JobLimits.apply(5000) is True
        assert seen["limit"] == 6000
        assert seen["flags"] == JobLimits.JOB_OBJECT_LIMIT_PROCESS_MEMORY
        assert seen["kind"] == JobLimits.JOB_OBJECT_EXTENDED_LIMIT_INFORMATION
        assert seen["size"] == ctypes.sizeof(ExtendedLimits)
        assert kernel.called("AssignProcessToJobObject") == [(7, 99)]
        assert JobLimits.held() is True

    def test_a_job_with_no_memory_budget_is_held_but_reports_no_limit(
        self, monkeypatch
    ) -> None:
        OnWindows.install(monkeypatch, self.kernel())
        assert JobLimits.apply(0) is False
        assert JobLimits.held() is True

    @pytest.mark.parametrize(
        "behaviour",
        [
            {"CreateJobObjectW": 0},
            {"SetInformationJobObject": 0},
            {"AssignProcessToJobObject": 0},
        ],
    )
    def test_a_step_the_system_refuses_leaves_the_worker_unlimited(
        self, monkeypatch, behaviour
    ) -> None:
        OnWindows.install(monkeypatch, self.kernel(**behaviour))
        assert JobLimits.apply(1 << 20) is False
        assert JobLimits.held() is False

    def test_a_library_that_cannot_load_leaves_the_worker_unlimited(
        self, monkeypatch
    ) -> None:
        OnWindows.install(monkeypatch, self.kernel())

        def broken(*_args):
            raise OSError("no kernel32")

        monkeypatch.setattr(JobLimits, "_kernel32", classmethod(broken))
        assert JobLimits.apply(1 << 20) is False
        assert JobLimits.held() is False

    def test_committed_memory_is_read_from_the_process_counters(
        self, monkeypatch
    ) -> None:
        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_uint32),
                ("PageFaultCount", ctypes.c_uint32),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        def fill(process, address, size):
            counters = Counters.from_address(address)
            assert counters.cb == size == ctypes.sizeof(Counters)
            counters.PagefileUsage = 123456
            return 1

        OnWindows.install(
            monkeypatch,
            self.kernel(),
            FakeLibrary(GetProcessMemoryInfo=fill),
        )
        assert JobLimits._committed() == 123456

    def test_committed_memory_is_zero_where_it_cannot_be_read(
        self, monkeypatch
    ) -> None:
        OnWindows.install(
            monkeypatch, self.kernel(), FakeLibrary(GetProcessMemoryInfo=0)
        )
        assert JobLimits._committed() == 0

        def broken(*_args):
            raise OSError("no psapi")

        monkeypatch.setattr(JobLimits, "_psapi", classmethod(broken))
        assert JobLimits._committed() == 0


class TestTheWorkersCpuBudget:
    @staticmethod
    def held(monkeypatch, user_ticks: int = 20_000_000, set_result=1):
        def times(_process, _created, _ended, _kernel, user):
            ctypes.c_uint64.from_address(user).value = user_ticks
            return 1

        kernel = FakeLibrary(
            GetCurrentProcess=99,
            GetProcessTimes=times,
            SetInformationJobObject=set_result,
        )
        OnWindows.install(monkeypatch, kernel)
        info = ExtendedLimits()
        monkeypatch.setattr(JobLimits, "_job", 7)
        monkeypatch.setattr(JobLimits, "_info", info)
        return kernel, info

    def test_without_a_job_there_is_no_cpu_limit_to_set_or_release(
        self, monkeypatch
    ) -> None:
        OnWindows.install(monkeypatch, FakeLibrary())
        assert JobLimits.cpu_for_next(5.0) is False
        JobLimits.cpu_release()
        assert JobLimits.held() is False

    def test_the_limit_is_the_time_used_plus_the_budget_and_a_second(
        self, monkeypatch
    ) -> None:
        kernel, info = self.held(monkeypatch, user_ticks=20_000_000)
        assert JobLimits.cpu_for_next(2.5) is True
        limits = info.BasicLimitInformation
        assert limits.PerProcessUserTimeLimit == 20_000_000 + 25_000_000 + 10_000_000
        assert limits.LimitFlags & JobLimits.JOB_OBJECT_LIMIT_PROCESS_TIME
        assert len(kernel.called("SetInformationJobObject")) == 1

    def test_a_limit_the_system_refuses_is_reported(self, monkeypatch) -> None:
        self.held(monkeypatch, set_result=0)
        assert JobLimits.cpu_for_next(1.0) is False

    def test_a_clock_that_cannot_be_read_sets_no_limit(self, monkeypatch) -> None:
        kernel, info = self.held(monkeypatch)
        kernel.behaviour["GetProcessTimes"] = 0
        monkeypatch.setattr(ctypes, "get_last_error", lambda: 5, raising=False)
        assert JobLimits.cpu_for_next(1.0) is False
        assert info.BasicLimitInformation.LimitFlags == 0

    def test_release_clears_only_the_cpu_flag(self, monkeypatch) -> None:
        kernel, info = self.held(monkeypatch)
        info.BasicLimitInformation.LimitFlags = (
            JobLimits.JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JobLimits.JOB_OBJECT_LIMIT_PROCESS_TIME
        )
        JobLimits.cpu_release()
        assert (
            info.BasicLimitInformation.LimitFlags
            == JobLimits.JOB_OBJECT_LIMIT_PROCESS_MEMORY
        )
        assert len(kernel.called("SetInformationJobObject")) == 1

    def test_a_release_the_system_fails_is_not_an_error(self, monkeypatch) -> None:
        kernel, _info = self.held(monkeypatch)

        def broken(*_args):
            raise OSError("job closed")

        kernel.behaviour["SetInformationJobObject"] = broken
        JobLimits.cpu_release()

    def test_a_workers_user_time_is_read_through_its_handle(self, monkeypatch) -> None:
        kernel, _info = self.held(monkeypatch, user_ticks=31_000_000)
        assert JobLimits.user_time_of(555) == 31_000_000
        assert kernel.called("GetProcessTimes")[0][0] == 555

    def test_a_workers_user_time_is_unknown_when_the_system_will_not_say(
        self, monkeypatch
    ) -> None:
        kernel, _info = self.held(monkeypatch)
        kernel.behaviour["GetProcessTimes"] = 0
        monkeypatch.setattr(ctypes, "get_last_error", lambda: 6, raising=False)
        assert JobLimits.user_time_of(555) is None

    def test_a_workers_user_time_is_unknown_off_windows(self) -> None:
        assert JobLimits.user_time_of(555) is None
