"""The parallel scanner at its edges: cores and memory when the system will not say, a cgroup limit that is not a number, how workers
are started where there is no forkserver, a worker with detectors it cannot build, a file that cannot be read or changed between the two
reads, no files at all, and results that come back marked as reached past the deadline."""

from __future__ import annotations

import multiprocessing
import os
import types
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.engine import parallel as parallel_module
from cordon_scanner.engine.isolation import supervisor as supervisor_module
from cordon_scanner.engine.parallel import MAX_WORKERS, ParallelScanner
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.limits import DEFAULT_LIMITS
from support import requires_posix_calls


class TestCoresAndMemory:
    def test_a_system_that_cannot_say_which_cores_are_allowed_is_asked_how_many_there_are(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        def refuse(pid: int) -> Any:
            raise AttributeError

        monkeypatch.setattr(os, "sched_getaffinity", refuse, raising=False)
        monkeypatch.setattr(os, "cpu_count", lambda: 3)
        assert ParallelScanner.available_cpus(str(tmp_path)) <= 3

    def test_with_no_worker_budget_memory_is_no_bound(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(ParallelScanner, "WORKER_BUDGET", 0)
        assert ParallelScanner.memory_workers(str(tmp_path)) == MAX_WORKERS

    @requires_posix_calls
    def test_a_cgroup_limit_that_is_not_a_number_is_passed_over_for_the_machines_memory(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        (tmp_path / "memory.max").write_text("many\n", encoding="ascii")
        monkeypatch.setattr(os, "sysconf", lambda name: 4096)
        assert ParallelScanner.available_memory(str(tmp_path)) == 4096 * 4096

    @requires_posix_calls
    def test_a_machine_that_cannot_say_how_much_memory_it_has_has_no_limit(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        def refuse(name: str) -> int:
            raise ValueError

        monkeypatch.setattr(os, "sysconf", refuse)
        assert ParallelScanner.available_memory(str(tmp_path)) is None


class TestStartingWorkers:
    def test_without_a_forkserver_workers_are_spawned(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(multiprocessing, "get_all_start_methods", lambda: ["spawn"])
        assert ParallelScanner.start_context().get_start_method() == "spawn"

    def test_a_root_given_as_text_is_a_path(self) -> None:
        assert ParallelScanner._to_path("/some/root") == Path("/some/root")


class TestAWorker:
    def test_detectors_no_worker_can_build_are_said_so(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            ParallelScanner, "_worker", types.SimpleNamespace(missing=("odd.detector",))
        )
        with pytest.raises(
            RuntimeError, match=r"detectors no worker can build: \['odd.detector'\]"
        ):
            ParallelScanner._inspect_batch([], "/root", None)

    def test_a_file_that_cannot_be_read_is_not_trusted(self, tmp_path: Path) -> None:
        engine = types.SimpleNamespace(config=types.SimpleNamespace(limits=DEFAULT_LIMITS))
        assert ParallelScanner._read_item("missing.txt", "x", None, engine, str(tmp_path)) is None

    def test_a_file_whose_bytes_changed_between_the_two_reads_is_not_trusted(self) -> None:
        engine = types.SimpleNamespace(config=types.SimpleNamespace(limits=DEFAULT_LIMITS))
        assert ParallelScanner._read_item("a.txt", "0" * 64, b"data", engine, "/root") is None


class TestRunningFiles:
    @staticmethod
    def run(files: list[Any], **keywords: Any) -> Any:
        return ParallelScanner.run(
            config=Config.default(),
            root="/root",
            files=files,
            workers=1,
            detector_ids=(),
            engine_type=lambda config: None,
            **keywords,
        )

    def test_no_files_give_no_results_and_start_nothing(self) -> None:
        assert self.run([]) == []

    def test_a_result_marked_as_reached_past_the_deadline_is_reported_unstarted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class Stand:
            def __init__(
                self,
                context: Any,
                setup: Any,
                target: str,
                bounds: Any,
                workers: int,
                **keywords: Any,
            ) -> None:
                self.on_result = keywords["on_result"]

            def run_or_lose(self, units: Any) -> Any:
                list(units)
                self.on_result(0, ([(4, [], None, False, None, "")], 0.0))
                return types.SimpleNamespace(unstarted=[], failed={})

        monkeypatch.setattr(supervisor_module, "Supervisor", Stand)
        unstarted: list[int] = []
        found = self.run([("a.txt", "0" * 64, 1)], unstarted=unstarted)
        assert found == [] and unstarted == [4]
        assert parallel_module is not None
