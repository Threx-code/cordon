"""What the foundation's file helpers do at their edges: globs, names, seals, spills, windows, ledgers."""

from __future__ import annotations

import contextlib
import itertools
import os
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from cordon_scanner.foundation.files import spill as spill_module
from cordon_scanner.foundation.files.globs import PathGlob
from cordon_scanner.foundation.files.locks import FileLocks
from cordon_scanner.foundation.files.names import Names
from cordon_scanner.foundation.files.seal import LocalSeal
from cordon_scanner.foundation.files.spill import Spill
from cordon_scanner.foundation.files.stream_budget import StreamBudget
from cordon_scanner.foundation.files.trees import Trees
from cordon_scanner.foundation.files.windows import (
    BytesWindows,
    DiskWindows,
    Windows,
    WindowSource,
    WindowSourceChanged,
)


class TestGlobCharacterClass:
    @pytest.mark.parametrize("pattern", ["a[]b", "a[!]b", "a[^]b"])
    def test_an_empty_class_matches_nothing(self, pattern: str) -> None:
        assert not PathGlob.matches("ab", pattern)
        assert not PathGlob.matches("a/b", pattern)
        assert not PathGlob.matches("axb", pattern)


class TestNames:
    def test_a_lone_high_surrogate_is_written_as_its_code(self) -> None:
        assert Names.text("a\ud800b") == "a\\ud800b"

    def test_a_byte_that_is_not_utf8_is_written_as_hex(self) -> None:
        assert Names.text("a\udcffb") == "a\\xffb"

    def test_a_name_with_nothing_odd_is_returned_as_it_is(self) -> None:
        name = "plain-name.txt"
        assert Names.text(name) is name


class TestLocalSeal:
    def test_something_that_is_not_a_document_is_not_valid(self) -> None:
        assert not LocalSeal.valid("label", ["not", "a", "dict"])
        assert not LocalSeal.valid("label", None)

    def test_a_sealed_document_is_valid_and_an_altered_one_is_not(self) -> None:
        sealed = LocalSeal.sealed("label", {"a": 1})
        assert LocalSeal.valid("label", sealed)
        assert not LocalSeal.valid("label", {**sealed, "a": 2})
        assert not LocalSeal.valid("other", sealed)


class TestTrees:
    def test_a_missing_path_is_not_an_error(self, tmp_path: Path) -> None:
        Trees.remove(tmp_path / "never-made")

    @pytest.mark.parametrize("error", [FileNotFoundError("gone"), PermissionError("held")])
    def test_removal_never_raises_whatever_the_system_says(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, error: OSError
    ) -> None:
        def refuse(*args: object, **kwargs: object) -> None:
            raise error

        monkeypatch.setattr(shutil, "rmtree", refuse)
        Trees.remove(tmp_path)
        assert tmp_path.exists()


class TestSpill:
    def test_a_spill_directory_is_cleared_only_by_the_process_that_made_it(
        self, tmp_path: Path
    ) -> None:
        kept = tmp_path / "kept"
        kept.mkdir()
        Spill._clear(str(kept), os.getpid() + 1)
        assert kept.is_dir()
        Spill._clear(str(kept), os.getpid())
        assert not kept.exists()

    def test_a_process_another_user_owns_counts_as_running(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def denied(pid: int, sig: int) -> None:
            raise PermissionError("not yours")

        monkeypatch.setattr(spill_module, "os", SimpleNamespace(name="posix", kill=denied))
        assert Spill.running(12345) is True

    def test_a_process_that_does_not_exist_is_not_running(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def absent(pid: int, sig: int) -> None:
            raise ProcessLookupError(pid)

        monkeypatch.setattr(spill_module, "os", SimpleNamespace(name="posix", kill=absent))
        assert Spill.running(12345) is False

    @staticmethod
    def kernel(
        monkeypatch: pytest.MonkeyPatch,
        *,
        opened: int,
        error: int = 0,
        still_active: bool = True,
        asked: bool = True,
    ) -> list[str]:
        """kernel32 as `_running_on_windows` asks it, in place of the real library (there is none off Windows)."""
        import ctypes

        calls: list[str] = []

        class Call:
            """One kernel32 function: callable, and takes `argtypes`/`restype` as the real one does."""

            def __init__(self, body: Any) -> None:
                self.body = body

            def __call__(self, *args: Any) -> int:
                return int(self.body(*args))

        def open_process(access: int, inherit: bool, pid: int) -> int:
            calls.append("open")
            return opened

        def exit_code(handle: int, ref: Any) -> int:
            ref._obj.value = 259 if still_active else 0
            return 1 if asked else 0

        def close(handle: int) -> int:
            calls.append("close")
            return 1

        class Kernel:
            def __init__(self) -> None:
                self.OpenProcess = Call(open_process)
                self.GetExitCodeProcess = Call(exit_code)
                self.CloseHandle = Call(close)

        monkeypatch.setattr(
            ctypes, "WinDLL", lambda name, use_last_error=False: Kernel(), raising=False
        )
        monkeypatch.setattr(ctypes, "get_last_error", lambda: error, raising=False)
        return calls

    def test_on_windows_a_process_the_kernel_denies_us_is_another_users_and_runs(
        self, monkeypatch
    ) -> None:
        self.kernel(monkeypatch, opened=0, error=5)
        assert Spill._running_on_windows(4321) is True

    def test_on_windows_a_process_the_kernel_does_not_know_is_not_running(
        self, monkeypatch
    ) -> None:
        self.kernel(monkeypatch, opened=0, error=87)
        assert Spill._running_on_windows(4321) is False

    def test_on_windows_a_process_still_active_runs_and_an_exited_one_does_not(
        self, monkeypatch
    ) -> None:
        calls = self.kernel(monkeypatch, opened=7, still_active=True)
        assert Spill._running_on_windows(4321) is True and calls == ["open", "close"]
        calls = self.kernel(monkeypatch, opened=7, still_active=False)
        assert Spill._running_on_windows(4321) is False and calls == ["open", "close"]

    def test_on_windows_an_exit_code_the_kernel_will_not_give_counts_as_running(
        self, monkeypatch
    ) -> None:
        self.kernel(monkeypatch, opened=7, asked=False)
        assert Spill._running_on_windows(4321) is True

    def test_on_windows_the_question_goes_to_the_kernel_and_never_to_a_signal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked: list[int] = []
        monkeypatch.setattr(
            spill_module,
            "os",
            SimpleNamespace(name="nt", kill=lambda *a: pytest.fail("a signal was sent")),
        )
        monkeypatch.setattr(
            Spill,
            "_running_on_windows",
            staticmethod(lambda pid: asked.append(pid) or True),
        )
        assert Spill.running(4321) is True
        assert asked == [4321]

    def test_a_live_process_runs_and_an_exited_one_does_not_on_this_platform(self) -> None:
        """The real question, asked the way this platform asks it: the kernel on Windows, a signal
        elsewhere. The pid of a child that has exited and been waited for names no process."""
        import subprocess
        import sys

        done = subprocess.Popen([sys.executable, "-c", "pass"])
        done.wait()
        assert Spill.running(os.getpid()) is True
        assert Spill.running(done.pid) is False

    def test_the_kernel_calls_are_declared_with_their_prototypes(self) -> None:
        """A `HANDLE` is pointer-sized: undeclared, ctypes takes it as a 32-bit `int`."""
        import ctypes
        from ctypes import wintypes

        call = lambda: SimpleNamespace(restype=None, argtypes=None)  # noqa: E731
        kernel = SimpleNamespace(OpenProcess=call(), GetExitCodeProcess=call(), CloseHandle=call())
        assert Spill.declared(kernel) is kernel
        assert kernel.OpenProcess.restype is wintypes.HANDLE
        assert kernel.OpenProcess.argtypes == [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        assert kernel.GetExitCodeProcess.argtypes == [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        assert kernel.CloseHandle.argtypes == [wintypes.HANDLE]
        assert {kernel.GetExitCodeProcess.restype, kernel.CloseHandle.restype} == {wintypes.BOOL}
        assert ctypes.sizeof(kernel.OpenProcess.restype) == ctypes.sizeof(ctypes.c_void_p)


class TestStreamBudgetLedger:
    def test_a_ledger_held_by_another_reader_is_waited_for(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        answers = itertools.chain([False, False], itertools.repeat(True))
        slept: list[float] = []
        monkeypatch.setattr(FileLocks, "take", staticmethod(lambda fd: next(answers)))
        monkeypatch.setattr(FileLocks, "release", staticmethod(lambda fd: None))
        monkeypatch.setattr(FileLocks, "available", staticmethod(lambda: True))
        monkeypatch.setattr("time.sleep", slept.append)
        assert StreamBudget.charge(str(tmp_path), 10, 100) is True
        assert slept == [StreamBudget.POLL, StreamBudget.POLL]
        assert StreamBudget.spent(str(tmp_path)) == 10


class EmptyReads(WindowSource):
    """A source that says it holds bytes and then returns none: a file truncated under the reader."""

    def __init__(self, size: int) -> None:
        self.size = size

    @contextlib.contextmanager
    def reader(self) -> Iterator[Callable[[int, int], bytes]]:
        yield lambda offset, length: b""


class TestWindows:
    def test_a_file_that_vanished_is_reported_as_changed(self, tmp_path: Path) -> None:
        source = DiskWindows(str(tmp_path / "gone"), (0, 0, 5, 0))
        with pytest.raises(WindowSourceChanged), source.reader():
            pytest.fail("a missing file was opened")

    def test_an_aligned_walk_with_no_room_for_a_window_yields_nothing(self) -> None:
        source = BytesWindows(b"abc\ndef\n")
        assert list(Windows.aligned(source, size=0, limit=100, cut=lambda data: 0)) == []

    def test_an_aligned_walk_stops_where_the_source_stops_answering(self) -> None:
        assert list(Windows.aligned(EmptyReads(50), size=10, limit=100, cut=lambda d: 0)) == []

    def test_an_overlapping_walk_past_the_end_of_the_limit_yields_nothing(self) -> None:
        source = BytesWindows(b"0123456789")
        assert list(Windows.iterate(source, b"0123456789", size=4, overlap=2, limit=10)) == []
        assert list(Windows.iterate(source, b"01", size=0, overlap=2, limit=10)) == []

    def test_an_overlapping_walk_stops_where_the_source_stops_answering(self) -> None:
        assert list(Windows.iterate(EmptyReads(50), b"ab", size=10, overlap=2, limit=50)) == []
