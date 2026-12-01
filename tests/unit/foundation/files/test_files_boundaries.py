"""What the foundation's file helpers do at their edges: globs, names, seals, spills, windows, ledgers."""

from __future__ import annotations

import contextlib
import itertools
import os
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace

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
from support import requires_posix_calls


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

    @requires_posix_calls
    def test_a_process_another_user_owns_counts_as_running(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def denied(pid: int, sig: int) -> None:
            raise PermissionError("not yours")

        monkeypatch.setattr(spill_module.os, "kill", denied)
        assert Spill.running(12345) is True

    def test_a_process_that_does_not_exist_is_not_running(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def absent(pid: int, sig: int) -> None:
            raise ProcessLookupError(pid)

        monkeypatch.setattr(spill_module.os, "kill", absent)
        assert Spill.running(12345) is False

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
