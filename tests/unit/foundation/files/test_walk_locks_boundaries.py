"""The walker's handling of loops, vanished files and exclusions, and the lock helper's fallbacks."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from cordon_scanner.foundation.files import walk as walk_module
from cordon_scanner.foundation.files.locks import FileLocks
from cordon_scanner.foundation.files.walk import Walker


class TestWalkerOddTrees:
    def test_a_directory_reached_twice_is_walked_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "a.txt").write_text("x", encoding="utf-8")
        root = str(tmp_path.resolve())
        monkeypatch.setattr(
            walk_module.os,
            "walk",
            lambda *a, **k: iter([(root, [], ["a.txt"]), (root, [], ["a.txt"])]),
        )
        walker = Walker()
        assert [e.real_path.name for e in walker.walk(tmp_path)] == ["a.txt"]

    def test_a_directory_that_cannot_be_examined_is_recorded_and_skipped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        missing = str(tmp_path.resolve() / "gone")
        monkeypatch.setattr(
            walk_module.os, "walk", lambda *a, **k: iter([(missing, [], ["a.txt"])])
        )
        walker = Walker()
        assert list(walker.walk(tmp_path)) == []
        assert [e.path for e in walker.stats.errors] == ["gone"]

    def test_a_file_that_vanishes_after_it_was_listed_is_recorded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = str(tmp_path.resolve())
        monkeypatch.setattr(
            walk_module.os, "walk", lambda *a, **k: iter([(root, [], ["ghost.txt"])])
        )
        walker = Walker()
        assert list(walker.walk(tmp_path)) == []
        assert [e.path for e in walker.stats.errors] == ["ghost.txt"]

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
    def test_a_named_pipe_is_not_read_as_a_file(self, tmp_path: Path) -> None:
        os.mkfifo(tmp_path / "pipe")
        (tmp_path / "real.txt").write_text("x", encoding="utf-8")
        assert [e.real_path.name for e in Walker().walk(tmp_path)] == ["real.txt"]

    def test_an_exclusion_that_covers_a_directory_already_pruned_still_counts_as_used(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "node_modules").mkdir()
        (tmp_path / "node_modules" / "x.js").write_text("x", encoding="utf-8")
        (tmp_path / "keep.js").write_text("x", encoding="utf-8")
        walker = Walker(exclude=("node_modules/",))
        assert [e.real_path.name for e in walker.walk(tmp_path)] == ["keep.js"]
        assert walker.stats.unmatched_patterns == ()

    def test_an_exclusion_that_matches_nothing_is_reported(self, tmp_path: Path) -> None:
        (tmp_path / "keep.js").write_text("x", encoding="utf-8")
        walker = Walker(exclude=("nothing-here/",))
        assert [e.real_path.name for e in walker.walk(tmp_path)] == ["keep.js"]
        assert walker.stats.unmatched_patterns == ("nothing-here/",)

    def test_counting_what_an_exclusion_removed_stops_at_its_cap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        big = tmp_path / "generated"
        big.mkdir()
        for index in range(6):
            (big / f"f{index}.txt").write_text("x", encoding="utf-8")
        monkeypatch.setattr(walk_module, "MAX_COUNTED_EXCLUDED_FILES", 2)
        walker = Walker(exclude=("generated/**",))
        assert list(walker.walk(tmp_path)) == []
        assert walker.stats.files_excluded == 2


class TestWalkerSingleFiles:
    def test_an_excluded_single_file_is_counted_and_not_yielded(self, tmp_path: Path) -> None:
        target = tmp_path / "secret.env"
        target.write_text("x", encoding="utf-8")
        walker = Walker(exclude=("*.env",))
        assert list(walker.walk(target)) == []
        assert walker.stats.files_excluded == 1
        assert walker.stats.files_yielded == 0

    def test_a_path_outside_the_root_has_no_relative_form(self) -> None:
        assert Walker._relative(Path("/a/b"), Path("/c")) == ""
        assert Walker._relative(Path("/c"), Path("/c")) == ""
        assert Walker._relative(Path("/c/d/e"), Path("/c")) == "d/e"

    def test_a_path_the_includes_do_not_name_is_excluded(self) -> None:
        walker = Walker(include=("*.js",))
        assert walker.is_excluded("a.py") is True
        assert walker.is_excluded("a.js") is False


class TestFileLocks:
    def test_a_module_that_is_not_installed_is_none(self) -> None:
        assert FileLocks._module("no_such_module_for_locks") is None

    @pytest.fixture
    def only_msvcrt(self, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
        calls: list[tuple[int, int, int]] = []
        fake = SimpleNamespace(
            LK_NBLCK=2,
            LK_UNLCK=0,
            locking=lambda fd, mode, nbytes: calls.append((fd, mode, nbytes)),
            calls=calls,
        )
        monkeypatch.setattr(
            FileLocks, "_module", staticmethod(lambda name: fake if name == "msvcrt" else None)
        )
        return fake

    def test_with_only_the_windows_module_a_lock_is_taken_at_byte_zero(
        self, tmp_path: Path, only_msvcrt: SimpleNamespace
    ) -> None:
        with (tmp_path / "ledger").open("w+b") as handle:
            assert FileLocks.take(handle.fileno()) is True
            FileLocks.release(handle.fileno())
        assert [mode for _, mode, _ in only_msvcrt.calls] == [2, 0]

    def test_a_lock_someone_else_holds_is_not_taken(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def held(fd: int, mode: int, nbytes: int) -> None:
            raise OSError("locked")

        fake = SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, locking=held)
        monkeypatch.setattr(
            FileLocks, "_module", staticmethod(lambda name: fake if name == "msvcrt" else None)
        )
        with (tmp_path / "ledger").open("w+b") as handle:
            assert FileLocks.take(handle.fileno()) is False
            FileLocks.release(handle.fileno())

    def test_with_nothing_to_lock_with_every_taker_is_let_through(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(FileLocks, "_module", staticmethod(lambda name: None))
        with (tmp_path / "ledger").open("w+b") as handle:
            assert FileLocks.take(handle.fileno()) is True
            FileLocks.release(handle.fileno())
        assert FileLocks.available() is False
