"""The blobs git history no longer holds in the tree (`sources/history.py`) at the edges: a batch check that cannot run, a reader that cannot
start or answers with something that is not a blob, one that will not stop, and the commit that introduced a blob. A stand-in repository
and reader answer; no git runs."""

from __future__ import annotations

import io
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from cordon_scanner.foundation.errors import SourceError
from cordon_scanner.sources.history import GitHistory


class Repository:
    """The few things a history asks of its repository."""

    root = Path()

    def __init__(self, log: str = "") -> None:
        self.log = log

    def binary(self) -> str:
        return "/usr/bin/git"

    def run(self, args: list[str], check: bool = True) -> str:
        return self.log


class Reader:
    """`git cat-file --batch`: answers each object id written to it with a header line and the content."""

    def __init__(self, answers: list[bytes], wait_times_out: bool = False) -> None:
        self.stdin = SimpleNamespace(
            write=lambda data: None, flush=lambda: None, close=lambda: None
        )
        self.stdout = io.BytesIO(b"".join(answers))
        self.wait_times_out = wait_times_out
        self.killed = False
        self.waits = 0

    def wait(self, timeout: float | None = None) -> int:
        self.waits += 1
        if self.wait_times_out and not self.killed:
            raise subprocess.TimeoutExpired("git", timeout or 0)
        return 0

    def kill(self) -> None:
        self.killed = True


class Made:
    @staticmethod
    def history(
        monkeypatch: pytest.MonkeyPatch,
        reader: Reader,
        blobs: list[tuple[str, str]],
        **keywords: Any,
    ) -> GitHistory:
        made = GitHistory(Repository(), **keywords)  # type: ignore[arg-type]
        made.removed_blobs = lambda: blobs  # type: ignore[method-assign]
        made._sizes = {oid: 4 for oid, _ in blobs}
        monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: reader)
        return made


class TestTheBatchCheck:
    @pytest.mark.parametrize("failure", [OSError("no git"), subprocess.TimeoutExpired("git", 1)])
    def test_a_check_that_cannot_run_is_a_source_error_naming_why(
        self, monkeypatch: pytest.MonkeyPatch, failure: BaseException
    ) -> None:
        def run(*args: Any, **keywords: Any) -> Any:
            raise failure

        monkeypatch.setattr(subprocess, "run", run)
        with pytest.raises(SourceError, match=r"git cat-file --batch-check failed: "):
            GitHistory(Repository())._batch_check(["abc"])  # type: ignore[arg-type]

    def test_only_complete_lines_with_a_numeric_size_are_kept(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        output = b"aaa blob 12\nbbb tree 40\nccc missing\nddd blob notanumber\neee blob 3 extra\n"
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=output))
        checked = GitHistory(Repository())._batch_check(["aaa"])  # type: ignore[arg-type]
        assert checked == [("aaa", "blob", 12), ("bbb", "tree", 40)]


class TestTheReader:
    def test_one_that_cannot_start_is_a_source_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def start(*args: Any, **keywords: Any) -> Any:
            raise OSError("no git")

        monkeypatch.setattr(subprocess, "Popen", start)
        made = GitHistory(Repository())  # type: ignore[arg-type]
        made.removed_blobs = lambda: [("a" * 40, "x.txt")]  # type: ignore[method-assign]
        made._sizes = {"a" * 40: 3}
        with pytest.raises(SourceError, match="git cat-file --batch could not start"):
            list(made.blobs())

    @pytest.mark.parametrize(
        "header",
        [b"missing\n", b"aaa tree 3\n", b"aaa blob three\n", b"aaa blob\n"],
    )
    def test_an_answer_that_is_not_a_blob_is_passed_over_and_the_next_is_read(
        self, monkeypatch: pytest.MonkeyPatch, header: bytes
    ) -> None:
        reader = Reader([header, b"bbb blob 4\n", b"data\n"])
        made = Made.history(monkeypatch, reader, [("aaa", "a.txt"), ("bbb", "b.txt")])
        found = list(made.blobs())
        assert [(b.object_id, b.data) for b in found] == [("bbb", b"data")]
        assert made.coverage.read == 1

    def test_a_reader_that_will_not_stop_is_killed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        reader = Reader([b"aaa blob 4\n", b"data\n"], wait_times_out=True)
        made = Made.history(monkeypatch, reader, [("aaa", "a.txt")])
        assert [b.data for b in made.blobs()] == [b"data"]
        assert reader.killed and reader.waits == 2

    def test_a_reader_that_stops_by_itself_is_not_killed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        reader = Reader([b"aaa blob 4\n", b"data\n"])
        made = Made.history(monkeypatch, reader, [("aaa", "a.txt")])
        list(made.blobs())
        assert not reader.killed and reader.waits == 1


class TestTheCommitThatIntroducedABlob:
    def test_a_blob_no_commit_added_has_none(self) -> None:
        assert GitHistory(Repository("")).introduced_by("abc") is None  # type: ignore[arg-type]
        assert GitHistory(Repository("\n  \n")).introduced_by("abc") is None  # type: ignore[arg-type]

    def test_the_oldest_commit_is_the_last_line_with_its_date(self) -> None:
        log = "ccc 2026-03-01T00:00:00+00:00\nbbb 2026-02-01T00:00:00+00:00\naaa 2026-01-01T00:00:00+00:00\n"
        assert GitHistory(Repository(log)).introduced_by("abc") == (  # type: ignore[arg-type]
            "aaa",
            "2026-01-01T00:00:00+00:00",
        )

    def test_a_commit_with_no_date_has_an_empty_one(self) -> None:
        assert GitHistory(Repository("aaa\n")).introduced_by("abc") == ("aaa", "")  # type: ignore[arg-type]


class TestABlobTheReaderEndsInTheMiddleOf:
    def test_what_arrived_is_yielded_and_the_blob_is_counted_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        reader = Reader([b"aaa blob 100\n", b"xy"])
        made = Made.history(monkeypatch, reader, [("aaa", "a.txt")], max_blob_bytes=10)
        assert [b.data for b in made.blobs()] == [b"xy"]
        assert made.coverage.read == 1
