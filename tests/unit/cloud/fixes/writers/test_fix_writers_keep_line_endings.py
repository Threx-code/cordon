"""A fix writer gives a file back with the line endings it had: a project that keeps its files in CRLF is not turned
into one that does not, and a diff shows only the lines a fix changed."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from cordon_scanner.cloud.fix_writers.base import RepoFiles
from support import ROOT

WRITERS = ROOT / "src" / "cordon_scanner" / "cloud" / "fix_writers"


class TestPut:
    def test_a_crlf_file_stays_crlf(self, tmp_path: Path) -> None:
        path = tmp_path / "f.txt"
        path.write_bytes(b"a\r\nb\r\nc\r\n")
        RepoFiles.put(path, "a\nB\nc\n")
        assert path.read_bytes() == b"a\r\nB\r\nc\r\n"

    def test_an_lf_file_stays_lf(self, tmp_path: Path) -> None:
        path = tmp_path / "f.txt"
        path.write_bytes(b"a\nb\n")
        RepoFiles.put(path, "a\nB\n")
        assert path.read_bytes() == b"a\nB\n"

    def test_text_that_already_has_crlf_is_not_doubled(self, tmp_path: Path) -> None:
        path = tmp_path / "f.txt"
        path.write_bytes(b"a\r\nb\r\n")
        RepoFiles.put(path, "a\r\nB\r\n")
        assert path.read_bytes() == b"a\r\nB\r\n"

    def test_a_file_that_is_mostly_lf_is_written_with_lf(self, tmp_path: Path) -> None:
        path = tmp_path / "f.txt"
        path.write_bytes(b"a\r\nb\nc\nd\n")
        RepoFiles.put(path, "a\nB\nc\nd\n")
        assert b"\r" not in path.read_bytes()

    def test_a_file_that_does_not_exist_yet_is_written_with_lf(self, tmp_path: Path) -> None:
        path = tmp_path / "new.txt"
        RepoFiles.put(path, "a\nb\n")
        assert path.read_bytes() == b"a\nb\n"


class TestEveryWriterGivesTheFileBackThroughIt:
    @pytest.mark.parametrize(
        "path", sorted(WRITERS.rglob("*.py")), ids=lambda p: p.relative_to(WRITERS).as_posix()
    )
    def test_no_writer_writes_a_text_file_by_itself(self, path: Path) -> None:
        if path.name == "base.py":
            return
        assert not re.search(
            r"\.write_text\(|\.open\(\s*\"w\"", path.read_text(encoding="utf-8")
        ), (
            "write through RepoFiles.put (or RepoFiles.write), which keeps the file's own line endings"
        )
