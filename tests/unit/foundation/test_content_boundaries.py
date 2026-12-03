"""Edges of reading a file: line lengths, what looks binary, the interpreter, and files that change underfoot."""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from cordon_scanner.foundation import content as content_module
from cordon_scanner.foundation.content import BINARY_SNIFF_BYTES, FileContent, Skipped, SkipReason
from cordon_scanner.foundation.limits import DEFAULT_LIMITS


class TestLongestLine:
    def test_a_carriage_return_ending_the_file_is_not_counted(self) -> None:
        assert FileContent.from_bytes("a.txt", b"abc\r").longest_line == 3
        assert FileContent.from_bytes("a.txt", b"abc\r\ndef\r").longest_line == 3

    def test_a_lone_carriage_return_inside_a_line_is_counted(self) -> None:
        assert FileContent.from_bytes("a.txt", b"ab\rcd").longest_line == 5


class TestLooksBinary:
    def test_a_multibyte_character_cut_by_the_window_is_not_evidence_of_binary(self) -> None:
        raw = b"a" * (BINARY_SNIFF_BYTES - 1) + "é".encode() + b" tail"
        assert FileContent.from_bytes("a.txt", raw)._looks_binary is False

    def test_bytes_that_are_not_utf8_anywhere_in_the_window_are_binary(self) -> None:
        raw = b"a" * 100 + b"\xff\xfe\xfd" + b"b" * 100
        assert FileContent.from_bytes("a.txt", raw)._looks_binary is True

    def test_a_nul_byte_is_binary(self) -> None:
        assert FileContent.from_bytes("a.txt", b"ab\x00cd")._looks_binary is True


class TestInterpreterLanguage:
    MAP = (("py", "python"), (".sh", "shell"))

    @pytest.mark.parametrize(
        "first_line", ["#!/bin/sh", "#!/usr/bin/env sh", "#!/usr/bin/env -S sh"]
    )
    def test_the_interpreter_named_on_the_first_line_gives_its_language(
        self, first_line: str
    ) -> None:
        content = FileContent.from_bytes("run", f"{first_line}\necho hi\n".encode())
        assert content.sniff_language(self.MAP) == "shell"

    def test_an_interpreter_the_map_does_not_know_is_returned_as_named(self) -> None:
        content = FileContent.from_bytes("run", b"#!/usr/bin/perl\nprint 1;\n")
        assert content.sniff_language(self.MAP) == "perl"

    def test_no_extension_and_no_first_line_gives_nothing(self) -> None:
        assert FileContent.from_bytes("run", b"just text\n").sniff_language(self.MAP) is None


class TestLoadingAFile:
    def test_a_symlink_is_reported_as_one_not_as_unreadable(self, tmp_path: Path) -> None:
        target = tmp_path / "real.txt"
        target.write_text("hello", encoding="utf-8")
        link = tmp_path / "link.txt"
        link.symlink_to(target)
        got = FileContent.load(link, "link.txt")
        assert isinstance(got, Skipped)
        assert got.reason == SkipReason.SYMLINK
        assert "not followed" in got.detail

    def test_without_a_no_follow_open_a_link_is_refused_before_it_is_opened(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Windows has no O_NOFOLLOW: the open would follow the link, so the path is examined first.
        target = tmp_path / "real.txt"
        target.write_text("hello", encoding="utf-8")
        link = tmp_path / "link.txt"
        link.symlink_to(target)
        monkeypatch.delattr(content_module.os, "O_NOFOLLOW", raising=False)
        got = FileContent.load(link, "link.txt")
        assert isinstance(got, Skipped)
        assert got.reason == SkipReason.SYMLINK

    def test_without_a_no_follow_open_a_reparse_point_is_refused_as_a_link(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A junction is no symlink to S_ISLNK, only a reparse point by its attributes.
        target = tmp_path / "real.txt"
        target.write_text("hello", encoding="utf-8")
        real = os.lstat(target)
        junction = SimpleNamespace(
            st_mode=real.st_mode, st_dev=real.st_dev, st_ino=real.st_ino, st_file_attributes=0x400
        )
        monkeypatch.delattr(content_module.os, "O_NOFOLLOW", raising=False)
        monkeypatch.setattr(content_module.os, "lstat", lambda path: junction)
        got = FileContent.load(target, "real.txt")
        assert isinstance(got, Skipped)
        assert got.reason == SkipReason.SYMLINK

    def test_without_a_no_follow_open_a_file_that_cannot_be_examined_is_unreadable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delattr(content_module.os, "O_NOFOLLOW", raising=False)
        got = FileContent.load(tmp_path / "gone.txt", "gone.txt")
        assert isinstance(got, Skipped)
        assert got.reason == SkipReason.UNREADABLE

    def test_without_a_no_follow_open_a_file_swapped_after_it_was_examined_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Examined as one file, opened as another: a link put in its place between the two.
        examined = tmp_path / "examined.txt"
        examined.write_text("a", encoding="utf-8")
        opened = tmp_path / "opened.txt"
        opened.write_text("b", encoding="utf-8")
        before = os.lstat(examined)
        monkeypatch.delattr(content_module.os, "O_NOFOLLOW", raising=False)
        monkeypatch.setattr(content_module.os, "lstat", lambda path: before)
        got = FileContent.load(opened, "opened.txt")
        assert isinstance(got, Skipped)
        assert got.reason == SkipReason.SYMLINK
        assert "replaced" in got.detail

    def test_without_a_no_follow_open_an_ordinary_file_is_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        plain = tmp_path / "plain.txt"
        plain.write_text("hello", encoding="utf-8")
        monkeypatch.delattr(content_module.os, "O_NOFOLLOW", raising=False)
        got = FileContent.load(plain, "plain.txt")
        assert isinstance(got, FileContent)

    def test_a_system_that_refuses_a_link_with_another_code_is_still_told_it_is_a_link(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "real.txt"
        target.write_text("hello", encoding="utf-8")
        link = tmp_path / "link.txt"
        link.symlink_to(target)

        def refuse(path: object, flags: int, *rest: object) -> int:
            raise OSError(errno.EMLINK, "too many links")

        monkeypatch.setattr(content_module.os, "open", refuse)
        got = FileContent.load(link, "link.txt")
        assert isinstance(got, Skipped)
        assert got.reason == SkipReason.SYMLINK

    def test_a_file_that_cannot_be_opened_is_unreadable_with_the_system_reason(
        self, tmp_path: Path
    ) -> None:
        got = FileContent.load(tmp_path / "missing.txt", "missing.txt")
        assert isinstance(got, Skipped)
        assert got.reason == SkipReason.UNREADABLE

    def test_something_that_turns_out_to_be_a_link_once_open_is_refused_and_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "a.txt"
        path.write_text("hello", encoding="utf-8")
        opened: list[int] = []
        real_open = os.open
        real_fstat = os.fstat

        def tracked(*args: object, **kwargs: object) -> int:
            descriptor = real_open(*args, **kwargs)  # type: ignore[arg-type]
            opened.append(descriptor)
            return descriptor

        monkeypatch.setattr(content_module.os, "open", tracked)
        monkeypatch.setattr(
            content_module.os, "fstat", lambda fd: SimpleNamespace(st_mode=stat.S_IFLNK)
        )
        got = FileContent.load(path, "a.txt")
        assert isinstance(got, Skipped)
        assert got.reason == SkipReason.SYMLINK
        with pytest.raises(OSError):
            real_fstat(opened[0])

    def test_a_file_that_grew_after_it_was_measured_is_cut_at_the_limit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "grows.txt"
        path.write_bytes(b"x" * 100)
        limits = DEFAULT_LIMITS.merged(max_file_bytes=10)
        real_fstat = os.fstat

        def smaller(fd: int) -> SimpleNamespace:
            real = real_fstat(fd)
            return SimpleNamespace(
                st_mode=real.st_mode,
                st_size=5,
                st_dev=real.st_dev,
                st_ino=real.st_ino,
                st_mtime_ns=real.st_mtime_ns,
            )

        monkeypatch.setattr(content_module.os, "fstat", smaller)
        got = FileContent.load(path, "grows.txt", limits)
        assert isinstance(got, FileContent)
        assert got.truncated is True
        assert len(got.raw) == 10
        assert got.size == 11

    def test_a_failure_while_reading_is_a_skip_not_a_crash(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "a.txt"
        path.write_text("hello", encoding="utf-8")

        def broken(fd: int) -> None:
            raise OSError("input/output error")

        monkeypatch.setattr(content_module.os, "fstat", broken)
        got = FileContent.load(path, "a.txt")
        assert isinstance(got, Skipped)
        assert got.reason == SkipReason.UNREADABLE
        assert "input/output error" in got.detail

    def test_an_oversized_file_that_shrank_while_streaming_hashes_what_was_there(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "shrinks.bin"
        path.write_bytes(b"y" * 30)
        limits = DEFAULT_LIMITS.merged(max_file_bytes=10, max_stream_bytes=1000)
        real_fstat = os.fstat

        def larger(fd: int) -> SimpleNamespace:
            real = real_fstat(fd)
            return SimpleNamespace(
                st_mode=real.st_mode,
                st_size=500,
                st_dev=real.st_dev,
                st_ino=real.st_ino,
                st_mtime_ns=real.st_mtime_ns,
            )

        monkeypatch.setattr(content_module.os, "fstat", larger)
        got = FileContent.load(path, "shrinks.bin", limits)
        assert isinstance(got, FileContent)
        assert got.truncated is True
        assert got.window_source is not None


class TestRepr:
    def test_a_file_shows_its_path_and_size(self) -> None:
        assert (
            repr(FileContent.from_bytes("a/b.txt", b"12345")) == "FileContent('a/b.txt', 5 bytes)"
        )
