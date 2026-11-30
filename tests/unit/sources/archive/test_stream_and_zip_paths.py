"""Paths of the archive readers that one Python or one kind of input reaches, driven on every Python.

Coverage is measured on one interpreter (3.12). A line that only another Python reaches, such as the
`ValueError` Python 3.14's `zipfile.is_zipfile` raises for an end record that lies before the bytes held, or the
zstd stream the standard library reads only from 3.14, would stay unmeasured there. Each is driven here by
replacing the one call that differs, so the reader's answer to it is tested on every version.
"""

from __future__ import annotations

import io
import zipfile
from typing import Any

import pytest

from cordon_scanner.foundation.limits import DEFAULT_LIMITS
from cordon_scanner.sources import lone_stream
from cordon_scanner.sources.archive import ArchiveReader
from cordon_scanner.sources.lone_stream import LoneStream, _Decompressing
from cordon_scanner.sources.zip_entries import ZipEntries


class CutStream:
    """A stand-in for a decoder stream: one read gives bytes, the next meets an early end."""

    def __init__(self) -> None:
        self.calls = 0

    def read(self, size: int = -1) -> bytes:
        self.calls += 1
        if self.calls == 1:
            return b"abc"
        raise EOFError


class TestAStreamThatDoesNotDecode:
    def test_a_gzip_body_that_is_not_deflate_is_a_corrupt_stream(self) -> None:
        header = b"\x1f\x8b\x08\x00" + b"\x00" * 4 + b"\x00\xff"
        stream = _Decompressing(header + b"\xff" * 24, "gzip")
        with pytest.raises(ValueError, match="a corrupt gzip stream"):
            stream.read()


class TestAStreamTheStandardLibraryReadsOnlyOnSomePythons:
    @staticmethod
    def opened(monkeypatch: pytest.MonkeyPatch) -> tuple[Any, Any]:
        monkeypatch.setattr(
            lone_stream.CompressedHeader, "format_of", staticmethod(lambda data: "zstd")
        )
        monkeypatch.setattr(
            lone_stream._BudgetedStream, "open", staticmethod(lambda data, **kwargs: CutStream())
        )
        return LoneStream._open(
            b"\x28\xb5\x2f\xfd", path="f.zst", limits=DEFAULT_LIMITS, deadline=None
        )

    def test_what_it_reads_is_returned_and_the_stream_is_not_marked_cut(self, monkeypatch) -> None:
        stream, tolerant = self.opened(monkeypatch)
        assert stream is tolerant
        assert stream.read(10) == b"abc" and tolerant.cut is False

    def test_an_early_end_reads_as_an_end_and_is_recorded(self, monkeypatch) -> None:
        stream, tolerant = self.opened(monkeypatch)
        stream.read(10)
        assert stream.read(10) == b"" and tolerant.cut is True


class TestAZipWithADirectoryEntry:
    def test_the_directory_is_skipped_and_the_file_beside_it_is_kept(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("pkg/", b"")
            archive.writestr("pkg/a.txt", b"words\n" * 10)
        result = ArchiveReader.extract(buffer.getvalue(), path="pkg.zip", limits=DEFAULT_LIMITS)
        assert [m.name for m in result.members] == ["pkg/a.txt"]
        assert result.rejected == []


class TestAnEndRecordPython314RefusesToCheck:
    def test_it_is_read_as_a_zip_and_not_as_plain_bytes(self, monkeypatch) -> None:
        def refuse(reader: Any) -> bool:
            raise ValueError("negative seek value -46")

        monkeypatch.setattr(zipfile, "is_zipfile", refuse)
        assert ZipEntries.has_directory(io.BytesIO(b"PK\x05\x06" + b"\x00" * 18)) is True
