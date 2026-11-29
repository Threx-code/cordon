"""DEX and .NET metadata readers on indexes and encodings that run off their tables: a run asked for an index it lacks, a varint of five
long bytes, a field whose varints do not decode, heap indexes read past the end, and a table directory with an unknown table."""

from __future__ import annotations

import struct

import pytest

from cordon_scanner.detect.binary.modules.dotnet_metadata import Heaps, Tables
from cordon_scanner.detect.binary.modules.formats.dex import Dex, Runs
from cordon_scanner.detect.binary.modules.layout import Cursor


class TestRuns:
    def test_an_index_past_the_runs_is_a_missing_key(self) -> None:
        runs = Runs()
        runs.add([{"name": b"a"}])
        assert runs[0] == {"name": b"a"}
        for key in (1, -1, "0"):
            with pytest.raises(KeyError):
                runs[key]  # type: ignore[index]


class TestDexEncodings:
    @staticmethod
    def reader(data: bytes) -> Dex:
        dex = object.__new__(Dex)
        dex.cur = Cursor(data)
        dex.n = len(data)
        return dex

    def test_a_varint_that_never_ends_in_five_bytes_is_none(self) -> None:
        assert self.reader(b"\x80" * 8).varint(0) is None

    def test_a_field_whose_varints_do_not_decode_names_no_field(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Dex, "_varints", lambda self, at, count: None)
        assert Dex._field(self.reader(b""), 0, 7, 0, 0) == (None, 0, 7)


class TestHeaps:
    def test_an_index_that_is_not_a_number_reads_nothing(self) -> None:
        heaps = Heaps(Cursor(b"\x00" * 8), 0, 8, 0)
        assert heaps.text(None) is None and heaps.blob_at(None) == (0, 0)


class TestATableDirectory:
    @staticmethod
    def header(valid: int, heap_sizes: int = 0) -> bytes:
        head = bytearray(24)
        head[6] = heap_sizes
        head[8:16] = struct.pack("<Q", valid)
        return bytes(head) + struct.pack("<I", 1) * 70

    def test_a_directory_naming_a_table_the_catalog_lacks_is_cut_short(self) -> None:
        data = self.header(1 << 63)
        tables = Tables.walk(Cursor(data), 0, 0, (0, 0))
        assert tables is not None and tables.completed is False


class TestZipDirectoryOnStandIns:
    def test_a_directory_field_past_the_file_is_no_zip(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.zip import Directory, NotZip

        directory = object.__new__(Directory)
        directory.cur = Cursor(b"")
        with pytest.raises(NotZip):
            directory._u(0, 4)

    def test_a_zip64_record_that_does_not_fit_the_file_is_no_zip(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.zip import Directory, NotZip

        locator = struct.pack("<IIQI", Directory.ZIP64_LOCATOR, 0, 99, 1)
        data = b"PK\x06\x06" + bytes(6) + locator
        directory = object.__new__(Directory)
        directory.cur = Cursor(data)
        with pytest.raises(NotZip):
            directory._zip64(len(data), len(data))
