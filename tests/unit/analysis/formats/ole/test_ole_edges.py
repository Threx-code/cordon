"""The OLE compound file reader at its edges: headers it refuses, sector references that lead nowhere, chains that run too long
or loop, a directory with no root, streams it will not open, compressed containers that are cut short, and the modules the `dir`
stream names but the file does not hold."""

from __future__ import annotations

import struct

import pytest

from cordon_scanner.analysis.formats import FormatError, ole
from kits.formatkit import FormatKit

SECTOR = 512
FREE = 0xFFFFFFFF
END = 0xFFFFFFFE


class Built:
    """Files and containers the tests below break on purpose."""

    @staticmethod
    def file(**streams: bytes) -> bytearray:
        return bytearray(
            FormatKit.compound({name.replace("_", "/"): data for name, data in streams.items()})
        )

    @staticmethod
    def container(chunk_header: int, body: bytes) -> bytes:
        return b"\x01" + struct.pack("<H", chunk_header) + body


class TestAHeaderTheReaderRefuses:
    @pytest.mark.parametrize(("offset", "value"), [(0x1E, 10), (0x20, 7)])
    def test_a_sector_or_mini_sector_size_it_does_not_know_is_refused(
        self, offset: int, value: int
    ) -> None:
        raw = Built.file(Data=b"x")
        struct.pack_into("<H", raw, offset, value)
        with pytest.raises(FormatError, match="unsupported compound file sector size"):
            ole.CompoundFile(bytes(raw))

    def test_a_directory_start_past_the_end_of_the_file_is_refused(self) -> None:
        raw = Built.file(Data=b"x")
        struct.pack_into("<I", raw, 0x30, 9999)
        with pytest.raises(FormatError, match="points past the end of the file"):
            ole.CompoundFile(bytes(raw))

    def test_a_directory_whose_first_record_is_not_a_root_is_refused(self) -> None:
        raw = Built.file(Data=b"x")
        raw[2 * SECTOR + 66] = 2
        with pytest.raises(FormatError, match="has no root entry"):
            ole.CompoundFile(bytes(raw))


class TestAnExtraSectorOfFatLocations:
    def test_a_file_that_continues_its_table_is_read_as_it_is_without_it(self) -> None:
        plain = Built.file(Data=b"x" * 40)
        extra = bytes(plain) + struct.pack("<128I", *([FREE] * 127), END)
        sector = len(plain) // SECTOR - 1
        raw = bytearray(extra)
        struct.pack_into("<II", raw, 0x44, sector, 1)
        assert [e.path for e in ole.CompoundFile(bytes(raw)).entries] == [
            e.path for e in ole.CompoundFile(bytes(plain)).entries
        ]


class TestChainsThatRunTooLong:
    def test_a_chain_longer_than_the_limit_is_refused_though_its_stream_claims_less(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        raw = Built.file(Data=b"x" * 1500)
        struct.pack_into("<Q", raw, 2 * SECTOR + 128 + 120, 10)
        monkeypatch.setattr(ole, "MAX_STREAM_BYTES", 1000)
        compound = ole.CompoundFile(bytes(raw))
        [entry] = compound.find("Data")
        with pytest.raises(FormatError, match="larger than the reader's limit"):
            compound.open(entry)

    def test_a_stream_that_claims_more_than_the_limit_is_refused_by_name(self) -> None:
        compound = ole.CompoundFile(bytes(Built.file(Data=b"x")))
        big = ole.Entry("Big", 2, 0, ole.MAX_STREAM_BYTES + 1)
        with pytest.raises(FormatError, match="Big is larger than the reader's limit"):
            compound.open(big)

    def test_a_storage_is_not_a_stream(self) -> None:
        compound = ole.CompoundFile(bytes(Built.file(VBA_dir=b"x")))
        [storage] = compound.find("VBA")
        with pytest.raises(FormatError, match="VBA is not a stream"):
            compound.open(storage)


class TestTheMiniStream:
    def test_a_chain_that_loops_is_refused(self) -> None:
        compound = ole.CompoundFile(bytes(Built.file(Data=b"x")))
        compound.ministream, compound.minifat = b"x" * 128, [1, 0]
        with pytest.raises(FormatError, match="a mini-sector chain loops"):
            compound._mini_bytes(0)

    def test_a_chain_that_leaves_the_table_ends_where_it_leaves(self) -> None:
        compound = ole.CompoundFile(bytes(Built.file(Data=b"x")))
        compound.ministream, compound.minifat = b"a" * 64 + b"b" * 64, [5]
        assert compound._mini_bytes(0) == b"a" * 64


class TestACompressedContainerCutShort:
    def test_an_uncompressed_chunk_is_copied_whole(self) -> None:
        body = b"A" * 4096
        assert ole.VbaSource.decompress(Built.container(0x3FFF, body)) == body

    def test_a_copy_token_with_one_byte_left_is_refused(self) -> None:
        container = Built.container(0xB005, b"\x01" + b"\x00")
        with pytest.raises(FormatError, match="runs past the end of the container"):
            ole.VbaSource.decompress(container)


class TestModulesTheDirectoryNamesButTheFileDoesNotHold:
    def test_a_name_with_no_stream_adds_no_module_and_no_search(self) -> None:
        compound = ole.CompoundFile(
            FormatKit.compound(
                {"VBA/dir": FormatKit.dir_stream({"Ghost": 0}), "VBA/Other": b"Attribute VB_Name"}
            )
        )
        assert ole.VbaSource.vba_modules(compound) == []

    def test_a_stream_that_will_not_decompress_where_the_directory_says_is_searched(self) -> None:
        code = FormatKit.ovba_literal(b'Attribute VB_Name = "M"\r\nSub A()\r\nEnd Sub\r\n')
        compound = ole.CompoundFile(
            FormatKit.compound(
                {
                    "VBA/dir": FormatKit.dir_stream({"M": 0}),
                    "VBA/M": b"\xcc" * 20 + code,
                }
            )
        )
        [module] = ole.VbaSource.vba_modules(compound)
        assert (module.name, "Sub A()" in module.source) == ("M", True)

    def test_a_stream_with_no_source_anywhere_has_an_empty_module(self) -> None:
        compound = ole.CompoundFile(
            FormatKit.compound(
                {"VBA/dir": FormatKit.dir_stream({"M": 0}), "VBA/M": b"nothing to read here"}
            )
        )
        [module] = ole.VbaSource.vba_modules(compound)
        assert module.source == ""

    def test_streams_the_search_finds_no_source_in_are_not_modules(self) -> None:
        compound = ole.CompoundFile(
            FormatKit.compound({"VBA/dir": b"\x00\x01\x02", "VBA/M": b"nothing to read here"})
        )
        assert ole.VbaSource.vba_modules(compound) == []


class TestReadingTheDirectoryRecords:
    def test_a_stream_with_nothing_in_it_declares_no_modules(self) -> None:
        assert ole.VbaSource._dir_records(b"") == []

    def test_a_search_that_finds_the_marker_too_early_finds_nothing(self) -> None:
        assert ole.VbaSource.search_source(b"\x00Attribut") == b""

    def test_a_search_whose_container_will_not_decompress_finds_nothing(self) -> None:
        assert ole.VbaSource.search_source(b"abc\x00Attribute") == b""

    @pytest.mark.parametrize("value", [b"a", b"\x00\xd8"])
    def test_a_unicode_name_that_is_not_utf16_is_none(self, value: bytes) -> None:
        assert ole.VbaDirectory._utf16(value) is None
