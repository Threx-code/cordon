"""7z headers byte by byte: the NUMBER and bit-vector readers, stream, folder and substream records, file
names, the stored, Deflate and BZip2 coders, and every refusal a damaged or unreadable header meets. Each
archive is assembled here from inert bytes."""

from __future__ import annotations

import bz2
import lzma
import struct
import zlib
from typing import ClassVar

import pytest

from cordon_scanner.foundation.errors import ArchiveError
from cordon_scanner.foundation.limits import DEFAULT_LIMITS
from cordon_scanner.sources.archive import ArchiveReader
from cordon_scanner.sources.sevenzip import SevenZipReader, _Cursor, _Folder


class Seven:
    COPY, DEFLATE, BZIP2 = b"\x00", b"\x04\x01\x08", b"\x04\x02\x02"
    LZMA2, LZMA1, X86, PPMD, BCJ2 = (
        b"\x21",
        b"\x03\x01\x01",
        b"\x03\x03\x01\x03",
        b"\x03\x04\x01",
        b"\x03\x03\x01\x1b",
    )

    @staticmethod
    def n(value: int) -> bytes:
        """A NUMBER: the leading ones of the first byte count the bytes after it."""
        for extra in range(8):
            if value < 1 << (7 * (extra + 1)):
                first = (0xFF << (8 - extra)) & 0xFF | (value >> (8 * extra))
                return bytes([first]) + value.to_bytes(8, "little")[:extra]
        return b"\xff" + value.to_bytes(8, "little")

    @staticmethod
    def crc(data: bytes) -> bytes:
        return struct.pack("<I", zlib.crc32(data))

    @staticmethod
    def wrap(header: bytes, tail: bytes = b"") -> bytes:
        start = struct.pack("<QQI", len(tail), len(header), zlib.crc32(header))
        return (
            b"7z\xbc\xaf\x27\x1c\x00\x04"
            + struct.pack("<I", zlib.crc32(start))
            + start
            + tail
            + header
        )

    @staticmethod
    def coder(method: bytes, props: bytes = b"") -> bytes:
        flags = len(method) | (0x20 if props else 0)
        return bytes([flags]) + method + (Seven.n(len(props)) + props if props else b"")

    @staticmethod
    def folder(*coders: bytes, binds: bytes = b"") -> bytes:
        return Seven.n(len(coders)) + b"".join(coders) + binds

    @staticmethod
    def pack_info(*lengths: int, extra: bytes = b"") -> bytes:
        return (
            b"\x06"
            + Seven.n(0)
            + Seven.n(len(lengths))
            + b"\x09"
            + b"".join(map(Seven.n, lengths))
            + extra
            + b"\x00"
        )

    @staticmethod
    def unpack_info(
        folders: bytes, count: int, sizes: list[int], extra: bytes = b""
    ) -> bytes:
        return (
            b"\x07\x0b"
            + Seven.n(count)
            + b"\x00"
            + folders
            + b"\x0c"
            + b"".join(map(Seven.n, sizes))
            + extra
            + b"\x00"
        )

    @staticmethod
    def files_info(
        names: list[str], empty: bytes | None = None, count: int | None = None
    ) -> bytes:
        text = b"".join(name.encode("utf-16-le") + b"\x00\x00" for name in names)
        out = b"\x05" + Seven.n(len(names) if count is None else count)
        if empty is not None:
            out += b"\x0e" + Seven.n(len(empty)) + empty
        return out + b"\x11" + Seven.n(1 + len(text)) + b"\x00" + text + b"\x00"

    @staticmethod
    def header(streams: bytes, files: bytes) -> bytes:
        return b"\x01\x04" + streams + b"\x00" + files + b"\x00"

    @staticmethod
    def stored(
        entries: dict[str, bytes], *, sub: bytes | None = None, **extra: bytes
    ) -> bytes:
        """One folder, the stored coder, the files joined: `sub` replaces the default substreams."""
        body = b"".join(entries.values())
        if sub is None:
            sizes = b"".join(Seven.n(len(v)) for v in list(entries.values())[:-1])
            sub = b"\x08\x0d" + Seven.n(len(entries)) + b"\x09" + sizes + b"\x00"
        streams = (
            Seven.pack_info(len(body), extra=extra.get("pack", b""))
            + Seven.unpack_info(
                Seven.folder(Seven.coder(Seven.COPY)),
                1,
                [len(body)],
                extra.get("unpack", b""),
            )
            + sub
            + extra.get("tail", b"")
        )
        return Seven.wrap(Seven.header(streams, Seven.files_info(list(entries))), body)

    @staticmethod
    def read(data: bytes) -> dict[str, bytes]:
        result = ArchiveReader.extract(data, path="pkg.7z", limits=DEFAULT_LIMITS)
        return {m.name: bytes(m.data) for m in result.members}


class TestCursor:
    def test_the_failure_names_the_path_and_the_cause(self) -> None:
        error = _Cursor(b"", "pkg.7z").fail("x")
        assert str(error) == "pkg.7z: a 7z header that does not parse: x"

    def test_a_byte_past_the_end_is_refused(self) -> None:
        with pytest.raises(ArchiveError, match="it ends early"):
            _Cursor(b"", "p").byte()

    def test_a_field_past_the_end_or_a_negative_one_is_refused(self) -> None:
        cursor = _Cursor(b"abc", "p")
        assert cursor.take(0) == b"" and cursor.take(3) == b"abc"
        with pytest.raises(ArchiveError, match="a field runs past its end"):
            cursor.take(1)
        with pytest.raises(ArchiveError, match="a field runs past its end"):
            _Cursor(b"abc", "p").take(-1)

    def test_a_number_takes_as_many_bytes_as_the_first_byte_has_leading_ones(
        self,
    ) -> None:
        assert _Cursor(b"\x05", "p").number() == 5
        assert _Cursor(b"\x81\x02", "p").number() == 0x102
        assert _Cursor(b"\xc1\x02\x03", "p").number() == 0x010302
        assert (
            _Cursor(b"\xff" + (1 << 40).to_bytes(8, "little"), "p").number() == 1 << 40
        )

    def test_a_count_past_its_bound_is_refused(self) -> None:
        assert _Cursor(b"\x05", "p").count(5) == 5
        with pytest.raises(ArchiveError, match="a count of 6, past 5"):
            _Cursor(b"\x06", "p").count(5)

    def test_bits_run_most_significant_first_across_bytes(self) -> None:
        assert _Cursor(b"\xa0", "p").bits(3) == [True, False, True]
        assert _Cursor(b"\x01\x80", "p").bits(9) == [False] * 7 + [True, True]
        assert _Cursor(b"", "p").bits(0) == []

    def test_a_vector_longer_than_its_bytes_is_refused(self) -> None:
        with pytest.raises(ArchiveError, match="it ends early"):
            _Cursor(b"\x01", "p").bits(9)

    def test_digests_are_all_defined_or_a_bit_vector_of_them(self) -> None:
        crcs = struct.pack("<II", 7, 9)
        assert _Cursor(b"\x01" + crcs, "p").digests(2) == [7, 9]
        assert _Cursor(b"\x00\x80" + struct.pack("<I", 7), "p").digests(2) == [7, None]


class TestStoredFolders:
    FILES: ClassVar[dict[str, bytes]] = {"a.txt": b"aaaa", "b.txt": b"bbbbbb"}

    def test_a_stored_pair_is_read_with_its_substream_digests(self) -> None:
        a, b = self.FILES["a.txt"], self.FILES["b.txt"]
        sub = b"\x08\x0d\x02\x09\x04\x0a\x01" + Seven.crc(a) + Seven.crc(b) + b"\x00"
        assert Seven.read(Seven.stored(self.FILES, sub=sub)) == self.FILES

    def test_a_substream_digest_that_does_not_hold_names_the_file(self) -> None:
        a = self.FILES["a.txt"]
        sub = b"\x08\x0d\x02\x09\x04\x0a\x01" + Seven.crc(a) + Seven.crc(a) + b"\x00"
        with pytest.raises(
            ArchiveError, match=r"pkg\.7z: b\.txt: a 7z CRC that does not hold"
        ):
            Seven.read(Seven.stored(self.FILES, sub=sub))

    def test_a_substream_property_that_is_not_a_digest_is_refused(self) -> None:
        sub = b"\x08\x0d\x02\x09\x04\x55"
        with pytest.raises(ArchiveError, match="property 85 in the substreams info"):
            Seven.read(Seven.stored(self.FILES, sub=sub))

    def test_substreams_larger_than_their_folder_are_refused(self) -> None:
        sub = b"\x08\x0d\x02\x09" + Seven.n(100) + b"\x00"
        with pytest.raises(ArchiveError, match="substreams larger than their folder"):
            Seven.read(Seven.stored(self.FILES, sub=sub))

    def test_a_folder_with_no_files_decodes_nothing_to_keep(self) -> None:
        sub = b"\x08\x0d\x00\x00"
        header = Seven.header(
            Seven.pack_info(3)
            + Seven.unpack_info(Seven.folder(Seven.coder(Seven.COPY)), 1, [3])
            + sub,
            Seven.files_info([""], empty=b"\x80"),
        )
        assert Seven.read(Seven.wrap(header, b"xyz")) == {}

    def test_an_empty_file_is_not_a_member(self) -> None:
        body = b"real"
        streams = Seven.pack_info(4) + Seven.unpack_info(
            Seven.folder(Seven.coder(Seven.COPY)), 1, [4]
        )
        header = Seven.header(
            streams, Seven.files_info(["dir", "a.txt"], empty=b"\x80")
        )
        assert Seven.read(Seven.wrap(header, body)) == {"a.txt": body}

    def test_two_folders_share_the_digests_the_folders_do_not_state(self) -> None:
        one, two_a, two_b = b"1111", b"222", b"33333"
        streams = (
            Seven.pack_info(4, 8)
            + Seven.unpack_info(
                Seven.folder(Seven.coder(Seven.COPY)) * 2,
                2,
                [4, 8],
                extra=b"\x0a\x01" + Seven.crc(one) + Seven.crc(two_a + two_b),
            )
            + b"\x08\x0d\x01\x02\x09"
            + Seven.n(3)
            + b"\x0a\x01"
            + Seven.crc(two_a)
            + Seven.crc(two_b)
            + b"\x00"
        )
        files = Seven.files_info(["a", "b", "c"])
        data = Seven.wrap(Seven.header(streams, files), one + two_a + two_b)
        assert Seven.read(data) == {"a": one, "b": two_a, "c": two_b}

    def test_a_pack_digest_that_holds_is_kept_and_checked(self) -> None:
        body = b"packed bytes"
        good = Seven.stored({"a": body}, pack=b"\x0a\x01" + Seven.crc(body))
        assert Seven.read(good) == {"a": body}
        bad = Seven.stored({"a": body}, pack=b"\x0a\x01" + Seven.crc(b"other"))
        with pytest.raises(ArchiveError, match="packed stream whose CRC does not hold"):
            Seven.read(bad)

    def test_a_pack_info_property_nobody_knows_is_refused(self) -> None:
        with pytest.raises(ArchiveError, match="property 85 in the pack info"):
            Seven.read(Seven.stored({"a": b"x"}, pack=b"\x55"))

    def test_a_streams_property_nobody_knows_is_refused(self) -> None:
        with pytest.raises(ArchiveError, match="property 85 in the streams info"):
            Seven.read(Seven.stored({"a": b"x"}, sub=b"", tail=b"\x55"))

    def test_an_unpack_property_nobody_knows_is_refused(self) -> None:
        with pytest.raises(ArchiveError, match="property 85 in the unpack info"):
            Seven.read(Seven.stored({"a": b"x"}, unpack=b"\x55"))


class TestFolderRecords:
    @staticmethod
    def header_with(folders_info: bytes) -> bytes:
        streams = Seven.pack_info(1) + folders_info
        return Seven.wrap(Seven.header(streams, Seven.files_info(["a"])), b"x")

    def test_unpack_info_without_its_folders_is_refused(self) -> None:
        with pytest.raises(ArchiveError, match="unpack info without its folders"):
            Seven.read(self.header_with(b"\x07\x55"))

    def test_folders_kept_elsewhere_are_refused(self) -> None:
        with pytest.raises(ArchiveError, match="folders kept elsewhere"):
            Seven.read(self.header_with(b"\x07\x0b\x01\x01"))

    def test_folders_without_their_sizes_are_refused(self) -> None:
        info = b"\x07\x0b\x01\x00" + Seven.folder(Seven.coder(Seven.COPY)) + b"\x55"
        with pytest.raises(ArchiveError, match="folders without their sizes"):
            Seven.read(self.header_with(info))

    def test_alternative_coders_are_refused(self) -> None:
        coder = bytes([0x01 | 0x80]) + Seven.COPY
        info = b"\x07\x0b\x01\x00" + Seven.n(1) + coder + b"\x0c" + Seven.n(1) + b"\x00"
        with pytest.raises(ArchiveError, match="alternative coders"):
            Seven.read(self.header_with(info))

    def test_a_coder_with_several_packed_streams_is_named_and_refused(self) -> None:
        coder = (
            bytes([0x10 | 0x01]) + Seven.COPY + Seven.n(2) + Seven.n(1)
        )  # two in, one out
        info = (
            b"\x07\x0b\x01\x00"
            + Seven.n(1)
            + coder
            + Seven.n(0)
            + Seven.n(1)
            + b"\x0c"
            + Seven.n(1)
            + b"\x00"
        )
        with pytest.raises(ArchiveError, match=r"several packed streams \(BCJ2\)"):
            Seven.read(self.header_with(info))

    def test_a_folder_of_a_size_it_cannot_state_is_refused(self) -> None:
        with pytest.raises(
            ArchiveError, match="folder of -1 bytes, past the archive budget"
        ):
            SevenZipReader._decode(b"", _Folder(), [], 0, 0, "pkg.7z", 100)

    def test_a_folder_larger_than_the_budget_is_refused_before_decoding(self) -> None:
        folder = _Folder()
        folder.coders, folder.sizes, folder.packed = (
            [(Seven.COPY, 1, 1, b"")],
            [101],
            [0],
        )
        with pytest.raises(
            ArchiveError, match="folder of 101 bytes, past the archive budget"
        ):
            SevenZipReader._decode(b"", folder, [0], 0, 0, "pkg.7z", 100)

    def test_a_folder_that_decodes_to_less_than_it_declares_is_refused(self) -> None:
        folder = _Folder()
        folder.coders, folder.sizes, folder.packed = (
            [(Seven.COPY, 1, 1, b"")],
            [10],
            [0],
        )
        data = b"\x00" * 32 + b"short"
        with pytest.raises(ArchiveError, match="folder that decoded to 5 of 10 bytes"):
            SevenZipReader._decode(data, folder, [5], 0, 0, "pkg.7z", 100)

    def test_an_encoded_header_larger_than_the_budget_is_refused(self) -> None:
        streams = Seven.pack_info(1) + Seven.unpack_info(
            Seven.folder(Seven.coder(Seven.COPY)),
            1,
            [DEFAULT_LIMITS.max_uncompressed_bytes + 1],
        )
        with pytest.raises(ArchiveError, match="past the archive budget"):
            Seven.read(Seven.wrap(b"\x17" + streams + b"\x00", b"x"))


class TestCoderChains:
    @staticmethod
    def folder(
        *methods: bytes, binds: list[tuple[int, int]] | None = None, ins: int = 1
    ) -> _Folder:
        folder = _Folder()
        folder.coders = [(m, ins, 1, b"") for m in methods]
        folder.binds = binds or []
        return folder

    def test_a_coder_that_takes_several_inputs_is_not_a_chain(self) -> None:
        with pytest.raises(ArchiveError, match="coders are not one chain"):
            SevenZipReader._chain(self.folder(Seven.COPY, ins=2), "pkg.7z")

    def test_ppmd_and_bcj2_are_refused_by_name(self) -> None:
        for method, name in ((Seven.PPMD, "PPMd"), (Seven.BCJ2, "BCJ2")):
            with pytest.raises(ArchiveError, match=f"using {name}, not read"):
                SevenZipReader._chain(self.folder(method), "pkg.7z")

    def test_a_coder_the_stdlib_does_not_decode_is_named_by_its_id(self) -> None:
        with pytest.raises(ArchiveError, match="a 7z coder 7f no reader here decodes"):
            SevenZipReader._chain(self.folder(b"\x7f"), "pkg.7z")

    def test_two_coders_with_no_bind_have_no_single_output(self) -> None:
        with pytest.raises(ArchiveError, match="folder without one output"):
            SevenZipReader._chain(self.folder(Seven.COPY, Seven.COPY), "pkg.7z")

    def test_bind_pairs_that_name_a_coder_twice_or_none_are_refused(self) -> None:
        for binds in ([(0, 1), (0, 1)], [(5, 1)], [(0, 7)]):
            with pytest.raises(ArchiveError, match="bind pairs do not hold"):
                SevenZipReader._chain(
                    self.folder(Seven.COPY, Seven.COPY, binds=binds), "pkg.7z"
                )

    def test_a_chain_is_walked_from_its_output_back_to_its_input(self) -> None:
        folder = self.folder(Seven.X86, Seven.LZMA2, binds=[(0, 1)])
        assert SevenZipReader._chain(folder, "pkg.7z") == [
            (Seven.X86, b""),
            (Seven.LZMA2, b""),
        ]


class TestRunningCoders:
    TEXT = b"plain words, plain words, plain words\n" * 20

    def test_deflate_alone_is_inflated(self) -> None:
        packer = zlib.compressobj(wbits=-15)
        packed = packer.compress(self.TEXT) + packer.flush()
        assert (
            SevenZipReader._run([(Seven.DEFLATE, b"")], packed, len(self.TEXT), "p")
            == self.TEXT
        )

    def test_bzip2_alone_is_decompressed(self) -> None:
        packed = bz2.compress(self.TEXT)
        assert (
            SevenZipReader._run([(Seven.BZIP2, b"")], packed, len(self.TEXT), "p")
            == self.TEXT
        )

    def test_deflate_and_bzip2_that_do_not_decode_are_the_archives_error(self) -> None:
        for method in (Seven.DEFLATE, Seven.BZIP2):
            with pytest.raises(ArchiveError, match="a 7z folder that does not decode"):
                SevenZipReader._run(
                    [(method, b"")], b"not a stream at all", 10, "pkg.7z"
                )

    def test_a_branch_filter_before_lzma2_decodes_through_one_raw_chain(self) -> None:
        filters = [{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_LZMA2}]
        packed = lzma.compress(self.TEXT, lzma.FORMAT_RAW, filters=filters)
        chain = [(Seven.X86, b""), (Seven.LZMA2, b"\x10")]
        assert SevenZipReader._run(chain, packed, len(self.TEXT), "p") == self.TEXT

    def test_a_stored_coder_chained_with_another_is_refused(self) -> None:
        chain = [(Seven.COPY, b""), (Seven.LZMA2, b"\x10")]
        with pytest.raises(
            ArchiveError, match="mixing coders the stdlib decodes apart"
        ):
            SevenZipReader._run(chain, b"", 5, "pkg.7z")

    def test_a_damaged_lzma_stream_is_the_archives_error(self) -> None:
        with pytest.raises(ArchiveError, match="a 7z folder that does not decode"):
            SevenZipReader._run([(Seven.LZMA2, b"\x10")], b"\xff" * 20, 10, "pkg.7z")

    def test_lzma_properties_that_are_too_short_are_the_archives_error(self) -> None:
        with pytest.raises(ArchiveError, match="LZMA properties too short"):
            SevenZipReader._run([(Seven.LZMA1, b"\x01")], b"", 4, "pkg.7z")

    def test_a_filter_with_no_properties_is_only_its_id(self) -> None:
        assert SevenZipReader._filter(Seven.X86, b"", 10) == {"id": lzma.FILTER_X86}


class TestFileRecords:
    @staticmethod
    def archive(files: bytes) -> bytes:
        streams = Seven.pack_info(1) + Seven.unpack_info(
            Seven.folder(Seven.coder(Seven.COPY)), 1, [1]
        )
        return Seven.wrap(Seven.header(streams, files), b"x")

    def test_names_kept_elsewhere_are_refused(self) -> None:
        files = b"\x05\x01\x11\x02\x01\x00\x00"
        with pytest.raises(ArchiveError, match="names kept elsewhere"):
            Seven.read(self.archive(files))

    def test_fewer_names_than_files_are_refused(self) -> None:
        with pytest.raises(ArchiveError, match="fewer names than files"):
            Seven.read(self.archive(Seven.files_info(["a"], count=3)))
