"""Small edges of the archive readers: a tar written without the ustar magic, link targets that are empty or only climb in place,
a lone lzma header declaring a size no real stream has, resource forks and cpio headers cut short, an ar member with a BSD long name,
and a compressed stream whose input ends."""

from __future__ import annotations

import io
import lzma
import struct
import tarfile
from pathlib import Path, PurePosixPath

import pytest

from cordon_scanner.sources.ar_reader import ArReader
from cordon_scanner.sources.archive_names import MemberNames
from cordon_scanner.sources.base import WorkingTreeSource
from cordon_scanner.sources.lone_stream import _CutTolerant, _Decompressing
from cordon_scanner.sources.signatures import CompressedHeader, NotArchiveFormats, UnopenedFormats


class Tars:
    @staticmethod
    def old_style() -> bytes:
        """A tar header with no `ustar` magic (the oldest layout), its checksum rewritten."""
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as tar:
            info = tarfile.TarInfo("a.txt")
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        data = bytearray(buffer.getvalue())
        data[257:265] = b"\x00" * 8
        data[148:156] = b" " * 8
        data[148:156] = f"{sum(data[:512]):06o}\x00 ".encode()
        return bytes(data)


old_style_tar = Tars.old_style


class TestWhatIsNotAnArchive:
    def test_a_header_in_the_oldest_tar_layout_reads_as_a_tar(self) -> None:
        assert MemberNames.not_an_archive(old_style_tar()) is None

    def test_an_empty_link_target_stays_inside_nothing(self) -> None:
        assert MemberNames.link_stays_inside("a/b", "") is False

    def test_a_target_of_dots_and_empty_parts_stays_inside(self) -> None:
        assert MemberNames.link_stays_inside("a/b", "./x//y") is True


class TestCompressedHeaders:
    def test_a_lone_lzma_header_declaring_a_size_past_the_bound_is_not_one(self) -> None:
        header = bytes([0x5D]) + struct.pack("<I", 1 << 16) + struct.pack("<Q", 1 << 40)
        assert CompressedHeader.lzma_alone(header + b"\x00" * 16) is False


class TestUnopenedFormats:
    def test_a_resource_fork_with_a_descriptor_outside_itself_is_not_one(self) -> None:
        data = bytearray(26 + 12)
        data[:8] = NotArchiveFormats._APPLE_DOUBLE
        struct.pack_into(">H", data, 24, 1)
        struct.pack_into(">III", data, 26, 1, 0, 5)
        assert NotArchiveFormats._apple_double(bytes(data)) is False

    def test_an_odc_cpio_header_is_read_in_octal(self) -> None:
        assert UnopenedFormats._cpio(b"070707" + b"000000") is True
        assert UnopenedFormats._cpio(b"070707" + b"99") is False


class TestAnArMember:
    def test_a_bsd_long_name_is_read_from_the_front_of_the_body(self) -> None:
        name, body = ArReader._name(b"#1/5", b"ab.c\x00rest", b"")
        assert (name, body) == ("ab.c", b"rest")

    def test_a_size_that_is_no_number_is_a_damaged_archive_not_a_crash(self) -> None:
        from cordon_scanner.foundation.errors import ArchiveError

        header = (
            b"a.o".ljust(16)
            + b"0".ljust(12)
            + b"0".ljust(6)
            + b"0".ljust(6)
            + b"644".ljust(8)
            + b"12x4".ljust(10)
        )
        with pytest.raises(ArchiveError, match="no number"):
            ArReader._size(header + b"`\n", "lib.a", 8)

    def test_a_blank_size_is_an_empty_member(self) -> None:
        header = (
            b"a.o".ljust(16)
            + b"0".ljust(12)
            + b"0".ljust(6)
            + b"0".ljust(6)
            + b"644".ljust(8)
            + b"".ljust(10)
        )
        assert ArReader._size(header + b"`\n", "lib.a", 8) == 0


class TestADecompressingStream:
    def test_input_that_ends_before_the_end_marker_says_so(self) -> None:
        stream = _Decompressing(b"", "xz")
        assert stream._step(10) is None
        assert stream.cut is True

    def test_a_cut_zstd_stream_ends_as_an_end_and_is_recorded(self) -> None:
        class Cut:
            def read(self, size: int = -1) -> bytes:
                raise EOFError

        wrapped = _CutTolerant(Cut())
        assert wrapped.read() == b""
        assert wrapped.cut is True
        assert lzma.compress(b"") is not None


class TestTheWorkingTree:
    def test_its_entries_are_what_the_walker_yields(self) -> None:
        class Walker:
            def walk(self, root: Path) -> list[PurePosixPath]:
                return [PurePosixPath("a"), PurePosixPath("b")]

        assert list(WorkingTreeSource().entries(Path("/nonexistent/root"), Walker())) == [  # type: ignore[arg-type]
            PurePosixPath("a"),
            PurePosixPath("b"),
        ]
