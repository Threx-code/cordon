"""The rebuild of a zip's central directory at its edges: an entry's extra field, the inflated total against the budget, an empty member,
the directory's own records read one byte short or one byte long, the bytes after the last entry, and the fields of the directory it
writes. Every zip is built here from inert text."""

from __future__ import annotations

import io
import struct
import zipfile
import zlib
from types import SimpleNamespace

import pytest

from cordon_scanner.sources.zip_entries import ZipEntries, ZipRepair

LIMITS = SimpleNamespace(max_archive_entries=10, max_uncompressed_bytes=1 << 20)


class Built:
    @staticmethod
    def stored(entries: list[tuple[str, bytes]], extra: bytes = b"") -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data in entries:
                info = zipfile.ZipInfo(name)
                info.extra = extra
                archive.writestr(info, data, compress_type=zipfile.ZIP_STORED)
        return buffer.getvalue()

    @staticmethod
    def cut(data: bytes) -> bytes:
        """The zip without its end record: the entries and the directory."""
        return data[:-22]

    @staticmethod
    def stub() -> bytes:
        return ZipEntries.HEADER.pack(ZipEntries.LOCAL, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0)

    @staticmethod
    def entry(name: bytes, body: bytes, flags: int = 0) -> bytes:
        header = ZipEntries.HEADER.pack(
            ZipEntries.LOCAL,
            20,
            flags,
            0,
            0,
            0,
            zlib.crc32(body),
            len(body),
            len(body),
            len(name),
            0,
        )
        return header + name + body

    @staticmethod
    def record(name: bytes, offset: int, body: bytes = b"hi") -> bytes:
        return (
            ZipRepair.CENTRAL.pack(
                b"PK\x01\x02",
                20,
                20,
                0,
                0,
                0,
                0,
                zlib.crc32(body),
                len(body),
                len(body),
                len(name),
                0,
                0,
                0,
                0,
                0,
                offset,
            )
            + name
        )

    @staticmethod
    def with_stub(*records: bytes) -> bytes:
        """A nameless stub, one real entry at offset 30, then `records` as the directory."""
        return Built.stub() + Built.entry(b"a.txt", b"hi") + b"".join(records)


class TestWhatTheWalkReads:
    def test_an_entry_with_an_extra_field_is_read_past_it(self) -> None:
        data = Built.cut(Built.stored([("a.txt", b"hi")], extra=b"\x99\x99\x00\x00"))
        rebuilt = ZipRepair.rebuild(data, LIMITS)  # type: ignore[arg-type]
        assert rebuilt is not None
        assert zipfile.ZipFile(io.BytesIO(rebuilt)).read("a.txt") == b"hi"

    def test_an_empty_member_is_kept(self) -> None:
        data = Built.cut(Built.stored([("a.txt", b""), ("b.txt", b"x")]))
        rebuilt = ZipRepair.rebuild(data, LIMITS)  # type: ignore[arg-type]
        assert rebuilt is not None
        assert zipfile.ZipFile(io.BytesIO(rebuilt)).namelist() == ["a.txt", "b.txt"]

    def test_the_inflated_total_exactly_at_the_budget_is_kept_and_one_less_is_refused(self) -> None:
        sink = io.BytesIO()
        with (
            zipfile.ZipFile(_Unseekable(sink), "w", zipfile.ZIP_DEFLATED) as archive,
            archive.open("a.txt", "w") as member,
        ):
            member.write(b"a" * 100)
        data = Built.cut(sink.getvalue())
        at = SimpleNamespace(max_archive_entries=10, max_uncompressed_bytes=100)
        under = SimpleNamespace(max_archive_entries=10, max_uncompressed_bytes=99)
        assert ZipRepair.rebuild(data, at) is not None  # type: ignore[arg-type]
        assert ZipRepair.rebuild(data, under) is None  # type: ignore[arg-type]


class _Unseekable(io.RawIOBase):
    """A writer that cannot seek, so the zip written to it uses data descriptors."""

    def __init__(self, sink: io.BytesIO) -> None:
        self.sink = sink

    def writable(self) -> bool:
        return True

    def write(self, data: object) -> int:
        return self.sink.write(bytes(data))  # type: ignore[arg-type]

    def tell(self) -> int:
        return self.sink.tell()


class TestTheDirectoryItIsHeldAgainst:
    def test_a_last_record_that_ends_with_the_bytes_is_read(self) -> None:
        data = Built.with_stub(Built.record(b"a.txt", 30), Built.record(b"", 0))
        assert ZipRepair.rebuild(data, LIMITS) is not None  # type: ignore[arg-type]

    def test_a_last_record_one_byte_short_refuses_the_zip(self) -> None:
        data = Built.with_stub(Built.record(b"a.txt", 30), Built.record(b"", 0)[:-1])
        assert ZipRepair.rebuild(data, LIMITS) is None  # type: ignore[arg-type]

    def test_a_record_with_no_name_that_points_at_a_real_entry_refuses_the_zip(self) -> None:
        data = Built.with_stub(Built.record(b"a.txt", 30), Built.record(b"", 30))
        assert ZipRepair.rebuild(data, LIMITS) is None  # type: ignore[arg-type]

    def test_a_named_record_that_points_at_the_stub_refuses_the_zip(self) -> None:
        data = Built.with_stub(Built.record(b"a.txt", 30), Built.record(b"x", 0))
        assert ZipRepair.rebuild(data, LIMITS) is None  # type: ignore[arg-type]

    def test_a_record_straight_after_another_is_checked_too(self) -> None:
        data = Built.with_stub(Built.record(b"a.txt", 30), Built.record(b"b", 999))
        assert ZipRepair.rebuild(data, LIMITS) is None  # type: ignore[arg-type]

    def test_a_name_that_holds_a_record_signature_is_not_read_as_a_record(self) -> None:
        name = "xPK\x01\x02y"
        data = Built.cut(Built.stored([(name, b"hi")]))
        rebuilt = ZipRepair.rebuild(data, LIMITS)  # type: ignore[arg-type]
        assert rebuilt is not None
        assert zipfile.ZipFile(io.BytesIO(rebuilt)).namelist() == [name]


class TestWhatMayFollowTheLastEntry:
    def test_nothing_is_accounted_for(self) -> None:
        assert ZipRepair._accounted(b"abc", 3) is True

    def test_fewer_than_eight_bytes_are_not(self) -> None:
        assert ZipRepair._accounted(b"abcdefg", 0) is False

    def test_a_signing_block_that_ends_with_the_bytes_is_accounted_for(self) -> None:
        block = struct.pack("<Q", 16) + ZipRepair.APK_MAGIC
        assert ZipRepair._accounted(block, 0) is True

    def test_a_signing_block_followed_by_a_directory_is_accounted_for(self) -> None:
        block = struct.pack("<Q", 16) + ZipRepair.APK_MAGIC
        assert ZipRepair._accounted(block + b"PK\x05\x06", 0) is True

    def test_a_signing_block_followed_by_anything_else_is_not(self) -> None:
        block = struct.pack("<Q", 16) + ZipRepair.APK_MAGIC
        assert ZipRepair._accounted(block + b"junk", 0) is False

    def test_a_signing_block_that_claims_more_than_there_is_is_not(self) -> None:
        assert ZipRepair._accounted(struct.pack("<Q", 17) + ZipRepair.APK_MAGIC, 0) is False


class TestTheDirectoryItWrites:
    @pytest.fixture
    def rebuilt(self) -> bytes:
        data = Built.cut(Built.stored([("a.txt", b"hi"), ("b.txt", b"yo")]))
        rebuilt = ZipRepair.rebuild(data, LIMITS)  # type: ignore[arg-type]
        assert rebuilt is not None
        return rebuilt

    def test_each_record_carries_no_extra_field_comment_disk_or_attributes(
        self, rebuilt: bytes
    ) -> None:
        for info in zipfile.ZipFile(io.BytesIO(rebuilt)).infolist():
            assert (info.extra, info.comment, info.volume) == (b"", b"", 0)
            assert (info.internal_attr, info.external_attr) == (0, 0)

    def test_the_end_record_names_one_disk_and_no_comment(self, rebuilt: bytes) -> None:
        sig, disk, start_disk, here, total, size, at, comment = ZipRepair.END.unpack(rebuilt[-22:])
        assert (sig, disk, start_disk, here, total, comment) == (b"PK\x05\x06", 0, 0, 2, 2, 0)
        assert rebuilt[at : at + 4] == b"PK\x01\x02"
        assert size == len(rebuilt) - 22 - at


class TestFlagsThatAreNotADataDescriptor:
    def test_an_entry_flagged_encrypted_still_has_its_size_in_its_header(self) -> None:
        data = Built.entry(b"a.txt", b"hi", flags=1) + Built.record(b"a.txt", 0)
        assert ZipRepair.rebuild(data, LIMITS) is not None  # type: ignore[arg-type]
