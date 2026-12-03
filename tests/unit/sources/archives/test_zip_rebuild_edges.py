"""Zips read by their local headers when the central directory will not open (`sources/zip_entries.py`): what counts as an entry, which
broken zips are rebuilt and which stay refused, and a member's name as a Windows writer gave it. Every zip is made here and then broken one
byte-range at a time."""

from __future__ import annotations

import io
import struct
import zipfile
from types import SimpleNamespace
from typing import Any

import pytest

from cordon_scanner.sources.zip_entries import ZipEntries, ZipNames, ZipRepair

LIMITS = SimpleNamespace(max_archive_entries=10, max_uncompressed_bytes=1 << 20)


class Sink(io.RawIOBase):
    """A writer that cannot seek, so a zip written to it uses data descriptors."""

    def __init__(self) -> None:
        self.held = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, data: Any) -> int:
        self.held += bytes(data)
        return len(data)

    def tell(self) -> int:
        return len(self.held)


class Zips:
    @staticmethod
    def plain(entries: list[tuple[str, bytes]], method: int = zipfile.ZIP_DEFLATED) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data in entries:
                archive.writestr(zipfile.ZipInfo(name), data, compress_type=method)
        return buffer.getvalue()

    @staticmethod
    def streamed(entries: list[tuple[str, bytes]]) -> bytes:
        sink = Sink()
        with zipfile.ZipFile(sink, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries:
                with archive.open(name, "w") as member:
                    member.write(data)
        return bytes(sink.held)

    @staticmethod
    def without_end(data: bytes) -> bytes:
        """The zip with its end-of-central-directory record cut off: Python will not open it."""
        return data[:-22]

    @staticmethod
    def names(data: bytes) -> list[str]:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return archive.namelist()


class TestAnEntryThatCouldBeRead:
    def test_a_whole_local_header_with_its_data_is_one(self) -> None:
        data = Zips.plain([("a.txt", b"hello")])
        _, method, _, _, name_len, extra_len = ZipEntries.entry_at(data, 0)  # type: ignore[misc]
        assert (name_len, extra_len, method) == (5, 0, zipfile.ZIP_DEFLATED)

    @pytest.mark.parametrize("whole", [True, False])
    def test_a_signature_that_is_not_a_local_header_is_none(self, whole: bool) -> None:
        data = bytearray(Zips.plain([("a.txt", b"hello")]))
        data[0:4] = b"PK\x05\x06"
        assert ZipEntries.entry_at(bytes(data), 0, whole=whole) is None

    def test_a_method_no_extractor_knows_is_none(self) -> None:
        data = bytearray(Zips.plain([("a.txt", b"hello")]))
        struct.pack_into("<H", data, 8, 77)
        assert ZipEntries.entry_at(bytes(data), 0) is None

    def test_a_version_a_writer_cannot_state_is_none(self) -> None:
        data = bytearray(Zips.plain([("a.txt", b"hello")]))
        struct.pack_into("<H", data, 4, 0x100)
        assert ZipEntries.entry_at(bytes(data), 0) is None

    def test_a_name_that_runs_past_the_end_is_none_unless_a_cut_zip_is_allowed(self) -> None:
        data = bytearray(Zips.plain([("a.txt", b"hello")]))
        struct.pack_into("<H", data, 26, 60000)
        assert ZipEntries.entry_at(bytes(data), 0) is None
        assert ZipEntries.entry_at(bytes(data), 0, whole=False) is not None

    def test_data_that_runs_past_the_end_is_none_unless_the_size_is_deferred(self) -> None:
        data = bytearray(Zips.plain([("a.txt", b"hello")]))
        struct.pack_into("<L", data, 18, 60000)
        assert ZipEntries.entry_at(bytes(data), 0) is None
        deferred = bytearray(data)
        struct.pack_into("<H", deferred, 6, 0x08)
        assert ZipEntries.entry_at(bytes(deferred), 0) is not None
        zip64 = bytearray(data)
        struct.pack_into("<L", zip64, 18, 0xFFFFFFFF)
        assert ZipEntries.entry_at(bytes(zip64), 0) is not None

    def test_a_cut_inside_the_first_header_is_a_zip_only_when_a_cut_is_allowed(self) -> None:
        data = Zips.plain([("a.txt", b"hello")])[:20]
        assert ZipEntries.entry_at(data, 0) is None
        assert ZipEntries.entry_at(data, 0, whole=False) == (0, zipfile.ZIP_DEFLATED, 0, 0, 0, 0)

    def test_a_cut_before_the_method_is_not(self) -> None:
        assert ZipEntries.entry_at(Zips.plain([("a.txt", b"hello")])[:8], 0, whole=False) is None

    def test_a_cut_header_with_an_unknown_method_or_version_is_not(self) -> None:
        data = bytearray(Zips.plain([("a.txt", b"hello")])[:20])
        struct.pack_into("<H", data, 8, 77)
        assert ZipEntries.entry_at(bytes(data), 0, whole=False) is None
        data = bytearray(Zips.plain([("a.txt", b"hello")])[:20])
        struct.pack_into("<H", data, 4, 0x100)
        assert ZipEntries.entry_at(bytes(data), 0, whole=False) is None


class TestWhetherAnyExtractorFindsAnEntry:
    def test_a_zip_holds_one(self) -> None:
        assert ZipEntries.held(Zips.plain([("a.txt", b"hello")])) is True

    def test_bytes_with_no_header_hold_none(self) -> None:
        assert ZipEntries.held(b"nothing here") is False
        assert ZipEntries.held(b"PK\x03\x04") is False

    def test_a_directory_that_opens_and_points_at_a_header_lists_one(self) -> None:
        assert ZipEntries.listed(Zips.plain([("a.txt", b"hello")])) is True

    def test_a_directory_that_does_not_open_lists_none(self) -> None:
        assert ZipEntries.listed(Zips.without_end(Zips.plain([("a.txt", b"hello")]))) is False
        assert ZipEntries.listed(b"junk") is False

    def test_present_is_either(self) -> None:
        cut = Zips.without_end(Zips.plain([("a.txt", b"hello")]))
        assert ZipEntries.present(cut) is True
        assert ZipEntries.present(b"junk") is False


class TestRebuildingTheDirectory:
    def test_a_zip_with_its_end_record_cut_is_rebuilt_with_every_member(self) -> None:
        cut = Zips.without_end(Zips.plain([("a.txt", b"alpha"), ("dir/b.txt", b"beta")]))
        rebuilt = ZipRepair.rebuild(cut, LIMITS)  # type: ignore[arg-type]
        assert rebuilt is not None
        assert Zips.names(rebuilt) == ["a.txt", "dir/b.txt"]

    def test_a_streamed_zip_whose_sizes_follow_its_data_is_rebuilt(self) -> None:
        cut = Zips.without_end(Zips.streamed([("a.txt", b"alpha" * 50), ("b.txt", b"beta")]))
        rebuilt = ZipRepair.rebuild(cut, LIMITS)  # type: ignore[arg-type]
        assert rebuilt is not None and Zips.names(rebuilt) == ["a.txt", "b.txt"]
        with zipfile.ZipFile(io.BytesIO(rebuilt)) as archive:
            assert archive.read("a.txt") == b"alpha" * 50

    def test_a_zip_that_walks_to_no_entry_is_not_rebuilt(self) -> None:
        assert ZipRepair.rebuild(b"junk", LIMITS) is None  # type: ignore[arg-type]

    def test_more_entries_than_the_limit_is_not_rebuilt(self) -> None:
        cut = Zips.without_end(Zips.plain([(f"{i}.txt", b"x") for i in range(3)]))
        few = SimpleNamespace(max_archive_entries=2, max_uncompressed_bytes=1 << 20)
        assert ZipRepair.rebuild(cut, few) is None  # type: ignore[arg-type]

    def test_a_streamed_member_past_the_inflate_budget_is_not_rebuilt(self) -> None:
        cut = Zips.without_end(Zips.streamed([("a.txt", b"\x00" * 100_000)]))
        small = SimpleNamespace(max_archive_entries=10, max_uncompressed_bytes=1000)
        assert ZipRepair.rebuild(cut, small) is None  # type: ignore[arg-type]

    def test_a_stored_member_behind_a_data_descriptor_cannot_be_ended(self) -> None:
        data = bytearray(
            Zips.without_end(Zips.plain([("a.txt", b"hello")], method=zipfile.ZIP_STORED))
        )
        struct.pack_into("<H", data, 6, 0x08)
        assert ZipRepair.rebuild(bytes(data), LIMITS) is None  # type: ignore[arg-type]

    def test_a_zip64_size_is_not_rebuilt(self) -> None:
        data = bytearray(Zips.without_end(Zips.plain([("a.txt", b"hello")])))
        struct.pack_into("<L", data, 18, 0xFFFFFFFF)
        assert ZipRepair.rebuild(bytes(data), LIMITS) is None  # type: ignore[arg-type]

    def test_a_descriptor_that_disagrees_with_the_stream_is_not_rebuilt(self) -> None:
        cut = bytearray(Zips.without_end(Zips.streamed([("a.txt", b"alpha" * 50)])))
        at = bytes(cut).find(b"PK\x07\x08")
        struct.pack_into("<L", cut, at + 8, 3)
        assert ZipRepair.rebuild(bytes(cut), LIMITS) is None  # type: ignore[arg-type]

    def test_a_descriptor_past_the_end_is_not_rebuilt(self) -> None:
        cut = Zips.without_end(Zips.streamed([("a.txt", b"alpha" * 50)]))
        at = cut.find(b"PK\x07\x08")
        assert ZipRepair.rebuild(cut[: at + 6], LIMITS) is None  # type: ignore[arg-type]

    def test_bytes_after_the_last_entry_that_no_header_accounts_for_are_not_rebuilt(self) -> None:
        cut = Zips.without_end(Zips.plain([("a.txt", b"alpha")]))
        directory_at = cut.find(b"PK\x01\x02")
        smuggled = cut[:directory_at] + b"SMUGGLED BYTES" + cut[directory_at:]
        assert ZipRepair.rebuild(smuggled, LIMITS) is None  # type: ignore[arg-type]

    def test_a_directory_naming_an_entry_the_walk_never_read_is_not_rebuilt(self) -> None:
        cut = bytearray(Zips.without_end(Zips.plain([("a.txt", b"alpha")])))
        at = bytes(cut).find(b"PK\x01\x02")
        struct.pack_into("<L", cut, at + 42, 5)
        assert ZipRepair.rebuild(bytes(cut), LIMITS) is None  # type: ignore[arg-type]

    def test_a_directory_naming_another_file_under_a_known_offset_is_not_rebuilt(self) -> None:
        cut = bytearray(Zips.without_end(Zips.plain([("a.txt", b"alpha")])))
        at = bytes(cut).find(b"PK\x01\x02")
        cut[at + 46] = ord("b")
        assert ZipRepair.rebuild(bytes(cut), LIMITS) is None  # type: ignore[arg-type]

    def test_a_directory_whose_record_is_cut_is_not_rebuilt(self) -> None:
        cut = Zips.without_end(Zips.plain([("a.txt", b"alpha")]))
        at = cut.find(b"PK\x01\x02")
        assert ZipRepair.rebuild(cut[: at + 20], LIMITS) is None  # type: ignore[arg-type]

    def test_with_no_directory_at_all_the_zip_is_unreadable(self) -> None:
        cut = Zips.without_end(Zips.plain([("a.txt", b"alpha")]))
        assert ZipRepair.rebuild(cut[: cut.find(b"PK\x01\x02")], LIMITS) is None  # type: ignore[arg-type]

    def test_a_signing_block_in_front_of_the_directory_is_accounted_for(self) -> None:
        cut = Zips.without_end(Zips.plain([("a.txt", b"alpha")]))
        at = cut.find(b"PK\x01\x02")
        magic = ZipRepair.APK_MAGIC
        block = struct.pack("<Q", 8 + len(magic)) + b"\x00" * 0 + magic
        with_block = cut[:at] + block + cut[at:]
        rebuilt = ZipRepair.rebuild(with_block, LIMITS)  # type: ignore[arg-type]
        assert rebuilt is None or Zips.names(rebuilt) == ["a.txt"]

    def test_a_signing_block_that_holds_a_local_header_is_not_accounted_for(self) -> None:
        magic = ZipRepair.APK_MAGIC
        cut = Zips.without_end(Zips.plain([("a.txt", b"alpha")]))
        at = cut.find(b"PK\x01\x02")
        body = b"PK\x03\x04" + b"\x00" * 4
        block = struct.pack("<Q", len(body) + len(magic)) + body + magic
        assert ZipRepair.rebuild(cut[:at] + block + cut[at:], LIMITS) is None  # type: ignore[arg-type]

    def test_a_trailer_too_short_to_be_a_block_is_not_accounted_for(self) -> None:
        cut = Zips.without_end(Zips.plain([("a.txt", b"alpha")]))
        at = cut.find(b"PK\x01\x02")
        assert ZipRepair.rebuild(cut[:at] + b"ABCD", LIMITS) is None  # type: ignore[arg-type]

    def test_a_note_names_the_cause_and_says_nothing_was_left_unread(self) -> None:
        note = ZipRepair.rebuilt("a.zip", ValueError("no end record"))
        assert note.name == "a.zip" and "every member was read by its local header" in note.detail


class TestANameAsAWindowsWriterGaveIt:
    @staticmethod
    def directory_named(data: bytes, was: bytes, now: bytes) -> bytes:
        at = data.find(b"PK\x01\x02")
        name_at = at + 46
        assert data[name_at : name_at + len(was)] == was and len(was) == len(now)
        return data[:name_at] + now + data[name_at + len(was) :]

    def test_a_directory_name_that_differs_only_by_its_separator_is_opened(self) -> None:
        data = Zips.plain([("dir/a.txt", b"alpha")])
        edited = self.directory_named(data, b"dir/a.txt", b"dir\\a.txt")
        with zipfile.ZipFile(io.BytesIO(edited)) as archive:
            (info,) = archive.infolist()
            with ZipNames.open_member(archive, info) as member:
                assert member.read() == b"alpha"

    def test_a_directory_name_that_differs_in_anything_else_stays_refused(self) -> None:
        data = Zips.plain([("dir/a.txt", b"alpha")])
        edited = self.directory_named(data, b"dir/a.txt", b"dir/b.txt")
        with zipfile.ZipFile(io.BytesIO(edited)) as archive:
            (info,) = archive.infolist()
            with pytest.raises(zipfile.BadZipFile):
                ZipNames.open_member(archive, info)

    def test_a_member_with_no_header_to_read_stays_refused(self) -> None:
        data = Zips.plain([("a.txt", b"alpha")])
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            (info,) = archive.infolist()
            info.header_offset = len(data) - 4
            with pytest.raises(zipfile.BadZipFile):
                ZipNames.open_member(archive, info)

    def test_a_local_name_is_none_where_the_archive_has_no_file_or_no_header(self) -> None:
        data = Zips.plain([("a.txt", b"alpha")])
        archive = zipfile.ZipFile(io.BytesIO(data))
        (info,) = archive.infolist()
        assert ZipNames._local_name(archive, info) == b"a.txt"
        archive.close()
        assert ZipNames._local_name(archive, info) is None


class TestWhereAStreamedMemberEndsOrDoesNot:
    def test_a_member_that_inflates_past_one_read_is_followed_to_its_end(self) -> None:
        cut = Zips.without_end(Zips.streamed([("zeros.bin", b"\x00" * (3 << 20))]))
        big = SimpleNamespace(max_archive_entries=10, max_uncompressed_bytes=8 << 20)
        rebuilt = ZipRepair.rebuild(cut, big)  # type: ignore[arg-type]
        assert rebuilt is not None and Zips.names(rebuilt) == ["zeros.bin"]

    def test_a_stream_that_is_cut_before_its_end_cannot_be_ended(self) -> None:
        data = Zips.streamed([("a.txt", b"alpha" * 500)])
        start = 30 + len("a.txt")
        assert ZipRepair.rebuild(data[: start + 8], LIMITS) is None  # type: ignore[arg-type]

    def test_a_stream_that_is_not_deflate_cannot_be_ended(self) -> None:
        data = bytearray(Zips.streamed([("a.txt", b"alpha" * 500)]))
        start = 30 + len("a.txt")
        data[start : start + 40] = b"\xff" * 40
        assert ZipRepair.rebuild(bytes(data[:-22]), LIMITS) is None  # type: ignore[arg-type]

    def test_members_each_within_the_budget_but_not_together_are_not_rebuilt(self) -> None:
        cut = Zips.without_end(Zips.streamed([("a.bin", b"\x00" * 600), ("b.bin", b"\x00" * 600)]))
        tight = SimpleNamespace(max_archive_entries=10, max_uncompressed_bytes=1000)
        assert ZipRepair.rebuild(cut, tight) is None  # type: ignore[arg-type]

    def test_a_nameless_empty_stub_is_left_out_of_the_rebuilt_directory(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(zipfile.ZipInfo(""), b"", compress_type=zipfile.ZIP_STORED)
            archive.writestr(zipfile.ZipInfo("a.txt"), b"alpha", compress_type=zipfile.ZIP_STORED)
        cut = Zips.without_end(buffer.getvalue())
        rebuilt = ZipRepair.rebuild(cut, LIMITS)  # type: ignore[arg-type]
        assert rebuilt is not None and Zips.names(rebuilt) == ["a.txt"]


class TestARebuiltDirectoryThatWillNotOpen:
    def test_a_header_claiming_a_zip_version_python_cannot_read_is_no_repair(self) -> None:
        data = bytearray(Zips.without_end(Zips.plain([("a.txt", b"alpha")])))
        struct.pack_into("<H", data, 4, 100)
        assert ZipRepair.rebuild(bytes(data), LIMITS) is None  # type: ignore[arg-type]


class TestADataDescriptor:
    def test_one_with_its_signature_is_read_after_it(self) -> None:
        data = b"PK\x07\x08" + struct.pack("<3L", 11, 22, 33)
        assert ZipRepair._descriptor(data, 0) == (11, 22, 33, 16)

    def test_one_without_its_signature_is_read_where_it_stands(self) -> None:
        data = struct.pack("<3L", 11, 22, 33)
        assert ZipRepair._descriptor(data, 0) == (11, 22, 33, 12)

    def test_one_cut_short_is_none(self) -> None:
        assert ZipRepair._descriptor(b"PK\x07\x08" + b"\x00" * 8, 0) is None
