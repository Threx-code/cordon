"""The edges of what a zip's local header may claim: each compression method an extractor reads, a header and its data that fit
the bytes exactly or one byte short, and the name a member's local header gives it when the directory spells it another way."""

from __future__ import annotations

import copy
import io
import types
import zipfile
from typing import Any

import pytest

from cordon_scanner.sources.zip_entries import ZipEntries, ZipNames


class Header:
    @staticmethod
    def of(
        method: int = 8,
        *,
        flags: int = 0,
        compressed: int = 0,
        name_len: int = 0,
        extra_len: int = 0,
        version: int = 20,
    ) -> bytes:
        return ZipEntries.HEADER.pack(
            ZipEntries.LOCAL, version, flags, method, 0, 0, 7, compressed, 0, name_len, extra_len
        )


class TestMethods:
    @pytest.mark.parametrize(
        "method", [0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 14, 18, 19, 93, 94, 95, 96, 97, 98, 99]
    )
    def test_every_method_an_extractor_reads_is_an_entry(self, method: int) -> None:
        assert ZipEntries.entry_at(Header.of(method), 0) is not None

    @pytest.mark.parametrize("method", [7, 11, 13, 15, 16, 17, 20, 92, 100])
    def test_a_method_between_them_is_not(self, method: int) -> None:
        assert ZipEntries.entry_at(Header.of(method), 0) is None


class TestWhatFitsTheBytes:
    def test_a_header_with_nothing_after_it_fits_exactly(self) -> None:
        assert ZipEntries.entry_at(Header.of(), 0) == (0, 8, 7, 0, 0, 0)

    def test_a_name_that_ends_where_the_bytes_end_fits(self) -> None:
        assert ZipEntries.entry_at(Header.of(name_len=2) + b"ab", 0) is not None

    def test_a_name_one_byte_past_the_end_does_not(self) -> None:
        assert ZipEntries.entry_at(Header.of(name_len=2) + b"a", 0) is None

    def test_data_that_ends_where_the_bytes_end_fits(self) -> None:
        assert ZipEntries.entry_at(Header.of(compressed=2) + b"ab", 0) is not None

    def test_data_one_byte_past_the_end_does_not(self) -> None:
        assert ZipEntries.entry_at(Header.of(compressed=2) + b"a", 0) is None

    def test_a_cut_zip_counts_with_its_data_missing(self) -> None:
        assert ZipEntries.entry_at(Header.of(compressed=2) + b"a", 0, whole=False) is not None

    def test_a_header_cut_after_its_method_is_still_one(self) -> None:
        cut = Header.of()[:10]
        assert ZipEntries.entry_at(cut, 0, whole=False) == (0, 8, 0, 0, 0, 0)

    def test_a_header_cut_before_its_method_is_not(self) -> None:
        assert ZipEntries.entry_at(Header.of()[:9], 0, whole=False) is None


class TestTheNameALocalHeaderGives:
    @staticmethod
    def archive(local: bytes) -> Any:
        handle = io.BytesIO(Header.of(name_len=len(local)) + local)
        return types.SimpleNamespace(fp=handle)

    def test_a_header_shorter_than_thirty_bytes_gives_no_name(self) -> None:
        archive = types.SimpleNamespace(fp=io.BytesIO(Header.of()[:29]))
        info = types.SimpleNamespace(header_offset=0)
        assert ZipNames._local_name(archive, info) is None  # type: ignore[arg-type]

    def test_a_full_header_with_another_signature_gives_no_name(self) -> None:
        raw = b"PK\x01\x02" + Header.of(name_len=1)[4:] + b"a"
        archive = types.SimpleNamespace(fp=io.BytesIO(raw))
        info = types.SimpleNamespace(header_offset=0)
        assert ZipNames._local_name(archive, info) is None  # type: ignore[arg-type]

    def test_a_header_gives_the_name_it_carries(self) -> None:
        info = types.SimpleNamespace(header_offset=0)
        assert ZipNames._local_name(self.archive(b"a/b"), info) == b"a/b"  # type: ignore[arg-type]


class TestOpeningAMemberTheDirectorySpellsAnotherWay:
    @staticmethod
    def archive(local: bytes) -> Any:
        opened: list[str] = []

        def open_(info: Any) -> str:
            if not opened and info.orig_filename != "same":
                opened.append("first")
                raise zipfile.BadZipFile("names differ")
            return info.orig_filename

        handle = io.BytesIO(Header.of(name_len=len(local)) + local)
        return types.SimpleNamespace(fp=handle, open=open_)

    @staticmethod
    def info(name: str, flags: int) -> Any:
        info = types.SimpleNamespace(header_offset=0, orig_filename=name, flag_bits=flags)
        return copy.copy(info)

    def test_a_utf8_name_is_compared_as_utf8(self) -> None:
        archive = self.archive("é/b".encode())
        opened = ZipNames.open_member(archive, self.info("é\\b", 0x800))  # type: ignore[arg-type]
        assert opened == "é/b"

    def test_a_name_without_the_utf8_flag_is_compared_as_cp437(self) -> None:
        archive = self.archive(b"\x82/b")
        opened = ZipNames.open_member(archive, self.info("é\\b", 0))  # type: ignore[arg-type]
        assert opened == "é/b"

    def test_a_character_cp437_lacks_is_compared_as_a_question_mark(self) -> None:
        archive = self.archive(b"?/b")
        opened = ZipNames.open_member(archive, self.info("€\\b", 0))  # type: ignore[arg-type]
        assert opened == "?/b"

    def test_a_name_that_differs_in_more_than_the_separator_stays_refused(self) -> None:
        archive = self.archive(b"other/b")
        with pytest.raises(zipfile.BadZipFile):
            ZipNames.open_member(archive, self.info("a\\b", 0))  # type: ignore[arg-type]

    def test_other_flag_bits_do_not_make_the_name_utf8(self) -> None:
        archive = self.archive(b"\x82/b")
        opened = ZipNames.open_member(archive, self.info("é\\b", 0x001))  # type: ignore[arg-type]
        assert opened == "é/b"


class TestTheFieldsAfterTheHeader:
    def test_an_extra_field_past_the_end_does_not_fit(self) -> None:
        assert ZipEntries.entry_at(Header.of(extra_len=2) + b"a", 0) is None

    def test_a_deferred_size_is_not_checked_against_the_bytes(self) -> None:
        assert ZipEntries.entry_at(Header.of(flags=0x08, compressed=100), 0) is not None

    @pytest.mark.parametrize("flags", [0x01, 0x04])
    def test_other_flags_leave_the_size_to_be_checked(self, flags: int) -> None:
        assert ZipEntries.entry_at(Header.of(flags=flags, compressed=100), 0) is None


class TestTheDirectoryProbe:
    """The same answer on every Python: 3.14's `is_zipfile` raises for an end record whose directory
    lies before the bytes held, where earlier versions answer True."""

    def test_an_end_record_with_an_impossible_directory_is_still_a_zip(self) -> None:
        import io
        import struct

        from cordon_scanner.sources.zip_entries import ZipEntries

        broken = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, 46, 0, 0)
        assert ZipEntries.has_directory(io.BytesIO(broken)) is True

    def test_bytes_with_no_end_record_are_not_a_zip(self) -> None:
        import io

        from cordon_scanner.sources.zip_entries import ZipEntries

        assert ZipEntries.has_directory(io.BytesIO(b"plain text, no zip here")) is False
