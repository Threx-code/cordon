"""The import-library test at its edges: archives that are not read whole, long names that point nowhere, linker members whose
indices or offsets are wrong, import objects and descriptors that are cut short or shaped wrongly, and CodeView sections that do not
fill their records."""

from __future__ import annotations

import struct

import pytest

from cordon_scanner.foundation.limits import DEFAULT_LIMITS
from cordon_scanner.sources.import_library import ImportLibrary

DLL = b"a.dll"


class Built:
    @staticmethod
    def section(name: bytes, raw: int, ptr: int, nrel: int = 0) -> bytes:
        return name.ljust(8, b"\x00") + struct.pack("<IIIIIIHHI", 0, 0, raw, ptr, 0, 0, nrel, 0, 0)

    @staticmethod
    def descriptor(*sections: bytes, datas: bytes = b"", symtab: int = 0, nsym: int = 0) -> bytes:
        header = struct.pack("<HHIIIHH", 0x8664, len(sections), 0, symtab, nsym, 0, 0)
        return header + b"".join(sections) + datas


class TestTheWholeArchive:
    def test_a_second_long_name_table_is_no_import_library(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        members = [(8, b"//", b"x"), (68, b"//", b"y")]
        monkeypatch.setattr(ImportLibrary, "_members", staticmethod(lambda data, limits: members))
        assert ImportLibrary.verify(b"", DEFAULT_LIMITS) is False

    def test_bytes_with_no_ar_signature_have_no_members(self) -> None:
        assert ImportLibrary._members(b"nope", DEFAULT_LIMITS) is None

    @pytest.mark.parametrize(("name", "table"), [(b"/5", None), (b"/99", b"abc")])
    def test_a_long_name_that_points_nowhere_names_nothing(
        self, name: bytes, table: bytes | None
    ) -> None:
        assert ImportLibrary._dll_name(name, table) is None


class TestLinkerMembers:
    def test_an_index_past_the_member_count_is_refused(self) -> None:
        body = (
            struct.pack("<I", 1)
            + struct.pack("<I", 8)
            + struct.pack("<I", 1)
            + struct.pack("<H", 5)
        )
        assert ImportLibrary._linker(body, {8}, 2) is False


class TestImportObjects:
    def test_a_body_shorter_than_its_header_is_no_stub(self) -> None:
        assert ImportLibrary._stub(b"short", DLL) is False

    def test_names_that_are_not_two_terminated_strings_are_no_stub(self) -> None:
        rest = b"a\x00b\x00c"
        body = b"\x00" * 4 + struct.pack("<HHII", 0, 0x8664, 0, len(rest)) + b"\x00" * 4 + rest
        assert ImportLibrary._stub(body, DLL) is False


class TestDescriptors:
    def test_a_section_whose_bytes_are_past_the_body_is_refused(self) -> None:
        body = Built.descriptor(Built.section(b".idata$2", 100, 500))
        assert ImportLibrary._descriptor(body, DLL) is False

    def test_a_section_that_appears_twice_is_not_a_known_shape(self) -> None:
        sections = Built.section(b".idata$3", 20, 100) + Built.section(b".idata$3", 20, 120)
        body = Built.descriptor(sections[:40], sections[40:], datas=b"\x00" * 40)
        assert ImportLibrary._descriptor(body, DLL) is False

    def test_a_string_table_too_short_to_hold_its_length_is_refused(self) -> None:
        body = Built.descriptor(Built.section(b".idata$3", 20, 60), datas=b"\x00" * 20, symtab=80)
        body += struct.pack("<I", 0)
        assert ImportLibrary._descriptor(body, DLL) is False


class TestSections:
    def test_a_debug_section_too_short_or_with_relocations_is_refused(self) -> None:
        assert ImportLibrary._section(".debug$S", b"ab", 0, 8, DLL, 0x8664) is False
        assert ImportLibrary._section(".debug$S", b"abcd", 1, 8, DLL, 0x8664) is False

    def test_a_section_no_descriptor_has_is_refused(self) -> None:
        assert ImportLibrary._section(".text", b"", 0, 8, DLL, 0x8664) is False
        assert ImportLibrary._section(".idata$3", b"", 1, 8, DLL, 0x8664) is False

    def test_a_codeview_record_cut_before_its_header_ends_is_refused(self) -> None:
        assert ImportLibrary._codeview(struct.pack("<I", 2) + b"\x01\x00", DLL, 0x8664) is False

    def test_an_object_name_record_too_short_is_refused(self) -> None:
        assert ImportLibrary._object_name(b"abc", DLL) is False

    def test_a_compiler_record_too_short_is_refused(self) -> None:
        assert ImportLibrary._compiler(b"short", 0x8664) is False


class TestSymbolsAndCoverage:
    def test_a_symbol_named_by_an_offset_inside_the_length_field_is_refused(self) -> None:
        entry = b"\x00\x00\x00\x00" + struct.pack("<I", 0) + b"\x00" * 10
        assert ImportLibrary._symbols(entry + b"xxxx", 0, 1, 4, set(), DLL) is False

    def test_a_gap_between_the_parts_is_not_covered(self) -> None:
        assert ImportLibrary._covered([(0, 5), (10, 20)], 20) is False
        assert ImportLibrary._covered([(0, 10), (5, 20)], 20) is True
