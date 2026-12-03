"""The .NET metadata reader at its edges: bytes that are no assembly, heap indexes past their heap, string lengths written in the two
longer forms, metadata with no table stream, and literals that carry quotes, backslashes and line breaks."""

from __future__ import annotations

import struct

import pytest

from cordon_scanner.analysis.dotnet.dotnet_meta import DotNetMetadata


class Text:
    @staticmethod
    def literal(text: str) -> bytes:
        return text.encode("utf-16-le") + b"\x00"


literal = Text.literal


class TestWhatIsAnAssembly:
    @pytest.mark.parametrize("data", [b"", b"MZ", b"MZ" + b"\x00" * 200])
    def test_bytes_with_no_cli_header_are_not_one(self, data: bytes) -> None:
        assert DotNetMetadata.is_assembly(data) is False

    def test_nothing_in_the_view_is_returned_for_bytes_that_are_not_one(self) -> None:
        assert DotNetMetadata.view(b"not an assembly") is None


class TestHeapReads:
    def test_an_index_past_the_heap_is_an_empty_name(self) -> None:
        assert DotNetMetadata._string(b"abc\x00", (0, 4), 9) == ""

    def test_a_length_in_the_two_byte_form_is_read(self) -> None:
        body = literal("hi")
        heap = b"\x00" + bytes([0x80, len(body)]) + body
        assert DotNetMetadata._user_strings(heap, (0, len(heap))) == ["hi"]

    def test_a_length_in_the_four_byte_form_is_read(self) -> None:
        body = literal("yo")
        size = len(body).to_bytes(4, "big")
        heap = b"\x00" + bytes([0xC0 | size[0], size[1], size[2], size[3]]) + body
        assert DotNetMetadata._user_strings(heap, (0, len(heap))) == ["yo"]


class TestTheViewOfAnAssembly:
    def test_literals_are_quoted_with_their_escapes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            DotNetMetadata,
            "references",
            classmethod(lambda cls, data: ([], ['say "hi"\\now\nagain'])),
        )
        text = DotNetMetadata.view(b"anything")
        assert text is not None
        assert '"say \\"hi\\"\\\\now\\nagain"' in text

    def test_metadata_with_no_table_or_string_stream_has_no_references(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            DotNetMetadata, "_metadata_offset", staticmethod(lambda data: (0, 0, []))
        )
        monkeypatch.setattr(DotNetMetadata, "_streams", staticmethod(lambda data, root, size: {}))
        assert DotNetMetadata.references(b"x") is None

    def test_metadata_that_cannot_be_read_has_no_references(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(data: bytes, root: int, size: int) -> dict[str, tuple[int, int]]:
            raise IndexError("short")

        monkeypatch.setattr(
            DotNetMetadata, "_metadata_offset", staticmethod(lambda data: (0, 0, []))
        )
        monkeypatch.setattr(DotNetMetadata, "_streams", staticmethod(broken))
        assert DotNetMetadata.references(b"x") is None


class Built:
    @staticmethod
    def pe(
        *,
        magic: int = 0x10B,
        sections: int = 0,
        optional_size: int = 0xE0,
        cli_rva: int = 0x1000,
        cli_size: int = 0x48,
    ) -> bytes:
        data = bytearray(0x600)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x80)
        data[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<H", data, 0x80 + 6, sections)
        struct.pack_into("<H", data, 0x80 + 20, optional_size)
        struct.pack_into("<H", data, 0x80 + 24, magic)
        directories = 0x80 + 24 + (96 if magic == 0x10B else 112)
        struct.pack_into("<II", data, directories + 14 * 8, cli_rva, cli_size)
        table = 0x80 + 24 + optional_size
        if sections and table + 40 <= len(data):
            struct.pack_into("<IIII", data, table + 8, 0x1000, 0x1000, 0x200, 0x300)
        return bytes(data)


class TestPortableExecutableHeaders:
    def test_an_optional_header_of_no_known_kind_has_no_directories(self) -> None:
        assert DotNetMetadata.is_assembly(Built.pe(magic=0x1234)) is False

    def test_no_cli_directory_is_no_assembly(self) -> None:
        assert DotNetMetadata.is_assembly(Built.pe(cli_rva=0, cli_size=0)) is False

    def test_a_section_table_past_the_end_of_the_file_is_no_assembly(self) -> None:
        assert DotNetMetadata.is_assembly(Built.pe(sections=1, optional_size=0x700)) is False

    def test_a_cli_header_in_no_section_is_no_assembly(self) -> None:
        assert DotNetMetadata.is_assembly(Built.pe(sections=0)) is False

    def test_metadata_with_no_signature_is_no_assembly(self) -> None:
        assert DotNetMetadata.is_assembly(Built.pe(sections=1)) is False


class TestACutHeader:
    def test_directories_past_the_end_of_the_file_are_no_assembly(self) -> None:
        assert DotNetMetadata.is_assembly(Built.pe()[:0x120]) is False
