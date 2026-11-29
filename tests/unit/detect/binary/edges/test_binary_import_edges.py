"""Import tables read from executables built by hand: an ELF with a section that links past the table and a 32-bit symbol table, a
PE whose import directory points outside its sections, and a PE with more imports than the reader keeps."""

from __future__ import annotations

import struct

import pytest

from cordon_scanner.detect.binary import imports
from cordon_scanner.detect.binary.imports import ImportReader


class Built:
    @staticmethod
    def elf32() -> bytes:
        header = bytearray(52)
        header[:6] = b"\x7fELF\x01\x01"
        header[0x20:0x24] = struct.pack("<I", 52)
        header[0x2E:0x32] = struct.pack("<HH", 40, 4)
        symbols_at, strings_at = 52 + 4 * 40, 52 + 4 * 40 + 32
        null = bytes(40)
        dynsym = struct.pack("<IIIIIIIIII", 0, 11, 0, 0, symbols_at, 32, 2, 0, 0, 16)
        strtab = struct.pack("<IIIIIIIIII", 0, 3, 0, 0, strings_at, 6, 0, 0, 0, 0)
        dangling = struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 99, 0, 0, 0)
        symbol_table = bytes(16) + struct.pack("<IIIBBH", 1, 0, 0, 0, 0, 0)
        return bytes(header) + null + dynsym + strtab + dangling + symbol_table + b"\x00puts\x00"

    @staticmethod
    def pe(import_rva: int, libraries: int = 2) -> bytes:
        data = bytearray(0x800)
        data[:2] = b"MZ"
        data[0x3C:0x40] = struct.pack("<I", 0x40)
        data[0x40:0x44] = b"PE\x00\x00"
        data[0x46:0x48] = struct.pack("<H", 1)
        data[0x54:0x56] = struct.pack("<H", 0xE0)
        optional = 0x58
        data[optional : optional + 2] = struct.pack("<H", 0x10B)
        directory = optional + 96
        data[directory + 8 : directory + 16] = struct.pack("<II", import_rva, 40)
        table = optional + 0xE0
        data[table + 8 : table + 24] = struct.pack("<IIII", 0x400, 0x1000, 0x400, 0x200)

        def at(rva: int) -> int:
            return rva - 0x1000 + 0x200

        for number in range(libraries):
            descriptor = at(0x1000) + number * 20
            data[descriptor : descriptor + 20] = struct.pack(
                "<IIIII", 0x1100 + number * 0x10, 0, 0, 0x1200 + number * 0x10, 0
            )
            data[at(0x1100 + number * 0x10) : at(0x1100 + number * 0x10) + 4] = struct.pack(
                "<I", 0x1300
            )
            name = b"lib%d.dll\x00" % number
            data[at(0x1200 + number * 0x10) : at(0x1200 + number * 0x10) + len(name)] = name
        data[at(0x1300) : at(0x1300) + 7] = b"\x00\x00puts\x00"
        return bytes(data)


class TestAnElf:
    def test_a_section_linking_past_the_table_is_skipped_and_a_32_bit_symbol_is_read(self) -> None:
        table = ImportReader.read(Built.elf32())
        assert table is not None and table.symbols == ("puts",)


class TestAPe:
    def test_an_import_directory_outside_every_section_is_no_table(self) -> None:
        assert ImportReader.read(Built.pe(0x5000)) is None

    def test_every_library_names_its_import(self) -> None:
        table = ImportReader.read(Built.pe(0x1000))
        assert table is not None and table.symbols == ("puts", "puts")

    def test_imports_past_the_limit_are_not_kept(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(imports, "MAX_SYMBOLS", 1)
        table = ImportReader.read(Built.pe(0x1000))
        assert table is not None and table.symbols == ("puts",)
