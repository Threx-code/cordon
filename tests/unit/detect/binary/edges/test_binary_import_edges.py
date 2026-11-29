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
    def pe(import_rva: int, libraries: int = 2, thunk: int = 0x1300) -> bytes:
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
                "<I", thunk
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


class TestPeTablesOnStandIns:
    class Img:
        def __init__(self, directories: dict[int, tuple[int, int]]) -> None:
            self.directories = directories

        def directory(self, number: int) -> tuple[int, int] | None:
            return self.directories.get(number)

        def to_offset(self, rva: int) -> int:
            return rva - 1

    def test_an_old_32_bit_delay_descriptor_is_rebased_and_refused_when_its_tables_are_too_low(
        self,
    ) -> None:
        from cordon_scanner.detect.binary.modules.layout import Cursor
        from cordon_scanner.detect.binary.modules.pe_imports import PeImports

        data = struct.pack("<8I", 0, 0x40, 0, 0, 0, 0, 0, 0) + bytes(8)
        found = list(
            PeImports._delay_imports(Cursor(data), self.Img({13: (1, 32)}), False, 0x400000, 1000)  # type: ignore[arg-type]
        )
        assert found == []

    def test_an_export_table_whose_ordinals_do_not_fit_the_file_lists_nothing(self) -> None:
        from cordon_scanner.detect.binary.modules.layout import Cursor
        from cordon_scanner.detect.binary.modules.pe_imports import PeImports

        header = struct.pack("<IIHHIIIIIII", 0, 7, 0, 0, 0, 1, 3, 0, 41, 0, 140)
        out: dict[str, object] = {}
        PeImports._read_exports(out, Cursor(header + bytes(100)), self.Img({}), (1, 40))  # type: ignore[arg-type]
        assert out == {"export_timestamp": 7}


class TestImportsByOrdinal:
    def test_the_rva_of_an_import_by_ordinal_is_found_by_its_number(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.lang import Rules

        data = Built.pe(0x1000, thunk=0x80000001)
        logs: list[str] = []
        source = (
            'import "pe"\nimport "console"\n'
            'rule r { condition: console.log("rva=", pe.import_rva("lib0.dll", 1)) }'
        )
        Rules.compile(source).match(data, console=logs.append)
        assert len(logs) == 1
