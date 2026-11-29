"""The last reads of a PE and a .NET file that stop early: a version block that ends where the file does, a rich header read
with no argument, and a GUID attribute whose text runs past the file."""

from __future__ import annotations

import struct
import types
from typing import Any

from cordon_scanner.detect.binary.modules.dotnet import Dotnet
from cordon_scanner.detect.binary.modules.layout import Cursor
from cordon_scanner.detect.binary.modules.pe import Pe


class Built:
    @staticmethod
    def utf16(text: str) -> bytes:
        return b"".join(c.encode("ascii") + b"\x00" for c in text) + b"\x00\x00"

    @staticmethod
    def version_block_at_end(size: int = 134) -> bytes:
        data = bytearray(size)
        label = Built.utf16("VS_VERSION_INFO")
        data[6 : 6 + len(label)] = label
        data[92:94] = struct.pack("<H", 40)
        group = Built.utf16("StringFileInfo")
        data[98 : 98 + len(group)] = group
        return bytes(data)

    @staticmethod
    def rich_header() -> bytes:
        key = 0x11223344
        data = bytearray(0x90)
        data[:2] = b"MZ"
        data[0x3C:0x40] = struct.pack("<I", 0x80)
        data[0x40:0x44] = struct.pack("<I", 0x536E6144 ^ key)
        data[0x50:0x54] = b"Rich"
        data[0x54:0x58] = struct.pack("<I", key)
        return bytes(data)


class TestPeTail:
    def test_a_version_block_whose_group_starts_at_the_end_of_the_file_is_not_read(self) -> None:
        out: dict[str, Any] = {"version_info": {}, "version_info_list": {}}
        data = Built.version_block_at_end()
        Pe._read_version_info(out, Cursor(data), 0)
        assert out["version_info"] == {}

    def test_a_version_block_whose_group_has_no_terminator_is_not_read(self) -> None:
        out: dict[str, Any] = {"version_info": {}, "version_info_list": {}}
        Pe._read_version_info(out, Cursor(Built.version_block_at_end(135)), 0)
        assert out["version_info"] == {}

    def test_a_rich_header_asked_with_nothing_counts_nothing(self) -> None:
        out: dict[str, Any] = {}
        Pe._read_rich(out, Cursor(Built.rich_header()))
        by_version, by_both = out["rich_signature"]["version"]
        by_tool, _ = out["rich_signature"]["toolid"]
        assert by_version(None) == 0
        assert by_tool(None) == 0
        assert by_both(None, None) == 0


class TestDotnetTail:
    def test_a_guid_attribute_whose_text_runs_past_the_file_is_skipped(self) -> None:
        data = bytearray(30)
        data[0:2] = struct.pack("<H", 0x0E)
        data[2:4] = struct.pack("<H", (1 << 3) | 3)
        data[4:6] = struct.pack("<H", 1)
        data[8:10] = struct.pack("<H", (1 << 3) | 1)
        data[12:16] = struct.pack("<HH", 0, 1)
        data[20:23] = b"\x01\x00\xc8"
        layout = types.SimpleNamespace(stride=lambda _sizes: 4)
        attrs = types.SimpleNamespace(
            base=0, count=1, layout=types.SimpleNamespace(stride=lambda _s: 4)
        )
        members = types.SimpleNamespace(base=8, layout=layout)
        typerefs = types.SimpleNamespace(base=12, layout=layout)
        grids = {"customattribute": attrs, "memberref": members, "typeref": typerefs}
        sizes = {
            "hascustomattribute": 2,
            "customattributetype": 2,
            "memberrefparent": 2,
            "string": 2,
            "blob": 2,
            "resolutionscope": 2,
        }
        tables = types.SimpleNamespace(grid=grids.get, sizes=sizes)
        heaps = types.SimpleNamespace(text=lambda _i: b"GuidAttribute", blob_at=lambda _i: (20, 5))
        out: dict[str, Any] = {}
        Dotnet._library_guid(out, Cursor(bytes(data)), heaps, tables)  # type: ignore[arg-type]
        assert "typelib" not in out
