"""The Mach-O reader (modules.formats.macho) on objects built here byte by byte: a little-endian x86-64
executable with a segment, a section and LC_MAIN; a big-endian PowerPC object whose entry point comes from
LC_UNIXTHREAD through the segment that holds it; a fat file of both; and the reference's bounds and quirks
(the magic read big-endian), and the reader's own strict readings where the reference's are accidents
(a short segment command, a thread state that does not fit its command, a fat entry that is not an object,
an architecture with no entry point). The values asserted are worked from the format and the reference's
declared names; the recorded-reference differential joins the review harness once the reference image
exists."""

from __future__ import annotations

import hashlib
import struct
from typing import Any

import pytest

from cordon_scanner.detect.binary.modules.formats.macho import Macho
from cordon_scanner.detect.binary.modules.formats.macho_tables import MachoTables
from cordon_scanner.detect.binary.modules.values import Data

T = MachoTables.MACHO


class Build:
    """Mach-O bytes: `e` is the struct byte order of the fields ("<" or ">"); the magic bytes are chosen so
    that the reference, reading them big-endian, swaps exactly the big-endian objects."""

    @staticmethod
    def header(e: str, cputype: int, ncmds: int, sizeofcmds: int, *, is64: bool = True) -> bytes:
        magic = {("<", True): b"\xcf\xfa\xed\xfe", (">", True): b"\xfe\xed\xfa\xcf",
                 ("<", False): b"\xce\xfa\xed\xfe", (">", False): b"\xfe\xed\xfa\xce"}[e, is64]  # fmt: skip
        fields = struct.pack(f"{e}6I", cputype, 3, T["MH_EXECUTE"], ncmds, sizeofcmds, T["MH_PIE"])
        return magic + fields + (struct.pack(f"{e}I", 0) if is64 else b"")

    @staticmethod
    def section64(
        e: str, sectname: bytes, segname: bytes, addr: int, size: int, offset: int
    ) -> bytes:
        return (
            sectname.ljust(16, b"\x00") + segname.ljust(16, b"\x00")
            + struct.pack(f"{e}2Q8I", addr, size, offset, 4, 0, 0, T["S_ATTR_PURE_INSTRUCTIONS"], 0, 0, 0)
        )  # fmt: skip

    @staticmethod
    def segment64(
        e: str, name: bytes, vmaddr: int, vmsize: int, fileoff: int, sections: list[bytes]
    ) -> bytes:
        body = struct.pack(f"{e}4Q4I", vmaddr, vmsize, fileoff, vmsize, 7, 5, len(sections), 0)
        cmdsize = 72 + 80 * len(sections)
        return (
            struct.pack(f"{e}2I", MachoTables.LC_SEGMENT_64, cmdsize)
            + name.ljust(16, b"\x00")
            + body
            + b"".join(sections)
        )

    @staticmethod
    def segment32(e: str, name: bytes, vmaddr: int, vmsize: int, fileoff: int) -> bytes:
        body = struct.pack(f"{e}8I", vmaddr, vmsize, fileoff, vmsize, 7, 5, 0, 0)
        return struct.pack(f"{e}2I", MachoTables.LC_SEGMENT, 56) + name.ljust(16, b"\x00") + body

    @staticmethod
    def main(e: str, entryoff: int, stacksize: int) -> bytes:
        return struct.pack(f"{e}2I2Q", MachoTables.LC_MAIN, 24, entryoff, stacksize)

    @staticmethod
    def ppc_thread(e: str, srr0: int) -> bytes:
        state = struct.pack(f"{e}40I", srr0, *([0] * 39))  # 160 bytes: srr0 first
        return struct.pack(f"{e}4I", MachoTables.LC_UNIXTHREAD, 16 + len(state), 1, 40) + state

    @staticmethod
    def x86_64() -> bytes:
        """A little-endian x86-64 executable: __TEXT with __text, then LC_MAIN."""
        e = "<"
        text = Build.section64(e, b"__text", b"__TEXT", 0x100000F00, 0x40, 0xF00)
        seg = Build.segment64(e, b"__TEXT", 0x100000000, 0x1000, 0, [text])
        main = Build.main(e, 0xF00, 0)
        return Build.header(e, T["CPU_TYPE_X86_64"], 2, len(seg) + len(main)) + seg + main

    @staticmethod
    def ppc() -> bytes:
        """A big-endian 32-bit PowerPC object: one segment, then LC_UNIXTHREAD whose srr0 lies in it."""
        e = ">"
        seg = Build.segment32(e, b"__TEXT", 0x1000, 0x2000, 0)
        thread = Build.ppc_thread(e, 0x1040)
        return (
            Build.header(e, T["CPU_TYPE_POWERPC"], 2, len(seg) + len(thread), is64=False)
            + seg
            + thread
        )

    @staticmethod
    def fat(
        objects: list[tuple[int, int, bytes]], extra: tuple[tuple[int, int, int, int], ...] = ()
    ) -> bytes:
        """A 32-bit-entry fat file of `(cputype, cpusubtype, object)` plus `extra` bare entries
        `(cputype, cpusubtype, offset, size)` that point wherever they say."""
        count = len(objects) + len(extra)
        at = 8 + 20 * count
        at = (at + 15) & ~15
        archs, blobs = b"", b""
        for cputype, subtype, data in objects:
            archs += struct.pack(">5I", cputype, subtype, at + len(blobs), len(data), 4)
            blobs += data.ljust((len(data) + 15) & ~15, b"\x00")
        for cputype, subtype, offset, size in extra:
            archs += struct.pack(">5I", cputype, subtype, offset, size, 4)
        head = b"\xca\xfe\xba\xbe" + struct.pack(">I", count) + archs
        return head.ljust(at, b"\x00") + blobs


class TestObjects:
    def test_x86_64_header_segment_section_and_main(self) -> None:
        d = Macho.data(Build.x86_64())
        assert (
            d["magic"] == T["MH_CIGAM_64"]
        )  # the magic bytes read big-endian: a little-endian file is CIGAM
        assert (d["cputype"], d["filetype"], d["ncmds"], d["flags"], d["reserved"]) == (
            T["CPU_TYPE_X86_64"], T["MH_EXECUTE"], 2, T["MH_PIE"], 0
        )  # fmt: skip
        assert d["number_of_segments"] == 1
        seg = d["segments"][0]
        assert (seg["segname"], seg["vmaddr"], seg["vmsize"], seg["fileoff"], seg["fsize"], seg["nsects"]) == (
            b"__TEXT", 0x100000000, 0x1000, 0, 0x1000, 1
        )  # fmt: skip
        sec = seg["sections"][0]
        assert (sec["sectname"], sec["segname"], sec["addr"], sec["size"], sec["offset"], sec["align"]) == (
            b"__text", b"__TEXT", 0x100000F00, 0x40, 0xF00, 4
        )  # fmt: skip
        assert sec["flags"] == T["S_ATTR_PURE_INSTRUCTIONS"] and sec["reserved3"] == 0
        assert (d["entry_point"], d["stack_size"]) == (0xF00, 0)
        assert d["fat_arch"] == {} and d["file"] == {} and "nfat_arch" not in d

    def test_big_endian_ppc_entry_point_through_the_thread_state(self) -> None:
        d = Macho.data(Build.ppc())
        assert d["magic"] == T["MH_MAGIC"] and "reserved" not in d  # 32-bit: no reserved field
        assert d["cputype"] == T["CPU_TYPE_POWERPC"]
        assert d["segments"][0]["vmaddr"] == 0x1000 and d["segments"][0]["sections"] == {}
        assert d["entry_point"] == 0x40  # srr0 0x1040 in a segment at vmaddr 0x1000, fileoff 0
        assert "stack_size" not in d

    def test_a_thread_state_must_fit_its_command(self) -> None:
        """A thread command whose declared size runs past the file ends the command walk, so no entry
        point (the reference reads the size in host order and takes what remains)."""
        e = ">"
        seg = Build.segment32(e, b"__TEXT", 0x1000, 0x2000, 0)
        thread = Build.ppc_thread(e, 0x1040)[:-8]  # the state 8 bytes short: cmdsize says 176
        data = (
            Build.header(e, T["CPU_TYPE_POWERPC"], 2, len(seg) + len(thread), is64=False)
            + seg
            + thread
        )
        assert "entry_point" not in Macho.data(data)

    def test_the_entry_point_outside_every_segment_is_undefined(self) -> None:
        e = ">"
        seg = Build.segment32(e, b"__TEXT", 0x1000, 0x2000, 0)
        thread = Build.ppc_thread(e, 0x9000)
        data = (
            Build.header(e, T["CPU_TYPE_POWERPC"], 2, len(seg) + len(thread), is64=False)
            + seg
            + thread
        )
        assert "entry_point" not in Macho.data(data)

    def test_conforms_to_the_declared_schema(self) -> None:
        for data in (
            Build.x86_64(),
            Build.ppc(),
            Build.fat([(T["CPU_TYPE_X86_64"], 3, Build.x86_64())]),
        ):
            assert Data.conforms(Macho.SCHEMA, Macho.data(data)) == []


class TestBounds:
    def test_not_a_macho_gives_the_constants_alone(self) -> None:
        d = Macho.data(b"MZ this is not an apple binary")
        assert "magic" not in d and d["segments"] == {} and d["MH_EXECUTE"] == 2
        assert d["file_index_for_arch"][0](T["CPU_TYPE_X86_64"]) is None

    def test_an_object_needs_its_own_header_size(self) -> None:
        """32 bytes for a 64-bit object, 28 for a 32-bit one (the reference wants 32 for both)."""
        assert "magic" not in Macho.data(Build.x86_64()[:31])
        thin = b"\xce\xfa\xed\xfe" + struct.pack("<6I", T["CPU_TYPE_X86"], 3, 2, 0, 0, 0)
        assert Macho.data(thin)["ncmds"] == 0 and "reserved" not in Macho.data(thin)
        assert "magic" not in Macho.data(thin[:27])

    def test_the_command_walk_stops_at_a_broken_command(self) -> None:
        e = "<"
        seg = Build.segment64(e, b"__TEXT", 0x100000000, 0x1000, 0, [])
        broken = struct.pack(f"{e}2I", MachoTables.LC_MAIN, 4)  # cmdsize below its own header
        main = Build.main(e, 0xF00, 0)
        data = Build.header(e, T["CPU_TYPE_X86_64"], 3, 0) + seg + broken + main
        d = Macho.data(data)
        assert d["number_of_segments"] == 1 and "entry_point" not in d
        past_end = Build.header(e, T["CPU_TYPE_X86_64"], 2, 0) + seg + main[:20]
        assert "entry_point" not in Macho.data(past_end)

    def test_a_segment_command_shorter_than_a_segment_is_neither_read_nor_counted(self) -> None:
        """The reference reads the 56-byte structure from whatever follows an 8-byte command and counts
        it; this reader reads a command within its own size."""
        e = "<"
        seg = Build.segment32(e, b"__TEXT", 0x1000, 0x2000, 0)
        short = struct.pack(f"{e}2I", MachoTables.LC_SEGMENT, 8) + seg[8:]
        data = Build.header(e, T["CPU_TYPE_X86"], 1, 8, is64=False) + short
        d = Macho.data(data)
        assert d["number_of_segments"] == 0 and d["segments"] == {}


class TestFat:
    def test_architectures_files_and_the_index_and_entry_functions(self) -> None:
        data = Build.fat(
            [(T["CPU_TYPE_X86_64"], 3, Build.x86_64()), (T["CPU_TYPE_POWERPC"], 0, Build.ppc())]
        )
        d = Macho.data(data)
        assert (d["fat_magic"], d["nfat_arch"]) == (T["FAT_MAGIC"], 2)
        assert (
            d["fat_arch"][0]["cputype"] == T["CPU_TYPE_X86_64"]
            and d["fat_arch"][1]["cputype"] == T["CPU_TYPE_POWERPC"]
        )
        assert d["file"][0]["magic"] == T["MH_CIGAM_64"] and d["file"][1]["magic"] == T["MH_MAGIC"]
        assert d["file"][0]["entry_point"] == 0xF00 and d["file"][1]["entry_point"] == 0x40
        assert "magic" not in d and d["segments"] == {}  # the fat file itself has no header fields
        by_type, by_subtype = d["file_index_for_arch"]
        assert by_type(T["CPU_TYPE_X86_64"]) == 0 and by_type(T["CPU_TYPE_POWERPC"]) == 1
        assert by_type(T["CPU_TYPE_ARM64"]) is None
        assert (
            by_subtype(T["CPU_TYPE_X86_64"], 3) == 0 and by_subtype(T["CPU_TYPE_X86_64"], 4) is None
        )
        ep_type, ep_subtype = d["entry_point_for_arch"]
        assert ep_type(T["CPU_TYPE_X86_64"]) == d["fat_arch"][0]["offset"] + 0xF00
        assert ep_subtype(T["CPU_TYPE_POWERPC"], 0) == d["fat_arch"][1]["offset"] + 0x40
        assert ep_type(T["CPU_TYPE_ARM64"]) is None and ep_subtype(T["CPU_TYPE_POWERPC"], 1) is None

    def test_an_architecture_past_the_end_lists_no_file(self) -> None:
        """Its architecture entry stays; both entry-point forms are undefined for it (the reference adds
        its undefined marker to the offset in the one-argument form)."""
        data = Build.fat(
            [(T["CPU_TYPE_X86_64"], 3, Build.x86_64())],
            extra=((T["CPU_TYPE_ARM64"], 0, 1 << 20, 64),),
        )
        d = Macho.data(data)
        assert d["nfat_arch"] == 2 and 1 in d["fat_arch"] and 1 not in d["file"]
        assert d["entry_point_for_arch"][0](T["CPU_TYPE_ARM64"]) is None
        assert d["entry_point_for_arch"][1](T["CPU_TYPE_ARM64"], 0) is None
        assert d["file_index_for_arch"][0](T["CPU_TYPE_ARM64"]) is None

    def test_a_fat_header_without_room_for_its_entries_lists_none(self) -> None:
        d = Macho.data(b"\xca\xfe\xba\xbe" + struct.pack(">I", 3) + b"\x00" * 20)
        assert (d["fat_magic"], d["nfat_arch"], d["fat_arch"], d["file"]) == (
            T["FAT_MAGIC"],
            3,
            {},
            {},
        )
        assert "nfat_arch" not in Macho.data(b"\xca\xfe\xba\xbe\x00\x00\x00")

    def test_a_fat_entry_that_is_not_an_object_lists_no_fields(self) -> None:
        """The reference parses whatever a fat entry points at as a header; this reader reads an object
        only behind an object magic."""
        junk = b"\x00" * 64
        d = Macho.data(Build.fat([(T["CPU_TYPE_ARM"], 0, junk)]))
        assert d["file"][0] == {k: {} for k in Macho.OBJECT_ARRAYS}
        assert d["fat_arch"][0]["size"] == 64
        assert d["entry_point_for_arch"][0](T["CPU_TYPE_ARM"]) is None


class TestTheSecondShape:
    """YARA-X's names on commands built here: the libraries, run paths, linker, versions and UUID; the
    symbol table with the exports and imports it gives a file without dyld info; an export trie and a
    bind stream; an entitlements plist in the code signature; and the functions over them."""

    E = "<"

    @staticmethod
    def dylib(name: bytes, current: int = 0x010203, compat: int = 0x010000) -> bytes:
        body = struct.pack("<4I", 24, 2, current, compat) + name + b"\x00"
        body = body.ljust((len(body) + 8 + 7) // 8 * 8 - 8, b"\x00")
        return struct.pack("<2I", 0x0C, 8 + len(body)) + body

    @staticmethod
    def named(cmd: int, text: bytes) -> bytes:
        body = struct.pack("<I", 12) + text + b"\x00"
        body = body.ljust((len(body) + 8 + 7) // 8 * 8 - 8, b"\x00")
        return struct.pack("<2I", cmd, 8 + len(body)) + body

    def test_libraries_paths_linker_versions_and_uuid(self) -> None:
        e = self.E
        cmds = (
            self.dylib(b"/usr/lib/libSystem.B.dylib", 0x04BD0000, 0x010000)
            + self.named(0x1C | 0x80000000, b"@executable_path/../Frameworks")
            + self.named(0x0E, b"/usr/lib/dyld")
            + struct.pack("<2IQ", 0x2A, 16, (1 << 40) | (2 << 30) | (3 << 20) | (4 << 10) | 5)
            + struct.pack("<2I", 0x1B, 24)
            + bytes(range(16))
            + struct.pack("<6I", 0x32, 32, 1, 0x000D0100, 0x000D0300, 1)
            + struct.pack("<2I", 3, 0x03E80100)
            + struct.pack("<4I", 0x24, 16, 0x000A0F00, 0x000B0000)
            + struct.pack("<3I", 0x2D, 32, 2)
            + b"-framework\x00Cocoa\x00".ljust(20, b"\x00")
        )
        data = Build.header(e, T["CPU_TYPE_X86_64"], 8, len(cmds)) + cmds
        d = Macho.data(data)
        assert d["dylibs"] == {0: {
            "name": b"/usr/lib/libSystem.B.dylib", "timestamp": 2,
            "compatibility_version": b"1.0.0", "current_version": b"1213.0.0",
        }}  # fmt: skip
        assert (
            d["rpaths"] == {0: b"@executable_path/../Frameworks"}
            and d["dynamic_linker"] == b"/usr/lib/dyld"
        )
        assert d["source_version"] == b"1.2.3.4.5"
        assert d["uuid"] == b"00010203-0405-0607-0809-0A0B0C0D0E0F"
        assert d["build_version"] == {
            "platform": 1, "minos": b"13.1.0", "sdk": b"13.3.0", "ntools": 1, "tools": {0: {"tool": 3, "version": b"1000.1"}}
        }  # fmt: skip
        assert d["min_version"] == {"device": 0x24, "version": b"10.15.0", "sdk": b"11.0.0"}
        assert d["linker_options"] == {0: b"-framework", 1: b"Cocoa"}
        assert (
            d["has_dylib"][0](b"/USR/LIB/libsystem.b.dylib") is True
            and d["has_dylib"][0](b"x") is False
        )
        assert d["has_rpath"][0](b"@executable_path/../frameworks") is True
        assert (
            d["dylib_hash"][0]() == hashlib.md5(b"/usr/lib/libsystem.b.dylib").hexdigest().encode()  # noqa: S324
        )
        assert Data.conforms(Macho.SCHEMA, d) == []

    def test_a_symbol_table_gives_a_file_without_dyld_info_its_exports_and_imports(self) -> None:
        e = self.E
        strings = b"\x00_main\x00_printf\x00"
        nlists = struct.pack("<IBBHQ", 1, 0x0F, 1, 0, 0x1000) + struct.pack(
            "<IBBHQ", 7, 0x01, 0, 0, 0
        )
        header_size = 32
        cmds_size = 24 + 72
        symoff = header_size + cmds_size
        stroff = symoff + len(nlists)
        cmds = struct.pack("<6I", 0x02, 24, symoff, 2, stroff, len(strings)) + struct.pack(
            "<18I", 0x0B, 72, *([0] * 16)
        )
        data = Build.header(e, T["CPU_TYPE_X86_64"], 2, len(cmds)) + cmds + nlists + strings
        d = Macho.data(data)
        assert d["symtab"]["entries"] == {0: b"_main", 1: b"_printf"}
        assert d["symtab"]["nlists"][1] == {
            "n_strx": 7,
            "n_type": 1,
            "n_sect": 0,
            "n_desc": 0,
            "n_value": 0,
        }
        assert (
            d["symtab"]["symoff"],
            d["symtab"]["nsyms"],
            d["symtab"]["stroff"],
            d["symtab"]["strsize"],
        ) == (symoff, 2, stroff, 15)
        assert d["dysymtab"]["nlocrel"] == 0 and len(d["dysymtab"]) == 16
        assert d["exports"] == {0: b"_main"} and d["imports"] == {0: b"_printf"}
        assert d["has_export"][0](b"_MAIN") is True and d["has_import"][0](b"_printf") is True
        assert d["export_hash"][0]() == hashlib.md5(b"_main").hexdigest().encode()  # noqa: S324
        assert d["symhash"][0]() == hashlib.md5(b"_printf").hexdigest().encode()  # noqa: S324
        assert d["entitlement_hash"][0]() is None

    def test_an_export_trie_a_bind_stream_and_an_entitlements_plist(self) -> None:
        e = self.E
        # the trie: root (no terminal) with one edge "_main" to a node exporting it
        trie = b"\x00\x01_main\x00\x09" + b"\x02\x00\x10" + b"\x00"
        binds = b"\x40_printf\x00\x40_malloc\x00\x40_printf\x00"
        plist = (
            b'<?xml version="1.0"?><plist><dict><key>com.apple.security.app-sandbox</key><true/>'
            b"<key>keychain-access-groups</key><array><string>com.example.app</string></array></dict></plist>"
        )
        ent_blob = struct.pack(">2I", 0xFADE7171, 8 + len(plist)) + plist
        superblob = (
            struct.pack(">3I", 0xFADE0CC0, 20 + len(ent_blob), 1)
            + struct.pack(">2I", 5, 20)
            + ent_blob
        )
        header_size = 32
        cmds_size = 48 + 16
        trie_at = header_size + cmds_size
        binds_at = trie_at + len(trie)
        cs_at = binds_at + len(binds)
        cmds = struct.pack(
            "<12I", 0x22, 48, 0, 0, binds_at, len(binds), 0, 0, 0, 0, trie_at, len(trie)
        )
        cmds += struct.pack("<4I", 0x1D, 16, cs_at, len(superblob))
        data = Build.header(e, T["CPU_TYPE_X86_64"], 2, len(cmds)) + cmds + trie + binds + superblob
        d = Macho.data(data)
        assert d["exports"] == {0: b"_main"} and d["imports"] == {0: b"_printf", 1: b"_malloc"}
        assert d["dyld_info"]["export_off"] == trie_at and d["dyld_info"]["bind_size"] == len(binds)
        assert d["code_signature_data"] == {"dataoff": cs_at, "datasize": len(superblob)}
        assert d["entitlements"] == {
            0: b"com.apple.security.app-sandbox",
            1: b"keychain-access-groups",
            2: b"com.example.app",
        }
        assert d["has_entitlement"][0](b"COM.APPLE.SECURITY.APP-SANDBOX") is True
        assert d["import_hash"][0]() == hashlib.md5(b"_malloc,_printf").hexdigest().encode()  # noqa: S324
        assert d["certificates"] == {}
        assert Data.conforms(Macho.SCHEMA, d) == []


class TestLinkEditReaders:
    @staticmethod
    def out() -> dict[str, dict[int, object]]:
        return {"exports": {}, "imports": {}, "entitlements": {}, "certificates": {}}

    @staticmethod
    def cursor(data: bytes):
        from cordon_scanner.detect.binary.modules.layout import Cursor

        return Cursor(data)

    def test_an_export_trie_with_a_resolver_a_reexport_and_a_label_that_is_not_utf8(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX

        root = (
            bytes([0, 3])
            + b"a\x00"
            + bytes([11])
            + b"b\x00"
            + bytes([16])
            + b"\xff\x00"
            + bytes([22])
        )
        resolver = bytes([3, 0x10, 1, 2, 0])
        reexport = bytes([4, 0x08, 1]) + b"x\x00" + bytes([0])
        trie = root + resolver + reexport + bytes([0, 0])
        out = self.out()
        MachoX._exports(out, self.cursor(trie), 0, len(trie))
        assert list(out["exports"].values()) == [b"b", b"a"]

    @pytest.mark.parametrize(
        "trie",
        [b"", bytes([1]), bytes([1, 0x10]), bytes([1, 0x08, 1]) + b"x", bytes([0]), bytes([0, 1]) + b"a",
         bytes([0, 1]) + b"a\x00"],
    )  # fmt: skip
    def test_a_trie_cut_anywhere_stops_without_failing(self, trie: bytes) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX

        out = self.out()
        MachoX._exports(out, self.cursor(trie + b"\x00" * 4), 0, len(trie))
        assert out["exports"] == {}

    def test_bind_opcodes_name_each_symbol_once(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX

        stream = bytes([0x20, 5, 0xC0, 1, 2, 0x40]) + b"sym\x00" + bytes([0x40]) + b"sym\x00"
        stream += bytes([0x40]) + b"\xff\x00" + bytes([0x60, 0x7F, 0x00])
        out = self.out()
        MachoX._binds(out, self.cursor(stream), 0, len(stream), set())
        assert list(out["imports"].values()) == [b"sym"]

    @pytest.mark.parametrize("stream", [bytes([0x20]), bytes([0xC0, 1]), bytes([0x40]) + b"x"])
    def test_a_bind_stream_cut_short_stops(self, stream: bytes) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX

        out = self.out()
        MachoX._binds(out, self.cursor(stream + b"\x80" * 4), 0, len(stream), set())
        assert out["imports"] == {}

    @pytest.mark.parametrize(("form", "entry"), [(1, 4), (3, 16)])
    def test_chained_fixup_imports_in_the_narrow_and_wide_forms(
        self, form: int, entry: int
    ) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX

        shift = 32 if form == 3 else 9
        width = 8 if form == 3 else 4
        table = b"".join(
            ((offset << shift).to_bytes(width, "little")).ljust(entry, b"\x00") for offset in (0, 5)
        )
        symbols = b"_foo\x00\xff\x00"
        head = struct.pack("<7I", 0, 0, 28, 28 + len(table), 2, form, 0)
        data = head + table + symbols
        out = self.out()
        MachoX._fixups(out, self.cursor(data), 0, len(data))
        assert list(out["imports"].values()) == [b"_foo"]

    def test_a_fixups_header_or_table_past_its_region_is_skipped(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX

        out = self.out()
        MachoX._fixups(out, self.cursor(b"\x00" * 8), 0, 8)
        data = struct.pack("<7I", 0, 0, 28, 28, 1000, 1, 0)
        MachoX._fixups(out, self.cursor(data), 0, len(data))
        assert out["imports"] == {}

    def test_a_code_signature_gives_its_entitlements(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX

        plist = (
            b"<plist><dict><key>com.example.a</key><array><string>x</string></array></dict></plist>"
        )
        entitlements = struct.pack(">II", MachoX.CS_ENTITLEMENTS, 8 + len(plist)) + plist
        wrapper = struct.pack(">II", MachoX.CS_BLOBWRAPPER, 12) + b"junk"
        head = 12 + 3 * 8
        index = struct.pack(">II", 5, head) + struct.pack(">II", 0x10000, head + len(entitlements))
        index += struct.pack(">II", 7, 10_000)
        blob = struct.pack(">III", 0xFADE0CC0, head + len(entitlements) + len(wrapper), 3) + index
        blob += entitlements + wrapper
        out = self.out()
        MachoX._signature(out, self.cursor(blob), 0, len(blob), 0, len(blob))
        assert list(out["entitlements"].values()) == [b"com.example.a", b"x"]
        assert out["certificates"] == {}

    def test_a_signature_out_of_bounds_short_or_cut_is_skipped(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX

        out = self.out()
        MachoX._signature(out, self.cursor(b"\x00" * 16), 0, 16, 8, 100)
        MachoX._signature(out, self.cursor(b"\x00" * 16), 0, 16, 0, 8)
        cut = struct.pack(">III", 0xFADE0CC0, 0, 5)
        MachoX._signature(out, self.cursor(cut), 0, len(cut), 0, len(cut))
        assert out["entitlements"] == {}

    @pytest.mark.parametrize(
        "xml", [b'<!DOCTYPE p [<!ENTITY e "x">]><plist/>', b"<plist><key>unclosed</plist>"]
    )
    def test_an_entitlements_plist_with_entities_or_broken_xml_gives_nothing(
        self, xml: bytes
    ) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX

        out = self.out()
        MachoX._entitlements(out, xml)
        assert out["entitlements"] == {}

    def test_a_name_that_is_not_an_x509_name_is_empty(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX

        assert MachoX._name("not a name") == b""


class TestLinkEditBuiltHere:
    """`MachoX.fill` on hand-laid link-edit commands: an export trie command reads its trie, a chained
    fixups command its imports, a command too short to hold its fields is passed over; and the small
    readers' edges (a ULEB past ten bytes, names, a signature blob that is not a CMS)."""

    @staticmethod
    def linkedit(cmd: int, dataoff: int, datasize: int, size: int = 16) -> bytes:
        import struct

        return struct.pack("<IIII", cmd, size, dataoff, datasize)

    def test_an_exports_trie_and_chained_fixups_are_read_and_a_short_command_is_passed_over(
        self,
    ) -> None:
        import struct

        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX
        from cordon_scanner.detect.binary.modules.layout import Cursor

        # export trie at 64: a root with one child edge "_f" to a terminal node
        trie = bytes([0, 1]) + b"_f\x00" + bytes([6]) + bytes([2, 0, 0, 0])
        # chained fixups at 96: header, one import (format 1) naming "_g" at the symbols offset
        header = struct.pack("<IIIIIII", 0, 0, 28, 32, 1, 1, 0)
        fixups = header + struct.pack("<I", 0 << 9) + b"_g\x00"
        data = bytearray(160)
        commands = [
            (MachoX.LC_DYLD_EXPORTS_TRIE, 0, 16),
            (MachoX.LC_DYLD_CHAINED_FIXUPS, 16, 16),
            (MachoX.LC_CODE_SIGNATURE, 32, 8),
        ]
        data[0:16] = self.linkedit(MachoX.LC_DYLD_EXPORTS_TRIE, 64, len(trie))
        data[16:32] = self.linkedit(MachoX.LC_DYLD_CHAINED_FIXUPS, 96, len(fixups))
        data[64 : 64 + len(trie)] = trie
        data[96 : 96 + len(fixups)] = fixups
        out: dict[str, Any] = {}
        MachoX.fill(out, Cursor(bytes(data)), 0, len(data), commands, is64=True)
        assert list(out["exports"].values()) == [b"_f"]
        assert list(out["imports"].values()) == [b"_g"]
        assert "code_signature_data" not in out

    def test_a_uleb_longer_than_ten_bytes_is_refused(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX
        from cordon_scanner.detect.binary.modules.layout import Cursor

        assert MachoX._uleb(Cursor(b"\x80" * 12), 0, 12) is None

    def test_names_print_label_and_value_and_anything_else_is_empty(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX
        from cordon_scanner.detect.binary.modules.x509 import X500

        name = X500(b"", [[("2.5.4.3", 12, b"Dev")], [("0.9.2342.19200300.100.1.1", 12, b"T1")]])
        assert MachoX._name(name) == b"CN=Dev, uid=T1"
        assert MachoX._name("not a name") == b""

    def test_a_signature_blob_that_is_not_a_cms_adds_no_certificate(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX

        out: dict[str, Any] = {"certificates": {}}
        MachoX._certificates(out, b"not der")
        assert out["certificates"] == {}

    def test_a_signature_blobs_certificates_are_listed_with_their_names(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX
        from unit.detect.binary.modules.test_signature import Der, TestCertificatesBuiltHere

        cert = TestCertificatesBuiltHere.cert()
        blob = Der.signed_data(certs=Der.seal(0xA0, cert.raw))
        out: dict[str, Any] = {"certificates": {}}
        MachoX._certificates(out, blob)
        assert out["certificates"] == {
            0: {"issuer": b"CN=a", "subject": b"CN=a", "is_self_signed": True}
        }

    def test_a_cms_that_is_not_signed_data_adds_no_certificate(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho_x import MachoX
        from unit.detect.binary.modules.test_signature import Der

        out: dict[str, Any] = {"certificates": {}}
        MachoX._certificates(out, Der.seal(0x30, Der.DATA + Der.seal(0xA0, Der.seal(0x04, b"x"))))
        assert out["certificates"] == {}


class TestCommandsTooShort:
    """A load command too short to hold its fields is passed over; a dex run index outside the
    table is no key; a varint that never ends is none."""

    def test_short_rpath_main_and_thread_commands_set_nothing(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho import Macho, Shape
        from cordon_scanner.detect.binary.modules.layout import Cursor

        cur = Cursor(b"\x00" * 64)
        out: dict[str, Any] = {"cputype": next(iter(Shape.PROGRAM_COUNTER))}
        Macho._named(out, cur, Macho.LC_RPATH, 0, 4)
        Macho._main(out, cur, 0, 4)
        Macho._unixthread(out, cur, 0, 12, {})
        assert set(out) == {"cputype"}

    def test_a_dex_runs_key_outside_the_table_and_an_endless_varint(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.dex import Dex, Runs

        with pytest.raises(KeyError):
            Runs()[5]
        with pytest.raises(KeyError):
            Runs()["x"]  # type: ignore[index]
        dex = Dex.__new__(Dex)
        from cordon_scanner.detect.binary.modules.layout import Cursor

        dex.cur, dex.n = Cursor(b"\x80" * 12), 12
        assert dex.varint(0) is None


class TestCommandsTooShortToRead:
    def test_a_named_main_or_thread_command_shorter_than_its_shape_sets_nothing(self) -> None:
        from cordon_scanner.detect.binary.modules.formats.macho import Shape
        from cordon_scanner.detect.binary.modules.layout import Cursor

        cur = Cursor(b"\x00" * 64)
        out: dict[str, Any] = {"cputype": next(iter(Shape.PROGRAM_COUNTER))}
        Macho._named(out, cur, Macho.LC_RPATH, 0, 0)
        Macho._main(out, cur, 0, 0)
        Macho._unixthread(out, cur, 0, 0, {})
        assert set(out) == {"cputype"}
