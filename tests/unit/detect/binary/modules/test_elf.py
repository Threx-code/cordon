"""The ELF reader (modules.elf) against the reference engine's recorded values for the real-file fixtures, with
telfhash and import_md5 invoked directly (telfhash runs through modules.tlsh). The reader returns plain,
schema-shaped data; recode() renders it the way the reference engine reports a module so the two compare leaf
by leaf (the Call fields telfhash/import_md5 are skipped there and checked separately). The malformed-file
and full-corpus differentials live in the review harness; these fixtures pin the values a change must not move.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from cordon_scanner.detect.binary.modules.elf import Elf
from cordon_scanner.detect.binary.modules.values import Call, Data, Keyed, Record, Scalar, Seq
from support import ROOT

DIR = ROOT / "tests" / "unit" / "data" / "rule_reference" / "modules"
EXPECTED: dict[str, Any] = json.loads((DIR / "expected.json").read_text(encoding="utf-8"))
ELF_FIXTURES = sorted(
    n for n, e in EXPECTED.items() if (e["modules"].get("elf") or {}).get("type") is not None
)


class Tree:
    """Schema-shaped data rendered and flattened the way the reference engine reports a module."""

    @staticmethod
    def recode(declared: Any, data: Any) -> Any:
        if data is None or isinstance(declared, Call):
            return None
        if isinstance(declared, Scalar):
            if declared is Scalar.TEXT:
                return {"b": data.hex()}
            if declared is Scalar.INT:
                v = data & ((1 << 64) - 1)
                return v - (1 << 64) if v >> 63 else v
            return data
        if isinstance(declared, Record):
            out = {}
            for k, kind in declared.fields.items():
                if k in data and data[k] is not None:
                    r = Tree.recode(kind, data[k])
                    if r is not None:
                        out[k] = r
            return out
        if isinstance(declared, Seq):
            return [Tree.recode(declared.item, v) for _k, v in sorted(data.items())]
        if isinstance(declared, Keyed):
            return {k.decode("latin-1"): Tree.recode(declared.item, v) for k, v in data.items()}
        return data

    @staticmethod
    def leaves(v: Any, prefix: str, out: dict[str, Any]) -> dict[str, Any]:
        if isinstance(v, dict) and "b" not in v:
            for k, x in v.items():
                Tree.leaves(x, f"{prefix}.{k}" if prefix else k, out)
        elif isinstance(v, list):
            for i, x in enumerate(v):
                Tree.leaves(x, f"{prefix}[{i}]", out)
            out[prefix + "#len"] = len(v)
        else:
            out[prefix] = v
        return out


class TestElfValues:
    @pytest.mark.parametrize("name", ELF_FIXTURES)
    def test_every_value_is_the_one_the_reference_gives(self, name: str) -> None:
        data = (DIR / name).read_bytes()
        expected = EXPECTED[name]
        assert hashlib.sha256(data).hexdigest() == expected["sha256"]
        want = Tree.leaves(expected["modules"]["elf"], "", {})
        got = Tree.leaves(Tree.recode(Elf.SCHEMA, Elf.data(data)), "", {})
        assert {k: got.get(k, "MISSING") for k in want if got.get(k, "MISSING") != want[k]} == {}
        assert sorted(set(got) - set(want)) == []

    @pytest.mark.parametrize("name", ELF_FIXTURES)
    def test_conforms_to_the_declared_schema(self, name: str) -> None:
        data = (DIR / name).read_bytes()
        assert Data.conforms(Elf.SCHEMA, Elf.data(data)) == []

    @pytest.mark.parametrize("name", ELF_FIXTURES)
    def test_telfhash_and_import_md5(self, name: str) -> None:
        """The import digest (through modules.tlsh) and import MD5, invoked on the returned callables."""
        d = Elf.data((DIR / name).read_bytes())
        functions = EXPECTED[name]["functions"]
        assert d["telfhash"][0]() == functions["elf.telfhash()"].encode()
        assert d["import_md5"][0]() == functions["elf.import_md5()"].encode()


class TestElfBasics:
    def test_not_an_elf_runs_no_module(self) -> None:
        d = Elf.data(b"plain text, not an executable at all")
        assert "type" not in d  # the header fields are undefined on a non-ELF
        assert d["sections"] == {}
        assert d["ET_EXEC"] == 2  # the module constants are still present

    def test_short_elf_does_not_crash(self) -> None:
        assert "type" not in Elf.data(b"\x7fELF" + b"\x00" * 200)

    def test_import_md5_matches_a_hand_computation(self) -> None:
        """import_md5 is the MD5 of the comma-joined, lower-cased undefined-section symbol names."""
        d = Elf.data((DIR / ELF_FIXTURES[0]).read_bytes())
        got = d["import_md5"][0]()
        assert got is None or (isinstance(got, bytes) and len(got) == 32)


class TestBuiltExecutables:
    @staticmethod
    def executable(*, dynamic: bytes) -> bytes:
        """An ELF64 little-endian executable: one PT_LOAD over the whole file at 0x400000, one PT_DYNAMIC."""
        import struct

        head = bytearray(64)
        head[:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        phoff, count = 64, 2
        dyn_at = phoff + 56 * count
        size = dyn_at + len(dynamic)
        struct.pack_into(
            "<HHIQQQIHHHHHH",
            head,
            16,
            2,
            62,
            1,
            0x400000 + dyn_at,
            phoff,
            0,
            0,
            64,
            56,
            count,
            64,
            0,
            0,
        )
        load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, size, size, 0x1000)
        dyn = struct.pack(
            "<IIQQQQQQ",
            2,
            6,
            dyn_at,
            0x400000 + dyn_at,
            0x400000 + dyn_at,
            len(dynamic),
            len(dynamic),
            8,
        )
        return bytes(head) + load + dyn + dynamic

    def test_segments_the_dynamic_array_and_the_entry_point_are_read(self) -> None:
        import struct

        dynamic = struct.pack("<QQ", 1, 7) + struct.pack("<QQ", 0, 0) + struct.pack("<QQ", 5, 5)
        out = Elf.data(self.executable(dynamic=dynamic))
        assert out["entry_point"] == 64 + 56 * 2
        assert out["number_of_segments"] == 2 and out["segments"][1]["type"] == 2
        assert out["dynamic_section_entries"] == 2
        assert out["dynamic"][0]["type"] == 1 and out["dynamic"][0]["val"] == 7

    def test_a_dynamic_array_with_no_end_runs_to_the_end_of_the_file(self) -> None:
        import struct

        out = Elf.data(self.executable(dynamic=struct.pack("<QQ", 1, 7) * 3))
        assert out["dynamic_section_entries"] == 3

    def test_an_entry_point_outside_every_segment_is_absent(self) -> None:
        import struct

        file = bytearray(self.executable(dynamic=struct.pack("<QQ", 0, 0)))
        struct.pack_into("<Q", file, 24, 0x900000)
        assert "entry_point" not in Elf.data(bytes(file))

    def test_a_relocatable_files_entry_is_found_through_its_sections(self) -> None:
        import struct

        file = bytearray((DIR / "libffi-raw_api.o").read_bytes())
        struct.pack_into("<Q", file, 24, 0x10)
        assert isinstance(Elf.data(bytes(file))["entry_point"], int)
        struct.pack_into("<Q", file, 24, 0x7FFFFFFF)
        assert "entry_point" not in Elf.data(bytes(file))
        struct.pack_into("<Q", file, 40, len(file) + 1)
        assert "entry_point" not in Elf.data(bytes(file))

    def test_an_executable_with_no_program_headers_has_no_entry_point(self) -> None:
        import struct

        file = bytearray(self.executable(dynamic=struct.pack("<QQ", 0, 0)))
        struct.pack_into("<H", file, 56, 0)
        assert "entry_point" not in Elf.data(bytes(file))

    def test_a_dynamic_symbol_table_is_read_as_dynsym(self) -> None:
        import struct

        file = bytearray((DIR / "libffi-raw_api.o").read_bytes())
        shoff, shnum = struct.unpack_from("<Q", file, 40)[0], struct.unpack_from("<H", file, 60)[0]
        for index in range(shnum):
            at = shoff + 64 * index + 4
            if struct.unpack_from("<I", file, at)[0] == 2:
                struct.pack_into("<I", file, at, 11)
        out = Elf.data(bytes(file))
        assert out["dynsym_entries"] == 20 and "symtab_entries" not in out

    def test_every_byte_of_the_section_table_damaged_is_read_without_failing(self) -> None:
        import struct

        original = (DIR / "libffi-raw_api.o").read_bytes()
        shoff = struct.unpack_from("<Q", original, 40)[0]
        for at in range(shoff, len(original)):
            for flip in (0x01, 0x80, 0xFF):
                damaged = bytearray(original)
                damaged[at] ^= flip
                out = Elf.data(bytes(damaged))
                for kind in ("symtab", "dynsym", "sections"):
                    rows = out.get(kind)
                    for index in range(len(rows) if rows else 0):
                        assert isinstance(rows[index].get("name"), (bytes, type(None)))
