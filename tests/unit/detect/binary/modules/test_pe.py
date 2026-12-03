"""The PE reader (modules.pe) against the reference engine's recorded values for the real-file fixtures. The
reader returns plain, schema-shaped data; recode() renders it the way the reference reports a module (bytes
as hex, a sequence as its set slots in order, integers signed) so the two compare leaf by leaf. The
malformed-file and full-corpus differentials live in the review harness; these fixtures pin the values a
change must not move, and conformance to the declared schema is checked alongside.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from cordon_scanner.detect.binary.modules.pe import Pe
from cordon_scanner.detect.binary.modules.pe_imports import PeImports
from cordon_scanner.detect.binary.modules.values import Call, Data, Keyed, Record, Scalar, Seq
from cordon_scanner.detect.binary.rule_engine.lang import Rules
from support import ROOT

DIR = ROOT / "tests" / "unit" / "data" / "rule_reference" / "modules"
EXPECTED: dict[str, Any] = json.loads((DIR / "expected.json").read_text(encoding="utf-8"))
FUNCTIONS: dict[str, Any] = json.loads((DIR / "functions.json").read_text(encoding="utf-8"))
PE_FIXTURES = sorted(n for n, e in EXPECTED.items() if (e["modules"].get("pe") or {}).get("is_pe"))
ALL_UNDEFINED = "libffi-raw_api.o"  # not a PE: every pe.* call is undefined


class Tree:
    """Schema-shaped data rendered and flattened the way the reference reports a module, for comparison."""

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


class TestPeValues:
    @pytest.mark.parametrize("name", PE_FIXTURES)
    def test_every_value_is_the_one_the_reference_gives(self, name: str) -> None:
        data = (DIR / name).read_bytes()
        expected = EXPECTED[name]
        assert hashlib.sha256(data).hexdigest() == expected["sha256"]
        want = Tree.leaves(expected["modules"]["pe"], "", {})
        got = Tree.leaves(Tree.recode(Pe.SCHEMA, Pe.data(data)), "", {})
        assert {k: got.get(k, "MISSING") for k in want if got.get(k, "MISSING") != want[k]} == {}
        assert sorted(set(got) - set(want)) == []

    @pytest.mark.parametrize("name", PE_FIXTURES)
    def test_conforms_to_the_declared_schema(self, name: str) -> None:
        data = (DIR / name).read_bytes()
        assert Data.conforms(Pe.SCHEMA, Pe.data(data)) == []


class TestPeBasics:
    def test_not_a_pe_is_zero_with_everything_else_absent(self) -> None:
        d = Pe.data(b"plain text, not an executable at all")
        assert d["is_pe"] == 0
        assert "machine" not in d  # an undefined field is omitted, not a sentinel
        assert d["sections"] == {}

    def test_short_mz_does_not_crash(self) -> None:
        assert Pe.data(b"MZ" + b"\x00" * 100)["is_pe"] == 0


class TestPeFunctions:
    """Every module function the reference recorded for a fixture must come back byte-identical from our
    engine -- exact values, not kinds, so a wrong value turns the suite red. Two recorded datasets, both
    run through the engine exactly as the reference captured them (one console.log rule per call):

    - expected.json's ``functions`` -- what the reference engine's modules_callback reports for each file (imphash,
      the predicates, imports/exports/section/rva with real arguments, rich_signature.toolid/version, and
      elf.telfhash/import_md5 for the object file);
    - functions.json -- the broader harness set: 33 varied calls (absent names, out-of-range RVAs, ordinal,
      regex and delayed forms) plus per-file hitting arguments (a real imported dll/function, a real export,
      a real section, an in-section RVA), with libffi-raw_api.o as a file where every pe.* call is undefined.

    functions.json is generated by scratch/fnpin (gen_args.py + run_funcs.py) and validated ours==reference;
    the modules README records how."""

    @staticmethod
    def _console(src: str, data: bytes) -> list[str]:
        logs: list[str] = []
        Rules.compile(src).match(data, console=logs.append)
        return logs

    @pytest.mark.parametrize("name", sorted(EXPECTED))
    def test_recorded_function_values_match_the_reference(self, name: str) -> None:
        fns = EXPECTED[name]["functions"]
        exprs = sorted(fns)
        src = 'import "pe"\nimport "elf"\nimport "console"\n' + "\n".join(
            f'rule q{i} {{ condition: console.log("{i}=", {expr}) }}'
            for i, expr in enumerate(exprs)
        )
        got: dict[str, str] = {}
        for line in self._console(src, (DIR / name).read_bytes()):
            idx, _, value = line.partition("=")
            got[exprs[int(idx)]] = value
        assert got == {expr: str(fns[expr]) for expr in exprs}

    @pytest.mark.parametrize("name", sorted(FUNCTIONS))
    def test_call_coverage_matches_the_reference(self, name: str) -> None:
        entry = FUNCTIONS[name]
        src = 'import "pe"\nimport "console"\n' + "\n".join(
            f'rule r{i} {{ condition: console.log("{lbl}=", {expr}) }}'
            for i, (lbl, expr) in enumerate(entry["calls"])
        )
        assert sorted(self._console(src, (DIR / name).read_bytes())) == entry["logs"]
        if (
            name in PE_FIXTURES
        ):  # a PE must pin real values, so an empty recording cannot pass silently
            assert len(entry["logs"]) > 20

    def test_a_non_pe_file_leaves_every_pe_call_undefined(self) -> None:
        src = 'import "pe"\nimport "console"\n' + "\n".join(
            f'rule r{i} {{ condition: console.log("{lbl}=", {expr}) }}'
            for i, (lbl, expr) in enumerate(FUNCTIONS[ALL_UNDEFINED]["calls"])
        )
        assert self._console(src, (DIR / ALL_UNDEFINED).read_bytes()) == []
        assert FUNCTIONS[ALL_UNDEFINED]["logs"] == []


class TestImportDetails:
    def test_a_zero_rva_is_undefined_as_the_reference_reports_it(self) -> None:
        # The identity proof (2026-10-30): two malformed files whose first thunk the mutation zeroed gave
        # an RVA of 0 here and none in the reference, which reports no 0 among 435,999 import entries.
        (library,) = PeImports._as_details(
            [(b"kernel32.dll", [(b"Sleep", None, 0), (b"ExitProcess", None, 4096)])]
        ).values()
        first, second = library["functions"][0], library["functions"][1]
        assert "rva" not in first and first["name"] == b"Sleep"
        assert second["rva"] == 4096


class TestImportTablesUnderDamage:
    @staticmethod
    def tables(file: bytes) -> list[tuple[int, int]]:
        """(file offset, size) of the import, export and delay-load directories."""
        from cordon_scanner.detect.binary.modules.layout import Cursor, ImageMap

        img = ImageMap.accept(Cursor(file))
        assert img is not None
        found = []
        for index in (0, 1, 13):
            directory = img.directory(index)
            if directory and directory[0]:
                offset = PeImports.to_offset(img, directory[0])
                if offset is not None:
                    found.append((offset, max(directory[1], 64)))
        return found

    def test_every_word_of_each_table_damaged_is_read_without_failing(self) -> None:
        original = (DIR / "cpython-wmi.pyd").read_bytes()
        tables = self.tables(original)
        assert len(tables) == 3
        for start, size in tables:
            for at in range(start, min(start + size, len(original) - 4), 4):
                for word in (0, 0xFFFFFFFF, 0x80000001, 0x00010000, 0x40):
                    damaged = bytearray(original)
                    damaged[at : at + 4] = word.to_bytes(4, "little")
                    out = Pe.data(bytes(damaged))
                    assert out["is_pe"] == 1
                    assert isinstance(out["number_of_imports"], int)
                    assert isinstance(out["number_of_delayed_imports"], int)
                    assert isinstance(out["number_of_exports"], int)


class TestHeadersAndTablesUnderDamage:
    FIELDS = (
        "resources",
        "number_of_resources",
        "pdb_path",
        "sections",
        "rich_signature",
        "overlay",
    )

    @staticmethod
    def regions(file: bytes) -> list[tuple[int, int]]:
        """(file offset, size) of the resource and debug directories, the section table and the DOS stub."""
        from cordon_scanner.detect.binary.modules.layout import Cursor, ImageMap

        img = ImageMap.accept(Cursor(file))
        assert img is not None
        nt = int.from_bytes(file[0x3C:0x40], "little")
        optional = int.from_bytes(file[nt + 20 : nt + 22], "little")
        sections = int.from_bytes(file[nt + 6 : nt + 8], "little")
        found = [(0x40, nt - 0x40), (nt + 24 + optional, 40 * sections)]
        for index in (2, 6):
            directory = img.directory(index)
            if directory and directory[0]:
                offset = img.to_offset(directory[0])
                if offset >= 0:
                    found.append((offset, min(max(directory[1], 64), 256)))
        return found

    @pytest.mark.parametrize("name", PE_FIXTURES)
    def test_every_word_damaged_is_read_without_failing(self, name: str) -> None:
        original = (DIR / name).read_bytes()
        for start, size in self.regions(original):
            for at in range(start, min(start + size, len(original) - 4), 4):
                for word in (0, 0xFFFFFFFF, 0x80000010, 0x3031424E, 0x434F544D):
                    damaged = bytearray(original)
                    damaged[at : at + 4] = word.to_bytes(4, "little")
                    out = Pe.data(bytes(damaged))
                    for field in self.FIELDS:
                        out.get(field)


class TestLongSectionNames:
    @staticmethod
    def renamed(short: bytes, table: bytes) -> dict[str, Any]:
        """The first PE fixture with its first section renamed to `short` and a COFF string table appended."""
        file = bytearray((DIR / PE_FIXTURES[0]).read_bytes())
        nt = int.from_bytes(file[0x3C:0x40], "little")
        optional = int.from_bytes(file[nt + 20 : nt + 22], "little")
        first = nt + 24 + optional
        file[first : first + 8] = short.ljust(8, b"\x00")
        file[nt + 12 : nt + 16] = len(file).to_bytes(4, "little")
        file[nt + 16 : nt + 20] = (0).to_bytes(4, "little")
        return Pe.data(bytes(file + table))["sections"][0]

    def test_a_slash_name_is_read_from_the_string_table(self) -> None:
        assert (
            self.renamed(b"/4", b"\x00\x00\x00\x00.long_section\x00")["full_name"]
            == b".long_section"
        )

    def test_digits_stop_at_the_first_other_character(self) -> None:
        assert self.renamed(b"/4x", b"\x00\x00\x00\x00.long\x00")["full_name"] == b".long"

    @pytest.mark.parametrize(
        "table", [b"\x00\x00\x00\x00bad\x01name\x00", b"\x00\x00\x00\x00unterminated"]
    )
    def test_an_unprintable_or_unterminated_long_name_is_not_given(self, table: bytes) -> None:
        assert "full_name" not in self.renamed(b"/4", table)


class TestPeReadersOnStandIns:
    """The PE readers' early exits, on stand-in images: no resource or debug directory, a full
    resource list, a debug entry past the file, and a rich header with no PE behind it."""

    class Img:
        def __init__(self, directories: dict[int, tuple[int, int] | None], base: int = 0) -> None:
            self.directories, self.base = directories, base

        def directory(self, n: int) -> tuple[int, int] | None:
            return self.directories.get(n)

        def to_offset(self, rva: int) -> int:
            return self.base

    def test_no_resource_directory_reads_no_resources(self) -> None:
        from cordon_scanner.detect.binary.modules.layout import Cursor
        from cordon_scanner.detect.binary.modules.pe import Pe

        out: dict[str, Any] = {"resources": {}}
        Pe._read_resources(out, Cursor(b""), self.Img({2: None}))  # type: ignore[arg-type]
        Pe._read_resources(out, Cursor(b""), self.Img({2: (0, 10)}))  # type: ignore[arg-type]
        assert out == {"resources": {}}

    def test_a_full_resource_list_takes_no_more(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from cordon_scanner.detect.binary.modules.layout import Cursor
        from cordon_scanner.detect.binary.modules.pe import Pe

        monkeypatch.setattr(Pe, "MAX_RESOURCES", 1)
        out: dict[str, Any] = {"resources": {0: {}}}
        Pe._place(out, Cursor(b""), self.Img({}), 0, [None, None, None], {})  # type: ignore[arg-type]
        assert out == {"resources": {0: {}}}

    def test_a_debug_directory_that_is_absent_empty_or_past_the_file_gives_no_pdb(self) -> None:
        from cordon_scanner.detect.binary.modules.layout import Cursor
        from cordon_scanner.detect.binary.modules.pe import Pe

        for directories in ({6: None}, {6: (0x1000, 0)}, {6: (0, 28)}, {6: (0x1000, 56)}):
            out: dict[str, Any] = {}
            Pe._read_pdb(out, Cursor(b"\x00" * 30), self.Img(directories, base=10))  # type: ignore[arg-type]
            assert "pdb_path" not in out

    @pytest.mark.parametrize(
        "data",
        [
            b"MZ" + b"\x00" * 10,
            b"XX" + b"\x00" * 62,
            b"MZ" + b"\x00" * 58 + (2).to_bytes(4, "little"),
        ],
    )
    def test_a_rich_header_needs_an_mz_file_and_a_pe_header_in_it(self, data: bytes) -> None:
        from cordon_scanner.detect.binary.modules.layout import Cursor
        from cordon_scanner.detect.binary.modules.pe import Pe

        out: dict[str, Any] = {}
        Pe._read_rich(out, Cursor(data))
        assert out == {}

    def test_a_library_whose_lookup_and_address_tables_do_not_map_is_passed_over(self) -> None:
        import struct

        from cordon_scanner.detect.binary.modules.layout import Cursor
        from cordon_scanner.detect.binary.modules.pe_imports import PeImports

        data = bytearray(80)
        struct.pack_into(
            "<IIIII", data, 0, 0x300, 0, 0, 0x200, 0x400
        )  # a descriptor; the next is empty
        data[40:52] = b"kernel32.dll"

        class Img:
            @staticmethod
            def directory(n: int) -> tuple[int, int]:
                return (0x100, 40)

            @staticmethod
            def to_offset(rva: int) -> int:
                return {0x100: 0, 0x200: 40}.get(rva, -1)

        assert list(PeImports._standard_imports(Cursor(bytes(data)), Img(), False) or []) == []  # type: ignore[arg-type]
