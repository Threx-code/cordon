"""The .NET reader (modules.dotnet) against the reference engine's recorded values for the real-file fixtures.
The reader returns plain, schema-shaped data; recode() renders it the way the reference engine reports a
module (bytes as hex, a sequence as the list of its set slots, integers signed) so the two compare leaf by
leaf. The
malformed-file and full-corpus differentials live in the review harness; these fixtures pin the values a
change must not move, and conformance to the declared schema is checked alongside.
"""

from __future__ import annotations

import hashlib
import json
import struct
from typing import Any

import pytest

from cordon_scanner.detect.binary.modules.dotnet import Dotnet, _Method
from cordon_scanner.detect.binary.modules.dotnet_metadata import Tables
from cordon_scanner.detect.binary.modules.layout import Cursor, LazySeq
from cordon_scanner.detect.binary.modules.values import Data, Keyed, Record, Scalar, Seq
from support import ROOT

DIR = ROOT / "tests" / "unit" / "data" / "rule_reference" / "modules"
EXPECTED: dict[str, Any] = json.loads((DIR / "expected.json").read_text(encoding="utf-8"))
DOTNET_FIXTURES = sorted(
    n for n, e in EXPECTED.items() if (e["modules"].get("dotnet") or {}).get("is_dotnet")
)


class Tree:
    """Schema-shaped data rendered and flattened the way the reference engine reports a module, for comparison."""

    @staticmethod
    def recode(declared: Any, data: Any) -> Any:
        if data is None:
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


class TestDotnetValues:
    @pytest.mark.parametrize("name", DOTNET_FIXTURES)
    def test_every_value_is_the_one_the_reference_gives(self, name: str) -> None:
        data = (DIR / name).read_bytes()
        expected = EXPECTED[name]
        assert hashlib.sha256(data).hexdigest() == expected["sha256"]
        want = Tree.leaves(expected["modules"]["dotnet"], "", {})
        got = Tree.leaves(Tree.recode(Dotnet.SCHEMA, Dotnet.data(data)), "", {})
        assert {k: got.get(k, "MISSING") for k in want if got.get(k, "MISSING") != want[k]} == {}
        assert sorted(set(got) - set(want)) == []

    @pytest.mark.parametrize("name", DOTNET_FIXTURES)
    def test_conforms_to_the_declared_schema(self, name: str) -> None:
        data = (DIR / name).read_bytes()
        assert Data.conforms(Dotnet.SCHEMA, Dotnet.data(data)) == []


class TestDotnetBasics:
    def test_not_a_pe_runs_no_module(self) -> None:
        d = Dotnet.data(b"plain text, not an executable at all")
        assert "is_dotnet" not in d  # the module does not load on a non-PE
        assert d["classes"] == {}
        assert d["streams"] == {}

    def test_short_input_does_not_crash(self) -> None:
        assert Dotnet.data(b"MZ" + b"\x00" * 200).get("is_dotnet") in (None, 0)

    def test_classes_are_sparse_and_counted(self) -> None:
        """A class's methods are a sequence read by index; its reported length is the highest set slot."""
        d = Dotnet.data((DIR / "amazon-lambda-core.dll").read_bytes())
        assert d["number_of_classes"] == 8
        klass = d["classes"][0]
        assert Data.length(klass["methods"]) == klass["number_of_methods"]


class Build:
    """Smallest benign inputs that trigger a specific past defect, so a refactor cannot bring it back."""

    @staticmethod
    def pe32plus_dotnet() -> bytes:
        """A minimal 64-bit (PE32+) .NET image: a COM-descriptor directory to a CLI header and a metadata
        root, enough to set is_dotnet. NumberOfRvaAndSizes sits at the PE32+ optional-header offset (108);
        reading it at the PE32 offset (92) would see 0 and reject the file."""
        sec_rva, sec_off = 0x2000, 0x200
        body = bytearray(0x400)
        md = bytearray(struct.pack("<IHHI", 0x424A5342, 1, 1, 0))  # BSJB, major, minor, reserved
        version = b"v4.0.30319\x00\x00"
        md += (
            struct.pack("<I", len(version)) + version + struct.pack("<HH", 0, 0)
        )  # flags, 0 streams
        md_off = 0x100
        body[md_off : md_off + len(md)] = md
        cli = bytearray(72)
        struct.pack_into("<I", cli, 0, 72)  # cb
        struct.pack_into("<II", cli, 8, sec_rva + md_off, len(md))  # metadata RVA + size
        cli_off = 0x40
        body[cli_off : cli_off + 72] = cli
        out = bytearray(0x80)
        out[0:2] = b"MZ"
        struct.pack_into("<I", out, 0x3C, 0x80)  # e_lfanew
        out += b"PE\x00\x00"
        out += struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x2022)  # 64-bit COFF header
        opt = bytearray(0xF0)
        struct.pack_into("<H", opt, 0, 0x20B)  # PE32+ magic
        struct.pack_into("<I", opt, 108, 16)  # NumberOfRvaAndSizes
        struct.pack_into("<II", opt, 112 + 14 * 8, sec_rva + cli_off, 72)  # directory[14] -> CLI
        out += opt
        out += b".text\x00\x00\x00" + struct.pack(
            "<IIIIIIHHI", 0x400, sec_rva, 0x400, sec_off, 0, 0, 0, 0, 0x60000020
        )
        out += bytes(sec_off - len(out)) + body
        return bytes(out)

    @staticmethod
    def tilde_header(typedef_rows: int) -> bytes:
        """A "#~" table-stream header declaring a typedef table of the given row count."""
        return (
            struct.pack("<I", 0)
            + bytes([1, 0, 0, 0])  # major, minor, heap_sizes, reserved
            + struct.pack("<Q", 1 << 0x02)  # only the typedef table is present
            + struct.pack("<Q", 0)  # sorted
            + struct.pack("<I", typedef_rows)
            + bytes(64)
        )


class TestDotnetRegressions:
    def test_a_method_without_a_parameter_list_has_empty_parameters_and_no_count(self) -> None:
        # The identity proof (2026-10-30): on three malformed assemblies whose ParamList the mutation
        # zeroed, the reference reported `parameters` as an empty array and no `number_of_parameters`;
        # ours left `parameters` undefined, which `for all p in m.parameters` tells apart.
        method = _Method((b"Run", 0, [], b"void", [], 0, 0), None, None)  # type: ignore[arg-type]
        assert "parameters" in method and method["parameters"] == {}
        assert "number_of_parameters" not in method

    def test_pe32plus_dotnet_is_recognised(self) -> None:
        """Guard: NumberOfRvaAndSizes is read at the PE32+ offset, so 64-bit assemblies are not dropped."""
        d = Dotnet.data(Build.pe32plus_dotnet())
        assert d["is_dotnet"] == 1
        assert d["number_of_streams"] == 0

    def test_oversized_table_count_aborts_the_walk(self) -> None:
        """Guard: a row count over 10,000 cuts the directory walk short, so classes are not read from it."""
        assert Tables.walk(Cursor(Build.tilde_header(20000)), 0, -1, (0, 0)).completed is False
        assert Tables.walk(Cursor(Build.tilde_header(8)), 0, -1, (0, 0)).completed is True

    def test_lazyseq_defers_decoding(self) -> None:
        """Guard: length, iteration and membership read the keys only; a value is decoded on first access
        and once, and an absent index reads as None without decoding."""
        decoded: list[int] = []
        seq = LazySeq(range(5), lambda i: decoded.append(i) or i * 10)
        assert len(seq) == 5
        assert list(seq) == [0, 1, 2, 3, 4]
        assert Data.length(seq) == 5
        assert 3 in seq and 9 not in seq
        assert decoded == []  # nothing decoded by length/iteration/membership
        assert seq[2] == 20
        assert seq[2] == 20  # cached: still one decode
        assert decoded == [2]
        assert seq.get(99) is None  # absent index: no decode
        assert decoded == [2]


class TestSignatureForms:
    @staticmethod
    def read(
        signature: bytes, *, method_gp: list[bytes] | None = None, depth: int = 0
    ) -> bytes | None:
        from types import SimpleNamespace

        from cordon_scanner.detect.binary.modules.dotnet_metadata import Blob
        from cordon_scanner.detect.binary.modules.dotnet_signatures import Signatures
        from cordon_scanner.detect.binary.modules.layout import Cursor

        cur = Cursor(signature)
        named = Signatures(SimpleNamespace(cur=cur), None, lambda coded, c, m, d: b"List")  # type: ignore[arg-type]
        return named.type(Blob(cur, 0, len(signature)), [b"C0"], method_gp, depth)

    @pytest.mark.parametrize(
        ("signature", "spelled"),
        [
            (b"\x14\x08\x02\x01\x03\x01\x04", b"int[2...4,]"),
            (b"\x14\x08\x00", None),
            (b"\x14\x08\x01\x02", None),
            (b"\x14\x08\x01\x00\x02", None),
            (b"\x14\xff", None),
            (b"\x15\x12\x05\x02\x08\x0e", b"List<int,string>"),
            (b"\x15\xff", None),
            (b"\x15\x12\x05\x83\xe9", None),
            (b"\x1b\x00\x01\x01\x08", b"FnPtr<void(int)>"),
            (b"\x1b", None),
            (b"\x1b\x00\xc0\x00\x0f\xa1", None),
            (b"\x1b\x00\x00\xff", None),
            (b"\x1f\x05\x08", b"int"),
            (b"\x13\x00", b"C0"),
            (b"\x1e\x00", None),
        ],
    )
    def test_each_compound_form_is_spelled_or_refused(
        self, signature: bytes, spelled: bytes | None
    ) -> None:
        assert self.read(signature) == spelled

    def test_a_method_parameter_and_the_depth_bound(self) -> None:
        assert self.read(b"\x1e\x00", method_gp=[b"T"]) == b"T"
        assert self.read(b"\x08", depth=0x11) is None


class TestCompressedIntegers:
    @staticmethod
    def blob(data: bytes):
        from cordon_scanner.detect.binary.modules.dotnet_metadata import Blob
        from cordon_scanner.detect.binary.modules.layout import Cursor

        return Blob(Cursor(data), 0, len(data))

    @pytest.mark.parametrize(
        ("data", "value"),
        [
            (b"\x03", 3),
            (b"\x80\x80", 0x80),
            (b"\xc0\x00\x40\x00", 0x4000),
            (b"\xe0", 0),
            (b"\x80", 0),
            (b"", 0),
        ],
    )
    def test_unsigned_in_each_width(self, data: bytes, value: int) -> None:
        assert self.blob(data).uvint() == value

    @pytest.mark.parametrize(
        ("data", "value"),
        [
            (b"\x06", 3),
            (b"\x7b", -3),
            (b"\x80\x80", 64),
            (b"\xbf\xff", -1),
            (b"\xc0\x00\x40\x00", 0x2000),
            (b"\xdf\xff\xff\xff", -1),
            (b"\xe0", 0),
            (b"", 0),
        ],
    )
    def test_signed_in_each_width(self, data: bytes, value: int) -> None:
        assert self.blob(data).svint() == value

    def test_a_32_bit_value_with_its_top_bit_is_negative(self) -> None:
        from cordon_scanner.detect.binary.modules.dotnet_metadata import Spec

        assert Spec.i32(0xFFFFFFFF) == -1 and Spec.i32(5) == 5


class TestTableReadersOnStandIns:
    """The table readers' own decisions, on stand-in tables, heaps and images: what is kept, skipped
    or ends a walk, without building a whole assembly for each."""

    class Tables:
        def __init__(
            self, grids: dict[str, Any] | None = None, bulk: dict[str, Any] | None = None
        ) -> None:
            self.grids = grids or {}
            self.bulks = bulk or {}

        def grid(self, name: str) -> Any:
            return self.grids.get(name)

        def bulk(self, name: str) -> Any:
            return self.bulks.get(name)

    class Heaps:
        def __init__(self, blobs: dict[int, tuple[int, int]] | None = None) -> None:
            self.blobs = blobs or {}

        def blob_at(self, index: int) -> tuple[int, int]:
            return self.blobs.get(index, (0, 0))

        @staticmethod
        def text(index: int) -> bytes | None:
            return b"n%d" % index if index else None

    def test_a_directory_the_image_cannot_give_leaves_the_module_unread(self) -> None:
        from cordon_scanner.detect.binary.modules.dotnet import Dotnet

        out: dict[str, Any] = {}
        img = type("Img", (), {"directory": staticmethod(lambda n: None)})()
        Dotnet._read(out, None, img)  # type: ignore[arg-type]
        assert out == {}

    def test_field_offsets_keep_only_addresses_that_resolve(self) -> None:
        from cordon_scanner.detect.binary.modules.dotnet import ABSENT, Dotnet

        out: dict[str, Any] = {}
        img = type(
            "Img",
            (),
            {"to_offset": staticmethod(lambda rva: rva - 0x1000 if rva >= 0x1000 else -1)},
        )()
        grid = [{"rva": 0x1010}, {"rva": 0x10}, {"rva": ABSENT}, {"rva": 0x1020}]
        Dotnet._field_offsets(out, img, self.Tables({"fieldrva": grid}))  # type: ignore[arg-type]
        assert out == {"field_offsets": {0: 0x10, 1: 0x20}, "number_of_field_offsets": 2}
        none: dict[str, Any] = {}
        Dotnet._field_offsets(none, img, self.Tables())  # type: ignore[arg-type]
        assert none == {}

    def test_string_constants_inside_the_file_are_kept(self) -> None:
        from cordon_scanner.detect.binary.modules.dotnet import Dotnet

        cur = type("Cur", (), {"data": b"0123456789", "n": 10})()
        grid = [
            {"type": 0x0E, "pad": 0, "value": 1},
            {"type": 0x08, "pad": 0, "value": 1},
            {"type": 0x0E, "pad": 1, "value": 1},
            {"type": 0x0E, "pad": 0, "value": 2},
            {"type": 0x0E, "pad": 0, "value": 3},
        ]
        heaps = self.Heaps({1: (2, 3), 2: (8, 5), 3: (0, 4)})
        out: dict[str, Any] = {}
        Dotnet._literals(out, cur, heaps, self.Tables({"constant": grid}))  # type: ignore[arg-type]
        assert out["constants"] == {0: b"234"}

    def test_parameters_take_their_names_or_a_synthetic_one(self) -> None:
        from cordon_scanner.detect.binary.modules.dotnet import Dotnet

        heaps, kinds = self.Heaps(), [b"int32", b"string"]
        assert Dotnet._build_params(heaps, self.Tables(), 0, 2, kinds) is True  # type: ignore[arg-type]
        assert Dotnet._build_params(heaps, self.Tables(), 1, 1, [None]) is None  # type: ignore[arg-type]
        block = ([(7,)], {"name": 0}, 5)  # five rows declared, one fits
        tables = self.Tables(bulk={"param": block})
        assert Dotnet._build_params(heaps, tables, 1, 1, kinds) == {
            0: {"type": b"int32", "name": b"n7"}
        }  # type: ignore[arg-type]
        assert Dotnet._build_params(heaps, tables, 2, 1, kinds) is None  # type: ignore[arg-type]
        assert Dotnet._build_params(heaps, self.Tables(), 1, 2, kinds) == {  # type: ignore[arg-type]
            0: {"type": b"int32", "name": b"P_0"},
            1: {"type": b"string", "name": b"P_1"},
        }

    def test_base_types_list_the_parent_and_each_named_interface(self) -> None:
        from cordon_scanner.detect.binary.modules.dotnet import Dotnet

        names = type(
            "Names",
            (),
            {
                "interfaces": {4: [11, 12]},
                "coded": staticmethod(
                    lambda coded, gp, mgp, depth: {10: b"Base", 11: b"IOne"}.get(coded)
                ),
            },
        )()
        c: dict[str, Any] = {}
        Dotnet._base_types(c, names, self.Tables(), 10, 4, [])  # type: ignore[arg-type]
        assert c == {"base_types": {0: b"Base", 1: b"IOne"}, "number_of_base_types": 2}

    class Grid:
        def __init__(self, rows: list[Any], count: int) -> None:
            self.rows, self.count = rows, count

        def row(self, i: int) -> Any:
            return self.rows[i] if i < len(self.rows) else None

        def fits(self, i: int) -> bool:
            return True

    def test_the_resource_walk_stops_at_a_row_that_does_not_fit(self) -> None:
        from cordon_scanner.detect.binary.modules.dotnet import ABSENT, Dotnet

        grid = self.Grid([{"name": 3, "impl": 1, "offset": ABSENT}], count=4)
        out: dict[str, Any] = {}
        Dotnet._resources(out, None, self.Heaps(), self.Tables({"manifestresource": grid}), 0)  # type: ignore[arg-type]
        assert out == {"resources": {0: {"name": b"n3"}}, "number_of_resources": 1}

    def test_a_generic_parameter_row_that_cannot_be_read_empties_the_map(self) -> None:
        from cordon_scanner.detect.binary.modules.dotnet import Dotnet

        grid = self.Grid([], count=1)
        assert Dotnet._generic_params(self.Tables({"genericparam": grid}), self.Heaps()) == {}  # type: ignore[arg-type]

    def test_a_method_row_past_the_fitting_region_is_skipped(self) -> None:
        from cordon_scanner.detect.binary.modules.dotnet import Dotnet

        block = ([(0, 0, 0, 0)], {"name": 0, "sig": 1, "params": 2, "flags": 3}, 3)
        tables = self.Tables(bulk={"methoddef": block})
        got = Dotnet._methods_block(self.Heaps(), tables, None, 1, 3, [], {})  # type: ignore[arg-type]
        assert got == {"methods": {}, "number_of_methods": 0}

    def test_names_read_nesting_and_interfaces_and_refuse_what_is_not_an_index(self) -> None:
        from cordon_scanner.detect.binary.modules import dotnet_signatures
        from cordon_scanner.detect.binary.modules.dotnet_signatures import Names

        typedef = self.Grid(
            [
                {"name": 1, "namespace": 0, "flags": 0},  # 1: <Module>
                {"name": 2, "namespace": 3, "flags": 0},  # 2: Outer, in namespace n3
                {"name": 4, "namespace": 0, "flags": 0x2},  # 3: Middle, nested
            ],
            count=3,
        )
        heaps = self.Heaps()
        heaps.text = lambda index: {1: b"<Module>", 2: b"Outer", 3: b"Ns", 4: b"Middle"}.get(index)  # type: ignore[method-assign]
        tables = self.Tables(
            {
                "typedef": typedef,
                "nestedclass": [
                    {"nested": 5, "enclosing": 2},
                    {"nested": 6, "enclosing": 1},
                    {"nested": 7, "enclosing": 9},
                    {"nested": 8, "enclosing": 3},
                    {"nested": 3, "enclosing": 2},
                ],
                "interfaceimpl": [{"cls": 2, "iface": 11}, {"cls": 2, "iface": 12}],
            }
        )
        names = Names(heaps, tables)  # type: ignore[arg-type]
        assert names.interfaces == {2: [11, 12]}
        assert names.coded("not an int", [], None, 0) is None
        assert names.coded(0b11, [], None, 0) is None  # index 0 names nothing
        assert names.nesting(5, 0) == b"Ns.Outer"
        assert names.nesting(6, 0) is None  # the module type encloses nothing
        assert names.nesting(7, 0) is None  # an enclosing row past the table
        assert names.nesting(4, 0) is None  # not nested
        assert names.nesting(8, 0) == b"Ns.Outer.Middle"
        assert names.nesting(5, dotnet_signatures.MAX_NAMESPACE_DEPTH + 1) is None


class TestHeapIndexesReadPastTheFile:
    def test_an_index_that_is_not_a_number_names_nothing(self) -> None:
        from cordon_scanner.detect.binary.modules.dotnet_metadata import Heaps
        from cordon_scanner.detect.binary.modules.layout import ABSENT, Cursor

        heaps = Heaps(Cursor(b"\x00" * 16), 0, 16, 0)
        assert heaps.text(ABSENT) is None
        assert heaps.blob_at(ABSENT) == (0, 0)
