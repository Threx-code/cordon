"""The built-in modules' small readers at their edges: a region past the data is undefined, the kept regions
stay within their bound, division by zero gives IEEE's answer, byte statistics read in order agree with the
tallied ones, `count`/`percentage`/`mode` refuse a byte or region that is not there, integer helpers handle the
most negative value, and `string.to_int` reads every base and refuses what is not wholly a number."""

from __future__ import annotations

import math

import pytest

from cordon_scanner.detect.binary.modules.builtin import (
    Arith,
    ByteStats,
    Integers,
    Kept,
    MathModule,
    Region,
    StringModule,
)


class TestRegionsAndKeeping:
    def test_a_region_starting_past_the_data_is_undefined(self) -> None:
        assert Region.of(b"abc", 3, 1) is None
        assert Region.span(b"abc", -1, 1) is None
        assert Region.span(b"abc", 1, 99) == (1, 3)

    def test_only_the_most_recent_regions_are_kept(self, monkeypatch) -> None:
        monkeypatch.setattr(Kept, "MOST", 2)
        kept = Kept()
        for key in (1, 2, 1, 3):
            kept.get(key, lambda key=key: key * 10)
        assert len(kept) == 2
        assert kept.get(1, lambda: "recomputed") == 10
        assert kept.get(2, lambda: "recomputed") == "recomputed"


class TestArithmetic:
    def test_division_by_zero_answers_as_ieee_does(self) -> None:
        assert math.isnan(Arith.divide(0.0, 0.0))
        assert math.isnan(Arith.divide(math.nan, 0.0))
        assert Arith.divide(-1.0, 0.0) == -math.inf
        assert Arith.divide(1.0, 2.0) == 0.5


class TestByteStatistics:
    def test_statistics_read_in_order_match_the_tallied_ones(self) -> None:
        stats = ByteStats(b"\x00\x10\x20\x30")
        assert stats.mean_in_order() == stats.mean() == 24.0
        assert stats.deviation_in_order(24.0) == stats.deviation(24.0) == 16.0


class TestTheMathModule:
    DATA = b"aab\x00"

    def test_a_byte_out_of_range_or_a_region_past_the_data_is_undefined(self) -> None:
        module = MathModule(self.DATA)
        assert module.count(256) is None
        assert module.count(0x61, 9, 1) is None
        assert module.percentage(-1) is None
        assert module.percentage(0x61, 9, 1) is None
        assert module.mode(9, 1) is None

    def test_counts_shares_and_the_most_common_byte(self) -> None:
        module = MathModule(self.DATA)
        assert module.count(0x61) == 2 and module.count(0x61, 1, 2) == 1
        assert module.percentage(0x61) == 0.5
        assert module.mode() == 0x61 and module.mode(2, 1) == 0x62
        assert MathModule(b"").mode() == ByteStats(b"").most_common()

    def test_integer_helpers_compare_unsigned_and_keep_the_most_negative(self) -> None:
        assert MathModule.smaller(-1, 1) == 1 and MathModule.larger(-1, 1) == -1
        assert MathModule.magnitude(-(1 << 63)) == -(1 << 63) and MathModule.magnitude(-5) == 5
        assert MathModule.text_of(255, 16) == b"ff" and MathModule.text_of(8, 8) == b"10"
        assert MathModule.text_of(-1, 16) == b"f" * 16
        assert MathModule.text_of(5, 2) is None and MathModule.text_of(-5) == b"-5"


class TestStringToInt:
    @pytest.mark.parametrize(
        ("text", "base", "value"),
        [
            (b"  42", 0, 42),
            (b"-0x1F", 0, -31),
            (b"0X1f", 16, 31),
            (b"017", 0, 15),
            (b"zz", 36, 1295),
            (b"ZZ", 36, 1295),
            (b"12\x00junk", 10, 12),
            (b"+7", 10, 7),
            (b"12a", 10, None),
            (b"", 10, None),
            (b"-", 10, None),
            (b"9223372036854775808", 10, None),
            (b"-9223372036854775808", 10, -(1 << 63)),
            (b"5", 1, None),
            (b"5", 37, None),
            (b"0x", 16, None),
            (b"!", 10, None),
        ],
    )
    def test_each_text_reads_as_its_number_or_none(
        self, text: bytes, base: int, value: int | None
    ) -> None:
        assert StringModule.to_int(text, base) == value

    def test_a_character_that_is_no_digit_is_out_of_every_base(self) -> None:
        assert Integers.digit(ord("!")) == 99
        assert StringModule.values()["length"][0](b"abc") == 3


class TestSmallHelpersEdges:
    """Small helpers on their edges: hit lists compared with plain lists and other things, a match
    compared with what is not one, a rule node spelled by its kind, where a file runs, a VirusTotal
    number that is not one, a name with no public suffix, and a read before the start of the file."""

    def test_hits_compare_with_lists_and_refuse_other_things(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.hits import Hits, Match

        hits = Hits([(1, 2), (5, 1)])
        assert hits == [(1, 2), (5, 1)]
        assert hits.__eq__("x") is NotImplemented
        assert repr(hits) == "Hits([(1, 2), (5, 1)])"
        assert Match("r", [], {}).__eq__("x") is NotImplemented

    def test_a_node_that_is_not_a_path_is_spelled_by_its_kind(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.shapes import Shapes
        from cordon_scanner.detect.binary.rule_engine.syntax import Literal

        assert Shapes.spell(Literal(b"x")) == "literal"

    def test_an_install_hooks_file_runs_at_install(self) -> None:
        from types import SimpleNamespace

        from cordon_scanner.detect.binary.modules.scanner_facts.facts import ScanFacts

        ctx = SimpleNamespace(
            agent_run_paths=set(),
            install_hook_paths={"setup.py"},
            install_entry_paths=set(),
            import_entry_paths={"pkg/__init__.py"},
            library_closure_paths={"pkg/util.py"},
            ci_hook_paths={"ci.sh"},
        )
        places = {
            p: ScanFacts.place(p, ctx)
            for p in ("setup.py", "pkg/__init__.py", "pkg/util.py", "ci.sh", "x.py")
        }  # type: ignore[arg-type]
        assert places == {
            "setup.py": "install", "pkg/__init__.py": "import", "pkg/util.py": "closure", "ci.sh": "ci", "x.py": "",
        }  # fmt: skip

    def test_a_virustotal_number_given_as_a_boolean_or_a_list_is_no_value(self) -> None:
        from cordon_scanner.detect.binary.modules.reports.vt import VtData

        assert VtData.read("int64", True) is None
        assert VtData.read("int64", [1]) is None
        assert VtData.read("int64", "12") == 12

    def test_a_name_under_no_public_suffix_has_no_parts(self) -> None:
        from cordon_scanner.detect.binary.modules.reports.vt_net import VtNet

        assert VtNet.parse_domain(b"") is None

    def test_a_read_before_the_start_of_the_file_is_absent(self) -> None:
        from cordon_scanner.detect.binary.modules.layout import ABSENT, Cursor

        assert Cursor(b"abc").blob(-1, 2) is ABSENT


class TestSuffixListComments:
    def test_comments_and_blank_lines_in_the_suffix_list_are_skipped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        from cordon_scanner.detect.binary.modules.reports import vt_net
        from cordon_scanner.detect.binary.modules.reports.vt_net import PublicSuffix

        text = b"// ===BEGIN ICANN DOMAINS===\n\ncom\n// a comment\nco.uk\n"
        fake = SimpleNamespace(joinpath=lambda name: SimpleNamespace(read_bytes=lambda: text))
        monkeypatch.setattr(vt_net, "resources", SimpleNamespace(files=lambda package: fake))
        monkeypatch.setattr(PublicSuffix, "_root", None)
        root = PublicSuffix._trie()
        assert set(root) == {b"com", b"uk"}
