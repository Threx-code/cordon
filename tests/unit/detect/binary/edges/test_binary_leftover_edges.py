"""Binary readers and the rule engine on hostile or degenerate input: nesting past the limit, a time with a field missing, a stream the
reader refuses, anchors that cannot be widened, rules with nothing to search for. Bytes are built by hand."""

from __future__ import annotations

import types
from typing import ClassVar

import pytest

from cordon_scanner.detect.binary.modules.der import BadDer, Clock, Encode, Tlv
from cordon_scanner.detect.binary.modules.formats.macho import Macho, Shape
from cordon_scanner.detect.binary.modules.formats.olecf import Olecf
from cordon_scanner.detect.binary.modules.layout import Cursor
from cordon_scanner.detect.binary.rule_engine import lang, shapes
from cordon_scanner.detect.binary.rule_engine.anchors import Anchor, Anchors
from cordon_scanner.detect.binary.rule_engine.gates import Gates
from cordon_scanner.detect.binary.rule_engine.tokens import RuleError
from cordon_scanner.detect.binary.rule_layers import RuleLayers


class FakeDual:
    def index_of(self, other: object) -> None:
        return None


class FakeScalar:
    pass


class TestDer:
    def test_nesting_past_the_limit_is_refused(self) -> None:
        with pytest.raises(BadDer, match="nested too deeply"):
            Tlv._decode(b"\x30\x00", 0, Tlv.DEPTH_LIMIT + 1)

    def test_no_time_and_a_constructed_time_are_no_seconds(self) -> None:
        constructed = Tlv(0, True, 23, b"", b"")
        assert Clock.seconds(None) is None and Clock.seconds(constructed) is None

    def test_a_time_with_digits_to_the_end_and_no_zone_is_no_seconds(self) -> None:
        assert Clock.seconds(Tlv(0, False, 23, b"", b"991231235959")) is None

    def test_a_digest_with_no_known_identifier_cannot_be_wrapped(self) -> None:
        assert Encode.pkcs1_wrap("no-such-digest", b"\x00" * 4) is None


class TestOlecf:
    def test_a_stream_the_reader_refuses_has_no_bytes(self) -> None:
        class Compound:
            def open(self, entry: object) -> bytes:
                raise ValueError("a chain that loops")

        entry = types.SimpleNamespace(kind=2)
        assert Olecf.stream(Compound(), entry) is None  # type: ignore[arg-type]

    def test_an_entry_with_only_a_control_character_for_a_name_is_not_listed(self) -> None:
        entry = types.SimpleNamespace(kind=2, path="\x05")
        compound = types.SimpleNamespace(directory=[entry])
        assert Olecf.listing(compound) == []  # type: ignore[arg-type]


class TestRuleEngineDegenerateRules:
    def test_no_shape_is_picked_for_an_operand_that_decides_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(shapes, "Dual", FakeDual)
        monkeypatch.setattr(shapes, "Scalar", FakeScalar)
        assert shapes.Shapes.decide(FakeDual(), FakeScalar(), types.SimpleNamespace()) is None  # type: ignore[arg-type]

    def test_an_of_over_rule_names_names_no_strings(self) -> None:
        node = types.SimpleNamespace(members=types.SimpleNamespace(names=["other_rule"]))
        assert Gates.members(node, ["$a"]) is None  # type: ignore[arg-type]

    def test_a_rule_whose_clauses_cannot_hold_finds_nothing_and_cannot_match(self) -> None:
        rule = types.SimpleNamespace(
            strings=[types.SimpleNamespace(name="$a")], clauses=[frozenset({"$a"})]
        )
        found, may_hold = Gates.search(rule, set(), lambda string: [(0, 1)])  # type: ignore[arg-type]
        assert found == {"$a": []} and may_hold is False

    def test_a_byte_with_a_mask_that_allows_no_simple_range_is_left_as_it_is(self) -> None:
        anchor = Anchor([0x41, 0x42], [0xFF, 0x3C], 0, None)
        assert Anchors._expand([anchor])[0].masks == [0xFF, 0x3C]


class TestMachoCommandsThatDoNotFit:
    @staticmethod
    def cursor() -> Cursor:
        return Cursor(b"\x00" * 16)

    def test_a_linker_or_run_path_command_too_small_to_name_anything_adds_nothing(self) -> None:
        out: dict[str, object] = {}
        Macho._named(out, self.cursor(), Macho.LC_RPATH, 0, 4)
        assert out == {}

    def test_an_entry_point_command_too_small_to_hold_one_adds_nothing(self) -> None:
        out: dict[str, object] = {}
        Macho._main(out, self.cursor(), 0, 0)
        assert out == {}

    def test_a_thread_state_that_does_not_fit_its_command_adds_no_entry_point(self) -> None:
        cputype = next(iter(Shape.PROGRAM_COUNTER))
        out: dict[str, object] = {"cputype": cputype}
        Macho._unixthread(out, self.cursor(), 0, Shape.THREAD.stride(), {})
        assert "entry_point" not in out

    def test_a_file_that_is_not_fat_has_no_entry_point_for_any_architecture(self) -> None:
        out: dict[str, object] = {"fat_arch": {}, "file": {}}
        Macho._functions(out)
        entry = out["entry_point_for_arch"][0]  # type: ignore[index]
        assert entry(7) is None


class TestRulesThatCannotBeRead:
    def test_a_failure_to_prepare_the_strings_is_a_rule_error_naming_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail(rules: object) -> None:
            raise ValueError("a string that cannot be prepared")

        monkeypatch.setattr(lang.Strings, "prepare", staticmethod(fail))
        with pytest.raises(RuleError, match="the rules do not parse"):
            lang.Rules._read('rule r { strings: $a = "x" condition: $a }', {}, {}, None)

    def test_a_failure_to_build_a_condition_is_a_rule_error_naming_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail(self: object) -> None:
            raise KeyError("a missing name")

        monkeypatch.setattr(lang.Builder, "build", fail)
        with pytest.raises(RuleError, match="the rules do not compile: KeyError"):
            lang.Rules._built([], {}, {}, frozenset())


class TestAPlacementNamingNoString:
    def test_a_name_the_rule_does_not_declare_places_nothing(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.syntax import Found, Literal

        string = types.SimpleNamespace(
            name="$a",
            search=types.SimpleNamespace(parts=[types.SimpleNamespace(text=b"x")]),
            fixed=None,
        )
        rule = types.SimpleNamespace(
            strings=[string], condition=Found("$undeclared", at=Literal(0))
        )
        lang.Strings.place(rule)  # type: ignore[arg-type]
        assert string.fixed is None


class TestLayersOfText:
    def test_text_that_is_not_base64_or_hex_decodes_to_nothing(self) -> None:
        assert RuleLayers._decode(b"not base64 !!", "base64") is None
        assert RuleLayers._decode(b"abc", "base16") is None
        assert RuleLayers._decode(b"zz", "base16") is None

    def test_a_layer_met_twice_is_kept_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            RuleLayers,
            "_decoded",
            classmethod(lambda cls, body: [("x", b"inner"), ("y", b"inner")]),
        )
        assert [layer.data for layer in RuleLayers.of(b"outer")].count(b"inner") == 1


class TestHexPatternsWithJumpsInsideAlternatives:
    def test_a_long_bounded_jump_inside_an_alternative_is_refused(self) -> None:
        text = "rule r { strings: $a = { AA ( BB [1-300] CC | DD ) } condition: $a }"
        with pytest.raises(RuleError, match="jumps over 200"):
            lang.Rules.compile(text)


class TestARuleFileMatchThatFailsOnTheWholeCopy:
    def test_it_is_matched_on_the_prefix_and_the_gap_is_reported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import contextlib

        from cordon_scanner.detect.base import FileUnit, ScanContext
        from cordon_scanner.detect.binary import whole_bytes
        from cordon_scanner.detect.binary.rule_files import RuleFileDetector
        from cordon_scanner.foundation.config.settings import Config
        from cordon_scanner.foundation.content import FileContent
        from cordon_scanner.foundation.results import Repository
        from cordon_scanner.rules.loader import RuleLoader, RuleSet

        asked: list[bytes] = []

        class Engine:
            facts = False
            layered = False

            def match(self, data: bytes, facts: object) -> list[object]:
                asked.append(data)
                if len(asked) == 1:
                    raise RuntimeError("the long copy cannot be matched")
                return []

        @contextlib.contextmanager
        def held(unit: object, budget: object = None, deadline: object = None):
            yield whole_bytes.Whole(b"the whole file, longer than the prefix", "")

        monkeypatch.setattr(whole_bytes.WholeBytes, "held", staticmethod(held))
        detector = RuleFileDetector()
        monkeypatch.setattr(RuleFileDetector, "_ensure", lambda self, ctx: Engine())
        unit = FileUnit(content=FileContent.from_bytes("a.bin", b"prefix"), language=None)
        ctx = ScanContext(
            config=Config.default(),
            rules=RuleSet(RuleLoader.load_builtin()),
            offline=True,
            repository=Repository(root="."),
        )
        found = list(detector.inspect(unit, ctx))
        assert asked == [b"the whole file, longer than the prefix", b"prefix"]
        assert len(found) == 1


class TestFactModulesOfARuleFile:
    def test_a_rule_file_reading_the_python_facts_is_given_them(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.detect.binary import rule_files
        from cordon_scanner.detect.binary.modules.scanner_facts.python import Python

        engine = object.__new__(rule_files.RuleFileEngine)
        engine.facts = frozenset({"python"})
        monkeypatch.setattr(Python, "module", staticmethod(lambda path, ctx, content: "module"))
        unit = types.SimpleNamespace(path="a.py", content=None)
        ctx = types.SimpleNamespace(scan_facts={})
        assert engine.fact_modules(unit, ctx) == {"python": "module"}  # type: ignore[arg-type]


class TestStreamsWithNothingToGateOrChain:
    def test_an_owner_whose_part_has_no_gate_leaves_the_anchor_ungated(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.anchoring.stream import Streams

        class Search:
            GATED = 0
            flags: ClassVar[dict[str, object]] = {}
            parts = (types.SimpleNamespace(text=None, gate=lambda *args: None),)

        owners = [(0, 0, (0, 0, b"a"))]
        assert Streams.gates(Search(), b"aaaa", b"a", owners, {}) is None  # type: ignore[arg-type]

    def test_a_chain_with_no_anchors_matches_nothing(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.anchoring.stream import Streams

        found = Streams.chained(
            None, b"data", iter(()), backward=False, nocase=False, dotall=False, deadline=None
        )
        assert list(found) == []
